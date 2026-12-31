package ldapdecoy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 512
	DefaultMaxOps          = 64
	MaxOpsUpperBound       = 512
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second

	// DefaultTokenChannel is defined locally (26) so internal/ldapdecoy remains
	// independent of channel registry additions in internal/scene during parallel builds.
	DefaultTokenChannel uint8 = 26

	maxProbeOperations    = 32
	maxProbeSearchBases   = 16
	maxProbeSearchFilters = 16
	maxProbeIssuedTokens  = 16
	maxRecordedFieldBytes = 256
	maxAuthMethodBytes    = 48
)

// MintRequest carries session context when ldapdecoy requests a fresh HoneyToken
// to embed inside a synthetic LDAP directory entry.
type MintRequest struct {
	IP, CampaignID, Slot string
	Depth                int
	Channel              uint8
}

// IssuedToken records a HoneyToken minted and returned during an LDAP session.
type IssuedToken struct {
	TokenID, Slot string
	Channel       uint8
	Depth         int
}

// Probe summarizes telemetry captured from a single LDAPv3 TCP connection.
type Probe struct {
	IP, BindDN, AuthMethod         string
	AuthAttempted, TokenValid      bool
	TokenFormat                    string
	TokenEpochLag                  int
	TokenClaims                    scene.TokenClaims
	ForgedToken, StartTLSRequested bool
	Operations                     []string // cap 32
	OpCount                        int
	SearchBases, SearchFilters     []string // cap 16 each
	WriteAttempted                 bool
	IssuedTokens                   []IssuedToken // cap 16
	BytesRead, BytesWritten        int
	StallMS                        int64
}

// Config controls the pure-Go RFC 4511 LDAPv3 wire-protocol directory decoy listener.
type Config struct {
	World           *scene.World
	MaxConns        int
	MaxOps          int
	IdleTimeout     time.Duration
	ConnMaxDuration time.Duration
	DelayMin        time.Duration
	DelayMax        time.Duration
	TokenChannel    uint8
	SigningKey      [32]byte
	VerifyToken     func(string) (scene.TokenClaims, string, int, bool)
	MintToken       func(MintRequest) (string, string, bool)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe default settings for the LDAPv3 decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:        DefaultMaxConns,
		MaxOps:          DefaultMaxOps,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug        string
	domain      string
	org         string
	vendorName  string
	baseDN      string
	tokenPrefix string
	worldPrefix string // non-empty only when World != nil
	seed        uint32
	svcAccount  string
	svcRole     string
	adminUser   string
	auditorUser string
	auditorRole string
}

// Server accepts raw TCP connections, speaks RFC 4511 LDAPv3 over ASN.1 BER,
// captures Simple/SASL credentials and HoneyTokens, serves branded RootDSE and
// directory SearchResultEntry lures with idempotent per-connection HoneyTokens,
// rejects write operations and StartTLS cleanly, and emits telemetry via OnProbe.
type Server struct {
	cfg         Config
	brand       brandProfile
	fallbackSeq atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	switch {
	case cfg.MaxConns == 0:
		cfg.MaxConns = DefaultMaxConns
	case cfg.MaxConns < 1:
		cfg.MaxConns = 1
	case cfg.MaxConns > MaxConnsUpperBound:
		cfg.MaxConns = MaxConnsUpperBound
	}

	switch {
	case cfg.MaxOps == 0:
		cfg.MaxOps = DefaultMaxOps
	case cfg.MaxOps < 1:
		cfg.MaxOps = 1
	case cfg.MaxOps > MaxOpsUpperBound:
		cfg.MaxOps = MaxOpsUpperBound
	}

	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.ConnMaxDuration <= 0 {
		cfg.ConnMaxDuration = DefaultConnMaxDuration
	}
	if cfg.DelayMin < 0 {
		cfg.DelayMin = 0
	}
	if cfg.DelayMax < cfg.DelayMin {
		cfg.DelayMax = cfg.DelayMin
	}
	if cfg.TokenChannel == 0 {
		cfg.TokenChannel = DefaultTokenChannel
	}

	return &Server{
		cfg:   cfg,
		brand: buildBrandProfile(cfg.World),
	}
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "directory",
		domain:      "corp.internal",
		org:         "Enterprise Directory Services",
		vendorName:  "Enterprise Directory Services",
		tokenPrefix: "tok",
		seed:        0x4C444150, // "LDAP"
		svcAccount:  "svc-directory-sync",
		svcRole:     "directory-replicator",
		adminUser:   "directory-admin",
		auditorUser: "sec-auditor",
		auditorRole: "audit-readonly",
	}

	if w != nil {
		if slug := w.BrandSlug(); slug != "" {
			bp.slug = slug
		}
		if dom := w.Domain(); dom != "" {
			bp.domain = dom
		}
		if org := w.Org(); org != "" {
			bp.org = org
			bp.vendorName = org
		} else if prod := w.Product(); prod != "" {
			bp.vendorName = prod
		}
		if pfx := w.TokenPrefix(); pfx != "" {
			bp.tokenPrefix = pfx
			bp.worldPrefix = pfx
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		bp.adminUser = bp.slug + "-admin"
		if accs := w.LureAccounts(); len(accs) > 0 {
			bp.svcAccount = accs[0].Username
			if accs[0].Role != "" {
				bp.svcRole = accs[0].Role
			}
			if len(accs) >= 2 {
				bp.auditorUser = accs[1].Username
				if accs[1].Role != "" {
					bp.auditorRole = accs[1].Role
				}
			}
			if len(accs) >= 3 {
				bp.adminUser = accs[2].Username
			}
		}
	}

	bp.baseDN = fmt.Sprintf("dc=%s,dc=internal", bp.slug)
	return bp
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("ldapdecoy: nil listener")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	serveDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-serveDone:
		}
	}()
	defer close(serveDone)

	sem := make(chan struct{}, s.cfg.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}

		conn, err := ln.Accept()
		if err != nil {
			<-sem
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

type mintedEntry struct {
	rawToken string
	tokenID  string
}

type ldapSession struct {
	ip          string
	campaignID  string
	depth       int
	minted      map[string]mintedEntry
	seenBases   map[string]struct{}
	seenFilters map[string]struct{}
	probe       *Probe
}

func (sess *ldapSession) recordOp(opName string) {
	sess.probe.OpCount++
	if len(sess.probe.Operations) < maxProbeOperations {
		sess.probe.Operations = append(sess.probe.Operations, opName)
	}
}

func (sess *ldapSession) recordSearchBase(raw string) {
	clean := sanitizeRecord(raw, maxRecordedFieldBytes)
	if clean == "" || len(sess.probe.SearchBases) >= maxProbeSearchBases {
		return
	}
	if _, exists := sess.seenBases[clean]; exists {
		return
	}
	sess.seenBases[clean] = struct{}{}
	sess.probe.SearchBases = append(sess.probe.SearchBases, clean)
}

func (sess *ldapSession) recordSearchFilter(raw string) {
	clean := sanitizeRecord(raw, maxRecordedFieldBytes)
	if clean == "" || len(sess.probe.SearchFilters) >= maxProbeSearchFilters {
		return
	}
	if _, exists := sess.seenFilters[clean]; exists {
		return
	}
	sess.seenFilters[clean] = struct{}{}
	sess.probe.SearchFilters = append(sess.probe.SearchFilters, clean)
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe completes
	// BEFORE the peer observes TCP EOF, preventing telemetry races.
	defer func() { _ = conn.Close() }()

	probe := Probe{
		IP: remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if s.cfg.OnProbe != nil && (probe.BytesRead > 0 || probe.BytesWritten > 0 || ctx.Err() == nil) {
			s.cfg.OnProbe(probe)
		}
	}()

	var cancelled atomic.Bool
	connDeadline := time.Now().Add(s.cfg.ConnMaxDuration)
	armDeadline := func() bool {
		if cancelled.Load() || ctx.Err() != nil {
			return false
		}
		now := time.Now()
		if !now.Before(connDeadline) {
			return false
		}
		d := now.Add(s.cfg.IdleTimeout)
		if d.After(connDeadline) {
			d = connDeadline
		}
		_ = conn.SetDeadline(d)
		if cancelled.Load() || ctx.Err() != nil {
			_ = conn.SetDeadline(time.Now())
			return false
		}
		return true
	}

	// Arm initial deadline before registering AfterFunc so a concurrent ctx
	// cancel cannot be overwritten by the initial deadline.
	if !armDeadline() {
		return
	}
	stopCancel := context.AfterFunc(ctx, func() {
		cancelled.Store(true)
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	if cancelled.Load() || ctx.Err() != nil {
		return
	}

	writeBytes := func(data []byte) error {
		if len(data) == 0 {
			return nil
		}
		if !armDeadline() {
			return context.Canceled
		}
		n, err := conn.Write(data)
		probe.BytesWritten += n
		return err
	}

	sess := &ldapSession{
		ip:          probe.IP,
		minted:      make(map[string]mintedEntry, 4),
		seenBases:   make(map[string]struct{}, 4),
		seenFilters: make(map[string]struct{}, 4),
		probe:       &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	for ops := 0; ops < s.cfg.MaxOps; ops++ {
		if !armDeadline() {
			return
		}
		msg, rn, err := ReadMessage(br, MaxPacketBytes)
		probe.BytesRead += rn
		if err != nil {
			if errors.Is(err, io.EOF) || cancelled.Load() || ctx.Err() != nil {
				return
			}
			switch {
			case errors.Is(err, ErrPacketTooLarge):
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "message exceeds maximum size"))
			case errors.Is(err, ErrIndefiniteLength):
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "indefinite length encoding not supported"))
			case errors.Is(err, ErrBERDepthExceeded):
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "ber nesting depth exceeded"))
			case errors.Is(err, ErrProtocol):
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "protocol error"))
			}
			return
		}

		switch msg.OpTag {
		case AppBindRequest:
			if msg.Bind == nil {
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "invalid bind request"))
				return
			}
			resp, ok := s.handleBind(ctx, connDeadline, sess, msg.MessageID, msg.Bind)
			if !ok {
				return
			}
			if err := writeBytes(resp); err != nil {
				return
			}

		case AppSearchRequest:
			if msg.Search == nil {
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "invalid search request"))
				return
			}
			resp := s.handleSearch(sess, msg.MessageID, msg.Search)
			if err := writeBytes(resp); err != nil {
				return
			}

		case AppModifyRequest:
			sess.recordOp("MODIFY")
			probe.WriteAttempted = true
			if err := writeBytes(EncodeModifyResponse(msg.MessageID, ResultInsufficientAccessRights, "", "insufficient access rights")); err != nil {
				return
			}

		case AppAddRequest:
			sess.recordOp("ADD")
			probe.WriteAttempted = true
			if err := writeBytes(EncodeAddResponse(msg.MessageID, ResultInsufficientAccessRights, "", "insufficient access rights")); err != nil {
				return
			}

		case AppDelRequest, AppDelRequestConstructed:
			sess.recordOp("DELETE")
			probe.WriteAttempted = true
			if err := writeBytes(EncodeDelResponse(msg.MessageID, ResultInsufficientAccessRights, "", "insufficient access rights")); err != nil {
				return
			}

		case AppModifyDNRequest:
			sess.recordOp("MODIFYDN")
			probe.WriteAttempted = true
			if err := writeBytes(EncodeModifyDNResponse(msg.MessageID, ResultInsufficientAccessRights, "", "insufficient access rights")); err != nil {
				return
			}

		case AppExtendedRequest:
			if msg.Extended == nil {
				_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "invalid extended request"))
				return
			}
			sess.recordOp("EXTENDED")
			var resp []byte
			if msg.Extended.Name == OIDStartTLS {
				probe.StartTLSRequested = true
				resp = EncodeExtendedResponse(msg.MessageID, ResultUnavailable, "", "TLS unavailable", OIDStartTLS, nil)
			} else {
				resp = EncodeExtendedResponse(msg.MessageID, ResultUnavailable, "", "extended operation unavailable", "", nil)
			}
			if err := writeBytes(resp); err != nil {
				return
			}

		case AppUnbindRequest:
			sess.recordOp("UNBIND")
			return

		case AppAbandonRequest:
			sess.recordOp("ABANDON")
			// RFC 4511 §4.11: AbandonRequest has no response.

		default:
			_ = writeBytes(EncodeNoticeOfDisconnection(ResultProtocolError, "unsupported operation"))
			return
		}
	}
}

func (s *Server) handleBind(ctx context.Context, connDeadline time.Time, sess *ldapSession, msgID int32, req *BindRequest) ([]byte, bool) {
	sess.recordOp("BIND")
	sess.probe.AuthAttempted = true

	cleanDN := sanitizeDN(req.Name, MaxDNBytes)
	if cleanDN != "" {
		sess.probe.BindDN = cleanDN
	}

	switch req.AuthTag {
	case AuthTagSimple:
		if req.Name == "" && len(req.SimplePass) == 0 {
			if sess.probe.AuthMethod == "" {
				sess.probe.AuthMethod = "anonymous"
			}
		} else {
			sess.probe.AuthMethod = "simple"
			s.verifySimpleBindCredentials(req, sess)
		}

		if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
			return nil, false
		}
		// Always return resultCode=0 (success) on Simple Bind to lure directory searches.
		return EncodeBindResponse(msgID, ResultSuccess, "", ""), true

	case AuthTagSASL:
		mech := sanitizeMechanism(req.SASLMechanism)
		if mech != "" {
			sess.probe.AuthMethod = "sasl:" + mech
		} else {
			sess.probe.AuthMethod = "sasl"
		}
		s.verifySASLBindCredentials(req, sess)

		if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
			return nil, false
		}
		// Return resultCode=7 (authMethodNotSupported) to encourage downgrade to Simple Bind.
		return EncodeBindResponse(msgID, ResultAuthMethodNotSupported, "", "SASL authentication not supported; use simple bind"), true

	default:
		return EncodeBindResponse(msgID, ResultAuthMethodNotSupported, "", "authentication method not supported"), true
	}
}

func (s *Server) handleSearch(sess *ldapSession, msgID int32, req *SearchRequest) []byte {
	sess.recordOp("SEARCH")
	sess.recordSearchBase(req.BaseObject)
	sess.recordSearchFilter(req.Filter)

	// RootDSE search: baseObject == "" && scope == baseObject (0).
	if req.BaseObject == "" && req.Scope == ScopeBaseObject {
		attrs := []PartialAttribute{
			{Type: "objectClass", Values: []string{"top", "OpenLDAProotDSE"}},
			{Type: "namingContexts", Values: []string{s.brand.baseDN}},
			{Type: "defaultNamingContext", Values: []string{s.brand.baseDN}},
			{Type: "supportedLDAPVersion", Values: []string{"3"}},
			{Type: "supportedExtension", Values: []string{OIDStartTLS}},
			{Type: "supportedSASLMechanisms", Values: []string{"PLAIN", "LOGIN"}},
			{Type: "vendorName", Values: []string{s.brand.vendorName}},
			{Type: "vendorVersion", Values: []string{"2.6.8"}},
			{Type: "subschemaSubentry", Values: []string{"cn=Subschema"}},
		}
		if req.TypesOnly {
			attrs = stripAttrValues(attrs)
		}
		entry := EncodeSearchResultEntry(msgID, "", attrs)
		done := EncodeSearchResultDone(msgID, ResultSuccess, "", "")
		out := make([]byte, 0, len(entry)+len(done))
		out = append(out, entry...)
		out = append(out, done...)
		return out
	}

	// Non-RootDSE search: return 3 deterministic world-branded directory entries.
	// Entries 1 and 2 carry idempotently minted HoneyTokens in description & x-api-credential.
	var svcTok, adminTok string
	if !req.TypesOnly {
		svcTok = s.mintSessionToken(sess, "ldap:service-account")
		adminTok = s.mintSessionToken(sess, "ldap:admin")
	}

	svcDN := fmt.Sprintf("cn=%s,ou=service-accounts,%s", s.brand.svcAccount, s.brand.baseDN)
	svcAttrs := []PartialAttribute{
		{Type: "objectClass", Values: []string{"top", "person", "organizationalPerson", "inetOrgPerson", "serviceAccount"}},
		{Type: "cn", Values: []string{s.brand.svcAccount}},
		{Type: "uid", Values: []string{s.brand.svcAccount}},
		{Type: "mail", Values: []string{s.brand.svcAccount + "@" + s.brand.domain}},
		{Type: "ou", Values: []string{"service-accounts"}},
		{Type: "memberOf", Values: []string{fmt.Sprintf("cn=svc-operators,ou=groups,%s", s.brand.baseDN)}},
		{Type: "description", Values: []string{fmt.Sprintf("Automation service account (%s) token=%s", s.brand.svcRole, svcTok)}},
		{Type: "x-api-credential", Values: []string{svcTok}},
	}

	adminDN := fmt.Sprintf("cn=%s,ou=admins,%s", s.brand.adminUser, s.brand.baseDN)
	adminAttrs := []PartialAttribute{
		{Type: "objectClass", Values: []string{"top", "person", "organizationalPerson", "inetOrgPerson"}},
		{Type: "cn", Values: []string{s.brand.adminUser}},
		{Type: "uid", Values: []string{s.brand.adminUser}},
		{Type: "mail", Values: []string{s.brand.adminUser + "@" + s.brand.domain}},
		{Type: "ou", Values: []string{"admins"}},
		{Type: "memberOf", Values: []string{fmt.Sprintf("cn=directory-admins,ou=groups,%s", s.brand.baseDN)}},
		{Type: "description", Values: []string{fmt.Sprintf("Directory administrator (%s) bootstrap_credential=%s", s.brand.org, adminTok)}},
		{Type: "x-api-credential", Values: []string{adminTok}},
	}

	auditorDN := fmt.Sprintf("cn=%s,ou=users,%s", s.brand.auditorUser, s.brand.baseDN)
	auditorAttrs := []PartialAttribute{
		{Type: "objectClass", Values: []string{"top", "person", "organizationalPerson", "inetOrgPerson"}},
		{Type: "cn", Values: []string{s.brand.auditorUser}},
		{Type: "uid", Values: []string{s.brand.auditorUser}},
		{Type: "mail", Values: []string{s.brand.auditorUser + "@" + s.brand.domain}},
		{Type: "ou", Values: []string{"users"}},
		{Type: "memberOf", Values: []string{fmt.Sprintf("cn=readonly-auditors,ou=groups,%s", s.brand.baseDN)}},
		{Type: "description", Values: []string{fmt.Sprintf("Compliance auditor (%s)", s.brand.auditorRole)}},
	}

	if req.TypesOnly {
		svcAttrs = stripAttrValues(svcAttrs)
		adminAttrs = stripAttrValues(adminAttrs)
		auditorAttrs = stripAttrValues(auditorAttrs)
	}

	e1 := EncodeSearchResultEntry(msgID, svcDN, svcAttrs)
	e2 := EncodeSearchResultEntry(msgID, adminDN, adminAttrs)
	e3 := EncodeSearchResultEntry(msgID, auditorDN, auditorAttrs)
	done := EncodeSearchResultDone(msgID, ResultSuccess, "", "")

	out := make([]byte, 0, len(e1)+len(e2)+len(e3)+len(done))
	out = append(out, e1...)
	out = append(out, e2...)
	out = append(out, e3...)
	out = append(out, done...)
	return out
}

func stripAttrValues(attrs []PartialAttribute) []PartialAttribute {
	out := make([]PartialAttribute, len(attrs))
	for i, a := range attrs {
		out[i] = PartialAttribute{Type: a.Type}
	}
	return out
}

// --- Credential Verification & Idempotent HoneyToken Minting ---

func (s *Server) verifySimpleBindCredentials(req *BindRequest, sess *ldapSession) {
	var forged bool

	if len(req.SimplePass) > 0 && isPrintableTokenBytes(req.SimplePass) {
		valid, looksForged := s.verifyTokenCandidate(string(req.SimplePass), sess)
		if valid {
			return
		}
		if looksForged {
			forged = true
		}
	}

	if req.Name != "" {
		cleanName := strings.TrimSpace(stripNUL(req.Name))
		if cleanName != "" {
			valid, looksForged := s.verifyTokenCandidate(cleanName, sess)
			if valid {
				return
			}
			if looksForged {
				forged = true
			}
		}
	}

	if forged && !sess.probe.TokenValid {
		sess.probe.ForgedToken = true
	}
}

func (s *Server) verifySASLBindCredentials(req *BindRequest, sess *ldapSession) {
	if len(req.SASLCreds) == 0 {
		return
	}

	var candidates []string
	if bytes.IndexByte(req.SASLCreds, 0) >= 0 {
		// RFC 4616 SASL PLAIN format: [authzid] NUL authcid NUL passwd
		parts := bytes.Split(req.SASLCreds, []byte{0})
		switch len(parts) {
		case 3:
			// Check passwd first, then authcid, then authzid.
			if isPrintableTokenBytes(parts[2]) {
				candidates = append(candidates, string(parts[2]))
			}
			if isPrintableTokenBytes(parts[1]) {
				authcid := string(parts[1])
				candidates = append(candidates, authcid)
				if sess.probe.BindDN == "" && !looksLikeTokenCandidate(s.brand.worldPrefix, authcid) {
					if cleanID := sanitizeDN(authcid, MaxDNBytes); cleanID != "" {
						sess.probe.BindDN = cleanID
					}
				}
			}
			if isPrintableTokenBytes(parts[0]) {
				candidates = append(candidates, string(parts[0]))
			}
		case 2:
			if isPrintableTokenBytes(parts[1]) {
				candidates = append(candidates, string(parts[1]))
			}
			if isPrintableTokenBytes(parts[0]) {
				candidates = append(candidates, string(parts[0]))
			}
		default:
			for _, p := range parts {
				if isPrintableTokenBytes(p) {
					candidates = append(candidates, string(p))
				}
			}
		}
	} else if isPrintableTokenBytes(req.SASLCreds) {
		candidates = append(candidates, string(req.SASLCreds))
	}

	var forged bool
	for _, cand := range candidates {
		valid, looksForged := s.verifyTokenCandidate(cand, sess)
		if valid {
			return
		}
		if looksForged {
			forged = true
		}
	}

	if forged && !sess.probe.TokenValid {
		sess.probe.ForgedToken = true
	}
}

func (s *Server) verifyTokenCandidate(candidate string, sess *ldapSession) (valid, looksForged bool) {
	if candidate == "" {
		return false, false
	}
	probe := sess.probe

	if s.cfg.VerifyToken != nil {
		if claims, format, lag, ok := s.cfg.VerifyToken(candidate); ok {
			probe.TokenValid = true
			probe.ForgedToken = false
			probe.TokenFormat = format
			probe.TokenEpochLag = lag
			probe.TokenClaims = claims
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return true, false
		}
		return false, looksLikeTokenCandidate(s.brand.worldPrefix, candidate)
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) {
		prefix := s.cfg.World.TokenPrefix()
		if claims, format, ok := scene.VerifyAnyToken(prefix, s.cfg.SigningKey, candidate); ok {
			probe.TokenValid = true
			probe.ForgedToken = false
			probe.TokenFormat = format
			probe.TokenEpochLag = 0
			probe.TokenClaims = claims
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return true, false
		}
		return false, looksLikeTokenCandidate(prefix, candidate)
	}

	return false, looksLikeTokenCandidate(s.brand.worldPrefix, candidate)
}

func (s *Server) mintSessionToken(sess *ldapSession, slot string) string {
	if entry, ok := sess.minted[slot]; ok {
		return entry.rawToken
	}

	ch := s.cfg.TokenChannel
	if s.cfg.MintToken != nil {
		rawTok, tokID, ok := s.cfg.MintToken(MintRequest{
			IP:         sess.ip,
			CampaignID: sess.campaignID,
			Slot:       slot,
			Depth:      sess.depth,
			Channel:    ch,
		})
		if ok && rawTok != "" {
			sess.minted[slot] = mintedEntry{rawToken: rawTok, tokenID: tokID}
			if len(sess.probe.IssuedTokens) < maxProbeIssuedTokens {
				sess.probe.IssuedTokens = append(sess.probe.IssuedTokens, IssuedToken{
					TokenID: tokID,
					Slot:    slot,
					Channel: ch,
					Depth:   sess.depth,
				})
			}
			return rawTok
		}
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) && scene.ChannelName(ch) != "unknown" {
		cid := sess.campaignID
		if !isHex12(cid) {
			cid = s.deriveFallbackCampaignID(sess.ip)
		}
		depth16 := uint16(0)
		if sess.depth > 0 {
			if sess.depth > math.MaxUint16 {
				depth16 = math.MaxUint16
			} else {
				depth16 = uint16(sess.depth)
			}
		}
		seq := s.fallbackSeq.Add(1)
		if rawTok, tokID, err := scene.EncodeToken(s.cfg.World.TokenPrefix(), s.cfg.SigningKey, ch, depth16, cid, seq); err == nil {
			sess.minted[slot] = mintedEntry{rawToken: rawTok, tokenID: tokID}
			if len(sess.probe.IssuedTokens) < maxProbeIssuedTokens {
				sess.probe.IssuedTokens = append(sess.probe.IssuedTokens, IssuedToken{
					TokenID: tokID,
					Slot:    slot,
					Channel: ch,
					Depth:   sess.depth,
				})
			}
			return rawTok
		}
	}

	// Deterministic OpSec-clean branded placeholder fallback when MintToken is
	// unset or the configured channel is not registered in scene yet.
	placeholder := s.derivePlaceholderToken(sess, slot)
	sess.minted[slot] = mintedEntry{rawToken: placeholder}
	return placeholder
}

func (s *Server) derivePlaceholderToken(sess *ldapSession, slot string) string {
	h := sha256.New()
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], s.brand.seed)
	h.Write(seedBuf[:])
	h.Write([]byte("|ldap-placeholder|"))
	h.Write([]byte(sess.ip))
	h.Write([]byte("|"))
	h.Write([]byte(sess.campaignID))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	sum := h.Sum(nil)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	h := sha256.New()
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], s.brand.seed)
	h.Write(seedBuf[:])
	h.Write([]byte("|ldap-cid|"))
	h.Write([]byte(ip))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:6])
}

func (s *Server) pickDelay() time.Duration {
	if s.cfg.DelayMax <= 0 {
		return 0
	}
	if s.cfg.DelayMax <= s.cfg.DelayMin {
		return s.cfg.DelayMin
	}
	span := int64(s.cfg.DelayMax - s.cfg.DelayMin)
	if span == math.MaxInt64 {
		return s.cfg.DelayMin + time.Duration(mrand.Int64N(span))
	}
	return s.cfg.DelayMin + time.Duration(mrand.Int64N(span+1))
}

func (s *Server) applyTarpitDelay(ctx context.Context, connDeadline time.Time, probe *Probe) bool {
	d := s.pickDelay()
	if d <= 0 {
		return ctx.Err() == nil
	}
	if ctx.Err() != nil {
		return false
	}
	rem := time.Until(connDeadline)
	if rem <= 0 {
		return false
	}
	if d > rem {
		d = rem
	}
	stallStart := time.Now()
	timer := time.NewTimer(d)
	select {
	case <-timer.C:
		probe.StallMS += time.Since(stallStart).Milliseconds()
		return true
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		probe.StallMS += time.Since(stallStart).Milliseconds()
		return false
	}
}

// --- Sanitization & Utility Helpers ---

func looksLikeTokenCandidate(prefix, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > MaxPasswordBytes {
		return false
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if prefix != "" {
		if scene.ExtractRawToken(prefix, s) != "" {
			return true
		}
		if strings.HasPrefix(s, prefix+"_") || strings.HasPrefix(s, "ak_"+prefix+"_") {
			return true
		}
	}
	if hasGenericNativeTokenShape(s) {
		return true
	}
	if strings.HasPrefix(s, "ak_") && (hasGenericNativeTokenShape(s[3:]) || strings.IndexByte(s[3:], '_') >= 2) {
		return true
	}
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 {
		return true
	}
	return false
}

func hasGenericNativeTokenShape(s string) bool {
	idx := strings.IndexByte(s, '_')
	if idx < 2 || idx > 8 {
		return false
	}
	for i := 0; i < idx; i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	body := s[idx+1:]
	if len(body) != 32 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func isPrintableTokenBytes(b []byte) bool {
	if len(b) == 0 || len(b) > MaxPasswordBytes {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func stripNUL(s string) string {
	if idx := strings.IndexByte(s, 0); idx >= 0 {
		return s[:idx]
	}
	return s
}

func isZeroKey(k [32]byte) bool {
	var zero [32]byte
	return k == zero
}

func isHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sanitizeDN(raw string, maxBytes int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeRecord(raw string, maxBytes int) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	prevSpace := false
	for _, r := range raw {
		if r == utf8.RuneError {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if b.Len() > 0 && !prevSpace {
				if b.Len()+1 > maxBytes {
					break
				}
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

func sanitizeMechanism(raw string) string {
	var b strings.Builder
	limit := maxAuthMethodBytes - len("sasl:")
	b.Grow(min(len(raw), limit))
	for i := 0; i < len(raw) && b.Len() < limit; i++ {
		c := raw[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func remoteAddrIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host := addr.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		return parsed.Unmap().String()
	}
	return host
}

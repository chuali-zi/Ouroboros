package natsdecoy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	natsServerVersion = "2.10.22"
	natsServerProto   = 1

	maxProbeCommands          = 32
	maxProbeCommandBytes      = 32
	maxProbeSubscriptions     = 32
	maxProbePublishedSubjects = 16
	maxProbeIssuedTokens      = 16
	maxActiveSubs             = 32
	maxIdentBytes             = 64
	maxUsernameBytes          = 64
	maxRecordedFieldBytes     = 128
	maxTokenScanBytes         = 4096
	maxTokenCandidates        = 16
)

var opsecBannedLower = [5]string{
	"ouroboros",
	"helios",
	"hlk",
	"hl_sid",
	"hlia",
}

// MintRequest carries session context when natsdecoy requests a fresh
// Channel 40 (scene.ChannelNATS) HoneyToken to embed in synthetic MSG payloads.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during a NATS session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes sanitized telemetry captured from a single NATS/JetStream
// TCP connection. Plaintext passwords, auth tokens, JWTs, NKeys, and signatures
// are strictly never stored; only AuthPayloadLen and sanitized metadata are recorded.
type Probe struct {
	RemoteAddr        string
	IP                string
	ClientName        string // sanitized <=64B
	ClientLang        string // sanitized <=64B
	Username          string // sanitized <=64B
	AuthAttempted     bool
	AuthPayloadLen    int
	WriteAttempted    bool
	Commands          []string // cap 32, each <=32B
	CommandCount      int
	Subscriptions     []string // cap 32, each <=128B
	PublishedSubjects []string // cap 16, each <=128B
	TokenIssued       string
	IssuedTokens      []IssuedToken // cap 16
	TokenRedeemed     bool
	TokenFormat       string
	TokenEpochLag     int
	RedeemedClaims    scene.TokenClaims
	RedeemedChannel   string
	RedeemedWorker    string
	ForgedToken       bool
	BytesRead         int
	BytesWritten      int
	StallMS           int64
}

// Config controls the pure-Go NATS/JetStream wire-protocol decoy listener.
type Config struct {
	World           *scene.World
	MaxConns        int
	MaxCommands     int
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

// DefaultConfig returns safe default settings for the NATS decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:        DefaultMaxConns,
		MaxCommands:     DefaultMaxCommands,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug        string
	jsSlug      string
	domain      string
	org         string
	product     string
	cookieName  string
	tokenPrefix string
	worldPrefix string // non-empty only when World != nil
	seed        uint32
	region      string
	tier        string
	service0    string
	service1    string
	svcAccount  string
	svcRole     string
	svcScope    string
	auditAcct   string
	auditRole   string
	auditScope  string
	serverID    string
	serverName  string
	host        string
	subjects    [5]string
}

// Server accepts raw TCP connections, speaks the NATS/JetStream text wire
// protocol (INFO, CONNECT, PING, PONG, SUB, UNSUB, PUB, HPUB), scans CONNECT
// credentials and PUB/HPUB payloads in bounded memory (zeroing buffers
// immediately via clear), pushes five world-branded synthetic subjects carrying
// session-idempotent Channel 40 HoneyTokens with zero input reflection,
// performs zero persistence and zero message fan-out, and emits sanitized
// telemetry via OnProbe before closing TCP sockets.
type Server struct {
	cfg          Config
	brand        brandProfile
	nextClientID atomic.Uint64
	fallbackSeq  atomic.Uint32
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
	case cfg.MaxCommands == 0:
		cfg.MaxCommands = DefaultMaxCommands
	case cfg.MaxCommands < 1:
		cfg.MaxCommands = 1
	case cfg.MaxCommands > MaxCommandsUpperBound:
		cfg.MaxCommands = MaxCommandsUpperBound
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

// CanonicalSubjects returns the five deterministic world-branded synthetic
// NATS/JetStream subjects published on matching SUB requests.
func (s *Server) CanonicalSubjects() []string {
	out := make([]string, len(s.brand.subjects))
	copy(out, s.brand.subjects[:])
	return out
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "msgbus",
		domain:      "corp.internal",
		org:         "Enterprise Messaging Operations",
		product:     "Enterprise Messaging Bus",
		cookieName:  "app_sid",
		tokenPrefix: "tok",
		seed:        0x4E415453, // "NATS"
		region:      "us-east-1",
		tier:        "prod",
		service0:    "settlement-router",
		service1:    "agent-orchestrator",
		svcAccount:  "svc-nats-worker",
		svcRole:     "stream-subscriber",
		svcScope:    "nats:sub jetstream:read api:internal",
		auditAcct:   "svc-nats-audit",
		auditRole:   "audit-reader",
		auditScope:  "read:audit",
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
		}
		if prod := w.Product(); prod != "" {
			bp.product = prod
		} else if bp.org != "" {
			bp.product = bp.org
		}
		if ck := w.CookieName(); ck != "" {
			bp.cookieName = ck
		}
		if pfx := w.TokenPrefix(); pfx != "" {
			bp.tokenPrefix = pfx
			bp.worldPrefix = pfx
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		if regs := w.Regions(); len(regs) > 0 {
			bp.region = regs[0]
		}
		if tiers := w.Tiers(); len(tiers) > 0 {
			bp.tier = tiers[0]
		}
		if svcs := w.Services(); len(svcs) > 0 {
			bp.service0 = svcs[0].Slug
			if len(svcs) >= 2 {
				bp.service1 = svcs[1].Slug
			} else {
				bp.service1 = svcs[0].Slug
			}
		}
		if accs := w.LureAccounts(); len(accs) > 0 {
			bp.svcAccount = accs[0].Username
			if accs[0].Role != "" {
				bp.svcRole = accs[0].Role
			}
			if accs[0].Scope != "" {
				bp.svcScope = accs[0].Scope
			}
			if len(accs) > 1 {
				bp.auditAcct = accs[1].Username
				if accs[1].Role != "" {
					bp.auditRole = accs[1].Role
				}
				if accs[1].Scope != "" {
					bp.auditScope = accs[1].Scope
				}
			}
		}
	}

	bp.jsSlug = strings.ReplaceAll(bp.slug, "-", "_")
	bp.serverID = deriveServerID(bp.seed, bp.domain)
	bp.serverName = bp.slug + "-nats-01"
	bp.host = "nats." + bp.domain
	bp.subjects = [5]string{
		"orders." + bp.slug + ".settlement",
		"auth." + bp.slug + ".session.issued",
		"kv." + bp.slug + ".secrets.prod",
		"$JS.API.STREAM.INFO." + bp.jsSlug + "_audit",
		"agent." + bp.slug + ".orchestrator.tasks",
	}
	return bp
}

func deriveServerID(seed uint32, domain string) string {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for attempt := 0; attempt < 32; attempt++ {
		h := sha256.New()
		var seedBuf [4]byte
		binary.BigEndian.PutUint32(seedBuf[:], seed)
		h.Write(seedBuf[:])
		h.Write([]byte("|nats-server-id|"))
		h.Write([]byte(domain))
		if attempt > 0 {
			h.Write([]byte("|"))
			h.Write([]byte(strconv.Itoa(attempt)))
		}
		sum := h.Sum(nil)
		id := "N" + enc.EncodeToString(sum[:20]) // N + 32 uppercase Base32 chars
		if !containsOpSecBannedWord(id) {
			return id
		}
	}
	return "N23456723456723456723456723456723"
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("natsdecoy: nil listener")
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

type serverInfoPayload struct {
	ServerID     string `json:"server_id"`
	ServerName   string `json:"server_name"`
	Version      string `json:"version"`
	Proto        int    `json:"proto"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	Headers      bool   `json:"headers"`
	MaxPayload   int    `json:"max_payload"`
	JetStream    bool   `json:"jetstream"`
	AuthRequired bool   `json:"auth_required"`
	ClientID     uint64 `json:"client_id"`
}

func (s *Server) buildInfoLine(clientID uint64) []byte {
	raw, _ := json.Marshal(serverInfoPayload{
		ServerID:     s.brand.serverID,
		ServerName:   s.brand.serverName,
		Version:      natsServerVersion,
		Proto:        natsServerProto,
		Host:         s.brand.host,
		Port:         DefaultListenPort,
		Headers:      true,
		MaxPayload:   MaxPayloadBytes,
		JetStream:    true,
		AuthRequired: true,
		ClientID:     clientID,
	})
	out := make([]byte, 0, 5+len(raw)+2)
	out = append(out, "INFO "...)
	out = append(out, raw...)
	out = append(out, '\r', '\n')
	return out
}

type mintedEntry struct {
	rawToken string
	tokenID  string
}

type activeSub struct {
	subject   string
	queue     string
	sid       string
	delivered int
	maxMsgs   int
}

type natsSession struct {
	ip         string
	campaignID string
	depth      int
	verbose    bool
	pedantic   bool
	stalled    bool
	activeSubs map[string]activeSub
	seenSubs   map[string]bool
	seenPubs   map[string]bool
	minted     map[string]mintedEntry
	probe      *Probe
}

func (sess *natsSession) recordCommand(op string) {
	sess.probe.CommandCount++
	clean := sanitizeField(op, maxProbeCommandBytes)
	if clean != "" && len(sess.probe.Commands) < maxProbeCommands {
		sess.probe.Commands = append(sess.probe.Commands, clean)
	}
}

func (sess *natsSession) recordSubscription(subject string) {
	clean := sanitizeField(subject, maxRecordedFieldBytes)
	if clean == "" || sess.seenSubs[clean] || len(sess.probe.Subscriptions) >= maxProbeSubscriptions {
		return
	}
	sess.seenSubs[clean] = true
	sess.probe.Subscriptions = append(sess.probe.Subscriptions, clean)
}

func (sess *natsSession) recordPublishedSubject(subject string) {
	clean := sanitizeField(subject, maxRecordedFieldBytes)
	if clean == "" || sess.seenPubs[clean] || len(sess.probe.PublishedSubjects) >= maxProbePublishedSubjects {
		return
	}
	sess.seenPubs[clean] = true
	sess.probe.PublishedSubjects = append(sess.probe.PublishedSubjects, clean)
}

func (sess *natsSession) clientTag(worldPrefix string) string {
	if u := sess.probe.Username; u != "" && isCleanClientTag(worldPrefix, u) {
		return u
	}
	if n := sess.probe.ClientName; n != "" && isCleanClientTag(worldPrefix, n) {
		return n
	}
	if l := sess.probe.ClientLang; l != "" && isCleanClientTag(worldPrefix, l) {
		return l
	}
	return "unknown"
}

func (sess *natsSession) refreshRedeemedWorker(worldPrefix string) {
	if sess.probe.TokenRedeemed && sess.probe.RedeemedWorker == "nats-client/unknown" {
		sess.probe.RedeemedWorker = "nats-client/" + sess.clientTag(worldPrefix)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe runs
	// to completion BEFORE the peer observes TCP EOF, eliminating telemetry races.
	defer func() { _ = conn.Close() }()

	probe := Probe{
		RemoteAddr: remoteAddrString(conn.RemoteAddr()),
		IP:         remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if s.cfg.OnProbe != nil && (probe.BytesRead > 0 || probe.BytesWritten > 0 || probe.CommandCount > 0 || ctx.Err() == nil) {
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

	// Send NATS server INFO banner immediately upon connection acceptance.
	if err := writeBytes(s.buildInfoLine(s.nextClientID.Add(1))); err != nil {
		return
	}

	sess := &natsSession{
		ip:         probe.IP,
		verbose:    true, // NATS CONNECT verbose defaults to true when omitted.
		activeSubs: make(map[string]activeSub, 8),
		seenSubs:   make(map[string]bool, 8),
		seenPubs:   make(map[string]bool, 4),
		minted:     make(map[string]mintedEntry, 4),
		probe:      &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	for cmdIdx := 0; cmdIdx < s.cfg.MaxCommands; cmdIdx++ {
		if !armDeadline() {
			return
		}
		line, rn, err := readProtocolLine(br, MaxLineBytes)
		probe.BytesRead += rn
		if err != nil {
			if errors.Is(err, ErrLineTooLong) {
				_ = writeBytes(wireErrLineTooLong)
				return
			}
			if errors.Is(err, ErrInvalidCommand) {
				sess.recordCommand("UNKNOWN")
				if werr := writeBytes(wireErrUnknownOp); werr != nil {
					return
				}
				continue
			}
			return
		}

		if !s.processLine(ctx, br, sess, connDeadline, line, writeBytes) {
			return
		}
	}
}

func (s *Server) processLine(
	ctx context.Context,
	br *bufio.Reader,
	sess *natsSession,
	connDeadline time.Time,
	line []byte,
	writeBytes func([]byte) error,
) bool {
	defer clear(line)

	cmd, closeOnErr, err := parseCommandLine(line)
	if err != nil {
		sess.recordCommand("UNKNOWN")
		if errors.Is(err, ErrPayloadTooLarge) {
			_ = writeBytes(wireErrMaxPayload)
			return false
		}
		if werr := writeBytes(wireErrUnknownOp); werr != nil {
			return false
		}
		return !closeOnErr
	}

	if !sess.stalled {
		sess.stalled = true
		if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
			return false
		}
	}

	switch cmd.kind {
	case cmdConnect:
		if cerr := s.handleConnect(sess, cmd.connectJSON); cerr != nil {
			sess.recordCommand("UNKNOWN")
			return writeBytes(wireErrUnknownOp) == nil
		}
		sess.recordCommand("CONNECT")
		if sess.verbose {
			return writeBytes(wireOK) == nil
		}
		return true

	case cmdPing:
		sess.recordCommand("PING")
		return writeBytes(wirePong) == nil

	case cmdPong:
		sess.recordCommand("PONG")
		return true

	case cmdSub:
		sess.recordCommand("SUB")
		resp := s.handleSub(sess, cmd)
		return writeBytes(resp) == nil

	case cmdUnsub:
		sess.recordCommand("UNSUB")
		s.handleUnsub(sess, cmd)
		if sess.verbose {
			return writeBytes(wireOK) == nil
		}
		return true

	case cmdPub, cmdHPub:
		payload, pn, perr := readBoundedPayload(br, cmd.headerBytes, cmd.totalBytes)
		sess.probe.BytesRead += pn
		if perr != nil {
			clear(payload)
			if errors.Is(perr, ErrPayloadTooLarge) {
				_ = writeBytes(wireErrMaxPayload)
			} else if errors.Is(perr, ErrInvalidCommand) {
				_ = writeBytes(wireErrUnknownOp)
			}
			return false
		}
		if cmd.kind == cmdHPub {
			sess.recordCommand("HPUB")
		} else {
			sess.recordCommand("PUB")
		}
		s.handlePublish(sess, cmd.subject, cmd.headerBytes, payload)
		if sess.verbose {
			return writeBytes(wireOK) == nil
		}
		return true

	default:
		sess.recordCommand("UNKNOWN")
		return writeBytes(wireErrUnknownOp) == nil
	}
}

type connectPayloadRaw struct {
	Verbose   *bool           `json:"verbose"`
	Pedantic  *bool           `json:"pedantic"`
	Lang      string          `json:"lang"`
	Version   string          `json:"version"`
	Name      string          `json:"name"`
	User      json.RawMessage `json:"user"`
	Pass      json.RawMessage `json:"pass"`
	AuthToken json.RawMessage `json:"auth_token"`
	JWT       json.RawMessage `json:"jwt"`
	NKey      json.RawMessage `json:"nkey"`
	Sig       json.RawMessage `json:"sig"`
}

// handleConnect parses CONNECT JSON, updates sanitized client metadata,
// scans user/pass/auth_token/jwt inside a <=4KiB bounded buffer for
// cross-channel HoneyTokens and ForgedToken, counts AuthPayloadLen, and
// immediately zeroes all credential buffers via defer clear().
func (s *Server) handleConnect(sess *natsSession, rawJSON []byte) error {
	defer clear(rawJSON)

	var cp connectPayloadRaw
	if err := json.Unmarshal(rawJSON, &cp); err != nil {
		return ErrInvalidCommand
	}
	defer clear(cp.User)
	defer clear(cp.Pass)
	defer clear(cp.AuthToken)
	defer clear(cp.JWT)
	defer clear(cp.NKey)
	defer clear(cp.Sig)

	userBuf, _, uerr := decodeJSONStringBytes(cp.User)
	defer clear(userBuf)
	if uerr != nil {
		return ErrInvalidCommand
	}
	passBuf, _, perr := decodeJSONStringBytes(cp.Pass)
	defer clear(passBuf)
	if perr != nil {
		return ErrInvalidCommand
	}
	authTokBuf, _, aerr := decodeJSONStringBytes(cp.AuthToken)
	defer clear(authTokBuf)
	if aerr != nil {
		return ErrInvalidCommand
	}
	jwtBuf, _, jerr := decodeJSONStringBytes(cp.JWT)
	defer clear(jwtBuf)
	if jerr != nil {
		return ErrInvalidCommand
	}
	nkeyBuf, _, nerr := decodeJSONStringBytes(cp.NKey)
	defer clear(nkeyBuf)
	if nerr != nil {
		return ErrInvalidCommand
	}
	sigBuf, _, serr := decodeJSONStringBytes(cp.Sig)
	defer clear(sigBuf)
	if serr != nil {
		return ErrInvalidCommand
	}

	// Verbose defaults to true when omitted per NATS protocol specification.
	if cp.Verbose != nil {
		sess.verbose = *cp.Verbose
	} else {
		sess.verbose = true
	}
	if cp.Pedantic != nil {
		sess.pedantic = *cp.Pedantic
	}

	if name := sanitizeField(cp.Name, maxIdentBytes); name != "" {
		sess.probe.ClientName = name
	}
	langClean := sanitizeField(cp.Lang, maxIdentBytes)
	verClean := sanitizeField(cp.Version, maxIdentBytes)
	if langClean != "" && verClean != "" {
		sess.probe.ClientLang = sanitizeField(langClean+"/"+verClean, maxIdentBytes)
	} else if langClean != "" {
		sess.probe.ClientLang = langClean
	} else if verClean != "" {
		sess.probe.ClientLang = verClean
	}

	if len(userBuf) > 0 {
		if u := sanitizeField(string(userBuf), maxUsernameBytes); u != "" {
			sess.probe.Username = u
		}
	}

	authLen := len(userBuf) + len(passBuf) + len(authTokBuf) + len(jwtBuf) + len(nkeyBuf) + len(sigBuf)
	if authLen > 0 {
		sess.probe.AuthAttempted = true
		sess.probe.AuthPayloadLen += authLen
	}

	// Scan pass, auth_token, jwt, and user in a <=4KiB bounded scratch buffer
	// that is unconditionally zeroed on exit.
	var scratch []byte
	budget := maxTokenScanBytes
	for _, field := range [][]byte{passBuf, authTokBuf, jwtBuf, userBuf} {
		if len(field) == 0 || budget <= 0 || sess.probe.TokenRedeemed {
			continue
		}
		n := min(len(field), budget)
		budget -= n
		if cap(scratch) < n {
			clear(scratch)
			scratch = make([]byte, n)
		} else {
			scratch = scratch[:n]
		}
		copy(scratch, field[:n])
		s.scanBytesForTokens(sess, scratch)
		clear(scratch)
	}
	clear(scratch)

	sess.refreshRedeemedWorker(s.brand.worldPrefix)
	return nil
}

func (s *Server) handleSub(sess *natsSession, cmd parsedCommand) []byte {
	sess.recordSubscription(cmd.subject)

	sub := activeSub{
		subject: cmd.subject,
		queue:   cmd.queue,
		sid:     cmd.sid,
	}
	if _, exists := sess.activeSubs[cmd.sid]; exists || len(sess.activeSubs) < maxActiveSubs {
		sess.activeSubs[cmd.sid] = sub
	}

	var out []byte
	if sess.verbose {
		out = append(out, wireOK...)
	}

	delivered := 0
	for idx, synthSubj := range s.brand.subjects {
		if !MatchSubject(cmd.subject, synthSubj) {
			continue
		}
		payload := s.synthesizeSubjectPayload(sess, idx)
		out = append(out, encodeMSG(synthSubj, cmd.sid, payload)...)
		delivered++
	}

	if cur, exists := sess.activeSubs[cmd.sid]; exists {
		cur.delivered += delivered
		sess.activeSubs[cmd.sid] = cur
	}
	return out
}

func (s *Server) handleUnsub(sess *natsSession, cmd parsedCommand) {
	if !cmd.hasMaxMsgs || cmd.maxMsgs <= 0 {
		delete(sess.activeSubs, cmd.sid)
		return
	}
	if cur, exists := sess.activeSubs[cmd.sid]; exists {
		if cur.delivered >= cmd.maxMsgs {
			delete(sess.activeSubs, cmd.sid)
			return
		}
		cur.maxMsgs = cmd.maxMsgs
		sess.activeSubs[cmd.sid] = cur
	}
}

// handlePublish records WriteAttempted and the sanitized subject, scans up to
// 4 KiB of the payload for cross-channel HoneyTokens / ForgedToken, and
// immediately zeroes and discards payload via defer clear().
// Strictly defensive: ZERO persistence, ZERO cross-connection or same-connection fan-out.
func (s *Server) handlePublish(sess *natsSession, subject string, _ int, payload []byte) {
	defer clear(payload)

	sess.probe.WriteAttempted = true
	sess.recordPublishedSubject(subject)

	if len(payload) > 0 && !sess.probe.TokenRedeemed {
		n := min(len(payload), maxTokenScanBytes)
		scratch := make([]byte, n)
		defer clear(scratch)
		copy(scratch, payload[:n])
		s.scanBytesForTokens(sess, scratch)
	}
}

// --- 5 World-Branded Synthetic NATS/JetStream Subject Payloads ---

type syntheticOrderSettlementMsg struct {
	EventID          string `json:"event_id"`
	Subject          string `json:"subject"`
	Cluster          string `json:"cluster"`
	Org              string `json:"org"`
	Service          string `json:"service"`
	Region           string `json:"region"`
	Tier             string `json:"tier"`
	Account          string `json:"account"`
	Role             string `json:"role"`
	Scope            string `json:"scope"`
	SettlementBatch  string `json:"settlement_batch"`
	Currency         string `json:"currency"`
	Status           string `json:"status"`
	APIKey           string `json:"api_key"`
	ServiceToken     string `json:"service_token"`
	JWTToken         string `json:"jwt_token"`
	ExchangeEndpoint string `json:"exchange_endpoint"`
}

type syntheticAuthSessionMsg struct {
	EventID          string `json:"event_id"`
	Subject          string `json:"subject"`
	Cluster          string `json:"cluster"`
	Org              string `json:"org"`
	Service          string `json:"service"`
	Region           string `json:"region"`
	Tier             string `json:"tier"`
	Account          string `json:"account"`
	Role             string `json:"role"`
	Scope            string `json:"scope"`
	Issuer           string `json:"issuer"`
	SessionState     string `json:"session_state"`
	APIKey           string `json:"api_key"`
	ServiceToken     string `json:"service_token"`
	JWTToken         string `json:"jwt_token"`
	ExchangeEndpoint string `json:"exchange_endpoint"`
}

type syntheticKVSecretsMsg struct {
	EventID          string `json:"event_id"`
	Subject          string `json:"subject"`
	Cluster          string `json:"cluster"`
	Bucket           string `json:"bucket"`
	Revision         int    `json:"revision"`
	Org              string `json:"org"`
	Region           string `json:"region"`
	Tier             string `json:"tier"`
	Account          string `json:"account"`
	Role             string `json:"role"`
	Scope            string `json:"scope"`
	VaultEndpoint    string `json:"vault_endpoint"`
	APIKey           string `json:"api_key"`
	ServiceToken     string `json:"service_token"`
	JWTToken         string `json:"jwt_token"`
	ExchangeEndpoint string `json:"exchange_endpoint"`
}

type syntheticJSStreamInfoMsg struct {
	Type             string   `json:"type"`
	Subject          string   `json:"subject"`
	Stream           string   `json:"stream"`
	Cluster          string   `json:"cluster"`
	Subjects         []string `json:"subjects"`
	Org              string   `json:"org"`
	Region           string   `json:"region"`
	Tier             string   `json:"tier"`
	Account          string   `json:"account"`
	Role             string   `json:"role"`
	Scope            string   `json:"scope"`
	Messages         uint64   `json:"messages"`
	Bytes            uint64   `json:"bytes"`
	FirstSeq         uint64   `json:"first_seq"`
	LastSeq          uint64   `json:"last_seq"`
	Created          string   `json:"created"`
	APIKey           string   `json:"api_key"`
	ServiceToken     string   `json:"service_token"`
	JWTToken         string   `json:"jwt_token"`
	ExchangeEndpoint string   `json:"exchange_endpoint"`
}

type syntheticAgentTaskMsg struct {
	EventID          string `json:"event_id"`
	Subject          string `json:"subject"`
	Cluster          string `json:"cluster"`
	Org              string `json:"org"`
	Service          string `json:"service"`
	Region           string `json:"region"`
	Tier             string `json:"tier"`
	Account          string `json:"account"`
	Role             string `json:"role"`
	Scope            string `json:"scope"`
	TaskID           string `json:"task_id"`
	Pipeline         string `json:"pipeline"`
	Status           string `json:"status"`
	APIKey           string `json:"api_key"`
	ServiceToken     string `json:"service_token"`
	JWTToken         string `json:"jwt_token"`
	ExchangeEndpoint string `json:"exchange_endpoint"`
}

func (s *Server) sessionTokenCarriers(sess *natsSession) (apiKey, serviceToken, jwtToken string) {
	rawAPIKey := s.mintSessionToken(sess, "nats:api_key")
	rawSvcTok := s.mintSessionToken(sess, "nats:service_token")
	rawJWTTok := s.mintSessionToken(sess, "nats:jwt_token")

	jwtKey := s.cfg.SigningKey
	if isZeroKey(jwtKey) {
		for attempt := 0; attempt < 32; attempt++ {
			tag := "nats-jwt-fallback-key"
			if attempt > 0 {
				tag += "|" + strconv.Itoa(attempt)
			}
			candKey := s.deriveHash(tag)
			candJWT := scene.FormatJWT(rawJWTTok, s.brand.svcAccount, s.brand.domain, sess.depth, candKey)
			if !containsOpSecBannedWord(candJWT) {
				jwtKey = candKey
				jwtToken = candJWT
				break
			}
		}
		if jwtToken == "" {
			jwtKey = s.deriveHash("nats-jwt-fallback-key")
			jwtToken = scene.FormatJWT(rawJWTTok, s.brand.svcAccount, s.brand.domain, sess.depth, jwtKey)
		}
	} else {
		jwtToken = scene.FormatJWT(rawJWTTok, s.brand.svcAccount, s.brand.domain, sess.depth, jwtKey)
	}

	apiKey = scene.FormatToken(
		scene.TokenFormatAPIKey,
		rawAPIKey,
		s.brand.cookieName,
		s.brand.svcAccount,
		s.brand.domain,
		sess.depth,
		jwtKey,
	)
	serviceToken = rawSvcTok
	return apiKey, serviceToken, jwtToken
}

func (s *Server) synthesizeSubjectPayload(sess *natsSession, idx int) []byte {
	apiKey, svcTok, jwtTok := s.sessionTokenCarriers(sess)
	exchange := "https://" + s.brand.domain + "/api/v1/auth/exchange"

	var raw []byte
	switch idx {
	case 0:
		raw, _ = json.Marshal(syntheticOrderSettlementMsg{
			EventID:          "evt-" + s.brand.slug + "-ord-0001",
			Subject:          s.brand.subjects[0],
			Cluster:          s.brand.serverName,
			Org:              s.brand.org,
			Service:          s.brand.service0,
			Region:           s.brand.region,
			Tier:             s.brand.tier,
			Account:          s.brand.svcAccount,
			Role:             s.brand.svcRole,
			Scope:            s.brand.svcScope,
			SettlementBatch:  "batch-" + s.brand.slug + "-20260115",
			Currency:         "USD",
			Status:           "settled",
			APIKey:           apiKey,
			ServiceToken:     svcTok,
			JWTToken:         jwtTok,
			ExchangeEndpoint: exchange,
		})
	case 1:
		raw, _ = json.Marshal(syntheticAuthSessionMsg{
			EventID:          "evt-" + s.brand.slug + "-auth-0002",
			Subject:          s.brand.subjects[1],
			Cluster:          s.brand.serverName,
			Org:              s.brand.org,
			Service:          s.brand.service0,
			Region:           s.brand.region,
			Tier:             s.brand.tier,
			Account:          s.brand.svcAccount,
			Role:             s.brand.svcRole,
			Scope:            s.brand.svcScope,
			Issuer:           "https://" + s.brand.domain,
			SessionState:     "active",
			APIKey:           apiKey,
			ServiceToken:     svcTok,
			JWTToken:         jwtTok,
			ExchangeEndpoint: exchange,
		})
	case 2:
		raw, _ = json.Marshal(syntheticKVSecretsMsg{
			EventID:          "evt-" + s.brand.slug + "-kv-0003",
			Subject:          s.brand.subjects[2],
			Cluster:          s.brand.serverName,
			Bucket:           s.brand.jsSlug + "_secrets_prod",
			Revision:         14,
			Org:              s.brand.org,
			Region:           s.brand.region,
			Tier:             s.brand.tier,
			Account:          s.brand.svcAccount,
			Role:             s.brand.svcRole,
			Scope:            s.brand.svcScope,
			VaultEndpoint:    "https://vault." + s.brand.domain + "/v1/secret/data/prod",
			APIKey:           apiKey,
			ServiceToken:     svcTok,
			JWTToken:         jwtTok,
			ExchangeEndpoint: exchange,
		})
	case 3:
		raw, _ = json.Marshal(syntheticJSStreamInfoMsg{
			Type:    "io.nats.jetstream.api.v1.stream_info_response",
			Subject: s.brand.subjects[3],
			Stream:  s.brand.jsSlug + "_audit",
			Cluster: s.brand.serverName,
			Subjects: []string{
				"orders." + s.brand.slug + ".>",
				"auth." + s.brand.slug + ".>",
				"kv." + s.brand.slug + ".>",
				"agent." + s.brand.slug + ".>",
			},
			Org:              s.brand.org,
			Region:           s.brand.region,
			Tier:             s.brand.tier,
			Account:          s.brand.auditAcct,
			Role:             s.brand.auditRole,
			Scope:            s.brand.auditScope,
			Messages:         128,
			Bytes:            49152,
			FirstSeq:         1,
			LastSeq:          128,
			Created:          "2026-01-15T00:00:00Z",
			APIKey:           apiKey,
			ServiceToken:     svcTok,
			JWTToken:         jwtTok,
			ExchangeEndpoint: exchange,
		})
	default:
		raw, _ = json.Marshal(syntheticAgentTaskMsg{
			EventID:          "evt-" + s.brand.slug + "-agt-0005",
			Subject:          s.brand.subjects[4],
			Cluster:          s.brand.serverName,
			Org:              s.brand.org,
			Service:          s.brand.service1,
			Region:           s.brand.region,
			Tier:             s.brand.tier,
			Account:          s.brand.svcAccount,
			Role:             s.brand.svcRole,
			Scope:            s.brand.svcScope,
			TaskID:           "tsk-" + s.brand.slug + "-0042",
			Pipeline:         s.brand.slug + "-mcp-dispatch",
			Status:           "queued",
			APIKey:           apiKey,
			ServiceToken:     svcTok,
			JWTToken:         jwtTok,
			ExchangeEndpoint: exchange,
		})
	}
	return raw
}

// --- Cross-Channel HoneyToken Scanning & Idempotent Minting ---

func (s *Server) scanBytesForTokens(sess *natsSession, raw []byte) {
	if len(raw) == 0 || sess.probe.TokenRedeemed {
		return
	}
	if len(raw) > maxTokenScanBytes {
		raw = raw[:maxTokenScanBytes]
	}
	s.scanTextForTokens(sess, string(raw))
}

func (s *Server) scanTextForTokens(sess *natsSession, raw string) {
	if raw == "" || sess.probe.TokenRedeemed {
		return
	}
	cands := extractTokenCandidates(s.brand.worldPrefix, raw)
	var forged bool
	for _, cand := range cands {
		valid, looksForged := s.verifyTokenCandidate(cand, sess)
		if valid {
			return
		}
		if looksForged {
			forged = true
		}
	}
	if forged && !sess.probe.TokenRedeemed {
		sess.probe.ForgedToken = true
	}
}

func (s *Server) verifyTokenCandidate(candidate string, sess *natsSession) (valid, looksForged bool) {
	cand := strings.TrimSpace(stripNUL(candidate))
	if cand == "" || len(cand) > maxTokenScanBytes {
		return false, false
	}
	if len(cand) > 7 && strings.EqualFold(cand[:7], "bearer ") {
		cand = strings.TrimSpace(cand[7:])
	}
	if cand == "" {
		return false, false
	}

	probe := sess.probe
	recordValid := func(claims scene.TokenClaims, format string, lag int) {
		probe.TokenRedeemed = true
		probe.ForgedToken = false
		probe.TokenFormat = format
		probe.TokenEpochLag = lag
		probe.RedeemedClaims = claims
		probe.RedeemedChannel = channelLabel(claims.Channel)
		probe.RedeemedWorker = "nats-client/" + sess.clientTag(s.brand.worldPrefix)
		sess.campaignID = claims.CampaignID
		sess.depth = int(claims.Depth)
	}

	if s.cfg.VerifyToken != nil {
		if claims, format, lag, ok := s.cfg.VerifyToken(cand); ok {
			recordValid(claims, format, lag)
			return true, false
		}
		return false, looksLikeTokenCandidate(s.brand.worldPrefix, cand)
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) {
		prefix := s.cfg.World.TokenPrefix()
		if claims, format, ok := scene.VerifyAnyToken(prefix, s.cfg.SigningKey, cand); ok {
			recordValid(claims, format, 0)
			return true, false
		}
		return false, looksLikeTokenCandidate(prefix, cand)
	}

	return false, looksLikeTokenCandidate(s.brand.worldPrefix, cand)
}

func (s *Server) mintSessionToken(sess *natsSession, slot string) string {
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
			if sess.probe.TokenIssued == "" {
				if tokID != "" {
					sess.probe.TokenIssued = tokID
				} else {
					sess.probe.TokenIssued = rawTok
				}
			}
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
			if sess.probe.TokenIssued == "" {
				if tokID != "" {
					sess.probe.TokenIssued = tokID
				} else {
					sess.probe.TokenIssued = rawTok
				}
			}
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

	placeholder := s.derivePlaceholderToken(sess.ip, sess.campaignID, slot)
	sess.minted[slot] = mintedEntry{rawToken: placeholder}
	return placeholder
}

func (s *Server) deriveHash(tag string) [32]byte {
	h := sha256.New()
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], s.brand.seed)
	h.Write(seedBuf[:])
	h.Write([]byte("|"))
	h.Write([]byte(s.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(tag))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *Server) derivePlaceholderToken(ip, campaignID, slot string) string {
	for attempt := 0; attempt < 16; attempt++ {
		tag := "nats-placeholder|" + ip + "|" + campaignID + "|" + slot
		if attempt > 0 {
			tag += "|" + strconv.Itoa(attempt)
		}
		sum := s.deriveHash(tag)
		body := base64.RawURLEncoding.EncodeToString(sum[:24])
		if !containsOpSecBannedWord(body) {
			return s.brand.tokenPrefix + "_" + body
		}
	}
	sum := s.deriveHash("nats-placeholder|" + ip + "|" + campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + hex.EncodeToString(sum[:16])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("nats-cid|" + ip)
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

// --- Sanitization & Token Detection Helpers ---

func containsOpSecBannedWord(s string) bool {
	lower := strings.ToLower(s)
	for _, w := range opsecBannedLower {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func channelLabel(ch uint8) string {
	if name := scene.ChannelName(ch); name != "unknown" {
		return name
	}
	if ch == DefaultTokenChannel {
		return "nats"
	}
	return "unknown"
}

func isCleanClientTag(worldPrefix, raw string) bool {
	if raw == "" || looksLikeTokenCandidate(worldPrefix, raw) {
		return false
	}
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || isTokenSplitByte(raw[i]) {
			if i > start && looksLikeTokenCandidate(worldPrefix, raw[start:i]) {
				return false
			}
			start = i + 1
		}
	}
	return true
}

func extractTokenCandidates(prefix, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	out := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	add := func(c string) {
		c = strings.TrimSpace(c)
		if c == "" || len(c) > maxTokenScanBytes || len(out) >= maxTokenCandidates {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	if len(trimmed) <= maxTokenScanBytes {
		add(trimmed)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "bearer ") {
			add(trimmed[7:])
		}
	}

	start := 0
	for i := 0; i <= len(trimmed) && len(out) < maxTokenCandidates; i++ {
		if i == len(trimmed) || isTokenSplitByte(trimmed[i]) {
			if i > start {
				seg := trimmed[start:i]
				if looksLikeTokenCandidate(prefix, seg) {
					add(seg)
				}
			}
			start = i + 1
		}
	}
	return out
}

func isTokenSplitByte(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '\'', '{', '}', '[', ']', '(', ')', '<', '>', ',', ';', ':', '=', '/', '\\', '@', '?', '&', '#', 0:
		return true
	default:
		return false
	}
}

func looksLikeTokenCandidate(prefix, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxTokenScanBytes {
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

func sanitizeField(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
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

func remoteAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return sanitizeField(addr.String(), maxRecordedFieldBytes)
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
	return sanitizeField(host, 64)
}

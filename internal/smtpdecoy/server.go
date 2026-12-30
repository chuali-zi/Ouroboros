package smtpdecoy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxRecordedCommands     = 32
	maxRecordedRcptTo       = 16
	maxRecordedVrfyQueries  = 16
	maxRecordedIssuedTokens = 16
	maxCachedMintSlots      = 32
	maxFieldLen             = 128
	maxVerbLen              = 32
)

// MintRequest carries session context to the HoneyToken minting callback when
// a client probes VRFY or EXPN for internal mail accounts or lists.
type MintRequest struct {
	IP, CampaignID, Slot string
	Depth                int
	Channel              uint8
}

// IssuedToken records a HoneyToken minted during an SMTP decoy session.
type IssuedToken struct {
	TokenID, Slot string
	Channel       uint8
	Depth         int
}

// Probe summarizes one completed SMTP decoy connection for telemetry and
// cross-protocol campaign correlation.
type Probe struct {
	IP, HeloHost, AuthMechanism, AuthUser string
	AuthAttempted, TokenValid             bool
	TokenFormat                           string
	TokenEpochLag                         int
	TokenClaims                           scene.TokenClaims
	ForgedToken                           bool
	Commands                              []string // cap 32, uppercase
	CommandCount                          int
	MailFrom                              string
	RcptTo, VrfyQueries                   []string // cap 16 each
	DataReceived                          bool
	DataBytes                             int
	MessageID                             string
	IssuedTokens                          []IssuedToken // cap 16
	BytesRead, BytesWritten               int
	StallMS                               int64
}

// Config controls the pure-Go RFC 5321/4954 SMTP decoy listener.
type Config struct {
	World           *scene.World
	MailHost        string
	MaxConns        int
	MaxCommands     int
	IdleTimeout     time.Duration
	ConnMaxDuration time.Duration
	DelayMin        time.Duration
	DelayMax        time.Duration
	TokenChannel    uint8
	SigningKey      [32]byte
	VerifyToken     func(raw string) (scene.TokenClaims, string, int, bool)
	MintToken       func(req MintRequest) (rawToken, tokenID string, ok bool)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe default settings for the SMTP decoy listener.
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
	domain      string
	tokenPrefix string
	worldPrefix string // non-empty only when World != nil
	seed        uint32
	accounts    []scene.LureAccount
}

// Server accepts raw TCP connections, speaks RFC 5321/4954 SMTP/ESMTP, verifies
// presented HoneyTokens on AUTH PLAIN/LOGIN, mints idempotent per-slot
// HoneyTokens on VRFY/EXPN, receives DATA strictly in a bounded 32 KiB zero-disk
// zero-relay blackhole, and reports session telemetry via OnProbe.
type Server struct {
	cfg         Config
	mailHost    string
	brand       brandProfile
	connSeq     atomic.Uint64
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

	brand := buildBrandProfile(cfg.World)
	mailHost := sanitizeHostname(cfg.MailHost)
	if mailHost == "" {
		if cfg.World != nil && brand.domain != "" {
			mailHost = "mail." + brand.domain
		} else {
			mailHost = DefaultMailHost
		}
	}
	cfg.MailHost = mailHost

	return &Server{
		cfg:      cfg,
		mailHost: mailHost,
		brand:    brand,
	}
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "mail",
		domain:      "internal.local",
		tokenPrefix: "tok",
		seed:        0x534d5450, // "SMTP"
		accounts: []scene.LureAccount{
			{Username: "svc-relay", Role: "Mail Relay Service", Scope: "smtp:relay"},
			{Username: "postmaster", Role: "Mail Operations", Scope: "smtp:ops"},
		},
	}

	if w != nil {
		if slug := w.BrandSlug(); slug != "" {
			bp.slug = slug
		}
		if dom := w.Domain(); dom != "" {
			bp.domain = dom
		}
		if pfx := w.TokenPrefix(); pfx != "" {
			bp.tokenPrefix = pfx
			bp.worldPrefix = pfx
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		if accs := w.LureAccounts(); len(accs) > 0 {
			bp.accounts = accs
		}
	}

	return bp
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("smtpdecoy: nil listener")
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

type connSession struct {
	srv           *Server
	connSeq       uint64
	remoteIP      string
	startedAt     time.Time
	heloHost      string
	greeted       bool
	inMailTx      bool
	rcptCount     int
	authMechanism string
	authUser      string
	authAttempted bool
	tokenValid    bool
	tokenFormat   string
	tokenEpochLag int
	tokenClaims   scene.TokenClaims
	forgedToken   bool
	campaignID    string
	depth         int
	commands      []string
	commandCount  int
	mailFrom      string
	rcptTo        []string
	rcptSeen      map[string]struct{}
	vrfyQueries   []string
	vrfySeen      map[string]struct{}
	dataReceived  bool
	dataBytes     int
	messageID     string
	issuedTokens  []IssuedToken
	mintedBySlot  map[string]string
	bytesRead     int
	bytesWritten  int
	stallMS       int64
}

func (sess *connSession) resetTransaction() {
	sess.inMailTx = false
	sess.rcptCount = 0
}

func (sess *connSession) buildProbe() Probe {
	return Probe{
		IP:            sess.remoteIP,
		HeloHost:      sess.heloHost,
		AuthMechanism: sess.authMechanism,
		AuthUser:      sess.authUser,
		AuthAttempted: sess.authAttempted,
		TokenValid:    sess.tokenValid,
		TokenFormat:   sess.tokenFormat,
		TokenEpochLag: sess.tokenEpochLag,
		TokenClaims:   sess.tokenClaims,
		ForgedToken:   sess.forgedToken,
		Commands:      sess.commands,
		CommandCount:  sess.commandCount,
		MailFrom:      sess.mailFrom,
		RcptTo:        sess.rcptTo,
		VrfyQueries:   sess.vrfyQueries,
		DataReceived:  sess.dataReceived,
		DataBytes:     sess.dataBytes,
		MessageID:     sess.messageID,
		IssuedTokens:  sess.issuedTokens,
		BytesRead:     sess.bytesRead,
		BytesWritten:  sess.bytesWritten,
		StallMS:       sess.stallMS,
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST so LIFO defer ordering guarantees OnProbe
	// finishes BEFORE the peer observes TCP EOF.
	defer func() { _ = conn.Close() }()

	now := time.Now()
	sess := &connSession{
		srv:       s,
		connSeq:   s.connSeq.Add(1),
		remoteIP:  remoteAddrIP(conn.RemoteAddr()),
		startedAt: now,
	}

	// Emit OnProbe BEFORE conn.Close() (LIFO defer order) so callers observing
	// EOF see the completed telemetry callback without races.
	defer func() {
		if s.cfg.OnProbe != nil && (sess.bytesRead > 0 || sess.commandCount > 0 || ctx.Err() == nil) {
			s.cfg.OnProbe(sess.buildProbe())
		}
	}()

	var cancelled atomic.Bool
	connDeadline := now.Add(s.cfg.ConnMaxDuration)
	armDeadline := func() bool {
		if cancelled.Load() || ctx.Err() != nil {
			return false
		}
		cur := time.Now()
		if !cur.Before(connDeadline) {
			return false
		}
		dl := cur.Add(s.cfg.IdleTimeout)
		if dl.After(connDeadline) {
			dl = connDeadline
		}
		_ = conn.SetDeadline(dl)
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

	writeReply := func(reply string) bool {
		if reply == "" {
			return true
		}
		if !armDeadline() {
			return false
		}
		wn, werr := conn.Write([]byte(reply))
		sess.bytesWritten += wn
		return werr == nil
	}

	readNextLine := func(br *bufio.Reader) (string, error) {
		if !armDeadline() {
			return "", context.Canceled
		}
		line, n, err := ReadLine(br)
		sess.bytesRead += n
		if err != nil {
			if !cancelled.Load() && ctx.Err() == nil {
				if errors.Is(err, ErrLineTooLong) {
					_ = writeReply("500 5.5.2 Error: line too long\r\n")
				} else if errors.Is(err, ErrProtocol) {
					_ = writeReply("500 5.5.2 Error: bad syntax\r\n")
				}
			}
			return "", err
		}
		return line, nil
	}

	// Send initial RFC 5321 ESMTP greeting banner.
	if !writeReply(fmt.Sprintf("220 %s ESMTP\r\n", s.mailHost)) {
		return
	}

	br := bufio.NewReaderSize(conn, 4096)

	for linesRead := 0; linesRead < s.cfg.MaxCommands; linesRead++ {
		line, err := readNextLine(br)
		if err != nil {
			return
		}

		verb, arg := ParseCommand(line)
		if verb == "" {
			if !writeReply("500 5.5.2 Error: bad syntax\r\n") {
				return
			}
			continue
		}

		cleanVerb := sanitizeCommandVerb(verb)
		sess.commandCount++
		if len(sess.commands) < maxRecordedCommands {
			sess.commands = append(sess.commands, cleanVerb)
		}

		var (
			reply        string
			closeAfter   bool
			sensitiveHit bool
		)

		switch cleanVerb {
		case "EHLO":
			reply = sess.cmdEhlo(arg)
		case "HELO":
			reply = sess.cmdHelo(arg)
		case "AUTH":
			var ok bool
			reply, sensitiveHit, ok = sess.cmdAuth(arg, br, writeReply, readNextLine)
			if !ok {
				return
			}
		case "MAIL":
			reply = sess.cmdMail(arg)
		case "RCPT":
			reply = sess.cmdRcpt(arg)
		case "DATA":
			var ok bool
			reply, closeAfter, sensitiveHit, ok = sess.cmdData(arg, br, armDeadline, writeReply)
			if !ok {
				return
			}
		case "VRFY":
			reply, sensitiveHit = sess.cmdVrfy(arg)
		case "EXPN":
			reply, sensitiveHit = sess.cmdExpn(arg)
		case "STARTTLS":
			reply = "454 4.7.0 TLS not available due to temporary reason\r\n"
		case "RSET":
			sess.resetTransaction()
			reply = "250 2.0.0 Ok\r\n"
		case "NOOP":
			reply = "250 2.0.0 Ok\r\n"
		case "HELP":
			reply = "214-2.0.0 Supported commands:\r\n214 2.0.0 EHLO HELO AUTH MAIL RCPT DATA VRFY EXPN RSET NOOP HELP QUIT\r\n"
		case "QUIT":
			reply = fmt.Sprintf("221 2.0.0 %s closing connection\r\n", s.mailHost)
			closeAfter = true
		default:
			reply = "502 5.5.2 Error: command not recognized\r\n"
		}

		if !closeAfter && s.cfg.DelayMax > 0 && !cancelled.Load() && ctx.Err() == nil {
			if !s.sleepTarpit(ctx, sess, connDeadline, sensitiveHit) {
				return
			}
		}

		if !writeReply(reply) {
			return
		}
		if closeAfter {
			return
		}
	}
}

func (s *Server) sleepTarpit(ctx context.Context, sess *connSession, connDeadline time.Time, sensitiveHit bool) bool {
	d := s.pickProgressiveDelay(sess.commandCount, sensitiveHit)
	if d <= 0 {
		return true
	}
	if rem := time.Until(connDeadline); rem <= 0 {
		return false
	} else if d > rem {
		d = rem
	}

	stallStart := time.Now()
	timer := time.NewTimer(d)
	select {
	case <-timer.C:
		sess.stallMS += time.Since(stallStart).Milliseconds()
		return ctx.Err() == nil
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		sess.stallMS += time.Since(stallStart).Milliseconds()
		return false
	}
}

func (s *Server) pickProgressiveDelay(cmdCount int, sensitiveHit bool) time.Duration {
	if s.cfg.DelayMax <= 0 {
		return 0
	}
	if s.cfg.DelayMax <= s.cfg.DelayMin {
		return s.cfg.DelayMin
	}
	span := int64(s.cfg.DelayMax - s.cfg.DelayMin)
	if span <= 0 {
		return s.cfg.DelayMin
	}

	step := cmdCount
	if step < 1 {
		step = 1
	}
	if sensitiveHit {
		step += 4
	}
	if step > 16 {
		step = 16
	}

	lo := int64(s.cfg.DelayMin) + (span*int64(step-1))/32
	hi := int64(s.cfg.DelayMin) + (span*int64(step))/16
	if hi > int64(s.cfg.DelayMax) {
		hi = int64(s.cfg.DelayMax)
	}
	if hi <= lo {
		return time.Duration(lo)
	}
	delta := hi - lo
	if delta == math.MaxInt64 {
		return time.Duration(lo + mrand.Int64N(delta))
	}
	// math/rand/v2 top-level functions are lock-free and goroutine-safe.
	return time.Duration(lo + mrand.Int64N(delta+1))
}

func (sess *connSession) cmdHelo(arg string) string {
	host := firstToken(arg)
	if host == "" {
		return "501 5.5.4 Syntax: HELO hostname\r\n"
	}
	sess.heloHost = sanitizeField(host, maxFieldLen)
	sess.greeted = true
	sess.resetTransaction()
	return fmt.Sprintf("250 %s\r\n", sess.srv.mailHost)
}

func (sess *connSession) cmdEhlo(arg string) string {
	host := firstToken(arg)
	if host == "" {
		return "501 5.5.4 Syntax: EHLO hostname\r\n"
	}
	sess.heloHost = sanitizeField(host, maxFieldLen)
	sess.greeted = true
	sess.resetTransaction()
	return fmt.Sprintf(
		"250-%s\r\n250-SIZE %d\r\n250-8BITMIME\r\n250-AUTH PLAIN LOGIN\r\n250-VRFY\r\n250 HELP\r\n",
		sess.srv.mailHost, MaxDataBytes,
	)
}

func (sess *connSession) cmdAuth(
	arg string,
	br *bufio.Reader,
	writeReply func(string) bool,
	readNextLine func(*bufio.Reader) (string, error),
) (reply string, sensitiveHit bool, ok bool) {
	if arg == "" {
		return "501 5.5.4 Syntax: AUTH mechanism [initial-response]\r\n", false, true
	}

	mech, initialResp := splitFirstSpace(arg)
	mech = strings.ToUpper(mech)

	switch mech {
	case "PLAIN":
		var payload string
		if initialResp != "" {
			if initialResp == "*" {
				return "501 5.7.0 Authentication canceled\r\n", false, true
			}
			payload = initialResp
		} else {
			if !writeReply("334 \r\n") {
				return "", false, false
			}
			line, err := readNextLine(br)
			if err != nil {
				return "", false, false
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "*" {
				return "501 5.7.0 Authentication canceled\r\n", false, true
			}
			payload = trimmed
		}

		sess.authMechanism = "PLAIN"
		sess.authAttempted = true
		if authzid, authcid, passwd, decoded := DecodeAuthPlain(payload); decoded {
			user := authcid
			if user == "" {
				user = authzid
			}
			sess.verifyAuthCredentials(user, passwd)
		} else if fallback := decodeBase64Loose(payload); fallback != "" {
			sess.verifyAuthCredentials("", fallback)
		}
		return "235 2.7.0 Authentication successful\r\n", true, true

	case "LOGIN":
		var user string
		if initialResp != "" && initialResp != "=" {
			if initialResp == "*" {
				return "501 5.7.0 Authentication canceled\r\n", false, true
			}
			user = decodeBase64Loose(initialResp)
		} else {
			// base64("Username:") == "VXNlcm5hbWU6"
			if !writeReply("334 VXNlcm5hbWU6\r\n") {
				return "", false, false
			}
			uLine, err := readNextLine(br)
			if err != nil {
				return "", false, false
			}
			if strings.TrimSpace(uLine) == "*" {
				return "501 5.7.0 Authentication canceled\r\n", false, true
			}
			user = decodeBase64Loose(uLine)
		}

		// base64("Password:") == "UGFzc3dvcmQ6"
		if !writeReply("334 UGFzc3dvcmQ6\r\n") {
			return "", false, false
		}
		pLine, err := readNextLine(br)
		if err != nil {
			return "", false, false
		}
		if strings.TrimSpace(pLine) == "*" {
			return "501 5.7.0 Authentication canceled\r\n", false, true
		}
		passwd := decodeBase64Loose(pLine)

		sess.authMechanism = "LOGIN"
		sess.authAttempted = true
		sess.verifyAuthCredentials(user, passwd)
		return "235 2.7.0 Authentication successful\r\n", true, true

	default:
		return "504 5.5.4 Unrecognized authentication type\r\n", false, true
	}
}

func (sess *connSession) verifyAuthCredentials(user, passwd string) {
	if cleanUser := sanitizeField(user, maxFieldLen); cleanUser != "" {
		sess.authUser = cleanUser
	}

	// Password takes priority over username (API-key-as-username fallback).
	if passwd != "" && sess.tryVerifyToken(passwd) {
		return
	}
	if user != "" && user != passwd && sess.tryVerifyToken(user) {
		return
	}

	if !sess.tokenValid {
		pfx := sess.srv.brand.worldPrefix
		if looksLikeTokenCandidate(pfx, passwd) || looksLikeTokenCandidate(pfx, user) {
			sess.forgedToken = true
		}
	}
}

func (sess *connSession) tryVerifyToken(candidate string) bool {
	var (
		claims scene.TokenClaims
		format string
		lag    int
		valid  bool
	)

	if sess.srv.cfg.VerifyToken != nil {
		claims, format, lag, valid = sess.srv.cfg.VerifyToken(candidate)
	} else if sess.srv.cfg.SigningKey != ([32]byte{}) {
		cl, fmtName, ok := scene.VerifyAnyToken(sess.srv.brand.tokenPrefix, sess.srv.cfg.SigningKey, candidate)
		if ok {
			claims = cl
			format = fmtName
			lag = 0
			valid = true
		}
	}

	if !valid {
		return false
	}

	sess.tokenValid = true
	sess.tokenFormat = format
	sess.tokenEpochLag = lag
	sess.tokenClaims = claims
	sess.forgedToken = false
	sess.campaignID = claims.CampaignID
	sess.depth = int(claims.Depth)
	return true
}

func (sess *connSession) cmdMail(arg string) string {
	if sess.inMailTx {
		return "503 5.5.1 Error: nested MAIL command\r\n"
	}
	ep, err := parseEnvelopePath(arg, "FROM", true)
	if err != nil {
		return "501 5.5.4 Syntax: MAIL FROM:<address>\r\n"
	}
	if ep.hasSize && ep.size > MaxDataBytes {
		return "552 5.3.4 Message size exceeds fixed maximum message size\r\n"
	}

	cleanAddr := sanitizeField(ep.addr, maxFieldLen)
	if cleanAddr == "" && ep.isNull {
		cleanAddr = "<>"
	}
	sess.mailFrom = cleanAddr
	sess.inMailTx = true
	sess.rcptCount = 0
	return "250 2.1.0 Ok\r\n"
}

func (sess *connSession) cmdRcpt(arg string) string {
	if !sess.inMailTx {
		return "503 5.5.1 Error: need MAIL command\r\n"
	}
	ep, err := parseEnvelopePath(arg, "TO", false)
	if err != nil {
		return "501 5.5.4 Syntax: RCPT TO:<address>\r\n"
	}

	cleanAddr := sanitizeField(ep.addr, maxFieldLen)
	if cleanAddr == "" {
		return "501 5.5.4 Syntax: RCPT TO:<address>\r\n"
	}
	sess.recordRcptTo(cleanAddr)
	sess.rcptCount++
	return "250 2.1.5 Ok\r\n"
}

func (sess *connSession) cmdData(
	arg string,
	br *bufio.Reader,
	armDeadline func() bool,
	writeReply func(string) bool,
) (reply string, closeAfter bool, sensitiveHit bool, ok bool) {
	if arg != "" {
		return "501 5.5.4 Syntax: DATA\r\n", false, false, true
	}
	if !sess.inMailTx {
		return "503 5.5.1 Error: need MAIL command\r\n", false, false, true
	}
	if sess.rcptCount == 0 {
		return "503 5.5.1 Error: need RCPT command\r\n", false, false, true
	}

	if !writeReply("354 End data with <CR><LF>.<CR><LF>\r\n") {
		return "", false, false, false
	}
	if !armDeadline() {
		return "", false, false, false
	}

	// Strictly in-memory zero-storage blackhole: never relays, never writes disk.
	dataBytes, wireBytes, err := readDataBlackhole(br, MaxDataBytes)
	sess.bytesRead += wireBytes
	if err != nil {
		sess.resetTransaction()
		if errors.Is(err, ErrDataTooLarge) {
			return "552 5.3.4 Message size exceeds fixed maximum message size\r\n", true, false, true
		}
		return "", false, false, false
	}

	sess.dataReceived = true
	sess.dataBytes += dataBytes
	msgID := sess.deriveMessageID(dataBytes)
	sess.messageID = msgID
	sess.resetTransaction()

	return fmt.Sprintf("250 2.0.0 Ok: queued as %s\r\n", msgID), false, true, true
}

func (sess *connSession) cmdVrfy(arg string) (string, bool) {
	raw := strings.TrimSpace(stripAngleBrackets(arg))
	query := sanitizeField(raw, maxFieldLen)
	if query == "" {
		return "501 5.5.4 Syntax: VRFY address\r\n", false
	}
	sess.recordVrfyQuery(query)

	local := sanitizeMailLocal(query)
	if local == "" {
		local = sess.srv.brand.accounts[0].Username
	}
	slot := "vrfy:" + strings.ToLower(local)
	tok := sess.getOrMintToken(slot)
	displayName := sess.lookupDisplayName(local)

	return fmt.Sprintf("250 2.1.5 %s <%s@%s> [relay-key=%s]\r\n", displayName, local, sess.srv.brand.domain, tok), true
}

func (sess *connSession) cmdExpn(arg string) (string, bool) {
	raw := strings.TrimSpace(stripAngleBrackets(arg))
	query := sanitizeField(raw, maxFieldLen)
	if query == "" {
		return "501 5.5.4 Syntax: EXPN mailing-list\r\n", false
	}
	sess.recordVrfyQuery(query)

	local := sanitizeMailLocal(query)
	if local == "" {
		local = "ops"
	}
	slot := "expn:" + strings.ToLower(local)
	tok := sess.getOrMintToken(slot)

	bp := sess.srv.brand
	type member struct {
		name string
		user string
	}
	members := make([]member, 0, 4)
	for i := 0; i < len(bp.accounts) && len(members) < 4; i++ {
		acc := bp.accounts[i]
		name := sanitizeDisplayLabel(acc.Role)
		if name == "" {
			name = "Internal Operations"
		}
		members = append(members, member{name: name, user: acc.Username})
	}
	if len(members) == 1 {
		members = append(members, member{name: "Mail Operations", user: "postmaster"})
	}

	var b strings.Builder
	for i, m := range members {
		if i < len(members)-1 {
			fmt.Fprintf(&b, "250-2.1.5 %s <%s@%s>\r\n", m.name, m.user, bp.domain)
		} else {
			fmt.Fprintf(&b, "250 2.1.5 %s <%s@%s> [relay-key=%s]\r\n", m.name, m.user, bp.domain, tok)
		}
	}
	return b.String(), true
}

func (sess *connSession) lookupDisplayName(local string) string {
	for _, acc := range sess.srv.brand.accounts {
		if strings.EqualFold(acc.Username, local) {
			if name := sanitizeDisplayLabel(acc.Role); name != "" {
				return name
			}
		}
	}
	low := strings.ToLower(local)
	if low == "postmaster" || low == "abuse" || low == "mailer-daemon" {
		return "Mail Operations"
	}
	return "Internal Operations"
}

func (sess *connSession) recordRcptTo(addr string) {
	if sess.rcptSeen == nil {
		sess.rcptSeen = make(map[string]struct{}, 4)
	}
	key := strings.ToLower(addr)
	if _, exists := sess.rcptSeen[key]; exists {
		return
	}
	if len(sess.rcptTo) >= maxRecordedRcptTo {
		return
	}
	sess.rcptSeen[key] = struct{}{}
	sess.rcptTo = append(sess.rcptTo, addr)
}

func (sess *connSession) recordVrfyQuery(query string) {
	if sess.vrfySeen == nil {
		sess.vrfySeen = make(map[string]struct{}, 4)
	}
	key := strings.ToLower(query)
	if _, exists := sess.vrfySeen[key]; exists {
		return
	}
	if len(sess.vrfyQueries) >= maxRecordedVrfyQueries {
		return
	}
	sess.vrfySeen[key] = struct{}{}
	sess.vrfyQueries = append(sess.vrfyQueries, query)
}

// getOrMintToken returns a per-connection idempotent HoneyToken for slot,
// invoking MintToken (or static SigningKey fallback) at most once per unique
// slot on a connection.
func (sess *connSession) getOrMintToken(rawSlot string) string {
	slot := sanitizeField(rawSlot, maxFieldLen)
	if slot == "" {
		slot = "vrfy:default"
	}

	if sess.mintedBySlot != nil {
		if existing, ok := sess.mintedBySlot[slot]; ok {
			return existing
		}
	}

	ch := sess.srv.cfg.TokenChannel
	var (
		rawTok string
		tokID  string
		minted bool
	)

	if sess.srv.cfg.MintToken != nil {
		rawTok, tokID, minted = sess.srv.cfg.MintToken(MintRequest{
			IP:         sess.remoteIP,
			CampaignID: sess.campaignID,
			Slot:       slot,
			Depth:      sess.depth,
			Channel:    ch,
		})
	} else if sess.srv.cfg.SigningKey != ([32]byte{}) {
		rawTok, tokID, minted = sess.mintStaticFallback(slot, ch)
	}

	if minted && rawTok != "" {
		if len(sess.issuedTokens) < maxRecordedIssuedTokens {
			sess.issuedTokens = append(sess.issuedTokens, IssuedToken{
				TokenID: tokID,
				Slot:    slot,
				Channel: ch,
				Depth:   sess.depth,
			})
		}
	} else if rawTok == "" {
		rawTok = sess.deterministicPlaceholderToken(slot)
	}

	if sess.mintedBySlot == nil {
		sess.mintedBySlot = make(map[string]string, 4)
	}
	if len(sess.mintedBySlot) < maxCachedMintSlots {
		sess.mintedBySlot[slot] = rawTok
	}
	return rawTok
}

func (sess *connSession) mintStaticFallback(slot string, ch uint8) (string, string, bool) {
	cid := sess.campaignID
	if !isValidCampaignHex(cid) {
		h := sha256.New()
		var buf [12]byte
		binary.BigEndian.PutUint32(buf[0:4], sess.srv.brand.seed)
		binary.BigEndian.PutUint64(buf[4:12], sess.connSeq)
		h.Write(buf[:])
		h.Write([]byte(sess.remoteIP))
		sum := h.Sum(nil)
		cid = hex.EncodeToString(sum[:6])
	}

	seq := 10000 + sess.srv.fallbackSeq.Add(1)
	d := sess.depth
	if d < 0 {
		d = 0
	}
	if d > 65535 {
		d = 65535
	}

	if scene.ChannelName(ch) != "unknown" {
		rawTok, tokID, err := scene.EncodeToken(sess.srv.brand.tokenPrefix, sess.srv.cfg.SigningKey, ch, uint16(d), cid, seq)
		if err == nil {
			return rawTok, tokID, true
		}
	}

	// Graceful standalone degradation when ChannelSMTP=22 is not registered in
	// scene yet: emit a deterministic world-prefixed token and canonical ID.
	h := sha256.New()
	h.Write(sess.srv.cfg.SigningKey[:])
	h.Write([]byte("|"))
	h.Write([]byte(cid))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	var seqBuf [4]byte
	binary.BigEndian.PutUint32(seqBuf[:], seq)
	h.Write(seqBuf[:])
	sum := h.Sum(nil)
	encoded := base64.RawURLEncoding.EncodeToString(sum[:24])
	return sess.srv.brand.tokenPrefix + "_" + encoded, scene.FormatTokenID(cid, seq), true
}

func (sess *connSession) deterministicPlaceholderToken(slot string) string {
	h := sha256.New()
	var buf [12]byte
	binary.BigEndian.PutUint32(buf[0:4], sess.srv.brand.seed)
	binary.BigEndian.PutUint64(buf[4:12], sess.connSeq)
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(sess.srv.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	sum := h.Sum(nil)
	return sess.srv.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (sess *connSession) deriveMessageID(dataBytes int) string {
	h := sha256.New()
	var buf [20]byte
	binary.BigEndian.PutUint32(buf[0:4], sess.srv.brand.seed)
	binary.BigEndian.PutUint64(buf[4:12], sess.connSeq)
	binary.BigEndian.PutUint32(buf[12:16], uint32(sess.commandCount))
	binary.BigEndian.PutUint32(buf[16:20], uint32(dataBytes))
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(sess.mailFrom))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:6])
}

// --- Token Shape Detection & Sanitization Helpers ---

func looksLikeTokenCandidate(prefix, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 4096 {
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

func isValidCampaignHex(s string) bool {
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

func firstToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func splitFirstSpace(s string) (string, string) {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx], strings.TrimSpace(s[idx+1:])
	}
	return s, ""
}

func stripAngleBrackets(s string) string {
	s = strings.TrimSpace(s)
	if start := strings.IndexByte(s, '<'); start >= 0 {
		if end := strings.IndexByte(s[start+1:], '>'); end >= 0 {
			return strings.TrimSpace(s[start+1 : start+1+end])
		}
	}
	return s
}

func sanitizeHostname(raw string) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxFieldLen))
	for i := 0; i < len(raw) && b.Len() < maxFieldLen; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), ".-")
}

func sanitizeMailLocal(raw string) string {
	if at := strings.IndexByte(raw, '@'); at >= 0 {
		raw = raw[:at]
	}
	var b strings.Builder
	b.Grow(min(len(raw), 64))
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '+' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), ".")
}

func sanitizeDisplayLabel(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), 64))
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e && c != '<' && c != '>' && c != '[' && c != ']' {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeField(raw string, maxLen int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxLen))
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeCommandVerb(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxVerbLen))
	for i := 0; i < len(raw) && b.Len() < maxVerbLen; i++ {
		c := raw[i]
		if c >= 0x21 && c <= 0x7e {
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

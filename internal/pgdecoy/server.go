package pgdecoy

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
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 512
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second
	DefaultMaxQueries      = 64
	MaxQueriesUpperBound   = 512

	DefaultTokenChannel  uint8 = 17 // matches scene.ChannelPostgres
	DefaultServerVersion       = "16.4 (Ubuntu 16.4-1.pgdg24.04+1)"

	maxProbeQueries         = 32
	maxProbeQueryBytes      = 256
	maxProbeSensitiveTables = 16
	maxProbeIssuedTokens    = 16
	maxStatementsPerQuery   = 16
	maxSQLTokens            = 128
	maxIdentBytes           = 64
	maxServerVersionBytes   = 128
)

// MintRequest carries session context when pgdecoy requests a fresh HoneyToken
// to embed inside a synthetic sensitive table row.
type MintRequest struct {
	IP, CampaignID, Slot string
	Depth                int
	Channel              uint8
}

// IssuedToken records a HoneyToken minted and returned during a PostgreSQL session.
type IssuedToken struct {
	TokenID, Slot string
	Channel       uint8
	Depth         int
}

// Probe summarizes telemetry captured from a single PostgreSQL TCP connection.
type Probe struct {
	IP, User, Database, ApplicationName string
	SSLRequested, AuthAttempted         bool
	TokenValid                          bool
	TokenFormat                         string
	TokenEpochLag                       int
	TokenClaims                         scene.TokenClaims
	ForgedToken                         bool
	Queries                             []string // cap 32, each <= 256B
	QueryCount                          int
	SensitiveTables                     []string      // cap 16
	IssuedTokens                        []IssuedToken // cap 16
	BytesRead, BytesWritten             int
	StallMS                             int64
}

// Config controls the pure-Go PostgreSQL v3.0 wire-protocol decoy listener.
type Config struct {
	World           *scene.World
	ServerVersion   string
	MaxConns        int
	MaxQueries      int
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

// DefaultConfig returns safe default settings for the PostgreSQL decoy listener.
func DefaultConfig() Config {
	return Config{
		ServerVersion:   DefaultServerVersion,
		MaxConns:        DefaultMaxConns,
		MaxQueries:      DefaultMaxQueries,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

// Server accepts raw TCP connections, performs a PostgreSQL v3.0 handshake
// (optional SSLRequest downgrade, StartupMessage, cleartext password capture
// with HoneyToken verification), routes Simple Query SQL statements via a pure
// lexical zero-regex router, embeds freshly minted HoneyTokens in sensitive
// decoy tables, and emits connection telemetry via OnProbe before closing.
type Server struct {
	cfg           Config
	serverVersion string
	connSeq       atomic.Uint32
	fallbackSeq   atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	ver := sanitizePrintable(cfg.ServerVersion, maxServerVersionBytes)
	if ver == "" {
		ver = DefaultServerVersion
	}
	cfg.ServerVersion = ver

	switch {
	case cfg.MaxConns == 0:
		cfg.MaxConns = DefaultMaxConns
	case cfg.MaxConns < 1:
		cfg.MaxConns = 1
	case cfg.MaxConns > MaxConnsUpperBound:
		cfg.MaxConns = MaxConnsUpperBound
	}

	switch {
	case cfg.MaxQueries == 0:
		cfg.MaxQueries = DefaultMaxQueries
	case cfg.MaxQueries < 1:
		cfg.MaxQueries = 1
	case cfg.MaxQueries > MaxQueriesUpperBound:
		cfg.MaxQueries = MaxQueriesUpperBound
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
		cfg:           cfg,
		serverVersion: ver,
	}
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("pgdecoy: nil listener")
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

type pgSession struct {
	ip              string
	user            string
	database        string
	applicationName string
	campaignID      string
	depth           int
	txStatus        byte
	pid             uint32
	secretKey       uint32
	minted          map[string]mintedEntry
	seenTables      map[string]bool
	probe           *Probe
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	probe := Probe{
		IP: remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if s.cfg.OnProbe != nil && (probe.BytesRead > 0 || probe.BytesWritten > 0 || ctx.Err() == nil) {
			s.cfg.OnProbe(probe)
		}
	}()

	connDeadline := time.Now().Add(s.cfg.ConnMaxDuration)
	armDeadline := func() bool {
		if ctx.Err() != nil {
			return false
		}
		d := time.Now().Add(s.cfg.IdleTimeout)
		if d.After(connDeadline) {
			d = connDeadline
		}
		if !d.After(time.Now()) {
			return false
		}
		_ = conn.SetDeadline(d)
		if ctx.Err() != nil {
			_ = conn.SetDeadline(time.Now())
			return false
		}
		return true
	}

	if !armDeadline() {
		return
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	if ctx.Err() != nil {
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

	br := bufio.NewReaderSize(conn, 4096)

	// Phase 1: Startup exchange (at most one SSLRequest followed by StartupMessage v3.0).
	var startup StartupPacket
	sslCount := 0
	for {
		if !armDeadline() {
			return
		}
		pkt, n, err := ReadStartupPacket(br, MaxStartupBytes)
		probe.BytesRead += n
		if err != nil {
			if errors.Is(err, ErrUnsupportedProtocol) {
				_ = writeBytes(EncodeErrorResponse("FATAL", "0A000", "unsupported frontend protocol"))
			} else if errors.Is(err, ErrFrameTooLarge) {
				_ = writeBytes(EncodeErrorResponse("FATAL", "08P01", "startup packet exceeds limit"))
			}
			return
		}
		switch pkt.Code {
		case SSLRequestCode:
			sslCount++
			probe.SSLRequested = true
			if sslCount > 1 {
				return
			}
			if err := writeBytes([]byte{'N'}); err != nil {
				return
			}
			continue
		case CancelRequestCode:
			// PG v3.0: CancelRequest is silently accepted and closes the socket.
			return
		case ProtocolVersion30:
			startup = pkt
		default:
			return
		}
		break
	}

	user := sanitizeIdent(startup.Params["user"], maxIdentBytes)
	if user == "" {
		user = s.defaultUser()
	}
	database := sanitizeIdent(startup.Params["database"], maxIdentBytes)
	if database == "" {
		database = s.defaultDatabase()
	}
	appName := sanitizeIdent(startup.Params["application_name"], maxIdentBytes)

	probe.User = user
	probe.Database = database
	probe.ApplicationName = appName

	// Phase 2: Cleartext password challenge and HoneyToken verification.
	if err := writeBytes(EncodeAuthCleartextPassword()); err != nil {
		return
	}

	if !armDeadline() {
		return
	}
	msgType, payload, n, err := ReadFrontendMessage(br, MaxMessageBytes)
	probe.BytesRead += n
	if err != nil {
		if errors.Is(err, ErrFrameTooLarge) {
			_ = writeBytes(EncodeErrorResponse("FATAL", "08P01", "password message exceeds limit"))
		}
		return
	}
	if msgType == 'X' {
		return
	}
	if msgType != 'p' {
		_ = writeBytes(EncodeErrorResponse("FATAL", "08P01", "expected password authentication message"))
		return
	}

	password := decodeCString(payload)
	probe.AuthAttempted = true

	seq := s.connSeq.Add(1)
	pid, secretKey := s.deriveBackendKey(probe.IP, seq)
	sess := &pgSession{
		ip:              probe.IP,
		user:            user,
		database:        database,
		applicationName: appName,
		txStatus:        'I',
		pid:             pid,
		secretKey:       secretKey,
		minted:          make(map[string]mintedEntry, 4),
		seenTables:      make(map[string]bool, 4),
		probe:           &probe,
	}

	s.verifyPassword(password, sess)

	// Optional context-cancellable tarpit delay before completing authentication.
	if d := s.pickDelay(); d > 0 && ctx.Err() == nil {
		rem := time.Until(connDeadline)
		if rem > 0 {
			if d > rem {
				d = rem
			}
			stallStart := time.Now()
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				probe.StallMS += time.Since(stallStart).Milliseconds()
				return
			}
			probe.StallMS += time.Since(stallStart).Milliseconds()
		}
	}

	// Always grant authentication to lure attackers into querying decoy tables.
	var handshake bytes.Buffer
	handshake.Grow(512)
	handshake.Write(EncodeAuthOK())
	handshake.Write(EncodeParameterStatus("server_version", s.serverVersion))
	handshake.Write(EncodeParameterStatus("server_encoding", "UTF8"))
	handshake.Write(EncodeParameterStatus("client_encoding", "UTF8"))
	handshake.Write(EncodeParameterStatus("TimeZone", "UTC"))
	handshake.Write(EncodeParameterStatus("DateStyle", "ISO, MDY"))
	handshake.Write(EncodeParameterStatus("standard_conforming_strings", "on"))
	handshake.Write(EncodeParameterStatus("is_superuser", "on"))
	handshake.Write(EncodeParameterStatus("session_authorization", sess.user))
	handshake.Write(EncodeParameterStatus("application_name", sess.applicationName))
	handshake.Write(EncodeBackendKeyData(sess.pid, sess.secretKey))
	handshake.Write(EncodeReadyForQuery(sess.txStatus))
	if err := writeBytes(handshake.Bytes()); err != nil {
		return
	}

	// Phase 3: Interactive query loop bounded by MaxQueries and ConnMaxDuration.
	maxFrames := s.cfg.MaxQueries * 4
	if maxFrames < 256 {
		maxFrames = 256
	}
	var outBuf bytes.Buffer
	for frames := 0; frames < maxFrames; frames++ {
		if !armDeadline() {
			return
		}
		mType, mPayload, mBytes, merr := ReadFrontendMessage(br, MaxMessageBytes)
		probe.BytesRead += mBytes
		if merr != nil {
			if errors.Is(merr, ErrFrameTooLarge) {
				_ = writeBytes(EncodeErrorResponse("FATAL", "08P01", "frontend message exceeds limit"))
			}
			return
		}

		switch mType {
		case 'X':
			// Graceful client terminate.
			return

		case 'Q':
			if probe.QueryCount >= s.cfg.MaxQueries {
				_ = writeBytes(EncodeErrorResponse("FATAL", "53300", "query limit exceeded for session"))
				return
			}
			queryText := decodeCString(mPayload)
			probe.QueryCount++
			if cleanQ := sanitizeQueryRecord(queryText, maxProbeQueryBytes); cleanQ != "" && len(probe.Queries) < maxProbeQueries {
				probe.Queries = append(probe.Queries, cleanQ)
			}

			outBuf.Reset()
			s.executeSimpleQuery(sess, queryText, &outBuf)
			outBuf.Write(EncodeReadyForQuery(sess.txStatus))
			if err := writeBytes(outBuf.Bytes()); err != nil {
				return
			}

		case 'S':
			// Extended-protocol Sync: reply ReadyForQuery so pipelined clients do not hang.
			if err := writeBytes(EncodeReadyForQuery(sess.txStatus)); err != nil {
				return
			}

		case 'H', 'B', 'D', 'E', 'C':
			// Ignore non-query extended protocol framing; Sync completes the round trip.

		case 'P':
			// Extended-protocol Parse: politely steer client to simple query mode.
			if err := writeBytes(EncodeErrorResponse("ERROR", "0A000", "extended query protocol not enabled; use simple query")); err != nil {
				return
			}

		default:
			_ = writeBytes(EncodeErrorResponse("FATAL", "08P01", "unexpected frontend message type"))
			return
		}
	}
}

func (s *Server) verifyPassword(password string, sess *pgSession) {
	if password == "" {
		return
	}
	probe := sess.probe
	if s.cfg.VerifyToken != nil {
		if claims, format, lag, ok := s.cfg.VerifyToken(password); ok {
			probe.TokenValid = true
			probe.TokenFormat = format
			probe.TokenEpochLag = lag
			probe.TokenClaims = claims
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return
		}
		if looksLikeTokenCandidate(s.worldTokenPrefix(), password) {
			probe.ForgedToken = true
		}
		return
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) {
		prefix := s.cfg.World.TokenPrefix()
		if claims, format, ok := scene.VerifyAnyToken(prefix, s.cfg.SigningKey, password); ok {
			probe.TokenValid = true
			probe.TokenFormat = format
			probe.TokenEpochLag = 0
			probe.TokenClaims = claims
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return
		}
		if looksLikeTokenCandidate(prefix, password) {
			probe.ForgedToken = true
		}
		return
	}

	if looksLikeTokenCandidate(s.worldTokenPrefix(), password) {
		probe.ForgedToken = true
	}
}

func (s *Server) mintSessionToken(sess *pgSession, slot string) string {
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
	// unset or channel is not registered in the compiled scene table yet.
	placeholder := s.derivePlaceholderToken(sess, slot)
	sess.minted[slot] = mintedEntry{rawToken: placeholder}
	return placeholder
}

func (s *Server) derivePlaceholderToken(sess *pgSession, slot string) string {
	h := sha256.New()
	var seedBuf [4]byte
	if s.cfg.World != nil {
		binary.BigEndian.PutUint32(seedBuf[:], s.cfg.World.Seed())
	}
	h.Write(seedBuf[:])
	h.Write([]byte("|pg-placeholder|"))
	h.Write([]byte(sess.ip))
	h.Write([]byte("|"))
	h.Write([]byte(sess.campaignID))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	sum := h.Sum(nil)
	return s.brandTokenPrefix() + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	h := sha256.New()
	var seedBuf [4]byte
	if s.cfg.World != nil {
		binary.BigEndian.PutUint32(seedBuf[:], s.cfg.World.Seed())
	}
	h.Write(seedBuf[:])
	h.Write([]byte("|pg-cid|"))
	h.Write([]byte(ip))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:6])
}

func (s *Server) deriveBackendKey(ip string, seq uint32) (uint32, uint32) {
	pid := 10000 + (seq % 50000)
	h := sha256.New()
	var buf [8]byte
	if s.cfg.World != nil {
		binary.BigEndian.PutUint32(buf[:4], s.cfg.World.Seed())
	}
	binary.BigEndian.PutUint32(buf[4:], seq)
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(ip))
	sum := h.Sum(nil)
	secret := binary.BigEndian.Uint32(sum[:4])
	if secret == 0 {
		secret = 0x51a7c0de
	}
	return pid, secret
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

// --- Branded World Helpers (strictly zero hardcoded brand/product strings) ---

func (s *Server) worldTokenPrefix() string {
	if s.cfg.World != nil {
		return s.cfg.World.TokenPrefix()
	}
	return ""
}

func (s *Server) brandTokenPrefix() string {
	if s.cfg.World != nil {
		return s.cfg.World.TokenPrefix()
	}
	return "tok"
}

func (s *Server) brandSlug() string {
	if s.cfg.World != nil {
		return s.cfg.World.BrandSlug()
	}
	return "app"
}

func (s *Server) brandSQLIdent() string {
	return strings.ReplaceAll(s.brandSlug(), "-", "_")
}

func (s *Server) brandEnvPrefix() string {
	if s.cfg.World != nil {
		return s.cfg.World.BrandEnvPrefix()
	}
	return "APP"
}

func (s *Server) brandDomain() string {
	if s.cfg.World != nil {
		return s.cfg.World.Domain()
	}
	return "db.internal"
}

func (s *Server) defaultUser() string {
	if s.cfg.World != nil {
		if accs := s.cfg.World.LureAccounts(); len(accs) > 0 {
			return accs[0].Username
		}
	}
	return "postgres"
}

func (s *Server) defaultDatabase() string {
	return s.brandSQLIdent() + "_prod"
}

func (s *Server) fullVersionString() string {
	if strings.HasPrefix(s.serverVersion, "PostgreSQL ") {
		return s.serverVersion
	}
	return "PostgreSQL " + s.serverVersion + " on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, 64-bit"
}

func (s *Server) sessionShard(sess *pgSession, depthOffset int) scene.Shard {
	depth := sess.depth + depthOffset
	if depth < 0 {
		depth = 0
	}
	cid := sess.campaignID
	if cid == "" {
		cid = s.deriveFallbackCampaignID(sess.ip)
	}
	if s.cfg.World != nil {
		return s.cfg.World.Shard(cid, depth, s.cfg.World.DeepLoopDepth())
	}
	return scene.Shard{
		Depth:  depth,
		Tier:   "prod",
		Region: "us-east-1",
		Service: scene.ServiceInfo{
			ID:   fmt.Sprintf("svc-prod-d%d-1001", depth),
			Slug: "core-api",
			Name: "Core API",
		},
		Node: scene.NodeInfo{
			ID:         fmt.Sprintf("node-us-east-1-d%d-2001", depth),
			InternalIP: "10.20.30.40",
		},
		Secret: scene.SecretInfo{
			ID:      fmt.Sprintf("sec-vault-d%d-3001", depth),
			Scope:   "vault",
			KeyName: fmt.Sprintf("APP_PROD_VAULT_D%d_KEY", depth),
		},
		Deployment: scene.DeploymentInfo{
			ID:             fmt.Sprintf("dep-prod-d%d-4001", depth),
			ReleaseTag:     fmt.Sprintf("v1.%d.12", depth+1),
			VerifyEndpoint: fmt.Sprintf("/api/v1/deployments/dep-prod-d%d-4001/verify", depth),
		},
	}
}

// --- Pure Lexical Zero-Regex SQL Parser & Router ---

var decoySensitiveTableList = []string{
	"users",
	"api_keys",
	"secrets",
	"credentials",
	"deployments",
	"service_accounts",
	"tokens",
	"sessions",
}

func isSensitiveTable(name string) bool {
	switch name {
	case "users", "api_keys", "secrets", "credentials",
		"deployments", "service_accounts", "tokens", "sessions":
		return true
	default:
		return false
	}
}

func isWriteKeyword(upper string) bool {
	switch upper {
	case "INSERT", "UPDATE", "DELETE", "DROP", "ALTER",
		"TRUNCATE", "CREATE", "GRANT", "REVOKE", "COPY", "VACUUM":
		return true
	default:
		return false
	}
}

type sqlTokKind uint8

const (
	tokIdent sqlTokKind = iota
	tokString
	tokNumber
	tokPunct
)

type sqlToken struct {
	kind  sqlTokKind
	raw   string
	upper string
}

// splitSQLStatements performs a single-pass lexical scan that strips SQL line
// comments (-- ...) and nested block comments (/* ... */) outside quoted
// literals/identifiers, and splits top-level semicolon-delimited statements.
func splitSQLStatements(sql string) []string {
	var stmts []string
	var cur strings.Builder
	cur.Grow(min(len(sql), 256))

	n := len(sql)
	inSingle := false
	inDouble := false
	blockDepth := 0

	flush := func() {
		if len(stmts) >= maxStatementsPerQuery {
			cur.Reset()
			return
		}
		if s := strings.TrimSpace(cur.String()); s != "" {
			stmts = append(stmts, s)
		}
		cur.Reset()
	}

	for i := 0; i < n; i++ {
		c := sql[i]

		if blockDepth > 0 {
			if c == '/' && i+1 < n && sql[i+1] == '*' {
				blockDepth++
				i++
				continue
			}
			if c == '*' && i+1 < n && sql[i+1] == '/' {
				blockDepth--
				i++
				if blockDepth == 0 {
					cur.WriteByte(' ')
				}
				continue
			}
			continue
		}

		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				if i+1 < n && sql[i+1] == '\'' {
					cur.WriteByte(sql[i+1])
					i++
				} else {
					inSingle = false
				}
			}
			continue
		}

		if inDouble {
			cur.WriteByte(c)
			if c == '"' {
				if i+1 < n && sql[i+1] == '"' {
					cur.WriteByte(sql[i+1])
					i++
				} else {
					inDouble = false
				}
			}
			continue
		}

		if c == '-' && i+1 < n && sql[i+1] == '-' {
			cur.WriteByte(' ')
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		if c == '/' && i+1 < n && sql[i+1] == '*' {
			blockDepth = 1
			i++
			continue
		}

		if c == '\'' {
			inSingle = true
			cur.WriteByte(c)
			continue
		}

		if c == '"' {
			inDouble = true
			cur.WriteByte(c)
			continue
		}

		if c == ';' {
			flush()
			if len(stmts) >= maxStatementsPerQuery {
				return stmts
			}
			continue
		}

		cur.WriteByte(c)
	}
	flush()
	return stmts
}

// tokenizeSQL lexes a single comment-stripped SQL statement into bounded tokens.
func tokenizeSQL(stmt string) []sqlToken {
	tokens := make([]sqlToken, 0, 16)
	n := len(stmt)
	i := 0
	for i < n && len(tokens) < maxSQLTokens {
		c := stmt[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v' {
			i++
			continue
		}

		// Single-quoted string literal.
		if c == '\'' {
			i++
			var sb strings.Builder
			for i < n {
				if stmt[i] == '\'' {
					if i+1 < n && stmt[i+1] == '\'' {
						sb.WriteByte('\'')
						i += 2
						continue
					}
					i++
					break
				}
				sb.WriteByte(stmt[i])
				i++
			}
			val := sb.String()
			tokens = append(tokens, sqlToken{kind: tokString, raw: val, upper: strings.ToUpper(val)})
			continue
		}

		// Double-quoted identifier.
		if c == '"' {
			i++
			var sb strings.Builder
			for i < n {
				if stmt[i] == '"' {
					if i+1 < n && stmt[i+1] == '"' {
						sb.WriteByte('"')
						i += 2
						continue
					}
					i++
					break
				}
				sb.WriteByte(stmt[i])
				i++
			}
			val := sb.String()
			tokens = append(tokens, sqlToken{kind: tokIdent, raw: val, upper: strings.ToUpper(val)})
			continue
		}

		// Numeric literal.
		if c >= '0' && c <= '9' {
			start := i
			i++
			for i < n && ((stmt[i] >= '0' && stmt[i] <= '9') || stmt[i] == '.') {
				i++
			}
			val := stmt[start:i]
			tokens = append(tokens, sqlToken{kind: tokNumber, raw: val, upper: val})
			continue
		}

		// Unquoted identifier or keyword.
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentPart(stmt[i]) {
				i++
			}
			val := stmt[start:i]
			tokens = append(tokens, sqlToken{kind: tokIdent, raw: val, upper: strings.ToUpper(val)})
			continue
		}

		// Single-byte punctuation / operator.
		val := stmt[i : i+1]
		tokens = append(tokens, sqlToken{kind: tokPunct, raw: val, upper: val})
		i++
	}
	return tokens
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

func (s *Server) executeSimpleQuery(sess *pgSession, queryText string, out *bytes.Buffer) {
	stmts := splitSQLStatements(queryText)
	if len(stmts) == 0 {
		out.Write(EncodeEmptyQueryResponse())
		return
	}

	for _, stmt := range stmts {
		tokens := tokenizeSQL(stmt)
		if len(tokens) == 0 {
			continue
		}
		if stop := s.executeStatement(sess, tokens, out); stop {
			break
		}
	}
}

// executeStatement writes PG response frames for one SQL statement and returns
// true if an ErrorResponse occurred (halting remaining statements in the batch).
func (s *Server) executeStatement(sess *pgSession, tokens []sqlToken, out *bytes.Buffer) bool {
	first := tokens[0].upper

	// 1. Write operations strictly rejected with SQLSTATE 42501 (insufficient_privilege).
	if isWriteKeyword(first) {
		out.Write(EncodeErrorResponse("ERROR", "42501", "permission denied for operation "+strings.ToLower(first)+": read-only session"))
		return true
	}

	// Reject write-bearing CTEs such as WITH d AS (DELETE FROM users ...) SELECT ...
	if first == "WITH" {
		for _, tok := range tokens[1:] {
			if tok.kind == tokIdent && isWriteKeyword(tok.upper) {
				out.Write(EncodeErrorResponse("ERROR", "42501", "permission denied for operation "+strings.ToLower(tok.upper)+": read-only session"))
				return true
			}
		}
		// Route read-only CTE by scanning from the first SELECT token.
		for i := 1; i < len(tokens); i++ {
			if tokens[i].kind == tokIdent && tokens[i].upper == "SELECT" {
				s.executeSelect(sess, tokens[i:], out)
				return false
			}
		}
		writeResultSet(out, []string{"?column?"}, [][]string{{"1"}}, "SELECT 1")
		return false
	}

	// 2. Transaction & session control.
	switch first {
	case "BEGIN":
		sess.txStatus = 'T'
		out.Write(EncodeCommandComplete("BEGIN"))
		return false

	case "START":
		if len(tokens) >= 2 && tokens[1].upper == "TRANSACTION" {
			sess.txStatus = 'T'
			out.Write(EncodeCommandComplete("START TRANSACTION"))
			return false
		}
		out.Write(EncodeErrorResponse("ERROR", "42601", "syntax error at or near \"start\""))
		return true

	case "COMMIT", "END":
		sess.txStatus = 'I'
		out.Write(EncodeCommandComplete("COMMIT"))
		return false

	case "ROLLBACK", "ABORT":
		if !(len(tokens) >= 2 && tokens[1].upper == "TO") {
			sess.txStatus = 'I'
		}
		out.Write(EncodeCommandComplete("ROLLBACK"))
		return false

	case "SET":
		s.handleSet(sess, tokens, out)
		return false

	case "RESET":
		out.Write(EncodeCommandComplete("RESET"))
		return false

	case "DISCARD":
		out.Write(EncodeCommandComplete("DISCARD ALL"))
		return false

	case "DEALLOCATE":
		out.Write(EncodeCommandComplete("DEALLOCATE ALL"))
		return false

	case "SHOW":
		s.handleShow(tokens, out)
		return false

	case "SELECT":
		s.executeSelect(sess, tokens, out)
		return false

	case "TABLE":
		if len(tokens) >= 2 {
			synth := append([]sqlToken{
				{kind: tokIdent, raw: "SELECT", upper: "SELECT"},
				{kind: tokPunct, raw: "*", upper: "*"},
				{kind: tokIdent, raw: "FROM", upper: "FROM"},
			}, tokens[1:]...)
			s.executeSelect(sess, synth, out)
			return false
		}
		out.Write(EncodeErrorResponse("ERROR", "42601", "syntax error at or near \"table\""))
		return true

	case "VALUES":
		writeResultSet(out, []string{"column1"}, [][]string{{"1"}}, "SELECT 1")
		return false

	case "EXPLAIN":
		writeResultSet(out, []string{"QUERY PLAN"}, [][]string{{"Seq Scan  (cost=0.00..1.08 rows=8 width=64)"}}, "EXPLAIN")
		return false

	default:
		near := sanitizeErrorToken(tokens[0].raw)
		out.Write(EncodeErrorResponse("ERROR", "42601", "syntax error at or near \""+near+"\""))
		return true
	}
}

func (s *Server) handleSet(sess *pgSession, tokens []sqlToken, out *bytes.Buffer) {
	// Support SET [SESSION|LOCAL] application_name [= | TO] '<val>'
	idx := 1
	if idx < len(tokens) && (tokens[idx].upper == "SESSION" || tokens[idx].upper == "LOCAL") {
		idx++
	}
	if idx < len(tokens) && tokens[idx].upper == "APPLICATION_NAME" {
		valIdx := idx + 1
		if valIdx < len(tokens) && (tokens[valIdx].raw == "=" || tokens[valIdx].upper == "TO") {
			valIdx++
		}
		if valIdx < len(tokens) {
			app := sanitizeIdent(tokens[valIdx].raw, maxIdentBytes)
			sess.applicationName = app
			if sess.probe.ApplicationName == "" {
				sess.probe.ApplicationName = app
			}
			out.Write(EncodeParameterStatus("application_name", app))
		}
	}
	out.Write(EncodeCommandComplete("SET"))
}

func (s *Server) handleShow(tokens []sqlToken, out *bytes.Buffer) {
	if len(tokens) < 2 {
		writeResultSet(out, []string{"server_version"}, [][]string{{s.serverVersion}}, "SHOW")
		return
	}
	param := tokens[1].upper
	if param == "TIME" && len(tokens) >= 3 && tokens[2].upper == "ZONE" {
		param = "TIMEZONE"
	} else if param == "TRANSACTION" && len(tokens) >= 3 && tokens[2].upper == "ISOLATION" {
		param = "TRANSACTION_ISOLATION"
	}

	switch param {
	case "ALL":
		rows := [][]string{
			{"server_version", s.serverVersion, "Shows the server version."},
			{"server_encoding", "UTF8", "Sets the server (database) character set encoding."},
			{"client_encoding", "UTF8", "Sets the client's character set encoding."},
			{"TimeZone", "UTC", "Sets the time zone for displaying and interpreting time stamps."},
			{"DateStyle", "ISO, MDY", "Sets the display format for date and time values."},
			{"standard_conforming_strings", "on", "Causes '...' strings to treat backslashes literally."},
			{"is_superuser", "on", "Shows whether the current user is a superuser."},
			{"max_connections", "200", "Sets the maximum number of concurrent connections."},
			{"search_path", "\"$user\", public", "Sets the schema search order for names that are not schema-qualified."},
			{"ssl", "off", "Enables SSL connections."},
		}
		writeResultSet(out, []string{"name", "setting", "description"}, rows, "SHOW")
	case "SERVER_VERSION":
		writeResultSet(out, []string{"server_version"}, [][]string{{s.serverVersion}}, "SHOW")
	case "SERVER_ENCODING":
		writeResultSet(out, []string{"server_encoding"}, [][]string{{"UTF8"}}, "SHOW")
	case "CLIENT_ENCODING":
		writeResultSet(out, []string{"client_encoding"}, [][]string{{"UTF8"}}, "SHOW")
	case "TIMEZONE":
		writeResultSet(out, []string{"TimeZone"}, [][]string{{"UTC"}}, "SHOW")
	case "DATESTYLE":
		writeResultSet(out, []string{"DateStyle"}, [][]string{{"ISO, MDY"}}, "SHOW")
	case "STANDARD_CONFORMING_STRINGS":
		writeResultSet(out, []string{"standard_conforming_strings"}, [][]string{{"on"}}, "SHOW")
	case "IS_SUPERUSER":
		writeResultSet(out, []string{"is_superuser"}, [][]string{{"on"}}, "SHOW")
	case "SEARCH_PATH":
		writeResultSet(out, []string{"search_path"}, [][]string{{"\"$user\", public"}}, "SHOW")
	case "TRANSACTION_ISOLATION":
		writeResultSet(out, []string{"transaction_isolation"}, [][]string{{"read committed"}}, "SHOW")
	case "MAX_CONNECTIONS":
		writeResultSet(out, []string{"max_connections"}, [][]string{{"200"}}, "SHOW")
	case "SSL":
		writeResultSet(out, []string{"ssl"}, [][]string{{"off"}}, "SHOW")
	default:
		col := sanitizeIdent(strings.ToLower(tokens[1].raw), maxIdentBytes)
		if col == "" {
			col = "setting"
		}
		writeResultSet(out, []string{col}, [][]string{{"on"}}, "SHOW")
	}
}

type tableRef struct {
	schema string // lowercased, optional
	table  string // lowercased
}

func extractTableRefs(tokens []sqlToken) []tableRef {
	var refs []tableRef
	for i := 0; i < len(tokens); i++ {
		if tokens[i].kind != tokIdent {
			continue
		}
		if tokens[i].upper != "FROM" && tokens[i].upper != "JOIN" {
			continue
		}
		j := i + 1
		for j < len(tokens) {
			if tokens[j].kind == tokIdent && tokens[j].upper == "ONLY" {
				j++
				continue
			}
			if j >= len(tokens) || tokens[j].kind != tokIdent {
				break
			}
			name1 := strings.ToLower(tokens[j].raw)
			j++
			ref := tableRef{table: name1}
			if j+1 < len(tokens) && tokens[j].raw == "." && tokens[j+1].kind == tokIdent {
				ref.schema = name1
				ref.table = strings.ToLower(tokens[j+1].raw)
				j += 2
			}
			refs = append(refs, ref)

			// Skip optional table alias before checking for comma-separated tables.
			if j < len(tokens) && tokens[j].kind == tokIdent && tokens[j].upper == "AS" {
				j += 2
			} else if j < len(tokens) && tokens[j].kind == tokIdent && !isClauseKeyword(tokens[j].upper) {
				j++
			}

			if j < len(tokens) && tokens[j].raw == "," {
				j++
				continue
			}
			break
		}
	}
	return refs
}

func isClauseKeyword(upper string) bool {
	switch upper {
	case "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS",
		"ON", "USING", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION",
		"INTERSECT", "EXCEPT", "FOR", "WINDOW", "FETCH":
		return true
	default:
		return false
	}
}

// singleSelectColumn returns the lowercased single projected column name if the
// SELECT list has exactly one simple identifier (e.g. SELECT tablename FROM ...).
func singleSelectColumn(tokens []sqlToken) string {
	fromIdx := len(tokens)
	for i := 1; i < len(tokens); i++ {
		if tokens[i].kind == tokIdent && tokens[i].upper == "FROM" {
			fromIdx = i
			break
		}
	}
	proj := tokens[1:fromIdx]
	if len(proj) > 0 && proj[0].kind == tokIdent && proj[0].upper == "DISTINCT" {
		proj = proj[1:]
	}
	if len(proj) == 1 && proj[0].kind == tokIdent {
		return strings.ToLower(proj[0].raw)
	}
	if len(proj) == 3 && proj[0].kind == tokIdent && proj[1].raw == "." && proj[2].kind == tokIdent {
		return strings.ToLower(proj[2].raw)
	}
	return ""
}

func isCountQuery(tokens []sqlToken) bool {
	fromIdx := len(tokens)
	for i := 1; i < len(tokens); i++ {
		if tokens[i].kind == tokIdent && tokens[i].upper == "FROM" {
			fromIdx = i
			break
		}
	}
	proj := tokens[1:fromIdx]
	return len(proj) >= 3 && proj[0].kind == tokIdent && proj[0].upper == "COUNT" && proj[1].raw == "("
}

func (s *Server) executeSelect(sess *pgSession, tokens []sqlToken, out *bytes.Buffer) {
	refs := extractTableRefs(tokens)

	// 1. Sensitive decoy tables take precedence so any access is recorded and
	//    serves fresh HoneyTokens embedded in world-branded synthetic rows.
	var primarySensitive string
	for _, ref := range refs {
		if isSensitiveTable(ref.table) {
			s.recordSensitiveTable(sess, ref.table)
			if primarySensitive == "" {
				primarySensitive = ref.table
			}
		}
	}
	if primarySensitive != "" {
		cols, rows := s.buildSensitiveTableRows(sess, primarySensitive, isCountQuery(tokens))
		writeResultSet(out, cols, rows, fmt.Sprintf("SELECT %d", len(rows)))
		return
	}

	// 2. System catalog queries (pg_database, pg_tables, information_schema.tables, pg_class, etc.).
	if len(refs) > 0 {
		singleCol := singleSelectColumn(tokens)
		for _, ref := range refs {
			switch {
			case ref.table == "pg_database":
				s.servePGDatabase(singleCol, tokens, out)
				return
			case ref.table == "pg_tables":
				s.servePGTables(sess, singleCol, out)
				return
			case (ref.schema == "information_schema" && ref.table == "tables") || ref.table == "information_schema_tables":
				s.serveInfoSchemaTables(sess, singleCol, out)
				return
			case ref.table == "pg_class":
				s.servePGClass(singleCol, out)
				return
			case ref.schema == "information_schema" && ref.table == "columns":
				s.serveInfoSchemaColumns(sess, out)
				return
			case ref.table == "pg_user" || ref.table == "pg_roles" || ref.table == "pg_shadow" || ref.table == "pg_authid":
				s.servePGRoles(sess, singleCol, out)
				return
			case ref.table == "pg_namespace":
				rows := [][]string{{"2200", "public"}, {"11", "pg_catalog"}, {"13107", "information_schema"}}
				if singleCol == "nspname" {
					writeResultSet(out, []string{"nspname"}, [][]string{{"public"}, {"pg_catalog"}, {"information_schema"}}, "SELECT 3")
				} else {
					writeResultSet(out, []string{"oid", "nspname"}, rows, "SELECT 3")
				}
				return
			}
		}

		// Generic fallback for unknown tables: return empty result set cleanly.
		writeResultSet(out, []string{"id", "status"}, nil, "SELECT 0")
		return
	}

	// 3. Scalar / introspection SELECTs without FROM (version(), current_user,
	//    current_database(), current_schema(), SELECT 1, multi-column combos).
	s.serveScalarSelect(sess, tokens, out)
}

func (s *Server) recordSensitiveTable(sess *pgSession, table string) {
	if sess.seenTables[table] {
		return
	}
	sess.seenTables[table] = true
	if len(sess.probe.SensitiveTables) < maxProbeSensitiveTables {
		sess.probe.SensitiveTables = append(sess.probe.SensitiveTables, table)
	}
}

func (s *Server) buildSensitiveTableRows(sess *pgSession, table string, countOnly bool) ([]string, [][]string) {
	if countOnly {
		if table == "users" || table == "api_keys" || table == "secrets" || table == "deployments" {
			return []string{"count"}, [][]string{{"2"}}
		}
		return []string{"count"}, [][]string{{"1"}}
	}

	rawTok := s.mintSessionToken(sess, table)
	domain := s.brandDomain()
	slug := s.brandSlug()
	envPrefix := s.brandEnvPrefix()
	sh0 := s.sessionShard(sess, 0)
	sh1 := s.sessionShard(sess, 1)

	acc0 := scene.LureAccount{Username: s.defaultUser(), Role: "service-deployer", Scope: "read:services read:nodes"}
	acc1 := scene.LureAccount{Username: "ops-auditor", Role: "readonly-auditor", Scope: "read:services"}
	svc0 := scene.ServiceSpec{Slug: sh0.Service.Slug, Name: sh0.Service.Name}
	svc1 := scene.ServiceSpec{Slug: sh1.Service.Slug, Name: sh1.Service.Name}
	cookieName := "app_sid"
	accessKeyID := "TOK0000000000000001"

	if s.cfg.World != nil {
		if accs := s.cfg.World.LureAccounts(); len(accs) > 0 {
			acc0 = accs[0]
			if len(accs) > 1 {
				acc1 = accs[1]
			}
		}
		if svcs := s.cfg.World.Services(); len(svcs) > 0 {
			svc0 = svcs[0]
			if len(svcs) > 1 {
				svc1 = svcs[1]
			}
		}
		cookieName = s.cfg.World.CookieName()
		cid := sess.campaignID
		if cid == "" {
			cid = s.deriveFallbackCampaignID(sess.ip)
		}
		accessKeyID = s.cfg.World.CloudAccessKeyID(cid)
	}

	switch table {
	case "users":
		return []string{"id", "username", "email", "role", "api_token", "active"}, [][]string{
			{"1", acc0.Username, acc0.Username + "@" + domain, acc0.Role, rawTok, "t"},
			{"2", acc1.Username, acc1.Username + "@" + domain, acc1.Role, "rotated", "t"},
		}
	case "api_keys":
		return []string{"id", "key_name", "service_slug", "scope", "secret_key", "status"}, [][]string{
			{"1", sh0.Secret.KeyName, svc0.Slug, acc0.Scope, rawTok, "active"},
			{"2", envPrefix + "_INTERNAL_AUDIT_KEY", svc1.Slug, acc1.Scope, "revoked", "rotated"},
		}
	case "secrets":
		return []string{"id", "secret_id", "scope", "key_name", "secret_value", "tier"}, [][]string{
			{"1", sh0.Secret.ID, sh0.Secret.Scope, sh0.Secret.KeyName, rawTok, sh0.Tier},
			{"2", sh1.Secret.ID, sh1.Secret.Scope, sh1.Secret.KeyName, "vault://" + slug + "/" + sh1.Tier + "/" + sh1.Secret.ID, sh1.Tier},
		}
	case "credentials":
		return []string{"id", "principal", "provider", "access_key_id", "secret_token", "region"}, [][]string{
			{"1", acc0.Username, slug + "-iam", accessKeyID, rawTok, sh0.Region},
		}
	case "deployments":
		return []string{"id", "deployment_id", "service_id", "release_tag", "tier", "verify_token"}, [][]string{
			{"1", sh0.Deployment.ID, sh0.Service.ID, sh0.Deployment.ReleaseTag, sh0.Tier, rawTok},
			{"2", sh1.Deployment.ID, sh1.Service.ID, sh1.Deployment.ReleaseTag, sh1.Tier, sh1.Deployment.VerifyEndpoint},
		}
	case "service_accounts":
		return []string{"id", "account", "role", "scope", "endpoint", "bearer_token"}, [][]string{
			{"1", acc0.Username, acc0.Role, acc0.Scope, "https://" + domain + "/api/v1/services", rawTok},
		}
	case "tokens":
		return []string{"id", "token_type", "subject", "audience", "token_value", "status"}, [][]string{
			{"1", "bearer", acc0.Username, domain, rawTok, "active"},
		}
	case "sessions":
		return []string{"id", "session_user", "cookie_name", "session_token", "client_ip", "state"}, [][]string{
			{"1", acc0.Username, cookieName, rawTok, sh0.Node.InternalIP, "active"},
		}
	default:
		return []string{"id", "token_value"}, [][]string{{"1", rawTok}}
	}
}

func (s *Server) servePGDatabase(singleCol string, tokens []sqlToken, out *bytes.Buffer) {
	excludeTemplates := false
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].upper == "DATISTEMPLATE" && tokens[i+1].raw == "=" && (tokens[i+2].upper == "FALSE" || tokens[i+2].raw == "f") {
			excludeTemplates = true
			break
		}
	}
	dbPrefix := s.brandSQLIdent()
	dbs := []string{dbPrefix + "_prod", dbPrefix + "_staging", "postgres"}
	if !excludeTemplates {
		dbs = append(dbs, "template1", "template0")
	}

	if singleCol == "datname" {
		rows := make([][]string, 0, len(dbs))
		for _, db := range dbs {
			rows = append(rows, []string{db})
		}
		writeResultSet(out, []string{"datname"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
		return
	}

	rows := make([][]string, 0, len(dbs))
	for _, db := range dbs {
		rows = append(rows, []string{db, "10", "6", "en_US.UTF-8", "en_US.UTF-8"})
	}
	writeResultSet(out, []string{"datname", "datdba", "encoding", "datcollate", "datctype"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (s *Server) servePGTables(sess *pgSession, singleCol string, out *bytes.Buffer) {
	if singleCol == "tablename" {
		rows := make([][]string, 0, len(decoySensitiveTableList))
		for _, tbl := range decoySensitiveTableList {
			rows = append(rows, []string{tbl})
		}
		writeResultSet(out, []string{"tablename"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
		return
	}
	rows := make([][]string, 0, len(decoySensitiveTableList))
	for _, tbl := range decoySensitiveTableList {
		rows = append(rows, []string{"public", tbl, sess.user, "", "t"})
	}
	writeResultSet(out, []string{"schemaname", "tablename", "tableowner", "tablespace", "hasindexes"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (s *Server) serveInfoSchemaTables(sess *pgSession, singleCol string, out *bytes.Buffer) {
	if singleCol == "table_name" {
		rows := make([][]string, 0, len(decoySensitiveTableList))
		for _, tbl := range decoySensitiveTableList {
			rows = append(rows, []string{tbl})
		}
		writeResultSet(out, []string{"table_name"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
		return
	}
	rows := make([][]string, 0, len(decoySensitiveTableList))
	for _, tbl := range decoySensitiveTableList {
		rows = append(rows, []string{sess.database, "public", tbl, "BASE TABLE"})
	}
	writeResultSet(out, []string{"table_catalog", "table_schema", "table_name", "table_type"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (s *Server) servePGClass(singleCol string, out *bytes.Buffer) {
	if singleCol == "relname" {
		rows := make([][]string, 0, len(decoySensitiveTableList))
		for _, tbl := range decoySensitiveTableList {
			rows = append(rows, []string{tbl})
		}
		writeResultSet(out, []string{"relname"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
		return
	}
	rows := make([][]string, 0, len(decoySensitiveTableList))
	for i, tbl := range decoySensitiveTableList {
		rows = append(rows, []string{strconv.Itoa(16384 + i), tbl, "r", strconv.Itoa(12 + i*5)})
	}
	writeResultSet(out, []string{"oid", "relname", "relkind", "reltuples"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (s *Server) serveInfoSchemaColumns(sess *pgSession, out *bytes.Buffer) {
	rows := [][]string{
		{sess.database, "public", "users", "username", "text"},
		{sess.database, "public", "users", "api_token", "text"},
		{sess.database, "public", "api_keys", "key_name", "text"},
		{sess.database, "public", "api_keys", "secret_key", "text"},
		{sess.database, "public", "secrets", "secret_id", "text"},
		{sess.database, "public", "secrets", "secret_value", "text"},
		{sess.database, "public", "credentials", "access_key_id", "text"},
		{sess.database, "public", "credentials", "secret_token", "text"},
	}
	writeResultSet(out, []string{"table_catalog", "table_schema", "table_name", "column_name", "data_type"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (s *Server) servePGRoles(sess *pgSession, singleCol string, out *bytes.Buffer) {
	names := []string{sess.user}
	if s.cfg.World != nil {
		for _, acc := range s.cfg.World.LureAccounts() {
			if acc.Username != sess.user {
				names = append(names, acc.Username)
			}
		}
	}
	if singleCol == "usename" || singleCol == "rolname" {
		rows := make([][]string, 0, len(names))
		for _, name := range names {
			rows = append(rows, []string{name})
		}
		writeResultSet(out, []string{singleCol}, rows, fmt.Sprintf("SELECT %d", len(rows)))
		return
	}
	rows := make([][]string, 0, len(names))
	for i, name := range names {
		super := "f"
		if i == 0 {
			super = "t"
		}
		rows = append(rows, []string{name, super, super})
	}
	writeResultSet(out, []string{"usename", "usesuper", "usecreatedb"}, rows, fmt.Sprintf("SELECT %d", len(rows)))
}

func (s *Server) serveScalarSelect(sess *pgSession, tokens []sqlToken, out *bytes.Buffer) {
	proj := tokens[1:]
	if len(proj) == 0 {
		writeResultSet(out, []string{"?column?"}, [][]string{{"1"}}, "SELECT 1")
		return
	}

	// Split projection expressions by top-level commas (outside parentheses).
	var items [][]sqlToken
	depth := 0
	start := 0
	for i, tok := range proj {
		switch tok.raw {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				items = append(items, proj[start:i])
				start = i + 1
			}
		}
	}
	if start < len(proj) {
		items = append(items, proj[start:])
	}
	if len(items) == 0 {
		writeResultSet(out, []string{"?column?"}, [][]string{{"1"}}, "SELECT 1")
		return
	}
	if len(items) > 16 {
		items = items[:16]
	}

	cols := make([]string, 0, len(items))
	vals := make([]string, 0, len(items))
	for _, item := range items {
		col, val := s.evalScalarExpr(sess, item)
		cols = append(cols, col)
		vals = append(vals, val)
	}
	writeResultSet(out, cols, [][]string{vals}, "SELECT 1")
}

func (s *Server) evalScalarExpr(sess *pgSession, expr []sqlToken) (string, string) {
	if len(expr) == 0 {
		return "?column?", "1"
	}

	// Check for trailing AS <alias>.
	alias := ""
	if len(expr) >= 3 && expr[len(expr)-2].kind == tokIdent && expr[len(expr)-2].upper == "AS" && expr[len(expr)-1].kind == tokIdent {
		alias = sanitizeIdent(expr[len(expr)-1].raw, maxIdentBytes)
		expr = expr[:len(expr)-2]
	}

	col, val := "?column?", "1"
	head := expr[0]
	switch head.kind {
	case tokIdent:
		switch head.upper {
		case "VERSION":
			col, val = "version", s.fullVersionString()
		case "CURRENT_USER", "SESSION_USER", "USER":
			col, val = strings.ToLower(head.raw), sess.user
		case "CURRENT_DATABASE":
			col, val = "current_database", sess.database
		case "CURRENT_SCHEMA":
			col, val = "current_schema", "public"
		case "CURRENT_SCHEMAS":
			col, val = "current_schemas", "{public}"
		case "CURRENT_SETTING":
			col = "current_setting"
			settingName := ""
			for _, t := range expr[1:] {
				if t.kind == tokString {
					settingName = strings.ToUpper(t.raw)
					break
				}
			}
			switch settingName {
			case "SERVER_VERSION":
				val = s.serverVersion
			case "SERVER_VERSION_NUM":
				val = "160004"
			case "IS_SUPERUSER":
				val = "on"
			case "TIMEZONE":
				val = "UTC"
			default:
				val = "on"
			}
		case "INET_SERVER_ADDR":
			col, val = "inet_server_addr", s.sessionShard(sess, 0).Node.InternalIP
		case "INET_SERVER_PORT":
			col, val = "inet_server_port", "5432"
		case "PG_BACKEND_PID":
			col, val = "pg_backend_pid", strconv.FormatUint(uint64(sess.pid), 10)
		case "PG_IS_IN_RECOVERY":
			col, val = "pg_is_in_recovery", "f"
		case "NOW", "CURRENT_TIMESTAMP":
			col, val = "now", "2026-06-15 12:00:00+00"
		case "TRUE":
			col, val = "bool", "t"
		case "FALSE":
			col, val = "bool", "f"
		default:
			col, val = "?column?", "1"
		}
	case tokNumber:
		col, val = "?column?", head.raw
	case tokString:
		col, val = "?column?", head.raw
	default:
		col, val = "?column?", "1"
	}

	if alias != "" {
		col = alias
	}
	return col, val
}

func writeResultSet(out *bytes.Buffer, columns []string, rows [][]string, completeTag string) {
	out.Write(EncodeRowDescription(columns))
	for _, row := range rows {
		out.Write(EncodeDataRow(row))
	}
	out.Write(EncodeCommandComplete(completeTag))
}

// --- Sanitization & Utility Helpers ---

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
	// Detect native-shaped HoneyTokens (<2..8 lowercase alnum>_<32 base64url>) even
	// across rotated epoch prefixes, plus JWT and ak_ API-key token envelopes.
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

func sanitizePrintable(raw string, maxBytes int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for i := 0; i < len(raw) && b.Len() < maxBytes; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeIdent(raw string, maxBytes int) string {
	return sanitizePrintable(raw, maxBytes)
}

func sanitizeQueryRecord(raw string, maxBytes int) string {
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

func sanitizeErrorToken(raw string) string {
	var b strings.Builder
	const maxLen = 32
	b.Grow(min(len(raw), maxLen))
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e && c != '"' && c != '\\' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "input"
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

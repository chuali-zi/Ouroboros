package mysqldecoy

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
	DefaultMaxQueries      = 64
	MaxQueriesUpperBound   = 512
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second
	DefaultServerVersion   = "8.0.39"

	// DefaultTokenChannel is defined locally (24) so internal/mysqldecoy remains
	// independent of channel registry additions in internal/scene during parallel builds.
	DefaultTokenChannel uint8 = 24

	maxProbeQueries         = 32
	maxProbeQueryBytes      = 256
	maxProbeSensitiveTables = 16
	maxProbeIssuedTokens    = 16
	maxStatementsPerQuery   = 16
	maxSQLTokens            = 128
	maxIdentBytes           = 64
	maxAttrValueBytes       = 128
	maxServerVersionBytes   = 128
)

// MintRequest carries session context when mysqldecoy requests a fresh HoneyToken
// to embed inside a synthetic sensitive table row.
type MintRequest struct {
	IP, CampaignID, Slot string
	Depth                int
	Channel              uint8
}

// IssuedToken records a HoneyToken minted and returned during a MySQL session.
type IssuedToken struct {
	TokenID, Slot string
	Channel       uint8
	Depth         int
}

// Probe summarizes telemetry captured from a single MySQL TCP connection.
type Probe struct {
	IP, User, Database, AuthPlugin, ClientName, ProgramName, ClientOS string
	ConnectAttrs                                                      map[string]string
	AuthAttempted, TokenValid                                         bool
	TokenFormat                                                       string
	TokenEpochLag                                                     int
	TokenClaims                                                       scene.TokenClaims
	ForgedToken                                                       bool
	Queries                                                           []string // cap 32, each <= 256B
	QueryCount                                                        int
	SensitiveTables                                                   []string      // cap 16
	IssuedTokens                                                      []IssuedToken // cap 16
	BytesRead, BytesWritten                                           int
	StallMS                                                           int64
}

// Config controls the pure-Go MySQL Protocol v10 wire-protocol decoy listener.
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
	VerifyToken     func(string) (scene.TokenClaims, string, int, bool)
	MintToken       func(MintRequest) (string, string, bool)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe default settings for the MySQL decoy listener.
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

// Server accepts raw TCP connections, sends a MySQL Protocol v10 Initial Handshake,
// parses HandshakeResponse41 (capturing credentials, HoneyTokens, and ConnectAttrs),
// runs a bounded command loop with a pure-lexical zero-regex SQL router, embeds freshly
// minted HoneyTokens in sensitive decoy tables, and emits connection telemetry via OnProbe.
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
		return errors.New("mysqldecoy: nil listener")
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

type mysqlSession struct {
	connID         uint32
	ip             string
	user           string
	database       string
	initialDBEmpty bool
	campaignID     string
	depth          int
	inTrans        bool
	autocommit     bool
	minted         map[string]mintedEntry
	seenTables     map[string]bool
	probe          *Probe
}

func (sess *mysqlSession) statusFlags() uint16 {
	var flags uint16
	if sess.inTrans {
		flags |= StatusInTrans
	}
	if sess.autocommit {
		flags |= StatusAutocommit
	}
	return flags
}

func (sess *mysqlSession) clientHost() string {
	if sess.ip != "" {
		return sess.ip
	}
	return "localhost"
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe completes
	// before the peer observes socket closure, preventing telemetry races.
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

	// Phase 1: Server-first Initial Handshake v10 (seq 0).
	connID := s.connSeq.Add(1)
	salt := s.deriveSalt(probe.IP, connID)
	greeting := EncodeInitialHandshake(connID, s.serverVersion, salt, DefaultServerCapabilities, DefaultAuthPlugin)
	if err := writeBytes(greeting); err != nil {
		return
	}

	br := bufio.NewReaderSize(conn, 4096)

	// Phase 2: Read HandshakeResponse41, extract ConnectAttrs, verify HoneyToken, always return OK.
	if !armDeadline() {
		return
	}
	hsSeq, hsPayload, n, err := ReadPacket(br, MaxPacketBytes)
	probe.BytesRead += n
	if err != nil {
		if errors.Is(err, ErrPacketTooLarge) {
			_ = writeBytes(EncodeERR(hsSeq+1, 1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes"))
		}
		return
	}

	hs, err := ParseHandshakeResponse41(hsPayload)
	if err != nil {
		if errors.Is(err, ErrUnsupportedProtocol) {
			_ = writeBytes(EncodeERR(hsSeq+1, 1043, "08S01", "Bad handshake: unsupported protocol"))
		} else {
			_ = writeBytes(EncodeERR(hsSeq+1, 1043, "08S01", "Bad handshake"))
		}
		return
	}

	user := sanitizeUserIdent(hs.User, maxIdentBytes)
	if user == "" {
		user = s.defaultUser()
	}
	rawDB := sanitizeDBIdent(hs.Database, maxIdentBytes)
	initialDBEmpty := rawDB == ""
	database := rawDB
	if database == "" {
		database = s.defaultDatabase()
	}
	authPlugin := sanitizeUserIdent(hs.AuthPlugin, maxIdentBytes)
	if authPlugin == "" {
		authPlugin = DefaultAuthPlugin
	}

	var attrs map[string]string
	if len(hs.ConnectAttrs) > 0 {
		attrs = make(map[string]string, len(hs.ConnectAttrs))
		for k, v := range hs.ConnectAttrs {
			ck := sanitizePrintable(k, maxIdentBytes)
			if ck == "" {
				continue
			}
			cv := sanitizePrintable(v, maxAttrValueBytes)
			if _, exists := attrs[ck]; exists || len(attrs) < MaxConnectAttrs {
				attrs[ck] = cv
			}
		}
		if len(attrs) == 0 {
			attrs = nil
		}
	}

	probe.User = user
	probe.Database = database
	probe.AuthPlugin = authPlugin
	probe.ConnectAttrs = attrs
	if attrs != nil {
		probe.ClientName = attrs["_client_name"]
		probe.ProgramName = attrs["_program_name"]
		probe.ClientOS = attrs["_os"]
	}
	probe.AuthAttempted = true

	sess := &mysqlSession{
		connID:         connID,
		ip:             probe.IP,
		user:           user,
		database:       database,
		initialDBEmpty: initialDBEmpty,
		autocommit:     true,
		minted:         make(map[string]mintedEntry, 4),
		seenTables:     make(map[string]bool, 4),
		probe:          &probe,
	}

	s.verifyCredentials(hs.AuthResponse, hs.User, authPlugin, sess)

	// Optional context-cancellable tarpit delay before returning Auth OK.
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

	// Always grant authentication to lure attackers into issuing SQL queries.
	if err := writeBytes(EncodeOK(hsSeq+1, 0, 0, sess.statusFlags(), 0)); err != nil {
		return
	}

	// Phase 3: Bounded command loop (COM_QUIT, COM_INIT_DB, COM_PING, COM_QUERY).
	maxFrames := s.cfg.MaxQueries * 4
	if maxFrames < 256 {
		maxFrames = 256
	}
	for frames := 0; frames < maxFrames; frames++ {
		if !armDeadline() {
			return
		}
		seq, payload, rn, rerr := ReadPacket(br, MaxPacketBytes)
		probe.BytesRead += rn
		if rerr != nil {
			if errors.Is(rerr, ErrPacketTooLarge) {
				_ = writeBytes(EncodeERR(seq+1, 1153, "08S01", "Got a packet bigger than 'max_allowed_packet' bytes"))
			}
			return
		}
		if len(payload) == 0 {
			_ = writeBytes(EncodeERR(seq+1, 1047, "08S01", "Unknown command"))
			return
		}

		cmd := payload[0]
		arg := payload[1:]
		replySeq := seq + 1

		switch cmd {
		case ComQuit:
			return

		case ComInitDB:
			db := sanitizeDBIdent(string(arg), maxIdentBytes)
			if db == "" {
				if err := writeBytes(EncodeERR(replySeq, 1046, "3D000", "No database selected")); err != nil {
					return
				}
				continue
			}
			sess.database = db
			if sess.initialDBEmpty {
				probe.Database = db
			}
			if err := writeBytes(EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0)); err != nil {
				return
			}

		case ComPing:
			if err := writeBytes(EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0)); err != nil {
				return
			}

		case ComResetConnection:
			sess.inTrans = false
			sess.autocommit = true
			if err := writeBytes(EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0)); err != nil {
				return
			}

		case ComQuery:
			if probe.QueryCount >= s.cfg.MaxQueries {
				_ = writeBytes(EncodeERR(replySeq, 1226, "42000", "User has exceeded the 'max_queries_per_hour' resource"))
				return
			}
			queryText := strings.TrimRight(string(arg), "\x00")
			probe.QueryCount++
			if cleanQ := sanitizeQueryRecord(queryText, maxProbeQueryBytes); cleanQ != "" && len(probe.Queries) < maxProbeQueries {
				probe.Queries = append(probe.Queries, cleanQ)
			}

			resp := s.executeQuery(sess, replySeq, queryText)
			if err := writeBytes(resp); err != nil {
				return
			}

		default:
			if err := writeBytes(EncodeERR(replySeq, 1047, "08S01", "Unknown command")); err != nil {
				return
			}
		}
	}
}

func (s *Server) verifyCredentials(rawAuth []byte, rawUser, authPlugin string, sess *mysqlSession) {
	var forged bool

	// 1. Inspect AuthResponse as cleartext password (stripping trailing NUL from mysql_clear_password).
	// Binary 20-byte mysql_native_password scrambles are non-printable or shorter than HoneyTokens and
	// are safely skipped without false-flagging ForgedToken.
	trimmedAuth := bytes.TrimRight(rawAuth, "\x00")
	if len(trimmedAuth) > 0 && isPrintableTokenBytes(trimmedAuth) {
		if !(strings.EqualFold(authPlugin, "mysql_native_password") && len(rawAuth) == 20) {
			cand := string(trimmedAuth)
			valid, looksForged := s.verifyTokenCandidate(cand, sess)
			if valid {
				return
			}
			if looksForged {
				forged = true
			}
		}
	}

	// 2. Fallback: inspect raw username in case a HoneyToken was supplied as the user credential.
	cleanUser := strings.TrimSpace(stripNUL(rawUser))
	if cleanUser != "" {
		valid, looksForged := s.verifyTokenCandidate(cleanUser, sess)
		if valid {
			return
		}
		if looksForged {
			forged = true
		}
	}

	if forged {
		sess.probe.ForgedToken = true
	}
}

func (s *Server) verifyTokenCandidate(candidate string, sess *mysqlSession) (valid, looksForged bool) {
	if candidate == "" {
		return false, false
	}
	probe := sess.probe
	if s.cfg.VerifyToken != nil {
		if claims, format, lag, ok := s.cfg.VerifyToken(candidate); ok {
			probe.TokenValid = true
			probe.TokenFormat = format
			probe.TokenEpochLag = lag
			probe.TokenClaims = claims
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return true, false
		}
		return false, looksLikeTokenCandidate(s.worldTokenPrefix(), candidate)
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) {
		prefix := s.cfg.World.TokenPrefix()
		if claims, format, ok := scene.VerifyAnyToken(prefix, s.cfg.SigningKey, candidate); ok {
			probe.TokenValid = true
			probe.TokenFormat = format
			probe.TokenEpochLag = 0
			probe.TokenClaims = claims
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return true, false
		}
		return false, looksLikeTokenCandidate(prefix, candidate)
	}

	return false, looksLikeTokenCandidate(s.worldTokenPrefix(), candidate)
}

func (s *Server) mintSessionToken(sess *mysqlSession, slot string) string {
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

func (s *Server) deriveSalt(ip string, connID uint32) [20]byte {
	h := sha256.New()
	var buf [8]byte
	if s.cfg.World != nil {
		binary.BigEndian.PutUint32(buf[:4], s.cfg.World.Seed())
	}
	binary.BigEndian.PutUint32(buf[4:], connID)
	h.Write(buf[:])
	h.Write([]byte("|mysql-salt|"))
	h.Write([]byte(ip))
	sum := h.Sum(nil)

	// Map every byte into printable non-NUL ASCII [0x21..0x7e] matching MySQL's salt generator.
	var salt [20]byte
	for i := 0; i < len(salt); i++ {
		salt[i] = 0x21 + (sum[i] % 94)
	}
	return salt
}

func (s *Server) derivePlaceholderToken(sess *mysqlSession, slot string) string {
	h := sha256.New()
	var seedBuf [4]byte
	if s.cfg.World != nil {
		binary.BigEndian.PutUint32(seedBuf[:], s.cfg.World.Seed())
	}
	h.Write(seedBuf[:])
	h.Write([]byte("|mysql-placeholder|"))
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
	h.Write([]byte("|mysql-cid|"))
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
	return "root"
}

func (s *Server) defaultDatabase() string {
	return s.brandSQLIdent() + "_prod"
}

func (s *Server) sessionShard(sess *mysqlSession, depthOffset int) scene.Shard {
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

// --- Pure Lexical Zero-Regex MySQL SQL Parser & Router ---

var decoySensitiveTableList = []string{
	"users",
	"api_keys",
	"secrets",
	"credentials",
	"tokens",
	"sessions",
	"deployments",
	"service_accounts",
}

func isSensitiveTable(name string) bool {
	switch name {
	case "users", "api_keys", "secrets", "credentials",
		"tokens", "sessions", "deployments", "service_accounts":
		return true
	default:
		return false
	}
}

func isWriteKeyword(upper string) bool {
	switch upper {
	case "INSERT", "UPDATE", "DELETE", "DROP", "ALTER",
		"TRUNCATE", "CREATE", "GRANT", "REVOKE", "REPLACE", "LOAD":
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

// splitSQLStatements performs a single-pass lexical scan that strips MySQL line
// comments (-- ... and # ...) and block comments (/* ... */) outside quoted
// literals/identifiers (single-quoted, double-quoted, and backtick-quoted),
// splitting top-level semicolon-delimited statements up to maxStatementsPerQuery.
func splitSQLStatements(sql string) []string {
	var stmts []string
	var cur strings.Builder
	cur.Grow(min(len(sql), 256))

	n := len(sql)
	inSingle := false
	inDouble := false
	inBacktick := false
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
			if c == '\\' && i+1 < n {
				i++
				cur.WriteByte(sql[i])
				continue
			}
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
			if c == '\\' && i+1 < n {
				i++
				cur.WriteByte(sql[i])
				continue
			}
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

		if inBacktick {
			cur.WriteByte(c)
			if c == '`' {
				if i+1 < n && sql[i+1] == '`' {
					cur.WriteByte(sql[i+1])
					i++
				} else {
					inBacktick = false
				}
			}
			continue
		}

		// MySQL '#' line comment.
		if c == '#' {
			cur.WriteByte(' ')
			i++
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// SQL '--' line comment.
		if c == '-' && i+1 < n && sql[i+1] == '-' {
			cur.WriteByte(' ')
			i += 2
			for i < n && sql[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment /* ... */.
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
		if c == '`' {
			inBacktick = true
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

// tokenizeSQL lexes a single comment-stripped MySQL SQL statement into bounded tokens,
// supporting backtick-quoted identifiers, system variables (@@var), and string literals.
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
				if stmt[i] == '\\' && i+1 < n {
					sb.WriteByte(stmt[i+1])
					i += 2
					continue
				}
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

		// Backtick-quoted identifier.
		if c == '`' {
			i++
			var sb strings.Builder
			for i < n {
				if stmt[i] == '`' {
					if i+1 < n && stmt[i+1] == '`' {
						sb.WriteByte('`')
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

		// Double-quoted identifier.
		if c == '"' {
			i++
			var sb strings.Builder
			for i < n {
				if stmt[i] == '\\' && i+1 < n {
					sb.WriteByte(stmt[i+1])
					i += 2
					continue
				}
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

		// MySQL system or user variable (@var or @@var).
		if c == '@' {
			start := i
			i++
			if i < n && stmt[i] == '@' {
				i++
			}
			for i < n && isIdentPart(stmt[i]) {
				i++
			}
			val := stmt[start:i]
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

func detectWriteOperation(tokens []sqlToken) string {
	if len(tokens) == 0 {
		return ""
	}
	first := tokens[0].upper
	if isWriteKeyword(first) {
		return first
	}
	if first == "WITH" {
		for _, tok := range tokens[1:] {
			if tok.kind == tokIdent && isWriteKeyword(tok.upper) {
				return tok.upper
			}
		}
	}
	// Reject SELECT ... INTO OUTFILE / INTO DUMPFILE exfiltration attempts.
	if first == "SELECT" || first == "WITH" {
		for i := 1; i+1 < len(tokens); i++ {
			if tokens[i].kind == tokIdent && tokens[i].upper == "INTO" &&
				tokens[i+1].kind == tokIdent && (tokens[i+1].upper == "OUTFILE" || tokens[i+1].upper == "DUMPFILE") {
				return "INTO " + tokens[i+1].upper
			}
		}
	}
	return ""
}

func (s *Server) executeQuery(sess *mysqlSession, replySeq uint8, queryText string) []byte {
	stmts := splitSQLStatements(queryText)
	if len(stmts) == 0 {
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0)
	}

	parsed := make([][]sqlToken, 0, len(stmts))
	for _, stmt := range stmts {
		toks := tokenizeSQL(stmt)
		if len(toks) == 0 {
			continue
		}
		// Reject any write statement anywhere in a single or stacked query before executing.
		if writeOp := detectWriteOperation(toks); writeOp != "" {
			return EncodeERR(replySeq, 1142, "42000", "command denied to user for operation "+strings.ToLower(writeOp)+": read-only session")
		}
		parsed = append(parsed, toks)
	}
	if len(parsed) == 0 {
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0)
	}

	// Execute statements sequentially; emit a single protocol-conformant response for COM_QUERY
	// (avoiding multi-result framing desynchronization when CLIENT_MULTI_RESULTS is not negotiated).
	var resp []byte
	for _, toks := range parsed {
		r, isErr := s.executeStatement(sess, replySeq, toks)
		resp = r
		if isErr {
			break
		}
	}
	return resp
}

func (s *Server) executeStatement(sess *mysqlSession, replySeq uint8, tokens []sqlToken) ([]byte, bool) {
	first := tokens[0].upper

	// Double-check write protection in case executeStatement is called directly.
	if writeOp := detectWriteOperation(tokens); writeOp != "" {
		return EncodeERR(replySeq, 1142, "42000", "command denied to user for operation "+strings.ToLower(writeOp)+": read-only session"), true
	}

	if first == "WITH" {
		for i := 1; i < len(tokens); i++ {
			if tokens[i].kind == tokIdent && tokens[i].upper == "SELECT" {
				return s.executeSelect(sess, replySeq, tokens[i:]), false
			}
		}
		return EncodeResultSet(replySeq, []string{"1"}, [][]string{{"1"}}, sess.statusFlags()), false
	}

	switch first {
	case "USE":
		if len(tokens) < 2 {
			return EncodeERR(replySeq, 1049, "42000", "Unknown database"), true
		}
		db := sanitizeDBIdent(tokens[1].raw, maxIdentBytes)
		if db == "" {
			return EncodeERR(replySeq, 1049, "42000", "Unknown database"), true
		}
		sess.database = db
		if sess.initialDBEmpty {
			sess.probe.Database = db
		}
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false

	case "SET":
		s.handleSet(sess, tokens)
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false

	case "BEGIN":
		sess.inTrans = true
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false

	case "START":
		if len(tokens) >= 2 && tokens[1].upper == "TRANSACTION" {
			sess.inTrans = true
			return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false
		}
		return EncodeERR(replySeq, 1064, "42000", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"), true

	case "COMMIT":
		sess.inTrans = false
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false

	case "ROLLBACK":
		if !(len(tokens) >= 2 && tokens[1].upper == "TO") {
			sess.inTrans = false
		}
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false

	case "SAVEPOINT", "RELEASE":
		return EncodeOK(replySeq, 0, 0, sess.statusFlags(), 0), false

	case "SHOW":
		return s.handleShow(sess, replySeq, tokens), false

	case "DESCRIBE", "DESC":
		return s.handleDescribe(sess, replySeq, tokens), false

	case "EXPLAIN":
		cols := []string{"id", "select_type", "table", "type", "rows", "Extra"}
		rows := [][]string{{"1", "SIMPLE", "t", "ALL", "8", "Using where"}}
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags()), false

	case "SELECT":
		return s.executeSelect(sess, replySeq, tokens), false

	case "TABLE":
		if len(tokens) >= 2 {
			synth := append([]sqlToken{
				{kind: tokIdent, raw: "SELECT", upper: "SELECT"},
				{kind: tokPunct, raw: "*", upper: "*"},
				{kind: tokIdent, raw: "FROM", upper: "FROM"},
			}, tokens[1:]...)
			return s.executeSelect(sess, replySeq, synth), false
		}
		return EncodeERR(replySeq, 1064, "42000", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"), true

	default:
		// Static error message: zero reflection of untrusted user SQL tokens.
		return EncodeERR(replySeq, 1064, "42000", "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"), true
	}
}

func (s *Server) handleSet(sess *mysqlSession, tokens []sqlToken) {
	idx := 1
	if idx < len(tokens) && (tokens[idx].upper == "SESSION" || tokens[idx].upper == "LOCAL" || tokens[idx].upper == "GLOBAL") {
		idx++
	}
	if idx < len(tokens) && (tokens[idx].upper == "AUTOCOMMIT" || tokens[idx].upper == "@@AUTOCOMMIT") {
		valIdx := idx + 1
		if valIdx < len(tokens) && tokens[valIdx].raw == "=" {
			valIdx++
		}
		if valIdx < len(tokens) {
			v := tokens[valIdx].upper
			if v == "0" || v == "OFF" || v == "FALSE" {
				sess.autocommit = false
			} else if v == "1" || v == "ON" || v == "TRUE" {
				sess.autocommit = true
			}
		}
	}
}

func (s *Server) handleShow(sess *mysqlSession, replySeq uint8, tokens []sqlToken) []byte {
	if len(tokens) < 2 {
		return EncodeResultSet(replySeq, []string{"Variable_name", "Value"}, [][]string{{"version", s.serverVersion}}, sess.statusFlags())
	}

	idx := 1
	full := false
	switch tokens[idx].upper {
	case "FULL":
		full = true
		idx++
	case "GLOBAL", "SESSION", "LOCAL":
		idx++
	}
	if idx >= len(tokens) {
		return EncodeResultSet(replySeq, []string{"Variable_name", "Value"}, [][]string{{"version", s.serverVersion}}, sess.statusFlags())
	}

	likePat := extractLikePattern(tokens[idx+1:])

	switch tokens[idx].upper {
	case "DATABASES", "SCHEMAS":
		dbs := s.databaseList()
		rows := make([][]string, 0, len(dbs))
		for _, db := range dbs {
			if likePat == "" || matchSQLLike(db, likePat) {
				rows = append(rows, []string{db})
			}
		}
		return EncodeResultSet(replySeq, []string{"Database"}, rows, sess.statusFlags())

	case "TABLES":
		colName := "Tables_in_" + sess.database
		cols := []string{colName}
		if full {
			cols = append(cols, "Table_type")
		}
		rows := make([][]string, 0, len(decoySensitiveTableList))
		for _, tbl := range decoySensitiveTableList {
			if likePat != "" && !matchSQLLike(tbl, likePat) {
				continue
			}
			if full {
				rows = append(rows, []string{tbl, "BASE TABLE"})
			} else {
				rows = append(rows, []string{tbl})
			}
		}
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())

	case "VARIABLES":
		allVars := s.serverVariables(sess)
		rows := make([][]string, 0, len(allVars))
		for _, kv := range allVars {
			if likePat == "" || matchSQLLike(kv[0], likePat) {
				rows = append(rows, kv)
			}
		}
		return EncodeResultSet(replySeq, []string{"Variable_name", "Value"}, rows, sess.statusFlags())

	case "STATUS":
		allStatus := [][]string{
			{"Connections", strconv.FormatUint(uint64(sess.connID), 10)},
			{"Questions", strconv.Itoa(sess.probe.QueryCount)},
			{"Threads_connected", "1"},
			{"Threads_running", "1"},
			{"Uptime", "86400"},
		}
		rows := make([][]string, 0, len(allStatus))
		for _, kv := range allStatus {
			if likePat == "" || matchSQLLike(kv[0], likePat) {
				rows = append(rows, kv)
			}
		}
		return EncodeResultSet(replySeq, []string{"Variable_name", "Value"}, rows, sess.statusFlags())

	case "COLUMNS", "FIELDS":
		tbl := ""
		for i := idx + 1; i+1 < len(tokens); i++ {
			if tokens[i].kind == tokIdent && (tokens[i].upper == "FROM" || tokens[i].upper == "IN") {
				tbl = strings.ToLower(tokens[i+1].raw)
				if i+3 < len(tokens) && tokens[i+2].raw == "." && tokens[i+3].kind == tokIdent {
					tbl = strings.ToLower(tokens[i+3].raw)
				}
				break
			}
		}
		return s.encodeTableSchema(sess, replySeq, tbl)

	case "COLLATION":
		cols := []string{"Collation", "Charset", "Id", "Default", "Compiled", "Sortlen"}
		rows := [][]string{
			{"utf8mb4_0900_ai_ci", "utf8mb4", "255", "Yes", "Yes", "0"},
			{"utf8mb4_general_ci", "utf8mb4", "45", "", "Yes", "1"},
		}
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())

	case "CHARACTER", "CHARSET":
		cols := []string{"Charset", "Description", "Default collation", "Maxlen"}
		rows := [][]string{
			{"utf8mb4", "UTF-8 Unicode", "utf8mb4_0900_ai_ci", "4"},
		}
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())

	case "ENGINES":
		cols := []string{"Engine", "Support", "Comment", "Transactions", "XA", "Savepoints"}
		rows := [][]string{
			{"InnoDB", "DEFAULT", "Supports transactions, row-level locking, and foreign keys", "YES", "YES", "YES"},
		}
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())

	case "GRANTS":
		col := "Grants for " + sess.user + "@%"
		grant := "GRANT SELECT ON *.* TO `" + sess.user + "`@`%`"
		return EncodeResultSet(replySeq, []string{col}, [][]string{{grant}}, sess.statusFlags())

	case "WARNINGS", "ERRORS":
		return EncodeResultSet(replySeq, []string{"Level", "Code", "Message"}, nil, sess.statusFlags())

	case "PROCESSLIST":
		cols := []string{"Id", "User", "Host", "db", "Command", "Time", "State", "Info"}
		rows := [][]string{{
			strconv.FormatUint(uint64(sess.connID), 10),
			sess.user,
			sess.clientHost(),
			sess.database,
			"Query",
			"0",
			"init",
			"SHOW PROCESSLIST",
		}}
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())

	default:
		// Static fallback: zero reflection of untrusted SHOW target.
		return EncodeResultSet(replySeq, []string{"Variable_name", "Value"}, [][]string{{"version", s.serverVersion}}, sess.statusFlags())
	}
}

func (s *Server) handleDescribe(sess *mysqlSession, replySeq uint8, tokens []sqlToken) []byte {
	tbl := ""
	if len(tokens) >= 2 && tokens[1].kind == tokIdent {
		tbl = strings.ToLower(tokens[1].raw)
		if len(tokens) >= 4 && tokens[2].raw == "." && tokens[3].kind == tokIdent {
			tbl = strings.ToLower(tokens[3].raw)
		}
	}
	return s.encodeTableSchema(sess, replySeq, tbl)
}

func (s *Server) encodeTableSchema(sess *mysqlSession, replySeq uint8, table string) []byte {
	cols := []string{"Field", "Type", "Null", "Key", "Default", "Extra"}
	var fields []string
	switch table {
	case "users":
		fields = []string{"id", "username", "email", "role", "api_token", "active"}
	case "api_keys":
		fields = []string{"id", "key_name", "service_slug", "scope", "secret_key", "status"}
	case "secrets":
		fields = []string{"id", "secret_id", "scope", "key_name", "secret_value", "tier"}
	case "credentials":
		fields = []string{"id", "principal", "provider", "access_key_id", "secret_token", "region"}
	case "tokens":
		fields = []string{"id", "token_type", "subject", "audience", "token_value", "status"}
	case "sessions":
		fields = []string{"id", "session_user", "cookie_name", "session_token", "client_ip", "state"}
	case "deployments":
		fields = []string{"id", "deployment_id", "service_id", "release_tag", "tier", "verify_token"}
	case "service_accounts":
		fields = []string{"id", "account", "role", "scope", "endpoint", "bearer_token"}
	default:
		return EncodeResultSet(replySeq, cols, nil, sess.statusFlags())
	}

	rows := make([][]string, 0, len(fields))
	for i, f := range fields {
		typ := "varchar(255)"
		key := ""
		extra := ""
		if i == 0 {
			typ = "bigint unsigned"
			key = "PRI"
			extra = "auto_increment"
		}
		rows = append(rows, []string{f, typ, "NO", key, "", extra})
	}
	return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())
}

func (s *Server) databaseList() []string {
	prefix := s.brandSQLIdent()
	return []string{
		"information_schema",
		"mysql",
		"performance_schema",
		"sys",
		prefix + "_prod",
		prefix + "_staging",
	}
}

func (s *Server) serverVariables(sess *mysqlSession) [][]string {
	autoVal := "ON"
	if !sess.autocommit {
		autoVal = "OFF"
	}
	return [][]string{
		{"autocommit", autoVal},
		{"character_set_client", "utf8mb4"},
		{"character_set_connection", "utf8mb4"},
		{"character_set_database", "utf8mb4"},
		{"character_set_results", "utf8mb4"},
		{"character_set_server", "utf8mb4"},
		{"collation_connection", "utf8mb4_0900_ai_ci"},
		{"collation_server", "utf8mb4_0900_ai_ci"},
		{"datadir", "/var/lib/mysql/"},
		{"have_ssl", "DISABLED"},
		{"hostname", "mysql." + s.brandDomain()},
		{"lower_case_table_names", "0"},
		{"max_allowed_packet", "67108864"},
		{"max_connections", "200"},
		{"port", "3306"},
		{"read_only", "ON"},
		{"sql_mode", "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"},
		{"transaction_isolation", "REPEATABLE-READ"},
		{"version", s.serverVersion},
		{"version_comment", "MySQL Community Server - GPL"},
		{"version_compile_machine", "x86_64"},
		{"version_compile_os", "Linux"},
	}
}

func extractLikePattern(tokens []sqlToken) string {
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i].kind == tokIdent && tokens[i].upper == "LIKE" && tokens[i+1].kind == tokString {
			return tokens[i+1].raw
		}
	}
	return ""
}

// matchSQLLike performs a simple bounded zero-regex case-insensitive SQL LIKE match
// supporting '%' (any sequence) and '_' (single byte) wildcards.
func matchSQLLike(text, pattern string) bool {
	if len(pattern) > 128 {
		return false
	}
	s := strings.ToLower(text)
	p := strings.ToLower(pattern)
	si, pi := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(p) && (p[pi] == '_' || p[pi] == s[si]) {
			si++
			pi++
		} else if pi < len(p) && p[pi] == '%' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '%' {
		pi++
	}
	return pi == len(p)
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
			if tokens[j].kind != tokIdent {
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
		"STRAIGHT_JOIN", "NATURAL", "ON", "USING", "GROUP", "ORDER", "HAVING",
		"LIMIT", "OFFSET", "UNION", "INTERSECT", "EXCEPT", "FOR", "LOCK", "INTO":
		return true
	default:
		return false
	}
}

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

func (s *Server) executeSelect(sess *mysqlSession, replySeq uint8, tokens []sqlToken) []byte {
	refs := extractTableRefs(tokens)

	// Treat SELECT ... FROM DUAL as scalar select.
	if len(refs) == 1 && refs[0].schema == "" && refs[0].table == "dual" {
		fromIdx := len(tokens)
		for i := 1; i < len(tokens); i++ {
			if tokens[i].kind == tokIdent && tokens[i].upper == "FROM" {
				fromIdx = i
				break
			}
		}
		return s.serveScalarSelect(sess, replySeq, tokens[:fromIdx])
	}

	// 1. Sensitive decoy tables take precedence so any access is recorded and
	//    serves freshly minted HoneyTokens embedded in world-branded rows.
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
		return EncodeResultSet(replySeq, cols, rows, sess.statusFlags())
	}

	// 2. MySQL system catalog tables (information_schema.*, mysql.user).
	if len(refs) > 0 {
		singleCol := singleSelectColumn(tokens)
		for _, ref := range refs {
			switch {
			case ref.schema == "information_schema" && ref.table == "schemata":
				return s.serveInfoSchemaSchemata(sess, replySeq, singleCol)
			case ref.schema == "information_schema" && ref.table == "tables":
				return s.serveInfoSchemaTables(sess, replySeq, singleCol)
			case ref.schema == "information_schema" && ref.table == "columns":
				return s.serveInfoSchemaColumns(sess, replySeq)
			case ref.schema == "mysql" && ref.table == "user":
				return s.serveMySQLUsers(sess, replySeq, singleCol)
			}
		}
		// Unknown table: clean empty ResultSet with zero user reflection.
		return EncodeResultSet(replySeq, []string{"id", "status"}, nil, sess.statusFlags())
	}

	// 3. Scalar / introspection SELECTs without FROM.
	return s.serveScalarSelect(sess, replySeq, tokens)
}

func (s *Server) recordSensitiveTable(sess *mysqlSession, table string) {
	if sess.seenTables[table] {
		return
	}
	sess.seenTables[table] = true
	if len(sess.probe.SensitiveTables) < maxProbeSensitiveTables {
		sess.probe.SensitiveTables = append(sess.probe.SensitiveTables, table)
	}
}

func (s *Server) buildSensitiveTableRows(sess *mysqlSession, table string, countOnly bool) ([]string, [][]string) {
	if countOnly {
		if table == "users" || table == "api_keys" || table == "secrets" || table == "deployments" {
			return []string{"COUNT(*)"}, [][]string{{"2"}}
		}
		return []string{"COUNT(*)"}, [][]string{{"1"}}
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
			{"1", acc0.Username, acc0.Username + "@" + domain, acc0.Role, rawTok, "1"},
			{"2", acc1.Username, acc1.Username + "@" + domain, acc1.Role, "rotated", "1"},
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
	case "tokens":
		return []string{"id", "token_type", "subject", "audience", "token_value", "status"}, [][]string{
			{"1", "bearer", acc0.Username, domain, rawTok, "active"},
		}
	case "sessions":
		return []string{"id", "session_user", "cookie_name", "session_token", "client_ip", "state"}, [][]string{
			{"1", acc0.Username, cookieName, rawTok, sh0.Node.InternalIP, "active"},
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
	default:
		return []string{"id", "token_value"}, [][]string{{"1", rawTok}}
	}
}

func (s *Server) serveInfoSchemaSchemata(sess *mysqlSession, replySeq uint8, singleCol string) []byte {
	dbs := s.databaseList()
	if singleCol == "schema_name" {
		rows := make([][]string, 0, len(dbs))
		for _, db := range dbs {
			rows = append(rows, []string{db})
		}
		return EncodeResultSet(replySeq, []string{"SCHEMA_NAME"}, rows, sess.statusFlags())
	}
	rows := make([][]string, 0, len(dbs))
	for _, db := range dbs {
		rows = append(rows, []string{"def", db, "utf8mb4", "utf8mb4_0900_ai_ci"})
	}
	return EncodeResultSet(replySeq, []string{"CATALOG_NAME", "SCHEMA_NAME", "DEFAULT_CHARACTER_SET_NAME", "DEFAULT_COLLATION_NAME"}, rows, sess.statusFlags())
}

func (s *Server) serveInfoSchemaTables(sess *mysqlSession, replySeq uint8, singleCol string) []byte {
	if singleCol == "table_name" {
		rows := make([][]string, 0, len(decoySensitiveTableList))
		for _, tbl := range decoySensitiveTableList {
			rows = append(rows, []string{tbl})
		}
		return EncodeResultSet(replySeq, []string{"TABLE_NAME"}, rows, sess.statusFlags())
	}
	rows := make([][]string, 0, len(decoySensitiveTableList))
	for _, tbl := range decoySensitiveTableList {
		rows = append(rows, []string{"def", sess.database, tbl, "BASE TABLE", "InnoDB"})
	}
	return EncodeResultSet(replySeq, []string{"TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "TABLE_TYPE", "ENGINE"}, rows, sess.statusFlags())
}

func (s *Server) serveInfoSchemaColumns(sess *mysqlSession, replySeq uint8) []byte {
	rows := [][]string{
		{"def", sess.database, "users", "username", "varchar"},
		{"def", sess.database, "users", "api_token", "varchar"},
		{"def", sess.database, "api_keys", "key_name", "varchar"},
		{"def", sess.database, "api_keys", "secret_key", "varchar"},
		{"def", sess.database, "secrets", "secret_id", "varchar"},
		{"def", sess.database, "secrets", "secret_value", "varchar"},
		{"def", sess.database, "credentials", "access_key_id", "varchar"},
		{"def", sess.database, "credentials", "secret_token", "varchar"},
	}
	return EncodeResultSet(replySeq, []string{"TABLE_CATALOG", "TABLE_SCHEMA", "TABLE_NAME", "COLUMN_NAME", "DATA_TYPE"}, rows, sess.statusFlags())
}

func (s *Server) serveMySQLUsers(sess *mysqlSession, replySeq uint8, singleCol string) []byte {
	names := []string{sess.user}
	if s.cfg.World != nil {
		for _, acc := range s.cfg.World.LureAccounts() {
			if acc.Username != sess.user {
				names = append(names, acc.Username)
			}
		}
	}
	if singleCol == "user" {
		rows := make([][]string, 0, len(names))
		for _, name := range names {
			rows = append(rows, []string{name})
		}
		return EncodeResultSet(replySeq, []string{"User"}, rows, sess.statusFlags())
	}
	rows := make([][]string, 0, len(names))
	for _, name := range names {
		rows = append(rows, []string{name, "%", DefaultAuthPlugin})
	}
	return EncodeResultSet(replySeq, []string{"User", "Host", "plugin"}, rows, sess.statusFlags())
}

func (s *Server) serveScalarSelect(sess *mysqlSession, replySeq uint8, tokens []sqlToken) []byte {
	proj := tokens[1:]
	if len(proj) == 0 {
		return EncodeResultSet(replySeq, []string{"1"}, [][]string{{"1"}}, sess.statusFlags())
	}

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
		return EncodeResultSet(replySeq, []string{"1"}, [][]string{{"1"}}, sess.statusFlags())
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
	return EncodeResultSet(replySeq, cols, [][]string{vals}, sess.statusFlags())
}

func (s *Server) evalScalarExpr(sess *mysqlSession, expr []sqlToken) (string, string) {
	if len(expr) == 0 {
		return "value", "1"
	}

	// Strip optional trailing AS <alias> without reflecting arbitrary untrusted alias names.
	if len(expr) >= 3 && expr[len(expr)-2].kind == tokIdent && expr[len(expr)-2].upper == "AS" {
		expr = expr[:len(expr)-2]
	}
	if len(expr) == 0 {
		return "value", "1"
	}

	head := expr[0]
	switch head.kind {
	case tokIdent:
		// Handle @@var and @@global.var / @@session.var / @@local.var system variables.
		if strings.HasPrefix(head.upper, "@@") {
			varName := strings.TrimPrefix(head.upper, "@@")
			if (varName == "GLOBAL" || varName == "SESSION" || varName == "LOCAL") &&
				len(expr) >= 3 && expr[1].raw == "." && expr[2].kind == tokIdent {
				varName = expr[2].upper
			}
			return s.evalSysVar(sess, varName)
		}

		switch head.upper {
		case "VERSION":
			return "VERSION()", s.serverVersion
		case "USER", "SYSTEM_USER", "SESSION_USER":
			return "USER()", sess.user + "@" + sess.clientHost()
		case "CURRENT_USER":
			return "CURRENT_USER()", sess.user + "@%"
		case "DATABASE":
			return "DATABASE()", sess.database
		case "SCHEMA":
			return "SCHEMA()", sess.database
		case "CONNECTION_ID":
			return "CONNECTION_ID()", strconv.FormatUint(uint64(sess.connID), 10)
		case "NOW", "CURRENT_TIMESTAMP":
			return "NOW()", "2026-06-15 12:00:00"
		case "TRUE":
			return "TRUE", "1"
		case "FALSE":
			return "FALSE", "0"
		default:
			// Strict zero input reflection on unknown scalar identifiers.
			return "value", "1"
		}

	case tokNumber:
		if isPureDigits(head.raw) && len(head.raw) <= 18 {
			return head.raw, head.raw
		}
		return "value", "1"

	default:
		// Strict zero input reflection on arbitrary string literals or expressions.
		return "value", "1"
	}
}

func (s *Server) evalSysVar(sess *mysqlSession, varName string) (string, string) {
	switch varName {
	case "VERSION":
		return "@@version", s.serverVersion
	case "VERSION_COMMENT":
		return "@@version_comment", "MySQL Community Server - GPL"
	case "VERSION_COMPILE_OS":
		return "@@version_compile_os", "Linux"
	case "VERSION_COMPILE_MACHINE":
		return "@@version_compile_machine", "x86_64"
	case "HOSTNAME":
		return "@@hostname", "mysql." + s.brandDomain()
	case "PORT":
		return "@@port", "3306"
	case "DATADIR":
		return "@@datadir", "/var/lib/mysql/"
	case "MAX_ALLOWED_PACKET":
		return "@@max_allowed_packet", "67108864"
	case "AUTOCOMMIT":
		if sess.autocommit {
			return "@@autocommit", "1"
		}
		return "@@autocommit", "0"
	case "TRANSACTION_ISOLATION", "TX_ISOLATION":
		return "@@transaction_isolation", "REPEATABLE-READ"
	case "CHARACTER_SET_CLIENT":
		return "@@character_set_client", "utf8mb4"
	case "CHARACTER_SET_CONNECTION":
		return "@@character_set_connection", "utf8mb4"
	case "CHARACTER_SET_RESULTS":
		return "@@character_set_results", "utf8mb4"
	case "CHARACTER_SET_SERVER":
		return "@@character_set_server", "utf8mb4"
	case "COLLATION_SERVER":
		return "@@collation_server", "utf8mb4_0900_ai_ci"
	case "COLLATION_CONNECTION":
		return "@@collation_connection", "utf8mb4_0900_ai_ci"
	case "SQL_MODE":
		return "@@sql_mode", "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"
	case "LOWER_CASE_TABLE_NAMES":
		return "@@lower_case_table_names", "0"
	case "READ_ONLY", "SUPER_READ_ONLY":
		return "@@read_only", "1"
	default:
		// Strict zero input reflection for unknown system variables.
		return "value", ""
	}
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
	if len(b) == 0 || len(b) > 4096 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func isPureDigits(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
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

func sanitizeDBIdent(raw string, maxBytes int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for i := 0; i < len(raw) && b.Len() < maxBytes; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeUserIdent(raw string, maxBytes int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for i := 0; i < len(raw) && b.Len() < maxBytes; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '@' {
			b.WriteByte(c)
		}
	}
	return b.String()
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

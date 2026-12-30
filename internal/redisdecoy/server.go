package redisdecoy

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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxRecordedCommands      = 32
	maxRecordedSensitiveKeys = 16
	maxRecordedIssuedTokens  = 16
	maxCachedMintKeys        = 32
	maxScanCount             = 16
	defaultScanCount         = 4
	scanCursorStep           = 16
	maxScanCursor            = 1_000_000_000
	maxFieldLen              = 128
)

// MintRequest carries context to the HoneyToken minting callback when an
// attacker reads a sensitive Redis key or credential configuration parameter.
type MintRequest struct {
	IP, CampaignID, Slot string
	Depth                int
	Channel              uint8
}

// IssuedToken records a HoneyToken minted during a Redis decoy session.
type IssuedToken struct {
	TokenID, Slot string
	Channel       uint8
	Depth         int
}

// Probe summarizes one completed Redis decoy connection for telemetry and
// cross-protocol correlation.
type Probe struct {
	IP, ClientName, AuthUser string
	AuthAttempted            bool
	TokenValid               bool
	TokenFormat              string
	TokenEpochLag            int
	TokenClaims              scene.TokenClaims
	ForgedToken              bool
	Commands                 []string // cap 32, uppercase
	CommandCount             int
	SensitiveKeys            []string      // cap 16
	IssuedTokens             []IssuedToken // cap 16
	ProtocolVersion          int           // 2 or 3
	BytesRead, BytesWritten  int
	StallMS                  int64
}

// Config controls the Redis RESP2/RESP3 decoy listener.
type Config struct {
	World           *scene.World
	RedisVersion    string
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

// DefaultConfig returns safe default settings for the Redis decoy listener.
func DefaultConfig() Config {
	return Config{
		RedisVersion:    DefaultRedisVersion,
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
	seed        uint32
	regions     []string
	tiers       []string
	services    []string
	accounts    []scene.LureAccount
	buildID     string
	replID      string
	replicaIP   string
	workerIP    string
	uptimeSec   uint64
}

type decoyKey struct {
	name      string
	keyType   string // "string" or "hash"
	ttlSec    int64  // -1 for persistent
	sensitive bool
	value     string
	hash      []KV
}

// Server accepts raw TCP connections, emulates a world-branded Redis 7.x
// RESP2/RESP3 instance, verifies and mints HoneyTokens via injected callbacks,
// applies optional progressive context-cancellable tarpit delays, and emits
// session telemetry via OnProbe.
type Server struct {
	cfg          Config
	redisVersion string
	brand        brandProfile
	keys         []decoyKey
	keyIndex     map[string]int
	nextClientID atomic.Uint64
	fallbackSeq  atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	version := sanitizeVersion(cfg.RedisVersion)
	cfg.RedisVersion = version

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
	keys := buildDecoyKeys(brand)
	keyIndex := make(map[string]int, len(keys))
	for i, k := range keys {
		keyIndex[k.name] = i
	}

	s := &Server{
		cfg:          cfg,
		redisVersion: version,
		brand:        brand,
		keys:         keys,
		keyIndex:     keyIndex,
	}
	s.nextClientID.Store(100)
	return s
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "cache",
		domain:      "internal.local",
		tokenPrefix: "tok",
		seed:        0x52656469,
		regions:     []string{"us-east-1", "eu-west-1"},
		tiers:       []string{"staging", "prod"},
		services:    []string{"api-gateway", "auth-service", "worker-pool", "billing-core"},
		accounts: []scene.LureAccount{
			{Username: "svc-app", Role: "service-admin", Scope: "read:cache write:sessions"},
			{Username: "svc-worker", Role: "operator", Scope: "read:cache"},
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
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		if regs := w.Regions(); len(regs) > 0 {
			bp.regions = regs
		}
		if tiers := w.Tiers(); len(tiers) > 0 {
			bp.tiers = tiers
		}
		if svcs := w.Services(); len(svcs) > 0 {
			bp.services = make([]string, len(svcs))
			for i, svc := range svcs {
				bp.services[i] = svc.Slug
			}
		}
		if accs := w.LureAccounts(); len(accs) > 0 {
			bp.accounts = accs
		}
	}

	d := deriveBrandHash(bp.seed, bp.domain, "redis-info-meta")
	bp.buildID = hex.EncodeToString(d[0:8])
	d2 := deriveBrandHash(bp.seed, bp.domain, "redis-repl-id")
	bp.replID = hex.EncodeToString(d[8:28])
	bp.replicaIP = fmt.Sprintf("10.%d.%d.%d", 10+int(d2[0])%220, 1+int(d2[1])%240, 10+int(d2[2])%220)
	bp.workerIP = fmt.Sprintf("10.%d.%d.%d", 10+int(d2[3])%220, 1+int(d2[4])%240, 10+int(d2[5])%220)
	bp.uptimeSec = 432000 + uint64(binary.BigEndian.Uint32(d2[6:10])%864000)

	return bp
}

func deriveBrandHash(seed uint32, domain, tag string) [32]byte {
	h := sha256.New()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], seed)
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(domain))
	h.Write([]byte("|"))
	h.Write([]byte(tag))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func buildDecoyKeys(bp brandProfile) []decoyKey {
	svc0 := bp.services[0]
	svc1 := bp.services[1%len(bp.services)]
	acc0 := bp.accounts[0]
	acc1 := bp.accounts[1%len(bp.accounts)]
	reg0 := bp.regions[0]
	tier0 := bp.tiers[0]

	return []decoyKey{
		{
			name:      "session:active:" + acc0.Username,
			keyType:   "string",
			ttlSec:    3600,
			sensitive: true,
		},
		{
			name:      "session:profile:" + acc1.Username,
			keyType:   "hash",
			ttlSec:    1800,
			sensitive: true,
		},
		{
			name:      "jwt:signing:" + bp.slug,
			keyType:   "string",
			ttlSec:    7200,
			sensitive: true,
		},
		{
			name:      "api:token:" + svc0,
			keyType:   "string",
			ttlSec:    86400,
			sensitive: true,
		},
		{
			name:      "api:token:" + svc1,
			keyType:   "string",
			ttlSec:    43200,
			sensitive: true,
		},
		{
			name:      bp.slug + ":secret:kms",
			keyType:   "string",
			ttlSec:    -1,
			sensitive: true,
		},
		{
			name:      bp.slug + ":auth:creds",
			keyType:   "hash",
			ttlSec:    -1,
			sensitive: true,
		},
		{
			name:      "config:" + bp.slug + ":cluster",
			keyType:   "hash",
			ttlSec:    -1,
			sensitive: false,
			hash: []KV{
				{Key: "domain", Value: bp.domain},
				{Key: "region", Value: reg0},
				{Key: "tier", Value: tier0},
				{Key: "primary_service", Value: svc0},
				{Key: "mode", Value: "active"},
			},
		},
		{
			name:      "cache:" + svc0 + ":health",
			keyType:   "string",
			ttlSec:    300,
			sensitive: false,
			value:     fmt.Sprintf(`{"service":%q,"region":%q,"status":"healthy"}`, svc0, reg0),
		},
		{
			name:      "cache:" + svc1 + ":metrics",
			keyType:   "string",
			ttlSec:    600,
			sensitive: false,
			value:     fmt.Sprintf(`{"service":%q,"tier":%q,"rps":142,"p99_ms":8}`, svc1, tier0),
		},
		{
			name:      "rate:" + bp.slug + ":ingress",
			keyType:   "string",
			ttlSec:    60,
			sensitive: false,
			value:     "1248",
		},
		{
			name:      "leader:" + bp.slug + ":" + reg0,
			keyType:   "string",
			ttlSec:    120,
			sensitive: false,
			value:     fmt.Sprintf("%s-%s-01.%s", reg0, tier0, bp.domain),
		},
	}
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("redisdecoy: nil listener")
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
	clientID      uint64
	remoteIP      string
	remoteAddr    string
	localAddr     string
	localPort     int
	startedAt     time.Time
	proto         int
	selectedDB    int
	clientName    string
	libName       string
	libVer        string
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
	sensitiveKeys []string
	sensitiveSeen map[string]struct{}
	issuedTokens  []IssuedToken
	mintedByKey   map[string]string
	bytesRead     int
	bytesWritten  int
	stallMS       int64
}

func (sess *connSession) buildProbe() Probe {
	return Probe{
		IP:              sess.remoteIP,
		ClientName:      sess.clientName,
		AuthUser:        sess.authUser,
		AuthAttempted:   sess.authAttempted,
		TokenValid:      sess.tokenValid,
		TokenFormat:     sess.tokenFormat,
		TokenEpochLag:   sess.tokenEpochLag,
		TokenClaims:     sess.tokenClaims,
		ForgedToken:     sess.forgedToken,
		Commands:        sess.commands,
		CommandCount:    sess.commandCount,
		SensitiveKeys:   sess.sensitiveKeys,
		IssuedTokens:    sess.issuedTokens,
		ProtocolVersion: sess.proto,
		BytesRead:       sess.bytesRead,
		BytesWritten:    sess.bytesWritten,
		StallMS:         sess.stallMS,
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	now := time.Now()
	sess := &connSession{
		srv:        s,
		clientID:   s.nextClientID.Add(1),
		remoteIP:   remoteAddrIP(conn.RemoteAddr()),
		remoteAddr: addrString(conn.RemoteAddr()),
		localAddr:  addrString(conn.LocalAddr()),
		localPort:  addrPort(conn.LocalAddr(), 6379),
		startedAt:  now,
		proto:      2,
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
	// cancel cannot be overwritten by the initial read deadline.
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

	br := bufio.NewReaderSize(conn, 4096)

	for sess.commandCount < s.cfg.MaxCommands {
		if !armDeadline() {
			return
		}

		args, n, err := ReadCommand(br)
		sess.bytesRead += n
		if err != nil {
			if errors.Is(err, ErrProtocol) || errors.Is(err, ErrCommandTooLarge) || errors.Is(err, ErrTooManyArgs) {
				if !cancelled.Load() && ctx.Err() == nil {
					resp := EncodeError("ERR Protocol error: " + err.Error())
					if wn, werr := conn.Write(resp); werr == nil {
						sess.bytesWritten += wn
					}
				}
			}
			return
		}
		if len(args) == 0 {
			continue
		}

		cmd := strings.ToUpper(sanitizeCommandVerb(args[0]))
		sess.commandCount++
		if len(sess.commands) < maxRecordedCommands {
			sess.commands = append(sess.commands, cmd)
		}

		resp, closeAfter, sensitiveHit := sess.dispatch(cmd, args)

		if !closeAfter && s.cfg.DelayMax > 0 && !cancelled.Load() && ctx.Err() == nil {
			if !s.sleepTarpit(ctx, sess, connDeadline, sensitiveHit) {
				return
			}
		}

		if len(resp) > 0 {
			if !armDeadline() {
				return
			}
			wn, werr := conn.Write(resp)
			sess.bytesWritten += wn
			if werr != nil {
				return
			}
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

func (sess *connSession) dispatch(cmd string, args []string) (resp []byte, closeAfter bool, sensitiveHit bool) {
	switch cmd {
	case "PING":
		return sess.cmdPing(args), false, false
	case "ECHO":
		return sess.cmdEcho(args), false, false
	case "HELLO":
		return sess.cmdHello(args), false, false
	case "AUTH":
		return sess.cmdAuth(args), false, false
	case "CLIENT":
		return sess.cmdClient(args), false, false
	case "INFO":
		return sess.cmdInfo(args), false, false
	case "SELECT":
		return sess.cmdSelect(args), false, false
	case "DBSIZE":
		return sess.cmdDBSize(args), false, false
	case "KEYS":
		return sess.cmdKeys(args), false, false
	case "SCAN":
		return sess.cmdScan(args), false, false
	case "TYPE":
		return sess.cmdType(args), false, false
	case "TTL":
		return sess.cmdTTL(args, false), false, false
	case "PTTL":
		return sess.cmdTTL(args, true), false, false
	case "GET":
		r, hit := sess.cmdGet(args)
		return r, false, hit
	case "MGET":
		r, hit := sess.cmdMGet(args)
		return r, false, hit
	case "HGETALL":
		r, hit := sess.cmdHGetAll(args)
		return r, false, hit
	case "CONFIG":
		r, hit := sess.cmdConfig(args)
		return r, false, hit
	case "COMMAND":
		return sess.cmdCommand(args), false, false
	case "QUIT":
		return EncodeSimpleString("OK"), true, false
	default:
		safe := sanitizeUnknownCmd(args[0])
		return EncodeError(fmt.Sprintf("ERR unknown command '%s'", safe)), false, false
	}
}

func (sess *connSession) cmdPing(args []string) []byte {
	switch len(args) {
	case 1:
		return EncodeSimpleString("PONG")
	case 2:
		return EncodeBulkString(args[1])
	default:
		return EncodeError("ERR wrong number of arguments for 'ping' command")
	}
}

func (sess *connSession) cmdEcho(args []string) []byte {
	if len(args) != 2 {
		return EncodeError("ERR wrong number of arguments for 'echo' command")
	}
	return EncodeBulkString(args[1])
}

func (sess *connSession) cmdHello(args []string) []byte {
	targetProto := sess.proto
	var pendingAuth bool
	var authUser, authPass string
	var pendingName bool
	var clientName string

	if len(args) >= 2 {
		switch strings.TrimSpace(args[1]) {
		case "2":
			targetProto = 2
		case "3":
			targetProto = 3
		default:
			return EncodeError("NOPROTO unsupported protocol version")
		}

		for i := 2; i < len(args); {
			opt := strings.ToUpper(args[i])
			switch opt {
			case "AUTH":
				if i+2 >= len(args) {
					return EncodeError("ERR Syntax error in HELLO option 'AUTH'")
				}
				pendingAuth = true
				authUser = args[i+1]
				authPass = args[i+2]
				i += 3
			case "SETNAME":
				if i+1 >= len(args) {
					return EncodeError("ERR Syntax error in HELLO option 'SETNAME'")
				}
				pendingName = true
				clientName = args[i+1]
				i += 2
			default:
				return EncodeError(fmt.Sprintf("ERR Syntax error in HELLO option '%s'", sanitizeUnknownCmd(args[i])))
			}
		}
	}

	sess.proto = targetProto
	if pendingAuth {
		sess.verifyAuth(authUser, authPass)
	}
	if pendingName {
		sess.clientName = sanitizeClientToken(clientName)
	}

	fields := []Field{
		{Key: "server", Value: EncodeBulkString("redis")},
		{Key: "version", Value: EncodeBulkString(sess.srv.redisVersion)},
		{Key: "proto", Value: EncodeInteger(int64(sess.proto))},
		{Key: "id", Value: EncodeInteger(int64(sess.clientID))},
		{Key: "mode", Value: EncodeBulkString("standalone")},
		{Key: "role", Value: EncodeBulkString("master")},
		{Key: "modules", Value: EncodeArray(nil)},
	}
	return EncodeMap(sess.proto, fields)
}

func (sess *connSession) cmdAuth(args []string) []byte {
	switch len(args) {
	case 2:
		sess.verifyAuth("default", args[1])
		return EncodeSimpleString("OK")
	case 3:
		sess.verifyAuth(args[1], args[2])
		return EncodeSimpleString("OK")
	default:
		return EncodeError("ERR wrong number of arguments for 'auth' command")
	}
}

func (sess *connSession) verifyAuth(user, pass string) {
	sess.authAttempted = true
	if u := sanitizeField(user, maxFieldLen); u != "" {
		sess.authUser = u
	} else {
		sess.authUser = "default"
	}

	var (
		claims scene.TokenClaims
		format string
		lag    int
		valid  bool
	)

	if sess.srv.cfg.VerifyToken != nil {
		claims, format, lag, valid = sess.srv.cfg.VerifyToken(pass)
	} else if sess.srv.cfg.SigningKey != ([32]byte{}) {
		cl, fmtName, ok := scene.VerifyAnyToken(sess.srv.brand.tokenPrefix, sess.srv.cfg.SigningKey, pass)
		if ok {
			claims = cl
			format = fmtName
			lag = 0
			valid = true
		}
	}

	if valid {
		sess.tokenValid = true
		sess.tokenFormat = format
		sess.tokenEpochLag = lag
		sess.tokenClaims = claims
		sess.forgedToken = false
		sess.campaignID = claims.CampaignID
		sess.depth = int(claims.Depth)
		return
	}

	if !sess.tokenValid && strings.TrimSpace(pass) != "" {
		sess.forgedToken = true
	}
}

func (sess *connSession) cmdClient(args []string) []byte {
	if len(args) < 2 {
		return EncodeError("ERR wrong number of arguments for 'client' command")
	}
	sub := strings.ToUpper(args[1])
	switch sub {
	case "SETNAME":
		if len(args) != 3 {
			return EncodeError("ERR wrong number of arguments for 'client|setname' command")
		}
		if strings.ContainsAny(args[2], " \t\r\n") {
			return EncodeError("ERR Client names cannot contain spaces, newlines or special characters.")
		}
		sess.clientName = sanitizeClientToken(args[2])
		return EncodeSimpleString("OK")
	case "GETNAME":
		if len(args) != 2 {
			return EncodeError("ERR wrong number of arguments for 'client|getname' command")
		}
		if sess.clientName == "" {
			return EncodeNull(sess.proto)
		}
		return EncodeBulkString(sess.clientName)
	case "ID":
		if len(args) != 2 {
			return EncodeError("ERR wrong number of arguments for 'client|id' command")
		}
		return EncodeInteger(int64(sess.clientID))
	case "INFO":
		if len(args) != 2 {
			return EncodeError("ERR wrong number of arguments for 'client|info' command")
		}
		return EncodeBulkString(sess.formatClientLine("client|info") + "\n")
	case "LIST":
		svc0 := sess.srv.brand.services[0]
		peerLine := fmt.Sprintf(
			"id=3 addr=%s:41822 laddr=127.0.0.1:%d fd=7 name=%s-worker age=%d idle=2 flags=N db=0 sub=0 psub=0 ssub=0 multi=-1 qbuf=0 qbuf-free=20474 argv-mem=0 multi-mem=0 rbs=1024 rbp=0 obl=0 oll=0 omem=0 tot-mem=22248 events=r cmd=get user=default redir=-1 resp=2 lib-name=go-redis lib-ver=9.5.1",
			sess.srv.brand.workerIP, sess.localPort, svc0, sess.srv.brand.uptimeSec%86400+120,
		)
		return EncodeBulkString(peerLine + "\n" + sess.formatClientLine("client|list") + "\n")
	case "SETINFO":
		if len(args) != 4 {
			return EncodeError("ERR wrong number of arguments for 'client|setinfo' command")
		}
		attr := strings.ToUpper(args[2])
		switch attr {
		case "LIB-NAME":
			sess.libName = sanitizeClientToken(args[3])
			return EncodeSimpleString("OK")
		case "LIB-VER":
			sess.libVer = sanitizeClientToken(args[3])
			return EncodeSimpleString("OK")
		default:
			return EncodeError(fmt.Sprintf("ERR Unrecognized option '%s'", sanitizeUnknownCmd(args[2])))
		}
	default:
		return EncodeError(fmt.Sprintf("ERR unknown subcommand '%s'. Try CLIENT HELP.", sanitizeUnknownCmd(args[1])))
	}
}

func (sess *connSession) formatClientLine(cmd string) string {
	user := sess.authUser
	if user == "" {
		user = "default"
	}
	age := int64(time.Since(sess.startedAt).Seconds())
	if age < 0 {
		age = 0
	}
	return fmt.Sprintf(
		"id=%d addr=%s laddr=%s fd=8 name=%s age=%d idle=0 flags=N db=%d sub=0 psub=0 ssub=0 multi=-1 qbuf=0 qbuf-free=20474 argv-mem=0 multi-mem=0 rbs=1024 rbp=0 obl=0 oll=0 omem=0 tot-mem=22248 events=r cmd=%s user=%s redir=-1 resp=%d lib-name=%s lib-ver=%s",
		sess.clientID, sess.remoteAddr, sess.localAddr, sess.clientName, age, sess.selectedDB,
		cmd, user, sess.proto, sess.libName, sess.libVer,
	)
}

func (sess *connSession) cmdInfo(args []string) []byte {
	bp := sess.srv.brand
	uptime := bp.uptimeSec
	uptimeDays := uptime / 86400
	lruClock := (bp.seed % 8000000) + 1000000

	serverSec := strings.Join([]string{
		"# Server",
		"redis_version:" + sess.srv.redisVersion,
		"redis_git_sha1:00000000",
		"redis_git_dirty:0",
		"redis_build_id:" + bp.buildID,
		"redis_mode:standalone",
		"os:Linux 6.8.0-49-generic x86_64",
		"arch_bits:64",
		fmt.Sprintf("tcp_port:%d", sess.localPort),
		fmt.Sprintf("uptime_in_seconds:%d", uptime),
		fmt.Sprintf("uptime_in_days:%d", uptimeDays),
		"hz:10",
		"configured_hz:10",
		fmt.Sprintf("lru_clock:%d", lruClock),
		"executable:/usr/bin/redis-server",
		"config_file:/etc/redis/" + bp.slug + ".conf",
	}, "\r\n")

	clientsSec := strings.Join([]string{
		"# Clients",
		"connected_clients:4",
		"cluster_connections:0",
		"maxclients:10000",
		"blocked_clients:0",
		"tracking_clients:0",
	}, "\r\n")

	memorySec := strings.Join([]string{
		"# Memory",
		"used_memory:18432640",
		"used_memory_human:17.58M",
		"used_memory_rss:29147136",
		"used_memory_rss_human:27.80M",
		"used_memory_peak:24117248",
		"used_memory_peak_human:23.00M",
		"maxmemory:4294967296",
		"maxmemory_human:4.00G",
		"maxmemory_policy:allkeys-lru",
		"mem_fragmentation_ratio:1.58",
	}, "\r\n")

	replSec := strings.Join([]string{
		"# Replication",
		"role:master",
		"connected_slaves:1",
		fmt.Sprintf("slave0:ip=%s,port=6379,state=online,offset=8491204,lag=0", bp.replicaIP),
		"master_failover_state:no-failover",
		"master_replid:" + bp.replID,
		"master_repl_offset:8491204",
		"second_repl_offset:-1",
	}, "\r\n")

	keyspaceSec := strings.Join([]string{
		"# Keyspace",
		fmt.Sprintf("db0:keys=%d,expires=9,avg_ttl=24120000", len(sess.srv.keys)),
	}, "\r\n")

	if len(args) == 1 {
		full := strings.Join([]string{serverSec, clientsSec, memorySec, replSec, keyspaceSec}, "\r\n\r\n") + "\r\n"
		return EncodeBulkString(full)
	}

	var sections []string
	seen := make(map[string]bool, 5)
	addSec := func(name, content string) {
		if !seen[name] {
			seen[name] = true
			sections = append(sections, content)
		}
	}

	for _, raw := range args[1:] {
		switch strings.ToLower(raw) {
		case "all", "default", "everything":
			addSec("server", serverSec)
			addSec("clients", clientsSec)
			addSec("memory", memorySec)
			addSec("replication", replSec)
			addSec("keyspace", keyspaceSec)
		case "server":
			addSec("server", serverSec)
		case "clients":
			addSec("clients", clientsSec)
		case "memory":
			addSec("memory", memorySec)
		case "replication":
			addSec("replication", replSec)
		case "keyspace":
			addSec("keyspace", keyspaceSec)
		}
	}

	if len(sections) == 0 {
		return EncodeBulkString("")
	}
	return EncodeBulkString(strings.Join(sections, "\r\n\r\n") + "\r\n")
}

func (sess *connSession) cmdSelect(args []string) []byte {
	if len(args) != 2 {
		return EncodeError("ERR wrong number of arguments for 'select' command")
	}
	idx, err := strconv.Atoi(args[1])
	if err != nil {
		return EncodeError("ERR value is not an integer or out of range")
	}
	if idx < 0 || idx > 15 {
		return EncodeError("ERR DB index is out of range")
	}
	sess.selectedDB = idx
	return EncodeSimpleString("OK")
}

func (sess *connSession) cmdDBSize(args []string) []byte {
	if len(args) != 1 {
		return EncodeError("ERR wrong number of arguments for 'dbsize' command")
	}
	return EncodeInteger(int64(len(sess.srv.keys)))
}

func (sess *connSession) cmdKeys(args []string) []byte {
	if len(args) != 2 {
		return EncodeError("ERR wrong number of arguments for 'keys' command")
	}
	pattern := args[1]
	matched := make([]string, 0, len(sess.srv.keys))
	for _, k := range sess.srv.keys {
		if matchGlob(pattern, k.name) {
			matched = append(matched, k.name)
		}
	}
	return EncodeBulkArray(matched)
}

func (sess *connSession) cmdScan(args []string) []byte {
	if len(args) < 2 {
		return EncodeError("ERR wrong number of arguments for 'scan' command")
	}
	cursor, err := strconv.ParseUint(args[1], 10, 64)
	if err != nil {
		return EncodeError("ERR invalid cursor")
	}

	pattern := "*"
	count := defaultScanCount
	typeFilter := ""

	for i := 2; i < len(args); {
		opt := strings.ToUpper(args[i])
		switch opt {
		case "MATCH":
			if i+1 >= len(args) {
				return EncodeError("ERR syntax error")
			}
			pattern = args[i+1]
			i += 2
		case "COUNT":
			if i+1 >= len(args) {
				return EncodeError("ERR syntax error")
			}
			v, perr := strconv.ParseInt(args[i+1], 10, 64)
			if perr != nil || v <= 0 {
				return EncodeError("ERR value is not an integer or out of range")
			}
			if v > maxScanCount {
				v = maxScanCount
			}
			count = int(v)
			i += 2
		case "TYPE":
			if i+1 >= len(args) {
				return EncodeError("ERR syntax error")
			}
			typeFilter = strings.ToLower(args[i+1])
			i += 2
		default:
			return EncodeError("ERR syntax error")
		}
	}

	page := cursor / scanCursorStep
	var nextCursor uint64
	if page >= maxScanCursor/scanCursorStep {
		// Wrap safely without ever returning 0 so SCAN stays cyclic and bounded.
		nextCursor = scanCursorStep
	} else {
		nextCursor = (page + 1) * scanCursorStep
	}

	pageKeys := sess.srv.generateScanPage(page, count, pattern, typeFilter)
	return EncodeArray([][]byte{
		EncodeBulkString(strconv.FormatUint(nextCursor, 10)),
		EncodeBulkArray(pageKeys),
	})
}

func (s *Server) generateScanPage(page uint64, count int, pattern, typeFilter string) []string {
	out := make([]string, 0, count)
	startIdx := page * defaultScanCount

	for i := 0; i < count; i++ {
		idx := startIdx + uint64(i)
		var name, keyType string
		if idx < uint64(len(s.keys)) {
			k := s.keys[idx]
			name = k.name
			keyType = k.keyType
		} else {
			name, keyType = s.synthScanKey(page, i)
		}
		if typeFilter != "" && keyType != typeFilter {
			continue
		}
		if !matchGlob(pattern, name) {
			continue
		}
		out = append(out, name)
	}
	return out
}

func (s *Server) synthScanKey(page uint64, slot int) (name, keyType string) {
	bp := s.brand
	h := sha256.New()
	var buf [16]byte
	binary.BigEndian.PutUint32(buf[0:4], bp.seed)
	binary.BigEndian.PutUint64(buf[4:12], page)
	binary.BigEndian.PutUint32(buf[12:16], uint32(slot))
	h.Write(buf[:])
	h.Write([]byte(bp.domain))
	sum := h.Sum(nil)

	suffix := hex.EncodeToString(sum[0:3])
	tier := bp.tiers[int(sum[3])%len(bp.tiers)]
	svc := bp.services[int(sum[4])%len(bp.services)]
	reg := bp.regions[int(sum[5])%len(bp.regions)]

	switch (page*uint64(defaultScanCount) + uint64(slot)) % 4 {
	case 0:
		return fmt.Sprintf("session:%s:%s-%s", tier, bp.slug, suffix), "string"
	case 1:
		return fmt.Sprintf("api:token:%s:%s-%s", svc, tier, suffix), "string"
	case 2:
		return fmt.Sprintf("%s:secret:%s-%s", bp.slug, tier, suffix), "string"
	default:
		return fmt.Sprintf("cache:%s:%s-%s", svc, reg, suffix), "string"
	}
}

func (sess *connSession) cmdType(args []string) []byte {
	if len(args) != 2 {
		return EncodeError("ERR wrong number of arguments for 'type' command")
	}
	key := args[1]
	if idx, ok := sess.srv.keyIndex[key]; ok {
		return EncodeSimpleString(sess.srv.keys[idx].keyType)
	}
	if isSensitiveKey(key) {
		lower := strings.ToLower(key)
		if strings.Contains(lower, "profile") || strings.Contains(lower, "creds") || strings.Contains(lower, "hash") {
			return EncodeSimpleString("hash")
		}
		return EncodeSimpleString("string")
	}
	return EncodeSimpleString("none")
}

func (sess *connSession) cmdTTL(args []string, millis bool) []byte {
	if len(args) != 2 {
		if millis {
			return EncodeError("ERR wrong number of arguments for 'pttl' command")
		}
		return EncodeError("ERR wrong number of arguments for 'ttl' command")
	}
	key := args[1]
	if idx, ok := sess.srv.keyIndex[key]; ok {
		ttl := sess.srv.keys[idx].ttlSec
		if ttl < 0 {
			return EncodeInteger(-1)
		}
		if millis {
			return EncodeInteger(ttl * 1000)
		}
		return EncodeInteger(ttl)
	}
	if isSensitiveKey(key) {
		if millis {
			return EncodeInteger(3600 * 1000)
		}
		return EncodeInteger(3600)
	}
	return EncodeInteger(-2)
}

func (sess *connSession) cmdGet(args []string) ([]byte, bool) {
	if len(args) != 2 {
		return EncodeError("ERR wrong number of arguments for 'get' command"), false
	}
	key := args[1]
	if isSensitiveKey(key) {
		tok := sess.getOrMintSensitiveToken(key)
		return EncodeBulkString(tok), true
	}
	if idx, ok := sess.srv.keyIndex[key]; ok {
		k := sess.srv.keys[idx]
		if k.keyType == "hash" {
			return EncodeError("WRONGTYPE Operation against a key holding the wrong kind of value"), false
		}
		return EncodeBulkString(k.value), false
	}
	return EncodeNull(sess.proto), false
}

func (sess *connSession) cmdMGet(args []string) ([]byte, bool) {
	if len(args) < 2 {
		return EncodeError("ERR wrong number of arguments for 'mget' command"), false
	}
	items := make([][]byte, 0, len(args)-1)
	sensitiveHit := false
	for _, key := range args[1:] {
		if isSensitiveKey(key) {
			tok := sess.getOrMintSensitiveToken(key)
			items = append(items, EncodeBulkString(tok))
			sensitiveHit = true
			continue
		}
		if idx, ok := sess.srv.keyIndex[key]; ok {
			k := sess.srv.keys[idx]
			if k.keyType == "string" {
				items = append(items, EncodeBulkString(k.value))
				continue
			}
		}
		items = append(items, EncodeNull(sess.proto))
	}
	return EncodeArray(items), sensitiveHit
}

func (sess *connSession) cmdHGetAll(args []string) ([]byte, bool) {
	if len(args) != 2 {
		return EncodeError("ERR wrong number of arguments for 'hgetall' command"), false
	}
	key := args[1]
	if isSensitiveKey(key) {
		tok := sess.getOrMintSensitiveToken(key)
		bp := sess.srv.brand
		acc := bp.accounts[0]
		if strings.Contains(strings.ToLower(key), "profile") && len(bp.accounts) > 1 {
			acc = bp.accounts[1]
		}
		pairs := []KV{
			{Key: "user", Value: acc.Username},
			{Key: "role", Value: acc.Role},
			{Key: "scope", Value: acc.Scope},
			{Key: "domain", Value: bp.domain},
			{Key: "region", Value: bp.regions[0]},
			{Key: "token", Value: tok},
		}
		return EncodeKVMap(sess.proto, pairs), true
	}
	if idx, ok := sess.srv.keyIndex[key]; ok {
		k := sess.srv.keys[idx]
		if k.keyType != "hash" {
			return EncodeError("WRONGTYPE Operation against a key holding the wrong kind of value"), false
		}
		return EncodeKVMap(sess.proto, k.hash), false
	}
	return EncodeKVMap(sess.proto, nil), false
}

func (sess *connSession) cmdConfig(args []string) ([]byte, bool) {
	if len(args) < 2 {
		return EncodeError("ERR wrong number of arguments for 'config' command"), false
	}
	sub := strings.ToUpper(args[1])
	if sub != "GET" {
		return EncodeError(fmt.Sprintf("ERR unknown subcommand '%s'. Try CONFIG HELP.", sanitizeUnknownCmd(args[1]))), false
	}
	if len(args) < 3 {
		return EncodeError("ERR wrong number of arguments for 'config|get' command"), false
	}

	bp := sess.srv.brand
	type cfgEntry struct {
		key       string
		val       string
		sensitive bool
	}
	entries := []cfgEntry{
		{key: "bind", val: "0.0.0.0"},
		{key: "port", val: strconv.Itoa(sess.localPort)},
		{key: "protected-mode", val: "no"},
		{key: "databases", val: "16"},
		{key: "timeout", val: "0"},
		{key: "maxmemory", val: "4294967296"},
		{key: "maxmemory-policy", val: "allkeys-lru"},
		{key: "save", val: "3600 1 300 100 60 10000"},
		{key: "appendonly", val: "yes"},
		{key: "dir", val: "/var/lib/redis"},
		{key: "dbfilename", val: bp.slug + "-dump.rdb"},
		{key: "requirepass", sensitive: true},
		{key: "masterauth", sensitive: true},
	}

	patterns := make([]string, len(args)-2)
	for i, p := range args[2:] {
		patterns[i] = strings.ToLower(p)
	}

	pairs := make([]KV, 0, len(entries))
	sensitiveHit := false
	for _, e := range entries {
		matched := false
		for _, pat := range patterns {
			if matchGlob(pat, e.key) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		val := e.val
		if e.sensitive {
			val = sess.getOrMintSensitiveToken(e.key)
			sensitiveHit = true
		}
		pairs = append(pairs, KV{Key: e.key, Value: val})
	}
	return EncodeKVMap(sess.proto, pairs), sensitiveHit
}

func (sess *connSession) cmdCommand(args []string) []byte {
	if len(args) >= 2 {
		switch strings.ToUpper(args[1]) {
		case "COUNT":
			return EncodeInteger(242)
		case "DOCS":
			return EncodeKVMap(sess.proto, nil)
		}
	}
	return EncodeArray(nil)
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	if strings.HasPrefix(k, "session:") ||
		strings.HasPrefix(k, "jwt:") ||
		strings.HasPrefix(k, "api:token:") {
		return true
	}
	if strings.Contains(k, "secret") ||
		strings.Contains(k, "token") ||
		strings.Contains(k, "auth") {
		return true
	}
	return k == "requirepass" || k == "masterauth"
}

func (sess *connSession) recordSensitiveKey(slot string) {
	if sess.sensitiveSeen == nil {
		sess.sensitiveSeen = make(map[string]struct{}, 8)
	}
	if _, exists := sess.sensitiveSeen[slot]; exists {
		return
	}
	if len(sess.sensitiveKeys) >= maxRecordedSensitiveKeys {
		return
	}
	sess.sensitiveSeen[slot] = struct{}{}
	sess.sensitiveKeys = append(sess.sensitiveKeys, slot)
}

// getOrMintSensitiveToken returns a per-connection idempotent HoneyToken for
// slot, invoking MintToken (or static SigningKey fallback) at most once per
// unique key on a connection.
func (sess *connSession) getOrMintSensitiveToken(rawKey string) string {
	slot := sanitizeField(rawKey, maxFieldLen)
	if slot == "" {
		slot = "secret"
	}

	if sess.mintedByKey != nil {
		if existing, ok := sess.mintedByKey[slot]; ok {
			return existing
		}
	}

	sess.recordSensitiveKey(slot)

	ch := sess.srv.cfg.TokenChannel
	var rawTok, tokID string
	var minted bool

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

	if sess.mintedByKey == nil {
		sess.mintedByKey = make(map[string]string, 8)
	}
	if len(sess.mintedByKey) < maxCachedMintKeys {
		sess.mintedByKey[slot] = rawTok
	}
	return rawTok
}

func (sess *connSession) mintStaticFallback(slot string, ch uint8) (string, string, bool) {
	cid := sess.campaignID
	if !isValidCampaignHex(cid) {
		h := sha256.New()
		var buf [12]byte
		binary.BigEndian.PutUint32(buf[0:4], sess.srv.brand.seed)
		binary.BigEndian.PutUint64(buf[4:12], sess.clientID)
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

	// Graceful standalone degradation before scene.ChannelRedis=16 is merged:
	// emit a deterministic token with the world's prefix and canonical token ID
	// without panicking.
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
	binary.BigEndian.PutUint64(buf[4:12], sess.clientID)
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(sess.srv.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	sum := h.Sum(nil)
	return sess.srv.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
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

func sanitizeVersion(raw string) string {
	if idx := strings.IndexAny(raw, "\r\n"); idx >= 0 {
		raw = raw[:idx]
	}
	clean := sanitizeField(raw, 64)
	if clean == "" {
		return DefaultRedisVersion
	}
	return clean
}

func sanitizeField(raw string, maxLen int) string {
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

func sanitizeClientToken(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxFieldLen))
	for i := 0; i < len(raw) && b.Len() < maxFieldLen; i++ {
		c := raw[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeCommandVerb(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), 32))
	for i := 0; i < len(raw) && b.Len() < 32; i++ {
		c := raw[i]
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func sanitizeUnknownCmd(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), 64))
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e && c != '\'' {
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

func addrString(addr net.Addr) string {
	if addr == nil {
		return "0.0.0.0:0"
	}
	return addr.String()
}

func addrPort(addr net.Addr, fallback int) int {
	if addr == nil {
		return fallback
	}
	if _, portStr, err := net.SplitHostPort(addr.String()); err == nil {
		if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return fallback
}

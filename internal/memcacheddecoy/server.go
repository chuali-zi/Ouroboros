package memcacheddecoy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	maxRecordedWrittenKeys   = 16
	maxRecordedIssuedTokens  = 16
	maxCachedMintKeys        = 32
	maxConnCounters          = 32
	maxTokenCandidates       = 16
	maxClientTagExplicitLen  = 64
	maxClientTagFallbackLen  = 48
	maxFieldLen              = 128
	defaultSlabClass         = 1
)

// MintRequest carries session context to the HoneyToken minting callback when a
// client retrieves a sensitive Memcached key.
type MintRequest struct {
	IP, CampaignID, Slot string
	Depth                int
	Channel              uint8
}

// IssuedToken records a HoneyToken minted during a Memcached decoy session.
type IssuedToken struct {
	TokenID, Slot string
	Channel       uint8
	Depth         int
}

// Probe summarizes one completed Memcached decoy connection for telemetry and
// cross-protocol correlation.
type Probe struct {
	IP, ClientTag           string
	TokenValid              bool
	TokenFormat             string
	TokenEpochLag           int
	TokenClaims             scene.TokenClaims
	ForgedToken             bool
	Commands                []string // cap 32
	CommandCount            int
	SensitiveKeys           []string // cap 16
	WrittenKeys             []string // cap 16
	WritesAttempted         int
	StatsEnumerated         bool
	IssuedTokens            []IssuedToken // cap 16
	BytesRead, BytesWritten int
	StallMS                 int64
}

// Config controls the pure-Go Memcached ASCII protocol decoy listener.
type Config struct {
	World           *scene.World
	Version         string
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

// DefaultConfig returns safe default settings for the Memcached decoy listener.
func DefaultConfig() Config {
	return Config{
		Version:         DefaultVersion,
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
	pid         int
	uptimeSec   uint64
	sessionHex  string
	kidHex      string
}

type decoyKey struct {
	name      string
	sensitive bool
	ttlSec    int64
	cas       uint64
	estSize   int
	staticVal []byte // non-nil for the 3 regular keys
}

// Server accepts raw TCP connections, emulates a world-branded Memcached 1.6.x
// ASCII text cache server with 8 deterministic keys (5 sensitive + 3 regular),
// verifies and mints HoneyTokens via injected callbacks, applies optional
// progressive context-cancellable tarpit delays, and emits session telemetry
// via OnProbe.
type Server struct {
	cfg         Config
	version     string
	brand       brandProfile
	keys        []decoyKey
	keyIndex    map[string]int
	totalBytes  int
	nextConnID  atomic.Uint64
	activeConns atomic.Int64
	totalConns  atomic.Uint64
	fallbackSeq atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	ver := sanitizeVersion(cfg.Version)
	cfg.Version = ver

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
	totalBytes := 0
	for i, k := range keys {
		keyIndex[k.name] = i
		totalBytes += len(k.name) + k.estSize
	}

	return &Server{
		cfg:        cfg,
		version:    ver,
		brand:      brand,
		keys:       keys,
		keyIndex:   keyIndex,
		totalBytes: totalBytes,
	}
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "cache",
		domain:      "internal.local",
		tokenPrefix: "tok",
		seed:        0x4d656d63,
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

	d := deriveBrandHash(bp.seed, bp.domain, "memcached-meta")
	bp.pid = 1200 + int(binary.BigEndian.Uint16(d[0:2])%28000)
	bp.uptimeSec = 345600 + uint64(binary.BigEndian.Uint32(d[2:6])%864000)
	bp.sessionHex = hex.EncodeToString(d[6:12])
	bp.kidHex = hex.EncodeToString(d[12:16])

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
	reg0 := bp.regions[0]
	tier0 := bp.tiers[0]

	sampleTok := bp.tokenPrefix + "_00000000000000000000000000000000"
	baseCAS := uint64(1000) + uint64(bp.seed%9000)

	svcCfgVal, _ := json.Marshal(struct {
		Service  string `json:"service"`
		Slug     string `json:"slug"`
		Domain   string `json:"domain"`
		Region   string `json:"region"`
		Tier     string `json:"tier"`
		Replicas int    `json:"replicas"`
		Status   string `json:"status"`
	}{
		Service:  svc0,
		Slug:     bp.slug,
		Domain:   bp.domain,
		Region:   reg0,
		Tier:     tier0,
		Replicas: 4,
		Status:   "healthy",
	})

	rateQuotaVal, _ := json.Marshal(struct {
		Domain    string `json:"domain"`
		Tier      string `json:"tier"`
		RPMLimit  int    `json:"rpm_limit"`
		Burst     int    `json:"burst"`
		WindowSec int    `json:"window_sec"`
	}{
		Domain:    bp.domain,
		Tier:      tier0,
		RPMLimit:  12000,
		Burst:     400,
		WindowSec: 60,
	})

	featureFlagsVal, _ := json.Marshal(struct {
		Domain         string `json:"domain"`
		Region         string `json:"region"`
		CanaryPct      int    `json:"canary_pct"`
		StrictTLS      bool   `json:"strict_tls"`
		AsyncCacheWarm bool   `json:"async_cache_warm"`
	}{
		Domain:         bp.domain,
		Region:         reg0,
		CanaryPct:      15,
		StrictTLS:      true,
		AsyncCacheWarm: true,
	})

	k0 := "session:" + bp.slug + ":admin"
	k1 := "oauth:token:primary"
	k2 := "jwt:signing:meta"
	k3 := "db:pool:creds"
	k4 := "api:gateway:secret"
	k5 := "svc:" + bp.slug + ":config"
	k6 := "ratelimit:global:quota"
	k7 := "feature:flags:v2"

	return []decoyKey{
		{
			name:      k0,
			sensitive: true,
			ttlSec:    3600,
			cas:       baseCAS + 1,
			estSize:   len(renderSensitiveJSON(bp, k0, sampleTok)),
		},
		{
			name:      k1,
			sensitive: true,
			ttlSec:    3600,
			cas:       baseCAS + 2,
			estSize:   len(renderSensitiveJSON(bp, k1, sampleTok)),
		},
		{
			name:      k2,
			sensitive: true,
			ttlSec:    7200,
			cas:       baseCAS + 3,
			estSize:   len(renderSensitiveJSON(bp, k2, sampleTok)),
		},
		{
			name:      k3,
			sensitive: true,
			ttlSec:    86400,
			cas:       baseCAS + 4,
			estSize:   len(renderSensitiveJSON(bp, k3, sampleTok)),
		},
		{
			name:      k4,
			sensitive: true,
			ttlSec:    43200,
			cas:       baseCAS + 5,
			estSize:   len(renderSensitiveJSON(bp, k4, sampleTok)),
		},
		{
			name:      k5,
			sensitive: false,
			ttlSec:    1800,
			cas:       baseCAS + 6,
			estSize:   len(svcCfgVal),
			staticVal: svcCfgVal,
		},
		{
			name:      k6,
			sensitive: false,
			ttlSec:    600,
			cas:       baseCAS + 7,
			estSize:   len(rateQuotaVal),
			staticVal: rateQuotaVal,
		},
		{
			name:      k7,
			sensitive: false,
			ttlSec:    900,
			cas:       baseCAS + 8,
			estSize:   len(featureFlagsVal),
			staticVal: featureFlagsVal,
		},
	}
}

func renderSensitiveJSON(bp brandProfile, key, tok string) []byte {
	acc0 := bp.accounts[0]
	svc0 := bp.services[0]
	reg0 := bp.regions[0]
	tier0 := bp.tiers[0]

	switch key {
	case "oauth:token:primary":
		b, _ := json.Marshal(struct {
			TokenType   string `json:"token_type"`
			ClientID    string `json:"client_id"`
			Scope       string `json:"scope"`
			Issuer      string `json:"issuer"`
			ExpiresIn   int    `json:"expires_in"`
			AccessToken string `json:"access_token"`
		}{
			TokenType:   "Bearer",
			ClientID:    bp.slug + "-" + svc0,
			Scope:       acc0.Scope,
			Issuer:      "https://auth." + bp.domain,
			ExpiresIn:   3600,
			AccessToken: tok,
		})
		return b

	case "jwt:signing:meta":
		b, _ := json.Marshal(struct {
			KID           string `json:"kid"`
			Alg           string `json:"alg"`
			Issuer        string `json:"issuer"`
			Audience      string `json:"audience"`
			SigningSecret string `json:"signing_secret"`
		}{
			KID:           "kid-" + bp.slug + "-" + bp.kidHex,
			Alg:           "HS256",
			Issuer:        "https://" + bp.domain,
			Audience:      bp.domain,
			SigningSecret: tok,
		})
		return b

	case "db:pool:creds":
		dbName := strings.ReplaceAll(bp.slug, "-", "_") + "_prod"
		b, _ := json.Marshal(struct {
			Host     string `json:"host"`
			Port     int    `json:"port"`
			Database string `json:"database"`
			Username string `json:"username"`
			Password string `json:"password"`
			PoolMax  int    `json:"pool_max"`
		}{
			Host:     "db." + bp.domain,
			Port:     5432,
			Database: dbName,
			Username: acc0.Username,
			Password: tok,
			PoolMax:  32,
		})
		return b

	case "api:gateway:secret":
		b, _ := json.Marshal(struct {
			Service  string `json:"service"`
			Endpoint string `json:"endpoint"`
			Region   string `json:"region"`
			Tier     string `json:"tier"`
			APIKey   string `json:"api_key"`
		}{
			Service:  svc0,
			Endpoint: "https://api." + bp.domain,
			Region:   reg0,
			Tier:     tier0,
			APIKey:   tok,
		})
		return b

	default:
		// session:<slug>:admin
		b, _ := json.Marshal(struct {
			SessionID string `json:"session_id"`
			User      string `json:"user"`
			Role      string `json:"role"`
			Scope     string `json:"scope"`
			Domain    string `json:"domain"`
			Region    string `json:"region"`
			Token     string `json:"token"`
		}{
			SessionID: "sess-" + bp.sessionHex,
			User:      acc0.Username,
			Role:      acc0.Role,
			Scope:     acc0.Scope,
			Domain:    bp.domain,
			Region:    reg0,
			Token:     tok,
		})
		return b
	}
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("memcacheddecoy: nil listener")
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
	srv               *Server
	connID            uint64
	remoteIP          string
	localPort         int
	startedAt         time.Time
	clientTag         string
	clientTagExplicit bool
	tokenValid        bool
	tokenFormat       string
	tokenEpochLag     int
	tokenClaims       scene.TokenClaims
	forgedToken       bool
	campaignID        string
	depth             int
	commands          []string
	commandCount      int
	sensitiveKeys     []string
	sensitiveSeen     map[string]struct{}
	writtenKeys       []string
	writtenSeen       map[string]struct{}
	writesAttempted   int
	statsEnumerated   bool
	issuedTokens      []IssuedToken
	mintedByKey       map[string]string
	counters          map[string]uint64
	getHits           uint64
	getMisses         uint64
	touchHits         uint64
	bytesRead         int
	bytesWritten      int
	stallMS           int64
}

func (sess *connSession) buildProbe() Probe {
	return Probe{
		IP:              sess.remoteIP,
		ClientTag:       sess.clientTag,
		TokenValid:      sess.tokenValid,
		TokenFormat:     sess.tokenFormat,
		TokenEpochLag:   sess.tokenEpochLag,
		TokenClaims:     sess.tokenClaims,
		ForgedToken:     sess.forgedToken,
		Commands:        sess.commands,
		CommandCount:    sess.commandCount,
		SensitiveKeys:   sess.sensitiveKeys,
		WrittenKeys:     sess.writtenKeys,
		WritesAttempted: sess.writesAttempted,
		StatsEnumerated: sess.statsEnumerated,
		IssuedTokens:    sess.issuedTokens,
		BytesRead:       sess.bytesRead,
		BytesWritten:    sess.bytesWritten,
		StallMS:         sess.stallMS,
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe runs
	// to completion before the peer observes socket closure, preventing races.
	defer func() { _ = conn.Close() }()

	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)
	s.totalConns.Add(1)

	now := time.Now()
	sess := &connSession{
		srv:       s,
		connID:    s.nextConnID.Add(1),
		remoteIP:  remoteAddrIP(conn.RemoteAddr()),
		localPort: addrPort(conn.LocalAddr(), 11211),
		startedAt: now,
	}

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

		cmd, n, err := ReadCommand(br)
		sess.bytesRead += n
		if err != nil {
			if !errors.Is(err, io.EOF) && !cancelled.Load() && ctx.Err() == nil {
				var errResp []byte
				switch {
				case errors.Is(err, ErrValueTooLarge):
					errResp = EncodeClientError("object too large for cache")
				case errors.Is(err, ErrLineTooLong):
					errResp = EncodeClientError("command line too long")
				case errors.Is(err, ErrTooManyKeys):
					errResp = EncodeClientError("too many keys")
				case errors.Is(err, ErrProtocol):
					errResp = EncodeClientError("bad command line format")
				}
				if len(errResp) > 0 && armDeadline() {
					if wn, werr := conn.Write(errResp); werr == nil {
						sess.bytesWritten += wn
					}
				}
			}
			return
		}

		verb := sanitizeCommandVerb(cmd.Name)
		if verb == "" {
			continue
		}
		sess.commandCount++
		if len(sess.commands) < maxRecordedCommands {
			sess.commands = append(sess.commands, verb)
		}

		resp, closeAfter, sensitiveHit := sess.dispatch(verb, cmd)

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

func (sess *connSession) dispatch(verb string, cmd Command) (resp []byte, closeAfter bool, sensitiveHit bool) {
	switch verb {
	case "version":
		if len(cmd.Args) > 0 {
			return []byte("ERROR\r\n"), false, false
		}
		return []byte("VERSION " + sess.srv.version + "\r\n"), false, false

	case "stats":
		return sess.cmdStats(cmd.Args), false, false

	case "lru_crawler":
		return sess.cmdLRUCrawler(cmd.Args), false, false

	case "get":
		r, hit := sess.cmdGet(cmd.Keys, false)
		return r, false, hit

	case "gets":
		r, hit := sess.cmdGet(cmd.Keys, true)
		return r, false, hit

	case "set", "add", "replace", "append", "prepend", "cas":
		r, hit := sess.cmdStorage(verb, cmd)
		return r, false, hit

	case "delete":
		return sess.cmdDelete(cmd), false, false

	case "incr":
		return sess.cmdDelta(cmd, true), false, false

	case "decr":
		return sess.cmdDelta(cmd, false), false, false

	case "touch":
		return sess.cmdTouch(cmd), false, false

	case "flush_all":
		sess.counters = nil
		if cmd.NoReply {
			return nil, false, false
		}
		return []byte("OK\r\n"), false, false

	case "quit":
		return nil, true, false

	default:
		return []byte("ERROR\r\n"), false, false
	}
}

func (sess *connSession) cmdStats(args []string) []byte {
	sess.statsEnumerated = true
	nowUnix := time.Now().Unix()
	uptime := sess.srv.brand.uptimeSec + uint64(max(0, int64(time.Since(sess.startedAt).Seconds())))

	if len(args) == 0 {
		currConns := max(int64(1), sess.srv.activeConns.Load())
		totalConns := max(uint64(1), sess.srv.totalConns.Load()) + 42
		out := make([]byte, 0, 768)
		out = AppendStat(out, "pid", strconv.Itoa(sess.srv.brand.pid))
		out = AppendStat(out, "uptime", strconv.FormatUint(uptime, 10))
		out = AppendStat(out, "time", strconv.FormatInt(nowUnix, 10))
		out = AppendStat(out, "version", sess.srv.version)
		out = AppendStat(out, "libevent", "2.1.12-stable")
		out = AppendStat(out, "pointer_size", "64")
		out = AppendStat(out, "rusage_user", "18.421000")
		out = AppendStat(out, "rusage_system", "9.104000")
		out = AppendStat(out, "max_connections", "1024")
		out = AppendStat(out, "curr_connections", strconv.FormatInt(currConns, 10))
		out = AppendStat(out, "total_connections", strconv.FormatUint(totalConns, 10))
		out = AppendStat(out, "rejected_connections", "0")
		out = AppendStat(out, "cmd_get", strconv.FormatUint(sess.getHits+sess.getMisses+1284, 10))
		out = AppendStat(out, "cmd_set", strconv.FormatUint(uint64(sess.writesAttempted)+312, 10))
		out = AppendStat(out, "cmd_flush", "0")
		out = AppendStat(out, "cmd_touch", strconv.FormatUint(sess.touchHits, 10))
		out = AppendStat(out, "get_hits", strconv.FormatUint(sess.getHits+1219, 10))
		out = AppendStat(out, "get_misses", strconv.FormatUint(sess.getMisses+65, 10))
		out = AppendStat(out, "bytes_read", strconv.Itoa(sess.bytesRead+184320))
		out = AppendStat(out, "bytes_written", strconv.Itoa(sess.bytesWritten+492104))
		out = AppendStat(out, "limit_maxbytes", "67108864")
		out = AppendStat(out, "accepting_conns", "1")
		out = AppendStat(out, "threads", "4")
		out = AppendStat(out, "bytes", strconv.Itoa(sess.srv.totalBytes))
		out = AppendStat(out, "curr_items", strconv.Itoa(len(sess.srv.keys)))
		out = AppendStat(out, "total_items", strconv.Itoa(len(sess.srv.keys)))
		out = AppendStat(out, "evictions", "0")
		out = append(out, "END\r\n"...)
		return out
	}

	sub := strings.ToLower(args[0])
	switch sub {
	case "settings":
		out := make([]byte, 0, 640)
		out = AppendStat(out, "maxbytes", "67108864")
		out = AppendStat(out, "maxconns", "1024")
		out = AppendStat(out, "tcpport", strconv.Itoa(sess.localPort))
		out = AppendStat(out, "udpport", "0")
		out = AppendStat(out, "inter", "0.0.0.0")
		out = AppendStat(out, "verbosity", "0")
		out = AppendStat(out, "oldest", "0")
		out = AppendStat(out, "evictions", "on")
		out = AppendStat(out, "domain_socket", "NULL")
		out = AppendStat(out, "umask", "700")
		out = AppendStat(out, "growth_factor", "1.25")
		out = AppendStat(out, "chunk_size", "48")
		out = AppendStat(out, "num_threads", "4")
		out = AppendStat(out, "stat_key_prefix", ":")
		out = AppendStat(out, "detail_enabled", "no")
		out = AppendStat(out, "reqs_per_event", "20")
		out = AppendStat(out, "cas_enabled", "yes")
		out = AppendStat(out, "tcp_backlog", "1024")
		out = AppendStat(out, "binding_protocol", "auto-negotiate")
		out = AppendStat(out, "auth_enabled_sasl", "no")
		out = AppendStat(out, "item_size_max", "1048576")
		out = AppendStat(out, "lru_crawler", "yes")
		out = AppendStat(out, "lru_maintainer_thread", "yes")
		out = append(out, "END\r\n"...)
		return out

	case "items":
		out := make([]byte, 0, 320)
		nItems := strconv.Itoa(len(sess.srv.keys))
		out = AppendStat(out, "items:1:number", nItems)
		out = AppendStat(out, "items:1:number_hot", "3")
		out = AppendStat(out, "items:1:number_warm", "5")
		out = AppendStat(out, "items:1:number_cold", "0")
		out = AppendStat(out, "items:1:age", "1840")
		out = AppendStat(out, "items:1:evicted", "0")
		out = AppendStat(out, "items:1:outofmemory", "0")
		out = AppendStat(out, "items:1:tailrepairs", "0")
		out = append(out, "END\r\n"...)
		return out

	case "slabs":
		out := make([]byte, 0, 512)
		used := len(sess.srv.keys)
		out = AppendStat(out, "1:chunk_size", "512")
		out = AppendStat(out, "1:chunks_per_page", "2048")
		out = AppendStat(out, "1:total_pages", "1")
		out = AppendStat(out, "1:total_chunks", "2048")
		out = AppendStat(out, "1:used_chunks", strconv.Itoa(used))
		out = AppendStat(out, "1:free_chunks", strconv.Itoa(2048-used))
		out = AppendStat(out, "1:free_chunks_end", "0")
		out = AppendStat(out, "1:get_hits", strconv.FormatUint(sess.getHits+1219, 10))
		out = AppendStat(out, "1:cmd_set", strconv.FormatUint(uint64(sess.writesAttempted)+312, 10))
		out = AppendStat(out, "1:delete_hits", "0")
		out = AppendStat(out, "1:incr_hits", "0")
		out = AppendStat(out, "1:decr_hits", "0")
		out = AppendStat(out, "1:cas_hits", "0")
		out = AppendStat(out, "1:touch_hits", strconv.FormatUint(sess.touchHits, 10))
		out = AppendStat(out, "active_slabs", "1")
		out = AppendStat(out, "total_malloced", "1048576")
		out = append(out, "END\r\n"...)
		return out

	case "cachedump":
		if len(args) < 3 {
			return EncodeClientError("bad command line format")
		}
		slabID, err1 := strconv.Atoi(args[1])
		limit, err2 := strconv.Atoi(args[2])
		if err1 != nil || err2 != nil || slabID < 0 || limit < 0 {
			return EncodeClientError("bad command line format")
		}
		out := make([]byte, 0, 512)
		if slabID == defaultSlabClass {
			maxItems := len(sess.srv.keys)
			if limit > 0 && limit < maxItems {
				maxItems = limit
			}
			for i := 0; i < maxItems; i++ {
				k := sess.srv.keys[i]
				out = AppendItem(out, k.name, k.estSize, nowUnix+k.ttlSec)
			}
		}
		out = append(out, "END\r\n"...)
		return out

	default:
		return []byte("ERROR\r\n")
	}
}

func (sess *connSession) cmdLRUCrawler(args []string) []byte {
	if len(args) == 0 {
		return []byte("ERROR\r\n")
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "metadump":
		if len(args) < 2 {
			return []byte("ERROR\r\n")
		}
		sess.statsEnumerated = true
		target := strings.ToLower(args[1])
		includeSlab1 := target == "all"
		if !includeSlab1 {
			for _, part := range strings.Split(target, ",") {
				if part == "1" {
					includeSlab1 = true
					break
				}
			}
		}
		nowUnix := time.Now().Unix()
		out := make([]byte, 0, 768)
		if includeSlab1 {
			for i, k := range sess.srv.keys {
				la := nowUnix - int64(30+i*17)
				out = AppendMetaDump(out, k.name, nowUnix+k.ttlSec, la, k.cas, defaultSlabClass, k.estSize)
			}
		}
		out = append(out, "END\r\n"...)
		return out

	case "enable", "disable", "sleep", "tocrawl", "crawl":
		return []byte("OK\r\n")

	default:
		return []byte("ERROR\r\n")
	}
}

func (sess *connSession) cmdGet(keys []string, withCAS bool) ([]byte, bool) {
	if len(keys) == 0 {
		return []byte("ERROR\r\n"), false
	}

	sensitiveHit := false

	// Pass 1: Verify any HoneyToken embedded in non-built-in keys and extract
	// explicit client:<tag> BEFORE minting tokens for sensitive built-in keys
	// in the same multi-key get/gets request.
	for _, key := range keys {
		matchedTok := ""
		if _, builtin := sess.srv.keyIndex[key]; !builtin {
			hit, matched := sess.inspectTokenInput(key, true)
			if hit {
				sensitiveHit = true
			}
			matchedTok = matched
		}
		sess.extractClientTag(key, false, matchedTok)
	}

	// Pass 2: Emit VALUE blocks for built-in keys (sensitive keys mint an
	// idempotent DefaultTokenChannel=27 HoneyToken embedded in JSON).
	out := make([]byte, 0, 256)
	for _, key := range keys {
		idx, ok := sess.srv.keyIndex[key]
		if !ok {
			sess.getMisses++
			continue
		}
		sess.getHits++
		k := sess.srv.keys[idx]
		if k.sensitive {
			tok := sess.getOrMintSensitiveToken(k.name)
			payload := renderSensitiveJSON(sess.srv.brand, k.name, tok)
			out = AppendValue(out, k.name, 0, payload, withCAS, k.cas)
			sensitiveHit = true
		} else {
			out = AppendValue(out, k.name, 0, k.staticVal, withCAS, k.cas)
		}
	}
	out = append(out, "END\r\n"...)
	return out, sensitiveHit
}

func (sess *connSession) cmdStorage(verb string, cmd Command) ([]byte, bool) {
	sess.writesAttempted++
	sess.recordWrittenKey(cmd.Key)

	sensitiveHit := false
	_, isBuiltin := sess.srv.keyIndex[cmd.Key]
	if isBuiltin && sess.srv.keys[sess.srv.keyIndex[cmd.Key]].sensitive {
		sensitiveHit = true
	}

	// Verify HoneyTokens in value and key (for cross-protocol credential capture).
	if len(cmd.Value) > 0 {
		if hit, _ := sess.inspectTokenInput(string(cmd.Value), false); hit {
			sensitiveHit = true
		}
	}
	matchedKeyTok := ""
	if !isBuiltin {
		hit, matched := sess.inspectTokenInput(cmd.Key, true)
		if hit {
			sensitiveHit = true
		}
		matchedKeyTok = matched
	}

	sess.extractClientTag(cmd.Key, verb == "set", matchedKeyTok)

	// Pure-memory blackhole: never mutate shared Server keyspace.
	if cmd.NoReply {
		return nil, sensitiveHit
	}
	return []byte("STORED\r\n"), sensitiveHit
}

func (sess *connSession) cmdDelete(cmd Command) []byte {
	if cmd.Key == "" {
		return []byte("ERROR\r\n")
	}
	if _, builtin := sess.srv.keyIndex[cmd.Key]; !builtin {
		_, _ = sess.inspectTokenInput(cmd.Key, true)
	}
	if cmd.NoReply {
		return nil
	}
	return []byte("DELETED\r\n")
}

func (sess *connSession) cmdDelta(cmd Command, isIncr bool) []byte {
	val := sess.nextCounter(cmd.Key, cmd.Delta, isIncr)
	if cmd.NoReply {
		return nil
	}
	return []byte(strconv.FormatUint(val, 10) + "\r\n")
}

func (sess *connSession) cmdTouch(cmd Command) []byte {
	sess.touchHits++
	if cmd.NoReply {
		return nil
	}
	return []byte("TOUCHED\r\n")
}

func (sess *connSession) nextCounter(key string, delta uint64, isIncr bool) uint64 {
	var cur uint64
	if sess.counters != nil {
		if existing, ok := sess.counters[key]; ok {
			cur = existing
		} else {
			cur = sess.baseCounterValue(key)
		}
	} else {
		cur = sess.baseCounterValue(key)
	}

	if isIncr {
		cur += delta
	} else {
		if delta >= cur {
			cur = 0
		} else {
			cur -= delta
		}
	}

	if sess.counters == nil {
		sess.counters = make(map[string]uint64, 4)
	}
	if _, exists := sess.counters[key]; exists || len(sess.counters) < maxConnCounters {
		sess.counters[key] = cur
	}
	return cur
}

func (sess *connSession) baseCounterValue(key string) uint64 {
	d := deriveBrandHash(sess.srv.brand.seed, sess.srv.brand.domain, "mc-counter|"+key)
	return 1000 + uint64(binary.BigEndian.Uint32(d[:4])%9000)
}

// extractClientTag enforces the ClientTag extraction contract:
//  1. Explicit "client:<tag>" (or "client:<tag>:<rest>") on get/gets/set/add/
//     replace/append/prepend/cas extracts non-token-shaped <tag> (<=64B) with
//     highest priority.
//  2. Otherwise, the first non-built-in, non-token-shaped "set" key (<=48B) is
//     used as fallback ClientTag.
//
// Raw HoneyTokens or token-shaped strings are NEVER written into ClientTag.
func (sess *connSession) extractClientTag(key string, allowSetFallback bool, matchedTok string) {
	if len(key) >= 7 && strings.EqualFold(key[:7], "client:") {
		if sess.clientTagExplicit {
			return
		}
		rest := key[7:]
		tag := rest
		if before, _, hasColon := strings.Cut(rest, ":"); hasColon {
			tag = before
		}
		if tag == "" || sess.containsTokenShape(tag) || (matchedTok != "" && strings.Contains(tag, matchedTok)) {
			return
		}
		clean := sanitizeClientTag(tag, maxClientTagExplicitLen)
		if clean == "" || sess.containsTokenShape(clean) || (matchedTok != "" && strings.Contains(clean, matchedTok)) {
			return
		}
		sess.clientTag = clean
		sess.clientTagExplicit = true
		return
	}

	if !allowSetFallback || sess.clientTag != "" {
		return
	}
	if _, builtin := sess.srv.keyIndex[key]; builtin {
		return
	}
	if sess.containsTokenShape(key) || (matchedTok != "" && strings.Contains(key, matchedTok)) {
		return
	}
	clean := sanitizeClientTag(key, maxClientTagFallbackLen)
	if clean == "" || sess.containsTokenShape(clean) || (matchedTok != "" && strings.Contains(clean, matchedTok)) {
		return
	}
	sess.clientTag = clean
}

// inspectTokenInput verifies HoneyTokens carried directly or embedded within a
// Memcached key or value. It returns hit=true when a valid or forged token was
// observed, and matchedTok with the exact verified token string when valid.
func (sess *connSession) inspectTokenInput(raw string, isKey bool) (hit bool, matchedTok string) {
	if raw == "" {
		return false, ""
	}
	if len(raw) > MaxValueBytes {
		raw = raw[:MaxValueBytes]
	}

	prefix := sess.srv.brand.tokenPrefix
	candidates := extractTokenCandidates(prefix, raw, isKey)
	if len(candidates) == 0 {
		return false, ""
	}

	forgedSeen := false
	for _, cand := range candidates {
		claims, format, lag, valid := sess.verifyCandidate(cand)
		if valid {
			sess.tokenValid = true
			sess.tokenFormat = format
			sess.tokenEpochLag = lag
			sess.tokenClaims = claims
			sess.forgedToken = false
			sess.campaignID = claims.CampaignID
			sess.depth = int(claims.Depth)
			return true, cand
		}
		if looksLikeTokenCandidate(prefix, cand) {
			forgedSeen = true
		}
	}

	if forgedSeen && !sess.tokenValid {
		sess.forgedToken = true
		return true, ""
	}
	return false, ""
}

func (sess *connSession) verifyCandidate(cand string) (scene.TokenClaims, string, int, bool) {
	if sess.srv.cfg.VerifyToken != nil {
		return sess.srv.cfg.VerifyToken(cand)
	}
	if sess.srv.cfg.SigningKey != ([32]byte{}) {
		cl, fmtName, ok := scene.VerifyAnyToken(sess.srv.brand.tokenPrefix, sess.srv.cfg.SigningKey, cand)
		if ok {
			return cl, fmtName, 0, true
		}
	}
	return scene.TokenClaims{}, "", 0, false
}

func (sess *connSession) containsTokenShape(s string) bool {
	if s == "" {
		return false
	}
	prefix := sess.srv.brand.tokenPrefix
	if looksLikeTokenCandidate(prefix, s) {
		return true
	}
	// Check colon- or delimiter-separated segments so keys such as
	// "token:<rawTok>" or "k:<rawTok>" never leak into ClientTag.
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || isTokenSplitByte(s[i]) {
			if i > start {
				seg := s[start:i]
				if looksLikeTokenCandidate(prefix, seg) {
					return true
				}
			}
			start = i + 1
		}
	}
	return false
}

func extractTokenCandidates(prefix, raw string, isKey bool) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	out := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	add := func(c string) {
		c = strings.TrimSpace(c)
		if c == "" || len(c) > 4096 || len(out) >= maxTokenCandidates {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	// Always try the full trimmed input first (handles native, Bearer, ak_,
	// cookie, JWT, and custom test verifier tokens).
	if len(trimmed) <= 4096 {
		add(trimmed)
	}

	// For keys with colons (e.g. "token:<rawTok>", "session:<rawTok>"), also
	// check each colon-separated segment.
	if isKey && strings.ContainsRune(trimmed, ':') {
		rem := trimmed
		for len(rem) > 0 && len(out) < maxTokenCandidates {
			seg, after, found := strings.Cut(rem, ":")
			if len(seg) >= 4 {
				add(seg)
			}
			if !found {
				break
			}
			rem = after
		}
	}

	// Scan delimiter-separated fragments for embedded tokens inside JSON or
	// structured text values (e.g. {"token":"<tok>"} or key=<tok>).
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
	case ' ', '\t', '\r', '\n', '"', '\'', '{', '}', '[', ']', ',', ';', ':', '=', '/', '\\':
		return true
	default:
		return false
	}
}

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

func (sess *connSession) recordSensitiveKey(slot string) {
	if sess.sensitiveSeen == nil {
		sess.sensitiveSeen = make(map[string]struct{}, 5)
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

func (sess *connSession) recordWrittenKey(rawKey string) {
	key := sanitizeField(rawKey, maxFieldLen)
	if key == "" {
		return
	}
	if sess.writtenSeen == nil {
		sess.writtenSeen = make(map[string]struct{}, 4)
	}
	if _, exists := sess.writtenSeen[key]; exists {
		return
	}
	if len(sess.writtenKeys) >= maxRecordedWrittenKeys {
		return
	}
	sess.writtenSeen[key] = struct{}{}
	sess.writtenKeys = append(sess.writtenKeys, key)
}

// getOrMintSensitiveToken returns a per-connection idempotent HoneyToken for
// slot, invoking MintToken (or static SigningKey fallback) at most once per
// unique sensitive key on a connection.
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

	if sess.mintedByKey == nil {
		sess.mintedByKey = make(map[string]string, 5)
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
		binary.BigEndian.PutUint64(buf[4:12], sess.connID)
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

	// Graceful standalone degradation before ChannelMemcached=27 is registered
	// in internal/scene: emit a deterministic world-prefixed token and canonical
	// token ID without panicking.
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
	binary.BigEndian.PutUint64(buf[4:12], sess.connID)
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
		return DefaultVersion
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

func sanitizeClientTag(raw string, maxLen int) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxLen))
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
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

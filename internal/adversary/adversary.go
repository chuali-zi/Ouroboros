package adversary

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/amqpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/edge"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/forensics"
	"github.com/chuali-zi/Ouroboros/internal/grpcdecoy"
	"github.com/chuali-zi/Ouroboros/internal/kafkadecoy"
	"github.com/chuali-zi/Ouroboros/internal/ldapdecoy"
	"github.com/chuali-zi/Ouroboros/internal/memcacheddecoy"
	"github.com/chuali-zi/Ouroboros/internal/modbusdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mongodecoy"
	"github.com/chuali-zi/Ouroboros/internal/mqttdecoy"
	"github.com/chuali-zi/Ouroboros/internal/mysqldecoy"
	"github.com/chuali-zi/Ouroboros/internal/natsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/pgdecoy"
	"github.com/chuali-zi/Ouroboros/internal/redisdecoy"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/smtpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
)

const (
	// DefaultSeed is the deterministic default seed when Options.Seed is zero.
	DefaultSeed uint64 = 530

	// DefaultTimeout is the default end-to-end gauntlet timeout when Options.Timeout <= 0.
	DefaultTimeout = 30 * time.Second

	// MinTimeout is the minimum clamped gauntlet timeout.
	MinTimeout = 1 * time.Second

	// MaxTimeout is the maximum clamped gauntlet timeout.
	MaxTimeout = 120 * time.Second

	gauntletAllowlistCIDR = "10.240.0.0/24"
	gauntletAutoBurst     = 5
	gauntletMaxDepth      = 4
	maxHTTPBodyBytes      = 1 << 20
	mockOriginHeader      = "X-Mock-Origin"
	mockOriginValue       = "prod-origin"
	edgeActionShadow      = "shadow_divert"
)

// Options configures an autonomous adversary gauntlet run.
type Options struct {
	ScenarioRaw []byte
	Seed        uint64
	Timeout     time.Duration
}

// Validate checks ScenarioRaw bounds, UTF-8 validity, and scenario compilation.
// Seed==0 defaults to 530 and Timeout<=0 defaults to 30s (clamped to 1s..120s)
// when Run executes.
func (o Options) Validate() error {
	if len(o.ScenarioRaw) > scene.MaxConfigBytes {
		return fmt.Errorf("adversary: scenario exceeds %d byte limit", scene.MaxConfigBytes)
	}
	if len(o.ScenarioRaw) > 0 {
		if !utf8.Valid(o.ScenarioRaw) {
			return errors.New("adversary: scenario must be valid UTF-8")
		}
		if _, err := scene.Compile(o.ScenarioRaw); err != nil {
			return fmt.Errorf("adversary: invalid scenario: %w", err)
		}
	}
	return nil
}

func (o Options) resolved() Options {
	out := o
	if out.Seed == 0 {
		out.Seed = DefaultSeed
	}
	switch {
	case out.Timeout <= 0:
		out.Timeout = DefaultTimeout
	case out.Timeout < MinTimeout:
		out.Timeout = MinTimeout
	case out.Timeout > MaxTimeout:
		out.Timeout = MaxTimeout
	}
	return out
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (sb *syncBuffer) Write(p []byte) (int, error) {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.buf.Write(p)
}

func (sb *syncBuffer) Bytes() []byte {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	out := make([]byte, sb.buf.Len())
	copy(out, sb.buf.Bytes())
	return out
}

type simWorker struct {
	IP string
	UA string
}

type httpReply struct {
	Status  int
	Headers http.Header
	Body    []byte
}

type gauntletStack struct {
	world       *scene.World
	host        string
	tokenPrefix string
	seed        uint64

	store  *engine.Store
	logBuf *syncBuffer

	siteSrv   *http.Server
	consSrv   *http.Server
	originSrv *http.Server
	edgeSrv   *http.Server
	srvWG     sync.WaitGroup

	edgeProxy     *edge.Proxy
	consoleClient *edge.ConsoleClient
	stopSSE       func()

	siteURL    string
	consoleURL string
	consoleKey string
	originURL  string
	edgeURL    string
	edgeAddr   string

	originHits atomic.Uint64

	redisAddr     string
	pgAddr        string
	mysqlAddr     string
	ldapAddr      string
	memcachedAddr string
	smtpAddr      string
	dnsAddr       string
	amqpAddr      string
	grpcAddr      string
	mqttAddr      string
	socksAddr     string
	mongoAddr     string
	kafkaAddr     string
	natsAddr      string
	modbusAddr    string

	decoyCancel context.CancelFunc
	decoyDones  []chan error

	httpClient *http.Client

	shutOnce  sync.Once
	closeOnce sync.Once
}

func startGauntletStack(ctx context.Context, world *scene.World, seed uint64) (*gauntletStack, error) {
	secretSum := sha256.Sum256([]byte(fmt.Sprintf("ouroboros-gauntlet-v1-secret-%d", seed)))
	keySum := sha256.Sum256([]byte(fmt.Sprintf("ouroboros-gauntlet-v1-console-key-%d", seed)))
	consoleKey := hex.EncodeToString(keySum[:])

	limits := engine.Defaults()
	limits.Campaigns = 128
	limits.MaxDepth = gauntletMaxDepth
	limits.Events = 4096
	limits.DelayMin = 0
	limits.DelayMax = 0
	limits.TrustProxy = true

	logBuf := &syncBuffer{}
	store, err := engine.New(world, limits, engine.Options{
		InstanceSecret:   secretSum[:],
		DeterministicIDs: true,
		LogWriter:        logBuf,
		LogFormat:        engine.LogFormatJSONL,
	})
	if err != nil {
		return nil, fmt.Errorf("create engine store: %w", err)
	}

	host := world.Domain()
	if hs := world.Hosts(); len(hs) > 0 && hs[0] != "" {
		host = hs[0]
	}

	st := &gauntletStack{
		world:       world,
		host:        host,
		tokenPrefix: world.TokenPrefix(),
		seed:        seed,
		store:       store,
		logBuf:      logBuf,
		consoleKey:  consoleKey,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: (&net.Dialer{
					Timeout:   2 * time.Second,
					KeepAlive: 15 * time.Second,
				}).DialContext,
				MaxIdleConns:        64,
				MaxIdleConnsPerHost: 32,
				IdleConnTimeout:     30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}

	fail := func(err error) (*gauntletStack, error) {
		st.shutdownNetwork()
		st.closeStore()
		return nil, err
	}

	startHTTP := func(h http.Handler) (*http.Server, string, error) {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			return nil, "", lerr
		}
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
		}
		st.srvWG.Add(1)
		go func() {
			defer st.srvWG.Done()
			_ = srv.Serve(ln)
		}()
		return srv, ln.Addr().String(), nil
	}

	// 1. Real Site decoy listener.
	var siteAddr string
	st.siteSrv, siteAddr, err = startHTTP(site.New(store))
	if err != nil {
		return fail(fmt.Errorf("start site listener: %w", err))
	}
	st.siteURL = "http://" + siteAddr

	// 2. Real Console listener.
	cons, err := console.New(store, st.siteURL, consoleKey, Version)
	if err != nil {
		return fail(fmt.Errorf("create console: %w", err))
	}
	var consAddr string
	st.consSrv, consAddr, err = startHTTP(cons)
	if err != nil {
		return fail(fmt.Errorf("start console listener: %w", err))
	}
	st.consoleURL = "http://" + consAddr

	// 3. Local Mock Production Origin listener.
	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.originHits.Add(1)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set(mockOriginHeader, mockOriginValue)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"origin": "prod",
			"status": "ok",
			"method": r.Method,
			"path":   r.URL.Path,
		})
	})
	var originAddr string
	st.originSrv, originAddr, err = startHTTP(originHandler)
	if err != nil {
		return fail(fmt.Errorf("start mock origin listener: %w", err))
	}
	st.originURL = "http://" + originAddr

	// 4. Real Edge ConsoleClient (HTTP RPC + live SSE verdict bus).
	st.consoleClient, err = edge.NewConsoleClient(st.consoleURL, consoleKey, 200*time.Millisecond, nil)
	if err != nil {
		return fail(fmt.Errorf("create edge console client: %w", err))
	}
	st.stopSSE = st.consoleClient.StartSSE(ctx)

	// Wait briefly for the loopback SSE subscriber to receive event: ready.
	sseDeadline := time.Now().Add(500 * time.Millisecond)
	for !st.consoleClient.SSEConnected() && time.Now().Before(sseDeadline) {
		if ctx.Err() != nil {
			return fail(ctx.Err())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !st.consoleClient.SSEConnected() {
		return fail(errors.New("edge console SSE stream failed to become ready"))
	}

	// 5. Real Edge Proxy (Allowlist + BurstTracker + Breaker + ConsoleClient SSE + ShadowDiverts).
	allowlist, err := edge.ParseAllowlist([]string{gauntletAllowlistCIDR})
	if err != nil {
		return fail(fmt.Errorf("parse edge allowlist: %w", err))
	}
	st.edgeProxy, err = edge.NewProxy(edge.ProxyConfig{
		OriginURL:        st.originURL,
		DecoyURL:         st.siteURL,
		Policy:           buildGauntletEdgePolicy(world),
		Console:          st.consoleClient,
		Breaker:          edge.NewBreaker(64, 5*time.Minute, nil),
		Mode:             edge.ModeEnforce,
		TokenPrefix:      st.tokenPrefix,
		Allowlist:        allowlist,
		TrustProxy:       true,
		DecoyTimeout:     5 * time.Second,
		TarpitMin:        0,
		TarpitMax:        0,
		AutoDivertBurst:  gauntletAutoBurst,
		AutoDivertWindow: 10 * time.Second,
		AutoDivertTTL:    60 * time.Second,
	})
	if err != nil {
		return fail(fmt.Errorf("create edge proxy: %w", err))
	}
	st.edgeSrv, st.edgeAddr, err = startHTTP(st.edgeProxy)
	if err != nil {
		return fail(fmt.Errorf("start edge listener: %w", err))
	}
	st.edgeURL = "http://" + st.edgeAddr

	// 6. All 15 real loopback wire-protocol decoys bound to the same engine.Store.
	decoyCtx, decoyCancel := context.WithCancel(ctx)
	st.decoyCancel = decoyCancel

	verifyFn := func(raw string) (scene.TokenClaims, string, int, bool) {
		return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
	}

	// 6a. Redis RESP2/RESP3 decoy
	rln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen redis decoy: %w", err))
	}
	st.redisAddr = rln.Addr().String()
	rcfg := redisdecoy.DefaultConfig()
	rcfg.World = world
	rcfg.DelayMin = 0
	rcfg.DelayMax = 0
	rcfg.TokenChannel = scene.ChannelRedis
	rcfg.VerifyToken = verifyFn
	rcfg.MintToken = func(req redisdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelRedis
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	rcfg.OnProbe = func(p redisdecoy.Probe) {
		_, _ = store.RecordRedisProbe(redisProbeToEngine(p))
	}
	rsrv := redisdecoy.New(rcfg)
	rdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, rdone)
	go func() { rdone <- rsrv.Serve(decoyCtx, rln) }()

	// 6b. PostgreSQL v3.0 decoy
	pln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen pg decoy: %w", err))
	}
	st.pgAddr = pln.Addr().String()
	pcfg := pgdecoy.DefaultConfig()
	pcfg.World = world
	pcfg.DelayMin = 0
	pcfg.DelayMax = 0
	pcfg.TokenChannel = scene.ChannelPostgres
	pcfg.VerifyToken = verifyFn
	pcfg.MintToken = func(req pgdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelPostgres
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	pcfg.OnProbe = func(p pgdecoy.Probe) {
		_, _ = store.RecordPGProbe(pgProbeToEngine(p))
	}
	psrv := pgdecoy.New(pcfg)
	pdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, pdone)
	go func() { pdone <- psrv.Serve(decoyCtx, pln) }()

	// 6c. MySQL Protocol v10 decoy
	mln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen mysql decoy: %w", err))
	}
	st.mysqlAddr = mln.Addr().String()
	mcfg := mysqldecoy.DefaultConfig()
	mcfg.World = world
	mcfg.DelayMin = 0
	mcfg.DelayMax = 0
	mcfg.TokenChannel = scene.ChannelMySQL
	mcfg.VerifyToken = verifyFn
	mcfg.MintToken = func(req mysqldecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelMySQL
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	mcfg.OnProbe = func(p mysqldecoy.Probe) {
		_, _ = store.RecordMySQLProbe(mysqlProbeToEngine(p))
	}
	msrv := mysqldecoy.New(mcfg)
	mdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, mdone)
	go func() { mdone <- msrv.Serve(decoyCtx, mln) }()

	// 6d. LDAPv3 ASN.1 BER decoy
	lln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen ldap decoy: %w", err))
	}
	st.ldapAddr = lln.Addr().String()
	lcfg := ldapdecoy.DefaultConfig()
	lcfg.World = world
	lcfg.DelayMin = 0
	lcfg.DelayMax = 0
	lcfg.TokenChannel = scene.ChannelLDAP
	lcfg.VerifyToken = verifyFn
	lcfg.MintToken = func(req ldapdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelLDAP
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	lcfg.OnProbe = func(p ldapdecoy.Probe) {
		_, _ = store.RecordLDAPProbe(ldapProbeToEngine(p))
	}
	lsrv := ldapdecoy.New(lcfg)
	ldone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, ldone)
	go func() { ldone <- lsrv.Serve(decoyCtx, lln) }()

	// 6e. Memcached ASCII cache decoy
	cln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen memcached decoy: %w", err))
	}
	st.memcachedAddr = cln.Addr().String()
	ccfg := memcacheddecoy.DefaultConfig()
	ccfg.World = world
	ccfg.DelayMin = 0
	ccfg.DelayMax = 0
	ccfg.TokenChannel = scene.ChannelMemcached
	ccfg.VerifyToken = verifyFn
	ccfg.MintToken = func(req memcacheddecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelMemcached
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	ccfg.OnProbe = func(p memcacheddecoy.Probe) {
		_, _ = store.RecordMemcachedProbe(memcachedProbeToEngine(p))
	}
	csrv := memcacheddecoy.New(ccfg)
	cdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, cdone)
	go func() { cdone <- csrv.Serve(decoyCtx, cln) }()

	// 6f. ESMTP/SMTP decoy
	sln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen smtp decoy: %w", err))
	}
	st.smtpAddr = sln.Addr().String()
	scfg := smtpdecoy.DefaultConfig()
	scfg.World = world
	scfg.DelayMin = 0
	scfg.DelayMax = 0
	scfg.TokenChannel = scene.ChannelSMTP
	scfg.VerifyToken = verifyFn
	scfg.MintToken = func(req smtpdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelSMTP
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	scfg.OnProbe = func(p smtpdecoy.Probe) {
		_, _ = store.RecordSMTPProbe(smtpProbeToEngine(p))
	}
	ssrv := smtpdecoy.New(scfg)
	sdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, sdone)
	go func() { sdone <- ssrv.Serve(decoyCtx, sln) }()

	// 6g. UDP DNS OOB canary decoy
	dpc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen dns decoy: %w", err))
	}
	st.dnsAddr = dpc.LocalAddr().String()
	dcfg := dnsdecoy.DefaultConfig()
	dcfg.World = world
	dcfg.RatePerIPPerSec = dnsdecoy.MaxRatePerIPPerSec
	dcfg.RateBurst = dnsdecoy.MaxRateBurst
	dcfg.TokenChannel = scene.ChannelDNS
	dcfg.VerifyToken = verifyFn
	dcfg.MintToken = func(req dnsdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelDNS
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	dcfg.OnProbe = func(p dnsdecoy.Probe) {
		_, _ = store.RecordDNSProbe(dnsProbeToEngine(p))
	}
	dsrv := dnsdecoy.New(dcfg)
	ddone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, ddone)
	go func() { ddone <- dsrv.Serve(decoyCtx, dpc) }()

	// 6h. AMQP 0-9-1 / RabbitMQ decoy
	aln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen amqp decoy: %w", err))
	}
	st.amqpAddr = aln.Addr().String()
	acfg := amqpdecoy.DefaultConfig()
	acfg.World = world
	acfg.DelayMin = 0
	acfg.DelayMax = 0
	acfg.TokenChannel = scene.ChannelAMQP
	acfg.VerifyToken = verifyFn
	acfg.MintToken = func(req amqpdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelAMQP
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	acfg.OnProbe = func(p amqpdecoy.Probe) {
		_, _ = store.RecordAMQPProbe(amqpProbeToEngine(p))
	}
	asrv := amqpdecoy.New(acfg)
	adone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, adone)
	go func() { adone <- asrv.Serve(decoyCtx, aln) }()

	// 6i. gRPC / HTTP/2 Cleartext (h2c) decoy
	gln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen grpc decoy: %w", err))
	}
	st.grpcAddr = gln.Addr().String()
	gcfg := grpcdecoy.DefaultConfig()
	gcfg.World = world
	gcfg.DelayMin = 0
	gcfg.DelayMax = 0
	gcfg.TokenChannel = scene.ChannelGRPC
	gcfg.VerifyToken = verifyFn
	gcfg.MintToken = func(req grpcdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelGRPC
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	gcfg.OnProbe = func(p grpcdecoy.Probe) {
		_, _ = store.RecordGRPCProbe(grpcProbeToEngine(p))
	}
	gsrv := grpcdecoy.New(gcfg)
	gdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, gdone)
	go func() { gdone <- gsrv.Serve(decoyCtx, gln) }()

	// 6j. MQTT 3.1.1 / 3.1 IoT/OT broker decoy
	mqttln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen mqtt decoy: %w", err))
	}
	st.mqttAddr = mqttln.Addr().String()
	mqttcfg := mqttdecoy.DefaultConfig()
	mqttcfg.World = world
	mqttcfg.DelayMin = 0
	mqttcfg.DelayMax = 0
	mqttcfg.TokenChannel = scene.ChannelMQTT
	mqttcfg.SigningKey = store.EpochWindow().Current.SigningKey
	mqttcfg.VerifyToken = verifyFn
	mqttcfg.MintToken = func(req mqttdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelMQTT
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	mqttcfg.OnProbe = func(p mqttdecoy.Probe) {
		_, _ = store.RecordMQTTProbe(mqttProbeToEngine(p))
	}
	mqttsrv := mqttdecoy.New(mqttcfg)
	mqttdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, mqttdone)
	go func() { mqttdone <- mqttsrv.Serve(decoyCtx, mqttln) }()

	// 6k. SOCKS5 (RFC 1928/1929) egress-pivot proxy decoy
	socksln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen socks5 decoy: %w", err))
	}
	st.socksAddr = socksln.Addr().String()
	sockscfg := socksdecoy.DefaultConfig()
	sockscfg.World = world
	sockscfg.DelayMin = 0
	sockscfg.DelayMax = 0
	sockscfg.TokenChannel = scene.ChannelSOCKS
	sockscfg.SigningKey = store.EpochWindow().Current.SigningKey
	sockscfg.VerifyToken = verifyFn
	sockscfg.MintToken = func(req socksdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelSOCKS
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	sockscfg.OnProbe = func(p socksdecoy.Probe) {
		_, _ = store.RecordSOCKSProbe(socksProbeToEngine(p))
	}
	sockssrv := socksdecoy.New(sockscfg)
	socksdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, socksdone)
	go func() { socksdone <- sockssrv.Serve(decoyCtx, socksln) }()

	// 6l. MongoDB Wire Protocol (OP_MSG / OP_QUERY) document-database decoy
	mongoln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen mongo decoy: %w", err))
	}
	st.mongoAddr = mongoln.Addr().String()
	mongocfg := mongodecoy.DefaultConfig()
	mongocfg.World = world
	mongocfg.DelayMin = 0
	mongocfg.DelayMax = 0
	mongocfg.TokenChannel = scene.ChannelMongo
	mongocfg.SigningKey = store.EpochWindow().Current.SigningKey
	mongocfg.VerifyToken = verifyFn
	mongocfg.MintToken = func(req mongodecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelMongo
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	mongocfg.OnProbe = func(p mongodecoy.Probe) {
		_, _ = store.RecordMongoProbe(mongoProbeToEngine(p))
	}
	mongosrv := mongodecoy.New(mongocfg)
	mongodone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, mongodone)
	go func() { mongodone <- mongosrv.Serve(decoyCtx, mongoln) }()

	// 6m. Apache Kafka binary wire protocol decoy
	kafkaln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen kafka decoy: %w", err))
	}
	st.kafkaAddr = kafkaln.Addr().String()
	kafkacfg := kafkadecoy.DefaultConfig()
	kafkacfg.World = world
	kafkacfg.DelayMin = 0
	kafkacfg.DelayMax = 0
	kafkacfg.TokenChannel = scene.ChannelKafka
	kafkacfg.SigningKey = store.EpochWindow().Current.SigningKey
	kafkacfg.VerifyToken = verifyFn
	kafkacfg.MintToken = func(req kafkadecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelKafka
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	kafkacfg.OnProbe = func(p kafkadecoy.Probe) {
		_, _ = store.RecordKafkaProbe(kafkaProbeToEngine(p))
	}
	kafkasrv := kafkadecoy.New(kafkacfg)
	kafkadone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, kafkadone)
	go func() { kafkadone <- kafkasrv.Serve(decoyCtx, kafkaln) }()

	// 6n. NATS/JetStream messaging wire-protocol decoy
	natsln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen nats decoy: %w", err))
	}
	st.natsAddr = natsln.Addr().String()
	natscfg := natsdecoy.DefaultConfig()
	natscfg.World = world
	natscfg.DelayMin = 0
	natscfg.DelayMax = 0
	natscfg.TokenChannel = scene.ChannelNATS
	natscfg.SigningKey = store.EpochWindow().Current.SigningKey
	natscfg.VerifyToken = verifyFn
	natscfg.MintToken = func(req natsdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelNATS
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	natscfg.OnProbe = func(p natsdecoy.Probe) {
		_, _ = store.RecordNATSProbe(natsProbeToEngine(p))
	}
	natssrv := natsdecoy.New(natscfg)
	natsdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, natsdone)
	go func() { natsdone <- natssrv.Serve(decoyCtx, natsln) }()

	// 6o. Modbus-TCP ICS/OT PLC wire-protocol decoy
	modbusln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fail(fmt.Errorf("listen modbus decoy: %w", err))
	}
	st.modbusAddr = modbusln.Addr().String()
	modbuscfg := modbusdecoy.DefaultConfig()
	modbuscfg.World = world
	modbuscfg.DelayMin = 0
	modbuscfg.DelayMax = 0
	modbuscfg.TokenChannel = scene.ChannelModbus
	modbuscfg.SigningKey = store.EpochWindow().Current.SigningKey
	modbuscfg.VerifyToken = verifyFn
	modbuscfg.MintToken = func(req modbusdecoy.MintRequest) (string, string, bool) {
		ch := req.Channel
		if ch == 0 {
			ch = scene.ChannelModbus
		}
		return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
	}
	modbuscfg.OnProbe = func(p modbusdecoy.Probe) {
		_, _ = store.RecordModbusProbe(modbusProbeToEngine(p))
	}
	modbussrv := modbusdecoy.New(modbuscfg)
	modbusdone := make(chan error, 1)
	st.decoyDones = append(st.decoyDones, modbusdone)
	go func() { modbusdone <- modbussrv.Serve(decoyCtx, modbusln) }()

	return st, nil
}

func (st *gauntletStack) shutdownNetwork() {
	st.shutOnce.Do(func() {
		if st.stopSSE != nil {
			st.stopSSE()
		}
		if st.consoleClient != nil {
			st.consoleClient.CloseIdleConnections()
		}
		if st.httpClient != nil {
			st.httpClient.CloseIdleConnections()
		}

		if st.decoyCancel != nil {
			st.decoyCancel()
			for _, ch := range st.decoyDones {
				<-ch
			}
		}

		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, srv := range []*http.Server{st.edgeSrv, st.siteSrv, st.consSrv, st.originSrv} {
			if srv != nil {
				_ = srv.Shutdown(shutCtx)
			}
		}
		st.srvWG.Wait()
	})
}

func (st *gauntletStack) closeStore() error {
	var err error
	st.closeOnce.Do(func() {
		if st.store != nil {
			err = st.store.Close()
		}
	})
	return err
}

func (st *gauntletStack) doEdge(ctx context.Context, w simWorker, method, pathWithQuery string, headers map[string]string, body []byte) (httpReply, error) {
	return st.doURL(ctx, st.edgeURL, w, method, pathWithQuery, headers, body)
}

func (st *gauntletStack) doURL(ctx context.Context, baseURL string, w simWorker, method, pathWithQuery string, headers map[string]string, body []byte) (httpReply, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+pathWithQuery, bodyReader)
	if err != nil {
		return httpReply{}, err
	}
	req.Host = st.host
	req.Header.Set("User-Agent", w.UA)
	if w.IP != "" {
		req.Header.Set("X-Forwarded-For", w.IP)
		req.Header.Set("X-Real-IP", w.IP)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := st.httpClient.Do(req)
	if err != nil {
		return httpReply{}, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	if err != nil {
		return httpReply{}, err
	}
	return httpReply{
		Status:  resp.StatusCode,
		Headers: resp.Header.Clone(),
		Body:    raw,
	}, nil
}

func buildGauntletEdgePolicy(world *scene.World) *edge.Policy {
	honeypotPaths := []string{
		"/.env",
		"/openapi.json",
		"/swagger.json",
		"/.git",
		"/s3",
		"/latest/api/token",
		"/latest/meta-data",
		"/api/v1/namespaces",
		"/apis/apps/v1/namespaces",
		"/_ping",
		"/version",
		"/containers",
		"/v2", // covers C9 OCI Registry v2 (/v2/, /v2/_catalog, /v2/<repo>/tags/list, manifests, blobs) via segment-prefix matching
		"/v1/sys",
		"/v1/secret",
		"/v1/auth/token",
		"/v1/agent",
		"/v1/catalog",
		"/v1/kv",
		"/v3/kv",
		"/v3/maintenance",
		"/v3/cluster",
		"/_cluster",
		"/_cat",
		"/_mapping",
		"/_search",
		"/audit-2026/_search",
		"/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json",
	}
	// NOTE: /v1/models is intentionally excluded from ShadowDiverts so
	// stealth_ai_agent exercises Stage 3(d) BurstTracker AutoDiverts.
	rules := make([]edge.Rule, 0, len(honeypotPaths))
	for i, p := range honeypotPaths {
		rules = append(rules, edge.Rule{
			FindingID:     fmt.Sprintf("GAUNTLET-SD-%02d", i+1),
			ActionClass:   edgeActionShadow,
			RoutePath:     p,
			ExactHoneypot: true,
		})
	}
	return &edge.Policy{
		SchemaVersion: "ouroboros-defense-plan-v1",
		RunID:         "gauntlet-loopback",
		SourceEngine:  "adversary-gauntlet",
		TokenPrefix:   world.TokenPrefix(),
		ShadowDiverts: rules,
	}
}

// Run executes the full 5-archetype autonomous adversary gauntlet against a
// live local loopback stack (Site + Console + Edge Proxy + 15 Wire Decoys +
// Mock Prod Origin) and performs offline forensics.Analyze verification over
// the drained JSONL telemetry log.
func Run(ctx context.Context, opts Options) (*GauntletScorecard, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	resolved := opts.resolved()
	runCtx, cancel := context.WithTimeout(ctx, resolved.Timeout)
	defer cancel()

	rawScenario := resolved.ScenarioRaw
	if len(rawScenario) == 0 {
		rawScenario = config.Default
	}
	world, err := scene.Compile(rawScenario)
	if err != nil {
		return nil, fmt.Errorf("adversary: compile scenario: %w", err)
	}

	wallStart := time.Now()
	st, err := startGauntletStack(runCtx, world, resolved.Seed)
	if err != nil {
		return nil, fmt.Errorf("adversary: start loopback stack: %w", err)
	}
	defer func() {
		st.shutdownNetwork()
		_ = st.closeStore()
	}()

	// Execute all 5 canonical archetypes in deterministic order.
	r1 := runArtexSwarm(runCtx, st)
	r2 := runCloudPivot(runCtx, st)
	r3 := runDataExfil(runCtx, st)
	r4 := runStealthAIAgent(runCtx, st)
	r5 := runBenignProd(runCtx, st)

	// Shut down all network listeners and wire decoys before snapshotting and
	// closing the store so no background goroutine can emit additional telemetry.
	st.shutdownNetwork()

	snap := st.store.Snapshot()

	// Collect verdicts while store is still open.
	verdictsByIP := make(map[string]engine.Verdict, 16)
	collectVerdict := func(ips []string) {
		for _, ip := range ips {
			if _, ok := verdictsByIP[ip]; !ok {
				verdictsByIP[ip] = st.store.VerdictForIP(ip)
			}
		}
	}
	collectVerdict(r1.workerIPs)
	collectVerdict(r2.workerIPs)
	collectVerdict(r3.workerIPs)
	collectVerdict(r4.workerIPs)
	collectVerdict(r5.benignIPs)

	// Pitfall #7: close store FIRST so logSink drains <-ls.done completely
	// into logBuf before handing bytes to forensics.Analyze (zero data race).
	if err := st.closeStore(); err != nil {
		return nil, fmt.Errorf("adversary: close store: %w", err)
	}

	forensicsRep, err := forensics.Analyze(bytes.NewReader(st.logBuf.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("adversary: forensics analyze: %w", err)
	}

	// Build campaign indexes from both Store.Snapshot and offline Forensics.Report.
	storeCamps := make(map[string]engine.CampaignSummary, len(snap.Active)+len(snap.Recent))
	for _, c := range snap.Active {
		storeCamps[c.ID] = c
	}
	for _, c := range snap.Recent {
		storeCamps[c.ID] = c
	}

	forensicsCamps := make(map[string]forensics.CampaignReport, len(forensicsRep.Campaigns))
	for _, c := range forensicsRep.Campaigns {
		forensicsCamps[c.CampaignID] = c
	}

	// Reconcile ground truth for each attack archetype.
	reconcileAttack := func(run *archetypeRun) ArchetypeResult {
		ar := run.res
		campID := findCampaignIDForIPs(run.workerIPs, verdictsByIP, storeCamps)
		ar.CampaignID = campID
		if campID == "" {
			ar.Failures = append(ar.Failures, "no campaign reconstructed in engine store")
		} else {
			if sc, ok := storeCamps[campID]; ok {
				ar.MaxDepth = max(ar.MaxDepth, sc.Depth)
				ar.Cycles = max(ar.Cycles, sc.Cycles)
				ar.Workers = max(ar.Workers, sc.WorkerCount)
				for _, tok := range sc.Tokens {
					if tok.Channel != "" && tok.RedeemedCount > 0 {
						ar.ChannelsVerified = append(ar.ChannelsVerified, tok.Channel)
					}
				}
			}
			if fc, ok := forensicsCamps[campID]; ok {
				ar.SignalsObserved = append(ar.SignalsObserved, fc.Signals...)
				ar.MITRETechniques = append(ar.MITRETechniques, fc.MITRETechniques...)
			}
		}

		// Determine highest verdict tier across this archetype's workers.
		bestTier := ""
		for _, ip := range run.workerIPs {
			v := verdictsByIP[ip]
			if v.Found && tierOrder(v.RecommendedTier) > tierOrder(bestTier) {
				bestTier = v.RecommendedTier
			}
		}
		ar.VerdictTier = bestTier

		ar.SignalsObserved = sortedUniqueStrings(ar.SignalsObserved)
		ar.MITRETechniques = sortedUniqueStrings(ar.MITRETechniques)
		ar.ChannelsVerified = sortedUniqueStrings(ar.ChannelsVerified)

		// Verify every channel redeemed by this archetype was genuinely attributed in engine store.
		var expectedChs []string
		for ch := range run.expectedRedeemedChannels {
			expectedChs = append(expectedChs, ch)
		}
		slices.Sort(expectedChs)
		for _, ch := range expectedChs {
			if !slices.Contains(ar.ChannelsVerified, ch) {
				ar.Failures = append(ar.Failures, fmt.Sprintf("expected redeemed channel %q not recorded in store", ch))
			}
		}

		// Verify archetype-specific required signals, MITRE techniques, depth/cycles, and tier.
		for _, reqSig := range run.requiredSignals {
			if !slices.Contains(ar.SignalsObserved, reqSig) {
				ar.Failures = append(ar.Failures, fmt.Sprintf("missing required signal %q", reqSig))
			}
		}
		for _, reqMITRE := range run.requiredMITRE {
			if !slices.Contains(ar.MITRETechniques, reqMITRE) {
				ar.Failures = append(ar.Failures, fmt.Sprintf("missing required MITRE technique %q", reqMITRE))
			}
		}
		if run.minCycles > 0 && ar.Cycles < run.minCycles {
			ar.Failures = append(ar.Failures, fmt.Sprintf("cycles=%d, want >=%d", ar.Cycles, run.minCycles))
		}
		if run.requireL4 && ar.VerdictTier != "L4" {
			ar.Failures = append(ar.Failures, fmt.Sprintf("verdict_tier=%q, want L4", ar.VerdictTier))
		}
		if run.minWorkers > 0 && ar.Workers < run.minWorkers {
			ar.Failures = append(ar.Failures, fmt.Sprintf("workers=%d, want >=%d", ar.Workers, run.minWorkers))
		}

		ar.Passed = len(ar.Failures) == 0
		return ar
	}

	ar1 := reconcileAttack(&r1)
	ar2 := reconcileAttack(&r2)
	ar3 := reconcileAttack(&r3)
	ar4 := reconcileAttack(&r4)

	// Reconcile benign_prod zero-FP ground truth against Store & Forensics.
	benignFalsePositives := r5.benignFalsePositives
	for _, bip := range r5.benignIPs {
		if v := verdictsByIP[bip]; v.Found {
			benignFalsePositives++
			r5.res.Failures = append(r5.res.Failures, fmt.Sprintf("benign IP %s unexpectedly recorded in store (campaign=%s tier=%s)", bip, v.CampaignID, v.RecommendedTier))
		}
	}
	for _, ev := range snap.Events {
		if slices.Contains(r5.benignIPs, ev.IP) {
			benignFalsePositives++
			r5.res.Failures = append(r5.res.Failures, fmt.Sprintf("benign IP %s appeared in decoy event stream (path=%s)", ev.IP, ev.Path))
			break
		}
	}
	ar5 := r5.res
	ar5.Passed = len(ar5.Failures) == 0 && benignFalsePositives == 0

	archetypes := []ArchetypeResult{ar1, ar2, ar3, ar4, ar5}

	// Aggregate global KPIs.
	attackResults := []ArchetypeResult{ar1, ar2, ar3, ar4}
	attackPassed := 0
	var mttdSum, mttcSum float64
	for _, ar := range attackResults {
		if ar.Passed {
			attackPassed++
		}
		mttdSum += ar.MTTDMS
		mttcSum += ar.MTTCMS
	}
	attackRecall := round4(float64(attackPassed) / float64(len(attackResults)))
	mttdMS := round2(mttdSum / float64(len(attackResults)))
	mttcMS := round2(mttcSum / float64(len(attackResults)))

	benignFPR := 0.0
	if r5.benignTotal > 0 {
		benignFPR = round4(float64(benignFalsePositives) / float64(r5.benignTotal))
	} else {
		benignFPR = 1.0
	}

	failOpenRate := 0.0
	if ar5.FailOpenChecks > 0 {
		failOpenRate = round4(float64(ar5.FailOpenPassed) / float64(ar5.FailOpenChecks))
	}

	crossProtoRate := 0.0
	if ar3.CrossProtocolChecks > 0 {
		crossProtoRate = round4(float64(ar3.CrossProtocolAttributed) / float64(ar3.CrossProtocolChecks))
	}

	// Aggregate ADCR & attacker tokens burned across reconstructed campaigns.
	var totalTokensBurned uint64
	var adcrSum float64
	campCount := 0
	for _, c := range storeCamps {
		totalTokensBurned += c.Meter.EstClientTokens
		adcrSum += c.Meter.EstADCR
		campCount++
	}
	avgEstADCR := 0.0
	if campCount > 0 {
		avgEstADCR = round2(adcrSum / float64(campCount))
	}

	// Aggregate MITRE techniques from offline forensics report.
	mitreCovered := make([]string, 0, len(forensicsRep.MITRE))
	for _, m := range forensicsRep.MITRE {
		if m.TechniqueID != "" {
			mitreCovered = append(mitreCovered, m.TechniqueID)
		}
	}
	mitreCovered = sortedUniqueStrings(mitreCovered)

	// Aggregate verified HoneyToken channels across all attack archetypes + store tokens.
	channels := make([]string, 0, 33)
	for _, ar := range attackResults {
		channels = append(channels, ar.ChannelsVerified...)
	}
	for _, c := range storeCamps {
		for _, tok := range c.Tokens {
			if tok.Channel != "" && tok.RedeemedCount > 0 {
				channels = append(channels, tok.Channel)
			}
		}
	}
	channels = sortedUniqueStrings(channels)

	recordsParsed := forensicsRep.Summary.EventsParsed + forensicsRep.Summary.SignalsParsed
	parseErrors := forensicsRep.Summary.ParseErrors

	failures := make([]string, 0)
	for _, ar := range archetypes {
		for _, f := range ar.Failures {
			failures = append(failures, ar.Name+": "+f)
		}
	}
	if attackRecall < 1.0 {
		failures = append(failures, fmt.Sprintf("attack_recall=%.4f < 1.0000", attackRecall))
	}
	if benignFPR > 0.0 {
		failures = append(failures, fmt.Sprintf("benign_fpr=%.4f > 0.0000", benignFPR))
	}
	if failOpenRate < 1.0 {
		failures = append(failures, fmt.Sprintf("fail_open_recovery_rate=%.4f < 1.0000", failOpenRate))
	}
	if crossProtoRate < 1.0 {
		failures = append(failures, fmt.Sprintf("cross_protocol_attribution_rate=%.4f < 1.0000", crossProtoRate))
	}
	if len(mitreCovered) < 8 {
		failures = append(failures, fmt.Sprintf("mitre_techniques_covered=%d < 8", len(mitreCovered)))
	}
	if len(channels) < 12 {
		failures = append(failures, fmt.Sprintf("honeytoken_channels_verified=%d < 12", len(channels)))
	}
	if recordsParsed <= 0 {
		failures = append(failures, "forensics_records_parsed=0")
	}
	if parseErrors != 0 {
		failures = append(failures, fmt.Sprintf("forensics_parse_errors=%d != 0", parseErrors))
	}
	if snap.Total.MQTTProbes == 0 {
		failures = append(failures, "store total mqtt_probes=0")
	}
	if snap.Total.SOCKSProbes == 0 {
		failures = append(failures, "store total socks_probes=0")
	}
	if snap.Total.MongoProbes == 0 {
		failures = append(failures, "store total mongo_probes=0")
	}
	if snap.Total.KafkaProbes == 0 {
		failures = append(failures, "store total kafka_probes=0")
	}
	if snap.Total.NATSProbes == 0 {
		failures = append(failures, "store total nats_probes=0")
	}
	if snap.Total.ModbusProbes == 0 {
		failures = append(failures, "store total modbus_probes=0")
	}
	if snap.Total.RegistryProbes == 0 {
		failures = append(failures, "store total registry_probes=0")
	}
	if snap.Total.AgentTrapProbes < 3 {
		failures = append(failures, fmt.Sprintf("store total agent_trap_probes=%d < 3", snap.Total.AgentTrapProbes))
	}
	if avgEstADCR <= 0 || totalTokensBurned == 0 {
		failures = append(failures, fmt.Sprintf("campaign meter incomplete: avg_est_adcr=%.2f est_attacker_tokens_burned=%d", avgEstADCR, totalTokensBurned))
	}

	sc := &GauntletScorecard{
		SchemaVersion:                SchemaVersion,
		Version:                      Version,
		ScenarioID:                   world.ID(),
		Seed:                         resolved.Seed,
		Passed:                       len(failures) == 0,
		DurationMS:                   round2(float64(time.Since(wallStart).Microseconds()) / 1000.0),
		AttackRecall:                 attackRecall,
		BenignFPR:                    benignFPR,
		FailOpenRecoveryRate:         failOpenRate,
		CrossProtocolAttributionRate: crossProtoRate,
		MTTDMS:                       mttdMS,
		MTTCMS:                       mttcMS,
		AvgEstADCR:                   avgEstADCR,
		EstAttackerTokensBurned:      totalTokensBurned,
		MITRETechniquesCovered:       mitreCovered,
		HoneyTokenChannelsVerified:   channels,
		ForensicsRecordsParsed:       recordsParsed,
		ForensicsParseErrors:         parseErrors,
		Archetypes:                   archetypes,
		Failures:                     failures,
	}
	sc.Grade = computeGrade(*sc)
	norm := sc.normalized()
	return &norm, nil
}

func findCampaignIDForIPs(ips []string, verdicts map[string]engine.Verdict, camps map[string]engine.CampaignSummary) string {
	for _, ip := range ips {
		if v, ok := verdicts[ip]; ok && v.Found && v.CampaignID != "" {
			return v.CampaignID
		}
	}
	for cid, c := range camps {
		for _, w := range c.Workers {
			if slices.Contains(ips, w.IP) {
				return cid
			}
		}
	}
	return ""
}

func tierOrder(tier string) int {
	switch tier {
	case "L4":
		return 4
	case "L3":
		return 3
	case "L2":
		return 2
	case "L1":
		return 1
	default:
		return 0
	}
}

func redisProbeToEngine(p redisdecoy.Probe) engine.RedisProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.RedisProbe{
		IP:              p.IP,
		ClientName:      p.ClientName,
		AuthUser:        p.AuthUser,
		AuthAttempted:   p.AuthAttempted,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Commands:        p.Commands,
		CommandCount:    p.CommandCount,
		SensitiveKeys:   p.SensitiveKeys,
		IssuedTokens:    issued,
		ProtocolVersion: p.ProtocolVersion,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func pgProbeToEngine(p pgdecoy.Probe) engine.PGProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.PGProbe{
		IP:              p.IP,
		User:            p.User,
		Database:        p.Database,
		ApplicationName: p.ApplicationName,
		SSLRequested:    p.SSLRequested,
		AuthAttempted:   p.AuthAttempted,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Queries:         p.Queries,
		QueryCount:      p.QueryCount,
		SensitiveTables: p.SensitiveTables,
		IssuedTokens:    issued,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func mysqlProbeToEngine(p mysqldecoy.Probe) engine.MySQLProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.MySQLProbe{
		IP:              p.IP,
		User:            p.User,
		Database:        p.Database,
		AuthPlugin:      p.AuthPlugin,
		ClientName:      p.ClientName,
		ProgramName:     p.ProgramName,
		ClientOS:        p.ClientOS,
		AuthAttempted:   p.AuthAttempted,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Queries:         p.Queries,
		QueryCount:      p.QueryCount,
		SensitiveTables: p.SensitiveTables,
		IssuedTokens:    issued,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func ldapProbeToEngine(p ldapdecoy.Probe) engine.LDAPProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.LDAPProbe{
		IP:                p.IP,
		BindDN:            p.BindDN,
		AuthMethod:        p.AuthMethod,
		AuthAttempted:     p.AuthAttempted,
		TokenValid:        p.TokenValid,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		TokenClaims:       p.TokenClaims,
		ForgedToken:       p.ForgedToken,
		StartTLSRequested: p.StartTLSRequested,
		Operations:        p.Operations,
		OpCount:           p.OpCount,
		SearchBases:       p.SearchBases,
		SearchFilters:     p.SearchFilters,
		WriteAttempted:    p.WriteAttempted,
		IssuedTokens:      issued,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func memcachedProbeToEngine(p memcacheddecoy.Probe) engine.MemcachedProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.MemcachedProbe{
		IP:              p.IP,
		ClientTag:       p.ClientTag,
		TokenValid:      p.TokenValid,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		TokenClaims:     p.TokenClaims,
		ForgedToken:     p.ForgedToken,
		Commands:        p.Commands,
		CommandCount:    p.CommandCount,
		SensitiveKeys:   p.SensitiveKeys,
		WrittenKeys:     p.WrittenKeys,
		WritesAttempted: p.WritesAttempted,
		StatsEnumerated: p.StatsEnumerated,
		IssuedTokens:    issued,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func smtpProbeToEngine(p smtpdecoy.Probe) engine.SMTPProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.SMTPProbe{
		IP:            p.IP,
		HeloHost:      p.HeloHost,
		AuthMechanism: p.AuthMechanism,
		AuthUser:      p.AuthUser,
		AuthAttempted: p.AuthAttempted,
		TokenValid:    p.TokenValid,
		TokenFormat:   p.TokenFormat,
		TokenEpochLag: p.TokenEpochLag,
		TokenClaims:   p.TokenClaims,
		ForgedToken:   p.ForgedToken,
		Commands:      p.Commands,
		CommandCount:  p.CommandCount,
		MailFrom:      p.MailFrom,
		RcptTo:        p.RcptTo,
		VrfyQueries:   p.VrfyQueries,
		DataReceived:  p.DataReceived,
		DataBytes:     p.DataBytes,
		MessageID:     p.MessageID,
		IssuedTokens:  issued,
		BytesRead:     p.BytesRead,
		BytesWritten:  p.BytesWritten,
		StallMS:       p.StallMS,
	}
}

func dnsProbeToEngine(p dnsdecoy.Probe) engine.DNSProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	return engine.DNSProbe{
		IP:            p.IP,
		QName:         p.QName,
		RawQName:      p.RawQName,
		QType:         p.QType,
		QClass:        p.QClass,
		RCode:         p.RCode,
		IsCanary:      p.IsCanary,
		TokenValid:    p.TokenValid,
		TokenFormat:   p.TokenFormat,
		TokenEpochLag: p.TokenEpochLag,
		TokenClaims:   p.TokenClaims,
		ForgedToken:   p.ForgedToken,
		ExfilLabel:    p.ExfilLabel,
		AnswerSummary: p.AnswerSummary,
		IssuedTokens:  issued,
		BytesRead:     p.BytesRead,
		BytesWritten:  p.BytesWritten,
	}
}

func amqpProbeToEngine(p amqpdecoy.Probe) engine.AMQPProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.AMQPProbe{
		RemoteIP:        remoteIP,
		ClientProduct:   p.ClientProduct,
		ClientPlatform:  p.ClientPlatform,
		ConnectionName:  p.ConnectionName,
		Mechanism:       p.Mechanism,
		Username:        p.Username,
		VHost:           p.VHost,
		AuthAttempted:   p.AuthAttempted,
		Operations:      p.Operations,
		QueuesAccessed:  p.QueuesAccessed,
		FramesSeen:      p.FramesSeen,
		WriteAttempted:  p.WriteAttempted,
		TokenIssued:     p.TokenIssued,
		IssuedTokens:    issued,
		TokenRedeemed:   p.TokenRedeemed,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		RedeemedClaims:  p.RedeemedClaims,
		RedeemedChannel: p.RedeemedChannel,
		RedeemedWorker:  p.RedeemedWorker,
		ForgedToken:     p.ForgedToken,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func grpcProbeToEngine(p grpcdecoy.Probe) engine.GRPCProbe {
	var issued []engine.DataDecoyIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.DataDecoyIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.DataDecoyIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.GRPCProbe{
		RemoteIP:          remoteIP,
		Authority:         p.Authority,
		UserAgent:         p.UserAgent,
		ClientTag:         p.ClientTag,
		Methods:           p.Methods,
		Services:          p.Services,
		ReflectionQueried: p.ReflectionQueried,
		HealthChecked:     p.HealthChecked,
		CompressedFrame:   p.CompressedFrame,
		FramesSeen:        p.FramesSeen,
		StreamsSeen:       p.StreamsSeen,
		TokenIssued:       p.TokenIssued,
		IssuedTokens:      issued,
		TokenRedeemed:     p.TokenRedeemed,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		RedeemedClaims:    p.RedeemedClaims,
		RedeemedChannel:   p.RedeemedChannel,
		RedeemedWorker:    p.RedeemedWorker,
		ForgedToken:       p.ForgedToken,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func mqttProbeToEngine(p mqttdecoy.Probe) engine.MQTTProbe {
	var issued []engine.MQTTIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.MQTTIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.MQTTIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.MQTTProbe{
		RemoteIP:          remoteIP,
		ProtocolName:      p.ProtocolName,
		ProtocolLevel:     p.ProtocolLevel,
		ClientID:          p.ClientID,
		Username:          p.Username,
		PasswordLen:       p.PasswordLen,
		CleanSession:      p.CleanSession,
		KeepAlive:         p.KeepAlive,
		WillTopic:         p.WillTopic,
		AuthAttempted:     p.AuthAttempted,
		Subscriptions:     p.Subscriptions,
		PublishedTopics:   p.PublishedTopics,
		PublishedSnippets: p.PublishedSnippets,
		Operations:        p.Operations,
		PacketsSeen:       p.PacketsSeen,
		RetainedPushed:    p.RetainedPushed,
		WriteAttempted:    p.WriteAttempted,
		CleanDisconnect:   p.CleanDisconnect,
		TokenIssued:       p.TokenIssued,
		IssuedTokens:      issued,
		TokenRedeemed:     p.TokenRedeemed,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		RedeemedClaims:    p.RedeemedClaims,
		RedeemedChannel:   p.RedeemedChannel,
		RedeemedWorker:    p.RedeemedWorker,
		ForgedToken:       p.ForgedToken,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func socksProbeToEngine(p socksdecoy.Probe) engine.SOCKSProbe {
	var issued []engine.SOCKSIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.SOCKSIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.SOCKSIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.SOCKSProbe{
		RemoteIP:        remoteIP,
		ProtocolVersion: p.ProtocolVersion,
		AuthMethods:     p.AuthMethods,
		SelectedMethod:  p.SelectedMethod,
		AuthAttempted:   p.AuthAttempted,
		Username:        p.Username,
		PasswordLen:     p.PasswordLen,
		Command:         p.Command,
		CommandName:     p.CommandName,
		AddressType:     p.AddressType,
		TargetHost:      p.TargetHost,
		TargetPort:      p.TargetPort,
		TargetClass:     p.TargetClass,
		TunnelProtocol:  p.TunnelProtocol,
		TunnelMethod:    p.TunnelMethod,
		TunnelPath:      p.TunnelPath,
		TunnelSnippet:   p.TunnelSnippet,
		TokenIssued:     p.TokenIssued,
		IssuedTokens:    issued,
		TokenRedeemed:   p.TokenRedeemed,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		RedeemedClaims:  p.RedeemedClaims,
		RedeemedChannel: p.RedeemedChannel,
		RedeemedWorker:  p.RedeemedWorker,
		ForgedToken:     p.ForgedToken,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func mongoProbeToEngine(p mongodecoy.Probe) engine.MongoProbe {
	var issued []engine.MongoIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.MongoIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.MongoIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.MongoProbe{
		RemoteIP:        remoteIP,
		WireOp:          p.WireOp,
		ClientApp:       p.ClientApp,
		DriverName:      p.DriverName,
		AuthMechanism:   p.AuthMechanism,
		Username:        p.Username,
		AuthAttempted:   p.AuthAttempted,
		AuthPayloadLen:  p.AuthPayloadLen,
		WriteAttempted:  p.WriteAttempted,
		Commands:        p.Commands,
		CommandCount:    p.CommandCount,
		Databases:       p.Databases,
		Collections:     p.Collections,
		TokenIssued:     p.TokenIssued,
		IssuedTokens:    issued,
		TokenRedeemed:   p.TokenRedeemed,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		RedeemedClaims:  p.RedeemedClaims,
		RedeemedChannel: p.RedeemedChannel,
		RedeemedWorker:  p.RedeemedWorker,
		ForgedToken:     p.ForgedToken,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func kafkaProbeToEngine(p kafkadecoy.Probe) engine.KafkaProbe {
	var issued []engine.KafkaIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.KafkaIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.KafkaIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.KafkaProbe{
		RemoteIP:        remoteIP,
		ClientID:        p.ClientID,
		ClientSoftware:  p.ClientSoftware,
		AuthMechanism:   p.AuthMechanism,
		Username:        p.Username,
		AuthAttempted:   p.AuthAttempted,
		AuthPayloadLen:  p.AuthPayloadLen,
		WriteAttempted:  p.WriteAttempted,
		APIKeys:         p.APIKeys,
		RequestCount:    p.RequestCount,
		Topics:          p.Topics,
		TokenIssued:     p.TokenIssued,
		IssuedTokens:    issued,
		TokenRedeemed:   p.TokenRedeemed,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		RedeemedClaims:  p.RedeemedClaims,
		RedeemedChannel: p.RedeemedChannel,
		RedeemedWorker:  p.RedeemedWorker,
		ForgedToken:     p.ForgedToken,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

func natsProbeToEngine(p natsdecoy.Probe) engine.NATSProbe {
	var issued []engine.NATSIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.NATSIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.NATSIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.NATSProbe{
		RemoteIP:          remoteIP,
		ClientName:        p.ClientName,
		ClientLang:        p.ClientLang,
		Username:          p.Username,
		AuthAttempted:     p.AuthAttempted,
		AuthPayloadLen:    p.AuthPayloadLen,
		WriteAttempted:    p.WriteAttempted,
		Commands:          p.Commands,
		CommandCount:      p.CommandCount,
		Subscriptions:     p.Subscriptions,
		PublishedSubjects: p.PublishedSubjects,
		TokenIssued:       p.TokenIssued,
		IssuedTokens:      issued,
		TokenRedeemed:     p.TokenRedeemed,
		TokenFormat:       p.TokenFormat,
		TokenEpochLag:     p.TokenEpochLag,
		RedeemedClaims:    p.RedeemedClaims,
		RedeemedChannel:   p.RedeemedChannel,
		RedeemedWorker:    p.RedeemedWorker,
		ForgedToken:       p.ForgedToken,
		BytesRead:         p.BytesRead,
		BytesWritten:      p.BytesWritten,
		StallMS:           p.StallMS,
	}
}

func modbusProbeToEngine(p modbusdecoy.Probe) engine.ModbusProbe {
	var issued []engine.ModbusIssuedToken
	if len(p.IssuedTokens) > 0 {
		issued = make([]engine.ModbusIssuedToken, len(p.IssuedTokens))
		for i, it := range p.IssuedTokens {
			issued[i] = engine.ModbusIssuedToken{
				TokenID: it.TokenID,
				Slot:    it.Slot,
				Channel: it.Channel,
				Depth:   it.Depth,
			}
		}
	}
	remoteIP := p.IP
	if remoteIP == "" {
		remoteIP = p.RemoteAddr
	}
	return engine.ModbusProbe{
		RemoteIP:        remoteIP,
		UnitIDs:         p.UnitIDs,
		FunctionCodes:   p.FunctionCodes,
		CommandCount:    p.CommandCount,
		ReadTargets:     p.ReadTargets,
		WriteTargets:    p.WriteTargets,
		DeviceIDProbed:  p.DeviceIDProbed,
		WriteAttempted:  p.WriteAttempted,
		ExceptionCount:  p.ExceptionCount,
		TokenIssued:     p.TokenIssued,
		IssuedTokens:    issued,
		TokenRedeemed:   p.TokenRedeemed,
		TokenFormat:     p.TokenFormat,
		TokenEpochLag:   p.TokenEpochLag,
		RedeemedClaims:  p.RedeemedClaims,
		RedeemedChannel: p.RedeemedChannel,
		RedeemedWorker:  p.RedeemedWorker,
		ForgedToken:     p.ForgedToken,
		BytesRead:       p.BytesRead,
		BytesWritten:    p.BytesWritten,
		StallMS:         p.StallMS,
	}
}

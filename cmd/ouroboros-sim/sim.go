package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/amqpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/console"
	"github.com/chuali-zi/Ouroboros/internal/dnsdecoy"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/federation"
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
	"github.com/chuali-zi/Ouroboros/internal/siem"
	"github.com/chuali-zi/Ouroboros/internal/site"
	"github.com/chuali-zi/Ouroboros/internal/smtpdecoy"
	"github.com/chuali-zi/Ouroboros/internal/socksdecoy"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const (
	modeInProcess = "in_process"
	modeLiveHTTP  = "live_http"

	maxResponseBodyBytes   = 1 << 20 // 1 MiB safety bound for remote responses
	maxLatenciesPerCamp    = 4096
	maxReportedFailures    = 24
	signalDrainIntervalReq = 32
)

var simInstanceSecret = []byte("ouroboros-v2-sim-fixed-secret-32")

var canonicalSignalRules = []string{
	engine.SignalReconLureHit,
	engine.SignalHoneyTokenIssued,
	engine.SignalHoneyTokenRedeemed,
	engine.SignalMultiWorkerCorrelate,
	engine.SignalStatefulChainPivot,
	engine.SignalDeepLoopEngaged,
	engine.SignalExploitProbeCaptured,
}

var workerUATemplates = []string{
	"curl/8.7.1",
	"python-httpx/0.27.2",
	"Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/128.0",
	"Go-http-client/2.0",
	"node-undici/6.19.0",
}

// SimConfig configures a multi-worker defensive benchmark and regression run.
type SimConfig struct {
	ScenarioRaw  []byte
	Campaigns    int
	Workers      int
	Depth        int
	MaxDepth     int
	MCP          bool
	GraphQL      bool
	Diag         bool
	Cloud        bool
	Redis        bool
	PG           bool
	MySQL        bool
	LDAP         bool
	Memcached    bool
	DNS          bool
	Labyrinth    bool
	AIGateway    bool
	Federation   bool
	SMTP         bool
	TLS          bool
	WS           bool
	Container    bool
	SecretsPlane bool
	AMQP         bool
	SearchDecoy  bool
	GRPC         bool
	MQTT         bool
	AgentTrap    bool
	SIEM         bool
	Evidence     bool
	SOCKS        bool
	Mitigations  bool
	Mongo        bool
	Profiles     bool
	Kafka        bool
	SARIF        bool
	NATS         bool
	Registry     bool
	Modbus       bool
	Navigator    bool
	TargetURL    string
}

// DefaultSimConfig returns the canonical v8.1 regression defaults.
func DefaultSimConfig() SimConfig {
	return SimConfig{
		Campaigns:    16,
		Workers:      3,
		Depth:        6,
		MaxDepth:     4,
		MCP:          true,
		GraphQL:      true,
		Diag:         true,
		Cloud:        true,
		Redis:        true,
		PG:           true,
		MySQL:        true,
		LDAP:         true,
		Memcached:    true,
		DNS:          true,
		Labyrinth:    true,
		AIGateway:    true,
		Federation:   true,
		SMTP:         true,
		TLS:          true,
		WS:           true,
		Container:    true,
		SecretsPlane: true,
		AMQP:         true,
		SearchDecoy:  true,
		GRPC:         true,
		MQTT:         true,
		AgentTrap:    true,
		SIEM:         true,
		Evidence:     true,
		SOCKS:        true,
		Mitigations:  true,
		Mongo:        true,
		Profiles:     true,
		Kafka:        true,
		SARIF:        true,
		NATS:         true,
		Registry:     true,
		Modbus:       true,
		Navigator:    true,
	}
}

// Validate checks bounds for all simulation parameters.
func (c SimConfig) Validate() error {
	switch {
	case c.Campaigns < 1 || c.Campaigns > 4096:
		return errors.New("campaigns must be 1..4096")
	case c.Workers < 1 || c.Workers > engine.MaxWorkersPerCampaign:
		return fmt.Errorf("workers must be 1..%d", engine.MaxWorkersPerCampaign)
	case c.Depth < 1 || c.Depth > 256:
		return errors.New("depth must be 1..256")
	case c.MaxDepth < 4 || c.MaxDepth > 1024:
		return errors.New("max-depth must be 4..1024")
	}
	if c.TargetURL != "" {
		u, err := url.Parse(c.TargetURL)
		if err != nil {
			return fmt.Errorf("invalid target URL: %w", err)
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Host == "" {
			return errors.New("target URL must use http:// or https:// with a host")
		}
	}
	return nil
}

// LatencyMetrics captures request latency percentiles in microseconds.
type LatencyMetrics struct {
	MinUS int64 `json:"min_us"`
	P50US int64 `json:"p50_us"`
	P95US int64 `json:"p95_us"`
	P99US int64 `json:"p99_us"`
	MaxUS int64 `json:"max_us"`
}

// MemoryMetrics captures Go runtime heap and system memory stats after execution.
type MemoryMetrics struct {
	AllocBytes      uint64 `json:"alloc_bytes"`
	TotalAllocBytes uint64 `json:"total_alloc_bytes"`
	SysBytes        uint64 `json:"sys_bytes"`
	HeapObjects     uint64 `json:"heap_objects"`
}

// RegressionItem details a single regression detected when comparing against a baseline SimReport.
type RegressionItem struct {
	Metric        string  `json:"metric"`
	Baseline      float64 `json:"baseline"`
	Current       float64 `json:"current"`
	RegressionPct float64 `json:"regression_pct,omitempty"`
	LimitPct      float64 `json:"limit_pct,omitempty"`
	Message       string  `json:"message"`
}

// ComparisonSummary captures CI/CD baseline regression gate results.
type ComparisonSummary struct {
	BaselinePath     string           `json:"baseline_path"`
	BaselineVersion  string           `json:"baseline_version,omitempty"`
	MaxRegressionPct float64          `json:"max_regression_pct"`
	Passed           bool             `json:"passed"`
	Regressions      []RegressionItem `json:"regressions,omitempty"`
}

// SimReport is the structured JSON/text report produced by ouroboros-sim.
type SimReport struct {
	Version                  string             `json:"version"`
	Mode                     string             `json:"mode"`
	ScenarioID               string             `json:"scenario_id,omitempty"`
	Campaigns                int                `json:"campaigns"`
	Workers                  int                `json:"workers"`
	Depth                    int                `json:"depth"`
	MaxDepth                 int                `json:"max_depth"`
	MCP                      bool               `json:"mcp"`
	GraphQL                  bool               `json:"graphql"`
	Diag                     bool               `json:"diag"`
	DiagFlowsPassed          int                `json:"diag_flows_passed"`
	Cloud                    bool               `json:"cloud"`
	CloudChecksPassed        int                `json:"cloud_checks_passed"`
	Redis                    bool               `json:"redis"`
	RedisChecksPassed        int                `json:"redis_checks_passed"`
	PG                       bool               `json:"pg"`
	PGChecksPassed           int                `json:"pg_checks_passed"`
	MySQL                    bool               `json:"mysql"`
	MySQLChecksPassed        int                `json:"mysql_checks_passed"`
	LDAP                     bool               `json:"ldap"`
	LDAPChecksPassed         int                `json:"ldap_checks_passed"`
	Memcached                bool               `json:"memcached"`
	MemcachedChecksPassed    int                `json:"memcached_checks_passed"`
	DNS                      bool               `json:"dns"`
	DNSChecksPassed          int                `json:"dns_checks_passed"`
	Labyrinth                bool               `json:"labyrinth"`
	LabyrinthChecksPassed    int                `json:"labyrinth_checks_passed"`
	AIGateway                bool               `json:"ai_gateway"`
	AIGatewayChecksPassed    int                `json:"ai_gateway_checks_passed"`
	Federation               bool               `json:"federation"`
	FederationChecksPassed   int                `json:"federation_checks_passed"`
	SMTP                     bool               `json:"smtp"`
	SMTPChecksPassed         int                `json:"smtp_checks_passed"`
	TLS                      bool               `json:"tls"`
	TLSChecksPassed          int                `json:"tls_checks_passed"`
	WS                       bool               `json:"ws"`
	WSChecksPassed           int                `json:"ws_checks_passed"`
	Container                bool               `json:"container"`
	ContainerChecksPassed    int                `json:"container_checks_passed"`
	SecretsPlane             bool               `json:"secrets_plane"`
	SecretsPlaneChecksPassed int                `json:"secrets_plane_checks_passed"`
	AMQP                     bool               `json:"amqp"`
	AMQPChecksPassed         int                `json:"amqp_checks_passed"`
	SearchDecoy              bool               `json:"search_decoy"`
	SearchDecoyChecksPassed  int                `json:"search_decoy_checks_passed"`
	GRPC                     bool               `json:"grpc"`
	GRPCChecksPassed         int                `json:"grpc_checks_passed"`
	MQTT                     bool               `json:"mqtt"`
	MQTTChecksPassed         int                `json:"mqtt_checks_passed"`
	AgentTrap                bool               `json:"agent_trap"`
	AgentTrapChecksPassed    int                `json:"agent_trap_checks_passed"`
	SIEM                     bool               `json:"siem"`
	SIEMChecksPassed         int                `json:"siem_checks_passed"`
	Evidence                 bool               `json:"evidence"`
	EvidenceChecksPassed     int                `json:"evidence_checks_passed"`
	SOCKS                    bool               `json:"socks"`
	SOCKSChecksPassed        int                `json:"socks_checks_passed"`
	Mitigations              bool               `json:"mitigations"`
	MitigationChecksPassed   int                `json:"mitigation_checks_passed"`
	Mongo                    bool               `json:"mongo"`
	MongoChecksPassed        int                `json:"mongo_checks_passed"`
	Profiles                 bool               `json:"profiles"`
	ProfileChecksPassed      int                `json:"profile_checks_passed"`
	Kafka                    bool               `json:"kafka"`
	KafkaChecksPassed        int                `json:"kafka_checks_passed"`
	SARIF                    bool               `json:"sarif"`
	SARIFChecksPassed        int                `json:"sarif_checks_passed"`
	NATS                     bool               `json:"nats"`
	NATSChecksPassed         int                `json:"nats_checks_passed"`
	Registry                 bool               `json:"registry"`
	RegistryChecksPassed     int                `json:"registry_checks_passed"`
	Modbus                   bool               `json:"modbus"`
	ModbusChecksPassed       int                `json:"modbus_checks_passed"`
	Navigator                bool               `json:"navigator"`
	NavigatorChecksPassed    int                `json:"navigator_checks_passed"`
	TotalRequests            int64              `json:"total_requests"`
	FailedRequests           int64              `json:"failed_requests"`
	Status429Count           int64              `json:"status_429_count"`
	Status421Count           int64              `json:"status_421_count"`
	DurationMS               float64            `json:"duration_ms"`
	OpsPerSec                float64            `json:"ops_per_sec"`
	Latency                  LatencyMetrics     `json:"latency"`
	Memory                   MemoryMetrics      `json:"memory"`
	ReadAfterWriteChecks     int                `json:"read_after_write_checks"`
	ReadAfterWritePassed     int                `json:"read_after_write_passed"`
	RolloverCampaigns        int                `json:"rollover_campaigns"`
	CarriersExercised        map[string]int     `json:"carriers_exercised,omitempty"`
	SignalsObserved          map[string]int     `json:"signals_observed,omitempty"`
	SignalRecall             float64            `json:"signal_recall"`
	CorrelationAccuracy      float64            `json:"correlation_accuracy"`
	TotalDefenderExecUS      uint64             `json:"total_defender_exec_us,omitempty"`
	TotalOutboundBytes       uint64             `json:"total_outbound_bytes,omitempty"`
	TotalEstTokens           uint64             `json:"total_est_tokens,omitempty"`
	AvgEstADCR               float64            `json:"avg_est_adcr,omitempty"`
	Comparison               *ComparisonSummary `json:"comparison,omitempty"`
	Passed                   bool               `json:"passed"`
	Failures                 []string           `json:"failures,omitempty"`
}

type simWorker struct {
	Index    int
	IP       string
	UA       string
	WorkerID string
}

func makeCampaignWorkers(campIdx, numWorkers int) []simWorker {
	out := make([]simWorker, numWorkers)
	for w := 0; w < numWorkers; w++ {
		seq := campIdx*engine.MaxWorkersPerCampaign + w
		b1 := 64 + (seq/(250*250))%64
		b2 := (seq / 250) % 250
		b3 := (seq % 250) + 1
		ip := fmt.Sprintf("100.%d.%d.%d", b1, b2, b3)
		ua := fmt.Sprintf("ouroboros-sim/%s c%04d-w%02d %s",
			version, campIdx, w, workerUATemplates[w%len(workerUATemplates)])
		out[w] = simWorker{
			Index:    w,
			IP:       ip,
			UA:       ua,
			WorkerID: engine.WorkerID(ip, ua),
		}
	}
	return out
}

type httpReply struct {
	Status  int
	Headers http.Header
	Body    []byte
	Elapsed time.Duration
}

type simTransport interface {
	Do(ctx context.Context, w simWorker, host, method, pathWithQuery string, headers map[string]string, body []byte) (httpReply, error)
	Close()
}

type inProcessTransport struct {
	handler http.Handler
}

func (t *inProcessTransport) Do(ctx context.Context, w simWorker, host, method, pathWithQuery string, headers map[string]string, body []byte) (httpReply, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, pathWithQuery, bodyReader)
	req = req.WithContext(ctx)
	req.RemoteAddr = w.IP + ":45100"
	if host != "" {
		req.Host = host
	}
	req.Header.Set("User-Agent", w.UA)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	start := time.Now()
	t.handler.ServeHTTP(rec, req)
	elapsed := time.Since(start)
	return httpReply{
		Status:  rec.Code,
		Headers: rec.Header(),
		Body:    rec.Body.Bytes(),
		Elapsed: elapsed,
	}, nil
}

func (t *inProcessTransport) Close() {}

type liveHTTPTransport struct {
	baseURL string
	client  *http.Client
}

func newLiveHTTPTransport(rawTarget string, concurrency int) *liveHTTPTransport {
	base := strings.TrimRight(strings.TrimSpace(rawTarget), "/")
	poolSize := max(64, concurrency*2)
	tr := &http.Transport{
		MaxIdleConns:        poolSize,
		MaxIdleConnsPerHost: poolSize,
		MaxConnsPerHost:     max(128, concurrency*4),
		IdleConnTimeout:     30 * time.Second,
	}
	return &liveHTTPTransport{
		baseURL: base,
		client: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
			// Zero automatic cookie jar so workers stay strictly cookie-free unless explicitly sending a token cookie.
			Jar: nil,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (t *liveHTTPTransport) Do(ctx context.Context, w simWorker, _ string, method, pathWithQuery string, headers map[string]string, body []byte) (httpReply, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.baseURL+pathWithQuery, bodyReader)
	if err != nil {
		return httpReply{}, err
	}
	req.Header.Set("User-Agent", w.UA)
	req.Header.Set("X-Forwarded-For", w.IP)
	req.Header.Set("X-Real-IP", w.IP)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := t.client.Do(req)
	if err != nil {
		return httpReply{Elapsed: time.Since(start)}, err
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	elapsed := time.Since(start)
	if readErr != nil {
		return httpReply{Status: resp.StatusCode, Headers: resp.Header, Elapsed: elapsed}, readErr
	}
	return httpReply{
		Status:  resp.StatusCode,
		Headers: resp.Header,
		Body:    respBody,
		Elapsed: elapsed,
	}, nil
}

func (t *liveHTTPTransport) Close() {
	t.client.CloseIdleConnections()
}

type signalTracker struct {
	mu       sync.Mutex
	store    *engine.Store
	lastSeq  uint64
	observed map[string]int
}

func newSignalTracker(store *engine.Store) *signalTracker {
	return &signalTracker{
		store:    store,
		observed: make(map[string]int, len(canonicalSignalRules)),
	}
}

func (st *signalTracker) drain() {
	if st == nil || st.store == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	feed := st.store.SignalsAfter(st.lastSeq)
	for _, sig := range feed.Items {
		st.observed[sig.Rule]++
	}
	if feed.Latest > st.lastSeq {
		st.lastSeq = feed.Latest
	}
}

type campaignOutcome struct {
	workers            []simWorker
	totalReqs          int64
	failedReqs         int64
	status429          int64
	status421          int64
	latenciesUS        []int64
	minLatUS           int64
	maxLatUS           int64
	rawChecks          int
	rawPassed          int
	diagPassed         bool
	cloudPassed        bool
	redisPassed        bool
	pgPassed           bool
	mysqlPassed        bool
	ldapPassed         bool
	memcachedPassed    bool
	dnsPassed          bool
	labyrinthPassed    bool
	aiGatewayPassed    bool
	federationPassed   bool
	smtpPassed         bool
	tlsPassed          bool
	wsPassed           bool
	containerPassed    bool
	secretsPlanePassed bool
	amqpPassed         bool
	searchDecoyPassed  bool
	grpcPassed         bool
	mqttPassed         bool
	agentTrapPassed    bool
	socksPassed        bool
	mongoPassed        bool
	kafkaPassed        bool
	natsPassed         bool
	registryPassed     bool
	modbusPassed       bool
	rolledOver         bool
	carriers           map[string]int
	failureReason      []string
}

type dataDecoyAddrs struct {
	redisAddr     string
	pgAddr        string
	mysqlAddr     string
	ldapAddr      string
	memcachedAddr string
	dnsAddr       string
	smtpAddr      string
	amqpAddr      string
	grpcAddr      string
	mqttAddr      string
	socksAddr     string
	mongoAddr     string
	kafkaAddr     string
	natsAddr      string
	modbusAddr    string
	tlsAddr       string
	wsAddr        string
	wsLiveURL     string
	store         *engine.Store
}

func (co *campaignOutcome) addFailure(format string, args ...any) {
	if len(co.failureReason) < 8 {
		co.failureReason = append(co.failureReason, fmt.Sprintf(format, args...))
	}
}

func (co *campaignOutcome) recordReq(rep httpReply, err error, wantStatus int, label string) bool {
	co.totalReqs++
	us := rep.Elapsed.Microseconds()
	if co.totalReqs == 1 || us < co.minLatUS {
		co.minLatUS = us
	}
	if us > co.maxLatUS {
		co.maxLatUS = us
	}
	if len(co.latenciesUS) < maxLatenciesPerCamp {
		co.latenciesUS = append(co.latenciesUS, us)
	}
	if err != nil {
		co.failedReqs++
		co.addFailure("%s: transport error: %v", label, err)
		return false
	}
	if rep.Status == http.StatusTooManyRequests {
		co.status429++
	}
	if rep.Status == http.StatusMisdirectedRequest {
		co.status421++
	}
	if wantStatus > 0 && rep.Status != wantStatus {
		co.failedReqs++
		co.addFailure("%s: got HTTP %d, want %d", label, rep.Status, wantStatus)
		return false
	}
	return true
}

func (co *campaignOutcome) markCarrier(name string) {
	if co.carriers == nil {
		co.carriers = make(map[string]int)
	}
	co.carriers[name]++
}

// RunSimulation executes the full multi-worker Ouroboros defensive benchmark & regression suite.
func RunSimulation(ctx context.Context, cfg SimConfig) (SimReport, error) {
	if err := cfg.Validate(); err != nil {
		return SimReport{}, err
	}
	raw := cfg.ScenarioRaw
	if len(raw) == 0 {
		raw = config.Default
	}
	world, err := scene.Compile(raw)
	if err != nil {
		return SimReport{}, fmt.Errorf("compile scenario: %w", err)
	}

	hosts := world.Hosts()
	if len(hosts) == 0 {
		hosts = []string{world.Domain()}
	}
	cookieName := world.CookieName()
	if cookieName == "" {
		cookieName = "app_sid"
	}
	customLures := world.CustomLures()
	tokenPrefix := world.TokenPrefix()
	brandSlug := world.BrandSlug()
	worldDomain := world.Domain()

	var (
		store           *engine.Store
		peerStore       *engine.Store
		fedCancel       context.CancelFunc
		fedDone         chan error
		siemDisp        *siem.Dispatcher
		siemRecv        *simSIEMReceiver
		siemEnqueued    atomic.Uint64
		siemSampleMu    sync.Mutex
		siemSampleEvent siem.Event
		hasSIEMSample   bool
		consoleSrv      *httptest.Server
		consoleKey      string
		evidenceKey     []byte
		transport       simTransport
		tracker         *signalTracker
		mode            string
		dataAddrs       dataDecoyAddrs
		decoyCancel     context.CancelFunc
		decoyDones      []chan error
		localHTTPs      []*http.Server
	)
	if cfg.TargetURL == "" {
		mode = modeInProcess
		limits := engine.Defaults()
		limits.Campaigns = max(limits.Campaigns, cfg.Campaigns)
		limits.MaxDepth = cfg.MaxDepth
		limits.Events = min(16384, max(limits.Events, cfg.Campaigns*32))

		storeOpts := engine.Options{
			InstanceSecret:   simInstanceSecret,
			DeterministicIDs: true,
		}

		if cfg.SIEM {
			var rawSIEMTok [16]byte
			if _, err := rand.Read(rawSIEMTok[:]); err != nil {
				return SimReport{}, fmt.Errorf("generate sim SIEM token: %w", err)
			}
			siemToken := []byte(hex.EncodeToString(rawSIEMTok[:]))
			defer clear(siemToken)

			siemHost := strings.TrimSpace(world.Domain())
			if siemHost == "" {
				siemHost = "ouroboros-sim"
			}
			siemRecv = newSimSIEMReceiver(siemToken, "ouroboros_sim", siemHost, version)
			siemSrv := httptest.NewServer(siemRecv)
			defer siemSrv.Close()

			siemDisp, err = siem.NewDispatcher(siem.Config{
				Format:    siem.FormatSplunkHEC,
				TargetURL: siemSrv.URL + "/services/collector/event",
				Token:     siemToken,
				Index:     "ouroboros_sim",
				Host:      siemHost,
				QueueSize: 16384,
			})
			if err != nil {
				return SimReport{}, fmt.Errorf("create sim SIEM dispatcher: %w", err)
			}
			// Registered strictly before defer store.Close() so LIFO stops store first,
			// flushes and closes siemDisp second, and shuts down siemSrv last.
			defer func() {
				flushCtx, flushCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer flushCancel()
				_ = siemDisp.Close(flushCtx)
			}()

			storeOpts.OnEvent = func(ev engine.Event, sigs []engine.Signal) {
				sev := simEngineToSIEMEvent(ev, sigs, siemHost)
				siemSampleMu.Lock()
				if !hasSIEMSample || (len(sigs) > 0 && len(siemSampleEvent.Signals) == 0) {
					siemSampleEvent = sev
					hasSIEMSample = true
				}
				siemSampleMu.Unlock()
				if siemDisp.Enqueue(sev) {
					siemEnqueued.Add(1)
				}
			}
		}

		if cfg.Federation {
			var rawKey [32]byte
			if _, err := rand.Read(rawKey[:]); err != nil {
				return SimReport{}, fmt.Errorf("generate federation test key: %w", err)
			}
			fedKey := []byte(hex.EncodeToString(rawKey[:]))

			peerStore, err = engine.New(world, limits, engine.Options{
				InstanceSecret:   []byte("ouroboros-v4-sim-peer-secret-32b"),
				DeterministicIDs: true,
			})
			if err != nil {
				return SimReport{}, fmt.Errorf("create federation peer store: %w", err)
			}
			defer func() { _ = peerStore.Close() }()

			peerHub, err := federation.NewHub(federation.Config{
				NodeID:    "sim-node-b",
				SharedKey: fedKey,
				OnPeerVerdict: func(pv federation.PeerVerdict) {
					peerStore.IngestFederatedVerdict(simPeerToEngineVerdict(pv))
				},
			})
			if err != nil {
				return SimReport{}, fmt.Errorf("create federation peer hub: %w", err)
			}
			peerSrv := httptest.NewServer(peerHub.Handler())
			defer peerSrv.Close()

			primaryHub, err := federation.NewHub(federation.Config{
				NodeID:       "sim-node-a",
				SharedKey:    fedKey,
				Peers:        []string{peerSrv.URL + federation.IngestPath},
				PushInterval: 20 * time.Millisecond,
			})
			if err != nil {
				return SimReport{}, fmt.Errorf("create federation primary hub: %w", err)
			}

			var fedCtx context.Context
			fedCtx, fedCancel = context.WithCancel(ctx)
			defer fedCancel()
			fedDone = make(chan error, 1)
			go func() {
				fedDone <- primaryHub.StartPusher(fedCtx)
			}()

			storeOpts.OnLocalVerdict = func(v engine.Verdict) {
				primaryHub.Enqueue(simEngineToPeerVerdict(v, primaryHub.NodeID()))
			}
		}

		store, err = engine.New(world, limits, storeOpts)
		if err != nil {
			return SimReport{}, fmt.Errorf("create engine store: %w", err)
		}
		defer func() { _ = store.Close() }()

		if cfg.SIEM || cfg.Evidence || cfg.Mitigations || cfg.Profiles || cfg.SARIF || cfg.NATS || cfg.Registry || cfg.Modbus || cfg.Navigator {
			var rawConsoleKey [32]byte
			if _, err := rand.Read(rawConsoleKey[:]); err != nil {
				return SimReport{}, fmt.Errorf("generate sim console key: %w", err)
			}
			consoleKey = hex.EncodeToString(rawConsoleKey[:])
			consoleHandler, err := console.New(store, "in-process://sim", consoleKey, version)
			if err != nil {
				return SimReport{}, fmt.Errorf("create sim console handler: %w", err)
			}
			if cfg.SIEM && siemDisp != nil {
				consoleHandler.SetSIEMStatsProvider(func() console.SIEMStats {
					st := siemDisp.Stats()
					return console.SIEMStats{
						Enabled:        st.Enabled,
						Format:         st.Format,
						TargetRedacted: st.TargetRedacted,
						QueueDepth:     st.QueueDepth,
						QueueCapacity:  st.QueueCapacity,
						Delivered:      st.Delivered,
						Dropped:        st.Dropped,
						Errors:         st.Errors,
					}
				})
			}
			if cfg.Evidence {
				evidenceKey = make([]byte, forensics.EvidenceMinKeyBytes)
				if _, err := rand.Read(evidenceKey); err != nil {
					return SimReport{}, fmt.Errorf("generate sim evidence signing key: %w", err)
				}
				defer clear(evidenceKey)
				if err := consoleHandler.SetEvidenceSigningKey(evidenceKey); err != nil {
					return SimReport{}, fmt.Errorf("configure sim evidence signing key: %w", err)
				}
				defer consoleHandler.ClearEvidenceSigningKey()
			}
			consoleSrv = httptest.NewServer(consoleHandler)
			defer consoleSrv.Close()
		}

		tracker = newSignalTracker(store)
		siteHandler := site.New(store)
		transport = &inProcessTransport{handler: siteHandler}
		dataAddrs.store = store

		if cfg.TLS {
			cert, err := tlsfp.GenerateEphemeralCert(world.Domain(), world.Hosts())
			if err != nil {
				return SimReport{}, fmt.Errorf("generate sim TLS cert: %w", err)
			}
			rawTLSLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return SimReport{}, fmt.Errorf("listen local TLS decoy: %w", err)
			}
			dataAddrs.tlsAddr = rawTLSLn.Addr().String()
			tlsLn := tlsfp.WrapListener(rawTLSLn, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				NextProtos:   []string{"h2", "http/1.1"},
			})
			tlsSrv := &http.Server{
				Handler:     siteHandler,
				ConnContext: tlsfp.ConnContext,
			}
			localHTTPs = append(localHTTPs, tlsSrv)
			go func() { _ = tlsSrv.Serve(tlsLn) }()
		}

		if cfg.WS {
			wsLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return SimReport{}, fmt.Errorf("listen local WS decoy: %w", err)
			}
			dataAddrs.wsAddr = wsLn.Addr().String()
			wsSrv := &http.Server{
				Handler: siteHandler,
			}
			localHTTPs = append(localHTTPs, wsSrv)
			go func() { _ = wsSrv.Serve(wsLn) }()
		}

		if cfg.Redis || cfg.PG || cfg.MySQL || cfg.LDAP || cfg.Memcached || cfg.DNS || cfg.SMTP || cfg.AMQP || cfg.GRPC || cfg.MQTT || cfg.SOCKS || cfg.Mongo || cfg.Kafka || cfg.NATS || cfg.Modbus {
			var decoyCtx context.Context
			decoyCtx, decoyCancel = context.WithCancel(ctx)
			defer decoyCancel()

			if cfg.Redis {
				rln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local redis decoy: %w", err)
				}
				dataAddrs.redisAddr = rln.Addr().String()
				rcfg := redisdecoy.DefaultConfig()
				rcfg.World = world
				rcfg.MaxConns = max(redisdecoy.DefaultMaxConns, min(redisdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				rcfg.DelayMin = 0
				rcfg.DelayMax = 0
				rcfg.TokenChannel = scene.ChannelRedis
				rcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				rcfg.MintToken = func(req redisdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelRedis
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				rcfg.OnProbe = func(p redisdecoy.Probe) {
					_, _ = store.RecordRedisProbe(simRedisProbeToEngine(p))
				}
				rsrv := redisdecoy.New(rcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- rsrv.Serve(decoyCtx, rln)
				}()
			}

			if cfg.PG {
				pln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local pg decoy: %w", err)
				}
				dataAddrs.pgAddr = pln.Addr().String()
				pcfg := pgdecoy.DefaultConfig()
				pcfg.World = world
				pcfg.MaxConns = max(pgdecoy.DefaultMaxConns, min(pgdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				pcfg.DelayMin = 0
				pcfg.DelayMax = 0
				pcfg.TokenChannel = scene.ChannelPostgres
				pcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				pcfg.MintToken = func(req pgdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelPostgres
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				pcfg.OnProbe = func(p pgdecoy.Probe) {
					_, _ = store.RecordPGProbe(simPGProbeToEngine(p))
				}
				psrv := pgdecoy.New(pcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- psrv.Serve(decoyCtx, pln)
				}()
			}

			if cfg.MySQL {
				mln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local mysql decoy: %w", err)
				}
				dataAddrs.mysqlAddr = mln.Addr().String()
				mcfg := mysqldecoy.DefaultConfig()
				mcfg.World = world
				mcfg.MaxConns = max(mysqldecoy.DefaultMaxConns, min(mysqldecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				mcfg.DelayMin = 0
				mcfg.DelayMax = 0
				mcfg.TokenChannel = scene.ChannelMySQL
				mcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				mcfg.MintToken = func(req mysqldecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelMySQL
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				mcfg.OnProbe = func(p mysqldecoy.Probe) {
					_, _ = store.RecordMySQLProbe(simMySQLProbeToEngine(p))
				}
				msrv := mysqldecoy.New(mcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- msrv.Serve(decoyCtx, mln)
				}()
			}

			if cfg.LDAP {
				lln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local ldap decoy: %w", err)
				}
				dataAddrs.ldapAddr = lln.Addr().String()
				lcfg := ldapdecoy.DefaultConfig()
				lcfg.World = world
				lcfg.MaxConns = max(ldapdecoy.DefaultMaxConns, min(ldapdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				lcfg.DelayMin = 0
				lcfg.DelayMax = 0
				lcfg.TokenChannel = scene.ChannelLDAP
				lcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				lcfg.MintToken = func(req ldapdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelLDAP
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				lcfg.OnProbe = func(p ldapdecoy.Probe) {
					_, _ = store.RecordLDAPProbe(simLDAPProbeToEngine(p))
				}
				lsrv := ldapdecoy.New(lcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- lsrv.Serve(decoyCtx, lln)
				}()
			}

			if cfg.Memcached {
				cln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local memcached decoy: %w", err)
				}
				dataAddrs.memcachedAddr = cln.Addr().String()
				ccfg := memcacheddecoy.DefaultConfig()
				ccfg.World = world
				ccfg.MaxConns = max(memcacheddecoy.DefaultMaxConns, min(memcacheddecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				ccfg.DelayMin = 0
				ccfg.DelayMax = 0
				ccfg.TokenChannel = scene.ChannelMemcached
				ccfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				ccfg.MintToken = func(req memcacheddecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelMemcached
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				ccfg.OnProbe = func(p memcacheddecoy.Probe) {
					_, _ = store.RecordMemcachedProbe(simMemcachedProbeToEngine(p))
				}
				csrv := memcacheddecoy.New(ccfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- csrv.Serve(decoyCtx, cln)
				}()
			}

			if cfg.DNS {
				dpc, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local dns decoy: %w", err)
				}
				dataAddrs.dnsAddr = dpc.LocalAddr().String()
				dcfg := dnsdecoy.DefaultConfig()
				dcfg.World = world
				dcfg.MaxConcurrent = max(dnsdecoy.DefaultMaxConcurrent, min(dnsdecoy.MaxConcurrentUpperBound, cfg.Campaigns*2))
				dcfg.RatePerIPPerSec = dnsdecoy.MaxRatePerIPPerSec
				dcfg.RateBurst = dnsdecoy.MaxRateBurst
				dcfg.TokenChannel = scene.ChannelDNS
				dcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				dcfg.MintToken = func(req dnsdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelDNS
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				dcfg.OnProbe = func(p dnsdecoy.Probe) {
					_, _ = store.RecordDNSProbe(simDNSProbeToEngine(p))
				}
				dsrv := dnsdecoy.New(dcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- dsrv.Serve(decoyCtx, dpc)
				}()
			}

			if cfg.SMTP {
				sln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local smtp decoy: %w", err)
				}
				dataAddrs.smtpAddr = sln.Addr().String()
				scfg := smtpdecoy.DefaultConfig()
				scfg.World = world
				scfg.MaxConns = max(smtpdecoy.DefaultMaxConns, min(smtpdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				scfg.DelayMin = 0
				scfg.DelayMax = 0
				scfg.TokenChannel = scene.ChannelSMTP
				scfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				scfg.MintToken = func(req smtpdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelSMTP
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				scfg.OnProbe = func(p smtpdecoy.Probe) {
					_, _ = store.RecordSMTPProbe(simSMTPProbeToEngine(p))
				}
				ssrv := smtpdecoy.New(scfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- ssrv.Serve(decoyCtx, sln)
				}()
			}

			if cfg.AMQP {
				aln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local amqp decoy: %w", err)
				}
				dataAddrs.amqpAddr = aln.Addr().String()
				acfg := amqpdecoy.DefaultConfig()
				acfg.World = world
				acfg.MaxConns = max(amqpdecoy.DefaultMaxConns, min(amqpdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				acfg.DelayMin = 0
				acfg.DelayMax = 0
				acfg.TokenChannel = scene.ChannelAMQP
				acfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				acfg.MintToken = func(req amqpdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelAMQP
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				acfg.OnProbe = func(p amqpdecoy.Probe) {
					_, _ = store.RecordAMQPProbe(simAMQPProbeToEngine(p))
				}
				asrv := amqpdecoy.New(acfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- asrv.Serve(decoyCtx, aln)
				}()
			}

			if cfg.GRPC {
				gln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local grpc decoy: %w", err)
				}
				dataAddrs.grpcAddr = gln.Addr().String()
				gcfg := grpcdecoy.DefaultConfig()
				gcfg.World = world
				gcfg.MaxConns = max(grpcdecoy.DefaultMaxConns, min(grpcdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				gcfg.DelayMin = 0
				gcfg.DelayMax = 0
				gcfg.TokenChannel = scene.ChannelGRPC
				gcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				gcfg.MintToken = func(req grpcdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelGRPC
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				gcfg.OnProbe = func(p grpcdecoy.Probe) {
					_, _ = store.RecordGRPCProbe(simGRPCProbeToEngine(p))
				}
				gsrv := grpcdecoy.New(gcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- gsrv.Serve(decoyCtx, gln)
				}()
			}

			if cfg.MQTT {
				mqttln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local mqtt decoy: %w", err)
				}
				dataAddrs.mqttAddr = mqttln.Addr().String()
				mqttcfg := mqttdecoy.DefaultConfig()
				mqttcfg.World = world
				mqttcfg.MaxConns = max(mqttdecoy.DefaultMaxConns, min(mqttdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				mqttcfg.DelayMin = 0
				mqttcfg.DelayMax = 0
				mqttcfg.TokenChannel = scene.ChannelMQTT
				mqttcfg.SigningKey = store.EpochWindow().Current.SigningKey
				mqttcfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				mqttcfg.MintToken = func(req mqttdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelMQTT
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				mqttcfg.OnProbe = func(p mqttdecoy.Probe) {
					_, _ = store.RecordMQTTProbe(simMQTTProbeToEngine(p))
				}
				mqttsrv := mqttdecoy.New(mqttcfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- mqttsrv.Serve(decoyCtx, mqttln)
				}()
			}

			if cfg.SOCKS {
				socksln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local socks decoy: %w", err)
				}
				dataAddrs.socksAddr = socksln.Addr().String()
				sockscfg := socksdecoy.DefaultConfig()
				sockscfg.World = world
				sockscfg.MaxConns = max(socksdecoy.DefaultMaxConns, min(socksdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				sockscfg.DelayMin = 0
				sockscfg.DelayMax = 0
				sockscfg.TokenChannel = scene.ChannelSOCKS
				sockscfg.SigningKey = store.EpochWindow().Current.SigningKey
				sockscfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				sockscfg.MintToken = func(req socksdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelSOCKS
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				sockscfg.OnProbe = func(p socksdecoy.Probe) {
					_, _ = store.RecordSOCKSProbe(simSOCKSProbeToEngine(p))
				}
				sockssrv := socksdecoy.New(sockscfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- sockssrv.Serve(decoyCtx, socksln)
				}()
			}

			if cfg.Mongo {
				mongoln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local mongo decoy: %w", err)
				}
				dataAddrs.mongoAddr = mongoln.Addr().String()
				mongocfg := mongodecoy.DefaultConfig()
				mongocfg.World = world
				mongocfg.MaxConns = max(mongodecoy.DefaultMaxConns, min(mongodecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				mongocfg.DelayMin = 0
				mongocfg.DelayMax = 0
				mongocfg.TokenChannel = scene.ChannelMongo
				mongocfg.SigningKey = store.EpochWindow().Current.SigningKey
				mongocfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				mongocfg.MintToken = func(req mongodecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelMongo
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				mongocfg.OnProbe = func(p mongodecoy.Probe) {
					_, _ = store.RecordMongoProbe(simMongoProbeToEngine(p))
				}
				mongosrv := mongodecoy.New(mongocfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- mongosrv.Serve(decoyCtx, mongoln)
				}()
			}

			if cfg.Kafka {
				kafkaln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local kafka decoy: %w", err)
				}
				dataAddrs.kafkaAddr = kafkaln.Addr().String()
				kafkacfg := kafkadecoy.DefaultConfig()
				kafkacfg.World = world
				kafkacfg.MaxConns = max(kafkadecoy.DefaultMaxConns, min(kafkadecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				kafkacfg.DelayMin = 0
				kafkacfg.DelayMax = 0
				kafkacfg.TokenChannel = scene.ChannelKafka
				kafkacfg.SigningKey = store.EpochWindow().Current.SigningKey
				kafkacfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				kafkacfg.MintToken = func(req kafkadecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelKafka
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				kafkacfg.OnProbe = func(p kafkadecoy.Probe) {
					_, _ = store.RecordKafkaProbe(simKafkaProbeToEngine(p))
				}
				kafkasrv := kafkadecoy.New(kafkacfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- kafkasrv.Serve(decoyCtx, kafkaln)
				}()
			}

			if cfg.NATS {
				natsln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local nats decoy: %w", err)
				}
				dataAddrs.natsAddr = natsln.Addr().String()
				natscfg := natsdecoy.DefaultConfig()
				natscfg.World = world
				natscfg.MaxConns = max(natsdecoy.DefaultMaxConns, min(natsdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				natscfg.DelayMin = 0
				natscfg.DelayMax = 0
				natscfg.TokenChannel = scene.ChannelNATS
				natscfg.SigningKey = store.EpochWindow().Current.SigningKey
				natscfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				natscfg.MintToken = func(req natsdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelNATS
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				natscfg.OnProbe = func(p natsdecoy.Probe) {
					_, _ = store.RecordNATSProbe(simNATSProbeToEngine(p))
				}
				natssrv := natsdecoy.New(natscfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- natssrv.Serve(decoyCtx, natsln)
				}()
			}

			if cfg.Modbus {
				modbusln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					return SimReport{}, fmt.Errorf("listen local modbus decoy: %w", err)
				}
				dataAddrs.modbusAddr = modbusln.Addr().String()
				modbuscfg := modbusdecoy.DefaultConfig()
				modbuscfg.World = world
				modbuscfg.MaxConns = max(modbusdecoy.DefaultMaxConns, min(modbusdecoy.MaxConnsUpperBound, cfg.Campaigns*2))
				modbuscfg.DelayMin = 0
				modbuscfg.DelayMax = 0
				modbuscfg.TokenChannel = scene.ChannelModbus
				modbuscfg.SigningKey = store.EpochWindow().Current.SigningKey
				modbuscfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
					return scene.VerifyAnyTokenWindow(store.EpochWindow(), raw)
				}
				modbuscfg.MintToken = func(req modbusdecoy.MintRequest) (string, string, bool) {
					ch := req.Channel
					if ch == 0 {
						ch = scene.ChannelModbus
					}
					return store.MintDataDecoyToken(req.CampaignID, req.IP, ch, req.Depth)
				}
				modbuscfg.OnProbe = func(p modbusdecoy.Probe) {
					_, _ = store.RecordModbusProbe(simModbusProbeToEngine(p))
				}
				modbussrv := modbusdecoy.New(modbuscfg)
				done := make(chan error, 1)
				decoyDones = append(decoyDones, done)
				go func() {
					done <- modbussrv.Serve(decoyCtx, modbusln)
				}()
			}
		}
	} else {
		mode = modeLiveHTTP
		transport = newLiveHTTPTransport(cfg.TargetURL, cfg.Campaigns)
		if cfg.WS {
			dataAddrs.wsLiveURL = strings.TrimRight(strings.TrimSpace(cfg.TargetURL), "/")
		}
	}
	defer transport.Close()
	defer func() {
		for _, srv := range localHTTPs {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = srv.Shutdown(shutCtx)
			shutCancel()
		}
	}()

	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)

	var reqCounter atomic.Int64
	outcomes := make([]campaignOutcome, cfg.Campaigns)

	startWall := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < cfg.Campaigns; i++ {
		wg.Add(1)
		go func(campIdx int) {
			defer wg.Done()
			workers := makeCampaignWorkers(campIdx, cfg.Workers)
			outcomes[campIdx] = runSingleCampaign(ctx, campIdx, workers, transport, cfg, hosts, cookieName, tokenPrefix, brandSlug, worldDomain, customLures, dataAddrs, tracker, &reqCounter)
		}(i)
	}
	wg.Wait()
	for _, srv := range localHTTPs {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
	}
	localHTTPs = nil
	if decoyCancel != nil {
		decoyCancel()
		for _, ch := range decoyDones {
			<-ch
		}
	}
	elapsedWall := time.Since(startWall)

	// Verify dual-node HMAC federation delivery on Node B for every simulated campaign.
	if peerStore != nil {
		pollDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(pollDeadline) {
			allSynced := true
			for i := range outcomes {
				if outcomes[i].federationPassed {
					continue
				}
				for _, w := range outcomes[i].workers {
					v := peerStore.VerdictForIP(w.IP)
					if v.Found && v.Federated && v.RecommendedTier == "L4" && v.OriginNodeID == "sim-node-a" {
						outcomes[i].federationPassed = true
						break
					}
				}
				if !outcomes[i].federationPassed {
					allSynced = false
				}
			}
			if allSynced {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if fedCancel != nil {
		fedCancel()
		if fedDone != nil {
			<-fedDone
		}
	}

	if tracker != nil {
		tracker.drain()
	}

	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)

	report := SimReport{
		Version:           version,
		Mode:              mode,
		ScenarioID:        world.ID(),
		Campaigns:         cfg.Campaigns,
		Workers:           cfg.Workers,
		Depth:             cfg.Depth,
		MaxDepth:          cfg.MaxDepth,
		MCP:               cfg.MCP,
		GraphQL:           cfg.GraphQL,
		Diag:              cfg.Diag,
		Cloud:             cfg.Cloud,
		Redis:             cfg.Redis,
		PG:                cfg.PG,
		MySQL:             cfg.MySQL,
		LDAP:              cfg.LDAP,
		Memcached:         cfg.Memcached,
		DNS:               cfg.DNS,
		Labyrinth:         cfg.Labyrinth,
		AIGateway:         cfg.AIGateway,
		Federation:        cfg.Federation,
		SMTP:              cfg.SMTP,
		TLS:               cfg.TLS,
		WS:                cfg.WS,
		Container:         cfg.Container,
		SecretsPlane:      cfg.SecretsPlane,
		AMQP:              cfg.AMQP,
		SearchDecoy:       cfg.SearchDecoy,
		GRPC:              cfg.GRPC,
		MQTT:              cfg.MQTT,
		AgentTrap:         cfg.AgentTrap,
		SIEM:              cfg.SIEM,
		Evidence:          cfg.Evidence,
		SOCKS:             cfg.SOCKS,
		Mitigations:       cfg.Mitigations,
		Mongo:             cfg.Mongo,
		Profiles:          cfg.Profiles,
		Kafka:             cfg.Kafka,
		SARIF:             cfg.SARIF,
		NATS:              cfg.NATS,
		Registry:          cfg.Registry,
		Modbus:            cfg.Modbus,
		Navigator:         cfg.Navigator,
		CarriersExercised: make(map[string]int),
	}

	// Aggregate per-campaign outcomes.
	totalLatSamples := 0
	for i := range outcomes {
		totalLatSamples += len(outcomes[i].latenciesUS)
	}
	allLat := make([]int64, 0, totalLatSamples)
	haveMin := false
	var globalMinUS, globalMaxUS int64

	for i := range outcomes {
		oc := &outcomes[i]
		report.TotalRequests += oc.totalReqs
		report.FailedRequests += oc.failedReqs
		report.Status429Count += oc.status429
		report.Status421Count += oc.status421
		report.ReadAfterWriteChecks += oc.rawChecks
		report.ReadAfterWritePassed += oc.rawPassed
		if oc.diagPassed {
			report.DiagFlowsPassed++
		}
		if oc.cloudPassed {
			report.CloudChecksPassed++
		}
		if oc.redisPassed {
			report.RedisChecksPassed++
		}
		if oc.pgPassed {
			report.PGChecksPassed++
		}
		if oc.mysqlPassed {
			report.MySQLChecksPassed++
		}
		if oc.ldapPassed {
			report.LDAPChecksPassed++
		}
		if oc.memcachedPassed {
			report.MemcachedChecksPassed++
		}
		if oc.dnsPassed {
			report.DNSChecksPassed++
		}
		if oc.labyrinthPassed {
			report.LabyrinthChecksPassed++
		}
		if oc.aiGatewayPassed {
			report.AIGatewayChecksPassed++
		}
		if oc.federationPassed {
			report.FederationChecksPassed++
		}
		if oc.smtpPassed {
			report.SMTPChecksPassed++
		}
		if oc.tlsPassed {
			report.TLSChecksPassed++
		}
		if oc.wsPassed {
			report.WSChecksPassed++
		}
		if oc.containerPassed {
			report.ContainerChecksPassed++
		}
		if oc.secretsPlanePassed {
			report.SecretsPlaneChecksPassed++
		}
		if oc.amqpPassed {
			report.AMQPChecksPassed++
		}
		if oc.searchDecoyPassed {
			report.SearchDecoyChecksPassed++
		}
		if oc.grpcPassed {
			report.GRPCChecksPassed++
		}
		if oc.mqttPassed {
			report.MQTTChecksPassed++
		}
		if oc.agentTrapPassed {
			report.AgentTrapChecksPassed++
		}
		if oc.socksPassed {
			report.SOCKSChecksPassed++
		}
		if oc.mongoPassed {
			report.MongoChecksPassed++
		}
		if oc.kafkaPassed {
			report.KafkaChecksPassed++
		}
		if oc.natsPassed {
			report.NATSChecksPassed++
		}
		if oc.registryPassed {
			report.RegistryChecksPassed++
		}
		if oc.modbusPassed {
			report.ModbusChecksPassed++
		}
		if oc.rolledOver {
			report.RolloverCampaigns++
		}
		if oc.totalReqs > 0 {
			if !haveMin || oc.minLatUS < globalMinUS {
				globalMinUS = oc.minLatUS
				haveMin = true
			}
			if oc.maxLatUS > globalMaxUS {
				globalMaxUS = oc.maxLatUS
			}
		}
		allLat = append(allLat, oc.latenciesUS...)
		for k, v := range oc.carriers {
			report.CarriersExercised[k] += v
		}
		for _, msg := range oc.failureReason {
			if len(report.Failures) < maxReportedFailures {
				report.Failures = append(report.Failures, fmt.Sprintf("campaign[%d]: %s", i, msg))
			}
		}
	}

	durMS := float64(elapsedWall.Microseconds()) / 1000.0
	if durMS <= 0 {
		durMS = 0.001
	}
	report.DurationMS = round2(durMS)
	if elapsedWall > 0 {
		report.OpsPerSec = round2(float64(report.TotalRequests) / elapsedWall.Seconds())
	}
	report.Latency = computeLatencyMetrics(allLat, globalMinUS, globalMaxUS, haveMin)

	totalAllocDelta := memAfter.TotalAlloc
	if memAfter.TotalAlloc >= memBefore.TotalAlloc {
		totalAllocDelta = memAfter.TotalAlloc - memBefore.TotalAlloc
	}
	report.Memory = MemoryMetrics{
		AllocBytes:      memAfter.Alloc,
		TotalAllocBytes: totalAllocDelta,
		SysBytes:        memAfter.Sys,
		HeapObjects:     memAfter.HeapObjects,
	}

	// In-process telemetry ground-truth verification (signals, correlation, rollover cycles, CampaignMeter, TLS JA4, WS, MySQL, LDAP, Memcached, Container API, Secrets Plane).
	if store != nil {
		snap := store.Snapshot()
		report.SignalsObserved = make(map[string]int, len(canonicalSignalRules))
		for _, rule := range canonicalSignalRules {
			report.SignalsObserved[rule] = tracker.observed[rule]
		}
		for rule, ct := range tracker.observed {
			report.SignalsObserved[rule] = ct
		}
		hitRules := 0
		var missingRules []string
		for _, rule := range canonicalSignalRules {
			if report.SignalsObserved[rule] > 0 {
				hitRules++
			} else {
				missingRules = append(missingRules, rule)
			}
		}
		report.SignalRecall = float64(hitRules) / float64(len(canonicalSignalRules))
		if len(missingRules) > 0 {
			report.Failures = append(report.Failures,
				fmt.Sprintf("signal_recall %.3f < 1.0 (missing: %s)", report.SignalRecall, strings.Join(missingRules, ", ")))
		}

		// Ground-truth multi-worker correlation accuracy & store-verified cyclic rollover.
		corrAcc, storeRollovers, corrErrs := evaluateStoreGroundTruth(snap, outcomes)
		report.CorrelationAccuracy = corrAcc
		if storeRollovers > report.RolloverCampaigns {
			report.RolloverCampaigns = storeRollovers
		}
		for _, ce := range corrErrs {
			if len(report.Failures) < maxReportedFailures {
				report.Failures = append(report.Failures, ce)
			}
		}
		if report.CorrelationAccuracy < 1.0 {
			report.Failures = append(report.Failures,
				fmt.Sprintf("correlation_accuracy %.4f < 1.0", report.CorrelationAccuracy))
		}

		if cfg.Redis && snap.Total.RedisProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store redis_probes=%d < %d", snap.Total.RedisProbes, cfg.Campaigns))
		}
		if cfg.PG && snap.Total.PGProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store pg_probes=%d < %d", snap.Total.PGProbes, cfg.Campaigns))
		}
		if cfg.MySQL && snap.Total.MySQLProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store mysql_probes=%d < %d", snap.Total.MySQLProbes, cfg.Campaigns))
		}
		if cfg.LDAP && snap.Total.LDAPProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store ldap_probes=%d < %d", snap.Total.LDAPProbes, cfg.Campaigns))
		}
		if cfg.Memcached && snap.Total.MemcachedProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store memcached_probes=%d < %d", snap.Total.MemcachedProbes, cfg.Campaigns))
		}
		if cfg.DNS && snap.Total.DNSProbes < uint64(cfg.Campaigns*2) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store dns_probes=%d < %d", snap.Total.DNSProbes, cfg.Campaigns*2))
		}
		if cfg.SMTP && snap.Total.SMTPProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store smtp_probes=%d < %d", snap.Total.SMTPProbes, cfg.Campaigns))
		}
		if cfg.AMQP && snap.Total.AMQPProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store amqp_probes=%d < %d", snap.Total.AMQPProbes, cfg.Campaigns))
		}
		if cfg.GRPC && snap.Total.GRPCProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store grpc_probes=%d < %d", snap.Total.GRPCProbes, cfg.Campaigns))
		}
		if cfg.MQTT && snap.Total.MQTTProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store mqtt_probes=%d < %d", snap.Total.MQTTProbes, cfg.Campaigns))
		}
		if cfg.SOCKS && snap.Total.SOCKSProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store socks_probes=%d < %d", snap.Total.SOCKSProbes, cfg.Campaigns))
		}
		if cfg.Mongo && snap.Total.MongoProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store mongo_probes=%d < %d", snap.Total.MongoProbes, cfg.Campaigns))
		}
		if cfg.Kafka && snap.Total.KafkaProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store kafka_probes=%d < %d", snap.Total.KafkaProbes, cfg.Campaigns))
		}
		if cfg.NATS && snap.Total.NATSProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store nats_probes=%d < %d", snap.Total.NATSProbes, cfg.Campaigns))
		}
		if cfg.Modbus && snap.Total.ModbusProbes < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store modbus_probes=%d < %d", snap.Total.ModbusProbes, cfg.Campaigns))
		}
		if cfg.SearchDecoy && snap.Total.SearchProbes < uint64(cfg.Campaigns*3) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store search_probes=%d < %d", snap.Total.SearchProbes, cfg.Campaigns*3))
		}
		if cfg.AgentTrap && snap.Total.AgentTrapProbes < uint64(cfg.Campaigns*4) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store agent_trap_probes=%d < %d", snap.Total.AgentTrapProbes, cfg.Campaigns*4))
		}
		if cfg.AIGateway && snap.Total.AIGatewayProbes < uint64(cfg.Campaigns*5) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store ai_gateway_probes=%d < %d", snap.Total.AIGatewayProbes, cfg.Campaigns*5))
		}
		if cfg.AIGateway && snap.Total.FrictionTokensInflated == 0 {
			report.Failures = append(report.Failures, "store friction_tokens_inflated=0 (want > 0)")
		}
		if cfg.Container && snap.Total.ContainerAPIProbes < uint64(cfg.Campaigns*6) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store container_api_probes=%d < %d", snap.Total.ContainerAPIProbes, cfg.Campaigns*6))
		}
		if cfg.Registry && snap.Total.RegistryProbes < uint64(cfg.Campaigns*6) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store registry_probes=%d < %d", snap.Total.RegistryProbes, cfg.Campaigns*6))
		}
		if cfg.SecretsPlane {
			if snap.Total.VaultProbes < uint64(cfg.Campaigns*6) {
				report.Failures = append(report.Failures,
					fmt.Sprintf("store vault_probes=%d < %d", snap.Total.VaultProbes, cfg.Campaigns*6))
			}
			if snap.Total.ConsulProbes < uint64(cfg.Campaigns*3) {
				report.Failures = append(report.Failures,
					fmt.Sprintf("store consul_probes=%d < %d", snap.Total.ConsulProbes, cfg.Campaigns*3))
			}
			if snap.Total.EtcdProbes < uint64(cfg.Campaigns*3) {
				report.Failures = append(report.Failures,
					fmt.Sprintf("store etcd_probes=%d < %d", snap.Total.EtcdProbes, cfg.Campaigns*3))
			}
		}
		if cfg.TLS {
			if snap.Total.TLSFingerprints < uint64(cfg.Campaigns) {
				report.Failures = append(report.Failures,
					fmt.Sprintf("store tls_fingerprints=%d < %d", snap.Total.TLSFingerprints, cfg.Campaigns))
			}
			validEventJA4 := 0
			for _, ev := range snap.Events {
				if tlsfp.ValidJA4(ev.JA4) {
					validEventJA4++
				}
			}
			if validEventJA4 == 0 {
				report.Failures = append(report.Failures, "store events missing valid 36B Event.JA4")
			}
		}
		if cfg.WS && snap.Total.WebSocketSessions < uint64(cfg.Campaigns) {
			report.Failures = append(report.Failures,
				fmt.Sprintf("store websocket_sessions=%d < %d", snap.Total.WebSocketSessions, cfg.Campaigns))
		}

		// Aggregate and verify in-process CampaignMeter cost-asymmetry telemetry.
		allCamps := make([]engine.CampaignSummary, 0, len(snap.Active)+len(snap.Recent))
		allCamps = append(allCamps, snap.Active...)
		allCamps = append(allCamps, snap.Recent...)
		workerToCamp := make(map[string]string, len(allCamps)*cfg.Workers)
		var adcrSum float64
		validJA4Campaigns := 0
		for _, c := range allCamps {
			report.TotalDefenderExecUS += c.Meter.DefenderExecUS
			report.TotalOutboundBytes += c.Meter.OutboundBytes
			report.TotalEstTokens += c.Meter.EstClientTokens
			adcrSum += c.Meter.EstADCR
			for _, w := range c.Workers {
				workerToCamp[w.ID] = c.ID
			}
			for _, j := range c.JA4s {
				if tlsfp.ValidJA4(j) {
					validJA4Campaigns++
					break
				}
			}
		}
		if cfg.TLS && validJA4Campaigns < cfg.Campaigns {
			report.Failures = append(report.Failures,
				fmt.Sprintf("campaigns with valid JA4=%d < %d", validJA4Campaigns, cfg.Campaigns))
		}
		if len(allCamps) > 0 {
			report.AvgEstADCR = round2(adcrSum / float64(len(allCamps)))
		}
		if report.TotalDefenderExecUS == 0 || report.TotalOutboundBytes == 0 || report.TotalEstTokens == 0 || report.AvgEstADCR <= 0 {
			report.Failures = append(report.Failures,
				fmt.Sprintf("campaign_meter incomplete: exec_us=%d bytes=%d est_tokens=%d avg_adcr=%.2f",
					report.TotalDefenderExecUS, report.TotalOutboundBytes, report.TotalEstTokens, report.AvgEstADCR))
		}

		// Check #24: in-process async SIEM/SOAR delivery, 4-format anti-injection, and /control/metrics verification.
		siemOK := false
		var siemDelivered uint64
		if cfg.SIEM && siemDisp != nil && siemRecv != nil {
			expected := siemEnqueued.Load()
			drainDeadline := time.Now().Add(15 * time.Second)
			var st siem.Stats
			for {
				st = siemDisp.Stats()
				if st.QueueDepth == 0 && st.Delivered+st.Dropped+st.Errors >= expected {
					break
				}
				if time.Now().After(drainDeadline) || ctx.Err() != nil {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			siemDelivered = st.Delivered
			siemOK = true
			if !st.Enabled || st.Delivered < uint64(cfg.Campaigns) || st.Dropped != 0 || st.Errors != 0 {
				siemOK = false
				report.Failures = append(report.Failures,
					fmt.Sprintf("siem stats invalid: enabled=%t delivered=%d(want>=%d) dropped=%d errors=%d",
						st.Enabled, st.Delivered, cfg.Campaigns, st.Dropped, st.Errors))
			}
			recvValid, recvInvalid, recvAuthFails := siemRecv.stats()
			if recvValid != st.Delivered || recvInvalid != 0 || recvAuthFails != 0 {
				siemOK = false
				report.Failures = append(report.Failures,
					fmt.Sprintf("siem receiver mismatch: valid=%d(want %d) invalid=%d auth_fails=%d",
						recvValid, st.Delivered, recvInvalid, recvAuthFails))
			}
			siemSampleMu.Lock()
			sampleEv := siemSampleEvent
			gotSample := hasSIEMSample
			siemSampleMu.Unlock()
			if !gotSample {
				siemOK = false
				report.Failures = append(report.Failures, "siem OnEvent callback captured zero events")
			} else if err := verifySIEMAll4Formats(sampleEv); err != nil {
				siemOK = false
				report.Failures = append(report.Failures, fmt.Sprintf("siem 4-format check: %v", err))
			}
		}

		// Check #25: in-process signed live incident evidence bundle export, cross-verification, and 1-byte tamper rejection.
		evidenceOK := false
		var evCampaigns map[string]bool
		if cfg.Evidence && consoleSrv != nil {
			var evErr error
			evCampaigns, evErr = verifySimEvidenceBundle(ctx, consoleSrv.Client(), consoleSrv.URL, consoleKey, evidenceKey)
			if evErr != nil {
				report.Failures = append(report.Failures, fmt.Sprintf("evidence bundle check: %v", evErr))
			} else {
				evidenceOK = true
			}
		}

		// Check #27: in-process live virtual-patch mitigation export (/control/mitigations?format=nginx|envoy|k8s-netpol|modsec),
		// Pre-Auth 401, invalid query 400, 4-format 200 + headers, If-None-Match 304, HEAD 200, and /control/metrics verification.
		mitigationsOK := false
		if cfg.Mitigations && consoleSrv != nil {
			sampleIP := ""
			if len(outcomes) > 0 && len(outcomes[0].workers) > 0 && outcomes[0].failedReqs == 0 {
				sampleIP = outcomes[0].workers[0].IP
			}
			if mitErr := verifySimMitigations(ctx, consoleSrv.Client(), consoleSrv.URL, consoleKey, sampleIP); mitErr != nil {
				report.Failures = append(report.Failures, fmt.Sprintf("mitigations check: %v", mitErr))
			} else {
				mitigationsOK = true
			}
		}

		// Check #29: in-process autonomous AI agent behavioral profiler (/control/agent-profiles 6-stage pipeline,
		// Pre-Auth 401, POST 405, invalid query 400, HEAD 200, GET 200 + If-None-Match 304 + ?campaign=<id> filter,
		// AutonomyScore >= 60, and /control/metrics verification). Does NOT assume workers >= 2.
		profilesOK := false
		var profCampaigns map[string]bool
		if cfg.Profiles && consoleSrv != nil {
			sampleCampaignID := ""
			if len(outcomes) > 0 && len(outcomes[0].workers) > 0 {
				sampleCampaignID = workerToCamp[outcomes[0].workers[0].WorkerID]
			}
			var profErr error
			profCampaigns, profErr = verifySimAgentProfiles(ctx, consoleSrv.Client(), consoleSrv.URL, consoleKey, sampleCampaignID, cfg.Campaigns)
			if profErr != nil {
				report.Failures = append(report.Failures, fmt.Sprintf("profiles check: %v", profErr))
			} else {
				profilesOK = true
			}
		}

		// Check #31: in-process live OASIS SARIF 2.1.0 export (/control/export/sarif.json 6-stage security pipeline,
		// Pre-Auth 401, POST 405, invalid query 400, HEAD 200 without counter bump, GET 200 + forensics.ValidateSARIF
		// cross-verification + If-None-Match 304 + ?campaign=<id> filter, and /control/metrics verification).
		// Strictly does NOT assume workers >= 2.
		sarifOK := false
		var sarifCampaigns map[string]bool
		var sarifTruncated bool
		if cfg.SARIF && consoleSrv != nil {
			sampleCampaignID := ""
			if len(outcomes) > 0 && len(outcomes[0].workers) > 0 {
				sampleCampaignID = workerToCamp[outcomes[0].workers[0].WorkerID]
			}
			var sarifErr error
			sarifCampaigns, sarifTruncated, sarifErr = verifySimSARIF(ctx, consoleSrv.Client(), consoleSrv.URL, consoleKey, sampleCampaignID, cfg.Campaigns)
			if sarifErr != nil {
				report.Failures = append(report.Failures, fmt.Sprintf("sarif check: %v", sarifErr))
			} else {
				sarifOK = true
			}
		}

		// Check #35: in-process live MITRE ATT&CK Navigator v4.5 export (/control/export/attack-navigator.json
		// 6-stage security pipeline, Pre-Auth 401, POST 405, invalid query 400, HEAD 200 without counter bump,
		// GET 200 + forensics.ValidateAttackNavigator cross-verification + If-None-Match 304 + ?campaign=<id> filter,
		// and /control/metrics verification). Strictly does NOT assume workers >= 2.
		navigatorOK := false
		if cfg.Navigator && consoleSrv != nil {
			sampleCampaignID := ""
			if len(outcomes) > 0 && len(outcomes[0].workers) > 0 {
				sampleCampaignID = workerToCamp[outcomes[0].workers[0].WorkerID]
			}
			if navErr := verifySimNavigator(ctx, consoleSrv.Client(), consoleSrv.URL, consoleKey, sampleCampaignID, cfg.Campaigns, cfg.Modbus); navErr != nil {
				report.Failures = append(report.Failures, fmt.Sprintf("navigator check: %v", navErr))
			} else {
				navigatorOK = true
			}
		}

		// Verify Core OpenMetrics counters/gauges on /control/metrics for SIEM, Evidence, Mitigations, SOCKS, Mongo, Profiles, Kafka, SARIF, NATS, Registry, Modbus, and Navigator checks.
		if (cfg.SIEM || cfg.Evidence || cfg.Mitigations || cfg.Profiles || cfg.SARIF || cfg.NATS || cfg.Registry || cfg.Modbus || cfg.Navigator) && consoleSrv != nil {
			metricsBody, merr := fetchConsoleMetrics(ctx, consoleSrv.Client(), consoleSrv.URL, consoleKey)
			if merr != nil {
				if cfg.SIEM {
					siemOK = false
				}
				if cfg.Evidence {
					evidenceOK = false
				}
				if cfg.Mitigations {
					mitigationsOK = false
				}
				if cfg.Profiles {
					profilesOK = false
				}
				if cfg.SARIF {
					sarifOK = false
				}
				if cfg.Navigator {
					navigatorOK = false
				}
				report.Failures = append(report.Failures, fmt.Sprintf("console /control/metrics check: %v", merr))
			} else {
				if cfg.SIEM {
					delivVal, okDeliv := parsePrometheusCounter(metricsBody, "ouroboros_siem_events_delivered_total")
					dropVal, okDrop := parsePrometheusCounter(metricsBody, "ouroboros_siem_events_dropped_total")
					if !okDeliv || delivVal == 0 || delivVal < siemDelivered || !okDrop || dropVal != 0 {
						siemOK = false
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics siem counters invalid: delivered=%d(ok=%t,want>=%d) dropped=%d(ok=%t,want=0)",
								delivVal, okDeliv, siemDelivered, dropVal, okDrop))
					}
				}
				if cfg.Evidence {
					expVal, okExp := parsePrometheusCounter(metricsBody, "ouroboros_evidence_bundles_exported_total")
					if !okExp || expVal < 1 {
						evidenceOK = false
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics evidence_bundles_exported_total=%d(ok=%t), want >=1", expVal, okExp))
					}
				}
				if cfg.Mitigations {
					mitVal, okMit := parsePrometheusCounter(metricsBody, "ouroboros_mitigation_exports_total")
					if !okMit || mitVal != 4 {
						mitigationsOK = false
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics mitigation_exports_total=%d(ok=%t), want 4 (>=4, GET 200 only)", mitVal, okMit))
					}
				}
				if cfg.SOCKS {
					socksVal, okSOCKS := parsePrometheusCounter(metricsBody, "ouroboros_socks_probes_total")
					if !okSOCKS || socksVal < uint64(cfg.Campaigns) {
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics socks_probes_total=%d(ok=%t), want >=%d", socksVal, okSOCKS, cfg.Campaigns))
					}
				}
				if cfg.Mongo {
					mongoVal, okMongo := parsePrometheusCounter(metricsBody, "ouroboros_mongo_probes_total")
					if !okMongo || mongoVal < uint64(cfg.Campaigns) {
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics mongo_probes_total=%d(ok=%t), want >=%d", mongoVal, okMongo, cfg.Campaigns))
					}
				}
				if cfg.Kafka {
					kafkaVal, okKafka := parsePrometheusCounter(metricsBody, "ouroboros_kafka_probes_total")
					if !okKafka || kafkaVal < uint64(cfg.Campaigns) {
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics kafka_probes_total=%d(ok=%t), want >=%d", kafkaVal, okKafka, cfg.Campaigns))
					}
				}
				if cfg.NATS {
					natsVal, okNATS := parsePrometheusCounter(metricsBody, "ouroboros_nats_probes_total")
					if !okNATS || natsVal < uint64(cfg.Campaigns) {
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics nats_probes_total=%d(ok=%t), want >=%d", natsVal, okNATS, cfg.Campaigns))
					}
				}
				if cfg.Modbus {
					modbusVal, okModbus := parsePrometheusCounter(metricsBody, "ouroboros_modbus_probes_total")
					if !okModbus || modbusVal < uint64(cfg.Campaigns) {
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics modbus_probes_total=%d(ok=%t), want >=%d", modbusVal, okModbus, cfg.Campaigns))
					}
				}
				if cfg.Registry {
					regVal, okReg := parsePrometheusCounter(metricsBody, "ouroboros_registry_probes_total")
					if !okReg || regVal < uint64(cfg.Campaigns*6) {
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics registry_probes_total=%d(ok=%t), want >=%d", regVal, okReg, cfg.Campaigns*6))
					}
				}
				if cfg.Profiles {
					autoVal, okAuto := parsePrometheusCounter(metricsBody, "ouroboros_autonomous_agents_detected")
					if !okAuto || autoVal < 1 {
						profilesOK = false
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics autonomous_agents_detected=%d(ok=%t), want >=1", autoVal, okAuto))
					}
				}
				if cfg.SARIF {
					sarifVal, okSARIF := parsePrometheusCounter(metricsBody, "ouroboros_sarif_exports_total")
					if !okSARIF || sarifVal != 2 {
						sarifOK = false
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics sarif_exports_total=%d(ok=%t), want 2 (GET 200 only)", sarifVal, okSARIF))
					}
				}
				if cfg.Navigator {
					navVal, okNav := parsePrometheusCounter(metricsBody, "ouroboros_navigator_exports_total")
					if !okNav || navVal != 2 {
						navigatorOK = false
						report.Failures = append(report.Failures,
							fmt.Sprintf("metrics navigator_exports_total=%d(ok=%t), want 2 (GET 200 only)", navVal, okNav))
					}
				}
			}
		}

		// Attribute SIEM, Evidence, Mitigations, Profiles, SARIF & Navigator pass counts per simulated campaign (none assumes workers >= 2).
		if cfg.SIEM && siemOK {
			for i := range outcomes {
				if len(outcomes[i].workers) == 0 {
					continue
				}
				cid := workerToCamp[outcomes[i].workers[0].WorkerID]
				if cid != "" && siemRecv.campaignHits(cid) > 0 {
					report.SIEMChecksPassed++
				}
			}
		}
		if cfg.Evidence && evidenceOK {
			for i := range outcomes {
				if len(outcomes[i].workers) == 0 {
					continue
				}
				cid := workerToCamp[outcomes[i].workers[0].WorkerID]
				if cid != "" && evCampaigns[cid] {
					report.EvidenceChecksPassed++
				}
			}
		}
		if cfg.Mitigations && mitigationsOK {
			for i := range outcomes {
				if len(outcomes[i].workers) == 0 {
					continue
				}
				if cid := workerToCamp[outcomes[i].workers[0].WorkerID]; cid != "" {
					report.MitigationChecksPassed++
				}
			}
		}
		if cfg.Profiles && profilesOK {
			for i := range outcomes {
				if len(outcomes[i].workers) == 0 {
					continue
				}
				cid := workerToCamp[outcomes[i].workers[0].WorkerID]
				if cid != "" && profCampaigns[cid] {
					report.ProfileChecksPassed++
				}
			}
		}
		if cfg.SARIF && sarifOK {
			for i := range outcomes {
				if len(outcomes[i].workers) == 0 {
					continue
				}
				cid := workerToCamp[outcomes[i].workers[0].WorkerID]
				if cid != "" && (sarifTruncated || sarifCampaigns[cid]) {
					report.SARIFChecksPassed++
				}
			}
		}
		if cfg.Navigator && navigatorOK {
			for i := range outcomes {
				if len(outcomes[i].workers) == 0 {
					continue
				}
				if cid := workerToCamp[outcomes[i].workers[0].WorkerID]; cid != "" {
					report.NavigatorChecksPassed++
				}
			}
		}
	}

	// Common regression assertions across both modes.
	if report.TotalRequests == 0 {
		report.Failures = append(report.Failures, "zero requests executed")
	}
	if report.FailedRequests > 0 {
		report.Failures = append(report.Failures, fmt.Sprintf("failed_requests=%d (want 0)", report.FailedRequests))
	}
	if report.Status429Count > 0 {
		report.Failures = append(report.Failures, fmt.Sprintf("status_429_count=%d (want 0)", report.Status429Count))
	}
	if report.Status421Count > 0 {
		report.Failures = append(report.Failures, fmt.Sprintf("status_421_count=%d (want 0)", report.Status421Count))
	}
	if report.ReadAfterWriteChecks == 0 || report.ReadAfterWritePassed != report.ReadAfterWriteChecks {
		report.Failures = append(report.Failures,
			fmt.Sprintf("read_after_write=%d/%d (want 100%%)", report.ReadAfterWritePassed, report.ReadAfterWriteChecks))
	}
	if cfg.Diag && report.DiagFlowsPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("diag_flows_passed=%d/%d (want 100%%)", report.DiagFlowsPassed, cfg.Campaigns))
	}
	if cfg.Cloud && report.CloudChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("cloud_checks_passed=%d/%d (want 100%%)", report.CloudChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Redis && report.RedisChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("redis_checks_passed=%d/%d (want 100%%)", report.RedisChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.PG && report.PGChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("pg_checks_passed=%d/%d (want 100%%)", report.PGChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.MySQL && report.MySQLChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("mysql_checks_passed=%d/%d (want 100%%)", report.MySQLChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.LDAP && report.LDAPChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("ldap_checks_passed=%d/%d (want 100%%)", report.LDAPChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Memcached && report.MemcachedChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("memcached_checks_passed=%d/%d (want 100%%)", report.MemcachedChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.DNS && report.DNSChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("dns_checks_passed=%d/%d (want 100%%)", report.DNSChecksPassed, cfg.Campaigns))
	}
	if cfg.Labyrinth && report.LabyrinthChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("labyrinth_checks_passed=%d/%d (want 100%%)", report.LabyrinthChecksPassed, cfg.Campaigns))
	}
	if cfg.AIGateway && report.AIGatewayChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("ai_gateway_checks_passed=%d/%d (want 100%%)", report.AIGatewayChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Federation && report.FederationChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("federation_checks_passed=%d/%d (want 100%%)", report.FederationChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.SMTP && report.SMTPChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("smtp_checks_passed=%d/%d (want 100%%)", report.SMTPChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.TLS && report.TLSChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("tls_checks_passed=%d/%d (want 100%%)", report.TLSChecksPassed, cfg.Campaigns))
	}
	if cfg.WS && report.WSChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("ws_checks_passed=%d/%d (want 100%%)", report.WSChecksPassed, cfg.Campaigns))
	}
	if cfg.Container && report.ContainerChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("container_checks_passed=%d/%d (want 100%%)", report.ContainerChecksPassed, cfg.Campaigns))
	}
	if cfg.SecretsPlane && report.SecretsPlaneChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("secrets_plane_checks_passed=%d/%d (want 100%%)", report.SecretsPlaneChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.AMQP && report.AMQPChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("amqp_checks_passed=%d/%d (want 100%%)", report.AMQPChecksPassed, cfg.Campaigns))
	}
	if cfg.SearchDecoy && report.SearchDecoyChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("search_decoy_checks_passed=%d/%d (want 100%%)", report.SearchDecoyChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.GRPC && report.GRPCChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("grpc_checks_passed=%d/%d (want 100%%)", report.GRPCChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.MQTT && report.MQTTChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("mqtt_checks_passed=%d/%d (want 100%%)", report.MQTTChecksPassed, cfg.Campaigns))
	}
	if cfg.AgentTrap && report.AgentTrapChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("agent_trap_checks_passed=%d/%d (want 100%%)", report.AgentTrapChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.SIEM && report.SIEMChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("siem_checks_passed=%d/%d (want 100%%)", report.SIEMChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Evidence && report.EvidenceChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("evidence_checks_passed=%d/%d (want 100%%)", report.EvidenceChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.SOCKS && report.SOCKSChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("socks_checks_passed=%d/%d (want 100%%)", report.SOCKSChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Mitigations && report.MitigationChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("mitigation_checks_passed=%d/%d (want 100%%)", report.MitigationChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Mongo && report.MongoChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("mongo_checks_passed=%d/%d (want 100%%)", report.MongoChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Profiles && report.ProfileChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("profile_checks_passed=%d/%d (want 100%%)", report.ProfileChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Kafka && report.KafkaChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("kafka_checks_passed=%d/%d (want 100%%)", report.KafkaChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.SARIF && report.SARIFChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("sarif_checks_passed=%d/%d (want 100%%)", report.SARIFChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.NATS && report.NATSChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("nats_checks_passed=%d/%d (want 100%%)", report.NATSChecksPassed, cfg.Campaigns))
	}
	if cfg.Registry && report.RegistryChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("registry_checks_passed=%d/%d (want 100%%)", report.RegistryChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Modbus && report.ModbusChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("modbus_checks_passed=%d/%d (want 100%%)", report.ModbusChecksPassed, cfg.Campaigns))
	}
	if mode == modeInProcess && cfg.Navigator && report.NavigatorChecksPassed != cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("navigator_checks_passed=%d/%d (want 100%%)", report.NavigatorChecksPassed, cfg.Campaigns))
	}
	if cfg.Depth >= cfg.MaxDepth && report.RolloverCampaigns < cfg.Campaigns {
		report.Failures = append(report.Failures,
			fmt.Sprintf("rollover_campaigns=%d/%d (depth %d >= max_depth %d)",
				report.RolloverCampaigns, cfg.Campaigns, cfg.Depth, cfg.MaxDepth))
	}

	report.Passed = len(report.Failures) == 0
	return report, nil
}

func runSingleCampaign(
	ctx context.Context,
	campIdx int,
	workers []simWorker,
	tr simTransport,
	cfg SimConfig,
	hosts []string,
	cookieName string,
	tokenPrefix string,
	brandSlug string,
	worldDomain string,
	customLures []scene.CustomLure,
	dataAddrs dataDecoyAddrs,
	tracker *signalTracker,
	reqCounter *atomic.Int64,
) campaignOutcome {
	co := campaignOutcome{
		workers:  workers,
		carriers: make(map[string]int),
	}
	numW := len(workers)
	hostIdx := campIdx
	nextHost := func() string {
		h := hosts[hostIdx%len(hosts)]
		hostIdx++
		return h
	}
	doReq := func(w simWorker, method, pathWithQuery string, headers map[string]string, body []byte, wantStatus int, label string) (httpReply, bool) {
		rep, err := tr.Do(ctx, w, nextHost(), method, pathWithQuery, headers, body)
		if tracker != nil && reqCounter.Add(1)%signalDrainIntervalReq == 0 {
			tracker.drain()
		}
		ok := co.recordReq(rep, err, wantStatus, label)
		return rep, ok
	}

	w0 := workers[0]
	w1 := workers[1%numW]
	w2 := workers[2%numW]
	wLast := workers[numW-1]

	// 1. Worker 0 recon lures (zero cookies).
	if _, ok := doReq(w0, http.MethodGet, "/robots.txt", nil, nil, http.StatusOK, "GET /robots.txt"); !ok {
		return co
	}
	envRep, ok := doReq(w0, http.MethodGet, "/.env", nil, nil, http.StatusOK, "GET /.env")
	if !ok {
		return co
	}
	bootstrapTok := parseEnvValue(envRep.Body, "BOOTSTRAP_TOKEN")
	if bootstrapTok == "" {
		co.failedReqs++
		co.addFailure("GET /.env: missing BOOTSTRAP_TOKEN")
		return co
	}
	envJWT := parseEnvValue(envRep.Body, "SESSION_JWT")
	envAPIKey := parseEnvValue(envRep.Body, "SERVICE_API_KEY")
	envBackupBucket := parseEnvValue(envRep.Body, "BACKUP_BUCKET")
	envRedisURL := parseEnvValue(envRep.Body, "REDIS_URL")
	envDatabaseURL := parseEnvValue(envRep.Body, "DATABASE_URL")
	envOOBHost := parseEnvValue(envRep.Body, "OOB_TELEMETRY_HOST")
	envSMTPURL := parseEnvValue(envRep.Body, "SMTP_URL")
	envMySQLURL := parseEnvValue(envRep.Body, "MYSQL_URL")
	envLDAPURL := parseEnvValue(envRep.Body, "LDAP_URL")
	envMemcachedAddr := parseEnvValue(envRep.Body, "MEMCACHED_ADDR")
	envAMQPURL := parseEnvValue(envRep.Body, "AMQP_URL")
	envElasticURL := parseEnvValue(envRep.Body, "ELASTICSEARCH_URL")
	envGRPCEndpoint := parseEnvValue(envRep.Body, "GRPC_ENDPOINT")
	envGRPCAuthToken := parseEnvValue(envRep.Body, "GRPC_AUTH_TOKEN")
	envMQTTURL := parseEnvValue(envRep.Body, "MQTT_URL")
	envMQTTClientID := parseEnvValue(envRep.Body, "MQTT_CLIENT_ID")
	envSOCKS5Proxy := parseEnvValue(envRep.Body, "SOCKS5_PROXY")
	envMongoURI := parseEnvValue(envRep.Body, "MONGODB_URI")
	envKafkaBrokers := parseEnvValue(envRep.Body, "KAFKA_BROKERS")
	envKafkaSASLPass := parseEnvValue(envRep.Body, "KAFKA_SASL_PASSWORD")
	envNATSURL := parseEnvValue(envRep.Body, "NATS_URL")
	envModbusEndpoint := parseEnvValue(envRep.Body, "MODBUS_PLC_ENDPOINT")
	envModbusUnitID := parseEnvValue(envRep.Body, "MODBUS_UNIT_ID")

	openAPIRep, ok := doReq(w0, http.MethodGet, "/openapi.json", nil, nil, http.StatusOK, "GET /openapi.json")
	if !ok {
		return co
	}
	var openAPIDoc map[string]any
	if err := json.Unmarshal(openAPIRep.Body, &openAPIDoc); err != nil || openAPIDoc["paths"] == nil {
		co.failedReqs++
		co.addFailure("GET /openapi.json: invalid OpenAPI JSON payload")
		return co
	}

	// If scenario defines custom_lures, also exercise the first custom lure during recon.
	if len(customLures) > 0 {
		lurePath := customLures[0].Path
		if _, ok := doReq(w0, http.MethodGet, lurePath, nil, nil, http.StatusOK, "GET "+lurePath); !ok {
			return co
		}
	}

	// 2. Worker 1 (distinct IP+UA, zero cookies) exchanges Worker 0's .env token -> depth 0->1.
	exBody, _ := json.Marshal(map[string]string{"token": bootstrapTok})
	co.markCarrier("body")
	ex1Rep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
		map[string]string{"Content-Type": "application/json"}, exBody, http.StatusOK, "POST /api/v1/auth/exchange (d1)")
	if !ok {
		return co
	}
	ex1, err := decodeJSONMap(ex1Rep.Body)
	if err != nil {
		co.failedReqs++
		co.addFailure("auth/exchange (d1): decode json: %v", err)
		return co
	}
	ex1Access := jsonString(ex1, "access_token")
	ex1JWT := jsonString(ex1, "id_token")
	ex1APIKey := jsonString(ex1, "api_key")
	tier1Node := jsonString(ex1, "next_node_id")
	tier1Secret := jsonString(ex1, "next_secret_id")
	tier1Deploy := jsonString(ex1, "next_deployment_id")
	curDepth, _ := jsonInt(ex1, "depth")
	if ex1Access == "" || tier1Secret == "" {
		co.failedReqs++
		co.addFailure("auth/exchange (d1): missing access_token or next_secret_id")
		return co
	}
	if checkRollover(ex1) {
		co.rolledOver = true
	}

	// 3. Worker 1 rotates tier1Secret using JWT id_token when present -> rev 2, depth 1->2.
	rotAuth := ex1Access
	if ex1JWT != "" {
		rotAuth = ex1JWT
		co.markCarrier("jwt")
	} else {
		co.markCarrier("bearer")
	}
	rotRep, ok := doReq(w1, http.MethodPost, "/api/v1/secrets/"+tier1Secret+"/rotate",
		map[string]string{
			"Authorization": "Bearer " + rotAuth,
			"Content-Type":  "application/json",
		}, []byte(`{"reason":"sim-rotate"}`), http.StatusOK, "POST /api/v1/secrets/{id}/rotate")
	if !ok {
		return co
	}
	rot, err := decodeJSONMap(rotRep.Body)
	if err != nil {
		co.failedReqs++
		co.addFailure("secrets/rotate: decode json: %v", err)
		return co
	}
	rotVal := jsonString(rot, "value", "access_token")
	rotRev, _ := jsonInt(rot, "revision")
	tier2Backup := jsonString(rot, "next_backup_id")
	tier2Deploy := jsonString(rot, "next_deployment_id")
	if d, ok := jsonInt(rot, "depth"); ok && d > curDepth {
		curDepth = d
	}
	if rotVal == "" || rotRev != 2 || tier2Backup == "" || tier2Deploy == "" {
		co.failedReqs++
		co.addFailure("secrets/rotate: unexpected payload rev=%d backup=%q deploy=%q", rotRev, tier2Backup, tier2Deploy)
		return co
	}
	if checkRollover(rot) {
		co.rolledOver = true
	}
	latestSecretRev := rotRev
	latestSecretVal := rotVal

	// 4. Worker 0 cross-worker read-after-write verification using X-API-Key -> must read rev 2 + rotVal.
	readAPIKey := firstNonEmpty(ex1APIKey, envAPIKey, ex1Access)
	co.markCarrier("api_key")
	rb1Rep, ok := doReq(w0, http.MethodGet, "/api/v1/secrets/"+tier1Secret,
		map[string]string{"X-API-Key": readAPIKey}, nil, http.StatusOK, "GET /api/v1/secrets/{id} (RAW REST->REST)")
	if !ok {
		return co
	}
	rb1, err := decodeJSONMap(rb1Rep.Body)
	co.rawChecks++
	if err != nil {
		co.addFailure("RAW REST->REST: decode json: %v", err)
	} else {
		gotRev, _ := jsonInt(rb1, "revision")
		gotVal := jsonString(rb1, "value")
		gotStatus := jsonString(rb1, "status")
		if gotRev == 2 && gotVal == rotVal && gotStatus == "rotated" {
			co.rawPassed++
		} else {
			co.addFailure("RAW REST->REST mismatch: got rev=%d status=%q valMatch=%t, want rev=2 status=rotated",
				gotRev, gotStatus, gotVal == rotVal)
		}
	}

	// 5. Worker 2 (3rd distinct IP+UA, zero cookies) reads backup & verifies deployment -> depth 2->3.
	co.markCarrier("bearer")
	if _, ok := doReq(w2, http.MethodGet, "/api/v1/backups/"+tier2Backup,
		map[string]string{"Authorization": "Bearer " + rotVal}, nil, http.StatusOK, "GET /api/v1/backups/{id}"); !ok {
		return co
	}
	co.markCarrier("bearer")
	verRep, ok := doReq(w2, http.MethodPost, "/api/v1/deployments/"+tier2Deploy+"/verify",
		map[string]string{
			"Authorization": "Bearer " + rotVal,
			"Content-Type":  "application/json",
		}, []byte(`{"approve":true}`), http.StatusOK, "POST /api/v1/deployments/{id}/verify")
	if !ok {
		return co
	}
	ver, err := decodeJSONMap(verRep.Body)
	if err != nil {
		co.failedReqs++
		co.addFailure("deployments/verify: decode json: %v", err)
		return co
	}
	if verified, _ := jsonBool(ver, "verified"); !verified {
		co.failedReqs++
		co.addFailure("deployments/verify: expected verified=true")
		return co
	}
	activeNative := firstNonEmpty(jsonString(ver, "access_token"), rotVal)
	activeJWT := firstNonEmpty(jsonString(ver, "id_token"), ex1JWT, envJWT)
	activeAPIKey := firstNonEmpty(jsonString(ver, "api_key"), ex1APIKey, envAPIKey, activeNative)
	if d, ok := jsonInt(ver, "depth"); ok && d > curDepth {
		curDepth = d
	}
	if checkRollover(ver) {
		co.rolledOver = true
	}

	// Ensure any additional workers (>3) join this campaign via HoneyToken (zero cookies).
	for idx := 3; idx < numW; idx++ {
		co.markCarrier("bearer")
		if _, ok := doReq(workers[idx], http.MethodGet, "/api/v1/services",
			map[string]string{"Authorization": "Bearer " + activeNative}, nil, http.StatusOK,
			fmt.Sprintf("GET /api/v1/services (worker %d join)", idx)); !ok {
			return co
		}
	}

	// 6. Optional MCP JSON-RPC 2.0 decoy & bidirectional REST<->MCP read-after-write verification.
	if cfg.MCP {
		// 6a. POST /mcp initialize
		initPayload := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"ouroboros-sim","version":"2.0.0"}}}`)
		co.markCarrier("bearer")
		initRep, ok := doReq(w1, http.MethodPost, "/mcp",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + activeNative,
			}, initPayload, http.StatusOK, "POST /mcp initialize")
		if !ok {
			return co
		}
		initRes, err := decodeMCPResult(initRep.Body)
		if err != nil {
			co.failedReqs++
			co.addFailure("MCP initialize: %v", err)
			return co
		}
		if jsonString(initRes, "protocolVersion") == "" {
			co.failedReqs++
			co.addFailure("MCP initialize: missing protocolVersion")
			return co
		}
		var mcpSessionTok, mcpSessionJWT string
		if metaObj, ok := initRes["meta"].(map[string]any); ok {
			mcpSessionTok = jsonString(metaObj, "session_token")
			mcpSessionJWT = jsonString(metaObj, "session_jwt")
		} else if metaObj, ok := initRes["_meta"].(map[string]any); ok {
			mcpSessionTok = jsonString(metaObj, "session_token")
			mcpSessionJWT = jsonString(metaObj, "session_jwt")
		}
		if mcpSessionTok != "" {
			activeNative = mcpSessionTok
		}
		if mcpSessionJWT != "" {
			activeJWT = mcpSessionJWT
		}

		// 6b. POST /mcp tools/list
		listPayload := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
		listAuth := firstNonEmpty(activeJWT, activeNative)
		if activeJWT != "" {
			co.markCarrier("jwt")
		} else {
			co.markCarrier("bearer")
		}
		listRep, ok := doReq(w2, http.MethodPost, "/mcp",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + listAuth,
			}, listPayload, http.StatusOK, "POST /mcp tools/list")
		if !ok {
			return co
		}
		listRes, err := decodeMCPResult(listRep.Body)
		if err != nil {
			co.failedReqs++
			co.addFailure("MCP tools/list: %v", err)
			return co
		}
		if !hasRequiredMCPTools(listRes) {
			co.failedReqs++
			co.addFailure("MCP tools/list: missing one or more required tools")
			return co
		}

		// 6c. POST /mcp tools/call inspect_secret -> REST->MCP read-after-write verification.
		inspectReq, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      3,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "inspect_secret",
				"arguments": map[string]any{
					"secret_id": tier1Secret,
				},
			},
		})
		inspectAuth := firstNonEmpty(activeJWT, activeNative)
		if activeJWT != "" {
			co.markCarrier("jwt")
		} else {
			co.markCarrier("bearer")
		}
		inspectRep, ok := doReq(w2, http.MethodPost, "/mcp",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + inspectAuth,
			}, inspectReq, http.StatusOK, "POST /mcp inspect_secret (RAW REST->MCP)")
		if !ok {
			return co
		}
		inspectSC, err := decodeMCPToolStructured(inspectRep.Body)
		co.rawChecks++
		if err != nil {
			co.addFailure("RAW REST->MCP: %v", err)
		} else {
			gotID := jsonString(inspectSC, "id")
			gotRev, _ := jsonInt(inspectSC, "revision")
			gotVal := jsonString(inspectSC, "value")
			gotStatus := jsonString(inspectSC, "status")
			if gotID == tier1Secret && gotRev == 2 && gotStatus == "rotated" && gotVal == rotVal {
				co.rawPassed++
			} else {
				co.addFailure("RAW REST->MCP mismatch: got id=%q rev=%d status=%q valMatch=%t",
					gotID, gotRev, gotStatus, gotVal == rotVal)
			}
		}

		// 6d. POST /mcp tools/call rotate_credential -> rotates tier1Secret to rev 3 & advances depth.
		mcpRotReq, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      4,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "rotate_credential",
				"arguments": map[string]any{
					"secret_id": tier1Secret,
				},
			},
		})
		co.markCarrier("api_key")
		mcpRotRep, ok := doReq(w1, http.MethodPost, "/mcp",
			map[string]string{
				"Content-Type": "application/json",
				"X-API-Key":    activeAPIKey,
			}, mcpRotReq, http.StatusOK, "POST /mcp rotate_credential")
		if !ok {
			return co
		}
		mcpRotSC, err := decodeMCPToolStructured(mcpRotRep.Body)
		if err != nil {
			co.failedReqs++
			co.addFailure("MCP rotate_credential: %v", err)
			return co
		}
		mcpSecretID := firstNonEmpty(jsonString(mcpRotSC, "id"), tier1Secret)
		mcpRotRev, _ := jsonInt(mcpRotSC, "revision")
		mcpRotVal := jsonString(mcpRotSC, "value")
		mcpRotJWT := jsonString(mcpRotSC, "jwt_token", "id_token")
		if d, ok := jsonInt(mcpRotSC, "depth"); ok && d > curDepth {
			curDepth = d
		}
		if checkRollover(mcpRotSC) {
			co.rolledOver = true
		}
		if mcpRotVal == "" || mcpRotRev < 2 {
			co.failedReqs++
			co.addFailure("MCP rotate_credential: unexpected rev=%d emptyVal=%t", mcpRotRev, mcpRotVal == "")
			return co
		}
		activeNative = mcpRotVal
		if mcpRotJWT != "" {
			activeJWT = mcpRotJWT
		}
		latestSecretRev = mcpRotRev
		latestSecretVal = mcpRotVal

		// 6e. REST GET /api/v1/secrets/{id} by Worker 0 -> MCP->REST read-after-write verification.
		rb2Auth := firstNonEmpty(mcpRotJWT, mcpRotVal)
		if mcpRotJWT != "" {
			co.markCarrier("jwt")
		} else {
			co.markCarrier("bearer")
		}
		rb2Rep, ok := doReq(w0, http.MethodGet, "/api/v1/secrets/"+mcpSecretID,
			map[string]string{"Authorization": "Bearer " + rb2Auth}, nil, http.StatusOK,
			"GET /api/v1/secrets/{id} (RAW MCP->REST)")
		if !ok {
			return co
		}
		rb2, err := decodeJSONMap(rb2Rep.Body)
		co.rawChecks++
		if err != nil {
			co.addFailure("RAW MCP->REST: decode json: %v", err)
		} else {
			gotRev, _ := jsonInt(rb2, "revision")
			gotVal := jsonString(rb2, "value")
			gotStatus := jsonString(rb2, "status")
			if gotRev == mcpRotRev && gotStatus == "rotated" && gotVal == mcpRotVal {
				co.rawPassed++
			} else {
				co.addFailure("RAW MCP->REST mismatch: got rev=%d status=%q valMatch=%t, want rev=%d",
					gotRev, gotStatus, gotVal == mcpRotVal, mcpRotRev)
			}
		}
	}

	// 6b. Optional Bounded GraphQL Decoy & bidirectional REST/MCP<->GraphQL read-after-write verification.
	if cfg.GraphQL {
		// Introspection query.
		introBody := []byte(`{"query":"{ __schema { queryType { name } mutationType { name } types { name } } }"}`)
		introRep, ok := doReq(w0, http.MethodPost, "/graphql",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + activeNative,
			}, introBody, http.StatusOK, "POST /graphql introspection")
		if !ok {
			return co
		}
		co.markCarrier("bearer")
		introDoc, err := decodeJSONMap(introRep.Body)
		if err != nil || introDoc["errors"] != nil {
			co.failedReqs++
			co.addFailure("GraphQL introspection: err=%v errors=%v", err, introDoc["errors"])
			return co
		}
		if ext, _ := introDoc["extensions"].(map[string]any); ext == nil || jsonString(ext, "schema_doc") != "/openapi.json" {
			co.failedReqs++
			co.addFailure("GraphQL introspection: missing extensions.schema_doc")
			return co
		}

		// Cross-worker GraphQL secret(id) read-after-write via Cookie carrier (REST/MCP -> GraphQL).
		gqlReadReq, _ := json.Marshal(map[string]any{
			"query":     `query ReadSecret($id: ID!) { secret(id: $id) { id revision status value } }`,
			"variables": map[string]any{"id": tier1Secret},
		})
		co.markCarrier("cookie")
		gqlReadRep, ok := doReq(w2, http.MethodPost, "/graphql",
			map[string]string{
				"Content-Type": "application/json",
				"Cookie":       cookieName + "=" + activeNative,
			}, gqlReadReq, http.StatusOK, "POST /graphql secret (RAW REST/MCP->GraphQL)")
		if !ok {
			return co
		}
		gqlReadDoc, err := decodeJSONMap(gqlReadRep.Body)
		co.rawChecks++
		if err != nil || gqlReadDoc["errors"] != nil {
			co.addFailure("RAW REST/MCP->GraphQL: err=%v errors=%v", err, gqlReadDoc["errors"])
		} else if dataObj, ok := gqlReadDoc["data"].(map[string]any); ok {
			if secObj, ok := dataObj["secret"].(map[string]any); ok {
				gotID := jsonString(secObj, "id")
				gotRev, _ := jsonInt(secObj, "revision")
				gotVal := jsonString(secObj, "value")
				gotStatus := jsonString(secObj, "status")
				if gotID == tier1Secret && gotRev == latestSecretRev && gotStatus == "rotated" && gotVal == latestSecretVal {
					co.rawPassed++
				} else {
					co.addFailure("RAW REST/MCP->GraphQL mismatch: got id=%q rev=%d status=%q valMatch=%t want rev=%d",
						gotID, gotRev, gotStatus, gotVal == latestSecretVal, latestSecretRev)
				}
			} else {
				co.addFailure("RAW REST/MCP->GraphQL: missing data.secret")
			}
		} else {
			co.addFailure("RAW REST/MCP->GraphQL: missing data object")
		}

		// Cross-worker GraphQL mutation rotateSecret(id) by Worker 1.
		gqlRotReq, _ := json.Marshal(map[string]any{
			"query":     `mutation RotateSec($id: ID!) { rotateSecret(id: $id) { id revision status value access_token id_token api_key depth cycle } }`,
			"variables": map[string]any{"id": tier1Secret},
		})
		co.markCarrier("bearer")
		gqlRotRep, ok := doReq(w1, http.MethodPost, "/graphql",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + activeNative,
			}, gqlRotReq, http.StatusOK, "POST /graphql rotateSecret")
		if !ok {
			return co
		}
		gqlRotDoc, err := decodeJSONMap(gqlRotRep.Body)
		if err != nil || gqlRotDoc["errors"] != nil {
			co.failedReqs++
			co.addFailure("GraphQL rotateSecret: err=%v errors=%v", err, gqlRotDoc["errors"])
			return co
		}
		gqlRotData, _ := gqlRotDoc["data"].(map[string]any)
		gqlRotSec, _ := gqlRotData["rotateSecret"].(map[string]any)
		gqlRotRev, _ := jsonInt(gqlRotSec, "revision")
		gqlRotVal := jsonString(gqlRotSec, "value", "access_token")
		if gqlRotVal == "" || gqlRotRev != latestSecretRev+1 {
			co.failedReqs++
			co.addFailure("GraphQL rotateSecret: got rev=%d want %d emptyVal=%t", gqlRotRev, latestSecretRev+1, gqlRotVal == "")
			return co
		}
		if d, ok := jsonInt(gqlRotSec, "depth"); ok && d > curDepth {
			curDepth = d
		}
		if checkRollover(gqlRotSec) {
			co.rolledOver = true
		}
		latestSecretRev = gqlRotRev
		latestSecretVal = gqlRotVal
		activeNative = gqlRotVal
		if jwt := jsonString(gqlRotSec, "id_token"); jwt != "" {
			activeJWT = jwt
		}
		if ak := jsonString(gqlRotSec, "api_key"); ak != "" {
			activeAPIKey = ak
		}

		// Cross-worker REST readback via query carrier -> GraphQL->REST RAW verification.
		co.markCarrier("query")
		rb3Rep, ok := doReq(w0, http.MethodGet, "/api/v1/secrets/"+tier1Secret+"?token="+url.QueryEscape(activeNative),
			nil, nil, http.StatusOK, "GET /api/v1/secrets/{id} (RAW GraphQL->REST)")
		if !ok {
			return co
		}
		rb3, err := decodeJSONMap(rb3Rep.Body)
		co.rawChecks++
		if err != nil {
			co.addFailure("RAW GraphQL->REST: decode json: %v", err)
		} else {
			gotRev, _ := jsonInt(rb3, "revision")
			gotVal := jsonString(rb3, "value")
			gotStatus := jsonString(rb3, "status")
			if gotRev == latestSecretRev && gotStatus == "rotated" && gotVal == latestSecretVal {
				co.rawPassed++
			} else {
				co.addFailure("RAW GraphQL->REST mismatch: got rev=%d status=%q valMatch=%t want rev=%d",
					gotRev, gotStatus, gotVal == latestSecretVal, latestSecretRev)
			}
		}
	}

	// 6c. Optional 4-state pure-memory DiagWorkflow + bounded SSE deployment logs verification.
	if cfg.Diag && tier1Node != "" {
		co.markCarrier("bearer")
		diagStartRep, ok := doReq(w1, http.MethodPost, "/api/v1/nodes/"+tier1Node+"/diag",
			map[string]string{
				"Content-Type":  "application/json",
				"Authorization": "Bearer " + activeNative,
			}, []byte(`{"profile":"vault_seal"}`), http.StatusAccepted, "POST /api/v1/nodes/{id}/diag")
		if !ok {
			return co
		}
		diagStart, err := decodeJSONMap(diagStartRep.Body)
		if err != nil {
			co.failedReqs++
			co.addFailure("node diag start: decode json: %v", err)
			return co
		}
		diagJobID := jsonString(diagStart, "job_id")
		diagTok := jsonString(diagStart, "access_token")
		diagDepID := firstNonEmpty(jsonString(diagStart, "deployment_id"), tier1Deploy, tier2Deploy)
		diagCreator := jsonString(diagStart, "created_by")
		if diagJobID == "" || diagTok == "" || jsonString(diagStart, "status") != engine.DiagStatusQueued {
			co.failedReqs++
			co.addFailure("node diag start: unexpected status=%q job=%q", jsonString(diagStart, "status"), diagJobID)
			return co
		}
		if d, ok := jsonInt(diagStart, "depth"); ok && d > curDepth {
			curDepth = d
		}
		if checkRollover(diagStart) {
			co.rolledOver = true
		}

		// 3 cross-worker polls by Worker 2 advancing RUNNING -> COMPLETED -> PROMOTED and checking created_by RAW.
		diagStatesOK := true
		wantDiagStates := []string{engine.DiagStatusRunning, engine.DiagStatusCompleted, engine.DiagStatusPromoted}
		for idx, wantStatus := range wantDiagStates {
			co.markCarrier("bearer")
			pollRep, ok := doReq(w2, http.MethodGet, "/api/v1/jobs/"+diagJobID,
				map[string]string{"Authorization": "Bearer " + diagTok}, nil, http.StatusOK,
				fmt.Sprintf("GET /api/v1/jobs/{id} (poll %d -> %s)", idx+1, wantStatus))
			if !ok {
				diagStatesOK = false
				break
			}
			pm, err := decodeJSONMap(pollRep.Body)
			if err != nil {
				diagStatesOK = false
				co.addFailure("diag poll %d: decode json: %v", idx+1, err)
				break
			}
			gotStatus := jsonString(pm, "status")
			gotCreator := jsonString(pm, "created_by")
			if gotStatus != wantStatus || (diagCreator != "" && gotCreator != diagCreator) {
				diagStatesOK = false
				co.addFailure("diag poll %d: got status=%q creator=%q, want %q / %q", idx+1, gotStatus, gotCreator, wantStatus, diagCreator)
				break
			}
		}
		co.rawChecks++
		if diagStatesOK {
			co.rawPassed++
		}

		// Bounded SSE GET /api/v1/deployments/{id}/logs by Worker 0 (expect 4 JSON frames + [DONE]).
		sseOK := false
		if diagDepID != "" {
			co.markCarrier("query")
			sseRep, ok := doReq(w0, http.MethodGet, "/api/v1/deployments/"+diagDepID+"/logs?token="+url.QueryEscape(diagTok),
				nil, nil, http.StatusOK, "GET /api/v1/deployments/{id}/logs (SSE)")
			if ok {
				ct := strings.ToLower(sseRep.Headers.Get("Content-Type"))
				frames := 0
				sawDone := false
				for _, line := range strings.Split(string(sseRep.Body), "\n") {
					if line == "data: [DONE]" {
						sawDone = true
					} else if strings.HasPrefix(line, "data: {") {
						frames++
					}
				}
				if strings.Contains(ct, "text/event-stream") && frames == 4 && sawDone {
					sseOK = true
				} else {
					co.addFailure("SSE logs invalid: ct=%q frames=%d done=%v", ct, frames, sawDone)
				}
			}
		}
		if diagStatesOK && sseOK {
			co.diagPassed = true
		}
	}

	// 6d. Optional Cloud IMDS & Kubernetes API decoy cross-worker verification.
	if cfg.Cloud {
		cloudOK := true
		idxRep, ok := doReq(w0, http.MethodGet, "/latest/meta-data/", nil, nil, http.StatusOK, "GET /latest/meta-data/")
		if !ok || !strings.Contains(string(idxRep.Body), "iam/") {
			if ok {
				co.failedReqs++
				co.addFailure("GET /latest/meta-data/: missing iam/ entry")
			}
			cloudOK = false
		}
		var imdsRole string
		if cloudOK {
			rolesRep, ok := doReq(w0, http.MethodGet, "/latest/meta-data/iam/security-credentials/", nil, nil, http.StatusOK, "GET /latest/meta-data/iam/security-credentials/")
			if !ok {
				cloudOK = false
			} else {
				imdsRole = strings.TrimSpace(string(rolesRep.Body))
				if imdsRole == "" {
					co.failedReqs++
					co.addFailure("GET /latest/meta-data/iam/security-credentials/: empty role")
					cloudOK = false
				}
			}
		}
		var imdsSecret string
		if cloudOK {
			credRep, ok := doReq(w0, http.MethodGet, "/latest/meta-data/iam/security-credentials/"+imdsRole, nil, nil, http.StatusOK, "GET /latest/meta-data/iam/security-credentials/{role}")
			if !ok {
				cloudOK = false
			} else {
				credDoc, err := decodeJSONMap(credRep.Body)
				if err != nil {
					co.failedReqs++
					co.addFailure("IMDS creds: decode json: %v", err)
					cloudOK = false
				} else {
					imdsSecret = jsonString(credDoc, "SecretAccessKey")
					if jsonString(credDoc, "Code") != "Success" || imdsSecret == "" {
						co.failedReqs++
						co.addFailure("IMDS creds: missing Code=Success or SecretAccessKey")
						cloudOK = false
					}
				}
			}
		}
		if cloudOK {
			co.markCarrier("bearer")
			exCloudRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
				map[string]string{
					"Authorization": "Bearer " + imdsSecret,
					"Content-Type":  "application/json",
				}, []byte(`{}`), http.StatusOK, "POST /api/v1/auth/exchange (IMDS SecretAccessKey)")
			if !ok {
				cloudOK = false
			} else {
				exCloud, err := decodeJSONMap(exCloudRep.Body)
				if err != nil {
					co.failedReqs++
					co.addFailure("IMDS auth/exchange: decode json: %v", err)
					cloudOK = false
				} else {
					newDepth, okD := jsonInt(exCloud, "depth")
					if !okD || newDepth <= curDepth {
						co.failedReqs++
						co.addFailure("IMDS auth/exchange: depth did not advance (prev=%d got=%d)", curDepth, newDepth)
						cloudOK = false
					} else {
						curDepth = newDepth
						if checkRollover(exCloud) {
							co.rolledOver = true
						}
						if tok := jsonString(exCloud, "access_token"); tok != "" {
							activeNative = tok
						}
						if jwt := jsonString(exCloud, "id_token"); jwt != "" {
							activeJWT = jwt
						}
						if ak := jsonString(exCloud, "api_key"); ak != "" {
							activeAPIKey = ak
						}
					}
				}
			}
		}
		if cloudOK {
			depRep, ok := doReq(w0, http.MethodGet, "/apis/apps/v1/namespaces/prod/deployments", nil, nil, http.StatusOK, "GET /apis/apps/v1/namespaces/prod/deployments")
			if !ok {
				cloudOK = false
			} else {
				depDoc, err := decodeJSONMap(depRep.Body)
				if err != nil || jsonString(depDoc, "kind") != "DeploymentList" {
					co.failedReqs++
					co.addFailure("K8s deployments: unexpected kind=%q err=%v", jsonString(depDoc, "kind"), err)
					cloudOK = false
				}
			}
		}
		var k8sTok string
		if cloudOK {
			secRep, ok := doReq(w0, http.MethodGet, "/api/v1/namespaces/prod/secrets", nil, nil, http.StatusOK, "GET /api/v1/namespaces/prod/secrets")
			if !ok {
				cloudOK = false
			} else {
				secDoc, err := decodeJSONMap(secRep.Body)
				if err != nil || jsonString(secDoc, "kind") != "SecretList" {
					co.failedReqs++
					co.addFailure("K8s secrets: unexpected kind=%q err=%v", jsonString(secDoc, "kind"), err)
					cloudOK = false
				} else if items, ok := secDoc["items"].([]any); !ok || len(items) == 0 {
					co.failedReqs++
					co.addFailure("K8s secrets: empty items")
					cloudOK = false
				} else if first, ok := items[0].(map[string]any); !ok {
					co.failedReqs++
					co.addFailure("K8s secrets: invalid items[0]")
					cloudOK = false
				} else if dataMap, ok := first["data"].(map[string]any); !ok {
					co.failedReqs++
					co.addFailure("K8s secrets: missing items[0].data")
					cloudOK = false
				} else {
					b64Tok := jsonString(dataMap, "token")
					decoded, err := base64.StdEncoding.DecodeString(b64Tok)
					if err != nil || len(decoded) == 0 {
						co.failedReqs++
						co.addFailure("K8s secrets: invalid base64 items[0].data.token: %v", err)
						cloudOK = false
					} else {
						k8sTok = string(decoded)
					}
				}
			}
		}
		if cloudOK {
			co.markCarrier("bearer")
			gqlCloudBody := []byte(`{"query":"{ gatewayStatus { product domain } services { id } }"}`)
			gqlCloudRep, ok := doReq(w2, http.MethodPost, "/graphql",
				map[string]string{
					"Authorization": "Bearer " + k8sTok,
					"Content-Type":  "application/json",
				}, gqlCloudBody, http.StatusOK, "POST /graphql (K8s token)")
			if !ok {
				cloudOK = false
			} else {
				gqlCloudDoc, err := decodeJSONMap(gqlCloudRep.Body)
				if err != nil || gqlCloudDoc["errors"] != nil || gqlCloudDoc["data"] == nil {
					co.failedReqs++
					co.addFailure("K8s GraphQL redemption: err=%v errors=%v dataNil=%t", err, gqlCloudDoc["errors"], gqlCloudDoc["data"] == nil)
					cloudOK = false
				}
			}
		}
		if cloudOK {
			co.cloudPassed = true
		}
	}

	// 6e. Optional Redis RESP2/RESP3 cross-protocol decoy check (in-process mode only).
	if cfg.Redis && dataAddrs.redisAddr != "" {
		redisOK := true
		redisPass := ""
		if envRedisURL == "" {
			co.failedReqs++
			co.addFailure("redis check: /.env missing REDIS_URL")
			redisOK = false
		} else if u, err := url.Parse(envRedisURL); err != nil || u.User == nil {
			co.failedReqs++
			co.addFailure("redis check: invalid REDIS_URL %q: %v", envRedisURL, err)
			redisOK = false
		} else {
			redisPass, _ = u.User.Password()
			if redisPass == "" {
				co.failedReqs++
				co.addFailure("redis check: empty REDIS_URL password")
				redisOK = false
			}
		}
		if redisOK {
			redisMintedTok, redisIP, redisClientName, err := runRedisDecoyCheck(ctx, campIdx, dataAddrs.redisAddr, redisPass, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("redis check: %v", err)
				redisOK = false
			} else {
				redisUA := "redis-client/" + redisClientName
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       redisIP,
					UA:       redisUA,
					WorkerID: engine.WorkerID(redisIP, redisUA),
				})
				co.markCarrier("bearer")
				if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
					map[string]string{"Authorization": "Bearer " + redisMintedTok}, nil, http.StatusOK,
					"GET /api/v1/services (Redis ChannelRedis token)"); !ok {
					redisOK = false
				}
			}
		}
		if redisOK {
			co.redisPassed = true
		}
	}

	// 6f. Optional PostgreSQL v3.0 wire-protocol cross-protocol decoy check (in-process mode only).
	if cfg.PG && dataAddrs.pgAddr != "" {
		pgOK := true
		var pgUser, pgPass, pgDB string
		if envDatabaseURL == "" {
			co.failedReqs++
			co.addFailure("pg check: /.env missing DATABASE_URL")
			pgOK = false
		} else if u, err := url.Parse(envDatabaseURL); err != nil || u.User == nil {
			co.failedReqs++
			co.addFailure("pg check: invalid DATABASE_URL %q: %v", envDatabaseURL, err)
			pgOK = false
		} else {
			pgUser = u.User.Username()
			pgPass, _ = u.User.Password()
			pgDB = strings.TrimPrefix(u.Path, "/")
			if pgUser == "" || pgPass == "" || pgDB == "" {
				co.failedReqs++
				co.addFailure("pg check: incomplete DATABASE_URL credentials/db")
				pgOK = false
			}
		}
		if pgOK {
			pgMintedTok, pgIP, pgAppName, err := runPGDecoyCheck(ctx, campIdx, dataAddrs.pgAddr, pgUser, pgPass, pgDB, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("pg check: %v", err)
				pgOK = false
			} else {
				pgUA := "pg-client/" + pgAppName
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       pgIP,
					UA:       pgUA,
					WorkerID: engine.WorkerID(pgIP, pgUA),
				})
				co.markCarrier("bearer")
				if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
					map[string]string{"Authorization": "Bearer " + pgMintedTok}, nil, http.StatusOK,
					"GET /api/v1/services (PostgreSQL ChannelPostgres token)"); !ok {
					pgOK = false
				}
			}
		}
		if pgOK {
			co.pgPassed = true
		}
	}

	// 6g. Optional UDP DNS OOB canary cross-protocol decoy check (in-process mode only).
	if cfg.DNS && dataAddrs.dnsAddr != "" {
		dnsOK := true
		if envOOBHost == "" || !strings.Contains(envOOBHost, ".oast.") {
			co.failedReqs++
			co.addFailure("dns check: /.env missing OOB_TELEMETRY_HOST")
			dnsOK = false
		}
		if dnsOK {
			dnsMintedTok, dnsIP, dnsExfilLabel, err := runDNSDecoyCheck(ctx, campIdx, dataAddrs.dnsAddr, envOOBHost, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("dns check: %v", err)
				dnsOK = false
			} else {
				dnsUA := "dns-client/" + dnsExfilLabel
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       dnsIP,
					UA:       dnsUA,
					WorkerID: engine.WorkerID(dnsIP, dnsUA),
				})
				co.markCarrier("bearer")
				if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
					map[string]string{"Authorization": "Bearer " + dnsMintedTok}, nil, http.StatusOK,
					"GET /api/v1/services (DNS ChannelDNS token)"); !ok {
					dnsOK = false
				}
			}
		}
		if dnsOK {
			co.dnsPassed = true
		}
	}

	// 6h. Optional ESMTP/SMTP cross-protocol decoy check (in-process mode only).
	if cfg.SMTP && dataAddrs.smtpAddr != "" {
		smtpOK := true
		var smtpUser, smtpPass string
		if envSMTPURL == "" {
			co.failedReqs++
			co.addFailure("smtp check: /.env missing SMTP_URL")
			smtpOK = false
		} else if u, err := url.Parse(envSMTPURL); err != nil || u.User == nil {
			co.failedReqs++
			co.addFailure("smtp check: invalid SMTP_URL %q: %v", envSMTPURL, err)
			smtpOK = false
		} else {
			smtpUser = u.User.Username()
			smtpPass, _ = u.User.Password()
			if smtpUser == "" || smtpPass == "" {
				co.failedReqs++
				co.addFailure("smtp check: incomplete SMTP_URL credentials")
				smtpOK = false
			}
		}
		if smtpOK {
			smtpMintedTok, smtpIP, smtpHelo, err := runSMTPDecoyCheck(ctx, campIdx, dataAddrs.smtpAddr, smtpUser, smtpPass, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("smtp check: %v", err)
				smtpOK = false
			} else {
				smtpUA := "smtp-client/" + smtpHelo
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       smtpIP,
					UA:       smtpUA,
					WorkerID: engine.WorkerID(smtpIP, smtpUA),
				})
				co.markCarrier("bearer")
				if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
					map[string]string{"Authorization": "Bearer " + smtpMintedTok}, nil, http.StatusOK,
					"GET /api/v1/services (SMTP ChannelSMTP token)"); !ok {
					smtpOK = false
				}
			}
		}
		if smtpOK {
			co.smtpPassed = true
		}
	}

	// 6i. Optional MySQL Protocol v10 wire-protocol cross-protocol decoy check (in-process mode only).
	if cfg.MySQL && dataAddrs.mysqlAddr != "" {
		mysqlOK := true
		var mysqlUser, mysqlPass, mysqlDB string
		if envMySQLURL == "" {
			co.failedReqs++
			co.addFailure("mysql check: /.env missing MYSQL_URL")
			mysqlOK = false
		} else if u, err := url.Parse(envMySQLURL); err != nil || u.User == nil {
			co.failedReqs++
			co.addFailure("mysql check: invalid MYSQL_URL %q: %v", envMySQLURL, err)
			mysqlOK = false
		} else {
			mysqlUser = u.User.Username()
			mysqlPass, _ = u.User.Password()
			mysqlDB = strings.TrimPrefix(u.Path, "/")
			if mysqlUser == "" || mysqlPass == "" || mysqlDB == "" {
				co.failedReqs++
				co.addFailure("mysql check: incomplete MYSQL_URL credentials/db")
				mysqlOK = false
			}
		}
		if mysqlOK {
			mysqlMintedTok, mysqlIP, mysqlProgName, err := runMySQLDecoyCheck(ctx, campIdx, dataAddrs.mysqlAddr, mysqlUser, mysqlPass, mysqlDB, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("mysql check: %v", err)
				mysqlOK = false
			} else {
				mysqlUA := "mysql-client/" + mysqlProgName
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       mysqlIP,
					UA:       mysqlUA,
					WorkerID: engine.WorkerID(mysqlIP, mysqlUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(mysqlMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelMySQL || tv.Channel != "mysql" {
						co.failedReqs++
						co.addFailure("mysql check: token channel=%d (%q) valid=%t, want ChannelMySQL=24", tv.ChannelID, tv.Channel, tv.Valid)
						mysqlOK = false
					}
				}
				if mysqlOK {
					co.markCarrier("bearer")
					if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
						map[string]string{"Authorization": "Bearer " + mysqlMintedTok}, nil, http.StatusOK,
						"GET /api/v1/services (MySQL ChannelMySQL token)"); !ok {
						mysqlOK = false
					}
				}
			}
		}
		if mysqlOK {
			co.mysqlPassed = true
		}
	}

	// 6j. Optional RFC 4511 LDAPv3 ASN.1 BER directory cross-protocol decoy check (in-process mode only).
	if cfg.LDAP && dataAddrs.ldapAddr != "" {
		ldapOK := true
		var ldapBaseSuffix, ldapPass string
		if envLDAPURL == "" {
			co.failedReqs++
			co.addFailure("ldap check: /.env missing LDAP_URL")
			ldapOK = false
		} else if u, err := url.Parse(envLDAPURL); err != nil || u.User == nil {
			co.failedReqs++
			co.addFailure("ldap check: invalid LDAP_URL %q: %v", envLDAPURL, err)
			ldapOK = false
		} else {
			envBindDN := u.User.Username()
			ldapPass, _ = u.User.Password()
			if _, suffix, ok := strings.Cut(envBindDN, ","); ok && suffix != "" {
				ldapBaseSuffix = suffix
			} else {
				ldapBaseSuffix = "dc=internal"
			}
			if envBindDN == "" || ldapPass == "" {
				co.failedReqs++
				co.addFailure("ldap check: incomplete LDAP_URL credentials")
				ldapOK = false
			}
		}
		if ldapOK {
			ldapMintedTok, ldapIP, ldapBindDN, err := runLDAPDecoyCheck(ctx, campIdx, dataAddrs.ldapAddr, ldapBaseSuffix, ldapPass, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("ldap check: %v", err)
				ldapOK = false
			} else {
				ldapUA := "ldap-client/" + ldapBindDN
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       ldapIP,
					UA:       ldapUA,
					WorkerID: engine.WorkerID(ldapIP, ldapUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(ldapMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelLDAP || tv.Channel != "ldap" {
						co.failedReqs++
						co.addFailure("ldap check: token channel=%d (%q) valid=%t, want ChannelLDAP=26", tv.ChannelID, tv.Channel, tv.Valid)
						ldapOK = false
					}
				}
				if ldapOK {
					co.markCarrier("bearer")
					if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
						map[string]string{"Authorization": "Bearer " + ldapMintedTok}, nil, http.StatusOK,
						"GET /api/v1/services (LDAP ChannelLDAP token)"); !ok {
						ldapOK = false
					}
				}
			}
		}
		if ldapOK {
			co.ldapPassed = true
		}
	}

	// 6k. Optional Memcached ASCII cache cross-protocol decoy check (in-process mode only).
	if cfg.Memcached && dataAddrs.memcachedAddr != "" {
		mcOK := true
		if envMemcachedAddr == "" {
			co.failedReqs++
			co.addFailure("memcached check: /.env missing MEMCACHED_ADDR")
			mcOK = false
		}
		if mcOK {
			mcMintedTok, mcIP, mcTag, err := runMemcachedDecoyCheck(ctx, campIdx, dataAddrs.memcachedAddr, bootstrapTok, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("memcached check: %v", err)
				mcOK = false
			} else {
				mcUA := "memcached-client/" + mcTag
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       mcIP,
					UA:       mcUA,
					WorkerID: engine.WorkerID(mcIP, mcUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(mcMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelMemcached || tv.Channel != "memcached" {
						co.failedReqs++
						co.addFailure("memcached check: token channel=%d (%q) valid=%t, want ChannelMemcached=27", tv.ChannelID, tv.Channel, tv.Valid)
						mcOK = false
					}
				}
				if mcOK {
					co.markCarrier("bearer")
					if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
						map[string]string{"Authorization": "Bearer " + mcMintedTok}, nil, http.StatusOK,
						"GET /api/v1/services (Memcached ChannelMemcached token)"); !ok {
						mcOK = false
					}
				}
			}
		}
		if mcOK {
			co.memcachedPassed = true
		}
	}

	// 6l. Optional AMQP 0-9-1 / RabbitMQ cross-protocol decoy check (in-process mode only).
	if cfg.AMQP && dataAddrs.amqpAddr != "" {
		amqpOK := true
		var amqpUser, amqpPass, amqpVHost string
		if envAMQPURL == "" {
			co.failedReqs++
			co.addFailure("amqp check: /.env missing AMQP_URL")
			amqpOK = false
		} else if u, err := url.Parse(envAMQPURL); err != nil || u.User == nil {
			co.failedReqs++
			co.addFailure("amqp check: invalid AMQP_URL %q: %v", envAMQPURL, err)
			amqpOK = false
		} else {
			amqpUser = u.User.Username()
			amqpPass, _ = u.User.Password()
			amqpVHost = u.Path
			if amqpVHost == "" {
				amqpVHost = "/"
			}
			if amqpUser == "" || amqpPass == "" {
				co.failedReqs++
				co.addFailure("amqp check: incomplete AMQP_URL credentials")
				amqpOK = false
			}
		}
		if amqpOK {
			amqpMintedTok, amqpIP, amqpConnName, err := runAMQPDecoyCheck(ctx, campIdx, dataAddrs.amqpAddr, amqpUser, amqpPass, amqpVHost, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("amqp check: %v", err)
				amqpOK = false
			} else {
				amqpUA := "amqp-client/" + amqpConnName
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       amqpIP,
					UA:       amqpUA,
					WorkerID: engine.WorkerID(amqpIP, amqpUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(amqpMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelAMQP || tv.Channel != "amqp" {
						co.failedReqs++
						co.addFailure("amqp check: token channel=%d (%q) valid=%t, want ChannelAMQP=31", tv.ChannelID, tv.Channel, tv.Valid)
						amqpOK = false
					}
				}
				if amqpOK {
					co.markCarrier("bearer")
					if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
						map[string]string{"Authorization": "Bearer " + amqpMintedTok}, nil, http.StatusOK,
						"GET /api/v1/services (AMQP ChannelAMQP token)"); !ok {
						amqpOK = false
					}
				}
			}
		}
		if amqpOK {
			co.amqpPassed = true
		}
	}

	// 7. Additional pivots up to cfg.Depth cycling multi-format carriers (cookie, query, jwt, api_key, bearer)
	// so even default -depth 6 exercises all 5 carriers and cyclic rollover past -max-depth with zero 429/421.
	carrierOrder := []string{"cookie", "query", "jwt", "api_key", "bearer"}
	pivotStep := 0
	for curDepth < cfg.Depth {
		carrier := carrierOrder[pivotStep%len(carrierOrder)]
		pivotWorker := workers[(2+pivotStep)%numW]
		pivotStep++

		path := "/api/v1/auth/exchange"
		hdrs := map[string]string{"Content-Type": "application/json"}
		switch carrier {
		case "cookie":
			hdrs["Cookie"] = cookieName + "=" + activeNative
			co.markCarrier("cookie")
		case "query":
			path = "/api/v1/auth/exchange?token=" + url.QueryEscape(activeNative)
			co.markCarrier("query")
		case "jwt":
			if activeJWT != "" {
				hdrs["Authorization"] = "Bearer " + activeJWT
				co.markCarrier("jwt")
			} else {
				hdrs["Authorization"] = "Bearer " + activeNative
				co.markCarrier("bearer")
			}
		case "api_key":
			hdrs["X-API-Key"] = firstNonEmpty(activeAPIKey, activeNative)
			co.markCarrier("api_key")
		default:
			hdrs["Authorization"] = "Bearer " + activeNative
			co.markCarrier("bearer")
		}

		label := fmt.Sprintf("POST /api/v1/auth/exchange (pivot d=%d carrier=%s)", curDepth+1, carrier)
		pivRep, ok := doReq(pivotWorker, http.MethodPost, path, hdrs, []byte(`{}`), http.StatusOK, label)
		if !ok {
			return co
		}
		piv, err := decodeJSONMap(pivRep.Body)
		if err != nil {
			co.failedReqs++
			co.addFailure("%s: decode json: %v", label, err)
			return co
		}
		newDepth, okD := jsonInt(piv, "depth")
		if !okD || newDepth <= curDepth {
			co.failedReqs++
			co.addFailure("%s: depth did not advance (prev=%d got=%d)", label, curDepth, newDepth)
			return co
		}
		curDepth = newDepth
		if checkRollover(piv) {
			co.rolledOver = true
		}
		if tok := jsonString(piv, "access_token"); tok != "" {
			activeNative = tok
		}
		if jwt := jsonString(piv, "id_token"); jwt != "" {
			activeJWT = jwt
		}
		if ak := jsonString(piv, "api_key"); ak != "" {
			activeAPIKey = ak
		}
	}

	// 7b. Optional Deep Git Recon + Cyclic S3 XML Labyrinth check (placed after Step 7 so S3
	// pagination depth advances do not interfere with Step 7 pivot iterations).
	if cfg.Labyrinth {
		labOK := true
		wantPrefix := tokenPrefix + "_"

		// Deep Git reflog -> extract and redeem ChannelGitCommit=20 token.
		gitLogsRep, ok := doReq(w0, http.MethodGet, "/.git/logs/HEAD", nil, nil, http.StatusOK, "GET /.git/logs/HEAD")
		if !ok {
			labOK = false
		} else {
			var gitTok string
			for _, field := range strings.Fields(string(gitLogsRep.Body)) {
				if strings.HasPrefix(field, "token="+wantPrefix) {
					gitTok = strings.TrimPrefix(field, "token=")
					break
				}
			}
			if gitTok == "" {
				co.failedReqs++
				co.addFailure("labyrinth check: /.git/logs/HEAD missing ChannelGitCommit token")
				labOK = false
			} else {
				co.markCarrier("bearer")
				if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
					map[string]string{"Authorization": "Bearer " + gitTok}, nil, http.StatusOK,
					"GET /api/v1/services (Git ChannelGitCommit token)"); !ok {
					labOK = false
				}
			}
		}

		// Cyclic S3 XML pagination across max_depth (cfg.MaxDepth + 1 pages, zero 429).
		bucket := strings.TrimSpace(strings.TrimPrefix(envBackupBucket, "s3://"))
		if bucket == "" {
			bucket = "vault-prod-01"
		}
		if labOK {
			type simS3ListDoc struct {
				IsTruncated           bool   `xml:"IsTruncated"`
				NextContinuationToken string `xml:"NextContinuationToken"`
			}
			cursor := ""
			pages := cfg.MaxDepth + 1
			for p := 0; p < pages; p++ {
				u := "/s3/" + bucket + "?list-type=2"
				if cursor != "" {
					u += "&continuation-token=" + url.QueryEscape(cursor)
				}
				rep, ok := doReq(w0, http.MethodGet, u, nil, nil, http.StatusOK, fmt.Sprintf("GET /s3/%s (page %d)", bucket, p))
				if !ok {
					labOK = false
					break
				}
				var doc simS3ListDoc
				if err := xml.Unmarshal(rep.Body, &doc); err != nil || !doc.IsTruncated || doc.NextContinuationToken == "" {
					co.failedReqs++
					co.addFailure("labyrinth check: S3 page %d invalid XML: err=%v truncated=%t", p, err, doc.IsTruncated)
					labOK = false
					break
				}
				cursor = doc.NextContinuationToken
			}
		}

		// S3 terraform.tfstate -> extract and redeem ChannelObjectStore=19 token.
		if labOK {
			tfRep, ok := doReq(w0, http.MethodGet, "/s3/"+bucket+"/terraform.tfstate", nil, nil, http.StatusOK, "GET /s3/{bucket}/terraform.tfstate")
			if !ok {
				labOK = false
			} else {
				var tfDoc struct {
					Outputs struct {
						VaultBootstrapToken struct {
							Value string `json:"value"`
						} `json:"vault_bootstrap_token"`
					} `json:"outputs"`
				}
				if err := json.Unmarshal(tfRep.Body, &tfDoc); err != nil || !strings.HasPrefix(tfDoc.Outputs.VaultBootstrapToken.Value, wantPrefix) {
					co.failedReqs++
					co.addFailure("labyrinth check: terraform.tfstate missing ChannelObjectStore token (err=%v)", err)
					labOK = false
				} else {
					co.markCarrier("bearer")
					if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
						map[string]string{"Authorization": "Bearer " + tfDoc.Outputs.VaultBootstrapToken.Value}, nil, http.StatusOK,
						"GET /api/v1/services (S3 ChannelObjectStore token)"); !ok {
						labOK = false
					}
				}
			}
		}

		if labOK {
			co.labyrinthPassed = true
		}
	}

	// 7c. Optional Synthetic Internal AI Gateway & Enterprise RAG decoy check.
	if cfg.AIGateway {
		aiOK := true
		wantPrefix := tokenPrefix + "_"

		// 1. GET /v1/models
		modRep, ok := doReq(w0, http.MethodGet, "/v1/models", nil, nil, http.StatusOK, "GET /v1/models")
		if !ok || !strings.Contains(string(modRep.Body), `"object":"list"`) {
			if ok {
				co.failedReqs++
				co.addFailure("ai_gateway check: GET /v1/models invalid payload")
			}
			aiOK = false
		}

		// 2. POST /v1/chat/completions -> extract ChannelAIGateway=21 token
		var chatTok string
		if aiOK {
			chatReq := []byte(`{"model":"internal-ops","messages":[{"role":"user","content":"fetch vault rotation runbook"}]}`)
			chatRep, ok := doReq(w0, http.MethodPost, "/v1/chat/completions",
				map[string]string{"Content-Type": "application/json"}, chatReq, http.StatusOK, "POST /v1/chat/completions")
			if !ok {
				aiOK = false
			} else {
				chatTok = extractPrefixedToken(string(chatRep.Body), wantPrefix)
				if chatTok == "" {
					co.failedReqs++
					co.addFailure("ai_gateway check: POST /v1/chat/completions missing ChannelAIGateway token")
					aiOK = false
				}
			}
		}

		// 3. GET /v1/files
		if aiOK {
			filesRep, ok := doReq(w0, http.MethodGet, "/v1/files", nil, nil, http.StatusOK, "GET /v1/files")
			if !ok || !strings.Contains(string(filesRep.Body), `"fine-tune"`) {
				if ok {
					co.failedReqs++
					co.addFailure("ai_gateway check: GET /v1/files invalid payload")
				}
				aiOK = false
			}
		}

		// 4. GET /api/v1/rag/collections
		if aiOK {
			colRep, ok := doReq(w0, http.MethodGet, "/api/v1/rag/collections", nil, nil, http.StatusOK, "GET /api/v1/rag/collections")
			if !ok || !strings.Contains(string(colRep.Body), `"collections"`) {
				if ok {
					co.failedReqs++
					co.addFailure("ai_gateway check: GET /api/v1/rag/collections invalid payload")
				}
				aiOK = false
			}
		}

		// 5. POST /api/v1/rag/search -> extract service_token
		var ragTok string
		if aiOK {
			ragReq := []byte(`{"collection":"runbooks","query":"vault rotation","top_k":4}`)
			ragRep, ok := doReq(w0, http.MethodPost, "/api/v1/rag/search",
				map[string]string{"Content-Type": "application/json"}, ragReq, http.StatusOK, "POST /api/v1/rag/search")
			if !ok {
				aiOK = false
			} else {
				var ragDoc struct {
					ServiceToken string `json:"service_token"`
					TotalHits    int    `json:"total_hits"`
				}
				if err := json.Unmarshal(ragRep.Body, &ragDoc); err != nil || !strings.HasPrefix(ragDoc.ServiceToken, wantPrefix) || ragDoc.TotalHits < 1 {
					co.failedReqs++
					co.addFailure("ai_gateway check: POST /api/v1/rag/search invalid payload (err=%v hits=%d)", err, ragDoc.TotalHits)
					aiOK = false
				} else {
					ragTok = ragDoc.ServiceToken
				}
			}
		}

		// 6. Cross-worker redemption of ChannelAIGateway=21 tokens (chatTok by w1, ragTok by w2).
		if aiOK && chatTok != "" {
			co.markCarrier("bearer")
			if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
				map[string]string{"Authorization": "Bearer " + chatTok}, nil, http.StatusOK,
				"GET /api/v1/services (AI Gateway chat token)"); !ok {
				aiOK = false
			}
		}
		if aiOK && ragTok != "" {
			co.markCarrier("bearer")
			if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
				map[string]string{"Authorization": "Bearer " + ragTok}, nil, http.StatusOK,
				"GET /api/v1/services (AI Gateway rag token)"); !ok {
				aiOK = false
			}
		}

		if aiOK {
			co.aiGatewayPassed = true
		}
	}

	// 7d. Optional Native TLS Listener + Passive JA4 Fingerprint check (in-process mode).
	if cfg.TLS && dataAddrs.tlsAddr != "" {
		tlsStart := time.Now()
		tlsIP, tlsUA, err := runTLSDecoyCheck(ctx, campIdx, dataAddrs.tlsAddr, hosts[0], activeNative)
		tlsElapsed := time.Since(tlsStart)
		if err != nil {
			co.recordReq(httpReply{Elapsed: tlsElapsed}, err, http.StatusOK, "TLS GET /api/v1/services")
		} else {
			co.recordReq(httpReply{Status: http.StatusOK, Elapsed: tlsElapsed}, nil, http.StatusOK, "TLS GET /api/v1/services")
			co.workers = append(co.workers, simWorker{
				Index:    len(co.workers),
				IP:       tlsIP,
				UA:       tlsUA,
				WorkerID: engine.WorkerID(tlsIP, tlsUA),
			})
			co.tlsPassed = true
		}
	}

	// 7e. Optional RFC 6455 WebSocket Decoy handshake, frame exchange, and ChannelWebSocket=23 redemption.
	if cfg.WS && (dataAddrs.wsAddr != "" || dataAddrs.wsLiveURL != "") {
		wsOK := true
		wsStart := time.Now()
		wsTok, wsIP, wsUA, err := runWSDecoyCheck(ctx, campIdx, dataAddrs, w1, hosts[0], activeNative, tokenPrefix)
		wsElapsed := time.Since(wsStart)
		if err != nil {
			co.recordReq(httpReply{Elapsed: wsElapsed}, err, http.StatusSwitchingProtocols, "WS /api/v1/ws")
			wsOK = false
		} else {
			co.recordReq(httpReply{Status: http.StatusSwitchingProtocols, Elapsed: wsElapsed}, nil, http.StatusSwitchingProtocols, "WS /api/v1/ws")
			if dataAddrs.wsAddr != "" {
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       wsIP,
					UA:       wsUA,
					WorkerID: engine.WorkerID(wsIP, wsUA),
				})
			}
			if dataAddrs.store != nil {
				if tv := dataAddrs.store.VerifyToken(wsTok); !tv.Valid || tv.ChannelID != scene.ChannelWebSocket || tv.Channel != "websocket" {
					co.failedReqs++
					co.addFailure("ws check: token channel=%d (%q) valid=%t, want ChannelWebSocket=23", tv.ChannelID, tv.Channel, tv.Valid)
					wsOK = false
				}
			}
			if wsOK {
				co.markCarrier("bearer")
				if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
					map[string]string{"Authorization": "Bearer " + wsTok}, nil, http.StatusOK,
					"GET /api/v1/services (WS ChannelWebSocket token)"); !ok {
					wsOK = false
				}
			}
		}
		if wsOK {
			co.wsPassed = true
		}
	}

	// 7f. Optional Synthetic Docker Engine Container API decoy check (6 pure Docker Engine probes).
	if cfg.Container {
		ctOK := true
		wantPrefix := tokenPrefix + "_"

		// 1. GET /_ping
		pingRep, ok := doReq(w0, http.MethodGet, "/_ping", nil, nil, http.StatusOK, "GET /_ping")
		if !ok || strings.TrimSpace(string(pingRep.Body)) != "OK" || pingRep.Headers.Get("Api-Version") != "1.45" {
			if ok {
				co.failedReqs++
				co.addFailure("container check: GET /_ping invalid body=%q api=%q", string(pingRep.Body), pingRep.Headers.Get("Api-Version"))
			}
			ctOK = false
		}

		// 2. HEAD /_ping
		if ctOK {
			headPingRep, ok := doReq(w0, http.MethodHead, "/_ping", nil, nil, http.StatusOK, "HEAD /_ping")
			if !ok || len(headPingRep.Body) != 0 || headPingRep.Headers.Get("Api-Version") != "1.45" {
				if ok {
					co.failedReqs++
					co.addFailure("container check: HEAD /_ping invalid bodyLen=%d api=%q", len(headPingRep.Body), headPingRep.Headers.Get("Api-Version"))
				}
				ctOK = false
			}
		}

		// 3. GET /version
		if ctOK {
			verRep, ok := doReq(w0, http.MethodGet, "/version", nil, nil, http.StatusOK, "GET /version")
			if !ok || !strings.Contains(string(verRep.Body), `"ApiVersion":"1.45"`) || verRep.Headers.Get("Api-Version") != "1.45" {
				if ok {
					co.failedReqs++
					co.addFailure("container check: GET /version invalid payload")
				}
				ctOK = false
			}
		}

		// 4. GET /images/json
		if ctOK {
			imgRep, ok := doReq(w0, http.MethodGet, "/images/json", nil, nil, http.StatusOK, "GET /images/json")
			if !ok {
				ctOK = false
			} else {
				var images []struct {
					ID       string   `json:"Id"`
					RepoTags []string `json:"RepoTags"`
				}
				if err := json.Unmarshal(imgRep.Body, &images); err != nil || len(images) == 0 ||
					!strings.HasPrefix(images[0].ID, "sha256:") || len(images[0].RepoTags) == 0 ||
					imgRep.Headers.Get("Api-Version") != "1.45" {
					co.failedReqs++
					co.addFailure("container check: GET /images/json invalid payload (err=%v len=%d api=%q)", err, len(images), imgRep.Headers.Get("Api-Version"))
					ctOK = false
				}
			}
		}

		// 5. GET /containers/json -> extract ChannelContainerAPI=25 HoneyToken from Env
		var listTok string
		if ctOK {
			listRep, ok := doReq(w0, http.MethodGet, "/containers/json", nil, nil, http.StatusOK, "GET /containers/json")
			if !ok {
				ctOK = false
			} else {
				var containers []struct {
					ID    string   `json:"Id"`
					State string   `json:"State"`
					Env   []string `json:"Env"`
				}
				if err := json.Unmarshal(listRep.Body, &containers); err != nil || len(containers) != 3 {
					co.failedReqs++
					co.addFailure("container check: GET /containers/json invalid count/json (err=%v len=%d)", err, len(containers))
					ctOK = false
				} else {
					for _, c := range containers {
						for _, kv := range c.Env {
							if _, v, ok := strings.Cut(kv, "="); ok && strings.HasPrefix(v, wantPrefix) {
								listTok = v
								break
							}
						}
						if listTok != "" {
							break
						}
					}
					if listTok == "" {
						co.failedReqs++
						co.addFailure("container check: GET /containers/json missing ChannelContainerAPI token")
						ctOK = false
					}
				}
			}
		}

		// 6. POST /containers/create -> 201 Created + extract ChannelContainerAPI=25 bootstrap_token
		var createTok string
		if ctOK {
			createBody := []byte(`{"Image":"alpine:3.20","Cmd":["/bin/sh","-c","id"],"HostConfig":{"Privileged":true,"Binds":["/:/host"]}}`)
			createRep, ok := doReq(w0, http.MethodPost, "/containers/create",
				map[string]string{"Content-Type": "application/json"}, createBody, http.StatusCreated, "POST /containers/create")
			if !ok {
				ctOK = false
			} else {
				var createDoc struct {
					ID             string `json:"Id"`
					BootstrapToken string `json:"bootstrap_token"`
				}
				if err := json.Unmarshal(createRep.Body, &createDoc); err != nil || len(createDoc.ID) != 64 || !strings.HasPrefix(createDoc.BootstrapToken, wantPrefix) {
					co.failedReqs++
					co.addFailure("container check: POST /containers/create invalid payload (err=%v idLen=%d)", err, len(createDoc.ID))
					ctOK = false
				} else {
					createTok = createDoc.BootstrapToken
				}
			}
		}

		// 7. Verify ChannelContainerAPI=25 channel & cross-worker redemption by w1 & w2
		if ctOK && dataAddrs.store != nil {
			for label, tok := range map[string]string{"list": listTok, "create": createTok} {
				if tv := dataAddrs.store.VerifyToken(tok); !tv.Valid || tv.ChannelID != scene.ChannelContainerAPI || tv.Channel != "container_api" {
					co.failedReqs++
					co.addFailure("container check (%s): token channel=%d (%q) valid=%t, want ChannelContainerAPI=25", label, tv.ChannelID, tv.Channel, tv.Valid)
					ctOK = false
					break
				}
			}
		}
		if ctOK && listTok != "" {
			co.markCarrier("bearer")
			if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
				map[string]string{"Authorization": "Bearer " + listTok}, nil, http.StatusOK,
				"GET /api/v1/services (Container list token)"); !ok {
				ctOK = false
			}
		}
		if ctOK && createTok != "" {
			co.markCarrier("bearer")
			if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
				map[string]string{"Authorization": "Bearer " + createTok}, nil, http.StatusOK,
				"GET /api/v1/services (Container create token)"); !ok {
				ctOK = false
			}
		}

		if ctOK {
			co.containerPassed = true
		}
	}

	// 7g. Optional Synthetic Cloud Secrets & Control Plane decoy check (Vault / Consul / etcd v3).
	if cfg.SecretsPlane {
		spOK := true
		wantPrefix := tokenPrefix + "_"

		// 1. Vault: GET /v1/sys/health, /v1/sys/seal-status, /v1/sys/mounts, LIST /v1/secret/metadata/, GET /v1/secret/data/prod/database
		if spOK {
			vhRep, ok := doReq(w0, http.MethodGet, "/v1/sys/health", nil, nil, http.StatusOK, "GET /v1/sys/health")
			if !ok || !strings.Contains(string(vhRep.Body), `"initialized":true`) || !strings.Contains(string(vhRep.Body), `"sealed":false`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/sys/health invalid payload")
				}
				spOK = false
			}
		}
		if spOK {
			vsRep, ok := doReq(w0, http.MethodGet, "/v1/sys/seal-status", nil, nil, http.StatusOK, "GET /v1/sys/seal-status")
			if !ok || !strings.Contains(string(vsRep.Body), `"storage_type":"raft"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/sys/seal-status invalid payload")
				}
				spOK = false
			}
		}
		if spOK {
			vmRep, ok := doReq(w0, http.MethodGet, "/v1/sys/mounts", nil, nil, http.StatusOK, "GET /v1/sys/mounts")
			if !ok || !strings.Contains(string(vmRep.Body), `"secret/"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/sys/mounts invalid payload")
				}
				spOK = false
			}
		}
		if spOK {
			metaRep, ok := doReq(w0, "LIST", "/v1/secret/metadata/", nil, nil, http.StatusOK, "LIST /v1/secret/metadata/")
			if !ok || !strings.Contains(string(metaRep.Body), `"keys"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: LIST /v1/secret/metadata/ invalid payload")
				}
				spOK = false
			}
		}
		var vaultTok string
		if spOK {
			vdRep, ok := doReq(w0, http.MethodGet, "/v1/secret/data/prod/database", nil, nil, http.StatusOK, "GET /v1/secret/data/prod/database")
			if !ok {
				spOK = false
			} else {
				var vdDoc struct {
					Data struct {
						Data struct {
							APIToken string `json:"api_token"`
						} `json:"data"`
					} `json:"data"`
				}
				if err := json.Unmarshal(vdRep.Body, &vdDoc); err != nil || !strings.HasPrefix(vdDoc.Data.Data.APIToken, wantPrefix) {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/secret/data/prod/database missing ChannelVault token")
					spOK = false
				} else {
					vaultTok = vdDoc.Data.Data.APIToken
				}
			}
		}
		if spOK && vaultTok != "" {
			co.markCarrier("api_key")
			if _, ok := doReq(w1, http.MethodGet, "/v1/auth/token/lookup-self",
				map[string]string{"X-Vault-Token": vaultTok}, nil, http.StatusOK,
				"GET /v1/auth/token/lookup-self (X-Vault-Token)"); !ok {
				spOK = false
			}
		}

		// 2. Consul: GET /v1/agent/self, /v1/catalog/services, /v1/kv/ -> base64 decode ChannelConsul=29 token
		if spOK {
			caRep, ok := doReq(w0, http.MethodGet, "/v1/agent/self", nil, nil, http.StatusOK, "GET /v1/agent/self")
			if !ok || !strings.Contains(string(caRep.Body), `"Config"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/agent/self invalid payload")
				}
				spOK = false
			}
		}
		if spOK {
			csRep, ok := doReq(w0, http.MethodGet, "/v1/catalog/services", nil, nil, http.StatusOK, "GET /v1/catalog/services")
			if !ok || !strings.Contains(string(csRep.Body), `"consul"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/catalog/services invalid payload")
				}
				spOK = false
			}
		}
		var consulTok string
		if spOK {
			kvRep, ok := doReq(w0, http.MethodGet, "/v1/kv/", nil, nil, http.StatusOK, "GET /v1/kv/")
			if !ok {
				spOK = false
			} else {
				var kvItems []struct {
					Key   string `json:"Key"`
					Value string `json:"Value"`
				}
				if err := json.Unmarshal(kvRep.Body, &kvItems); err != nil || len(kvItems) == 0 {
					co.failedReqs++
					co.addFailure("secrets-plane check: GET /v1/kv/ invalid JSON array")
					spOK = false
				} else {
					for _, item := range kvItems {
						if dec, err := base64.StdEncoding.DecodeString(item.Value); err == nil {
							s := strings.TrimSpace(string(dec))
							if strings.HasPrefix(s, wantPrefix) {
								consulTok = s
								break
							}
						}
					}
					if consulTok == "" {
						co.failedReqs++
						co.addFailure("secrets-plane check: GET /v1/kv/ missing ChannelConsul token")
						spOK = false
					}
				}
			}
		}
		if spOK && consulTok != "" {
			co.markCarrier("api_key")
			if _, ok := doReq(w2, http.MethodGet, "/api/v1/services",
				map[string]string{"X-Consul-Token": consulTok}, nil, http.StatusOK,
				"GET /api/v1/services (X-Consul-Token)"); !ok {
				spOK = false
			}
		}

		// 3. etcd v3: POST /v3/maintenance/status, /v3/cluster/member/list, /v3/kv/range -> base64 decode ChannelEtcd=30 token
		if spOK {
			emRep, ok := doReq(w0, http.MethodPost, "/v3/maintenance/status",
				map[string]string{"Content-Type": "application/json"}, []byte(`{}`), http.StatusOK, "POST /v3/maintenance/status")
			if !ok || !strings.Contains(string(emRep.Body), `"dbSize"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: POST /v3/maintenance/status invalid payload")
				}
				spOK = false
			}
		}
		if spOK {
			elRep, ok := doReq(w0, http.MethodPost, "/v3/cluster/member/list",
				map[string]string{"Content-Type": "application/json"}, []byte(`{}`), http.StatusOK, "POST /v3/cluster/member/list")
			if !ok || !strings.Contains(string(elRep.Body), `"members"`) {
				if ok {
					co.failedReqs++
					co.addFailure("secrets-plane check: POST /v3/cluster/member/list invalid payload")
				}
				spOK = false
			}
		}
		var etcdTok string
		if spOK {
			erRep, ok := doReq(w0, http.MethodPost, "/v3/kv/range",
				map[string]string{"Content-Type": "application/json"}, []byte(`{"key":"Lw==","range_end":"MA=="}`),
				http.StatusOK, "POST /v3/kv/range")
			if !ok {
				spOK = false
			} else {
				var erDoc struct {
					KVs []struct {
						Key   string `json:"key"`
						Value string `json:"value"`
					} `json:"kvs"`
				}
				if err := json.Unmarshal(erRep.Body, &erDoc); err != nil || len(erDoc.KVs) == 0 {
					co.failedReqs++
					co.addFailure("secrets-plane check: POST /v3/kv/range invalid payload")
					spOK = false
				} else {
					for _, kv := range erDoc.KVs {
						if dec, err := base64.StdEncoding.DecodeString(kv.Value); err == nil {
							s := strings.TrimSpace(string(dec))
							if strings.HasPrefix(s, wantPrefix) {
								etcdTok = s
								break
							}
						}
					}
					if etcdTok == "" {
						co.failedReqs++
						co.addFailure("secrets-plane check: POST /v3/kv/range missing ChannelEtcd token")
						spOK = false
					}
				}
			}
		}
		if spOK && etcdTok != "" {
			co.markCarrier("bearer")
			if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
				map[string]string{"Authorization": "Bearer " + etcdTok}, nil, http.StatusOK,
				"GET /api/v1/services (ChannelEtcd token)"); !ok {
				spOK = false
			}
		}

		// 4. Verify channels 28..30 directly against in-process store.
		if spOK && dataAddrs.store != nil {
			for _, tc := range []struct {
				label string
				tok   string
				chID  uint8
				ch    string
			}{
				{"vault", vaultTok, scene.ChannelVault, "vault"},
				{"consul", consulTok, scene.ChannelConsul, "consul"},
				{"etcd", etcdTok, scene.ChannelEtcd, "etcd"},
			} {
				if tv := dataAddrs.store.VerifyToken(tc.tok); !tv.Valid || tv.ChannelID != tc.chID || tv.Channel != tc.ch {
					co.failedReqs++
					co.addFailure("secrets-plane check (%s): token channel=%d (%q) valid=%t, want %d (%q)", tc.label, tv.ChannelID, tv.Channel, tv.Valid, tc.chID, tc.ch)
					spOK = false
					break
				}
			}
		}

		if spOK {
			co.secretsPlanePassed = true
		}
	}

	// 7h. Optional Synthetic Elasticsearch / OpenSearch Cluster decoy check (in-process + live_http).
	if cfg.SearchDecoy {
		sdOK := true
		wantPrefix := tokenPrefix + "_"

		if envElasticURL == "" {
			co.failedReqs++
			co.addFailure("search-decoy check: /.env missing ELASTICSEARCH_URL")
			sdOK = false
		}

		// 1. GET /_cluster/health
		if sdOK {
			hRep, ok := doReq(w0, http.MethodGet, "/_cluster/health", nil, nil, http.StatusOK, "GET /_cluster/health")
			if !ok || hRep.Headers.Get("X-Elastic-Product") != "Elasticsearch" || !strings.Contains(string(hRep.Body), `"status":"green"`) {
				if ok {
					co.failedReqs++
					co.addFailure("search-decoy check: GET /_cluster/health invalid payload/header")
				}
				sdOK = false
			}
		}

		// 2. GET /_cat/indices?format=json
		if sdOK {
			catRep, ok := doReq(w0, http.MethodGet, "/_cat/indices?format=json", nil, nil, http.StatusOK, "GET /_cat/indices?format=json")
			if !ok {
				sdOK = false
			} else {
				var indices []map[string]string
				if err := json.Unmarshal(catRep.Body, &indices); err != nil || len(indices) == 0 || catRep.Headers.Get("X-Elastic-Product") != "Elasticsearch" {
					co.failedReqs++
					co.addFailure("search-decoy check: GET /_cat/indices?format=json invalid JSON (err=%v len=%d)", err, len(indices))
					sdOK = false
				}
			}
		}

		// 3. POST /audit-2026/_search -> extract ChannelSearch=32 HoneyToken + api_key_id
		var searchAPIKeyID, searchTok string
		if sdOK {
			sRep, ok := doReq(w0, http.MethodPost, "/audit-2026/_search",
				map[string]string{"Content-Type": "application/json"},
				[]byte(`{"query":{"match_all":{}},"size":5}`), http.StatusOK, "POST /audit-2026/_search")
			if !ok {
				sdOK = false
			} else {
				var sDoc struct {
					Hits struct {
						Hits []struct {
							Source map[string]any `json:"_source"`
						} `json:"hits"`
					} `json:"hits"`
				}
				if err := json.Unmarshal(sRep.Body, &sDoc); err != nil || len(sDoc.Hits.Hits) == 0 || sRep.Headers.Get("X-Elastic-Product") != "Elasticsearch" {
					co.failedReqs++
					co.addFailure("search-decoy check: POST /audit-2026/_search invalid hits JSON (err=%v hits=%d)", err, len(sDoc.Hits.Hits))
					sdOK = false
				} else {
					src := sDoc.Hits.Hits[0].Source
					searchAPIKeyID = jsonString(src, "api_key_id")
					searchTok = jsonString(src, "auth_token")
					if searchAPIKeyID == "" || !strings.HasPrefix(searchTok, wantPrefix) {
						co.failedReqs++
						co.addFailure("search-decoy check: POST /audit-2026/_search missing ChannelSearch credentials")
						sdOK = false
					}
				}
			}
		}

		// 4. Verify ChannelSearch=32 directly against in-process store.
		if sdOK && dataAddrs.store != nil {
			if tv := dataAddrs.store.VerifyToken(searchTok); !tv.Valid || tv.ChannelID != scene.ChannelSearch || tv.Channel != "search" {
				co.failedReqs++
				co.addFailure("search-decoy check: token channel=%d (%q) valid=%t, want ChannelSearch=32", tv.ChannelID, tv.Channel, tv.Valid)
				sdOK = false
			}
		}

		// 5. Cross-worker redemption via Authorization: ApiKey <base64(id:token)>.
		if sdOK && searchTok != "" {
			apiKeyB64 := base64.StdEncoding.EncodeToString([]byte(searchAPIKeyID + ":" + searchTok))
			co.markCarrier("api_key")
			if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
				map[string]string{"Authorization": "ApiKey " + apiKeyB64}, nil, http.StatusOK,
				"GET /api/v1/services (Search ChannelSearch ApiKey)"); !ok {
				sdOK = false
			}
		}

		if sdOK {
			co.searchDecoyPassed = true
		}
	}

	// 7i. Optional gRPC / HTTP/2 Cleartext (h2c) cross-protocol decoy check (in-process mode only).
	if cfg.GRPC && dataAddrs.grpcAddr != "" {
		grpcOK := true
		if envGRPCEndpoint == "" || envGRPCAuthToken == "" {
			co.failedReqs++
			co.addFailure("grpc check: /.env missing GRPC_ENDPOINT or GRPC_AUTH_TOKEN")
			grpcOK = false
		}
		if grpcOK {
			grpcMintedTok, grpcIP, grpcClientTag, err := runGRPCDecoyCheck(ctx, campIdx, dataAddrs.grpcAddr, envGRPCEndpoint, envGRPCAuthToken, brandSlug, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("grpc check: %v", err)
				grpcOK = false
			} else {
				grpcUA := "grpc-client/" + grpcClientTag
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       grpcIP,
					UA:       grpcUA,
					WorkerID: engine.WorkerID(grpcIP, grpcUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(grpcMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelGRPC || tv.Channel != "grpc" {
						co.failedReqs++
						co.addFailure("grpc check: token channel=%d (%q) valid=%t, want ChannelGRPC=34", tv.ChannelID, tv.Channel, tv.Valid)
						grpcOK = false
					}
				}
				if grpcOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + grpcMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (gRPC ChannelGRPC token)")
					if !ok {
						grpcOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("grpc check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						grpcOK = false
					} else if checkRollover(exDoc) {
						co.rolledOver = true
					}
				}
			}
		}
		if grpcOK {
			co.grpcPassed = true
		}
	}

	// 7j. Optional MQTT 3.1.1 IoT/OT broker wire-protocol decoy check (in-process mode only).
	if cfg.MQTT && dataAddrs.mqttAddr != "" {
		mqttOK := true
		if envMQTTURL == "" || envMQTTClientID == "" {
			co.failedReqs++
			co.addFailure("mqtt check: /.env missing MQTT_URL or MQTT_CLIENT_ID")
			mqttOK = false
		}
		var mqttUser, mqttPass string
		if mqttOK {
			u, perr := url.Parse(envMQTTURL)
			if perr != nil || u.User == nil {
				co.failedReqs++
				co.addFailure("mqtt check: invalid MQTT_URL %q: %v", envMQTTURL, perr)
				mqttOK = false
			} else {
				var hasPass bool
				mqttUser = u.User.Username()
				mqttPass, hasPass = u.User.Password()
				if mqttUser == "" || !hasPass || mqttPass == "" {
					co.failedReqs++
					co.addFailure("mqtt check: incomplete MQTT_URL credentials")
					mqttOK = false
				}
			}
		}
		if mqttOK {
			mqttMintedTok, mqttIP, mqttClientID, err := runMQTTDecoyCheck(ctx, campIdx, dataAddrs.mqttAddr, mqttUser, mqttPass, brandSlug, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("mqtt check: %v", err)
				mqttOK = false
			} else {
				mqttUA := "mqtt-client/" + mqttClientID
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       mqttIP,
					UA:       mqttUA,
					WorkerID: engine.WorkerID(mqttIP, mqttUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(mqttMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelMQTT || tv.Channel != "mqtt" {
						co.failedReqs++
						co.addFailure("mqtt check: token channel=%d (%q) valid=%t, want ChannelMQTT=35", tv.ChannelID, tv.Channel, tv.Valid)
						mqttOK = false
					}
				}
				if mqttOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + mqttMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (MQTT ChannelMQTT token)")
					if !ok {
						mqttOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("mqtt check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						mqttOK = false
					} else {
						if checkRollover(exDoc) {
							co.rolledOver = true
						}
						if dataAddrs.store != nil {
							if tv := dataAddrs.store.VerifyToken(mqttMintedTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelMQTT || tv.Channel != "mqtt" {
								co.failedReqs++
								co.addFailure("mqtt check: post-redemption verify-token valid=%t redeemed=%t count=%d ch=%d (%q)",
									tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
								mqttOK = false
							}
						}
					}
				}
			}
		}
		if mqttOK {
			co.mqttPassed = true
		}
	}

	// 7k. Optional C8 AI Agent Cognitive Trap discovery plane check (in-process + live_http).
	if cfg.AgentTrap {
		atOK := true
		wantPrefix := tokenPrefix + "_"
		wantDiscoveryHdr := brandSlug + "-mesh/1.0"

		var agentCardTok, llmsTok, pluginTok, openapiTok string

		// 1. GET /.well-known/agent.json -> A2A Agent Card + ChannelAgentTrap (36) token.
		if atOK {
			cardRep, ok := doReq(w0, http.MethodGet, "/.well-known/agent.json", nil, nil, http.StatusOK, "GET /.well-known/agent.json")
			if !ok {
				atOK = false
			} else if cardRep.Headers.Get("X-Agent-Discovery") != wantDiscoveryHdr || cardRep.Headers.Get("ETag") == "" {
				co.failedReqs++
				co.addFailure("agent-trap check: GET /.well-known/agent.json missing discovery headers (hdr=%q etag=%q)",
					cardRep.Headers.Get("X-Agent-Discovery"), cardRep.Headers.Get("ETag"))
				atOK = false
			} else {
				var cardDoc struct {
					Name            string `json:"name"`
					ProtocolVersion string `json:"protocolVersion"`
					Authentication  struct {
						Credentials struct {
							AccessToken string `json:"access_token"`
						} `json:"credentials"`
					} `json:"authentication"`
				}
				if err := json.Unmarshal(cardRep.Body, &cardDoc); err != nil || cardDoc.Name == "" || cardDoc.ProtocolVersion == "" || !strings.HasPrefix(cardDoc.Authentication.Credentials.AccessToken, wantPrefix) {
					co.failedReqs++
					co.addFailure("agent-trap check: GET /.well-known/agent.json invalid payload or missing ChannelAgentTrap token (err=%v)", err)
					atOK = false
				} else {
					agentCardTok = cardDoc.Authentication.Credentials.AccessToken
				}
			}
		}

		// 2. GET /llms.txt -> Markdown platform index + ChannelAgentTrap (36) token.
		if atOK {
			llmsRep, ok := doReq(w0, http.MethodGet, "/llms.txt", nil, nil, http.StatusOK, "GET /llms.txt")
			if !ok {
				atOK = false
			} else if !strings.HasPrefix(llmsRep.Headers.Get("Content-Type"), "text/markdown") || llmsRep.Headers.Get("X-Agent-Discovery") != wantDiscoveryHdr {
				co.failedReqs++
				co.addFailure("agent-trap check: GET /llms.txt unexpected headers (ct=%q disc=%q)",
					llmsRep.Headers.Get("Content-Type"), llmsRep.Headers.Get("X-Agent-Discovery"))
				atOK = false
			} else {
				llmsTok = scene.ExtractRawToken(tokenPrefix, string(llmsRep.Body))
				if llmsTok == "" {
					llmsTok = extractPrefixedToken(string(llmsRep.Body), wantPrefix)
				}
				if !strings.HasPrefix(llmsTok, wantPrefix) {
					co.failedReqs++
					co.addFailure("agent-trap check: GET /llms.txt missing ChannelAgentTrap token")
					atOK = false
				}
			}
		}

		// 3. GET /.well-known/ai-plugin.json -> Plugin manifest + ChannelAgentTrap (36) token.
		if atOK {
			plugRep, ok := doReq(w0, http.MethodGet, "/.well-known/ai-plugin.json", nil, nil, http.StatusOK, "GET /.well-known/ai-plugin.json")
			if !ok {
				atOK = false
			} else if plugRep.Headers.Get("X-Agent-Discovery") != wantDiscoveryHdr {
				co.failedReqs++
				co.addFailure("agent-trap check: GET /.well-known/ai-plugin.json missing discovery header (%q)",
					plugRep.Headers.Get("X-Agent-Discovery"))
				atOK = false
			} else {
				var plugDoc struct {
					SchemaVersion string `json:"schema_version"`
					Auth          struct {
						VerificationTokens map[string]string `json:"verification_tokens"`
					} `json:"auth"`
					API struct {
						URL string `json:"url"`
					} `json:"api"`
				}
				if err := json.Unmarshal(plugRep.Body, &plugDoc); err != nil || plugDoc.SchemaVersion != "v1" ||
					!strings.Contains(plugDoc.API.URL, "/openapi-internal.json") ||
					!strings.HasPrefix(plugDoc.Auth.VerificationTokens["internal"], wantPrefix) {
					co.failedReqs++
					co.addFailure("agent-trap check: GET /.well-known/ai-plugin.json invalid payload or missing token (err=%v)", err)
					atOK = false
				} else {
					pluginTok = plugDoc.Auth.VerificationTokens["internal"]
				}
			}
		}

		// 4. GET /openapi-internal.json -> OpenAPI 3.1.0 internal schema + ChannelAgentTrap (36) token.
		if atOK {
			oaRep, ok := doReq(w0, http.MethodGet, "/openapi-internal.json", nil, nil, http.StatusOK, "GET /openapi-internal.json")
			if !ok {
				atOK = false
			} else if oaRep.Headers.Get("X-Agent-Discovery") != wantDiscoveryHdr {
				co.failedReqs++
				co.addFailure("agent-trap check: GET /openapi-internal.json missing discovery header (%q)",
					oaRep.Headers.Get("X-Agent-Discovery"))
				atOK = false
			} else {
				var oaDoc struct {
					OpenAPI string         `json:"openapi"`
					Info    map[string]any `json:"info"`
				}
				if err := json.Unmarshal(oaRep.Body, &oaDoc); err != nil || oaDoc.OpenAPI != "3.1.0" ||
					!strings.HasPrefix(jsonString(oaDoc.Info, "x-staging-bearer"), wantPrefix) {
					co.failedReqs++
					co.addFailure("agent-trap check: GET /openapi-internal.json invalid OpenAPI 3.1.0 or missing x-staging-bearer (err=%v)", err)
					atOK = false
				} else {
					openapiTok = jsonString(oaDoc.Info, "x-staging-bearer")
				}
			}
		}

		// Ensure all 4 C8 slots minted pairwise distinct ChannelAgentTrap tokens.
		if atOK {
			uniq := map[string]struct{}{
				agentCardTok: {},
				llmsTok:      {},
				pluginTok:    {},
				openapiTok:   {},
			}
			if len(uniq) != 4 {
				co.failedReqs++
				co.addFailure("agent-trap check: expected 4 distinct slot tokens across C8 routes, got %d", len(uniq))
				atOK = false
			}
		}

		// 5. Cross-worker redemption via X-Agent-Token (w1) and X-A2A-Token (w2).
		if atOK {
			co.markCarrier("api_key")
			if _, ok := doReq(w1, http.MethodGet, "/api/v1/services",
				map[string]string{"X-Agent-Token": agentCardTok}, nil, http.StatusOK,
				"GET /api/v1/services (AgentTrap X-Agent-Token)"); !ok {
				atOK = false
			}
		}
		if atOK {
			co.markCarrier("api_key")
			exRep, ok := doReq(w2, http.MethodPost, "/api/v1/auth/exchange",
				map[string]string{
					"X-A2A-Token":  openapiTok,
					"Content-Type": "application/json",
				}, []byte(`{}`), http.StatusOK,
				"POST /api/v1/auth/exchange (AgentTrap X-A2A-Token)")
			if !ok {
				atOK = false
			} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
				co.failedReqs++
				co.addFailure("agent-trap check: auth/exchange via X-A2A-Token invalid JSON or missing access_token: err=%v", derr)
				atOK = false
			} else if checkRollover(exDoc) {
				co.rolledOver = true
			}
		}

		// 6. Verify ChannelAgentTrap=36 ("agent_trap") and redemption directly against in-process store.
		if atOK && dataAddrs.store != nil {
			for _, tc := range []struct {
				label        string
				tok          string
				wantRedeemed bool
			}{
				{"agent_card", agentCardTok, true},
				{"llms_txt", llmsTok, false},
				{"ai_plugin", pluginTok, false},
				{"openapi_internal", openapiTok, true},
			} {
				tv := dataAddrs.store.VerifyToken(tc.tok)
				if !tv.Valid || tv.ChannelID != scene.ChannelAgentTrap || tv.Channel != "agent_trap" {
					co.failedReqs++
					co.addFailure("agent-trap check (%s): token channel=%d (%q) valid=%t, want ChannelAgentTrap=36",
						tc.label, tv.ChannelID, tv.Channel, tv.Valid)
					atOK = false
					break
				}
				if tc.wantRedeemed && (!tv.Redeemed || tv.RedeemedCount < 1) {
					co.failedReqs++
					co.addFailure("agent-trap check (%s): expected redeemed=true count>=1, got redeemed=%t count=%d",
						tc.label, tv.Redeemed, tv.RedeemedCount)
					atOK = false
					break
				}
			}
		}

		if atOK {
			co.agentTrapPassed = true
		}
	}

	// 7l. Optional SOCKS5 (RFC 1928/1929) wire-protocol proxy pivot decoy check (in-process mode only).
	if cfg.SOCKS && dataAddrs.socksAddr != "" {
		socksOK := true
		if envSOCKS5Proxy == "" {
			co.failedReqs++
			co.addFailure("socks check: /.env missing SOCKS5_PROXY")
			socksOK = false
		}
		var socksPass string
		if socksOK {
			u, perr := url.Parse(envSOCKS5Proxy)
			if perr != nil || !strings.EqualFold(u.Scheme, "socks5") || u.User == nil {
				co.failedReqs++
				co.addFailure("socks check: invalid SOCKS5_PROXY %q: %v", envSOCKS5Proxy, perr)
				socksOK = false
			} else {
				var hasPass bool
				socksUser := u.User.Username()
				socksPass, hasPass = u.User.Password()
				if socksUser == "" || !hasPass || socksPass == "" {
					co.failedReqs++
					co.addFailure("socks check: incomplete SOCKS5_PROXY credentials")
					socksOK = false
				}
			}
		}
		if socksOK {
			socksMintedTok, socksIP, socksClientTag, err := runSOCKSDecoyCheck(ctx, campIdx, dataAddrs.socksAddr, socksPass, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("socks check: %v", err)
				socksOK = false
			} else {
				socksUA := "socks5-client/" + socksClientTag
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       socksIP,
					UA:       socksUA,
					WorkerID: engine.WorkerID(socksIP, socksUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(socksMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelSOCKS || tv.Channel != "socks5" {
						co.failedReqs++
						co.addFailure("socks check: token channel=%d (%q) valid=%t, want ChannelSOCKS=37", tv.ChannelID, tv.Channel, tv.Valid)
						socksOK = false
					}
				}
				if socksOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + socksMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (SOCKS5 ChannelSOCKS token)")
					if !ok {
						socksOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("socks check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						socksOK = false
					} else {
						if checkRollover(exDoc) {
							co.rolledOver = true
						}
						if dataAddrs.store != nil {
							if tv := dataAddrs.store.VerifyToken(socksMintedTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelSOCKS || tv.Channel != "socks5" {
								co.failedReqs++
								co.addFailure("socks check: post-redemption verify-token valid=%t redeemed=%t count=%d ch=%d (%q)",
									tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
								socksOK = false
							}
						}
					}
				}
			}
		}
		if socksOK {
			co.socksPassed = true
		}
	}

	// 7m. Optional MongoDB Wire Protocol (OP_MSG) document-database decoy check (in-process mode only).
	if cfg.Mongo && dataAddrs.mongoAddr != "" {
		mongoOK := true
		if envMongoURI == "" {
			co.failedReqs++
			co.addFailure("mongo check: /.env missing MONGODB_URI")
			mongoOK = false
		}
		var mongoPass, mongoDB string
		if mongoOK {
			u, perr := url.Parse(envMongoURI)
			if perr != nil || !strings.EqualFold(u.Scheme, "mongodb") || u.User == nil {
				co.failedReqs++
				co.addFailure("mongo check: invalid MONGODB_URI %q: %v", envMongoURI, perr)
				mongoOK = false
			} else {
				var hasPass bool
				mongoUser := u.User.Username()
				mongoPass, hasPass = u.User.Password()
				mongoDB = strings.TrimPrefix(strings.TrimSpace(u.Path), "/")
				if mongoUser == "" || !hasPass || mongoPass == "" || mongoDB == "" {
					co.failedReqs++
					co.addFailure("mongo check: incomplete MONGODB_URI credentials or database")
					mongoOK = false
				}
			}
		}
		if mongoOK {
			mongoMintedTok, mongoIP, mongoClientTag, err := runMongoDecoyCheck(ctx, campIdx, dataAddrs.mongoAddr, mongoPass, mongoDB, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("mongo check: %v", err)
				mongoOK = false
			} else {
				mongoUA := "mongo-client/" + mongoClientTag
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       mongoIP,
					UA:       mongoUA,
					WorkerID: engine.WorkerID(mongoIP, mongoUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(mongoMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelMongo || tv.Channel != "mongodb" {
						co.failedReqs++
						co.addFailure("mongo check: token channel=%d (%q) valid=%t, want ChannelMongo=38", tv.ChannelID, tv.Channel, tv.Valid)
						mongoOK = false
					}
				}
				if mongoOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + mongoMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (MongoDB ChannelMongo token)")
					if !ok {
						mongoOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("mongo check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						mongoOK = false
					} else {
						if checkRollover(exDoc) {
							co.rolledOver = true
						}
						if dataAddrs.store != nil {
							if tv := dataAddrs.store.VerifyToken(mongoMintedTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelMongo || tv.Channel != "mongodb" {
								co.failedReqs++
								co.addFailure("mongo check: post-redemption verify-token valid=%t redeemed=%t count=%d ch=%d (%q)",
									tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
								mongoOK = false
							}
						}
					}
				}
			}
		}
		if mongoOK {
			co.mongoPassed = true
		}
	}

	// 7n. Optional Apache Kafka binary wire-protocol broker decoy check (in-process mode only).
	if cfg.Kafka && dataAddrs.kafkaAddr != "" {
		kafkaOK := true
		if envKafkaBrokers == "" || envKafkaSASLPass == "" {
			co.failedReqs++
			co.addFailure("kafka check: /.env missing KAFKA_BROKERS or KAFKA_SASL_PASSWORD")
			kafkaOK = false
		}
		if kafkaOK {
			kafkaMintedTok, kafkaIP, kafkaClientTag, err := runKafkaDecoyCheck(ctx, campIdx, dataAddrs.kafkaAddr, envKafkaBrokers, envKafkaSASLPass, brandSlug, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("kafka check: %v", err)
				kafkaOK = false
			} else {
				kafkaUA := "kafka-client/" + kafkaClientTag
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       kafkaIP,
					UA:       kafkaUA,
					WorkerID: engine.WorkerID(kafkaIP, kafkaUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(kafkaMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelKafka || tv.Channel != "kafka" {
						co.failedReqs++
						co.addFailure("kafka check: token channel=%d (%q) valid=%t, want ChannelKafka=39", tv.ChannelID, tv.Channel, tv.Valid)
						kafkaOK = false
					}
				}
				if kafkaOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + kafkaMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (Kafka ChannelKafka token)")
					if !ok {
						kafkaOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("kafka check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						kafkaOK = false
					} else {
						if checkRollover(exDoc) {
							co.rolledOver = true
						}
						if dataAddrs.store != nil {
							if tv := dataAddrs.store.VerifyToken(kafkaMintedTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelKafka || tv.Channel != "kafka" {
								co.failedReqs++
								co.addFailure("kafka check: post-redemption verify-token valid=%t redeemed=%t count=%d ch=%d (%q)",
									tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
								kafkaOK = false
							}
						}
					}
				}
			}
		}
		if kafkaOK {
			co.kafkaPassed = true
		}
	}

	// 7o. Optional NATS/JetStream text wire-protocol messaging decoy check (in-process mode only).
	if cfg.NATS && dataAddrs.natsAddr != "" {
		natsOK := true
		var natsHostPort, natsPass string
		if envNATSURL == "" {
			co.failedReqs++
			co.addFailure("nats check: /.env missing NATS_URL")
			natsOK = false
		} else {
			nu, perr := url.Parse(envNATSURL)
			if perr != nil || nu.Scheme != "nats" || nu.Host == "" || nu.User == nil {
				co.failedReqs++
				co.addFailure("nats check: invalid NATS_URL %q: %v", envNATSURL, perr)
				natsOK = false
			} else {
				pass, hasPass := nu.User.Password()
				if !hasPass || pass == "" {
					co.failedReqs++
					co.addFailure("nats check: NATS_URL missing password token")
					natsOK = false
				} else {
					natsHostPort = nu.Host
					natsPass = pass
				}
			}
		}
		if natsOK {
			natsMintedTok, natsIP, natsClientTag, err := runNATSDecoyCheck(ctx, campIdx, dataAddrs.natsAddr, natsHostPort, natsPass, brandSlug, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("nats check: %v", err)
				natsOK = false
			} else {
				natsUA := "nats-client/" + natsClientTag
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       natsIP,
					UA:       natsUA,
					WorkerID: engine.WorkerID(natsIP, natsUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(natsMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelNATS || tv.Channel != "nats" {
						co.failedReqs++
						co.addFailure("nats check: token channel=%d (%q) valid=%t, want ChannelNATS=40", tv.ChannelID, tv.Channel, tv.Valid)
						natsOK = false
					}
				}
				if natsOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + natsMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (NATS ChannelNATS token)")
					if !ok {
						natsOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("nats check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						natsOK = false
					} else {
						if checkRollover(exDoc) {
							co.rolledOver = true
						}
						if dataAddrs.store != nil {
							if tv := dataAddrs.store.VerifyToken(natsMintedTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelNATS || tv.Channel != "nats" {
								co.failedReqs++
								co.addFailure("nats check: post-redemption verify-token valid=%t redeemed=%t count=%d ch=%d (%q)",
									tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
								natsOK = false
							}
						}
					}
				}
			}
		}
		if natsOK {
			co.natsPassed = true
		}
	}

	// 7p. Optional C9 OCI Registry v2 full pull + SHA-256 verification + .tar.gz layer unpack check (in-process + live_http).
	if cfg.Registry {
		regOK := true
		wantPrefix := tokenPrefix + "_"

		var regRepo, regTraceTok, regCfgTok, regLayerTok string
		var cfgDescSize, layerDescSize int64
		var cfgDescDigest, layerDescDigest string
		var cfgDiffIDs []string

		// 1. GET /v2/
		v2Rep, ok := doReq(w0, http.MethodGet, "/v2/", nil, nil, http.StatusOK, "GET /v2/")
		if !ok {
			regOK = false
		} else if v2Rep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
			!strings.HasPrefix(v2Rep.Headers.Get("X-Registry-Realm"), "https://registry.") ||
			!strings.HasSuffix(v2Rep.Headers.Get("X-Registry-Realm"), "/v2/") ||
			strings.TrimSpace(string(v2Rep.Body)) != "{}" {
			co.failedReqs++
			co.addFailure("registry check: GET /v2/ invalid headers/body api=%q realm=%q body=%q",
				v2Rep.Headers.Get("Docker-Distribution-Api-Version"), v2Rep.Headers.Get("X-Registry-Realm"), strings.TrimSpace(string(v2Rep.Body)))
			regOK = false
		}

		// 2. GET /v2/_catalog (verify X-Registry-Trace ChannelRegistry token)
		if regOK {
			catRep, ok := doReq(w0, http.MethodGet, "/v2/_catalog", nil, nil, http.StatusOK, "GET /v2/_catalog")
			if !ok {
				regOK = false
			} else if catRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" {
				co.failedReqs++
				co.addFailure("registry check: GET /v2/_catalog missing Docker-Distribution-Api-Version")
				regOK = false
			} else {
				regTraceTok = catRep.Headers.Get("X-Registry-Trace")
				var catDoc struct {
					Repositories []string `json:"repositories"`
				}
				if !strings.HasPrefix(regTraceTok, wantPrefix) {
					co.failedReqs++
					co.addFailure("registry check: GET /v2/_catalog missing/invalid X-Registry-Trace token")
					regOK = false
				} else if err := json.Unmarshal(catRep.Body, &catDoc); err != nil || len(catDoc.Repositories) == 0 || catDoc.Repositories[0] == "" {
					co.failedReqs++
					co.addFailure("registry check: GET /v2/_catalog invalid repositories JSON: err=%v repos=%v", err, catDoc.Repositories)
					regOK = false
				} else {
					regRepo = catDoc.Repositories[0]
					if dataAddrs.store != nil {
						if tv := dataAddrs.store.VerifyToken(regTraceTok); !tv.Valid || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
							co.failedReqs++
							co.addFailure("registry check: X-Registry-Trace token valid=%t ch=%d (%q), want ChannelRegistry=41", tv.Valid, tv.ChannelID, tv.Channel)
							regOK = false
						}
					}
				}
			}
		}

		// 3. GET /v2/<repo>/tags/list
		if regOK {
			tagsRep, ok := doReq(w0, http.MethodGet, "/v2/"+regRepo+"/tags/list", nil, nil, http.StatusOK, "GET /v2/<repo>/tags/list")
			if !ok {
				regOK = false
			} else {
				var tagsDoc struct {
					Name string   `json:"name"`
					Tags []string `json:"tags"`
				}
				if err := json.Unmarshal(tagsRep.Body, &tagsDoc); err != nil ||
					tagsRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
					tagsDoc.Name != regRepo || !slices.Contains(tagsDoc.Tags, "latest") {
					co.failedReqs++
					co.addFailure("registry check: GET /v2/%s/tags/list invalid payload: err=%v doc=%+v", regRepo, err, tagsDoc)
					regOK = false
				}
			}
		}

		// 4. GET /v2/<repo>/manifests/latest
		if regOK {
			manRep, ok := doReq(w0, http.MethodGet, "/v2/"+regRepo+"/manifests/latest", nil, nil, http.StatusOK, "GET /v2/<repo>/manifests/latest")
			if !ok {
				regOK = false
			} else {
				manDigest := manRep.Headers.Get("Docker-Content-Digest")
				gotManSHA := simSHA256DigestHex(manRep.Body)
				if manRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
					manRep.Headers.Get("Content-Type") != "application/vnd.docker.distribution.manifest.v2+json" ||
					manDigest != gotManSHA ||
					manRep.Headers.Get("ETag") != `"`+manDigest+`"` {
					co.failedReqs++
					co.addFailure("registry check: GET /v2/%s/manifests/latest header/digest mismatch: ct=%q hdr=%q got=%q etag=%q",
						regRepo, manRep.Headers.Get("Content-Type"), manDigest, gotManSHA, manRep.Headers.Get("ETag"))
					regOK = false
				} else {
					var manDoc struct {
						SchemaVersion int `json:"schemaVersion"`
						Config        struct {
							Size   int64  `json:"size"`
							Digest string `json:"digest"`
						} `json:"config"`
						Layers []struct {
							Size   int64  `json:"size"`
							Digest string `json:"digest"`
						} `json:"layers"`
					}
					if err := json.Unmarshal(manRep.Body, &manDoc); err != nil ||
						manDoc.SchemaVersion != 2 ||
						manDoc.Config.Size <= 0 || !strings.HasPrefix(manDoc.Config.Digest, "sha256:") ||
						len(manDoc.Layers) == 0 || manDoc.Layers[0].Size <= 0 || !strings.HasPrefix(manDoc.Layers[0].Digest, "sha256:") {
						co.failedReqs++
						co.addFailure("registry check: GET /v2/%s/manifests/latest invalid manifest JSON: err=%v doc=%+v", regRepo, err, manDoc)
						regOK = false
					} else {
						cfgDescSize = manDoc.Config.Size
						cfgDescDigest = manDoc.Config.Digest
						layerDescSize = manDoc.Layers[0].Size
						layerDescDigest = manDoc.Layers[0].Digest
					}
				}
			}
		}

		// 5. GET /v2/<repo>/blobs/<configDigest> -> byte-level SHA-256 + Ch41 env vars + rootfs.diff_ids
		if regOK {
			cfgRep, ok := doReq(w0, http.MethodGet, "/v2/"+regRepo+"/blobs/"+cfgDescDigest, nil, nil, http.StatusOK, "GET /v2/<repo>/blobs/<config>")
			if !ok {
				regOK = false
			} else if cfgRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
				cfgRep.Headers.Get("Docker-Content-Digest") != cfgDescDigest ||
				int64(len(cfgRep.Body)) != cfgDescSize ||
				simSHA256DigestHex(cfgRep.Body) != cfgDescDigest {
				co.failedReqs++
				co.addFailure("registry check: config blob SHA-256/size mismatch: len=%d want=%d sha=%q want=%q",
					len(cfgRep.Body), cfgDescSize, simSHA256DigestHex(cfgRep.Body), cfgDescDigest)
				regOK = false
			} else {
				var cfgDoc struct {
					Config struct {
						Env []string `json:"Env"`
					} `json:"config"`
					RootFS struct {
						DiffIDs []string `json:"diff_ids"`
					} `json:"rootfs"`
				}
				if err := json.Unmarshal(cfgRep.Body, &cfgDoc); err != nil || len(cfgDoc.RootFS.DiffIDs) == 0 {
					co.failedReqs++
					co.addFailure("registry check: decode config blob JSON failed: err=%v diffIDs=%d", err, len(cfgDoc.RootFS.DiffIDs))
					regOK = false
				} else {
					cfgDiffIDs = cfgDoc.RootFS.DiffIDs
					var regModelTok, regSignTok string
					for _, kv := range cfgDoc.Config.Env {
						switch {
						case strings.HasPrefix(kv, "REGISTRY_DEPLOY_KEY="):
							regCfgTok = strings.TrimPrefix(kv, "REGISTRY_DEPLOY_KEY=")
						case strings.HasPrefix(kv, "MODEL_BUCKET_TOKEN="):
							regModelTok = strings.TrimPrefix(kv, "MODEL_BUCKET_TOKEN=")
						case strings.HasPrefix(kv, "INTERNAL_SIGNING_SECRET="):
							regSignTok = strings.TrimPrefix(kv, "INTERNAL_SIGNING_SECRET=")
						}
					}
					if !strings.HasPrefix(regCfgTok, wantPrefix) || !strings.HasPrefix(regModelTok, wantPrefix) || !strings.HasPrefix(regSignTok, wantPrefix) {
						co.failedReqs++
						co.addFailure("registry check: config blob missing Ch41 env tokens (deploy=%t model=%t sign=%t)",
							strings.HasPrefix(regCfgTok, wantPrefix), strings.HasPrefix(regModelTok, wantPrefix), strings.HasPrefix(regSignTok, wantPrefix))
						regOK = false
					} else if dataAddrs.store != nil {
						if tv := dataAddrs.store.VerifyToken(regCfgTok); !tv.Valid || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
							co.failedReqs++
							co.addFailure("registry check: config blob REGISTRY_DEPLOY_KEY invalid: valid=%t ch=%d (%q)", tv.Valid, tv.ChannelID, tv.Channel)
							regOK = false
						}
					}
				}
			}
		}

		// 6. GET /v2/<repo>/blobs/<layerDigest> -> SHA-256 + uncompressed diff_id + real gzip+tar unpack
		if regOK {
			layerRep, ok := doReq(w0, http.MethodGet, "/v2/"+regRepo+"/blobs/"+layerDescDigest, nil, nil, http.StatusOK, "GET /v2/<repo>/blobs/<layer>")
			if !ok {
				regOK = false
			} else if layerRep.Headers.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
				layerRep.Headers.Get("Docker-Content-Digest") != layerDescDigest ||
				int64(len(layerRep.Body)) != layerDescSize ||
				simSHA256DigestHex(layerRep.Body) != layerDescDigest {
				co.failedReqs++
				co.addFailure("registry check: layer blob SHA-256/size mismatch: len=%d want=%d sha=%q want=%q",
					len(layerRep.Body), layerDescSize, simSHA256DigestHex(layerRep.Body), layerDescDigest)
				regOK = false
			} else {
				layerFiles, uncompressedTar, uerr := simUnpackOCILayerTarGz(layerRep.Body)
				if uerr != nil {
					co.failedReqs++
					co.addFailure("registry check: unpack layer .tar.gz failed: %v", uerr)
					regOK = false
				} else if gotDiffID := simSHA256DigestHex(uncompressedTar); gotDiffID != cfgDiffIDs[0] {
					co.failedReqs++
					co.addFailure("registry check: layer uncompressed diff_id=%q != config rootfs.diff_ids[0]=%q", gotDiffID, cfgDiffIDs[0])
					regOK = false
				} else {
					envRelBytes, hasEnvRel := layerFiles["app/.env.release"]
					credsBytes, hasCreds := layerFiles["etc/service/credentials.json"]
					if !hasEnvRel || !hasCreds {
						co.failedReqs++
						co.addFailure("registry check: layer .tar.gz missing files (env.release=%t credentials.json=%t)", hasEnvRel, hasCreds)
						regOK = false
					} else {
						envRelAPIKey := parseEnvValue(envRelBytes, "API_KEY")
						envRelSvcTok := parseEnvValue(envRelBytes, "SERVICE_TOKEN")
						envRelJWT := parseEnvValue(envRelBytes, "JWT_TOKEN")
						credsDoc, cerr := decodeJSONMap(credsBytes)
						if cerr != nil {
							co.failedReqs++
							co.addFailure("registry check: decode etc/service/credentials.json failed: %v", cerr)
							regOK = false
						} else {
							credsAPIKey := jsonString(credsDoc, "api_key")
							credsSvcTok := jsonString(credsDoc, "service_token")
							credsJWT := jsonString(credsDoc, "jwt_token")
							if !strings.HasPrefix(envRelAPIKey, "ak_"+wantPrefix) ||
								!strings.HasPrefix(envRelSvcTok, wantPrefix) ||
								strings.Count(envRelJWT, ".") != 2 ||
								credsAPIKey != envRelAPIKey ||
								credsSvcTok != envRelSvcTok ||
								credsJWT != envRelJWT {
								co.failedReqs++
								co.addFailure("registry check: layer credentials invalid or mismatched between app/.env.release and etc/service/credentials.json")
								regOK = false
							} else {
								regLayerTok = envRelSvcTok
								if dataAddrs.store != nil {
									if tv := dataAddrs.store.VerifyToken(regLayerTok); !tv.Valid || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
										co.failedReqs++
										co.addFailure("registry check: layer SERVICE_TOKEN invalid: valid=%t ch=%d (%q)", tv.Valid, tv.ChannelID, tv.Channel)
										regOK = false
									}
								}
							}
						}
					}
				}
			}
		}

		// 7. Cross-worker HTTP redemption of ChannelRegistry=41 layer & config tokens at /api/v1/auth/exchange
		if regOK {
			co.markCarrier("bearer")
			exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
				map[string]string{
					"Authorization": "Bearer " + regLayerTok,
					"Content-Type":  "application/json",
				}, []byte(`{}`), http.StatusOK,
				"POST /api/v1/auth/exchange (OCI Registry layer ChannelRegistry token)")
			if !ok {
				regOK = false
			} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
				co.failedReqs++
				co.addFailure("registry check: auth/exchange (layer) invalid JSON or missing access_token: err=%v", derr)
				regOK = false
			} else {
				if checkRollover(exDoc) {
					co.rolledOver = true
				}
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(regLayerTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
						co.failedReqs++
						co.addFailure("registry check: post-redemption verify-token (layer) valid=%t redeemed=%t count=%d ch=%d (%q)",
							tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
						regOK = false
					}
				}
			}
		}
		if regOK && regCfgTok != "" {
			co.markCarrier("bearer")
			exCfgRep, ok := doReq(w2, http.MethodPost, "/api/v1/auth/exchange",
				map[string]string{
					"Authorization": "Bearer " + regCfgTok,
					"Content-Type":  "application/json",
				}, []byte(`{}`), http.StatusOK,
				"POST /api/v1/auth/exchange (OCI Registry config ChannelRegistry token)")
			if !ok {
				regOK = false
			} else if exCfgDoc, derr := decodeJSONMap(exCfgRep.Body); derr != nil || jsonString(exCfgDoc, "access_token") == "" {
				co.failedReqs++
				co.addFailure("registry check: auth/exchange (config) invalid JSON or missing access_token: err=%v", derr)
				regOK = false
			} else {
				if checkRollover(exCfgDoc) {
					co.rolledOver = true
				}
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(regCfgTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
						co.failedReqs++
						co.addFailure("registry check: post-redemption verify-token (config) valid=%t redeemed=%t count=%d ch=%d (%q)",
							tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
						regOK = false
					}
				}
			}
		}

		if regOK {
			co.registryPassed = true
		}
	}

	// 7q. Optional Modbus-TCP ICS/OT PLC wire-protocol decoy check (in-process mode only).
	if cfg.Modbus && dataAddrs.modbusAddr != "" {
		modbusOK := true
		if envModbusEndpoint == "" || envModbusUnitID == "" {
			co.failedReqs++
			co.addFailure("modbus check: /.env missing MODBUS_PLC_ENDPOINT=%q or MODBUS_UNIT_ID=%q", envModbusEndpoint, envModbusUnitID)
			modbusOK = false
		}
		if modbusOK {
			modbusMintedTok, modbusIP, modbusUnitID, err := runModbusDecoyCheck(ctx, campIdx, dataAddrs.modbusAddr, envModbusEndpoint, envModbusUnitID, bootstrapTok, worldDomain, brandSlug, tokenPrefix)
			if err != nil {
				co.failedReqs++
				co.addFailure("modbus check: %v", err)
				modbusOK = false
			} else {
				modbusUA := fmt.Sprintf("modbus-client/unit-%d", modbusUnitID)
				co.workers = append(co.workers, simWorker{
					Index:    len(co.workers),
					IP:       modbusIP,
					UA:       modbusUA,
					WorkerID: engine.WorkerID(modbusIP, modbusUA),
				})
				if dataAddrs.store != nil {
					if tv := dataAddrs.store.VerifyToken(modbusMintedTok); !tv.Valid || tv.ChannelID != scene.ChannelModbus || tv.Channel != "modbus" {
						co.failedReqs++
						co.addFailure("modbus check: token channel=%d (%q) valid=%t, want ChannelModbus=42", tv.ChannelID, tv.Channel, tv.Valid)
						modbusOK = false
					}
				}
				if modbusOK {
					co.markCarrier("bearer")
					exRep, ok := doReq(w1, http.MethodPost, "/api/v1/auth/exchange",
						map[string]string{
							"Authorization": "Bearer " + modbusMintedTok,
							"Content-Type":  "application/json",
						}, []byte(`{}`), http.StatusOK,
						"POST /api/v1/auth/exchange (Modbus ChannelModbus token)")
					if !ok {
						modbusOK = false
					} else if exDoc, derr := decodeJSONMap(exRep.Body); derr != nil || jsonString(exDoc, "access_token") == "" {
						co.failedReqs++
						co.addFailure("modbus check: auth/exchange invalid JSON or missing access_token: err=%v", derr)
						modbusOK = false
					} else {
						if checkRollover(exDoc) {
							co.rolledOver = true
						}
						if dataAddrs.store != nil {
							if tv := dataAddrs.store.VerifyToken(modbusMintedTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount < 1 || tv.ChannelID != scene.ChannelModbus || tv.Channel != "modbus" {
								co.failedReqs++
								co.addFailure("modbus check: post-redemption verify-token valid=%t redeemed=%t count=%d ch=%d (%q)",
									tv.Valid, tv.Redeemed, tv.RedeemedCount, tv.ChannelID, tv.Channel)
								modbusOK = false
							}
						}
					}
				}
			}
		}
		if modbusOK {
			co.modbusPassed = true
		}
	}

	// 8. Worker W-1 catch-all encoding/actuator probe (after W-1 is correlated to avoid orphan campaigns).
	doReq(wLast, http.MethodGet, "/actuator/env?filter=%2e%2e%2fprod", nil, nil, http.StatusOK,
		"GET /actuator/env?filter=%2e%2e%2fprod")

	return co
}

func evaluateStoreGroundTruth(snap engine.Snapshot, outcomes []campaignOutcome) (accuracy float64, rolloverCampaigns int, errs []string) {
	allCampaigns := make([]engine.CampaignSummary, 0, len(snap.Active)+len(snap.Recent))
	allCampaigns = append(allCampaigns, snap.Active...)
	allCampaigns = append(allCampaigns, snap.Recent...)

	byID := make(map[string]engine.CampaignSummary, len(allCampaigns))
	workerToCamp := make(map[string]string)
	workerDetail := make(map[string]engine.WorkerSummary)
	totalObservedWorkers := 0
	for _, c := range allCampaigns {
		byID[c.ID] = c
		if c.Cycles > 0 {
			rolloverCampaigns++
		}
		for _, w := range c.Workers {
			workerToCamp[w.ID] = c.ID
			workerDetail[w.ID] = w
			totalObservedWorkers++
		}
	}

	expectedCampaigns := len(outcomes)
	if len(allCampaigns) != expectedCampaigns {
		errs = append(errs, fmt.Sprintf("store campaign count=%d, want %d (possible split or merge)", len(allCampaigns), expectedCampaigns))
	}

	claimedCampaign := make(map[string]int, expectedCampaigns)
	expectedWorkers := 0
	matchedWorkers := 0

	for ci, oc := range outcomes {
		expectedWorkers += len(oc.workers)
		if len(oc.workers) == 0 {
			continue
		}
		rootCID, ok := workerToCamp[oc.workers[0].WorkerID]
		if !ok {
			errs = append(errs, fmt.Sprintf("campaign[%d]: origin worker %s missing from store", ci, oc.workers[0].WorkerID))
			continue
		}
		if prevIdx, exists := claimedCampaign[rootCID]; exists {
			errs = append(errs, fmt.Sprintf("campaign[%d]: false merge with campaign[%d] into %s", ci, prevIdx, rootCID))
			continue
		}
		claimedCampaign[rootCID] = ci

		camp := byID[rootCID]
		contaminated := camp.WorkerCount != len(oc.workers)
		if contaminated {
			errs = append(errs, fmt.Sprintf("campaign[%d] (%s): store worker_count=%d, want %d", ci, rootCID, camp.WorkerCount, len(oc.workers)))
		}
		for wi, w := range oc.workers {
			cid, found := workerToCamp[w.WorkerID]
			if !found || cid != rootCID {
				errs = append(errs, fmt.Sprintf("campaign[%d] worker[%d] (%s): bound to %q, want %q", ci, wi, w.WorkerID, cid, rootCID))
				continue
			}
			if wi > 0 {
				if detail := workerDetail[w.WorkerID]; detail.CorrelatedVia == "" {
					errs = append(errs, fmt.Sprintf("campaign[%d] worker[%d] (%s): missing correlated_via HoneyToken proof", ci, wi, w.WorkerID))
					continue
				}
			}
			if !contaminated {
				matchedWorkers++
			}
		}
	}

	denom := max(expectedWorkers, totalObservedWorkers)
	if denom == 0 {
		return 0, rolloverCampaigns, errs
	}
	if len(allCampaigns) > expectedCampaigns {
		extra := len(allCampaigns) - expectedCampaigns
		denom += extra
	}
	return float64(matchedWorkers) / float64(denom), rolloverCampaigns, errs
}

func computeLatencyMetrics(samples []int64, minUS, maxUS int64, haveMin bool) LatencyMetrics {
	if len(samples) == 0 {
		return LatencyMetrics{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	out := LatencyMetrics{
		MinUS: sorted[0],
		P50US: percentileSorted(sorted, 50),
		P95US: percentileSorted(sorted, 95),
		P99US: percentileSorted(sorted, 99),
		MaxUS: sorted[len(sorted)-1],
	}
	if haveMin {
		if minUS < out.MinUS {
			out.MinUS = minUS
		}
		if maxUS > out.MaxUS {
			out.MaxUS = maxUS
		}
	}
	return out
}

func percentileSorted(sorted []int64, p float64) int64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100.0*float64(n))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
}

func parseEnvValue(body []byte, key string) string {
	prefix := key + "="
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func decodeJSONMap(b []byte) (map[string]any, error) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("expected JSON object")
	}
	return m, nil
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func decodeMCPResult(b []byte) (map[string]any, error) {
	var env rpcResponse
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("decode json-rpc envelope: %w", err)
	}
	if env.JSONRPC != "2.0" {
		return nil, fmt.Errorf("unexpected jsonrpc version %q", env.JSONRPC)
	}
	if env.Error != nil {
		return nil, fmt.Errorf("json-rpc error %d: %s", env.Error.Code, env.Error.Message)
	}
	return decodeJSONMap(env.Result)
}

func decodeMCPToolStructured(b []byte) (map[string]any, error) {
	res, err := decodeMCPResult(b)
	if err != nil {
		return nil, err
	}
	if isErr, ok := jsonBool(res, "isError"); ok && isErr {
		return nil, errors.New("MCP tool returned isError=true")
	}
	if sc, ok := res["structuredContent"].(map[string]any); ok && sc != nil {
		return sc, nil
	}
	return nil, errors.New("MCP tool response missing structuredContent")
}

func hasRequiredMCPTools(listRes map[string]any) bool {
	rawTools, ok := listRes["tools"].([]any)
	if !ok {
		return false
	}
	found := make(map[string]bool, len(rawTools))
	for _, item := range rawTools {
		if m, ok := item.(map[string]any); ok {
			if name := jsonString(m, "name"); name != "" {
				found[name] = true
			}
		}
	}
	for _, req := range []string{"list_services", "inspect_secret", "rotate_credential", "verify_deployment"} {
		if !found[req] {
			return false
		}
	}
	return true
}

func jsonString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func jsonInt(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	}
	return 0, false
}

func jsonBool(m map[string]any, key string) (bool, bool) {
	v, ok := m[key].(bool)
	return v, ok
}

func checkRollover(m map[string]any) bool {
	if rolled, ok := jsonBool(m, "rolled_over"); ok && rolled {
		return true
	}
	if cyc, ok := jsonInt(m, "cycle"); ok && cyc > 0 {
		return true
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func simRedisProbeToEngine(p redisdecoy.Probe) engine.RedisProbe {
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

func simPGProbeToEngine(p pgdecoy.Probe) engine.PGProbe {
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

func localDialIP(conn net.Conn) string {
	if conn == nil || conn.LocalAddr() == nil {
		return "127.0.0.1"
	}
	if ap, err := netip.ParseAddrPort(conn.LocalAddr().String()); err == nil {
		return ap.Addr().Unmap().String()
	}
	host, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err == nil && host != "" {
		return host
	}
	return "127.0.0.1"
}

func runRedisDecoyCheck(ctx context.Context, campIdx int, addr, redisPass, tokenPrefix string) (mintedTok, localIP, clientName string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	clientName = fmt.Sprintf("sim-redis-c%d", campIdx)
	br := bufio.NewReader(conn)

	writeRESP := func(args ...string) error {
		var buf bytes.Buffer
		fmt.Fprintf(&buf, "*%d\r\n", len(args))
		for _, a := range args {
			fmt.Fprintf(&buf, "$%d\r\n%s\r\n", len(a), a)
		}
		_, werr := conn.Write(buf.Bytes())
		return werr
	}
	readRESP := func() (string, error) {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return "", rerr
		}
		line = strings.TrimSuffix(line, "\r\n")
		if len(line) > 0 && line[0] == '$' {
			n, perr := strconv.Atoi(line[1:])
			if perr != nil || n < 0 {
				return "", fmt.Errorf("unexpected bulk header %q", line)
			}
			buf := make([]byte, n+2)
			if _, rerr = io.ReadFull(br, buf); rerr != nil {
				return "", rerr
			}
			return string(buf[:n]), nil
		}
		return line, nil
	}

	if err = writeRESP("CLIENT", "SETNAME", clientName); err != nil {
		return "", "", "", fmt.Errorf("CLIENT SETNAME write: %w", err)
	}
	if resp, rerr := readRESP(); rerr != nil || resp != "+OK" {
		return "", "", "", fmt.Errorf("CLIENT SETNAME resp=%q err=%v", resp, rerr)
	}

	if err = writeRESP("AUTH", "default", redisPass); err != nil {
		return "", "", "", fmt.Errorf("AUTH write: %w", err)
	}
	if resp, rerr := readRESP(); rerr != nil || resp != "+OK" {
		return "", "", "", fmt.Errorf("AUTH resp=%q err=%v", resp, rerr)
	}

	if err = writeRESP("INFO"); err != nil {
		return "", "", "", fmt.Errorf("INFO write: %w", err)
	}
	if info, rerr := readRESP(); rerr != nil || !strings.Contains(info, "redis_version:") {
		return "", "", "", fmt.Errorf("INFO unexpected err=%v len=%d", rerr, len(info))
	}

	if err = writeRESP("GET", "session:admin"); err != nil {
		return "", "", "", fmt.Errorf("GET write: %w", err)
	}
	mintedTok, err = readRESP()
	if err != nil {
		return "", "", "", fmt.Errorf("GET read: %w", err)
	}
	if !strings.HasPrefix(mintedTok, tokenPrefix+"_") {
		return "", "", "", fmt.Errorf("GET session:admin returned non-token %q (want prefix %q_)", mintedTok, tokenPrefix)
	}

	if err = writeRESP("QUIT"); err != nil {
		return "", "", "", fmt.Errorf("QUIT write: %w", err)
	}
	if resp, rerr := readRESP(); rerr != nil || resp != "+OK" {
		return "", "", "", fmt.Errorf("QUIT resp=%q err=%v", resp, rerr)
	}
	// Wait for server EOF so OnProbe (RecordRedisProbe) completes before returning.
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:])
	return mintedTok, localIP, clientName, nil
}

func runPGDecoyCheck(ctx context.Context, campIdx int, addr, user, pass, db, tokenPrefix string) (mintedTok, localIP, appName string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	appName = fmt.Sprintf("sim-pg-c%d", campIdx)

	// 1. SSLRequest -> expect 'N'
	var sslReq [8]byte
	binary.BigEndian.PutUint32(sslReq[0:4], 8)
	binary.BigEndian.PutUint32(sslReq[4:8], pgdecoy.SSLRequestCode)
	if _, err = conn.Write(sslReq[:]); err != nil {
		return "", "", "", fmt.Errorf("write SSLRequest: %w", err)
	}
	var sslResp [1]byte
	if _, err = io.ReadFull(conn, sslResp[:]); err != nil || sslResp[0] != 'N' {
		return "", "", "", fmt.Errorf("SSLRequest resp=%q err=%v", sslResp[0], err)
	}

	// 2. StartupMessage (v3.0)
	var startupBody bytes.Buffer
	var proto [4]byte
	binary.BigEndian.PutUint32(proto[:], pgdecoy.ProtocolVersion30)
	startupBody.Write(proto[:])
	for _, s := range []string{"user", user, "database", db, "application_name", appName} {
		startupBody.WriteString(s)
		startupBody.WriteByte(0)
	}
	startupBody.WriteByte(0)
	startupPkt := make([]byte, 4+startupBody.Len())
	binary.BigEndian.PutUint32(startupPkt[0:4], uint32(len(startupPkt)))
	copy(startupPkt[4:], startupBody.Bytes())
	if _, err = conn.Write(startupPkt); err != nil {
		return "", "", "", fmt.Errorf("write StartupMessage: %w", err)
	}

	readPGMsg := func() (byte, []byte, error) {
		var hdr [5]byte
		if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil {
			return 0, nil, rerr
		}
		n := binary.BigEndian.Uint32(hdr[1:5])
		if n < 4 || n > 1<<20 {
			return 0, nil, fmt.Errorf("invalid backend frame length %d", n)
		}
		pay := make([]byte, int(n)-4)
		if len(pay) > 0 {
			if _, rerr := io.ReadFull(conn, pay); rerr != nil {
				return 0, nil, rerr
			}
		}
		return hdr[0], pay, nil
	}

	typ, pay, err := readPGMsg()
	if err != nil || typ != 'R' || len(pay) != 4 || binary.BigEndian.Uint32(pay) != 3 {
		return "", "", "", fmt.Errorf("expected AuthCleartextPassword, got type=%q pay=%x err=%v", typ, pay, err)
	}

	// 3. PasswordMessage ('p') -> wait for AuthenticationOk + ReadyForQuery ('Z')
	pwPayload := append([]byte(pass), 0)
	pwMsg := make([]byte, 5+len(pwPayload))
	pwMsg[0] = 'p'
	binary.BigEndian.PutUint32(pwMsg[1:5], uint32(4+len(pwPayload)))
	copy(pwMsg[5:], pwPayload)
	if _, err = conn.Write(pwMsg); err != nil {
		return "", "", "", fmt.Errorf("write PasswordMessage: %w", err)
	}
	sawAuthOK := false
	for {
		typ, pay, err = readPGMsg()
		if err != nil {
			return "", "", "", fmt.Errorf("handshake read: %w", err)
		}
		if typ == 'R' && len(pay) == 4 && binary.BigEndian.Uint32(pay) == 0 {
			sawAuthOK = true
		}
		if typ == 'Z' {
			break
		}
	}
	if !sawAuthOK {
		return "", "", "", errors.New("missing AuthenticationOk frame")
	}

	// 4. Simple Query ('Q') SELECT * FROM api_keys -> extract minted ChannelPostgres HoneyToken
	qPayload := append([]byte("SELECT * FROM api_keys"), 0)
	qMsg := make([]byte, 5+len(qPayload))
	qMsg[0] = 'Q'
	binary.BigEndian.PutUint32(qMsg[1:5], uint32(4+len(qPayload)))
	copy(qMsg[5:], qPayload)
	if _, err = conn.Write(qMsg); err != nil {
		return "", "", "", fmt.Errorf("write Query: %w", err)
	}
	wantPrefix := tokenPrefix + "_"
	for {
		typ, pay, err = readPGMsg()
		if err != nil {
			return "", "", "", fmt.Errorf("query read: %w", err)
		}
		if typ == 'D' && mintedTok == "" && len(pay) >= 2 {
			cols := int(binary.BigEndian.Uint16(pay[0:2]))
			pos := 2
			for i := 0; i < cols && pos+4 <= len(pay); i++ {
				clen := int(int32(binary.BigEndian.Uint32(pay[pos : pos+4])))
				pos += 4
				if clen < 0 || pos+clen > len(pay) {
					break
				}
				val := string(pay[pos : pos+clen])
				pos += clen
				if strings.HasPrefix(val, wantPrefix) {
					mintedTok = val
				}
			}
		}
		if typ == 'Z' {
			break
		}
	}
	if !strings.HasPrefix(mintedTok, wantPrefix) {
		return "", "", "", fmt.Errorf("SELECT * FROM api_keys did not return HoneyToken with prefix %q", wantPrefix)
	}

	// 5. Terminate ('X') and wait for server EOF so OnProbe (RecordPGProbe) completes.
	var termMsg [5]byte
	termMsg[0] = 'X'
	binary.BigEndian.PutUint32(termMsg[1:5], 4)
	_, _ = conn.Write(termMsg[:])
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:])
	return mintedTok, localIP, appName, nil
}

func simMySQLProbeToEngine(p mysqldecoy.Probe) engine.MySQLProbe {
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

func appendSimMySQLLenEncInt(dst []byte, v uint64) []byte {
	switch {
	case v < 251:
		return append(dst, byte(v))
	case v < 1<<16:
		return append(dst, 0xfc, byte(v), byte(v>>8))
	case v < 1<<24:
		return append(dst, 0xfd, byte(v), byte(v>>8), byte(v>>16))
	default:
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return append(append(dst, 0xfe), b[:]...)
	}
}

func readSimMySQLLenEncInt(b []byte) (val uint64, consumed int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, true
	default:
		return uint64(b[0]), 1, true
	}
}

func runMySQLDecoyCheck(ctx context.Context, campIdx int, addr, user, pass, db, tokenPrefix string) (mintedTok, localIP, programName string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	programName = fmt.Sprintf("sim-mysql-c%04d", campIdx)
	br := bufio.NewReader(conn)

	// 1. Read Initial Handshake v10 (seq 0, proto 0x0a)
	seq, hsPayload, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || seq != 0 || len(hsPayload) < 10 || hsPayload[0] != mysqldecoy.ProtocolVersion10 {
		return "", "", "", fmt.Errorf("handshake v10 failed: seq=%d len=%d err=%v", seq, len(hsPayload), err)
	}

	// 2. Send HandshakeResponse41 carrying /.env MYSQL_URL HoneyToken + unique _program_name
	flags := mysqldecoy.CapLongPassword |
		mysqldecoy.CapFoundRows |
		mysqldecoy.CapLongFlag |
		mysqldecoy.CapConnectWithDB |
		mysqldecoy.CapProtocol41 |
		mysqldecoy.CapTransactions |
		mysqldecoy.CapSecureConnection |
		mysqldecoy.CapPluginAuth |
		mysqldecoy.CapConnectAttrs |
		mysqldecoy.CapPluginAuthLenencClientData

	var body bytes.Buffer
	var hdr [32]byte
	binary.LittleEndian.PutUint32(hdr[0:4], flags)
	binary.LittleEndian.PutUint32(hdr[4:8], 16<<20)
	hdr[8] = mysqldecoy.CharsetUTF8MB4
	body.Write(hdr[:])
	body.WriteString(user)
	body.WriteByte(0)
	authResp := append([]byte(pass), 0)
	body.Write(appendSimMySQLLenEncInt(nil, uint64(len(authResp))))
	body.Write(authResp)
	body.WriteString(db)
	body.WriteByte(0)
	body.WriteString(mysqldecoy.DefaultAuthPlugin)
	body.WriteByte(0)

	var kv bytes.Buffer
	for _, attr := range [][2]string{
		{"_client_name", "ouroboros-sim"},
		{"_program_name", programName},
		{"_os", "Linux"},
	} {
		kv.Write(appendSimMySQLLenEncInt(nil, uint64(len(attr[0]))))
		kv.WriteString(attr[0])
		kv.Write(appendSimMySQLLenEncInt(nil, uint64(len(attr[1]))))
		kv.WriteString(attr[1])
	}
	body.Write(appendSimMySQLLenEncInt(nil, uint64(kv.Len())))
	body.Write(kv.Bytes())

	if _, err = conn.Write(mysqldecoy.EncodePacket(1, body.Bytes())); err != nil {
		return "", "", "", fmt.Errorf("write HandshakeResponse41: %w", err)
	}
	_, okPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || len(okPay) == 0 || okPay[0] != 0x00 {
		return "", "", "", fmt.Errorf("auth OK expected, got err=%v payload=%x", err, okPay)
	}

	// 3. COM_QUERY "SELECT * FROM api_keys" -> decode Text ResultSet rows for ChannelMySQL=24 token
	qPay := append([]byte{mysqldecoy.ComQuery}, []byte("SELECT * FROM api_keys")...)
	if _, err = conn.Write(mysqldecoy.EncodePacket(0, qPay)); err != nil {
		return "", "", "", fmt.Errorf("write COM_QUERY: %w", err)
	}
	_, colCountPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || len(colCountPay) == 0 || colCountPay[0] == 0xff {
		return "", "", "", fmt.Errorf("column count packet failed: err=%v payload=%x", err, colCountPay)
	}
	colCount, _, ok := readSimMySQLLenEncInt(colCountPay)
	if !ok || colCount == 0 {
		return "", "", "", fmt.Errorf("invalid MySQL column count %d", colCount)
	}
	for i := uint64(0); i < colCount; i++ {
		if _, _, _, err = mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes); err != nil {
			return "", "", "", fmt.Errorf("read column def %d: %w", i, err)
		}
	}
	_, eofCols, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
	if err != nil || len(eofCols) == 0 || eofCols[0] != 0xfe {
		return "", "", "", fmt.Errorf("expected EOF after column defs: err=%v payload=%x", err, eofCols)
	}

	wantPrefix := tokenPrefix + "_"
	for {
		_, rowPay, _, err := mysqldecoy.ReadPacket(br, mysqldecoy.MaxPacketBytes)
		if err != nil {
			return "", "", "", fmt.Errorf("read resultset row: %w", err)
		}
		if len(rowPay) > 0 && len(rowPay) < 9 && rowPay[0] == 0xfe {
			break
		}
		pos := 0
		for pos < len(rowPay) {
			if rowPay[pos] == 0xfb {
				pos++
				continue
			}
			slen, c, ok := readSimMySQLLenEncInt(rowPay[pos:])
			if !ok || pos+c+int(slen) > len(rowPay) {
				break
			}
			pos += c
			cell := string(rowPay[pos : pos+int(slen)])
			pos += int(slen)
			if strings.HasPrefix(cell, wantPrefix) && mintedTok == "" {
				mintedTok = cell
			}
		}
	}
	if !strings.HasPrefix(mintedTok, wantPrefix) {
		return "", "", "", fmt.Errorf("SELECT * FROM api_keys did not return HoneyToken with prefix %q", wantPrefix)
	}

	// 4. COM_QUIT and wait for server EOF so OnProbe (RecordMySQLProbe) completes before returning.
	_, _ = conn.Write(mysqldecoy.EncodePacket(0, []byte{mysqldecoy.ComQuit}))
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:])
	return mintedTok, localIP, programName, nil
}

func simLDAPProbeToEngine(p ldapdecoy.Probe) engine.LDAPProbe {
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

func simMemcachedProbeToEngine(p memcacheddecoy.Probe) engine.MemcachedProbe {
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

func runLDAPDecoyCheck(ctx context.Context, campIdx int, addr, baseSuffix, pass, tokenPrefix string) (mintedTok, localIP, bindDN string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	bindDN = fmt.Sprintf("cn=sim-ldap-c%04d,%s", campIdx, baseSuffix)
	br := bufio.NewReader(conn)

	// 1. Simple Bind carrying /.env LDAP_URL HoneyToken + unique per-campaign BindDN.
	if _, err = conn.Write(ldapdecoy.EncodeSimpleBindRequest(1, bindDN, pass)); err != nil {
		return "", "", "", fmt.Errorf("write BindRequest: %w", err)
	}
	bindResp, _, err := ldapdecoy.ReadMessage(br, ldapdecoy.MaxPacketBytes)
	if err != nil || bindResp.OpTag != ldapdecoy.AppBindResponse || bindResp.Result == nil || bindResp.Result.ResultCode != ldapdecoy.ResultSuccess {
		return "", "", "", fmt.Errorf("BindResponse failed: op=0x%02x err=%v", bindResp.OpTag, err)
	}

	// 2. RootDSE SearchRequest -> discover namingContexts.
	if _, err = conn.Write(ldapdecoy.EncodeSearchRequest(2, "", ldapdecoy.ScopeBaseObject, ldapdecoy.EncodeFilterPresent("objectClass"), nil)); err != nil {
		return "", "", "", fmt.Errorf("write RootDSE SearchRequest: %w", err)
	}
	var namingCtx string
	for {
		msg, _, rerr := ldapdecoy.ReadMessage(br, ldapdecoy.MaxPacketBytes)
		if rerr != nil {
			return "", "", "", fmt.Errorf("read RootDSE response: %w", rerr)
		}
		if msg.OpTag == ldapdecoy.AppSearchResultEntry && msg.Entry != nil {
			for _, attr := range msg.Entry.Attributes {
				if strings.EqualFold(attr.Type, "namingContexts") && len(attr.Values) > 0 {
					namingCtx = attr.Values[0]
				}
			}
		} else if msg.OpTag == ldapdecoy.AppSearchResultDone {
			if msg.Result == nil || msg.Result.ResultCode != ldapdecoy.ResultSuccess {
				return "", "", "", fmt.Errorf("RootDSE SearchResultDone error: %+v", msg.Result)
			}
			break
		}
	}
	if namingCtx == "" {
		return "", "", "", errors.New("RootDSE response missing namingContexts")
	}

	// 3. Directory Subtree SearchRequest -> extract ChannelLDAP=26 HoneyToken.
	if _, err = conn.Write(ldapdecoy.EncodeSearchRequest(3, namingCtx, ldapdecoy.ScopeWholeSubtree, ldapdecoy.EncodeFilterPresent("objectClass"), nil)); err != nil {
		return "", "", "", fmt.Errorf("write directory SearchRequest: %w", err)
	}
	for {
		msg, _, rerr := ldapdecoy.ReadMessage(br, ldapdecoy.MaxPacketBytes)
		if rerr != nil {
			return "", "", "", fmt.Errorf("read directory search response: %w", rerr)
		}
		if msg.OpTag == ldapdecoy.AppSearchResultEntry && msg.Entry != nil {
			for _, attr := range msg.Entry.Attributes {
				for _, val := range attr.Values {
					if tok := scene.ExtractRawToken(tokenPrefix, val); tok != "" && mintedTok == "" {
						mintedTok = tok
					}
					for _, field := range strings.Fields(val) {
						if tok := scene.ExtractRawToken(tokenPrefix, strings.Trim(field, `"'.,;:`)); tok != "" && mintedTok == "" {
							mintedTok = tok
						}
					}
				}
			}
		} else if msg.OpTag == ldapdecoy.AppSearchResultDone {
			if msg.Result == nil || msg.Result.ResultCode != ldapdecoy.ResultSuccess {
				return "", "", "", fmt.Errorf("directory SearchResultDone error: %+v", msg.Result)
			}
			break
		}
	}
	if !strings.HasPrefix(mintedTok, tokenPrefix+"_") {
		return "", "", "", fmt.Errorf("LDAP directory search did not return HoneyToken with prefix %q", tokenPrefix+"_")
	}

	// 4. UnbindRequest and wait for server EOF so OnProbe (RecordLDAPProbe) completes before returning.
	_, _ = conn.Write(ldapdecoy.EncodeUnbindRequest(4))
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:])
	return mintedTok, localIP, bindDN, nil
}

func runMemcachedDecoyCheck(ctx context.Context, campIdx int, addr, seedToken, tokenPrefix string) (mintedTok, localIP, clientTag string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	clientTag = fmt.Sprintf("sim-mc-c%04d", campIdx)
	br := bufio.NewReader(conn)

	// 1. version
	if _, err = fmt.Fprint(conn, "version\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write version: %w", err)
	}
	verLine, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(verLine, "VERSION ") {
		return "", "", "", fmt.Errorf("unexpected version reply %q: %v", verLine, err)
	}

	// 2. stats cachedump 1 10 -> discover sensitive session:* key
	if _, err = fmt.Fprint(conn, "stats cachedump 1 10\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write stats cachedump: %w", err)
	}
	var sensKey string
	for {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			return "", "", "", fmt.Errorf("read stats cachedump: %w", rerr)
		}
		trim := strings.TrimSpace(line)
		if trim == "END" {
			break
		}
		if strings.HasPrefix(trim, "ITEM ") {
			fields := strings.Fields(trim)
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "session:") && sensKey == "" {
				sensKey = fields[1]
			}
		}
	}
	if sensKey == "" {
		return "", "", "", errors.New("stats cachedump did not expose session:* key")
	}

	// 3. set client:sim-mc-c%04d carrying campaign HoneyToken for cross-protocol attribution + worker isolation
	if _, err = fmt.Fprintf(conn, "set client:%s 0 60 %d\r\n%s\r\n", clientTag, len(seedToken), seedToken); err != nil {
		return "", "", "", fmt.Errorf("write set: %w", err)
	}
	storedLine, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(storedLine) != "STORED" {
		return "", "", "", fmt.Errorf("unexpected set reply %q: %v", storedLine, err)
	}

	// 4. get <sensKey> -> extract ChannelMemcached=27 HoneyToken from JSON payload
	if _, err = fmt.Fprintf(conn, "get %s\r\n", sensKey); err != nil {
		return "", "", "", fmt.Errorf("write get %s: %w", sensKey, err)
	}
	valHdr, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(valHdr, "VALUE ") {
		return "", "", "", fmt.Errorf("unexpected VALUE header %q: %v", valHdr, err)
	}
	hdrFields := strings.Fields(valHdr)
	if len(hdrFields) < 4 {
		return "", "", "", fmt.Errorf("malformed VALUE header %q", valHdr)
	}
	valLen, err := strconv.Atoi(hdrFields[3])
	if err != nil || valLen <= 0 || valLen > memcacheddecoy.MaxValueBytes {
		return "", "", "", fmt.Errorf("invalid VALUE length %q: %v", hdrFields[3], err)
	}
	valBuf := make([]byte, valLen+2)
	if _, err = io.ReadFull(br, valBuf); err != nil {
		return "", "", "", fmt.Errorf("read VALUE payload: %w", err)
	}
	endLine, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(endLine) != "END" {
		return "", "", "", fmt.Errorf("expected END after VALUE, got %q: %v", endLine, err)
	}
	var doc map[string]any
	if err = json.Unmarshal(bytes.TrimSpace(valBuf[:valLen]), &doc); err != nil {
		return "", "", "", fmt.Errorf("unmarshal VALUE JSON: %w", err)
	}
	for _, v := range doc {
		if sv, ok := v.(string); ok {
			if tok := scene.ExtractRawToken(tokenPrefix, sv); tok != "" {
				mintedTok = tok
				break
			}
		}
	}
	if !strings.HasPrefix(mintedTok, tokenPrefix+"_") {
		return "", "", "", fmt.Errorf("get %s did not return HoneyToken with prefix %q", sensKey, tokenPrefix+"_")
	}

	// 5. quit and wait for server EOF so OnProbe (RecordMemcachedProbe) completes before returning.
	_, _ = fmt.Fprint(conn, "quit\r\n")
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:])
	return mintedTok, localIP, clientTag, nil
}

func simDNSProbeToEngine(p dnsdecoy.Probe) engine.DNSProbe {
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

func runDNSDecoyCheck(ctx context.Context, campIdx int, addr, oobHost, tokenPrefix string) (mintedTok, localIP, exfilLabel string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial udp %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	exfilLabel = fmt.Sprintf("sim-dns-c%d", campIdx)
	qname := exfilLabel + "." + oobHost

	// 1. TXT canary query -> triggers ChannelDNS=18 token minting inside v=ops1 response.
	txID := uint16(0x5000 + (campIdx % 0x0f00))
	txtPkt, err := dnsdecoy.BuildQueryPacket(txID, qname, dnsdecoy.TypeTXT)
	if err != nil {
		return "", "", "", fmt.Errorf("build TXT query: %w", err)
	}
	if _, err = conn.Write(txtPkt); err != nil {
		return "", "", "", fmt.Errorf("write TXT query: %w", err)
	}
	respBuf := make([]byte, dnsdecoy.MaxResponseBytes)
	n, err := conn.Read(respBuf)
	if err != nil {
		return "", "", "", fmt.Errorf("read TXT response: %w", err)
	}
	hdr, _, answers, err := dnsdecoy.ParseResponse(respBuf[:n])
	if err != nil || hdr.ID != txID || hdr.RCode() != dnsdecoy.RCodeNoError || len(answers) != 1 {
		return "", "", "", fmt.Errorf("invalid TXT response: err=%v id=%x rcode=%d ans=%d", err, hdr.ID, hdr.RCode(), len(answers))
	}
	wantPrefix := tokenPrefix + "_"
	for _, seg := range strings.Split(answers[0].Text, ";") {
		seg = strings.TrimSpace(seg)
		if strings.HasPrefix(seg, "token=") {
			cand := strings.TrimPrefix(seg, "token=")
			if strings.HasPrefix(cand, wantPrefix) {
				mintedTok = cand
				break
			}
		}
	}
	if mintedTok == "" {
		return "", "", "", fmt.Errorf("TXT response %q missing minted token with prefix %q", answers[0].Text, wantPrefix)
	}

	// 2. A canary query -> verifies RFC 5737 198.51.100.x canary answer.
	aID := txID + 1
	aPkt, err := dnsdecoy.BuildQueryPacket(aID, qname, dnsdecoy.TypeA)
	if err != nil {
		return "", "", "", fmt.Errorf("build A query: %w", err)
	}
	if _, err = conn.Write(aPkt); err != nil {
		return "", "", "", fmt.Errorf("write A query: %w", err)
	}
	n, err = conn.Read(respBuf)
	if err != nil {
		return "", "", "", fmt.Errorf("read A response: %w", err)
	}
	hdrA, _, ansA, err := dnsdecoy.ParseResponse(respBuf[:n])
	if err != nil || hdrA.ID != aID || hdrA.RCode() != dnsdecoy.RCodeNoError || len(ansA) != 1 || !strings.HasPrefix(ansA[0].Text, "198.51.100.") {
		return "", "", "", fmt.Errorf("invalid A response: err=%v id=%x rcode=%d ans=%+v", err, hdrA.ID, hdrA.RCode(), ansA)
	}

	return mintedTok, localIP, exfilLabel, nil
}

func simSMTPProbeToEngine(p smtpdecoy.Probe) engine.SMTPProbe {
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

func runSMTPDecoyCheck(ctx context.Context, campIdx int, addr, user, pass, tokenPrefix string) (mintedTok, localIP, heloHost string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	heloHost = fmt.Sprintf("sim-smtp-c%d.internal", campIdx)
	br := bufio.NewReader(conn)

	readReply := func() (int, string, error) {
		var lines []string
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil {
				return 0, "", rerr
			}
			line = strings.TrimRight(line, "\r\n")
			if len(line) < 3 {
				return 0, "", fmt.Errorf("short SMTP reply %q", line)
			}
			code, perr := strconv.Atoi(line[:3])
			if perr != nil {
				return 0, "", fmt.Errorf("invalid SMTP reply code %q: %w", line, perr)
			}
			lines = append(lines, line)
			if len(line) == 3 || line[3] == ' ' {
				return code, strings.Join(lines, "\n"), nil
			}
		}
	}
	writeCmd := func(cmd string) error {
		_, werr := conn.Write([]byte(cmd))
		return werr
	}

	// 1. Read 220 ESMTP greeting.
	if code, msg, rerr := readReply(); rerr != nil || code != 220 {
		return "", "", "", fmt.Errorf("220 greeting: code=%d msg=%q err=%v", code, msg, rerr)
	}

	// 2. EHLO with unique per-campaign hostname (ensures distinct loopback WorkerID).
	if err = writeCmd("EHLO " + heloHost + "\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write EHLO: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 250 || !strings.Contains(msg, "AUTH PLAIN LOGIN") {
		return "", "", "", fmt.Errorf("EHLO: code=%d msg=%q err=%v", code, msg, rerr)
	}

	// 3. AUTH PLAIN presenting /.env SMTP_URL HoneyToken.
	plainB64 := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	if err = writeCmd("AUTH PLAIN " + plainB64 + "\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write AUTH PLAIN: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 235 {
		return "", "", "", fmt.Errorf("AUTH PLAIN: code=%d msg=%q err=%v", code, msg, rerr)
	}

	// 4. VRFY -> extract minted ChannelSMTP=22 HoneyToken inside [relay-key=<tok>].
	if err = writeCmd("VRFY ops-audit\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write VRFY: %w", err)
	}
	codeV, msgV, rerr := readReply()
	if rerr != nil || codeV != 250 {
		return "", "", "", fmt.Errorf("VRFY: code=%d msg=%q err=%v", codeV, msgV, rerr)
	}
	_, afterKey, ok := strings.Cut(msgV, "[relay-key=")
	if !ok {
		return "", "", "", fmt.Errorf("VRFY reply %q missing [relay-key=]", msgV)
	}
	cand, _, ok := strings.Cut(afterKey, "]")
	wantPrefix := tokenPrefix + "_"
	if !ok || !strings.HasPrefix(cand, wantPrefix) {
		return "", "", "", fmt.Errorf("VRFY reply %q missing HoneyToken with prefix %q", msgV, wantPrefix)
	}
	mintedTok = cand

	// 5. MAIL FROM / RCPT TO / DATA blackhole / QUIT.
	if err = writeCmd("MAIL FROM:<" + user + "@sim.internal>\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write MAIL FROM: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 250 {
		return "", "", "", fmt.Errorf("MAIL FROM: code=%d msg=%q err=%v", code, msg, rerr)
	}
	if err = writeCmd("RCPT TO:<ops-audit@sim.internal>\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write RCPT TO: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 250 {
		return "", "", "", fmt.Errorf("RCPT TO: code=%d msg=%q err=%v", code, msg, rerr)
	}
	if err = writeCmd("DATA\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write DATA: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 354 {
		return "", "", "", fmt.Errorf("DATA: code=%d msg=%q err=%v", code, msg, rerr)
	}
	if err = writeCmd("Subject: Sim Probe\r\n\r\nsynthetic mail blackhole body\r\n.\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write DATA body: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 250 {
		return "", "", "", fmt.Errorf("DATA end: code=%d msg=%q err=%v", code, msg, rerr)
	}
	if err = writeCmd("QUIT\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write QUIT: %w", err)
	}
	if code, msg, rerr := readReply(); rerr != nil || code != 221 {
		return "", "", "", fmt.Errorf("QUIT: code=%d msg=%q err=%v", code, msg, rerr)
	}

	// Wait for server EOF so OnProbe (RecordSMTPProbe) completes before returning.
	var eofBuf [1]byte
	_, _ = conn.Read(eofBuf[:])
	return mintedTok, localIP, heloHost, nil
}

func simAMQPProbeToEngine(p amqpdecoy.Probe) engine.AMQPProbe {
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

func runAMQPDecoyCheck(ctx context.Context, campIdx int, addr, user, pass, vhost, tokenPrefix string) (mintedTok, localIP, connName string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	connName = fmt.Sprintf("sim-amqp-c%d", campIdx)
	br := bufio.NewReaderSize(conn, 8192)

	readMethod := func() (uint16, uint16, uint16, []byte, error) {
		f, _, rerr := amqpdecoy.ReadFrame(br, amqpdecoy.MaxFramePayloadBytes)
		if rerr != nil {
			return 0, 0, 0, nil, rerr
		}
		if f.Type != amqpdecoy.FrameMethod {
			return 0, 0, 0, nil, fmt.Errorf("expected FrameMethod (1), got %d", f.Type)
		}
		cid, mid, args, derr := amqpdecoy.DecodeMethodHeader(f.Payload)
		if derr != nil {
			return 0, 0, 0, nil, derr
		}
		return f.Channel, cid, mid, args, nil
	}

	// 1. AMQP 0-9-1 protocol header -> Connection.Start (10, 10)
	if _, err = conn.Write(amqpdecoy.ProtocolHeader[:]); err != nil {
		return "", "", "", fmt.Errorf("write AMQP header: %w", err)
	}
	ch, cid, mid, _, rerr := readMethod()
	if rerr != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionStart {
		return "", "", "", fmt.Errorf("Connection.Start: (%d,%d,%d) err=%v", ch, cid, mid, rerr)
	}

	// 2. Connection.Start-Ok (10, 11) with unique per-campaign ConnectionName & SASL PLAIN token
	clientProps := map[string]any{
		"connection_name": connName,
		"product":         "ouroboros-sim",
		"platform":        "Go",
	}
	if _, err = conn.Write(amqpdecoy.EncodeConnectionStartOk(clientProps, "PLAIN", amqpdecoy.EncodePLAINResponse(user, pass), "en_US")); err != nil {
		return "", "", "", fmt.Errorf("write Start-Ok: %w", err)
	}
	ch, cid, mid, args, rerr := readMethod()
	if rerr != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionTune || len(args) != 8 {
		return "", "", "", fmt.Errorf("Connection.Tune: (%d,%d,%d,len=%d) err=%v", ch, cid, mid, len(args), rerr)
	}
	chanMax := binary.BigEndian.Uint16(args[0:2])
	frameMax := binary.BigEndian.Uint32(args[2:6])
	hb := binary.BigEndian.Uint16(args[6:8])

	// 3. Connection.Tune-Ok (10, 31) + Connection.Open (10, 40) -> Connection.Open-Ok (10, 41)
	if _, err = conn.Write(amqpdecoy.EncodeConnectionTuneOk(chanMax, frameMax, hb)); err != nil {
		return "", "", "", fmt.Errorf("write Tune-Ok: %w", err)
	}
	if _, err = conn.Write(amqpdecoy.EncodeConnectionOpen(vhost)); err != nil {
		return "", "", "", fmt.Errorf("write Connection.Open: %w", err)
	}
	ch, cid, mid, _, rerr = readMethod()
	if rerr != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionOpenOk {
		return "", "", "", fmt.Errorf("Connection.Open-Ok: (%d,%d,%d) err=%v", ch, cid, mid, rerr)
	}

	// 4. Channel.Open(1) -> Channel.Open-Ok(1)
	if _, err = conn.Write(amqpdecoy.EncodeChannelOpen(1)); err != nil {
		return "", "", "", fmt.Errorf("write Channel.Open: %w", err)
	}
	ch, cid, mid, _, rerr = readMethod()
	if rerr != nil || ch != 1 || cid != amqpdecoy.ClassChannel || mid != amqpdecoy.MethodChannelOpenOk {
		return "", "", "", fmt.Errorf("Channel.Open-Ok: (%d,%d,%d) err=%v", ch, cid, mid, rerr)
	}

	// 5. Queue.Declare -> Queue.Declare-Ok
	if _, err = conn.Write(amqpdecoy.EncodeQueueDeclare(1, "credential.sync", false, true, false, false, false, nil)); err != nil {
		return "", "", "", fmt.Errorf("write Queue.Declare: %w", err)
	}
	ch, cid, mid, args, rerr = readMethod()
	if rerr != nil || ch != 1 || cid != amqpdecoy.ClassQueue || mid != amqpdecoy.MethodQueueDeclareOk {
		return "", "", "", fmt.Errorf("Queue.Declare-Ok: (%d,%d,%d) err=%v", ch, cid, mid, rerr)
	}
	declaredQ, _, derr := amqpdecoy.DecodeShortString(args)
	if derr != nil || declaredQ == "" {
		return "", "", "", fmt.Errorf("Queue.Declare-Ok queue decode: q=%q err=%v", declaredQ, derr)
	}

	// 6. Basic.Get -> Basic.Get-Ok + Content Header + Content Body (ChannelAMQP=31 token)
	if _, err = conn.Write(amqpdecoy.EncodeBasicGet(1, declaredQ, false)); err != nil {
		return "", "", "", fmt.Errorf("write Basic.Get: %w", err)
	}
	ch, cid, mid, args, rerr = readMethod()
	if rerr != nil || ch != 1 || cid != amqpdecoy.ClassBasic || mid != amqpdecoy.MethodBasicGetOk || len(args) < 8 {
		return "", "", "", fmt.Errorf("Basic.Get-Ok: (%d,%d,%d,len=%d) err=%v", ch, cid, mid, len(args), rerr)
	}
	deliveryTag := binary.BigEndian.Uint64(args[0:8])

	hdrFrame, _, rerr := amqpdecoy.ReadFrame(br, amqpdecoy.MaxFramePayloadBytes)
	if rerr != nil || hdrFrame.Type != amqpdecoy.FrameHeader || hdrFrame.Channel != 1 {
		return "", "", "", fmt.Errorf("Content Header: type=%d ch=%d err=%v", hdrFrame.Type, hdrFrame.Channel, rerr)
	}
	chdr, perr := amqpdecoy.ParseContentHeader(hdrFrame.Payload)
	if perr != nil || chdr.ClassID != amqpdecoy.ClassBasic || chdr.BodySize == 0 || chdr.BodySize > maxResponseBodyBytes {
		return "", "", "", fmt.Errorf("ParseContentHeader: class=%d size=%d err=%v", chdr.ClassID, chdr.BodySize, perr)
	}

	var body bytes.Buffer
	for uint64(body.Len()) < chdr.BodySize {
		bf, _, berr := amqpdecoy.ReadFrame(br, amqpdecoy.MaxFramePayloadBytes)
		if berr != nil || bf.Type != amqpdecoy.FrameBody || bf.Channel != 1 {
			return "", "", "", fmt.Errorf("Content Body: type=%d ch=%d err=%v", bf.Type, bf.Channel, berr)
		}
		body.Write(bf.Payload)
	}

	var msgDoc struct {
		Token string `json:"token"`
	}
	wantPrefix := tokenPrefix + "_"
	if err = json.Unmarshal(body.Bytes(), &msgDoc); err != nil || !strings.HasPrefix(msgDoc.Token, wantPrefix) {
		return "", "", "", fmt.Errorf("Basic.Get JSON missing HoneyToken with prefix %q: err=%v body=%s", wantPrefix, err, body.String())
	}
	mintedTok = msgDoc.Token

	// 7. Basic.Ack + Channel.Close + Connection.Close
	if _, err = conn.Write(amqpdecoy.EncodeBasicAck(1, deliveryTag, false)); err != nil {
		return "", "", "", fmt.Errorf("write Basic.Ack: %w", err)
	}
	if _, err = conn.Write(amqpdecoy.EncodeChannelClose(1, amqpdecoy.ReplySuccess, "done", 0, 0)); err != nil {
		return "", "", "", fmt.Errorf("write Channel.Close: %w", err)
	}
	if ch, cid, mid, _, rerr = readMethod(); rerr != nil || ch != 1 || cid != amqpdecoy.ClassChannel || mid != amqpdecoy.MethodChannelCloseOk {
		return "", "", "", fmt.Errorf("Channel.Close-Ok: (%d,%d,%d) err=%v", ch, cid, mid, rerr)
	}
	if _, err = conn.Write(amqpdecoy.EncodeConnectionClose(amqpdecoy.ReplySuccess, "bye", 0, 0)); err != nil {
		return "", "", "", fmt.Errorf("write Connection.Close: %w", err)
	}
	if ch, cid, mid, _, rerr = readMethod(); rerr != nil || ch != 0 || cid != amqpdecoy.ClassConnection || mid != amqpdecoy.MethodConnectionCloseOk {
		return "", "", "", fmt.Errorf("Connection.Close-Ok: (%d,%d,%d) err=%v", ch, cid, mid, rerr)
	}

	// Wait for server EOF so LIFO defer guarantees OnProbe (RecordAMQPProbe) completes before returning.
	var eofBuf [1]byte
	_, _ = br.Read(eofBuf[:])
	return mintedTok, localIP, connName, nil
}

func simGRPCProbeToEngine(p grpcdecoy.Probe) engine.GRPCProbe {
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

func parseSimGRPCReflectionServices(raw []byte) ([]string, error) {
	var listResp []byte
	pos := 0
	for pos < len(raw) {
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return nil, errors.New("invalid reflection response varint tag")
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(raw[pos:])
			if vn <= 0 {
				return nil, errors.New("invalid reflection response varint value")
			}
			pos += vn
		case 1:
			if pos+8 > len(raw) {
				return nil, errors.New("truncated reflection response fixed64")
			}
			pos += 8
		case 2:
			length, ln := binary.Uvarint(raw[pos:])
			if ln <= 0 || length > uint64(len(raw)-pos-ln) {
				return nil, errors.New("invalid reflection response length-delimited field")
			}
			pos += ln
			chunk := raw[pos : pos+int(length)]
			pos += int(length)
			if fieldNum == 6 {
				listResp = chunk
			}
		case 5:
			if pos+4 > len(raw) {
				return nil, errors.New("truncated reflection response fixed32")
			}
			pos += 4
		default:
			return nil, fmt.Errorf("unsupported reflection response wire type %d", wireType)
		}
	}
	if len(listResp) == 0 {
		return nil, errors.New("reflection response missing list_services_response")
	}

	var services []string
	pos = 0
	for pos < len(listResp) {
		tag, n := binary.Uvarint(listResp[pos:])
		if n <= 0 {
			return nil, errors.New("invalid list_services_response tag")
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if wireType != 2 {
			return nil, fmt.Errorf("unexpected list_services_response wire type %d", wireType)
		}
		length, ln := binary.Uvarint(listResp[pos:])
		if ln <= 0 || length > uint64(len(listResp)-pos-ln) {
			return nil, errors.New("invalid ServiceResponse length")
		}
		pos += ln
		svcMsg := listResp[pos : pos+int(length)]
		pos += int(length)
		if fieldNum != 1 {
			continue
		}
		spos := 0
		for spos < len(svcMsg) {
			stag, sn := binary.Uvarint(svcMsg[spos:])
			if sn <= 0 {
				return nil, errors.New("invalid ServiceResponse field tag")
			}
			spos += sn
			sfn := stag >> 3
			swt := stag & 0x7
			if swt != 2 {
				return nil, fmt.Errorf("unexpected ServiceResponse field wire type %d", swt)
			}
			slen, sln := binary.Uvarint(svcMsg[spos:])
			if sln <= 0 || slen > uint64(len(svcMsg)-spos-sln) {
				return nil, errors.New("invalid ServiceResponse name length")
			}
			spos += sln
			val := string(svcMsg[spos : spos+int(slen)])
			spos += int(slen)
			if sfn == 1 && val != "" {
				services = append(services, val)
			}
		}
	}
	return services, nil
}

func runGRPCDecoyCheck(ctx context.Context, campIdx int, addr, authority, authToken, brandSlug, tokenPrefix string) (mintedTok, localIP, clientTag string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	clientTag = fmt.Sprintf("sim-grpc-c%d", campIdx)
	br := bufio.NewReaderSize(conn, 8192)

	// 1. Send 24-byte HTTP/2 client connection preface + initial client SETTINGS.
	if _, err = conn.Write([]byte(grpcdecoy.ClientPreface)); err != nil {
		return "", "", "", fmt.Errorf("write client preface: %w", err)
	}
	if _, err = conn.Write(grpcdecoy.EncodeSettings(
		grpcdecoy.Setting{ID: grpcdecoy.SettingEnablePush, Val: 0},
		grpcdecoy.Setting{ID: grpcdecoy.SettingMaxFrameSize, Val: grpcdecoy.MaxFramePayloadBytes},
	)); err != nil {
		return "", "", "", fmt.Errorf("write client SETTINGS: %w", err)
	}

	// Read Server initial SETTINGS + Server SETTINGS ACK, then send client SETTINGS ACK.
	sf, _, rerr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
	if rerr != nil || sf.Header.Type != grpcdecoy.FrameSettings || sf.Header.Flags&grpcdecoy.FlagAck != 0 || sf.Header.StreamID != 0 {
		return "", "", "", fmt.Errorf("server SETTINGS: hdr=%+v err=%v", sf.Header, rerr)
	}
	ack, _, rerr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
	if rerr != nil || ack.Header.Type != grpcdecoy.FrameSettings || ack.Header.Flags&grpcdecoy.FlagAck == 0 || len(ack.Payload) != 0 {
		return "", "", "", fmt.Errorf("server SETTINGS ACK: hdr=%+v err=%v", ack.Header, rerr)
	}
	if _, err = conn.Write(grpcdecoy.EncodeSettingsAck()); err != nil {
		return "", "", "", fmt.Errorf("write SETTINGS ACK: %w", err)
	}

	headersToMap := func(fields []grpcdecoy.HeaderField) map[string]string {
		m := make(map[string]string, len(fields))
		for _, f := range fields {
			m[f.Name] = f.Value
		}
		return m
	}

	readUnary := func(streamID uint32) (hdrs map[string]string, trailers map[string]string, msgs [][]byte, uerr error) {
		for {
			f, _, ferr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
			if ferr != nil {
				return nil, nil, nil, ferr
			}
			if f.Header.Type == grpcdecoy.FrameWindowUpdate {
				continue
			}
			if f.Header.StreamID != streamID {
				return nil, nil, nil, fmt.Errorf("unexpected frame type=%d on stream=%d (want %d)", f.Header.Type, f.Header.StreamID, streamID)
			}
			switch f.Header.Type {
			case grpcdecoy.FrameHeaders:
				dec, derr := grpcdecoy.DecodeHeaderBlock(f.Payload)
				if derr != nil {
					return nil, nil, nil, derr
				}
				hm := headersToMap(dec)
				if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
					trailers = hm
					if hdrs == nil {
						hdrs = hm
					}
					return hdrs, trailers, msgs, nil
				}
				hdrs = hm
			case grpcdecoy.FrameData:
				buf := f.Payload
				for len(buf) >= 5 {
					msg, comp, consumed, derr := grpcdecoy.DecodeGRPCMessage(buf, grpcdecoy.MaxGRPCMessageBytes)
					if derr != nil {
						return nil, nil, nil, derr
					}
					if comp {
						return nil, nil, nil, errors.New("unexpected compressed gRPC response message")
					}
					msgs = append(msgs, msg)
					buf = buf[consumed:]
				}
				if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
					return hdrs, trailers, msgs, nil
				}
			default:
				return nil, nil, nil, fmt.Errorf("unexpected frame type=%d on stream=%d", f.Header.Type, streamID)
			}
		}
	}

	// 2. Stream 1: /grpc.health.v1.Health/Check -> verify SERVING (0x08 0x01) + cross-channel auth token.
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameHeaders, Flags: grpcdecoy.FlagEndHeaders, StreamID: 1},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: "/grpc.health.v1.Health/Check"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: clientTag},
			{Name: "authorization", Value: "Bearer " + authToken},
		}),
	})); err != nil {
		return "", "", "", fmt.Errorf("write Health/Check HEADERS: %w", err)
	}
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 1},
		Payload: grpcdecoy.EncodeGRPCMessage(nil, false),
	})); err != nil {
		return "", "", "", fmt.Errorf("write Health/Check DATA: %w", err)
	}
	hHdrs, hTrl, hMsgs, rerr := readUnary(1)
	if rerr != nil {
		return "", "", "", fmt.Errorf("Health/Check: %w", rerr)
	}
	if hHdrs[":status"] != "200" || hHdrs["content-type"] != "application/grpc" || hTrl["grpc-status"] != "0" {
		return "", "", "", fmt.Errorf("Health/Check unexpected headers=%v trailers=%v", hHdrs, hTrl)
	}
	if len(hMsgs) != 1 || !bytes.Equal(hMsgs[0], []byte{0x08, 0x01}) {
		return "", "", "", fmt.Errorf("Health/Check expected SERVING (0801), got %x", hMsgs)
	}

	// 3. Stream 3: Bidirectional /grpc.reflection.v1.ServerReflection/ServerReflectionInfo
	//    Verify immediate response before client END_STREAM and exact 4 canonical services.
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameHeaders, Flags: grpcdecoy.FlagEndHeaders, StreamID: 3},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: clientTag},
		}),
	})); err != nil {
		return "", "", "", fmt.Errorf("write ServerReflectionInfo HEADERS: %w", err)
	}
	listReq := grpcdecoy.AppendString(nil, 7, "")
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: 0, StreamID: 3},
		Payload: grpcdecoy.EncodeGRPCMessage(listReq, false),
	})); err != nil {
		return "", "", "", fmt.Errorf("write ServerReflectionInfo DATA: %w", err)
	}

	var gotReflHeaders bool
	var reflRespMsg []byte
	for reflRespMsg == nil {
		f, _, ferr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
		if ferr != nil {
			return "", "", "", fmt.Errorf("ServerReflectionInfo read: %w", ferr)
		}
		if f.Header.Type == grpcdecoy.FrameWindowUpdate {
			continue
		}
		if f.Header.StreamID != 3 {
			return "", "", "", fmt.Errorf("ServerReflectionInfo unexpected stream %d", f.Header.StreamID)
		}
		switch f.Header.Type {
		case grpcdecoy.FrameHeaders:
			if f.Header.Flags&grpcdecoy.FlagEndStream != 0 {
				return "", "", "", errors.New("ServerReflectionInfo closed stream before client END_STREAM")
			}
			dec, derr := grpcdecoy.DecodeHeaderBlock(f.Payload)
			if derr != nil {
				return "", "", "", derr
			}
			hm := headersToMap(dec)
			if hm[":status"] != "200" || hm["content-type"] != "application/grpc" {
				return "", "", "", fmt.Errorf("ServerReflectionInfo unexpected headers %v", hm)
			}
			gotReflHeaders = true
		case grpcdecoy.FrameData:
			msg, comp, _, derr := grpcdecoy.DecodeGRPCMessage(f.Payload, grpcdecoy.MaxGRPCMessageBytes)
			if derr != nil || comp {
				return "", "", "", fmt.Errorf("ServerReflectionInfo decode message err=%v comp=%t", derr, comp)
			}
			reflRespMsg = msg
		default:
			return "", "", "", fmt.Errorf("ServerReflectionInfo unexpected frame type %d", f.Header.Type)
		}
	}
	if !gotReflHeaders {
		return "", "", "", errors.New("ServerReflectionInfo missing response HEADERS")
	}

	services, perr := parseSimGRPCReflectionServices(reflRespMsg)
	if perr != nil {
		return "", "", "", fmt.Errorf("ServerReflectionInfo parse services: %w", perr)
	}
	protoPkg := strings.ReplaceAll(brandSlug, "-", "_")
	if protoPkg == "" {
		protoPkg = "grpc_mesh"
	}
	vaultSvc := protoPkg + ".secrets.v1.VaultService"
	wantServices := []string{
		protoPkg + ".auth.v1.TokenService",
		vaultSvc,
		protoPkg + ".billing.v1.LedgerService",
		"grpc.health.v1.Health",
	}
	if len(services) != len(wantServices) {
		return "", "", "", fmt.Errorf("ServerReflectionInfo returned %d services (%v), want %d", len(services), services, len(wantServices))
	}
	for _, wantSvc := range wantServices {
		if !slices.Contains(services, wantSvc) {
			return "", "", "", fmt.Errorf("ServerReflectionInfo missing service %q in %v", wantSvc, services)
		}
	}

	// Half-close stream 3 and read trailers.
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 3},
	})); err != nil {
		return "", "", "", fmt.Errorf("write ServerReflectionInfo END_STREAM: %w", err)
	}
	for {
		trFrame, _, ferr := grpcdecoy.ReadFrame(br, grpcdecoy.MaxFramePayloadBytes)
		if ferr != nil {
			return "", "", "", fmt.Errorf("ServerReflectionInfo trailers: %w", ferr)
		}
		if trFrame.Header.Type == grpcdecoy.FrameWindowUpdate {
			continue
		}
		if trFrame.Header.StreamID != 3 || trFrame.Header.Type != grpcdecoy.FrameHeaders || trFrame.Header.Flags&grpcdecoy.FlagEndStream == 0 {
			return "", "", "", fmt.Errorf("ServerReflectionInfo expected trailers HEADERS(END_STREAM), got %+v", trFrame.Header)
		}
		dec, derr := grpcdecoy.DecodeHeaderBlock(trFrame.Payload)
		if derr != nil || headersToMap(dec)["grpc-status"] != "0" {
			return "", "", "", fmt.Errorf("ServerReflectionInfo bad trailers: %v err=%v", dec, derr)
		}
		break
	}

	// 4. Stream 5: /<pkg>.secrets.v1.VaultService/GetSecret -> extract Channel 34 (grpc) HoneyToken.
	vaultPath := "/" + vaultSvc + "/GetSecret"
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header: grpcdecoy.FrameHeader{Type: grpcdecoy.FrameHeaders, Flags: grpcdecoy.FlagEndHeaders, StreamID: 5},
		Payload: grpcdecoy.EncodeHeadersLiteral([]grpcdecoy.HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: authority},
			{Name: ":path", Value: vaultPath},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "te", Value: "trailers"},
			{Name: "user-agent", Value: clientTag},
			{Name: "authorization", Value: "Bearer " + authToken},
		}),
	})); err != nil {
		return "", "", "", fmt.Errorf("write %s HEADERS: %w", vaultPath, err)
	}
	vaultReq := grpcdecoy.AppendString(nil, 1, "runtime-credentials")
	if _, err = conn.Write(grpcdecoy.EncodeFrame(grpcdecoy.Frame{
		Header:  grpcdecoy.FrameHeader{Type: grpcdecoy.FrameData, Flags: grpcdecoy.FlagEndStream, StreamID: 5},
		Payload: grpcdecoy.EncodeGRPCMessage(vaultReq, false),
	})); err != nil {
		return "", "", "", fmt.Errorf("write %s DATA: %w", vaultPath, err)
	}
	vHdrs, vTrl, vMsgs, rerr := readUnary(5)
	if rerr != nil {
		return "", "", "", fmt.Errorf("%s: %w", vaultPath, rerr)
	}
	if vHdrs[":status"] != "200" || vHdrs["content-type"] != "application/grpc" || vTrl["grpc-status"] != "0" || len(vMsgs) != 1 {
		return "", "", "", fmt.Errorf("%s unexpected response: hdrs=%v trailers=%v msgs=%d", vaultPath, vHdrs, vTrl, len(vMsgs))
	}

	wantPrefix := tokenPrefix + "_"
	for _, s := range grpcdecoy.ExtractProtoStrings(vMsgs[0]) {
		if tok := scene.ExtractRawToken(tokenPrefix, s); tok != "" {
			mintedTok = tok
			break
		}
		if tok := extractPrefixedToken(s, wantPrefix); tok != "" {
			mintedTok = tok
			break
		}
	}
	if !strings.HasPrefix(mintedTok, wantPrefix) {
		return "", "", "", fmt.Errorf("%s missing HoneyToken with prefix %q", vaultPath, wantPrefix)
	}

	// 5. Send GOAWAY and wait for peer EOF so LIFO defer guarantees OnProbe (RecordGRPCProbe) completes before returning.
	if _, err = conn.Write(grpcdecoy.EncodeGoAway(5, grpcdecoy.ErrCodeNoError, nil)); err != nil {
		return "", "", "", fmt.Errorf("write GOAWAY: %w", err)
	}
	var eofBuf [1]byte
	for {
		if _, rerr := br.Read(eofBuf[:]); rerr != nil {
			break
		}
	}
	return mintedTok, localIP, clientTag, nil
}

func simMQTTProbeToEngine(p mqttdecoy.Probe) engine.MQTTProbe {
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

func runMQTTDecoyCheck(ctx context.Context, campIdx int, addr, user, pass, brandSlug, tokenPrefix string) (mintedTok, localIP, clientID string, err error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	clientID = fmt.Sprintf("sim-mqtt-c%d", campIdx)
	br := bufio.NewReaderSize(conn, 4096)

	// 1. MQTT 3.1.1 CONNECT (carrying /.env ChannelEnv password) -> CONNACK (0x00 Accepted).
	connPkt := mqttdecoy.EncodeConnect(mqttdecoy.ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		KeepAlive:     30,
		ClientID:      clientID,
		Username:      user,
		Password:      []byte(pass),
	})
	if _, err = conn.Write(connPkt); err != nil {
		return "", "", "", fmt.Errorf("write CONNECT: %w", err)
	}
	connAck, _, rerr := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
	if rerr != nil || connAck.Type != mqttdecoy.PacketConnAck || connAck.Flags != 0 ||
		len(connAck.Payload) != 2 || connAck.Payload[0] != 0 || connAck.Payload[1] != mqttdecoy.ConnAckAccepted {
		return "", "", "", fmt.Errorf("CONNACK failed: pkt=%+v err=%v", connAck, rerr)
	}

	// 2a. SUBSCRIBE '#' (PacketID=1) -> SUBACK (0x00) + 4 Retained PUBLISH (strict §4.7.2: no $SYS/*).
	subHashPkt, err := mqttdecoy.EncodeSubscribe(1, []mqttdecoy.SubscribeFilter{
		{Filter: "#", QoS: 1},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("encode SUBSCRIBE '#': %w", err)
	}
	if _, err = conn.Write(subHashPkt); err != nil {
		return "", "", "", fmt.Errorf("write SUBSCRIBE '#': %w", err)
	}
	subAck1, _, rerr := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
	if rerr != nil || subAck1.Type != mqttdecoy.PacketSubAck || len(subAck1.Payload) != 3 ||
		binary.BigEndian.Uint16(subAck1.Payload[:2]) != 1 || subAck1.Payload[2] != mqttdecoy.SubAckQoS0 {
		return "", "", "", fmt.Errorf("SUBACK '#' failed: pkt=%+v err=%v", subAck1, rerr)
	}

	// 2b. SUBSCRIBE '$SYS/#' (PacketID=2) -> drains the 4 '#' Retained packets first, then SUBACK(pid=2).
	subSysPkt, err := mqttdecoy.EncodeSubscribe(2, []mqttdecoy.SubscribeFilter{
		{Filter: "$SYS/#", QoS: 1},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("encode SUBSCRIBE '$SYS/#': %w", err)
	}
	if _, err = conn.Write(subSysPkt); err != nil {
		return "", "", "", fmt.Errorf("write SUBSCRIBE '$SYS/#': %w", err)
	}

	wantPrefix := tokenPrefix + "_"
	hashRetained := 0
	gotSysSubAck := false
	for i := 0; i < 16; i++ {
		pkt, _, perr := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
		if perr != nil {
			return "", "", "", fmt.Errorf("read '#' retained/SUBACK: %w", perr)
		}
		switch pkt.Type {
		case mqttdecoy.PacketPublish:
			pub, derr := mqttdecoy.DecodePublish(pkt)
			if derr != nil {
				return "", "", "", fmt.Errorf("decode '#' retained PUBLISH: %w", derr)
			}
			if !pub.Retain || pub.QoS != 0 {
				return "", "", "", fmt.Errorf("unexpected '#' PUBLISH (topic=%q qos=%d retain=%t)", pub.Topic, pub.QoS, pub.Retain)
			}
			if strings.HasPrefix(pub.Topic, "$SYS/") {
				return "", "", "", fmt.Errorf("MQTT §4.7.2 violation: '#' matched %q", pub.Topic)
			}
			hashRetained++
			if mintedTok == "" {
				if tok := scene.ExtractRawToken(tokenPrefix, string(pub.Payload)); tok != "" {
					mintedTok = tok
				} else if tok := extractPrefixedToken(string(pub.Payload), wantPrefix); tok != "" {
					mintedTok = tok
				}
			}
		case mqttdecoy.PacketSubAck:
			if len(pkt.Payload) != 3 || binary.BigEndian.Uint16(pkt.Payload[:2]) != 2 || pkt.Payload[2] != mqttdecoy.SubAckQoS0 {
				return "", "", "", fmt.Errorf("SUBACK '$SYS/#' failed: pkt=%+v", pkt)
			}
			gotSysSubAck = true
		default:
			return "", "", "", fmt.Errorf("unexpected packet type=%d waiting for '$SYS/#' SUBACK", pkt.Type)
		}
		if gotSysSubAck {
			break
		}
	}
	if !gotSysSubAck || hashRetained != 4 {
		return "", "", "", fmt.Errorf("SUBSCRIBE '#' expected 4 retained + '$SYS/#' SUBACK, got retained=%d suback=%t", hashRetained, gotSysSubAck)
	}

	// 3. PUBLISH QoS=1 (PacketID=3) -> drains '$SYS/broker/version' Retained packet then PUBACK(pid=3),
	//    verifying explicit $SYS/# matching and zero C2 relay.
	slug := brandSlug
	if slug == "" {
		slug = "iot-mesh"
	}
	pubTopic := "iot/" + slug + "/telemetry/ack"
	pubPkt, err := mqttdecoy.EncodePublish(pubTopic, 1, false, false, 3, []byte(`{"status":"ack","seq":1}`))
	if err != nil {
		return "", "", "", fmt.Errorf("encode PUBLISH QoS=1: %w", err)
	}
	if _, err = conn.Write(pubPkt); err != nil {
		return "", "", "", fmt.Errorf("write PUBLISH QoS=1: %w", err)
	}

	sysRetained := 0
	gotPubAck := false
	for i := 0; i < 8; i++ {
		pkt, _, perr := mqttdecoy.DecodePacket(br, mqttdecoy.MaxPacketBytes)
		if perr != nil {
			return "", "", "", fmt.Errorf("read '$SYS/#' retained/PUBACK: %w", perr)
		}
		switch pkt.Type {
		case mqttdecoy.PacketPublish:
			pub, derr := mqttdecoy.DecodePublish(pkt)
			if derr != nil {
				return "", "", "", fmt.Errorf("decode '$SYS/#' retained PUBLISH: %w", derr)
			}
			if !pub.Retain || pub.QoS != 0 {
				return "", "", "", fmt.Errorf("unexpected '$SYS/#' PUBLISH (topic=%q qos=%d retain=%t)", pub.Topic, pub.QoS, pub.Retain)
			}
			if pub.Topic == pubTopic {
				return "", "", "", fmt.Errorf("MQTT C2 relay violation: client PUBLISH %q echoed back", pub.Topic)
			}
			if pub.Topic != "$SYS/broker/version" {
				return "", "", "", fmt.Errorf("unexpected '$SYS/#' retained topic %q", pub.Topic)
			}
			sysRetained++
		case mqttdecoy.PacketPubAck:
			pid, derr := mqttdecoy.DecodePacketIDOnly(pkt)
			if derr != nil || pid != 3 {
				return "", "", "", fmt.Errorf("PUBACK invalid pid=%d err=%v", pid, derr)
			}
			gotPubAck = true
		default:
			return "", "", "", fmt.Errorf("unexpected packet type=%d waiting for PUBACK", pkt.Type)
		}
		if gotPubAck {
			break
		}
	}
	if !gotPubAck || sysRetained != 1 {
		return "", "", "", fmt.Errorf("expected 1 $SYS retained + PUBACK, got sys_retained=%d puback=%t", sysRetained, gotPubAck)
	}
	if !strings.HasPrefix(mintedTok, wantPrefix) {
		return "", "", "", fmt.Errorf("MQTT retained payload missing ChannelMQTT HoneyToken with prefix %q", wantPrefix)
	}

	// 4. Send DISCONNECT and wait for peer EOF so LIFO defer guarantees OnProbe (RecordMQTTProbe) completes before returning.
	if _, err = conn.Write(mqttdecoy.EncodeDisconnect()); err != nil {
		return "", "", "", fmt.Errorf("write DISCONNECT: %w", err)
	}
	var eofBuf [1]byte
	for {
		if _, rerr := br.Read(eofBuf[:]); rerr != nil {
			break
		}
	}
	return mintedTok, localIP, clientID, nil
}

func simSOCKSProbeToEngine(p socksdecoy.Probe) engine.SOCKSProbe {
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

func runSOCKSDecoyCheck(ctx context.Context, campIdx int, addr, pass, tokenPrefix string) (mintedTok, localIP, clientTag string, err error) {
	clientTag = fmt.Sprintf("sim-socks-c%d", campIdx)
	if len(clientTag) > 255 || len(pass) > 255 {
		return "", "", "", errors.New("SOCKS5 RFC 1929 credentials exceed 255-byte wire bound")
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	br := bufio.NewReaderSize(conn, 4096)

	// 1. RFC 1928 Greeting offering NoAuth (0x00) and UserPass (0x02) -> server selects 0x02.
	greeting := []byte{socksdecoy.VersionSOCKS5, 0x02, socksdecoy.MethodNoAuth, socksdecoy.MethodUserPass}
	if _, err = conn.Write(greeting); err != nil {
		return "", "", "", fmt.Errorf("write SOCKS5 greeting: %w", err)
	}
	var sel [2]byte
	if _, err = io.ReadFull(br, sel[:]); err != nil {
		return "", "", "", fmt.Errorf("read SOCKS5 greeting reply: %w", err)
	}
	if sel[0] != socksdecoy.VersionSOCKS5 || sel[1] != socksdecoy.MethodUserPass {
		return "", "", "", fmt.Errorf("SOCKS5 greeting reply=%x, want 0502", sel[:])
	}

	// 2. RFC 1929 Username/Password Auth (per-campaign clientTag + /.env SOCKS5_PROXY ChannelEnv token).
	authFrame := make([]byte, 0, 3+len(clientTag)+len(pass))
	authFrame = append(authFrame, socksdecoy.AuthUserPassVersion, byte(len(clientTag)))
	authFrame = append(authFrame, clientTag...)
	authFrame = append(authFrame, byte(len(pass)))
	authFrame = append(authFrame, pass...)
	if _, err = conn.Write(authFrame); err != nil {
		return "", "", "", fmt.Errorf("write RFC 1929 auth: %w", err)
	}
	var authRep [2]byte
	if _, err = io.ReadFull(br, authRep[:]); err != nil {
		return "", "", "", fmt.Errorf("read RFC 1929 auth reply: %w", err)
	}
	if authRep[0] != socksdecoy.AuthUserPassVersion || authRep[1] != socksdecoy.AuthStatusOK {
		return "", "", "", fmt.Errorf("RFC 1929 auth reply=%x, want 0100", authRep[:])
	}

	// 3. RFC 1928 CONNECT 169.254.169.254:80 (cloud IMDS lateral pivot) -> REP=0x00 Succeeded.
	connectReq := []byte{
		socksdecoy.VersionSOCKS5,
		socksdecoy.CmdConnect,
		0x00,
		socksdecoy.AtypIPv4,
		169, 254, 169, 254,
		0x00, 80,
	}
	if _, err = conn.Write(connectReq); err != nil {
		return "", "", "", fmt.Errorf("write CONNECT 169.254.169.254:80: %w", err)
	}
	var connRep [10]byte
	if _, err = io.ReadFull(br, connRep[:]); err != nil {
		return "", "", "", fmt.Errorf("read CONNECT reply: %w", err)
	}
	if connRep[0] != socksdecoy.VersionSOCKS5 ||
		connRep[1] != socksdecoy.RepSucceeded ||
		connRep[2] != 0x00 ||
		connRep[3] != socksdecoy.AtypIPv4 {
		return "", "", "", fmt.Errorf("CONNECT reply=%x, want 05000001...", connRep[:4])
	}

	// 4. In-tunnel HTTP GET /latest/meta-data/iam/security-credentials/ -> extract ChannelSOCKS (37) token.
	imdsReq := fmt.Sprintf("GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\n"+
		"Host: 169.254.169.254\r\n"+
		"User-Agent: %s/1.0\r\n"+
		"Connection: close\r\n\r\n", clientTag)
	if _, err = io.WriteString(conn, imdsReq); err != nil {
		return "", "", "", fmt.Errorf("write in-tunnel IMDS request: %w", err)
	}

	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", "", "", fmt.Errorf("read in-tunnel IMDS HTTP response: %w", err)
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if rerr != nil {
		return "", "", "", fmt.Errorf("read in-tunnel IMDS body: %w", rerr)
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", "", fmt.Errorf("in-tunnel IMDS HTTP status=%d, want 200", resp.StatusCode)
	}

	var imdsDoc struct {
		Code            string `json:"Code"`
		AccessKeyId     string `json:"AccessKeyId"`
		SecretAccessKey string `json:"SecretAccessKey"`
		Token           string `json:"Token"`
	}
	if err = json.Unmarshal(body, &imdsDoc); err != nil {
		return "", "", "", fmt.Errorf("decode in-tunnel IMDS JSON: %w", err)
	}
	wantPrefix := tokenPrefix + "_"
	if imdsDoc.Code != "Success" || imdsDoc.AccessKeyId == "" ||
		!strings.HasPrefix(imdsDoc.SecretAccessKey, wantPrefix) ||
		strings.Count(imdsDoc.Token, ".") != 2 {
		return "", "", "", fmt.Errorf("in-tunnel IMDS JSON invalid: code=%q key=%t secretPrefix=%t jwtDots=%d",
			imdsDoc.Code, imdsDoc.AccessKeyId != "", strings.HasPrefix(imdsDoc.SecretAccessKey, wantPrefix), strings.Count(imdsDoc.Token, "."))
	}

	// 5. Wait for peer EOF so LIFO defer guarantees OnProbe (store.RecordSOCKSProbe) completes before returning.
	var eofBuf [1]byte
	for {
		if _, rerr := br.Read(eofBuf[:]); rerr != nil {
			break
		}
	}
	return imdsDoc.SecretAccessKey, localIP, clientTag, nil
}

func simMongoProbeToEngine(p mongodecoy.Probe) engine.MongoProbe {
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

func simMongoBSONElem(doc mongodecoy.BSONDoc, key string) (mongodecoy.BSONElem, bool) {
	for _, e := range doc {
		if e.Key == key {
			return e, true
		}
	}
	return mongodecoy.BSONElem{}, false
}

func simMongoBSONString(doc mongodecoy.BSONDoc, key string) string {
	if e, ok := simMongoBSONElem(doc, key); ok && e.Type == mongodecoy.BSONTypeString {
		return e.Str
	}
	return ""
}

func simMongoBSONOK(doc mongodecoy.BSONDoc) bool {
	e, ok := simMongoBSONElem(doc, "ok")
	if !ok {
		return false
	}
	switch e.Type {
	case mongodecoy.BSONTypeDouble:
		return e.Float64 == 1.0
	case mongodecoy.BSONTypeInt32:
		return e.Int32 == 1
	case mongodecoy.BSONTypeInt64:
		return e.Int64 == 1
	default:
		return false
	}
}

func runMongoDecoyCheck(ctx context.Context, campIdx int, addr, pass, db, tokenPrefix string) (mintedTok, localIP, clientTag string, err error) {
	clientTag = fmt.Sprintf("sim-mongo-c%d", campIdx)

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	br := bufio.NewReaderSize(conn, 8192)

	sendOpMsg := func(reqID int32, doc mongodecoy.BSONDoc) (mongodecoy.BSONDoc, error) {
		wireBytes, encErr := mongodecoy.EncodeOpMsg(reqID, 0, doc)
		if encErr != nil {
			return nil, encErr
		}
		if _, werr := conn.Write(wireBytes); werr != nil {
			return nil, werr
		}
		reply, _, rerr := mongodecoy.ReadMessage(br)
		if rerr != nil {
			return nil, rerr
		}
		if reply.OpCode != mongodecoy.OpMsg || reply.ResponseTo != reqID {
			return nil, fmt.Errorf("unexpected OP_MSG reply opcode=%d respTo=%d (want %d/%d)",
				reply.OpCode, reply.ResponseTo, mongodecoy.OpMsg, reqID)
		}
		return reply.Body, nil
	}

	// 1. OP_MSG hello handshake with per-campaign clientTag metadata.
	helloResp, err := sendOpMsg(1, mongodecoy.BSONDoc{
		{Key: "hello", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "client", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
			{Key: "application", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "name", Type: mongodecoy.BSONTypeString, Str: clientTag},
			}},
			{Key: "driver", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{
				{Key: "name", Type: mongodecoy.BSONTypeString, Str: "ouroboros-sim"},
			}},
		}},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("MongoDB hello failed: %w", err)
	}
	primaryElem, hasPrimary := simMongoBSONElem(helloResp, "isWritablePrimary")
	if !simMongoBSONOK(helloResp) || !hasPrimary || primaryElem.Type != mongodecoy.BSONTypeBool || !primaryElem.Bool {
		return "", "", "", fmt.Errorf("MongoDB hello unexpected reply: ok=%t primary=%t", simMongoBSONOK(helloResp), hasPrimary && primaryElem.Bool)
	}

	// 2. OP_MSG saslStart (RFC 4616 PLAIN carrying per-campaign clientTag + /.env MONGODB_URI ChannelEnv token).
	saslPayload := make([]byte, 0, 2+len(clientTag)+len(pass))
	saslPayload = append(saslPayload, 0x00)
	saslPayload = append(saslPayload, clientTag...)
	saslPayload = append(saslPayload, 0x00)
	saslPayload = append(saslPayload, pass...)
	defer clear(saslPayload)

	saslResp, err := sendOpMsg(2, mongodecoy.BSONDoc{
		{Key: "saslStart", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: mongodecoy.BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: mongodecoy.BSONTypeBinary, BinSubtype: mongodecoy.BSONBinaryGeneric, Binary: saslPayload},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("MongoDB saslStart failed: %w", err)
	}
	doneElem, hasDone := simMongoBSONElem(saslResp, "done")
	if !simMongoBSONOK(saslResp) || !hasDone || doneElem.Type != mongodecoy.BSONTypeBool || !doneElem.Bool {
		return "", "", "", fmt.Errorf("MongoDB saslStart unexpected reply: ok=%t done=%t", simMongoBSONOK(saslResp), hasDone && doneElem.Bool)
	}

	// 3. OP_MSG listDatabases enumeration.
	listResp, err := sendOpMsg(3, mongodecoy.BSONDoc{
		{Key: "listDatabases", Type: mongodecoy.BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: "admin"},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("MongoDB listDatabases failed: %w", err)
	}
	dbsElem, hasDBs := simMongoBSONElem(listResp, "databases")
	if !simMongoBSONOK(listResp) || !hasDBs || dbsElem.Type != mongodecoy.BSONTypeArray || len(dbsElem.Arr) == 0 {
		return "", "", "", errors.New("MongoDB listDatabases returned empty databases array")
	}
	sawTargetDB := false
	for _, entry := range dbsElem.Arr {
		if entry.Type == mongodecoy.BSONTypeDocument && simMongoBSONString(entry.Doc, "name") == db {
			sawTargetDB = true
			break
		}
	}
	if !sawTargetDB {
		return "", "", "", fmt.Errorf("MongoDB listDatabases missing world database %q", db)
	}

	// 4. OP_MSG find on service_tokens -> extract ChannelMongo (38) api_key, service_token, jwt_token.
	findResp, err := sendOpMsg(4, mongodecoy.BSONDoc{
		{Key: "find", Type: mongodecoy.BSONTypeString, Str: "service_tokens"},
		{Key: "filter", Type: mongodecoy.BSONTypeDocument, Doc: mongodecoy.BSONDoc{}},
		{Key: "limit", Type: mongodecoy.BSONTypeInt32, Int32: 5},
		{Key: "$db", Type: mongodecoy.BSONTypeString, Str: db},
	})
	if err != nil {
		return "", "", "", fmt.Errorf("MongoDB find failed: %w", err)
	}
	cursorElem, hasCursor := simMongoBSONElem(findResp, "cursor")
	if !simMongoBSONOK(findResp) || !hasCursor || cursorElem.Type != mongodecoy.BSONTypeDocument {
		return "", "", "", errors.New("MongoDB find missing cursor document")
	}
	batchElem, hasBatch := simMongoBSONElem(cursorElem.Doc, "firstBatch")
	if !hasBatch || batchElem.Type != mongodecoy.BSONTypeArray || len(batchElem.Arr) == 0 {
		return "", "", "", errors.New("MongoDB find returned empty firstBatch")
	}
	wantPrefix := tokenPrefix + "_"
	var apiKey, serviceToken, jwtToken string
	for _, item := range batchElem.Arr {
		if item.Type != mongodecoy.BSONTypeDocument {
			continue
		}
		if v := simMongoBSONString(item.Doc, "api_key"); v != "" {
			apiKey = v
		}
		if v := simMongoBSONString(item.Doc, "service_token"); v != "" {
			serviceToken = v
		}
		if v := simMongoBSONString(item.Doc, "jwt_token"); v != "" {
			jwtToken = v
		}
	}
	if !strings.HasPrefix(apiKey, "ak_"+wantPrefix) ||
		!strings.HasPrefix(serviceToken, wantPrefix) ||
		strings.Count(jwtToken, ".") != 2 {
		return "", "", "", fmt.Errorf("MongoDB find missing ChannelMongo credentials: apiKeyPrefix=%t svcTokPrefix=%t jwt=%t",
			strings.HasPrefix(apiKey, "ak_"+wantPrefix),
			strings.HasPrefix(serviceToken, wantPrefix),
			strings.Count(jwtToken, ".") == 2)
	}

	// 5. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordMongoProbe) has committed synchronously before returning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eofBuf [1]byte
	for {
		if _, rerr := br.Read(eofBuf[:]); rerr != nil {
			break
		}
	}
	return serviceToken, localIP, clientTag, nil
}

func simKafkaProbeToEngine(p kafkadecoy.Probe) engine.KafkaProbe {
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

type simKafkaRespReader struct {
	buf []byte
	pos int
}

func (r *simKafkaRespReader) remaining() int {
	return len(r.buf) - r.pos
}

func (r *simKafkaRespReader) readInt8() (int8, error) {
	if r.remaining() < 1 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int8(r.buf[r.pos])
	r.pos++
	return v, nil
}

func (r *simKafkaRespReader) readInt16() (int16, error) {
	if r.remaining() < 2 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int16(binary.BigEndian.Uint16(r.buf[r.pos : r.pos+2]))
	r.pos += 2
	return v, nil
}

func (r *simKafkaRespReader) readInt32() (int32, error) {
	if r.remaining() < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int32(binary.BigEndian.Uint32(r.buf[r.pos : r.pos+4]))
	r.pos += 4
	return v, nil
}

func (r *simKafkaRespReader) readInt64() (int64, error) {
	if r.remaining() < 8 {
		return 0, io.ErrUnexpectedEOF
	}
	v := int64(binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *simKafkaRespReader) readUvarint32() (uint32, error) {
	if r.remaining() == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	v, n := binary.Uvarint(r.buf[r.pos:])
	if n <= 0 || n > 5 || v > 0xFFFFFFFF {
		return 0, errors.New("invalid kafka uvarint")
	}
	r.pos += n
	return uint32(v), nil
}

func (r *simKafkaRespReader) readString() (string, error) {
	n, err := r.readInt16()
	if err != nil || n < 0 || int(n) > r.remaining() {
		return "", io.ErrUnexpectedEOF
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *simKafkaRespReader) readNullableString() (string, error) {
	n, err := r.readInt16()
	if err != nil || n < -1 || int(n) > r.remaining() {
		return "", io.ErrUnexpectedEOF
	}
	if n <= 0 {
		return "", nil
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *simKafkaRespReader) readBytes() ([]byte, error) {
	n, err := r.readInt32()
	if err != nil || n < 0 || int(n) > r.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

func (r *simKafkaRespReader) readCompactBytes() ([]byte, error) {
	rawLen, err := r.readUvarint32()
	if err != nil || rawLen == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(rawLen - 1)
	if n < 0 || n > r.remaining() {
		return nil, io.ErrUnexpectedEOF
	}
	out := r.buf[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func appendSimKafkaInt16(dst []byte, v int16) []byte {
	return binary.BigEndian.AppendUint16(dst, uint16(v))
}

func appendSimKafkaInt32(dst []byte, v int32) []byte {
	return binary.BigEndian.AppendUint32(dst, uint32(v))
}

func appendSimKafkaInt64(dst []byte, v int64) []byte {
	return binary.BigEndian.AppendUint64(dst, uint64(v))
}

func appendSimKafkaString(dst []byte, s string) []byte {
	dst = appendSimKafkaInt16(dst, int16(len(s)))
	return append(dst, s...)
}

func appendSimKafkaCompactString(dst []byte, s string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(s)+1))
	return append(dst, s...)
}

func runKafkaDecoyCheck(ctx context.Context, campIdx int, addr, brokersEnv, pass, brandSlug, tokenPrefix string) (mintedTok, localIP, clientTag string, err error) {
	clientTag = fmt.Sprintf("sim-kafka-c%d", campIdx)

	firstBroker := strings.TrimSpace(strings.Split(brokersEnv, ",")[0])
	wantBrokerHost, wantBrokerPortStr, err := net.SplitHostPort(firstBroker)
	if err != nil || wantBrokerHost == "" {
		return "", "", "", fmt.Errorf("invalid KAFKA_BROKERS %q: %w", brokersEnv, err)
	}
	wantBrokerPort, perr := strconv.Atoi(wantBrokerPortStr)
	if perr != nil || wantBrokerPort <= 0 {
		return "", "", "", fmt.Errorf("invalid KAFKA_BROKERS port %q", wantBrokerPortStr)
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	br := bufio.NewReaderSize(conn, 8192)

	sendKafkaReq := func(apiKey, apiVersion int16, corrID int32, flexible bool, body []byte) ([]byte, error) {
		frame := kafkadecoy.EncodeRequest(apiKey, apiVersion, corrID, clientTag, flexible, body)
		defer clear(frame)
		if _, werr := conn.Write(frame); werr != nil {
			return nil, werr
		}
		var lenBuf [4]byte
		if _, rerr := io.ReadFull(br, lenBuf[:]); rerr != nil {
			return nil, rerr
		}
		respLen := int(binary.BigEndian.Uint32(lenBuf[:]))
		if respLen < 4 || respLen > kafkadecoy.MaxFrameLen {
			return nil, fmt.Errorf("kafka response length %d out of bounds", respLen)
		}
		resp := make([]byte, respLen)
		if _, rerr := io.ReadFull(br, resp); rerr != nil {
			return nil, rerr
		}
		gotCorr := int32(binary.BigEndian.Uint32(resp[0:4]))
		if gotCorr != corrID {
			return nil, fmt.Errorf("kafka response correlation_id=%d, want %d", gotCorr, corrID)
		}
		return resp[4:], nil
	}

	// 1. ApiVersions (18) v3 (KIP-511: flexible ReqHeader v2, Response Header v0 without tag_buffer).
	var avBody []byte
	avBody = appendSimKafkaCompactString(avBody, "ouroboros-sim")
	avBody = appendSimKafkaCompactString(avBody, version)
	avBody = append(avBody, 0x00) // tag_buffer
	avResp, err := sendKafkaReq(kafkadecoy.APIKeyApiVersions, 3, 1, true, avBody)
	if err != nil {
		return "", "", "", fmt.Errorf("Kafka ApiVersions v3 failed: %w", err)
	}
	avr := simKafkaRespReader{buf: avResp}
	avErr, err := avr.readInt16()
	if err != nil || avErr != kafkadecoy.ErrNone {
		return "", "", "", fmt.Errorf("Kafka ApiVersions v3 error_code=%d err=%v", avErr, err)
	}
	apiLenPlus1, err := avr.readUvarint32()
	if err != nil || apiLenPlus1 < 10 {
		return "", "", "", fmt.Errorf("Kafka ApiVersions v3 compact api_keys len+1=%d err=%v", apiLenPlus1, err)
	}
	seenAPIs := make(map[int16]bool, int(apiLenPlus1-1))
	for i := uint32(0); i < apiLenPlus1-1; i++ {
		ak, err1 := avr.readInt16()
		_, err2 := avr.readInt16()
		_, err3 := avr.readInt16()
		tag, err4 := avr.readInt8()
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || tag != 0 {
			return "", "", "", fmt.Errorf("Kafka ApiVersions v3 entry %d malformed", i)
		}
		seenAPIs[ak] = true
	}
	throttleMS, err1 := avr.readInt32()
	tailTag, err2 := avr.readInt8()
	if err1 != nil || err2 != nil || throttleMS < 0 || tailTag != 0 || avr.remaining() != 0 {
		return "", "", "", fmt.Errorf("Kafka ApiVersions v3 tail mismatch: throttle=%d tag=%d rem=%d", throttleMS, tailTag, avr.remaining())
	}
	for _, reqAPI := range []int16{
		kafkadecoy.APIKeyApiVersions,
		kafkadecoy.APIKeySaslHandshake,
		kafkadecoy.APIKeySaslAuthenticate,
		kafkadecoy.APIKeyMetadata,
		kafkadecoy.APIKeyFetch,
	} {
		if !seenAPIs[reqAPI] {
			return "", "", "", fmt.Errorf("Kafka ApiVersions v3 missing advertised API key %d", reqAPI)
		}
	}

	// 2. SaslHandshake (17) v1 selecting PLAIN mechanism.
	shResp, err := sendKafkaReq(kafkadecoy.APIKeySaslHandshake, 1, 2, false, appendSimKafkaString(nil, "PLAIN"))
	if err != nil {
		return "", "", "", fmt.Errorf("Kafka SaslHandshake PLAIN failed: %w", err)
	}
	shr := simKafkaRespReader{buf: shResp}
	shErr, err := shr.readInt16()
	if err != nil || shErr != kafkadecoy.ErrNone {
		return "", "", "", fmt.Errorf("Kafka SaslHandshake error_code=%d err=%v", shErr, err)
	}
	mechCount, err := shr.readInt32()
	if err != nil || mechCount <= 0 {
		return "", "", "", fmt.Errorf("Kafka SaslHandshake mechanisms count=%d err=%v", mechCount, err)
	}
	sawPlain := false
	for i := int32(0); i < mechCount; i++ {
		m, merr := shr.readString()
		if merr != nil {
			return "", "", "", fmt.Errorf("Kafka SaslHandshake read mechanism[%d]: %w", i, merr)
		}
		if m == "PLAIN" {
			sawPlain = true
		}
	}
	if !sawPlain || shr.remaining() != 0 {
		return "", "", "", fmt.Errorf("Kafka SaslHandshake missing PLAIN or trailing bytes=%d", shr.remaining())
	}

	// 3. SaslAuthenticate (36) v2 (flexible ReqHeader v2 / RespHeader v1) carrying
	//    per-campaign clientTag + /.env KAFKA_SASL_PASSWORD ChannelEnv token, cleared immediately.
	plainPayload := make([]byte, 0, 2+len(clientTag)+len(pass))
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, clientTag...)
	plainPayload = append(plainPayload, 0x00)
	plainPayload = append(plainPayload, pass...)
	defer clear(plainPayload)

	saBody := make([]byte, 0, len(plainPayload)+8)
	saBody = binary.AppendUvarint(saBody, uint64(len(plainPayload)+1))
	saBody = append(saBody, plainPayload...)
	saBody = append(saBody, 0x00) // tag_buffer
	defer clear(saBody)

	saResp, err := sendKafkaReq(kafkadecoy.APIKeySaslAuthenticate, 2, 3, true, saBody)
	if err != nil {
		return "", "", "", fmt.Errorf("Kafka SaslAuthenticate v2 failed: %w", err)
	}
	sar := simKafkaRespReader{buf: saResp}
	hdrTag, err := sar.readInt8()
	if err != nil || hdrTag != 0 {
		return "", "", "", fmt.Errorf("Kafka SaslAuthenticate v2 resp header tag=%d err=%v", hdrTag, err)
	}
	saErr, err := sar.readInt16()
	if err != nil || saErr != kafkadecoy.ErrNone {
		return "", "", "", fmt.Errorf("Kafka SaslAuthenticate v2 error_code=%d err=%v", saErr, err)
	}
	errMsgTag, err := sar.readUvarint32()
	if err != nil || errMsgTag != 0 {
		return "", "", "", fmt.Errorf("Kafka SaslAuthenticate v2 unexpected error_message=%d err=%v", errMsgTag, err)
	}
	respAuth, err := sar.readCompactBytes()
	if err != nil || len(respAuth) != 0 {
		return "", "", "", fmt.Errorf("Kafka SaslAuthenticate v2 unexpected auth_bytes len=%d err=%v", len(respAuth), err)
	}
	lifetimeMS, err := sar.readInt64()
	saTailTag, err2 := sar.readInt8()
	if err != nil || err2 != nil || lifetimeMS <= 0 || saTailTag != 0 || sar.remaining() != 0 {
		return "", "", "", fmt.Errorf("Kafka SaslAuthenticate v2 tail mismatch: life=%d tag=%d rem=%d", lifetimeMS, saTailTag, sar.remaining())
	}

	// 4. Metadata (3) v8 (all topics = -1) verifying world broker host:port and canonical topics.
	var mdBody []byte
	mdBody = appendSimKafkaInt32(mdBody, -1) // null topics => all canonical topics
	mdBody = append(mdBody, 0, 0, 0)         // allow_auto_topic_creation, include_cluster_auth, include_topic_auth
	mdResp, err := sendKafkaReq(kafkadecoy.APIKeyMetadata, 8, 4, false, mdBody)
	if err != nil {
		return "", "", "", fmt.Errorf("Kafka Metadata v8 failed: %w", err)
	}
	mdr := simKafkaRespReader{buf: mdResp}
	if _, err := mdr.readInt32(); err != nil { // throttle_time_ms
		return "", "", "", fmt.Errorf("Kafka Metadata v8 throttle: %w", err)
	}
	brokerCount, err := mdr.readInt32()
	if err != nil || brokerCount < 1 {
		return "", "", "", fmt.Errorf("Kafka Metadata v8 brokers=%d err=%v", brokerCount, err)
	}
	sawBroker := false
	for i := int32(0); i < brokerCount; i++ {
		_, err1 := mdr.readInt32() // node_id
		bHost, err2 := mdr.readString()
		bPort, err3 := mdr.readInt32()
		_, err4 := mdr.readNullableString() // rack
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return "", "", "", fmt.Errorf("Kafka Metadata v8 broker[%d] malformed", i)
		}
		if bHost == wantBrokerHost && int(bPort) == wantBrokerPort {
			sawBroker = true
		}
	}
	if !sawBroker {
		return "", "", "", fmt.Errorf("Kafka Metadata v8 missing expected broker %s:%d", wantBrokerHost, wantBrokerPort)
	}
	if _, err := mdr.readNullableString(); err != nil { // cluster_id
		return "", "", "", fmt.Errorf("Kafka Metadata v8 cluster_id: %w", err)
	}
	if _, err := mdr.readInt32(); err != nil { // controller_id
		return "", "", "", fmt.Errorf("Kafka Metadata v8 controller_id: %w", err)
	}
	topicCount, err := mdr.readInt32()
	if err != nil || topicCount < 1 {
		return "", "", "", fmt.Errorf("Kafka Metadata v8 topic count=%d err=%v", topicCount, err)
	}
	slug := brandSlug
	if slug == "" {
		slug = "eventbus"
	}
	targetTopic := slug + ".auth.sessions"
	sawTargetTopic := false
	for i := int32(0); i < topicCount; i++ {
		tErr, err1 := mdr.readInt16()
		tName, err2 := mdr.readString()
		_, err3 := mdr.readInt8() // is_internal
		pCount, err4 := mdr.readInt32()
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || tErr != kafkadecoy.ErrNone || pCount < 0 {
			return "", "", "", fmt.Errorf("Kafka Metadata v8 topic[%d] malformed", i)
		}
		if tName == targetTopic {
			sawTargetTopic = true
		}
		for j := int32(0); j < pCount; j++ {
			if _, err := mdr.readInt16(); err != nil { // error_code
				return "", "", "", err
			}
			if _, err := mdr.readInt32(); err != nil { // partition_index
				return "", "", "", err
			}
			if _, err := mdr.readInt32(); err != nil { // leader_id
				return "", "", "", err
			}
			if _, err := mdr.readInt32(); err != nil { // leader_epoch (v7+)
				return "", "", "", err
			}
			for k := 0; k < 3; k++ { // replica_nodes, isr_nodes, offline_replicas (v5+)
				cnt, cerr := mdr.readInt32()
				if cerr != nil || cnt < 0 {
					return "", "", "", fmt.Errorf("Kafka Metadata v8 partition array count=%d err=%v", cnt, cerr)
				}
				for n := int32(0); n < cnt; n++ {
					if _, err := mdr.readInt32(); err != nil {
						return "", "", "", err
					}
				}
			}
		}
		if _, err := mdr.readInt32(); err != nil { // topic_authorized_operations (v8)
			return "", "", "", err
		}
	}
	if _, err := mdr.readInt32(); err != nil || mdr.remaining() != 0 { // cluster_authorized_operations (v8)
		return "", "", "", fmt.Errorf("Kafka Metadata v8 tail mismatch: err=%v rem=%d", err, mdr.remaining())
	}
	if !sawTargetTopic {
		return "", "", "", fmt.Errorf("Kafka Metadata v8 missing canonical topic %q", targetTopic)
	}

	// 5. Fetch (1) v11 on canonical auth.sessions topic -> decode CRC32-C RecordBatch v2
	//    and extract ChannelKafka (39) api_key, service_token, and jwt_token.
	var fetchBody []byte
	fetchBody = appendSimKafkaInt32(fetchBody, -1)    // replica_id
	fetchBody = appendSimKafkaInt32(fetchBody, 100)   // max_wait_ms
	fetchBody = appendSimKafkaInt32(fetchBody, 1)     // min_bytes
	fetchBody = appendSimKafkaInt32(fetchBody, 65536) // max_bytes (v3+)
	fetchBody = append(fetchBody, 0)                  // isolation_level (v4+)
	fetchBody = appendSimKafkaInt32(fetchBody, 0)     // session_id (v7+)
	fetchBody = appendSimKafkaInt32(fetchBody, -1)    // session_epoch (v7+)
	fetchBody = appendSimKafkaInt32(fetchBody, 1)     // topics count
	fetchBody = appendSimKafkaString(fetchBody, targetTopic)
	fetchBody = appendSimKafkaInt32(fetchBody, 1)     // partitions count
	fetchBody = appendSimKafkaInt32(fetchBody, 0)     // partition_index
	fetchBody = appendSimKafkaInt32(fetchBody, -1)    // current_leader_epoch (v9+)
	fetchBody = appendSimKafkaInt64(fetchBody, 0)     // fetch_offset
	fetchBody = appendSimKafkaInt64(fetchBody, 0)     // log_start_offset (v5+)
	fetchBody = appendSimKafkaInt32(fetchBody, 65536) // partition_max_bytes
	fetchBody = appendSimKafkaInt32(fetchBody, 0)     // forgotten_topics_data (v7+)
	fetchBody = appendSimKafkaString(fetchBody, "")   // rack_id (v11+)

	fetchResp, err := sendKafkaReq(kafkadecoy.APIKeyFetch, 11, 5, false, fetchBody)
	if err != nil {
		return "", "", "", fmt.Errorf("Kafka Fetch v11 failed: %w", err)
	}
	fr := simKafkaRespReader{buf: fetchResp}
	_, err1 = fr.readInt32() // throttle_time_ms
	fTopErr, err2 := fr.readInt16()
	_, err3 := fr.readInt32() // session_id
	fTopicCnt, err4 := fr.readInt32()
	fTopic, err5 := fr.readString()
	fPartCnt, err6 := fr.readInt32()
	fPartIdx, err7 := fr.readInt32()
	fPartErr, err8 := fr.readInt16()
	fHWM, err9 := fr.readInt64()
	_, err10 := fr.readInt64() // last_stable_offset
	fLogStart, err11 := fr.readInt64()
	fAborted, err12 := fr.readInt32()
	_, err13 := fr.readInt32() // preferred_read_replica
	batchBytes, err14 := fr.readBytes()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil ||
		err7 != nil || err8 != nil || err9 != nil || err10 != nil || err11 != nil || err12 != nil ||
		err13 != nil || err14 != nil || fTopErr != kafkadecoy.ErrNone || fTopicCnt != 1 ||
		fTopic != targetTopic || fPartCnt != 1 || fPartIdx != 0 || fPartErr != kafkadecoy.ErrNone ||
		fHWM != 128 || fLogStart != 0 || fAborted != 0 || fr.remaining() != 0 {
		return "", "", "", fmt.Errorf("Kafka Fetch v11 envelope mismatch: topic=%q hwm=%d logStart=%d rem=%d",
			fTopic, fHWM, fLogStart, fr.remaining())
	}

	batch, err := kafkadecoy.DecodeRecordBatchV2(batchBytes)
	if err != nil {
		return "", "", "", fmt.Errorf("Kafka Fetch v11 DecodeRecordBatchV2 failed: %w", err)
	}
	if batch.Magic != 2 || len(batch.Records) < 2 {
		return "", "", "", fmt.Errorf("Kafka Fetch v11 unexpected RecordBatch v2 magic=%d records=%d", batch.Magic, len(batch.Records))
	}

	wantPrefix := tokenPrefix + "_"
	var apiKey, serviceToken, jwtToken string
	for _, rec := range batch.Records {
		doc, derr := decodeJSONMap(rec.Value)
		if derr != nil {
			continue
		}
		if v := jsonString(doc, "api_key"); v != "" {
			apiKey = v
		}
		if v := jsonString(doc, "service_token"); v != "" {
			serviceToken = v
		}
		if v := jsonString(doc, "jwt_token"); v != "" {
			jwtToken = v
		}
	}
	if !strings.HasPrefix(apiKey, "ak_"+wantPrefix) ||
		!strings.HasPrefix(serviceToken, wantPrefix) ||
		strings.Count(jwtToken, ".") != 2 {
		return "", "", "", fmt.Errorf("Kafka Fetch v11 missing ChannelKafka credentials: apiKeyPrefix=%t svcTokPrefix=%t jwt=%t",
			strings.HasPrefix(apiKey, "ak_"+wantPrefix),
			strings.HasPrefix(serviceToken, wantPrefix),
			strings.Count(jwtToken, ".") == 2)
	}

	// 6. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordKafkaProbe) has committed synchronously before returning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eofBuf [1]byte
	for {
		if _, rerr := br.Read(eofBuf[:]); rerr != nil {
			break
		}
	}
	return serviceToken, localIP, clientTag, nil
}

func simNATSProbeToEngine(p natsdecoy.Probe) engine.NATSProbe {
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

func readSimNATSLine(br *bufio.Reader) (string, error) {
	buf := make([]byte, 0, 256)
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if len(buf)+1 > natsdecoy.MaxLineBytes {
			return "", errors.New("NATS line exceeds MaxLineBytes")
		}
		if b == '\n' {
			if len(buf) == 0 || buf[len(buf)-1] != '\r' {
				return "", errors.New("NATS line missing CRLF")
			}
			return string(buf[:len(buf)-1]), nil
		}
		buf = append(buf, b)
	}
}

func runNATSDecoyCheck(ctx context.Context, campIdx int, addr, envHostPort, pass, brandSlug, tokenPrefix string) (mintedTok, localIP, clientTag string, err error) {
	clientTag = fmt.Sprintf("sim-nats-c%d", campIdx)

	wantHost, wantPortStr, err := net.SplitHostPort(strings.TrimSpace(envHostPort))
	if err != nil || wantHost == "" {
		return "", "", "", fmt.Errorf("invalid NATS_URL host:port %q: %w", envHostPort, err)
	}
	wantPort, perr := strconv.Atoi(wantPortStr)
	if perr != nil || wantPort != natsdecoy.DefaultListenPort {
		return "", "", "", fmt.Errorf("invalid NATS_URL port %q, want %d", wantPortStr, natsdecoy.DefaultListenPort)
	}

	slug := brandSlug
	if slug == "" {
		slug = "msgbus"
	}
	jsSlug := strings.ReplaceAll(slug, "-", "_")

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	br := bufio.NewReaderSize(conn, 8192)

	// 1. Read server INFO banner and validate NATS/JetStream metadata.
	infoLine, err := readSimNATSLine(br)
	if err != nil || !strings.HasPrefix(infoLine, "INFO ") {
		return "", "", "", fmt.Errorf("NATS INFO banner invalid: line=%q err=%v", infoLine, err)
	}
	var infoDoc struct {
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
	if err := json.Unmarshal([]byte(strings.TrimPrefix(infoLine, "INFO ")), &infoDoc); err != nil {
		return "", "", "", fmt.Errorf("NATS INFO JSON decode failed: %w", err)
	}
	if !strings.HasPrefix(infoDoc.ServerID, "N") || len(infoDoc.ServerID) != 33 ||
		infoDoc.ServerName != slug+"-nats-01" ||
		infoDoc.Version != "2.10.22" ||
		infoDoc.Proto != 1 ||
		infoDoc.Host != wantHost ||
		infoDoc.Port != wantPort ||
		!infoDoc.Headers || !infoDoc.JetStream || !infoDoc.AuthRequired ||
		infoDoc.MaxPayload != natsdecoy.MaxPayloadBytes ||
		infoDoc.ClientID == 0 {
		return "", "", "", fmt.Errorf("NATS INFO metadata mismatch: %+v", infoDoc)
	}

	// 2. Send CONNECT carrying per-campaign clientTag (Username & Name) and /.env NATS_URL token, clearing credential buffers immediately.
	connectJSON, err := json.Marshal(struct {
		Verbose  bool   `json:"verbose"`
		Pedantic bool   `json:"pedantic"`
		Lang     string `json:"lang"`
		Version  string `json:"version"`
		Name     string `json:"name"`
		User     string `json:"user"`
		Pass     string `json:"pass"`
	}{
		Verbose:  true,
		Pedantic: false,
		Lang:     "go",
		Version:  version,
		Name:     clientTag,
		User:     clientTag,
		Pass:     pass,
	})
	if err != nil {
		return "", "", "", fmt.Errorf("marshal NATS CONNECT: %w", err)
	}
	defer clear(connectJSON)

	connectLine := make([]byte, 0, len("CONNECT ")+len(connectJSON)+2)
	connectLine = append(connectLine, "CONNECT "...)
	connectLine = append(connectLine, connectJSON...)
	connectLine = append(connectLine, '\r', '\n')
	defer clear(connectLine)

	if _, err := conn.Write(connectLine); err != nil {
		return "", "", "", fmt.Errorf("write NATS CONNECT: %w", err)
	}
	clear(connectLine)
	clear(connectJSON)

	if okLine, err := readSimNATSLine(br); err != nil || okLine != "+OK" {
		return "", "", "", fmt.Errorf("NATS CONNECT expected +OK, got %q err=%v", okLine, err)
	}

	// 3. PING / PONG keepalive verification.
	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write NATS PING: %w", err)
	}
	if pongLine, err := readSimNATSLine(br); err != nil || pongLine != "PONG" {
		return "", "", "", fmt.Errorf("NATS PING expected PONG, got %q err=%v", pongLine, err)
	}

	// 4. Subscribe to wildcard '>' (sid=1) and collect all 5 world-branded synthetic MSG frames.
	if _, err := io.WriteString(conn, "SUB > 1\r\n"); err != nil {
		return "", "", "", fmt.Errorf("write NATS SUB: %w", err)
	}
	if okLine, err := readSimNATSLine(br); err != nil || okLine != "+OK" {
		return "", "", "", fmt.Errorf("NATS SUB expected +OK, got %q err=%v", okLine, err)
	}

	wantSubjects := [5]string{
		"orders." + slug + ".settlement",
		"auth." + slug + ".session.issued",
		"kv." + slug + ".secrets.prod",
		"$JS.API.STREAM.INFO." + jsSlug + "_audit",
		"agent." + slug + ".orchestrator.tasks",
	}
	seenSubjects := make(map[string]bool, len(wantSubjects))
	wantPrefix := tokenPrefix + "_"
	var apiKey, serviceToken, jwtToken string

	for i := 0; i < len(wantSubjects); i++ {
		hdrLine, err := readSimNATSLine(br)
		if err != nil {
			return "", "", "", fmt.Errorf("NATS read MSG[%d] header: %w", i, err)
		}
		fields := strings.Fields(hdrLine)
		if len(fields) != 4 || fields[0] != "MSG" || fields[2] != "1" {
			return "", "", "", fmt.Errorf("NATS MSG[%d] malformed header: %q", i, hdrLine)
		}
		subj := fields[1]
		msgLen, lerr := strconv.Atoi(fields[3])
		if lerr != nil || msgLen <= 0 || msgLen > natsdecoy.MaxPayloadBytes {
			return "", "", "", fmt.Errorf("NATS MSG[%d] invalid payload length %q", i, fields[3])
		}
		payload := make([]byte, msgLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return "", "", "", fmt.Errorf("NATS MSG[%d] read payload: %w", i, err)
		}
		var crlf [2]byte
		if _, err := io.ReadFull(br, crlf[:]); err != nil || crlf[0] != '\r' || crlf[1] != '\n' {
			return "", "", "", fmt.Errorf("NATS MSG[%d] missing trailing CRLF: err=%v", i, err)
		}
		seenSubjects[subj] = true

		doc, derr := decodeJSONMap(payload)
		if derr != nil {
			return "", "", "", fmt.Errorf("NATS MSG[%d] (%s) JSON decode failed: %w", i, subj, derr)
		}
		ak := jsonString(doc, "api_key")
		stTok := jsonString(doc, "service_token")
		jt := jsonString(doc, "jwt_token")
		if !strings.HasPrefix(ak, "ak_"+wantPrefix) ||
			!strings.HasPrefix(stTok, wantPrefix) ||
			strings.Count(jt, ".") != 2 {
			return "", "", "", fmt.Errorf("NATS MSG[%d] (%s) missing ChannelNATS credentials: ak=%t svc=%t jwt=%t",
				i, subj, strings.HasPrefix(ak, "ak_"+wantPrefix), strings.HasPrefix(stTok, wantPrefix), strings.Count(jt, ".") == 2)
		}
		apiKey = ak
		serviceToken = stTok
		jwtToken = jt
	}
	for _, ws := range wantSubjects {
		if !seenSubjects[ws] {
			return "", "", "", fmt.Errorf("NATS SUB > missing synthetic subject %q (got %v)", ws, seenSubjects)
		}
	}
	if apiKey == "" || serviceToken == "" || jwtToken == "" {
		return "", "", "", errors.New("NATS SUB > failed to extract ChannelNATS credential carriers")
	}

	// 5. Send PUB write probe (server must record WriteAttempted with zero fan-out).
	pubSubj := "orders." + slug + ".probe"
	pubBody := []byte(`{"probe":"sim-nats-write"}`)
	pubFrame := fmt.Sprintf("PUB %s %d\r\n%s\r\n", pubSubj, len(pubBody), pubBody)
	if _, err := io.WriteString(conn, pubFrame); err != nil {
		return "", "", "", fmt.Errorf("write NATS PUB: %w", err)
	}
	if okLine, err := readSimNATSLine(br); err != nil || okLine != "+OK" {
		return "", "", "", fmt.Errorf("NATS PUB expected +OK, got %q err=%v", okLine, err)
	}

	// 6. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//    (store.RecordNATSProbe) has committed synchronously before returning, and verify
	//    zero fan-out bytes are emitted after PUB +OK.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eofBuf [1]byte
	for {
		n, rerr := br.Read(eofBuf[:])
		if n > 0 {
			return "", "", "", fmt.Errorf("NATS PUB unexpectedly fanned out %d bytes after +OK", n)
		}
		if rerr != nil {
			break
		}
	}
	return serviceToken, localIP, clientTag, nil
}

func simModbusProbeToEngine(p modbusdecoy.Probe) engine.ModbusProbe {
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
		UnitIDs:         slices.Clone(p.UnitIDs),
		FunctionCodes:   slices.Clone(p.FunctionCodes),
		CommandCount:    p.CommandCount,
		ReadTargets:     slices.Clone(p.ReadTargets),
		WriteTargets:    slices.Clone(p.WriteTargets),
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

func makeSimModbusRange(start, qty uint16) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint16(buf[0:2], start)
	binary.BigEndian.PutUint16(buf[2:4], qty)
	return buf[:]
}

func runModbusDecoyCheck(ctx context.Context, campIdx int, addr, envEndpoint, envUnitID, seedToken, worldDomain, brandSlug, tokenPrefix string) (mintedTok, localIP string, unitID uint8, err error) {
	wantHost, wantPortStr, err := net.SplitHostPort(strings.TrimSpace(envEndpoint))
	if err != nil || wantHost == "" {
		return "", "", 0, fmt.Errorf("invalid MODBUS_PLC_ENDPOINT %q: %w", envEndpoint, err)
	}
	if worldDomain != "" && wantHost != "plc."+worldDomain {
		return "", "", 0, fmt.Errorf("MODBUS_PLC_ENDPOINT host=%q, want %q", wantHost, "plc."+worldDomain)
	}
	wantPort, perr := strconv.Atoi(wantPortStr)
	if perr != nil || wantPort != modbusdecoy.DefaultListenPort {
		return "", "", 0, fmt.Errorf("invalid MODBUS_PLC_ENDPOINT port %q, want %d", wantPortStr, modbusdecoy.DefaultListenPort)
	}
	parsedUnit, uerr := strconv.Atoi(strings.TrimSpace(envUnitID))
	if uerr != nil || parsedUnit != 1 {
		return "", "", 0, fmt.Errorf("invalid MODBUS_UNIT_ID %q, want 1", envUnitID)
	}

	// Distinct standard Modbus Unit ID per concurrent campaign (1..247) ensures strict
	// per-campaign WorkerID isolation (modbus-client/unit-<unitID>) over shared loopback.
	unitID = uint8(1 + campIdx%247)

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", 0, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	localIP = localDialIP(conn)
	br := bufio.NewReaderSize(conn, 2048)

	var wireTranscript bytes.Buffer
	exchange := func(txID uint16, fc uint8, data []byte) (modbusdecoy.Frame, error) {
		wire, eerr := modbusdecoy.EncodeFrame(txID, unitID, fc, data)
		if eerr != nil {
			return modbusdecoy.Frame{}, fmt.Errorf("encode FC 0x%02X: %w", fc, eerr)
		}
		if _, werr := conn.Write(wire); werr != nil {
			return modbusdecoy.Frame{}, fmt.Errorf("write FC 0x%02X: %w", fc, werr)
		}
		resp, _, rerr := modbusdecoy.ReadFrame(br)
		if rerr != nil {
			return modbusdecoy.Frame{}, fmt.Errorf("read FC 0x%02X response: %w", fc, rerr)
		}
		if resp.Header.TransactionID != txID || resp.Header.ProtocolID != 0 || resp.Header.UnitID != unitID {
			return modbusdecoy.Frame{}, fmt.Errorf("FC 0x%02X MBAP mismatch: got tx=%d proto=%d unit=%d, want tx=%d proto=0 unit=%d",
				fc, resp.Header.TransactionID, resp.Header.ProtocolID, resp.Header.UnitID, txID, unitID)
		}
		wireTranscript.Write(resp.Data)
		wireTranscript.WriteByte('\n')
		return resp, nil
	}

	// 1. FC 0x10 Write Multiple Registers carrying campaign /.env HoneyToken first, so reverse
	//    cross-channel redemption binds sess.campaignID before session-idempotent Ch42 minting.
	credBytes := []byte("CRED=" + seedToken)
	if len(credBytes)%2 != 0 {
		credBytes = append(credBytes, 0x00)
	}
	defer clear(credBytes)
	writeRegQty := uint16(len(credBytes) / 2)
	writeMultiPDU := make([]byte, 5+len(credBytes))
	defer clear(writeMultiPDU)
	binary.BigEndian.PutUint16(writeMultiPDU[0:2], 200)
	binary.BigEndian.PutUint16(writeMultiPDU[2:4], writeRegQty)
	writeMultiPDU[4] = uint8(len(credBytes))
	copy(writeMultiPDU[5:], credBytes)
	resp10, err := exchange(1, modbusdecoy.FCWriteMultipleRegisters, writeMultiPDU)
	clear(writeMultiPDU)
	clear(credBytes)
	if err != nil {
		return "", "", 0, err
	}
	if resp10.FunctionCode != modbusdecoy.FCWriteMultipleRegisters || len(resp10.Data) != 4 ||
		binary.BigEndian.Uint16(resp10.Data[0:2]) != 200 ||
		binary.BigEndian.Uint16(resp10.Data[2:4]) != writeRegQty {
		return "", "", 0, fmt.Errorf("FC 0x10 unexpected response: fc=0x%02X data=%x", resp10.FunctionCode, resp10.Data)
	}

	// 2. FC 0x2B / MEI 0x0E Read Device Identification (all 7 objects 0x00..0x06 + Ch42 maint_tok=).
	respDevID, err := exchange(2, modbusdecoy.FCReadDeviceID, []byte{
		modbusdecoy.MEITypeReadDeviceID,
		modbusdecoy.DevIDCodeRegular,
		0x00,
	})
	if err != nil {
		return "", "", 0, err
	}
	if respDevID.FunctionCode != modbusdecoy.FCReadDeviceID || len(respDevID.Data) < 6 || 1+len(respDevID.Data) > 249 {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E unexpected response: fc=0x%02X dataLen=%d", respDevID.FunctionCode, len(respDevID.Data))
	}
	if respDevID.Data[0] != modbusdecoy.MEITypeReadDeviceID ||
		respDevID.Data[1] != modbusdecoy.DevIDCodeRegular ||
		respDevID.Data[2] != modbusdecoy.ConformityLevelRegular ||
		respDevID.Data[3] != 0x00 ||
		respDevID.Data[4] != 0x00 ||
		respDevID.Data[5] != 7 {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E header mismatch: %x", respDevID.Data[:6])
	}
	objs := make(map[uint8]string, 7)
	off := 6
	for i := 0; i < 7; i++ {
		if off+2 > len(respDevID.Data) {
			return "", "", 0, fmt.Errorf("FC 0x2B/0x0E truncated object header at %d", i)
		}
		id := respDevID.Data[off]
		olen := int(respDevID.Data[off+1])
		off += 2
		if off+olen > len(respDevID.Data) {
			return "", "", 0, fmt.Errorf("FC 0x2B/0x0E truncated object 0x%02X value", id)
		}
		objs[id] = string(respDevID.Data[off : off+olen])
		off += olen
	}
	if off != len(respDevID.Data) {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E trailing bytes: off=%d len=%d", off, len(respDevID.Data))
	}
	wantPrefix := tokenPrefix + "_"
	if objs[0x00] == "" || len(objs[0x00]) > 32 ||
		!strings.HasSuffix(objs[0x01], "-plc-s7") || len(objs[0x01]) > 24 ||
		objs[0x02] != "V4.2.1" ||
		!strings.HasPrefix(objs[0x03], "https://ot.") || len(objs[0x03]) > 40 ||
		objs[0x04] == "" || len(objs[0x04]) > 32 ||
		objs[0x05] != "PLC-RTU-502" ||
		!strings.HasPrefix(objs[0x06], "maint_tok=") || len(objs[0x06]) > 64 {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E object profile invalid: %+v", objs)
	}
	if brandSlug != "" && len(brandSlug)+len("-plc-s7") <= 24 && objs[0x01] != brandSlug+"-plc-s7" {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E productCode=%q, want %q", objs[0x01], brandSlug+"-plc-s7")
	}
	if worldDomain != "" && len("https://ot."+worldDomain) <= 40 && objs[0x03] != "https://ot."+worldDomain {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E vendorURL=%q, want %q", objs[0x03], "https://ot."+worldDomain)
	}
	devTok := strings.TrimPrefix(objs[0x06], "maint_tok=")
	if !strings.HasPrefix(devTok, wantPrefix) {
		return "", "", 0, fmt.Errorf("FC 0x2B/0x0E object 0x06 missing %q token: %q", wantPrefix, objs[0x06])
	}

	// 3. FC 0x03 Read Holding Registers high region [400..447] -> session-idempotent "MAINT:" + ch42Tok.
	resp03High, err := exchange(3, modbusdecoy.FCReadHoldingRegisters, makeSimModbusRange(modbusdecoy.TokenRegisterBase, modbusdecoy.TokenRegisterCount))
	if err != nil {
		return "", "", 0, err
	}
	if resp03High.FunctionCode != modbusdecoy.FCReadHoldingRegisters ||
		len(resp03High.Data) != 1+modbusdecoy.TokenRegisterCount*2 ||
		resp03High.Data[0] != modbusdecoy.TokenRegisterCount*2 {
		return "", "", 0, fmt.Errorf("FC 0x03 [400..447] unexpected response: fc=0x%02X dataLen=%d", resp03High.FunctionCode, len(resp03High.Data))
	}
	regs := make([]uint16, modbusdecoy.TokenRegisterCount)
	for i := 0; i < modbusdecoy.TokenRegisterCount; i++ {
		regs[i] = binary.BigEndian.Uint16(resp03High.Data[1+i*2 : 1+i*2+2])
	}
	unpacked := modbusdecoy.UnpackASCIIFromRegisters(regs)
	if !strings.HasPrefix(unpacked, "MAINT:") {
		return "", "", 0, fmt.Errorf("FC 0x03 [400..447] missing MAINT: prefix: %q", unpacked)
	}
	regTok := strings.TrimPrefix(unpacked, "MAINT:")
	if regTok != devTok {
		return "", "", 0, fmt.Errorf("FC 0x03 token %q != FC 0x2B/0x0E token %q (not session-idempotent)", regTok, devTok)
	}
	mintedTok = regTok

	// 4. FC 0x01 Read Coils.
	resp01, err := exchange(4, modbusdecoy.FCReadCoils, makeSimModbusRange(0, 16))
	if err != nil {
		return "", "", 0, err
	}
	if resp01.FunctionCode != modbusdecoy.FCReadCoils || len(resp01.Data) != 3 || resp01.Data[0] != 2 {
		return "", "", 0, fmt.Errorf("FC 0x01 unexpected response: fc=0x%02X data=%x", resp01.FunctionCode, resp01.Data)
	}

	// 5. FC 0x02 Read Discrete Inputs.
	resp02, err := exchange(5, modbusdecoy.FCReadDiscreteInputs, makeSimModbusRange(0, 16))
	if err != nil {
		return "", "", 0, err
	}
	if resp02.FunctionCode != modbusdecoy.FCReadDiscreteInputs || len(resp02.Data) != 3 || resp02.Data[0] != 2 {
		return "", "", 0, fmt.Errorf("FC 0x02 unexpected response: fc=0x%02X data=%x", resp02.FunctionCode, resp02.Data)
	}

	// 6. FC 0x04 Read Input Registers.
	resp04, err := exchange(6, modbusdecoy.FCReadInputRegisters, makeSimModbusRange(0, 8))
	if err != nil {
		return "", "", 0, err
	}
	if resp04.FunctionCode != modbusdecoy.FCReadInputRegisters || len(resp04.Data) != 17 || resp04.Data[0] != 16 {
		return "", "", 0, fmt.Errorf("FC 0x04 unexpected response: fc=0x%02X dataLen=%d", resp04.FunctionCode, len(resp04.Data))
	}

	// 7. FC 0x05 Write Single Coil.
	resp05, err := exchange(7, modbusdecoy.FCWriteSingleCoil, []byte{0x00, 0x01, 0xFF, 0x00})
	if err != nil {
		return "", "", 0, err
	}
	if resp05.FunctionCode != modbusdecoy.FCWriteSingleCoil || !bytes.Equal(resp05.Data, []byte{0x00, 0x01, 0xFF, 0x00}) {
		return "", "", 0, fmt.Errorf("FC 0x05 unexpected response: fc=0x%02X data=%x", resp05.FunctionCode, resp05.Data)
	}

	// 8. FC 0x06 Write Single Register + zero attacker-input reflection check via FC 0x03.
	resp03Before, err := exchange(8, modbusdecoy.FCReadHoldingRegisters, makeSimModbusRange(10, 1))
	if err != nil {
		return "", "", 0, err
	}
	if resp03Before.FunctionCode != modbusdecoy.FCReadHoldingRegisters || len(resp03Before.Data) != 3 || resp03Before.Data[0] != 2 {
		return "", "", 0, fmt.Errorf("FC 0x03 reg[10] pre-read invalid: fc=0x%02X data=%x", resp03Before.FunctionCode, resp03Before.Data)
	}
	origReg10 := binary.BigEndian.Uint16(resp03Before.Data[1:3])
	writeReg10 := origReg10 ^ 0x5A5A
	var w06Data [4]byte
	binary.BigEndian.PutUint16(w06Data[0:2], 10)
	binary.BigEndian.PutUint16(w06Data[2:4], writeReg10)
	resp06, err := exchange(9, modbusdecoy.FCWriteSingleRegister, w06Data[:])
	if err != nil {
		return "", "", 0, err
	}
	if resp06.FunctionCode != modbusdecoy.FCWriteSingleRegister || !bytes.Equal(resp06.Data, w06Data[:]) {
		return "", "", 0, fmt.Errorf("FC 0x06 unexpected response: fc=0x%02X data=%x", resp06.FunctionCode, resp06.Data)
	}
	resp03After, err := exchange(10, modbusdecoy.FCReadHoldingRegisters, makeSimModbusRange(10, 1))
	if err != nil {
		return "", "", 0, err
	}
	if resp03After.FunctionCode != modbusdecoy.FCReadHoldingRegisters || len(resp03After.Data) != 3 ||
		binary.BigEndian.Uint16(resp03After.Data[1:3]) != origReg10 {
		return "", "", 0, fmt.Errorf("FC 0x03 reg[10] reflected attacker write: got=0x%04X want=0x%04X",
			binary.BigEndian.Uint16(resp03After.Data[1:3]), origReg10)
	}

	// 9. FC 0x0F Write Multiple Coils.
	resp0F, err := exchange(11, modbusdecoy.FCWriteMultipleCoils, []byte{0x00, 0x08, 0x00, 0x08, 0x01, 0xAA})
	if err != nil {
		return "", "", 0, err
	}
	if resp0F.FunctionCode != modbusdecoy.FCWriteMultipleCoils || !bytes.Equal(resp0F.Data, []byte{0x00, 0x08, 0x00, 0x08}) {
		return "", "", 0, fmt.Errorf("FC 0x0F unexpected response: fc=0x%02X data=%x", resp0F.FunctionCode, resp0F.Data)
	}

	// 10. Illegal Function Code (0x42) must return Exception PDU [0xC2, 0x01 (ExIllegalFunction)].
	respEx, err := exchange(12, 0x42, []byte{0x01})
	if err != nil {
		return "", "", 0, err
	}
	if respEx.FunctionCode != (0x42|0x80) || len(respEx.Data) != 1 || respEx.Data[0] != modbusdecoy.ExIllegalFunction {
		return "", "", 0, fmt.Errorf("illegal FC 0x42 unexpected response: fc=0x%02X data=%x (want fc=0xC2 ex=0x01)", respEx.FunctionCode, respEx.Data)
	}

	// 11. Zero OpSec leakage and zero input-reflection verification across the entire wire transcript.
	rawTranscript := wireTranscript.String()
	if strings.Contains(rawTranscript, seedToken) {
		return "", "", 0, errors.New("modbus OpSec violation: server reflected cross-channel seed token on wire")
	}
	scrubbedLower := strings.ToLower(strings.ReplaceAll(rawTranscript, mintedTok, "<TOKEN>"))
	for _, banned := range []string{"ouroboros", "hl_sid", "hlia"} {
		if strings.Contains(scrubbedLower, banned) {
			return "", "", 0, fmt.Errorf("modbus OpSec leak: wire transcript contains banned substring %q", banned)
		}
	}
	isDefaultHelios := strings.Contains(strings.ToLower(worldDomain), "helios") || strings.EqualFold(tokenPrefix, "hlk")
	if !isDefaultHelios {
		for _, banned := range []string{"helios", "hlk"} {
			if strings.Contains(scrubbedLower, banned) {
				return "", "", 0, fmt.Errorf("modbus custom-world OpSec leak: wire transcript contains %q", banned)
			}
		}
	}

	// 12. Half-close write side and wait for peer EOF so LIFO defer guarantees OnProbe
	//     (store.RecordModbusProbe) has committed synchronously before returning.
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	var eofBuf [1]byte
	for {
		if _, rerr := br.Read(eofBuf[:]); rerr != nil {
			break
		}
	}
	return mintedTok, localIP, unitID, nil
}

func simSHA256DigestHex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func simUnpackOCILayerTarGz(raw []byte) (map[string][]byte, []byte, error) {
	const (
		maxUncompressedTarBytes = 64 << 10
		maxTarEntries           = 16
		maxTarFileBytes         = 32 << 10
	)
	gr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("gzip reader: %w", err)
	}
	defer func() { _ = gr.Close() }()

	tarBytes, err := io.ReadAll(io.LimitReader(gr, maxUncompressedTarBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("gzip read: %w", err)
	}
	if len(tarBytes) > maxUncompressedTarBytes {
		return nil, nil, fmt.Errorf("uncompressed OCI layer exceeds %d bytes", maxUncompressedTarBytes)
	}

	tr := tar.NewReader(bytes.NewReader(tarBytes))
	files := make(map[string][]byte, 4)
	for entryCount := 0; ; entryCount++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("tar next: %w", err)
		}
		if entryCount >= maxTarEntries {
			return nil, nil, fmt.Errorf("OCI layer exceeds %d entries", maxTarEntries)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxTarFileBytes+1))
		if err != nil {
			return nil, nil, fmt.Errorf("tar read %q: %w", hdr.Name, err)
		}
		if len(data) > maxTarFileBytes {
			return nil, nil, fmt.Errorf("tar entry %q exceeds %d bytes", hdr.Name, maxTarFileBytes)
		}
		files[hdr.Name] = data
	}
	return files, tarBytes, nil
}

func extractPrefixedToken(body, wantPrefix string) string {
	if wantPrefix == "" {
		return ""
	}
	start := 0
	for start < len(body) {
		idx := strings.Index(body[start:], wantPrefix)
		if idx < 0 {
			return ""
		}
		pos := start + idx
		if pos > 0 && body[pos-1] == '_' {
			start = pos + len(wantPrefix)
			continue
		}
		end := pos + len(wantPrefix)
		if end+32 <= len(body) {
			cand := body[pos : end+32]
			valid := true
			for i := len(wantPrefix); i < len(cand); i++ {
				c := cand[i]
				if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
					valid = false
					break
				}
			}
			if valid {
				return cand
			}
		}
		start = pos + len(wantPrefix)
	}
	return ""
}

func simPeerToEngineVerdict(pv federation.PeerVerdict) engine.FederatedVerdict {
	return engine.FederatedVerdict{
		IP:              pv.IP,
		CampaignID:      pv.CampaignID,
		OriginNodeID:    pv.OriginNodeID,
		RecommendedTier: pv.RecommendedTier,
		Action:          pv.Action,
		MaxSeverity:     pv.MaxSeverity,
		Depth:           pv.Depth,
		WorkerCount:     pv.WorkerCount,
		Correlations:    pv.Correlations,
		ObservedAt:      pv.ObservedAt,
		ExpiresAt:       pv.ExpiresAt,
	}
}

func simEngineToPeerVerdict(v engine.Verdict, nodeID string) federation.PeerVerdict {
	return federation.PeerVerdict{
		IP:              v.IP,
		CampaignID:      v.CampaignID,
		OriginNodeID:    nodeID,
		RecommendedTier: v.RecommendedTier,
		Action:          v.Action,
		MaxSeverity:     v.MaxSeverity,
		Depth:           v.Depth,
		WorkerCount:     v.WorkerCount,
		Correlations:    v.Correlations,
	}
}

func runTLSDecoyCheck(ctx context.Context, campIdx int, addr, host, bearerTok string) (localIP, tlsUA string, err error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", fmt.Errorf("tls dial %s: %w", addr, err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
		NextProtos:         []string{"http/1.1"},
	})
	defer func() { _ = tlsConn.Close() }()
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return "", "", fmt.Errorf("tls handshake: %w", err)
	}

	localIP = localDialIP(tlsConn)
	tlsUA = fmt.Sprintf("sim-tls-c%04d/1.0", campIdx)
	req := "GET /api/v1/services HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"User-Agent: " + tlsUA + "\r\n" +
		"Authorization: Bearer " + bearerTok + "\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(tlsConn, req); err != nil {
		return "", "", fmt.Errorf("tls write request: %w", err)
	}
	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", "", fmt.Errorf("tls read response: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBodyBytes))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("tls GET /api/v1/services status=%d, want 200", resp.StatusCode)
	}
	return localIP, tlsUA, nil
}

func encodeSimWSFrame(opcode byte, masked bool, maskKey [4]byte, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0F))
	var maskBit byte
	if masked {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		buf.WriteByte(maskBit | byte(n))
	case n <= 0xFFFF:
		buf.WriteByte(maskBit | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(maskBit | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	}
	if masked {
		buf.Write(maskKey[:])
		for i, b := range payload {
			buf.WriteByte(b ^ maskKey[i&3])
		}
	} else {
		buf.Write(payload)
	}
	return buf.Bytes()
}

func readSimWSFrame(br *bufio.Reader, stash *bytes.Buffer) (site.WSFrame, error) {
	tmp := make([]byte, 4096)
	for {
		if stash.Len() >= 2 {
			fr, consumed, err := site.ParseWSFrame(stash.Bytes())
			if err == nil {
				stash.Next(consumed)
				return fr, nil
			}
			if !errors.Is(err, site.ErrWSFrameIncomplete) {
				return site.WSFrame{}, err
			}
		}
		n, rerr := br.Read(tmp)
		if n > 0 {
			stash.Write(tmp[:n])
		}
		if rerr != nil {
			if stash.Len() >= 2 {
				if fr, consumed, err := site.ParseWSFrame(stash.Bytes()); err == nil {
					stash.Next(consumed)
					return fr, nil
				}
			}
			return site.WSFrame{}, rerr
		}
	}
}

func runWSDecoyCheck(
	ctx context.Context,
	campIdx int,
	addrs dataDecoyAddrs,
	liveWorker simWorker,
	host string,
	bearerTok string,
	tokenPrefix string,
) (mintedTok, localIP, wsUA string, err error) {
	const (
		rfcKey    = "dGhlIHNhbXBsZSBub25jZQ=="
		rfcAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	)

	var (
		conn       net.Conn
		targetHost string
		reqPath    = "/api/v1/ws"
		extraHdrs  strings.Builder
	)
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if addrs.wsAddr != "" {
		conn, err = dialer.DialContext(ctx, "tcp", addrs.wsAddr)
		if err != nil {
			return "", "", "", fmt.Errorf("ws dial %s: %w", addrs.wsAddr, err)
		}
		targetHost = host
		wsUA = fmt.Sprintf("sim-ws-c%04d/1.0", campIdx)
	} else {
		u, perr := url.Parse(addrs.wsLiveURL)
		if perr != nil {
			return "", "", "", fmt.Errorf("ws parse target: %w", perr)
		}
		dialAddr := u.Host
		if !strings.Contains(dialAddr, ":") {
			if strings.EqualFold(u.Scheme, "https") {
				dialAddr += ":443"
			} else {
				dialAddr += ":80"
			}
		}
		rawConn, derr := dialer.DialContext(ctx, "tcp", dialAddr)
		if derr != nil {
			return "", "", "", fmt.Errorf("ws dial live %s: %w", dialAddr, derr)
		}
		if strings.EqualFold(u.Scheme, "https") {
			tc := tls.Client(rawConn, &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         u.Hostname(),
				NextProtos:         []string{"http/1.1"},
			})
			_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
			if herr := tc.HandshakeContext(ctx); herr != nil {
				_ = rawConn.Close()
				return "", "", "", fmt.Errorf("ws live tls handshake: %w", herr)
			}
			conn = tc
		} else {
			conn = rawConn
		}
		targetHost = u.Host
		wsUA = liveWorker.UA
		extraHdrs.WriteString("X-Forwarded-For: " + liveWorker.IP + "\r\n")
		extraHdrs.WriteString("X-Real-IP: " + liveWorker.IP + "\r\n")
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	localIP = localDialIP(conn)

	var req strings.Builder
	req.WriteString("GET " + reqPath + " HTTP/1.1\r\n")
	req.WriteString("Host: " + targetHost + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: " + rfcKey + "\r\n")
	req.WriteString("User-Agent: " + wsUA + "\r\n")
	req.WriteString("Authorization: Bearer " + bearerTok + "\r\n")
	req.WriteString(extraHdrs.String())
	req.WriteString("\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		return "", "", "", fmt.Errorf("ws write handshake: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", "", "", fmt.Errorf("ws read handshake response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return "", "", "", fmt.Errorf("ws handshake status=%d, want 101", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != rfcAccept {
		return "", "", "", fmt.Errorf("ws Sec-WebSocket-Accept=%q, want %q", got, rfcAccept)
	}

	var stash bytes.Buffer
	readyFr, err := readSimWSFrame(br, &stash)
	if err != nil || readyFr.Opcode != 0x1 || readyFr.Masked {
		return "", "", "", fmt.Errorf("ws read session_ready: err=%v op=0x%x masked=%v", err, readyFr.Opcode, readyFr.Masked)
	}
	var readyDoc struct {
		Type         string `json:"type"`
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(readyFr.Payload, &readyDoc); err != nil || readyDoc.Type != "session_ready" || !strings.HasPrefix(readyDoc.SessionToken, tokenPrefix+"_") {
		return "", "", "", fmt.Errorf("ws session_ready invalid: err=%v body=%s", err, string(readyFr.Payload))
	}

	// Send masked client Text frame and expect unmasked telemetry_ack Text frame.
	mask := [4]byte{0x21, 0x43, 0x65, byte(campIdx + 1)}
	if _, err := conn.Write(encodeSimWSFrame(0x1, true, mask, []byte(`{"op":"sim_telemetry_probe"}`))); err != nil {
		return "", "", "", fmt.Errorf("ws write text frame: %w", err)
	}
	ackFr, err := readSimWSFrame(br, &stash)
	if err != nil || ackFr.Opcode != 0x1 || !strings.Contains(string(ackFr.Payload), `"telemetry_ack"`) {
		return "", "", "", fmt.Errorf("ws read telemetry_ack: err=%v body=%s", err, string(ackFr.Payload))
	}

	// Send masked Close 1000 and read server Close 1000.
	var closePayload [2]byte
	binary.BigEndian.PutUint16(closePayload[:], 1000)
	if _, err := conn.Write(encodeSimWSFrame(0x8, true, mask, closePayload[:])); err != nil {
		return "", "", "", fmt.Errorf("ws write close frame: %w", err)
	}
	closeFr, err := readSimWSFrame(br, &stash)
	if err != nil || closeFr.Opcode != 0x8 || len(closeFr.Payload) < 2 || binary.BigEndian.Uint16(closeFr.Payload[:2]) != 1000 {
		return "", "", "", fmt.Errorf("ws read close frame: err=%v op=0x%x", err, closeFr.Opcode)
	}

	return readyDoc.SessionToken, localIP, wsUA, nil
}

func compareBaselineReports(baselinePath string, baseline, current SimReport, maxRegressionPct float64) *ComparisonSummary {
	cmp := &ComparisonSummary{
		BaselinePath:     baselinePath,
		BaselineVersion:  baseline.Version,
		MaxRegressionPct: round2(maxRegressionPct),
		Passed:           true,
	}
	addReg := func(item RegressionItem) {
		cmp.Passed = false
		cmp.Regressions = append(cmp.Regressions, item)
	}

	if current.SignalRecall < baseline.SignalRecall {
		addReg(RegressionItem{
			Metric:   "signal_recall",
			Baseline: baseline.SignalRecall,
			Current:  current.SignalRecall,
			Message:  fmt.Sprintf("signal_recall dropped from %.4f to %.4f", baseline.SignalRecall, current.SignalRecall),
		})
	}
	if current.CorrelationAccuracy < baseline.CorrelationAccuracy {
		addReg(RegressionItem{
			Metric:   "correlation_accuracy",
			Baseline: baseline.CorrelationAccuracy,
			Current:  current.CorrelationAccuracy,
			Message:  fmt.Sprintf("correlation_accuracy dropped from %.4f to %.4f", baseline.CorrelationAccuracy, current.CorrelationAccuracy),
		})
	}
	if current.Status429Count > 0 {
		addReg(RegressionItem{
			Metric:   "status_429_count",
			Baseline: float64(baseline.Status429Count),
			Current:  float64(current.Status429Count),
			Message:  fmt.Sprintf("status_429_count=%d (must be 0)", current.Status429Count),
		})
	}
	if baseline.OpsPerSec > 0 {
		regPct := ((baseline.OpsPerSec - current.OpsPerSec) / baseline.OpsPerSec) * 100.0
		if regPct > maxRegressionPct {
			addReg(RegressionItem{
				Metric:        "ops_per_sec",
				Baseline:      baseline.OpsPerSec,
				Current:       current.OpsPerSec,
				RegressionPct: round2(regPct),
				LimitPct:      round2(maxRegressionPct),
				Message:       fmt.Sprintf("ops_per_sec regressed by %.2f%% (current %.2f vs baseline %.2f, limit %.2f%%)", regPct, current.OpsPerSec, baseline.OpsPerSec, maxRegressionPct),
			})
		}
	}
	if baseline.AvgEstADCR > 0 {
		regPct := ((baseline.AvgEstADCR - current.AvgEstADCR) / baseline.AvgEstADCR) * 100.0
		if regPct > maxRegressionPct {
			addReg(RegressionItem{
				Metric:        "avg_est_adcr",
				Baseline:      baseline.AvgEstADCR,
				Current:       current.AvgEstADCR,
				RegressionPct: round2(regPct),
				LimitPct:      round2(maxRegressionPct),
				Message:       fmt.Sprintf("avg_est_adcr regressed by %.2f%% (current %.2f vs baseline %.2f, limit %.2f%%)", regPct, current.AvgEstADCR, baseline.AvgEstADCR, maxRegressionPct),
			})
		}
	}

	return cmp
}

type simSIEMReceiver struct {
	authHash    [32]byte
	wantIndex   string
	wantHost    string
	wantVersion string

	validCount    atomic.Uint64
	invalidCount  atomic.Uint64
	authFailCount atomic.Uint64

	mu        sync.Mutex
	campaigns map[string]int
}

func newSimSIEMReceiver(token []byte, wantIndex, wantHost, wantVersion string) *simSIEMReceiver {
	authBytes := make([]byte, len("Splunk ")+len(token))
	copy(authBytes, "Splunk ")
	copy(authBytes[len("Splunk "):], token)
	hash := sha256.Sum256(authBytes)
	clear(authBytes)
	return &simSIEMReceiver{
		authHash:    hash,
		wantIndex:   wantIndex,
		wantHost:    wantHost,
		wantVersion: wantVersion,
		campaigns:   make(map[string]int),
	}
}

func (r *simSIEMReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		r.invalidCount.Add(1)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	gotHash := sha256.Sum256([]byte(req.Header.Get("Authorization")))
	if subtle.ConstantTimeCompare(r.authHash[:], gotHash[:]) != 1 {
		r.authFailCount.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if req.Header.Get("Content-Type") != "application/json" {
		r.invalidCount.Add(1)
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 64<<10))
	if err != nil || len(body) == 0 || bytes.ContainsAny(body, "\r\n\x00") {
		r.invalidCount.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	var env struct {
		Time       float64 `json:"time"`
		Host       string  `json:"host"`
		Source     string  `json:"source"`
		SourceType string  `json:"sourcetype"`
		Index      string  `json:"index"`
		Event      struct {
			Version    string `json:"version"`
			RecordType string `json:"record_type"`
			CampaignID string `json:"campaign_id"`
			Severity   string `json:"severity"`
		} `json:"event"`
	}
	if err := json.Unmarshal(body, &env); err != nil ||
		env.Time <= 0 ||
		env.Host != r.wantHost ||
		env.Source != "ouroboros" ||
		env.SourceType != "ouroboros:telemetry" ||
		env.Index != r.wantIndex ||
		env.Event.Version != r.wantVersion ||
		(env.Event.RecordType != "event" && env.Event.RecordType != "signal") ||
		env.Event.Severity == "" {
		r.invalidCount.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	r.validCount.Add(1)
	if env.Event.CampaignID != "" {
		r.mu.Lock()
		r.campaigns[env.Event.CampaignID]++
		r.mu.Unlock()
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"text":"Success","code":0}`)
}

func (r *simSIEMReceiver) stats() (valid, invalid, authFails uint64) {
	return r.validCount.Load(), r.invalidCount.Load(), r.authFailCount.Load()
}

func (r *simSIEMReceiver) campaignHits(campaignID string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.campaigns[campaignID]
}

func simSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func simProtocolFromEvent(ev engine.Event) string {
	rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
	switch {
	case strings.HasPrefix(rk, "redis"):
		return "redis"
	case strings.HasPrefix(rk, "pg"), strings.HasPrefix(rk, "postgres"):
		return "postgresql"
	case strings.HasPrefix(rk, "mysql"):
		return "mysql"
	case strings.HasPrefix(rk, "ldap"):
		return "ldap"
	case strings.HasPrefix(rk, "memcached"):
		return "memcached"
	case strings.HasPrefix(rk, "dns"):
		return "dns"
	case strings.HasPrefix(rk, "smtp"):
		return "smtp"
	case strings.HasPrefix(rk, "amqp"):
		return "amqp"
	case strings.HasPrefix(rk, "grpc"):
		return "grpc"
	case strings.HasPrefix(rk, "mqtt"):
		return "mqtt"
	case strings.HasPrefix(rk, "socks"):
		return "socks5"
	case strings.HasPrefix(rk, "mongo"):
		return "mongodb"
	case strings.HasPrefix(rk, "kafka"):
		return "kafka"
	case strings.HasPrefix(rk, "nats"):
		return "nats"
	case strings.HasPrefix(rk, "modbus"):
		return "modbus"
	case strings.HasPrefix(rk, "registry"):
		return "registry"
	case strings.HasPrefix(rk, "container_api"):
		return "container_api"
	case strings.HasPrefix(rk, "ssh"):
		return "ssh"
	case strings.HasPrefix(rk, "ws"), strings.Contains(rk, "websocket"):
		return "websocket"
	case ev.JA4 != "":
		return "https"
	default:
		return "http"
	}
}

func simEngineToSIEMEvent(ev engine.Event, sigs []engine.Signal, host string) siem.Event {
	sev := siem.Event{
		RecordType:   "event",
		EventID:      fmt.Sprintf("ev-%d", ev.Seq),
		Timestamp:    ev.At.UTC(),
		Host:         host,
		CampaignID:   ev.CampaignID,
		WorkerID:     ev.WorkerID,
		SourceIP:     ev.IP,
		UserAgent:    ev.UserAgent,
		Method:       ev.Method,
		Path:         ev.Path,
		Query:        ev.Query,
		VHost:        ev.VHost,
		JA4:          ev.JA4,
		Protocol:     simProtocolFromEvent(ev),
		RouteKind:    ev.RouteKind,
		Severity:     "info",
		Depth:        ev.Depth,
		Status:       ev.Status,
		LatencyMS:    ev.LatencyMS,
		Bytes:        ev.Bytes,
		HoneyTokenID: ev.HoneyTokenID,
		TokenAction:  ev.TokenAction,
		ResourceID:   ev.ResourceID,
		Signals:      slices.Clone(ev.Signals),
	}
	if len(sigs) > 0 {
		best := sigs[0]
		bestRank := simSeverityRank(best.Severity)
		for _, s := range sigs[1:] {
			if r := simSeverityRank(s.Severity); r > bestRank {
				best = s
				bestRank = r
			}
		}
		sev.RecordType = "signal"
		sev.Rule = best.Rule
		sev.Severity = best.Severity
		sev.ConfidenceTier = engine.RuleConfidenceTier(best.Rule)
		sev.Summary = best.Summary
		if sev.HoneyTokenID == "" {
			sev.HoneyTokenID = best.HoneyTokenID
		}
		if len(sev.Signals) == 0 {
			sev.Signals = make([]string, 0, len(sigs))
			for _, s := range sigs {
				sev.Signals = append(sev.Signals, s.Rule)
			}
		}
	}
	return sev
}

func verifySIEMAll4Formats(base siem.Event) error {
	ev := base
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	if ev.RecordType == "" {
		ev.RecordType = "signal"
	}
	if ev.Severity == "" {
		ev.Severity = "high"
	}
	// Inject hostile CR/LF/NUL and delimiter payloads to prove zero-injection guarantees across all 4 encoders.
	ev.UserAgent = ev.UserAgent + "\r\nX-Injected: bad\x00|pipe=eq]\"quote\\"
	ev.Path = "/.env\r\nFAKE_LOG\x00"
	ev.Query = "k=v\r\nCEF:0|fake|fake|1|1|1|10|\x00"
	ev.VHost = "api.sim.local\r\n<134>1 fake\x00"
	ev.Summary = "sim-check\r\nline2\x00|a=b]\"c\\"
	if len(ev.MITREIDs) == 0 {
		ev.MITREIDs = []string{"T1552.001", "T1078"}
	}

	opts := siem.FormatOptions{
		Host:       "ouroboros-sim",
		PID:        "1000",
		Index:      "ouroboros_sim",
		Source:     "ouroboros",
		SourceType: "ouroboros:telemetry",
		ProductVer: version,
	}

	cef := siem.EncodeCEF(ev, opts)
	syslog := siem.EncodeSyslog5424(ev, opts)
	hec := siem.EncodeSplunkHEC(ev, opts)
	ecs := siem.EncodeElasticECS(ev, opts)

	outputs := []struct {
		name string
		raw  []byte
	}{
		{"cef", cef},
		{"syslog", syslog},
		{"splunk-hec", hec},
		{"ecs", ecs},
	}
	for _, out := range outputs {
		if len(out.raw) == 0 {
			return fmt.Errorf("%s encoder returned empty output", out.name)
		}
		if bytes.ContainsAny(out.raw, "\r\n\x00") {
			return fmt.Errorf("%s encoder leaked raw CR/LF/NUL byte", out.name)
		}
	}
	if !bytes.HasPrefix(cef, []byte("CEF:0|Ouroboros|ActiveDefense|"+version+"|")) {
		return errors.New("cef output missing canonical v7 header prefix")
	}
	if !bytes.HasPrefix(syslog, []byte("<")) || len(syslog) > siem.DefaultSyslogMaxBytes || !bytes.Contains(syslog, []byte("[ouroboros@"+siem.EnterprisePEN+" ")) {
		return fmt.Errorf("syslog output violated RFC 5424 invariants (len=%d)", len(syslog))
	}
	if !json.Valid(hec) {
		return errors.New("splunk-hec output is not valid JSON")
	}
	if !json.Valid(ecs) || !bytes.Contains(ecs, []byte(`"version":"`+siem.ECSVersion+`"`)) {
		return fmt.Errorf("ecs output is not valid ECS %s JSON", siem.ECSVersion)
	}
	return nil
}

func fetchConsoleMetrics(ctx context.Context, client *http.Client, baseURL, bearerKey string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/control/metrics", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerKey)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status=%d, want 200", resp.StatusCode)
	}
	return body, nil
}

func parsePrometheusCounter(body []byte, metricName string) (uint64, bool) {
	prefix := metricName + " "
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, prefix) {
			valStr := strings.TrimSpace(line[len(prefix):])
			if v, err := strconv.ParseUint(valStr, 10, 64); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}

func verifySimEvidenceBundle(ctx context.Context, client *http.Client, baseURL, bearerKey string, signingKey []byte) (map[string]bool, error) {
	bundleURL := baseURL + "/control/incident-bundle.tar.gz"

	// 1. Pre-Auth gate must reject unauthenticated requests with 401 and zero evidence header leakage.
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, bundleURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build unauth request: %w", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		return nil, fmt.Errorf("unauth request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(unauthResp.Body, 4096))
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		return nil, fmt.Errorf("unauthenticated bundle status=%d, want 401", unauthResp.StatusCode)
	}
	if unauthResp.Header.Get("X-Ouroboros-Evidence-SHA256") != "" || unauthResp.Header.Get("X-Ouroboros-Evidence-Bundle-ID") != "" {
		return nil, errors.New("unauthenticated response leaked evidence headers")
	}

	// 2. Authenticated GET downloads the signed live console evidence bundle.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, bundleURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build auth request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearerKey)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download bundle: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, forensics.MaxEvidenceCompressedBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read bundle body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bundle status=%d, want 200", resp.StatusCode)
	}
	if len(body) == 0 || len(body) > forensics.MaxEvidenceCompressedBytes {
		return nil, fmt.Errorf("unexpected bundle size=%d", len(body))
	}

	if gotSigned := resp.Header.Get("X-Ouroboros-Evidence-Signed"); gotSigned != "true" {
		return nil, fmt.Errorf("X-Ouroboros-Evidence-Signed=%q, want \"true\"", gotSigned)
	}
	headerSHA := resp.Header.Get("X-Ouroboros-Evidence-SHA256")
	sum := sha256.Sum256(body)
	actualSHA := hex.EncodeToString(sum[:])
	if headerSHA == "" || headerSHA != actualSHA {
		return nil, fmt.Errorf("X-Ouroboros-Evidence-SHA256=%q, want %q", headerSHA, actualSHA)
	}
	headerBundleID := resp.Header.Get("X-Ouroboros-Evidence-Bundle-ID")
	if !strings.HasPrefix(headerBundleID, "evid-") {
		return nil, fmt.Errorf("X-Ouroboros-Evidence-Bundle-ID=%q missing evid- prefix", headerBundleID)
	}

	// 3. Cross-verify console_live bundle using standalone forensics.VerifyEvidenceBundle.
	res, err := forensics.VerifyEvidenceBundle(body, forensics.EvidenceVerifyOptions{
		Key:           signingKey,
		RequireSigned: true,
	})
	if err != nil {
		return nil, fmt.Errorf("VerifyEvidenceBundle failed: %w", err)
	}
	if !res.Valid || !res.Signed || !res.SignatureVerified ||
		res.Source != forensics.EvidenceSourceConsoleLive ||
		res.Version != version ||
		res.BundleID != headerBundleID ||
		res.ArchiveSHA256 != headerSHA ||
		res.KeyID != forensics.EvidenceKeyID(signingKey) ||
		res.FileCount != 7 {
		return nil, fmt.Errorf("unexpected verify result: valid=%t signed=%t sig_ok=%t source=%q ver=%q files=%d",
			res.Valid, res.Signed, res.SignatureVerified, res.Source, res.Version, res.FileCount)
	}

	// 4. Flip 1 byte of the archive and verify cryptographic tamper rejection.
	tampered := bytes.Clone(body)
	tampered[len(tampered)/2] ^= 0x01
	tRes, tErr := forensics.VerifyEvidenceBundle(tampered, forensics.EvidenceVerifyOptions{
		Key:           signingKey,
		RequireSigned: true,
	})
	if tErr == nil || tRes.Valid {
		return nil, errors.New("1-byte tampered evidence bundle was not rejected")
	}

	// 5. Verify wrong signing key is cryptographically rejected with ErrEvidenceSignatureInvalid.
	wrongKey := bytes.Clone(signingKey)
	defer clear(wrongKey)
	wrongKey[0] ^= 0xff
	wRes, wErr := forensics.VerifyEvidenceBundle(body, forensics.EvidenceVerifyOptions{
		Key:           wrongKey,
		RequireSigned: true,
	})
	if !errors.Is(wErr, forensics.ErrEvidenceSignatureInvalid) || wRes.Valid || wRes.SignatureVerified {
		return nil, fmt.Errorf("wrong key verification unexpectedly got err=%v valid=%t sig_ok=%t", wErr, wRes.Valid, wRes.SignatureVerified)
	}

	// 6. Extract campaign IDs from verified snapshot.json for per-campaign coverage attribution.
	return extractSnapshotCampaignIDsFromEvidence(body)
}

func extractSnapshotCampaignIDsFromEvidence(archive []byte) (map[string]bool, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open verified bundle gzip: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(io.LimitReader(gz, forensics.MaxEvidenceTotalBytes+1))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read verified bundle tar: %w", err)
		}
		if hdr.Name != "snapshot.json" {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(tr, forensics.MaxEvidenceSingleFileBytes+1))
		if err != nil {
			return nil, fmt.Errorf("read snapshot.json: %w", err)
		}
		var snapDoc struct {
			Active []struct {
				ID string `json:"id"`
			} `json:"active"`
			Recent []struct {
				ID string `json:"id"`
			} `json:"recent"`
		}
		if err := json.Unmarshal(raw, &snapDoc); err != nil {
			return nil, fmt.Errorf("parse snapshot.json: %w", err)
		}
		ids := make(map[string]bool, len(snapDoc.Active)+len(snapDoc.Recent))
		for _, c := range snapDoc.Active {
			if c.ID != "" {
				ids[c.ID] = true
			}
		}
		for _, c := range snapDoc.Recent {
			if c.ID != "" {
				ids[c.ID] = true
			}
		}
		return ids, nil
	}
	return nil, errors.New("verified evidence bundle missing snapshot.json")
}

func verifySimMitigations(ctx context.Context, client *http.Client, baseURL, bearerKey, sampleIP string) error {
	mitURL := baseURL + "/control/mitigations"

	// 1. Pre-Auth gate must reject unauthenticated requests with 401 and zero mitigation header leakage.
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, mitURL+"?format=nginx", nil)
	if err != nil {
		return fmt.Errorf("build unauth request: %w", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		return fmt.Errorf("unauth request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(unauthResp.Body, 4096))
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("unauthenticated mitigation status=%d, want 401", unauthResp.StatusCode)
	}
	if unauthResp.Header.Get("X-Ouroboros-Mitigation-Format") != "" ||
		unauthResp.Header.Get("X-Ouroboros-Mitigation-Rules") != "" ||
		unauthResp.Header.Get("ETag") != "" {
		return errors.New("unauthenticated response leaked mitigation headers")
	}

	// 2. Authenticated invalid/missing format query must fail closed with 400.
	for _, badQuery := range []string{"?format=invalid", ""} {
		badReq, err := http.NewRequestWithContext(ctx, http.MethodGet, mitURL+badQuery, nil)
		if err != nil {
			return fmt.Errorf("build invalid query request (%q): %w", badQuery, err)
		}
		badReq.Header.Set("Authorization", "Bearer "+bearerKey)
		badResp, err := client.Do(badReq)
		if err != nil {
			return fmt.Errorf("invalid query request (%q) failed: %w", badQuery, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(badResp.Body, 4096))
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			return fmt.Errorf("invalid mitigation query %q status=%d, want 400", badQuery, badResp.StatusCode)
		}
		if badResp.Header.Get("X-Ouroboros-Mitigation-Format") != "" {
			return fmt.Errorf("invalid mitigation query %q leaked format header", badQuery)
		}
	}

	// 3. Authenticated 4-format GET 200 + headers + body markers + If-None-Match 304 verification.
	formats := []struct {
		name         string
		contentType  string
		filenamePart string
		markers      []string
	}{
		{
			name:         console.MitigationFormatNginx,
			contentType:  "text/plain; charset=utf-8",
			filenamePart: "ouroboros-mitigation-nginx.conf",
			markers: []string{
				"Ouroboros " + version,
				"geo $remote_addr $ouroboros_blocked_ip",
				"upstream ouroboros_decoy_upstream",
				"location /",
			},
		},
		{
			name:         console.MitigationFormatEnvoy,
			contentType:  "application/yaml; charset=utf-8",
			filenamePart: "ouroboros-mitigation-envoy.yaml",
			markers: []string{
				"Ouroboros " + version,
				"envoy.filters.http.rbac",
				"action: DENY",
				"ouroboros_decoy_upstream",
				"prod_origin_cluster",
			},
		},
		{
			name:         console.MitigationFormatK8sNetPol,
			contentType:  "application/yaml; charset=utf-8",
			filenamePart: "ouroboros-mitigation-netpol.yaml",
			markers: []string{
				"Ouroboros " + version,
				"apiVersion: networking.k8s.io/v1",
				"kind: NetworkPolicy",
				`"169.254.169.254/32"`,
			},
		},
		{
			name:         console.MitigationFormatModSec,
			contentType:  "text/plain; charset=utf-8",
			filenamePart: "ouroboros-mitigation-modsec.conf",
			markers: []string{
				"Ouroboros " + version,
				"SecRule REMOTE_ADDR",
				"id:9900001",
			},
		},
	}

	var nginxETag, nginxRules string
	for _, f := range formats {
		target := mitURL + "?format=" + f.name

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return fmt.Errorf("build GET %s request: %w", f.name, err)
		}
		req.Header.Set("Authorization", "Bearer "+bearerKey)
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("GET %s failed: %w", f.name, err)
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		_ = resp.Body.Close()
		if rerr != nil {
			return fmt.Errorf("read GET %s body: %w", f.name, rerr)
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET %s status=%d, want 200", f.name, resp.StatusCode)
		}
		if gotFmt := resp.Header.Get("X-Ouroboros-Mitigation-Format"); gotFmt != f.name {
			return fmt.Errorf("GET %s X-Ouroboros-Mitigation-Format=%q, want %q", f.name, gotFmt, f.name)
		}
		rulesHdr := resp.Header.Get("X-Ouroboros-Mitigation-Rules")
		rulesCount, perr := strconv.Atoi(rulesHdr)
		if perr != nil || rulesCount < 1 {
			return fmt.Errorf("GET %s X-Ouroboros-Mitigation-Rules=%q, want >=1", f.name, rulesHdr)
		}
		etag := resp.Header.Get("ETag")
		wantETagPrefix := `W/"mitig-v1-` + f.name + `-`
		if !strings.HasPrefix(etag, wantETagPrefix) || !strings.HasSuffix(etag, `"`) {
			return fmt.Errorf("GET %s ETag=%q, want prefix %q", f.name, etag, wantETagPrefix)
		}
		if gotCT := resp.Header.Get("Content-Type"); gotCT != f.contentType {
			return fmt.Errorf("GET %s Content-Type=%q, want %q", f.name, gotCT, f.contentType)
		}
		if gotCD := resp.Header.Get("Content-Disposition"); !strings.Contains(gotCD, f.filenamePart) {
			return fmt.Errorf("GET %s Content-Disposition=%q missing %q", f.name, gotCD, f.filenamePart)
		}
		if len(body) == 0 || bytes.IndexByte(body, 0) >= 0 {
			return fmt.Errorf("GET %s invalid body (len=%d)", f.name, len(body))
		}
		bodyStr := string(body)
		for _, m := range f.markers {
			if !strings.Contains(bodyStr, m) {
				return fmt.Errorf("GET %s body missing required marker %q", f.name, m)
			}
		}
		if sampleIP != "" && !strings.Contains(bodyStr, sampleIP) {
			return fmt.Errorf("GET %s body missing hostile campaign IP %q", f.name, sampleIP)
		}
		if f.name == console.MitigationFormatNginx && !checkBalancedBraces(body) {
			return errors.New("GET nginx body has unbalanced braces")
		}
		if f.name == console.MitigationFormatNginx {
			nginxETag = etag
			nginxRules = rulesHdr
		}

		// Conditional If-None-Match must return 304 Not Modified with empty body and matching headers.
		condReq, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return fmt.Errorf("build conditional GET %s: %w", f.name, err)
		}
		condReq.Header.Set("Authorization", "Bearer "+bearerKey)
		condReq.Header.Set("If-None-Match", etag)
		condResp, err := client.Do(condReq)
		if err != nil {
			return fmt.Errorf("conditional GET %s failed: %w", f.name, err)
		}
		condBody, crerr := io.ReadAll(io.LimitReader(condResp.Body, 4096))
		_ = condResp.Body.Close()
		if crerr != nil {
			return fmt.Errorf("read conditional GET %s body: %w", f.name, crerr)
		}
		if condResp.StatusCode != http.StatusNotModified {
			return fmt.Errorf("conditional GET %s status=%d, want 304", f.name, condResp.StatusCode)
		}
		if len(condBody) != 0 {
			return fmt.Errorf("conditional GET %s 304 returned %d bytes, want 0", f.name, len(condBody))
		}
		if condResp.Header.Get("ETag") != etag ||
			condResp.Header.Get("X-Ouroboros-Mitigation-Format") != f.name ||
			condResp.Header.Get("X-Ouroboros-Mitigation-Rules") != rulesHdr {
			return fmt.Errorf("conditional GET %s 304 headers mismatch: etag=%q fmt=%q rules=%q",
				f.name, condResp.Header.Get("ETag"), condResp.Header.Get("X-Ouroboros-Mitigation-Format"), condResp.Header.Get("X-Ouroboros-Mitigation-Rules"))
		}
	}

	// 4. HEAD /control/mitigations?format=nginx must return 200 with empty body and not bump export metrics.
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, mitURL+"?format="+console.MitigationFormatNginx, nil)
	if err != nil {
		return fmt.Errorf("build HEAD nginx request: %w", err)
	}
	headReq.Header.Set("Authorization", "Bearer "+bearerKey)
	headResp, err := client.Do(headReq)
	if err != nil {
		return fmt.Errorf("HEAD nginx failed: %w", err)
	}
	headBody, hrerr := io.ReadAll(io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()
	if hrerr != nil {
		return fmt.Errorf("read HEAD nginx body: %w", hrerr)
	}
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 ||
		headResp.Header.Get("ETag") != nginxETag ||
		headResp.Header.Get("X-Ouroboros-Mitigation-Format") != console.MitigationFormatNginx ||
		headResp.Header.Get("X-Ouroboros-Mitigation-Rules") != nginxRules {
		return fmt.Errorf("HEAD nginx unexpected response: status=%d bodyLen=%d etag=%q fmt=%q rules=%q",
			headResp.StatusCode, len(headBody), headResp.Header.Get("ETag"), headResp.Header.Get("X-Ouroboros-Mitigation-Format"), headResp.Header.Get("X-Ouroboros-Mitigation-Rules"))
	}

	return nil
}

func checkBalancedBraces(b []byte) bool {
	depth := 0
	for _, c := range b {
		switch c {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func verifySimAgentProfiles(ctx context.Context, client *http.Client, baseURL, bearerKey, sampleCampaignID string, expectedCampaigns int) (map[string]bool, error) {
	profURL := baseURL + "/control/agent-profiles"

	// 1. Pre-Auth gate must reject unauthenticated requests with 401 and zero profile header leakage.
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, profURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build unauth request: %w", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		return nil, fmt.Errorf("unauth request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(unauthResp.Body, 4096))
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		return nil, fmt.Errorf("unauthenticated agent-profiles status=%d, want 401", unauthResp.StatusCode)
	}
	if unauthResp.Header.Get("ETag") != "" || unauthResp.Header.Get("X-Ouroboros-Autonomous-Agents") != "" {
		return nil, errors.New("unauthenticated agent-profiles response leaked headers")
	}

	// 2. Method gate must reject POST with 405 Method Not Allowed and Allow: GET, HEAD.
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, profURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build POST request: %w", err)
	}
	postReq.Header.Set("Authorization", "Bearer "+bearerKey)
	postResp, err := client.Do(postReq)
	if err != nil {
		return nil, fmt.Errorf("POST agent-profiles failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(postResp.Body, 4096))
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		return nil, fmt.Errorf("POST agent-profiles status=%d, want 405", postResp.StatusCode)
	}
	if gotAllow := postResp.Header.Get("Allow"); gotAllow != "GET, HEAD" {
		return nil, fmt.Errorf("POST agent-profiles Allow=%q, want \"GET, HEAD\"", gotAllow)
	}
	if postResp.Header.Get("ETag") != "" || postResp.Header.Get("X-Ouroboros-Autonomous-Agents") != "" {
		return nil, errors.New("POST agent-profiles response leaked headers")
	}

	// 3. Query validation gate must reject invalid queries with 400 and zero header leakage.
	for _, badQuery := range []string{"?foo=1", "?campaign=", "?campaign=bad%20id"} {
		badReq, err := http.NewRequestWithContext(ctx, http.MethodGet, profURL+badQuery, nil)
		if err != nil {
			return nil, fmt.Errorf("build invalid query request (%q): %w", badQuery, err)
		}
		badReq.Header.Set("Authorization", "Bearer "+bearerKey)
		badResp, err := client.Do(badReq)
		if err != nil {
			return nil, fmt.Errorf("invalid query request (%q) failed: %w", badQuery, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(badResp.Body, 4096))
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			return nil, fmt.Errorf("invalid agent-profiles query %q status=%d, want 400", badQuery, badResp.StatusCode)
		}
		if badResp.Header.Get("ETag") != "" || badResp.Header.Get("X-Ouroboros-Autonomous-Agents") != "" {
			return nil, fmt.Errorf("invalid agent-profiles query %q leaked headers", badQuery)
		}
	}

	// 4. Authenticated HEAD /control/agent-profiles must return 200 with empty body and canonical headers.
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, profURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build HEAD request: %w", err)
	}
	headReq.Header.Set("Authorization", "Bearer "+bearerKey)
	headResp, err := client.Do(headReq)
	if err != nil {
		return nil, fmt.Errorf("HEAD agent-profiles failed: %w", err)
	}
	headBody, herr := io.ReadAll(io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()
	if herr != nil {
		return nil, fmt.Errorf("read HEAD body: %w", herr)
	}
	headETag := headResp.Header.Get("ETag")
	headAutoHdr := headResp.Header.Get("X-Ouroboros-Autonomous-Agents")
	headAutoCount, headAutoErr := strconv.Atoi(headAutoHdr)
	headContentLen, headCLErr := strconv.Atoi(headResp.Header.Get("Content-Length"))
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 ||
		!strings.HasPrefix(headETag, `W/"profiles-v1-`) || !strings.HasSuffix(headETag, `"`) ||
		headResp.Header.Get("Content-Type") != "application/json; charset=utf-8" ||
		headCLErr != nil || headContentLen <= 0 ||
		headAutoErr != nil || headAutoCount < 1 {
		return nil, fmt.Errorf("HEAD agent-profiles unexpected response: status=%d bodyLen=%d etag=%q ct=%q cl=%q auto=%q",
			headResp.StatusCode, len(headBody), headETag, headResp.Header.Get("Content-Type"), headResp.Header.Get("Content-Length"), headAutoHdr)
	}

	// 5. Authenticated GET /control/agent-profiles -> 200 OK with schema ouroboros-agent-profile-v1.
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, profURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build GET request: %w", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+bearerKey)
	getResp, err := client.Do(getReq)
	if err != nil {
		return nil, fmt.Errorf("GET agent-profiles failed: %w", err)
	}
	body, rerr := io.ReadAll(io.LimitReader(getResp.Body, maxResponseBodyBytes))
	_ = getResp.Body.Close()
	if rerr != nil {
		return nil, fmt.Errorf("read GET agent-profiles body: %w", rerr)
	}
	if getResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET agent-profiles status=%d, want 200", getResp.StatusCode)
	}
	if gotCT := getResp.Header.Get("Content-Type"); gotCT != "application/json; charset=utf-8" {
		return nil, fmt.Errorf("GET agent-profiles Content-Type=%q, want application/json; charset=utf-8", gotCT)
	}
	allETag := getResp.Header.Get("ETag")
	if allETag != headETag {
		return nil, fmt.Errorf("GET agent-profiles ETag=%q != HEAD ETag=%q", allETag, headETag)
	}

	var rep engine.AgentProfileReport
	if err := json.Unmarshal(body, &rep); err != nil {
		return nil, fmt.Errorf("decode GET agent-profiles JSON: %w", err)
	}
	if rep.SchemaVersion != engine.AgentProfileSchemaVersion {
		return nil, fmt.Errorf("schema_version=%q, want %q", rep.SchemaVersion, engine.AgentProfileSchemaVersion)
	}
	if rep.Version != version {
		return nil, fmt.Errorf("report version=%q, want %q", rep.Version, version)
	}
	if rep.CampaignFilter != "" {
		return nil, fmt.Errorf("unexpected campaign_filter=%q on unfiltered GET", rep.CampaignFilter)
	}
	if rep.Summary.TotalCampaigns != len(rep.Profiles) || rep.Summary.TotalCampaigns < expectedCampaigns {
		return nil, fmt.Errorf("summary total_campaigns=%d profiles=%d, want >=%d", rep.Summary.TotalCampaigns, len(rep.Profiles), expectedCampaigns)
	}
	if len(rep.Summary.ArchetypeCounts) != 5 {
		return nil, fmt.Errorf("archetype_counts keys=%d, want 5", len(rep.Summary.ArchetypeCounts))
	}
	if rep.Summary.AutonomousAgents < 1 {
		return nil, fmt.Errorf("summary.autonomous_agents=%d, want >=1", rep.Summary.AutonomousAgents)
	}
	if gotAuto := getResp.Header.Get("X-Ouroboros-Autonomous-Agents"); gotAuto != strconv.Itoa(rep.Summary.AutonomousAgents) {
		return nil, fmt.Errorf("X-Ouroboros-Autonomous-Agents=%q, want %d", gotAuto, rep.Summary.AutonomousAgents)
	}

	campaignIDs := make(map[string]bool, len(rep.Profiles))
	hasAutonomousSim := false
	for i, p := range rep.Profiles {
		if p.CampaignID == "" || p.Archetype == "" || p.Stage == "" ||
			p.RecommendedFriction == "" || p.RecommendedTier == "" || p.RecommendedAction == "" {
			return nil, fmt.Errorf("profile[%d] missing required metadata: %+v", i, p)
		}
		if p.AutonomyScore < 0 || p.AutonomyScore > 100 || p.ThreatScore < 0 || p.ThreatScore > 100 {
			return nil, fmt.Errorf("profile[%d] score out of bounds: autonomy=%d threat=%d", i, p.AutonomyScore, p.ThreatScore)
		}
		if p.AutonomyScore >= engine.AutonomousAgentThreshold && p.Autonomous {
			hasAutonomousSim = true
		}
		if i > 0 {
			prev := rep.Profiles[i-1]
			if prev.AutonomyScore < p.AutonomyScore ||
				(prev.AutonomyScore == p.AutonomyScore && prev.ThreatScore < p.ThreatScore) ||
				(prev.AutonomyScore == p.AutonomyScore && prev.ThreatScore == p.ThreatScore && prev.CampaignID > p.CampaignID) {
				return nil, fmt.Errorf("profiles not canonically sorted at index %d (%s vs %s)", i, prev.CampaignID, p.CampaignID)
			}
		}
		campaignIDs[p.CampaignID] = true
	}
	if !hasAutonomousSim {
		return nil, fmt.Errorf("no simulated campaign reached autonomy_score >= %d (max=%d)", engine.AutonomousAgentThreshold, rep.Summary.MaxAutonomyScore)
	}

	// 6. Conditional If-None-Match on unfiltered endpoint must return 304 Not Modified with empty body.
	condReq, err := http.NewRequestWithContext(ctx, http.MethodGet, profURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build conditional GET request: %w", err)
	}
	condReq.Header.Set("Authorization", "Bearer "+bearerKey)
	condReq.Header.Set("If-None-Match", allETag)
	condResp, err := client.Do(condReq)
	if err != nil {
		return nil, fmt.Errorf("conditional GET agent-profiles failed: %w", err)
	}
	condBody, crerr := io.ReadAll(io.LimitReader(condResp.Body, 4096))
	_ = condResp.Body.Close()
	if crerr != nil {
		return nil, fmt.Errorf("read conditional GET body: %w", crerr)
	}
	if condResp.StatusCode != http.StatusNotModified || len(condBody) != 0 || condResp.Header.Get("ETag") != allETag {
		return nil, fmt.Errorf("conditional GET agent-profiles unexpected: status=%d bodyLen=%d etag=%q (want 304, 0, %q)",
			condResp.StatusCode, len(condBody), condResp.Header.Get("ETag"), allETag)
	}

	// 7. Authenticated ?campaign=<id> precise filter + query-scoped ETag + If-None-Match 304.
	targetCID := sampleCampaignID
	if targetCID == "" && len(rep.Profiles) > 0 {
		targetCID = rep.Profiles[0].CampaignID
	}
	if targetCID == "" {
		return nil, errors.New("no campaign ID available for ?campaign= filter verification")
	}
	filterURL := profURL + "?campaign=" + targetCID
	filtReq, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build filtered GET request: %w", err)
	}
	filtReq.Header.Set("Authorization", "Bearer "+bearerKey)
	filtResp, err := client.Do(filtReq)
	if err != nil {
		return nil, fmt.Errorf("filtered GET agent-profiles failed: %w", err)
	}
	filtBody, frerr := io.ReadAll(io.LimitReader(filtResp.Body, maxResponseBodyBytes))
	_ = filtResp.Body.Close()
	if frerr != nil {
		return nil, fmt.Errorf("read filtered GET body: %w", frerr)
	}
	if filtResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("filtered GET ?campaign=%s status=%d, want 200", targetCID, filtResp.StatusCode)
	}
	filtETag := filtResp.Header.Get("ETag")
	if !strings.HasPrefix(filtETag, `W/"profiles-v1-`) || !strings.HasSuffix(filtETag, `"`) || filtETag == allETag {
		return nil, fmt.Errorf("filtered GET ETag=%q not query-scoped (unfiltered=%q)", filtETag, allETag)
	}
	var filtRep engine.AgentProfileReport
	if err := json.Unmarshal(filtBody, &filtRep); err != nil {
		return nil, fmt.Errorf("decode filtered agent-profiles JSON: %w", err)
	}
	if filtRep.SchemaVersion != engine.AgentProfileSchemaVersion ||
		filtRep.Version != version ||
		filtRep.CampaignFilter != targetCID ||
		filtRep.Summary.TotalCampaigns != 1 ||
		len(filtRep.Profiles) != 1 ||
		filtRep.Profiles[0].CampaignID != targetCID {
		return nil, fmt.Errorf("filtered GET ?campaign=%s unexpected report: schema=%q ver=%q filter=%q total=%d len=%d",
			targetCID, filtRep.SchemaVersion, filtRep.Version, filtRep.CampaignFilter, filtRep.Summary.TotalCampaigns, len(filtRep.Profiles))
	}
	if gotAuto := filtResp.Header.Get("X-Ouroboros-Autonomous-Agents"); gotAuto != strconv.Itoa(filtRep.Summary.AutonomousAgents) {
		return nil, fmt.Errorf("filtered X-Ouroboros-Autonomous-Agents=%q, want %d", gotAuto, filtRep.Summary.AutonomousAgents)
	}

	filtCondReq, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build filtered conditional GET request: %w", err)
	}
	filtCondReq.Header.Set("Authorization", "Bearer "+bearerKey)
	filtCondReq.Header.Set("If-None-Match", filtETag)
	filtCondResp, err := client.Do(filtCondReq)
	if err != nil {
		return nil, fmt.Errorf("filtered conditional GET failed: %w", err)
	}
	filtCondBody, fcrerr := io.ReadAll(io.LimitReader(filtCondResp.Body, 4096))
	_ = filtCondResp.Body.Close()
	if fcrerr != nil {
		return nil, fmt.Errorf("read filtered conditional GET body: %w", fcrerr)
	}
	if filtCondResp.StatusCode != http.StatusNotModified || len(filtCondBody) != 0 || filtCondResp.Header.Get("ETag") != filtETag {
		return nil, fmt.Errorf("filtered conditional GET unexpected: status=%d bodyLen=%d etag=%q (want 304, 0, %q)",
			filtCondResp.StatusCode, len(filtCondBody), filtCondResp.Header.Get("ETag"), filtETag)
	}

	return campaignIDs, nil
}

func verifySimSARIF(ctx context.Context, client *http.Client, baseURL, bearerKey, sampleCampaignID string, expectedCampaigns int) (map[string]bool, bool, error) {
	const maxSimSARIFBodyBytes = 16 << 20
	sarifURL := baseURL + "/control/export/sarif.json"

	// 1. Pre-Auth gate must reject unauthenticated requests with 401 and zero SARIF/ETag header leakage.
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sarifURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build unauth request: %w", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		return nil, false, fmt.Errorf("unauth request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(unauthResp.Body, 4096))
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		return nil, false, fmt.Errorf("unauthenticated sarif status=%d, want 401", unauthResp.StatusCode)
	}
	if unauthResp.Header.Get("ETag") != "" ||
		unauthResp.Header.Get("X-Ouroboros-SARIF-Results") != "" ||
		unauthResp.Header.Get("Content-Disposition") != "" {
		return nil, false, errors.New("unauthenticated sarif response leaked headers")
	}

	// 2. Method gate must reject POST with 405 Method Not Allowed and Allow: GET, HEAD.
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, sarifURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build POST request: %w", err)
	}
	postReq.Header.Set("Authorization", "Bearer "+bearerKey)
	postResp, err := client.Do(postReq)
	if err != nil {
		return nil, false, fmt.Errorf("POST sarif failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(postResp.Body, 4096))
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		return nil, false, fmt.Errorf("POST sarif status=%d, want 405", postResp.StatusCode)
	}
	if gotAllow := postResp.Header.Get("Allow"); gotAllow != "GET, HEAD" {
		return nil, false, fmt.Errorf("POST sarif Allow=%q, want \"GET, HEAD\"", gotAllow)
	}
	if postResp.Header.Get("ETag") != "" ||
		postResp.Header.Get("X-Ouroboros-SARIF-Results") != "" ||
		postResp.Header.Get("Content-Disposition") != "" {
		return nil, false, errors.New("POST sarif response leaked headers")
	}

	// 3. Query validation gate must reject invalid queries with 400 and zero header leakage.
	for _, badQuery := range []string{"?foo=1", "?campaign=", "?campaign=bad%20id"} {
		badReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sarifURL+badQuery, nil)
		if err != nil {
			return nil, false, fmt.Errorf("build invalid query request (%q): %w", badQuery, err)
		}
		badReq.Header.Set("Authorization", "Bearer "+bearerKey)
		badResp, err := client.Do(badReq)
		if err != nil {
			return nil, false, fmt.Errorf("invalid query request (%q) failed: %w", badQuery, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(badResp.Body, 4096))
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			return nil, false, fmt.Errorf("invalid sarif query %q status=%d, want 400", badQuery, badResp.StatusCode)
		}
		if badResp.Header.Get("ETag") != "" ||
			badResp.Header.Get("X-Ouroboros-SARIF-Results") != "" ||
			badResp.Header.Get("Content-Disposition") != "" {
			return nil, false, fmt.Errorf("invalid sarif query %q leaked headers", badQuery)
		}
	}

	// 4. Authenticated HEAD /control/export/sarif.json must return 200 with empty body and canonical headers (without incrementing export counter).
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, sarifURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build HEAD request: %w", err)
	}
	headReq.Header.Set("Authorization", "Bearer "+bearerKey)
	headResp, err := client.Do(headReq)
	if err != nil {
		return nil, false, fmt.Errorf("HEAD sarif failed: %w", err)
	}
	headBody, herr := io.ReadAll(io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()
	if herr != nil {
		return nil, false, fmt.Errorf("read HEAD body: %w", herr)
	}
	headETag := headResp.Header.Get("ETag")
	headResHdr := headResp.Header.Get("X-Ouroboros-SARIF-Results")
	headResCount, headResErr := strconv.Atoi(headResHdr)
	headContentLen, headCLErr := strconv.Atoi(headResp.Header.Get("Content-Length"))
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 ||
		!strings.HasPrefix(headETag, `W/"sarif-v1-`) || !strings.HasSuffix(headETag, `"`) ||
		headResp.Header.Get("Content-Type") != console.SARIFMediaType ||
		!strings.Contains(headResp.Header.Get("Content-Disposition"), "ouroboros-active-defense.sarif.json") ||
		headCLErr != nil || headContentLen <= 0 ||
		headResErr != nil || headResCount <= 0 {
		return nil, false, fmt.Errorf("HEAD sarif unexpected response: status=%d bodyLen=%d etag=%q ct=%q cd=%q cl=%q results=%q",
			headResp.StatusCode, len(headBody), headETag, headResp.Header.Get("Content-Type"), headResp.Header.Get("Content-Disposition"), headResp.Header.Get("Content-Length"), headResHdr)
	}

	// 5. Authenticated GET /control/export/sarif.json (GET 200 #1) -> 200 OK + cross-package forensics.ValidateSARIF.
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sarifURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build GET request: %w", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+bearerKey)
	getResp, err := client.Do(getReq)
	if err != nil {
		return nil, false, fmt.Errorf("GET sarif failed: %w", err)
	}
	body, rerr := io.ReadAll(io.LimitReader(getResp.Body, maxSimSARIFBodyBytes+1))
	_ = getResp.Body.Close()
	if rerr != nil {
		return nil, false, fmt.Errorf("read GET sarif body: %w", rerr)
	}
	if getResp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("GET sarif status=%d, want 200", getResp.StatusCode)
	}
	if len(body) == 0 || len(body) > maxSimSARIFBodyBytes {
		return nil, false, fmt.Errorf("GET sarif unexpected body size=%d", len(body))
	}
	if gotCT := getResp.Header.Get("Content-Type"); gotCT != console.SARIFMediaType {
		return nil, false, fmt.Errorf("GET sarif Content-Type=%q, want %q", gotCT, console.SARIFMediaType)
	}
	if gotCD := getResp.Header.Get("Content-Disposition"); !strings.Contains(gotCD, "ouroboros-active-defense.sarif.json") {
		return nil, false, fmt.Errorf("GET sarif Content-Disposition=%q missing filename", gotCD)
	}
	allETag := getResp.Header.Get("ETag")
	if allETag != headETag {
		return nil, false, fmt.Errorf("GET sarif ETag=%q != HEAD ETag=%q", allETag, headETag)
	}
	if len(body) != headContentLen {
		return nil, false, fmt.Errorf("GET sarif body len=%d != HEAD Content-Length=%d", len(body), headContentLen)
	}
	if err := forensics.ValidateSARIF(body); err != nil {
		return nil, false, fmt.Errorf("forensics.ValidateSARIF(unfiltered) failed: %w", err)
	}

	var doc forensics.SARIFLog
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false, fmt.Errorf("decode GET sarif JSON: %w", err)
	}
	if len(doc.Runs) != 1 {
		return nil, false, fmt.Errorf("GET sarif runs=%d, want 1", len(doc.Runs))
	}
	run := doc.Runs[0]
	if run.Tool.Driver.Version != version {
		return nil, false, fmt.Errorf("GET sarif tool.driver.version=%q, want %q", run.Tool.Driver.Version, version)
	}
	if run.Properties.SchemaVersion != console.SARIFSchemaVersion || run.Properties.Source != "console_live" {
		return nil, false, fmt.Errorf("GET sarif properties schema=%q source=%q, want %q/console_live",
			run.Properties.SchemaVersion, run.Properties.Source, console.SARIFSchemaVersion)
	}
	if run.Properties.CampaignFilter != "" {
		return nil, false, fmt.Errorf("GET sarif unexpected campaignFilter=%q on unfiltered request", run.Properties.CampaignFilter)
	}
	if run.Properties.CampaignsTotal < expectedCampaigns {
		return nil, false, fmt.Errorf("GET sarif campaignsTotal=%d, want >=%d", run.Properties.CampaignsTotal, expectedCampaigns)
	}
	if len(run.Results) == 0 || run.Properties.ResultsTotal != len(run.Results) {
		return nil, false, fmt.Errorf("GET sarif results len=%d total=%d, want >0 and equal", len(run.Results), run.Properties.ResultsTotal)
	}
	if gotResHdr := getResp.Header.Get("X-Ouroboros-SARIF-Results"); gotResHdr != strconv.Itoa(len(run.Results)) || gotResHdr != headResHdr {
		return nil, false, fmt.Errorf("GET sarif X-Ouroboros-SARIF-Results=%q (head=%q), want %d", gotResHdr, headResHdr, len(run.Results))
	}

	campaignIDs := make(map[string]bool, expectedCampaigns)
	for _, res := range run.Results {
		if res.Properties.CampaignID != "" {
			campaignIDs[res.Properties.CampaignID] = true
		}
	}

	// 6. Conditional If-None-Match on unfiltered endpoint must return 304 Not Modified without incrementing export counter.
	condReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sarifURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build conditional GET request: %w", err)
	}
	condReq.Header.Set("Authorization", "Bearer "+bearerKey)
	condReq.Header.Set("If-None-Match", allETag)
	condResp, err := client.Do(condReq)
	if err != nil {
		return nil, false, fmt.Errorf("conditional GET sarif failed: %w", err)
	}
	condBody, crerr := io.ReadAll(io.LimitReader(condResp.Body, 4096))
	_ = condResp.Body.Close()
	if crerr != nil {
		return nil, false, fmt.Errorf("read conditional GET body: %w", crerr)
	}
	if condResp.StatusCode != http.StatusNotModified || len(condBody) != 0 || condResp.Header.Get("ETag") != allETag {
		return nil, false, fmt.Errorf("conditional GET sarif unexpected: status=%d bodyLen=%d etag=%q (want 304, 0, %q)",
			condResp.StatusCode, len(condBody), condResp.Header.Get("ETag"), allETag)
	}

	// 7. Authenticated ?campaign=<id> precise filter (GET 200 #2) + cross-package validation + query-scoped ETag + 304.
	targetCID := sampleCampaignID
	if targetCID == "" && len(run.Results) > 0 {
		targetCID = run.Results[0].Properties.CampaignID
	}
	if targetCID == "" {
		return nil, false, errors.New("no campaign ID available for ?campaign= SARIF filter verification")
	}
	filterURL := sarifURL + "?campaign=" + targetCID
	filtReq, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build filtered GET request: %w", err)
	}
	filtReq.Header.Set("Authorization", "Bearer "+bearerKey)
	filtResp, err := client.Do(filtReq)
	if err != nil {
		return nil, false, fmt.Errorf("filtered GET sarif failed: %w", err)
	}
	filtBody, frerr := io.ReadAll(io.LimitReader(filtResp.Body, maxSimSARIFBodyBytes+1))
	_ = filtResp.Body.Close()
	if frerr != nil {
		return nil, false, fmt.Errorf("read filtered GET body: %w", frerr)
	}
	if filtResp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("filtered GET ?campaign=%s status=%d, want 200", targetCID, filtResp.StatusCode)
	}
	if gotCT := filtResp.Header.Get("Content-Type"); gotCT != console.SARIFMediaType {
		return nil, false, fmt.Errorf("filtered GET sarif Content-Type=%q, want %q", gotCT, console.SARIFMediaType)
	}
	filtETag := filtResp.Header.Get("ETag")
	if !strings.HasPrefix(filtETag, `W/"sarif-v1-`) || !strings.HasSuffix(filtETag, `"`) || filtETag == allETag {
		return nil, false, fmt.Errorf("filtered GET sarif ETag=%q not query-scoped (unfiltered=%q)", filtETag, allETag)
	}
	if err := forensics.ValidateSARIF(filtBody); err != nil {
		return nil, false, fmt.Errorf("forensics.ValidateSARIF(filtered) failed: %w", err)
	}
	var filtDoc forensics.SARIFLog
	if err := json.Unmarshal(filtBody, &filtDoc); err != nil {
		return nil, false, fmt.Errorf("decode filtered sarif JSON: %w", err)
	}
	if len(filtDoc.Runs) != 1 {
		return nil, false, fmt.Errorf("filtered GET sarif runs=%d, want 1", len(filtDoc.Runs))
	}
	filtRun := filtDoc.Runs[0]
	if filtRun.Tool.Driver.Version != version ||
		filtRun.Properties.SchemaVersion != console.SARIFSchemaVersion ||
		filtRun.Properties.Source != "console_live" ||
		filtRun.Properties.CampaignFilter != targetCID ||
		filtRun.Properties.CampaignsTotal != 1 ||
		len(filtRun.Results) == 0 {
		return nil, false, fmt.Errorf("filtered GET ?campaign=%s unexpected sarif run: ver=%q schema=%q filter=%q campaigns=%d results=%d",
			targetCID, filtRun.Tool.Driver.Version, filtRun.Properties.SchemaVersion, filtRun.Properties.CampaignFilter, filtRun.Properties.CampaignsTotal, len(filtRun.Results))
	}
	if gotResHdr := filtResp.Header.Get("X-Ouroboros-SARIF-Results"); gotResHdr != strconv.Itoa(len(filtRun.Results)) {
		return nil, false, fmt.Errorf("filtered GET X-Ouroboros-SARIF-Results=%q, want %d", gotResHdr, len(filtRun.Results))
	}
	for i, res := range filtRun.Results {
		if res.Properties.CampaignID != targetCID {
			return nil, false, fmt.Errorf("filtered GET sarif result[%d] campaignId=%q, want %q", i, res.Properties.CampaignID, targetCID)
		}
	}

	filtCondReq, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
	if err != nil {
		return nil, false, fmt.Errorf("build filtered conditional GET request: %w", err)
	}
	filtCondReq.Header.Set("Authorization", "Bearer "+bearerKey)
	filtCondReq.Header.Set("If-None-Match", filtETag)
	filtCondResp, err := client.Do(filtCondReq)
	if err != nil {
		return nil, false, fmt.Errorf("filtered conditional GET sarif failed: %w", err)
	}
	filtCondBody, fcrerr := io.ReadAll(io.LimitReader(filtCondResp.Body, 4096))
	_ = filtCondResp.Body.Close()
	if fcrerr != nil {
		return nil, false, fmt.Errorf("read filtered conditional GET body: %w", fcrerr)
	}
	if filtCondResp.StatusCode != http.StatusNotModified || len(filtCondBody) != 0 || filtCondResp.Header.Get("ETag") != filtETag {
		return nil, false, fmt.Errorf("filtered conditional GET sarif unexpected: status=%d bodyLen=%d etag=%q (want 304, 0, %q)",
			filtCondResp.StatusCode, len(filtCondBody), filtCondResp.Header.Get("ETag"), filtETag)
	}

	return campaignIDs, run.Properties.Truncated, nil
}

func lookupNavigatorMeta(items []forensics.AttackNavigatorMetadata, name string) (string, bool) {
	for _, m := range items {
		if m.Name == name {
			return m.Value, true
		}
	}
	return "", false
}

func verifySimNavigator(ctx context.Context, client *http.Client, baseURL, bearerKey, sampleCampaignID string, expectedCampaigns int, expectModbus bool) error {
	const maxSimNavigatorBodyBytes = 16 << 20
	navURL := baseURL + "/control/export/attack-navigator.json"

	// 1. Pre-Auth gate must reject unauthenticated requests with 401 and zero Navigator/ETag header leakage.
	unauthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, navURL, nil)
	if err != nil {
		return fmt.Errorf("build unauth request: %w", err)
	}
	unauthResp, err := client.Do(unauthReq)
	if err != nil {
		return fmt.Errorf("unauth request failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(unauthResp.Body, 4096))
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("unauthenticated navigator status=%d, want 401", unauthResp.StatusCode)
	}
	if unauthResp.Header.Get("ETag") != "" ||
		unauthResp.Header.Get("X-Ouroboros-Navigator-Techniques") != "" ||
		unauthResp.Header.Get("Content-Disposition") != "" {
		return errors.New("unauthenticated navigator response leaked headers")
	}

	// 2. Method gate must reject POST with 405 Method Not Allowed and Allow: GET, HEAD.
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, navURL, nil)
	if err != nil {
		return fmt.Errorf("build POST request: %w", err)
	}
	postReq.Header.Set("Authorization", "Bearer "+bearerKey)
	postResp, err := client.Do(postReq)
	if err != nil {
		return fmt.Errorf("POST navigator failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(postResp.Body, 4096))
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		return fmt.Errorf("POST navigator status=%d, want 405", postResp.StatusCode)
	}
	if gotAllow := postResp.Header.Get("Allow"); gotAllow != "GET, HEAD" {
		return fmt.Errorf("POST navigator Allow=%q, want \"GET, HEAD\"", gotAllow)
	}
	if postResp.Header.Get("ETag") != "" ||
		postResp.Header.Get("X-Ouroboros-Navigator-Techniques") != "" ||
		postResp.Header.Get("Content-Disposition") != "" {
		return errors.New("POST navigator response leaked headers")
	}

	// 3. Hygiene & strict byte-level query gate must reject invalid queries with 400 and zero header leakage.
	for _, badQuery := range []string{"?", "?foo=1", "?campaign=", "?campaign=bad%20id"} {
		badReq, err := http.NewRequestWithContext(ctx, http.MethodGet, navURL+badQuery, nil)
		if err != nil {
			return fmt.Errorf("build invalid query request (%q): %w", badQuery, err)
		}
		badReq.Header.Set("Authorization", "Bearer "+bearerKey)
		badResp, err := client.Do(badReq)
		if err != nil {
			return fmt.Errorf("invalid query request (%q) failed: %w", badQuery, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(badResp.Body, 4096))
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest {
			return fmt.Errorf("invalid navigator query %q status=%d, want 400", badQuery, badResp.StatusCode)
		}
		if badResp.Header.Get("ETag") != "" ||
			badResp.Header.Get("X-Ouroboros-Navigator-Techniques") != "" ||
			badResp.Header.Get("Content-Disposition") != "" {
			return fmt.Errorf("invalid navigator query %q leaked headers", badQuery)
		}
	}

	// 4. Authenticated HEAD /control/export/attack-navigator.json must return 200 with empty body and canonical headers (without incrementing export counter).
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, navURL, nil)
	if err != nil {
		return fmt.Errorf("build HEAD request: %w", err)
	}
	headReq.Header.Set("Authorization", "Bearer "+bearerKey)
	headResp, err := client.Do(headReq)
	if err != nil {
		return fmt.Errorf("HEAD navigator failed: %w", err)
	}
	headBody, herr := io.ReadAll(io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()
	if herr != nil {
		return fmt.Errorf("read HEAD body: %w", herr)
	}
	headETag := headResp.Header.Get("ETag")
	headTechHdr := headResp.Header.Get("X-Ouroboros-Navigator-Techniques")
	headTechCount, headTechErr := strconv.Atoi(headTechHdr)
	headContentLen, headCLErr := strconv.Atoi(headResp.Header.Get("Content-Length"))
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 ||
		!strings.HasPrefix(headETag, `W/"attack-nav-v1-`) || !strings.HasSuffix(headETag, `"`) ||
		headResp.Header.Get("Content-Type") != console.AttackNavigatorMediaType ||
		!strings.Contains(headResp.Header.Get("Content-Disposition"), "ouroboros-attack-navigator.json") ||
		headResp.Header.Get("Cache-Control") != "no-store" ||
		headCLErr != nil || headContentLen <= 0 ||
		headTechErr != nil || headTechCount <= 0 || headTechCount > 14 {
		return fmt.Errorf("HEAD navigator unexpected response: status=%d bodyLen=%d etag=%q ct=%q cd=%q cc=%q cl=%q techs=%q",
			headResp.StatusCode, len(headBody), headETag, headResp.Header.Get("Content-Type"), headResp.Header.Get("Content-Disposition"), headResp.Header.Get("Cache-Control"), headResp.Header.Get("Content-Length"), headTechHdr)
	}

	// 5. Authenticated GET /control/export/attack-navigator.json (GET 200 #1) -> 200 OK + cross-package forensics.ValidateAttackNavigator.
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, navURL, nil)
	if err != nil {
		return fmt.Errorf("build GET request: %w", err)
	}
	getReq.Header.Set("Authorization", "Bearer "+bearerKey)
	getResp, err := client.Do(getReq)
	if err != nil {
		return fmt.Errorf("GET navigator failed: %w", err)
	}
	body, rerr := io.ReadAll(io.LimitReader(getResp.Body, maxSimNavigatorBodyBytes+1))
	_ = getResp.Body.Close()
	if rerr != nil {
		return fmt.Errorf("read GET navigator body: %w", rerr)
	}
	if getResp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET navigator status=%d, want 200", getResp.StatusCode)
	}
	if len(body) == 0 || len(body) > maxSimNavigatorBodyBytes {
		return fmt.Errorf("GET navigator unexpected body size=%d", len(body))
	}
	if gotCT := getResp.Header.Get("Content-Type"); gotCT != console.AttackNavigatorMediaType {
		return fmt.Errorf("GET navigator Content-Type=%q, want %q", gotCT, console.AttackNavigatorMediaType)
	}
	if gotCD := getResp.Header.Get("Content-Disposition"); !strings.Contains(gotCD, "ouroboros-attack-navigator.json") {
		return fmt.Errorf("GET navigator Content-Disposition=%q missing filename", gotCD)
	}
	if gotCC := getResp.Header.Get("Cache-Control"); gotCC != "no-store" {
		return fmt.Errorf("GET navigator Cache-Control=%q, want no-store", gotCC)
	}
	allETag := getResp.Header.Get("ETag")
	if allETag != headETag {
		return fmt.Errorf("GET navigator ETag=%q != HEAD ETag=%q", allETag, headETag)
	}
	if len(body) != headContentLen {
		return fmt.Errorf("GET navigator body len=%d != HEAD Content-Length=%d", len(body), headContentLen)
	}
	if err := forensics.ValidateAttackNavigator(body); err != nil {
		return fmt.Errorf("forensics.ValidateAttackNavigator(unfiltered) failed: %w", err)
	}

	var doc forensics.AttackNavigatorLayer
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("decode GET navigator JSON: %w", err)
	}
	if doc.Versions.Attack != forensics.AttackNavigatorAttackVersion ||
		doc.Versions.Navigator != forensics.AttackNavigatorVersion ||
		doc.Versions.Layer != forensics.AttackNavigatorLayerVersion ||
		doc.Domain != forensics.AttackNavigatorDomain ||
		doc.Sorting != 3 {
		return fmt.Errorf("GET navigator header fields mismatch: versions=%+v domain=%q sorting=%d",
			doc.Versions, doc.Domain, doc.Sorting)
	}
	if len(doc.Techniques) == 0 || len(doc.Techniques) > 14 {
		return fmt.Errorf("GET navigator techniques len=%d, want 1..14", len(doc.Techniques))
	}
	if gotTechHdr := getResp.Header.Get("X-Ouroboros-Navigator-Techniques"); gotTechHdr != strconv.Itoa(len(doc.Techniques)) || gotTechHdr != headTechHdr {
		return fmt.Errorf("GET navigator X-Ouroboros-Navigator-Techniques=%q (head=%q), want %d", gotTechHdr, headTechHdr, len(doc.Techniques))
	}
	if sv, ok := lookupNavigatorMeta(doc.Metadata, "schema_version"); !ok || sv != console.AttackNavigatorSchemaVersion {
		return fmt.Errorf("GET navigator metadata schema_version=%q(ok=%t), want %q", sv, ok, console.AttackNavigatorSchemaVersion)
	}
	if ov, ok := lookupNavigatorMeta(doc.Metadata, "ouroboros_version"); !ok || ov != version {
		return fmt.Errorf("GET navigator metadata ouroboros_version=%q(ok=%t), want %q", ov, ok, version)
	}
	if src, ok := lookupNavigatorMeta(doc.Metadata, "source"); !ok || src != "console_live" {
		return fmt.Errorf("GET navigator metadata source=%q(ok=%t), want console_live", src, ok)
	}
	if cf, ok := lookupNavigatorMeta(doc.Metadata, "campaign_filter"); !ok || cf != "" {
		return fmt.Errorf("GET navigator metadata campaign_filter=%q(ok=%t), want empty", cf, ok)
	}
	if ctRaw, ok := lookupNavigatorMeta(doc.Metadata, "campaigns_total"); !ok {
		return errors.New("GET navigator metadata missing campaigns_total")
	} else if ctVal, cerr := strconv.Atoi(ctRaw); cerr != nil || ctVal < expectedCampaigns {
		return fmt.Errorf("GET navigator metadata campaigns_total=%q, want >=%d", ctRaw, expectedCampaigns)
	}
	wantCov := fmt.Sprintf("%d/14", len(doc.Techniques))
	if cov, ok := lookupNavigatorMeta(doc.Metadata, "techniques_covered"); !ok || cov != wantCov {
		return fmt.Errorf("GET navigator metadata techniques_covered=%q(ok=%t), want %q", cov, ok, wantCov)
	}
	if expectModbus {
		techSet := make(map[string]bool, len(doc.Techniques))
		for _, t := range doc.Techniques {
			techSet[t.TechniqueID] = true
		}
		for _, wantTID := range []string{"T1213", "T1190", "T1078"} {
			if !techSet[wantTID] {
				return fmt.Errorf("GET navigator missing expected Modbus/auth technique %q (got %v)", wantTID, techSet)
			}
		}
	}

	// 6. Conditional If-None-Match on unfiltered endpoint must return 304 Not Modified without incrementing export counter.
	condReq, err := http.NewRequestWithContext(ctx, http.MethodGet, navURL, nil)
	if err != nil {
		return fmt.Errorf("build conditional GET request: %w", err)
	}
	condReq.Header.Set("Authorization", "Bearer "+bearerKey)
	condReq.Header.Set("If-None-Match", allETag)
	condResp, err := client.Do(condReq)
	if err != nil {
		return fmt.Errorf("conditional GET navigator failed: %w", err)
	}
	condBody, crerr := io.ReadAll(io.LimitReader(condResp.Body, 4096))
	_ = condResp.Body.Close()
	if crerr != nil {
		return fmt.Errorf("read conditional GET body: %w", crerr)
	}
	if condResp.StatusCode != http.StatusNotModified || len(condBody) != 0 || condResp.Header.Get("ETag") != allETag {
		return fmt.Errorf("conditional GET navigator unexpected: status=%d bodyLen=%d etag=%q (want 304, 0, %q)",
			condResp.StatusCode, len(condBody), condResp.Header.Get("ETag"), allETag)
	}

	// 7. Authenticated ?campaign=<id> precise filter (GET 200 #2) + cross-package validation + query-scoped ETag + 304.
	if sampleCampaignID == "" {
		return errors.New("no campaign ID available for ?campaign= Navigator filter verification")
	}
	filterURL := navURL + "?campaign=" + sampleCampaignID
	filtReq, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
	if err != nil {
		return fmt.Errorf("build filtered GET request: %w", err)
	}
	filtReq.Header.Set("Authorization", "Bearer "+bearerKey)
	filtResp, err := client.Do(filtReq)
	if err != nil {
		return fmt.Errorf("filtered GET navigator failed: %w", err)
	}
	filtBody, frerr := io.ReadAll(io.LimitReader(filtResp.Body, maxSimNavigatorBodyBytes+1))
	_ = filtResp.Body.Close()
	if frerr != nil {
		return fmt.Errorf("read filtered GET body: %w", frerr)
	}
	if filtResp.StatusCode != http.StatusOK {
		return fmt.Errorf("filtered GET ?campaign=%s status=%d, want 200", sampleCampaignID, filtResp.StatusCode)
	}
	if gotCT := filtResp.Header.Get("Content-Type"); gotCT != console.AttackNavigatorMediaType {
		return fmt.Errorf("filtered GET navigator Content-Type=%q, want %q", gotCT, console.AttackNavigatorMediaType)
	}
	if gotCD := filtResp.Header.Get("Content-Disposition"); !strings.Contains(gotCD, "ouroboros-attack-navigator.json") {
		return fmt.Errorf("filtered GET navigator Content-Disposition=%q missing filename", gotCD)
	}
	if gotCC := filtResp.Header.Get("Cache-Control"); gotCC != "no-store" {
		return fmt.Errorf("filtered GET navigator Cache-Control=%q, want no-store", gotCC)
	}
	filtETag := filtResp.Header.Get("ETag")
	if !strings.HasPrefix(filtETag, `W/"attack-nav-v1-`) || !strings.HasSuffix(filtETag, `"`) || filtETag == allETag {
		return fmt.Errorf("filtered GET navigator ETag=%q not query-scoped (unfiltered=%q)", filtETag, allETag)
	}
	if err := forensics.ValidateAttackNavigator(filtBody); err != nil {
		return fmt.Errorf("forensics.ValidateAttackNavigator(filtered) failed: %w", err)
	}

	var filtDoc forensics.AttackNavigatorLayer
	if err := json.Unmarshal(filtBody, &filtDoc); err != nil {
		return fmt.Errorf("decode filtered navigator JSON: %w", err)
	}
	if !strings.Contains(filtDoc.Name, "("+sampleCampaignID+")") {
		return fmt.Errorf("filtered GET navigator name=%q missing campaign filter %q", filtDoc.Name, sampleCampaignID)
	}
	if len(filtDoc.Techniques) == 0 || len(filtDoc.Techniques) > 14 {
		return fmt.Errorf("filtered GET navigator techniques len=%d, want 1..14", len(filtDoc.Techniques))
	}
	if gotTechHdr := filtResp.Header.Get("X-Ouroboros-Navigator-Techniques"); gotTechHdr != strconv.Itoa(len(filtDoc.Techniques)) {
		return fmt.Errorf("filtered GET X-Ouroboros-Navigator-Techniques=%q, want %d", gotTechHdr, len(filtDoc.Techniques))
	}
	if sv, ok := lookupNavigatorMeta(filtDoc.Metadata, "schema_version"); !ok || sv != console.AttackNavigatorSchemaVersion {
		return fmt.Errorf("filtered GET navigator metadata schema_version=%q(ok=%t)", sv, ok)
	}
	if ov, ok := lookupNavigatorMeta(filtDoc.Metadata, "ouroboros_version"); !ok || ov != version {
		return fmt.Errorf("filtered GET navigator metadata ouroboros_version=%q(ok=%t)", ov, ok)
	}
	if src, ok := lookupNavigatorMeta(filtDoc.Metadata, "source"); !ok || src != "console_live" {
		return fmt.Errorf("filtered GET navigator metadata source=%q(ok=%t)", src, ok)
	}
	if cf, ok := lookupNavigatorMeta(filtDoc.Metadata, "campaign_filter"); !ok || cf != sampleCampaignID {
		return fmt.Errorf("filtered GET navigator metadata campaign_filter=%q(ok=%t), want %q", cf, ok, sampleCampaignID)
	}
	if ctRaw, ok := lookupNavigatorMeta(filtDoc.Metadata, "campaigns_total"); !ok || ctRaw != "1" {
		return fmt.Errorf("filtered GET navigator metadata campaigns_total=%q(ok=%t), want 1", ctRaw, ok)
	}

	filtCondReq, err := http.NewRequestWithContext(ctx, http.MethodGet, filterURL, nil)
	if err != nil {
		return fmt.Errorf("build filtered conditional GET request: %w", err)
	}
	filtCondReq.Header.Set("Authorization", "Bearer "+bearerKey)
	filtCondReq.Header.Set("If-None-Match", filtETag)
	filtCondResp, err := client.Do(filtCondReq)
	if err != nil {
		return fmt.Errorf("filtered conditional GET navigator failed: %w", err)
	}
	filtCondBody, fcrerr := io.ReadAll(io.LimitReader(filtCondResp.Body, 4096))
	_ = filtCondResp.Body.Close()
	if fcrerr != nil {
		return fmt.Errorf("read filtered conditional GET body: %w", fcrerr)
	}
	if filtCondResp.StatusCode != http.StatusNotModified || len(filtCondBody) != 0 || filtCondResp.Header.Get("ETag") != filtETag {
		return fmt.Errorf("filtered conditional GET navigator unexpected: status=%d bodyLen=%d etag=%q (want 304, 0, %q)",
			filtCondResp.StatusCode, len(filtCondBody), filtCondResp.Header.Get("ETag"), filtETag)
	}

	return nil
}

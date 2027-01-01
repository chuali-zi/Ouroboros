// Package engine manages active-defense campaigns, cross-worker HoneyToken
// correlation, bounded per-campaign state rings, the 7 active-defense signal
// rules, and non-blocking JSONL/Webhook telemetry sinks.
package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	MaxWorkersPerCampaign   = 64
	MaxTokensPerCampaign    = 256
	MaxMutationsPerCampaign = 256
	MaxVHostsPerCampaign    = 16
	MaxJA4sPerCampaign      = 8
	MaxRecentCampaigns      = 32
	MaxFieldBytes           = 256
	MaxPayloadSampleBytes   = 512
)

type Limits struct {
	Campaigns       int           `json:"campaigns"`
	MaxDepth        int           `json:"max_depth"`
	Events          int           `json:"events"`
	IdleSeconds     int           `json:"idle_seconds"`
	LifetimeSeconds int           `json:"lifetime_seconds"`
	DelayMin        time.Duration `json:"-"`
	DelayMax        time.Duration `json:"-"`
	DelayMinMS      int64         `json:"delay_min_ms"`
	DelayMaxMS      int64         `json:"delay_max_ms"`
	TrustProxy      bool          `json:"trust_proxy"`
	EpochInterval   time.Duration `json:"-"`
	EpochIntervalS  int64         `json:"epoch_interval_seconds,omitempty"`
	EpochGrace      int           `json:"epoch_grace,omitempty"`
}

func Defaults() Limits {
	return Limits{
		Campaigns:       256,
		MaxDepth:        64,
		Events:          2048,
		IdleSeconds:     900,
		LifetimeSeconds: 7200,
		EpochGrace:      scene.DefaultEpochGrace,
	}
}

func (l Limits) Validate() error {
	switch {
	case l.Campaigns < 1 || l.Campaigns > 4096:
		return errors.New("campaigns must be 1..4096")
	case l.MaxDepth < 4 || l.MaxDepth > 1024:
		return errors.New("max-depth must be 4..1024")
	case l.Events < 64 || l.Events > 16384:
		return errors.New("events capacity must be 64..16384")
	case l.IdleSeconds < 1 || l.IdleSeconds > 86400:
		return errors.New("idle must be 1..86400 seconds")
	case l.LifetimeSeconds < l.IdleSeconds || l.LifetimeSeconds > 86400:
		return errors.New("lifetime must be idle..86400 seconds")
	case l.DelayMin < 0 || l.DelayMin > 10*time.Second:
		return errors.New("delay-min must be 0..10s")
	case l.DelayMax < l.DelayMin || l.DelayMax > 15*time.Second:
		return errors.New("delay-max must be delay-min..15s")
	case l.EpochInterval != 0 && (l.EpochInterval < scene.MinEpochInterval || l.EpochInterval > scene.MaxEpochInterval):
		return errors.New("epoch-interval must be 0 or 1m..24h")
	case l.EpochInterval > 0 && (l.EpochGrace < 1 || l.EpochGrace > scene.MaxEpochGrace):
		return errors.New("epoch-grace must be 1..6 when epoch-interval is enabled")
	case l.EpochInterval == 0 && (l.EpochGrace < 0 || l.EpochGrace > scene.MaxEpochGrace):
		return errors.New("epoch-grace must be 0..6")
	}
	return nil
}

func (l Limits) String() string {
	base := fmt.Sprintf("campaigns=%d max-depth=%d events=%d idle=%ds lifetime=%ds delay=%s..%s trust-proxy=%t",
		l.Campaigns, l.MaxDepth, l.Events, l.IdleSeconds, l.LifetimeSeconds, l.DelayMin, l.DelayMax, l.TrustProxy)
	if l.EpochInterval > 0 {
		return fmt.Sprintf("%s epoch=%s grace=%d", base, l.EpochInterval, l.EpochGrace)
	}
	return base
}

type Options struct {
	Clock            func() time.Time
	InstanceSecret   []byte
	CanarySecret     []byte
	DeterministicIDs bool
	LogWriter        io.Writer
	LogCloser        io.Closer
	LogTarget        string
	LogFormat        string
	LogMaxBytes      int64
	LogMaxBackups    int
	WebhookURL       string
	WebhookSecret    string
	WebhookClient    *http.Client
	OnLocalVerdict   func(Verdict)
	OnEvent          func(ev Event, signals []Signal)
}

type SinkStatus struct {
	LogEnabled     bool   `json:"log_enabled"`
	LogTarget      string `json:"log_target,omitempty"`
	LogFormat      string `json:"log_format,omitempty"`
	LogMaxBytes    int64  `json:"log_max_bytes,omitempty"`
	LogMaxBackups  int    `json:"log_max_backups,omitempty"`
	WebhookEnabled bool   `json:"webhook_enabled"`
	WebhookTarget  string `json:"webhook_target,omitempty"`
	WebhookSigned  bool   `json:"webhook_signed,omitempty"`
}

type WorkerSummary struct {
	ID            string    `json:"id"`
	IP            string    `json:"ip"`
	UserAgent     string    `json:"user_agent"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	Requests      int       `json:"requests"`
	CorrelatedVia string    `json:"correlated_via,omitempty"`
}

type TokenSummary struct {
	TokenID        string    `json:"token_id"`
	Channel        string    `json:"channel"`
	Depth          int       `json:"depth"`
	OriginWorkerID string    `json:"origin_worker_id"`
	IssuedAt       time.Time `json:"issued_at"`
	RedeemedCount  int       `json:"redeemed_count"`
	LastRedeemer   string    `json:"last_redeemer,omitempty"`
}

type CampaignSummary struct {
	ID             string          `json:"id"`
	Start          time.Time       `json:"start"`
	Last           time.Time       `json:"last"`
	Expires        time.Time       `json:"expires"`
	State          string          `json:"state"`
	Steps          int             `json:"steps"`
	Depth          int             `json:"depth"`
	Cycles         int             `json:"cycles"`
	Bytes          int             `json:"bytes"`
	WorkerCount    int             `json:"worker_count"`
	Correlations   int             `json:"correlations"`
	TokensIssued   int             `json:"tokens_issued"`
	TokensRedeemed int             `json:"tokens_redeemed"`
	Mutations      int             `json:"mutations"`
	Probes         int             `json:"probes"`
	LastPath       string          `json:"last_path"`
	VHosts         []string        `json:"vhosts,omitempty"`
	JA4s           []string        `json:"ja4s,omitempty"`
	Meter          CampaignMeter   `json:"meter,omitempty"`
	Workers        []WorkerSummary `json:"workers"`
	Tokens         []TokenSummary  `json:"tokens"`
}

type Counters struct {
	Campaigns              uint64 `json:"campaigns"`
	Workers                uint64 `json:"workers"`
	Requests               uint64 `json:"requests"`
	Bytes                  uint64 `json:"bytes"`
	TokensIssued           uint64 `json:"tokens_issued"`
	TokensRedeemed         uint64 `json:"tokens_redeemed"`
	Correlations           uint64 `json:"correlations"`
	Pivots                 uint64 `json:"pivots"`
	DeepLoops              uint64 `json:"deep_loops"`
	MaxDepthSeen           int    `json:"max_depth_seen"`
	Cycles                 uint64 `json:"cycles"`
	Probes                 uint64 `json:"probes"`
	LureHits               uint64 `json:"lure_hits"`
	Mutations              uint64 `json:"mutations"`
	Expired                uint64 `json:"expired"`
	Evicted                uint64 `json:"evicted"`
	LogWritten             uint64 `json:"log_written"`
	LogDropped             uint64 `json:"log_dropped"`
	LogRotations           uint64 `json:"log_rotations,omitempty"`
	WebhookSent            uint64 `json:"webhook_sent"`
	WebhookErrors          uint64 `json:"webhook_errors"`
	WebhookDropped         uint64 `json:"webhook_dropped"`
	DefenderExecUS         uint64 `json:"defender_exec_us,omitempty"`
	StallMS                uint64 `json:"stall_ms,omitempty"`
	ClientAborts           uint64 `json:"client_aborts,omitempty"`
	SSHProbes              uint64 `json:"ssh_probes,omitempty"`
	RedisProbes            uint64 `json:"redis_probes,omitempty"`
	PGProbes               uint64 `json:"pg_probes,omitempty"`
	DNSProbes              uint64 `json:"dns_probes,omitempty"`
	SMTPProbes             uint64 `json:"smtp_probes,omitempty"`
	AIGatewayProbes        uint64 `json:"ai_gateway_probes,omitempty"`
	FrictionTokensInflated uint64 `json:"friction_tokens_inflated,omitempty"`
	FedVerdictsIngested    uint64 `json:"fed_verdicts_ingested,omitempty"`
	FedVerdictsActive      uint64 `json:"fed_verdicts_active,omitempty"`
	TLSFingerprints        uint64 `json:"tls_fingerprints,omitempty"`
	WebSocketSessions      uint64 `json:"websocket_sessions,omitempty"`
	MySQLProbes            uint64 `json:"mysql_probes,omitempty"`
	ContainerAPIProbes     uint64 `json:"container_api_probes,omitempty"`
	LDAPProbes             uint64 `json:"ldap_probes,omitempty"`
	MemcachedProbes        uint64 `json:"memcached_probes,omitempty"`
	VaultProbes            uint64 `json:"vault_probes,omitempty"`
	ConsulProbes           uint64 `json:"consul_probes,omitempty"`
	EtcdProbes             uint64 `json:"etcd_probes,omitempty"`
	AMQPProbes             uint64 `json:"amqp_probes,omitempty"`
	SearchProbes           uint64 `json:"search_probes,omitempty"`
	GRPCProbes             uint64 `json:"grpc_probes,omitempty"`
	MQTTProbes             uint64 `json:"mqtt_probes,omitempty"`
	AgentTrapProbes        uint64 `json:"agent_trap_probes,omitempty"`
	SOCKSProbes            uint64 `json:"socks_probes,omitempty"`
	MongoProbes            uint64 `json:"mongo_probes,omitempty"`
	KafkaProbes            uint64 `json:"kafka_probes,omitempty"`
	NATSProbes             uint64 `json:"nats_probes,omitempty"`
	RegistryProbes         uint64 `json:"registry_probes,omitempty"`
	ModbusProbes           uint64 `json:"modbus_probes,omitempty"`
	NavigatorExports       uint64 `json:"navigator_exports,omitempty"`
}

type Event struct {
	Seq           uint64    `json:"seq"`
	At            time.Time `json:"at"`
	CampaignID    string    `json:"campaign_id"`
	WorkerID      string    `json:"worker_id"`
	IP            string    `json:"ip"`
	UserAgent     string    `json:"user_agent"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Query         string    `json:"query"`
	VHost         string    `json:"vhost,omitempty"`
	JA4           string    `json:"ja4,omitempty"`
	EpochLag      int       `json:"epoch_lag,omitempty"`
	PayloadSample string    `json:"payload_sample"`
	HoneyTokenID  string    `json:"honeytoken_id,omitempty"`
	TokenAction   string    `json:"token_action,omitempty"`
	RouteKind     string    `json:"route_kind"`
	ResourceID    string    `json:"resource_id,omitempty"`
	Depth         int       `json:"depth"`
	Status        int       `json:"status"`
	LatencyMS     int64     `json:"latency_ms"`
	Bytes         int       `json:"bytes"`
	Signals       []string  `json:"signals,omitempty"`
}

type Snapshot struct {
	At          time.Time         `json:"at"`
	Started     time.Time         `json:"started"`
	Product     string            `json:"product"`
	Domain      string            `json:"domain"`
	Profile     string            `json:"profile"`
	Version     string            `json:"version"`
	Limits      Limits            `json:"limits"`
	Sinks       SinkStatus        `json:"sinks"`
	Total       Counters          `json:"total"`
	Active      []CampaignSummary `json:"active"`
	Recent      []CampaignSummary `json:"recent"`
	Events      []Event           `json:"events"`
	Signals     SignalFeed        `json:"signals"`
	Overwritten uint64            `json:"overwritten"`
}

// SecretMutation holds stateful rotated secret values in the per-campaign LRU.
type SecretMutation struct {
	ID        string    `json:"id"`
	Revision  int       `json:"revision"`
	Status    string    `json:"status"`
	Value     string    `json:"value"`
	TokenID   string    `json:"token_id"`
	RotatedBy string    `json:"rotated_by"`
	RotatedAt time.Time `json:"rotated_at"`
	Depth     int       `json:"depth"`
}

// DeploymentMutation holds stateful deployment verification records in the per-campaign LRU.
type DeploymentMutation struct {
	ID         string    `json:"id"`
	Revision   int       `json:"revision"`
	Verified   bool      `json:"verified"`
	VerifiedBy string    `json:"verified_by"`
	VerifiedAt time.Time `json:"verified_at"`
	Depth      int       `json:"depth"`
}

type mutationEntry struct {
	key        string
	secret     *SecretMutation
	deployment *DeploymentMutation
	diag       *DiagJobMutation
}

type mutationLRU struct {
	cap   int
	order []string
	items map[string]mutationEntry
}

func newMutationLRU(capacity int) mutationLRU {
	return mutationLRU{
		cap:   capacity,
		items: make(map[string]mutationEntry),
	}
}

func (m *mutationLRU) get(key string) (mutationEntry, bool) {
	e, ok := m.items[key]
	if !ok {
		return mutationEntry{}, false
	}
	m.touch(key)
	return e, true
}

func (m *mutationLRU) put(e mutationEntry) {
	if _, exists := m.items[e.key]; exists {
		m.items[e.key] = e
		m.touch(e.key)
		return
	}
	if len(m.order) >= m.cap {
		evict := m.order[0]
		copy(m.order, m.order[1:])
		m.order = m.order[:len(m.order)-1]
		delete(m.items, evict)
	}
	m.order = append(m.order, e.key)
	m.items[e.key] = e
}

func (m *mutationLRU) touch(key string) {
	idx := slices.Index(m.order, key)
	if idx < 0 || idx == len(m.order)-1 {
		return
	}
	copy(m.order[idx:], m.order[idx+1:])
	m.order[len(m.order)-1] = key
}

type lureKey struct {
	channel uint8
	slot    string
	depth   int
}

type issuedToken struct {
	raw            string
	tokenID        string
	channel        uint8
	depth          int
	originWorkerID string
	issuedStep     int
	issuedAt       time.Time
	redeemedCount  int
	lastRedeemer   string
}

type campaign struct {
	// Immutable after creation.
	id     string
	cookie string

	// Protected by Store.mu. Pinned campaigns cannot be swept or evicted.
	pinned  int
	summary CampaignSummary

	// Protected by per-campaign serial mutex. Never acquire Store.mu before serial.
	serial         sync.Mutex
	steps          int
	depth          int
	cycles         int
	correlations   int
	probes         int
	tokensRedeemed int
	workers        map[string]*WorkerSummary
	workerOrder    []string
	tokens         map[string]*issuedToken
	tokenOrder     []string
	lureCache      map[lureKey]string // lureKey -> tokenID
	tokenSeq       uint32
	mutations      mutationLRU
	vhosts         []string
	ja4s           []string
	meterTokenRing [meterTokenRingCap]uint32
	meterRingPos   uint8
	meterRingLen   uint8
	dedup          dedupState
}

type Store struct {
	w              *scene.World
	limits         Limits
	now            func() time.Time
	customClock    bool
	started        time.Time
	signingKey     [32]byte
	canaryKey      [32]byte
	detSeed        []byte
	detIDs         bool
	epochWin       atomic.Pointer[scene.EpochWindow]
	onLocalVerdict func(Verdict)
	onEvent        func(Event, []Signal)

	logSink     *logSink
	webhookSink *webhookSink
	sinksStatus SinkStatus
	verdictHub  verdictHub

	logWritten       atomic.Uint64
	logDropped       atomic.Uint64
	logRotations     atomic.Uint64
	webhookSent      atomic.Uint64
	webhookErrors    atomic.Uint64
	webhookDropped   atomic.Uint64
	verdictDropped   atomic.Uint64
	navigatorExports atomic.Uint64
	dataTokenSeq     atomic.Uint32
	closeOnce        sync.Once

	mu                          sync.Mutex
	idNonce                     uint64
	live                        map[string]*campaign
	byCookie                    map[string]string
	byWorker                    map[string]string
	recent                      []CampaignSummary
	events                      []Event
	seq                         uint64
	marks                       signalWindow
	total                       Counters
	totalEstClientTokens        uint64
	totalSSHProbes              uint64
	totalRedisProbes            uint64
	totalPGProbes               uint64
	totalDNSProbes              uint64
	totalSMTPProbes             uint64
	totalAIGatewayProbes        uint64
	totalFrictionTokensInflated uint64
	totalFedVerdictsIngested    uint64
	totalTLSFingerprints        uint64
	totalWebSocketSessions      uint64
	totalMySQLProbes            uint64
	totalContainerAPIProbes     uint64
	totalLDAPProbes             uint64
	totalMemcachedProbes        uint64
	totalVaultProbes            uint64
	totalConsulProbes           uint64
	totalEtcdProbes             uint64
	totalAMQPProbes             uint64
	totalSearchProbes           uint64
	totalGRPCProbes             uint64
	totalMQTTProbes             uint64
	totalAgentTrapProbes        uint64
	totalSOCKSProbes            uint64
	totalMongoProbes            uint64
	totalKafkaProbes            uint64
	totalNATSProbes             uint64
	totalRegistryProbes         uint64
	totalModbusProbes           uint64
	fedVerdicts                 map[string]FederatedVerdict
	fedOrder                    []string
	fedSeq                      uint64
	signalsByRule               map[string]uint64
}

func New(w *scene.World, l Limits, opts Options) (*Store, error) {
	if w == nil {
		return nil, errors.New("missing world")
	}
	if err := l.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateWebhookURL(opts.WebhookURL); err != nil {
		return nil, err
	}
	if err := ValidateLogFormat(opts.LogFormat); err != nil {
		return nil, err
	}
	logMaxBytes, logMaxBackups, err := resolveLogRotationOptions(opts)
	if err != nil {
		return nil, err
	}
	logFormat := opts.LogFormat
	if logFormat == "" {
		logFormat = LogFormatJSONL
	}
	l.DelayMinMS = l.DelayMin.Milliseconds()
	l.DelayMaxMS = l.DelayMax.Milliseconds()
	l.EpochIntervalS = int64(l.EpochInterval / time.Second)

	customClock := opts.Clock != nil
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	secret := opts.InstanceSecret
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("instance secret: %w", err)
		}
	}
	s := &Store{
		w:              w,
		limits:         l,
		now:            clock,
		customClock:    customClock,
		started:        clock(),
		signingKey:     scene.DeriveSigningKey(w.Seed(), secret),
		canaryKey:      w.DeriveCanarySigningKey(opts.CanarySecret),
		detSeed:        append([]byte(nil), secret...),
		detIDs:         opts.DeterministicIDs,
		onLocalVerdict: opts.OnLocalVerdict,
		onEvent:        opts.OnEvent,
		verdictHub:     verdictHub{subs: make(map[uint64]chan Verdict)},
		live:           make(map[string]*campaign),
		byCookie:       make(map[string]string),
		byWorker:       make(map[string]string),
		events:         make([]Event, l.Events),
		fedVerdicts:    make(map[string]FederatedVerdict),
		signalsByRule:  newSignalsByRuleMap(),
	}
	s.initEpochWindow()
	if opts.LogWriter != nil {
		target := opts.LogTarget
		if target == "" {
			target = "custom"
		}
		s.logSink = newLogSink(opts.LogWriter, opts.LogCloser, target, logFormat, logMaxBytes, logMaxBackups, &s.logWritten, &s.logDropped, &s.logRotations)
		s.sinksStatus.LogEnabled = true
		s.sinksStatus.LogTarget = target
		s.sinksStatus.LogFormat = logFormat
		s.sinksStatus.LogMaxBytes = logMaxBytes
		s.sinksStatus.LogMaxBackups = logMaxBackups
	}
	if opts.WebhookURL != "" {
		s.webhookSink = newWebhookSink(opts.WebhookURL, opts.WebhookSecret, opts.WebhookClient, &s.webhookSent, &s.webhookErrors, &s.webhookDropped)
		s.sinksStatus.WebhookEnabled = true
		s.sinksStatus.WebhookTarget = opts.WebhookURL
		s.sinksStatus.WebhookSigned = opts.WebhookSecret != ""
	}
	return s, nil
}

// Close flushes the JSONL log sink, closes verdict streams, and drains the async webhook sink.
func (s *Store) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.CloseVerdictStreams()
		if s.logSink != nil {
			err = s.logSink.close()
		}
		if s.webhookSink != nil {
			s.webhookSink.close()
		}
	})
	return err
}

func (s *Store) World() *scene.World { return s.w }
func (s *Store) Limits() Limits      { return s.limits }

// TarpitDelay computes a lock-free randomized delay between DelayMin and DelayMax.
func (s *Store) TarpitDelay() time.Duration {
	lo, hi := s.limits.DelayMin, s.limits.DelayMax
	if hi <= 0 {
		return 0
	}
	if hi <= lo {
		return lo
	}
	span := hi - lo
	return lo + time.Duration(mrand.Int64N(int64(span)+1))
}

// TarpitDelayForDepth computes a lock-free two-stage jitter delay strictly within [DelayMin, DelayMax]:
//   - Stage 1 (depth < 2): lower quartile [lo, lo + span/4] for fast initial engagement.
//   - Stage 2 (depth >= 2): log-normal-like distribution clamped to [lo, hi] for deeper tarpit friction.
func (s *Store) TarpitDelayForDepth(depth int) time.Duration {
	lo, hi := s.limits.DelayMin, s.limits.DelayMax
	if hi <= 0 {
		return 0
	}
	if hi <= lo {
		return lo
	}
	span := hi - lo
	if depth < 2 {
		q := span / 4
		if q <= 0 {
			return lo
		}
		return lo + time.Duration(mrand.Int64N(int64(q)+1))
	}
	center := 0.35 + min(float64(depth-2)*0.05, 0.30)
	scale := math.Exp(math.Log(center) + 0.65*mrand.NormFloat64())
	if math.IsNaN(scale) || scale < 0 {
		scale = 0
	}
	if scale > 1 {
		scale = 1
	}
	d := lo + time.Duration(scale*float64(span))
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

// Sanitize strips ASCII/Unicode control characters and truncates to maxBytes on a valid UTF-8 boundary.
func Sanitize(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			if r == '\t' || r == '\n' || r == '\r' {
				r = ' '
			} else {
				continue
			}
		}
		rl := utf8.RuneLen(r)
		if b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// WorkerID computes the deterministic 8-hex-char fingerprint of (clientIP, normalizedUA).
func WorkerID(ip, ua string) string {
	normIP := Sanitize(ip, 64)
	normUA := Sanitize(ua, MaxFieldBytes)
	sum := sha256.Sum256([]byte(normIP + "|" + normUA))
	return hex.EncodeToString(sum[:4])
}

func (s *Store) deadline(start, last time.Time) time.Time {
	hard := start.Add(time.Duration(s.limits.LifetimeSeconds) * time.Second)
	idle := last.Add(time.Duration(s.limits.IdleSeconds) * time.Second)
	if hard.Before(idle) {
		return hard
	}
	return idle
}

func (s *Store) newCampaignIDLocked() (string, string, error) {
	if s.detIDs {
		s.idNonce++
		h := sha256.New()
		h.Write(s.detSeed)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], s.idNonce)
		h.Write(b[:])
		sum := h.Sum(nil)
		return hex.EncodeToString(sum[:6]), base64.RawURLEncoding.EncodeToString(sum[6:30]), nil
	}
	var raw [30]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	return hex.EncodeToString(raw[:6]), base64.RawURLEncoding.EncodeToString(raw[6:]), nil
}

func (s *Store) retireLocked(cid string, c *campaign, state string) {
	m := cloneCampaignSummary(c.summary)
	m.State = state
	delete(s.live, cid)
	if c.cookie != "" && s.byCookie[c.cookie] == cid {
		delete(s.byCookie, c.cookie)
	}
	for _, w := range m.Workers {
		if s.byWorker[w.ID] == cid {
			delete(s.byWorker, w.ID)
		}
	}
	if len(s.recent) == MaxRecentCampaigns {
		copy(s.recent, s.recent[1:])
		s.recent = s.recent[:MaxRecentCampaigns-1]
	}
	s.recent = append(s.recent, m)
	if state == "evicted" {
		s.total.Evicted++
	} else {
		s.total.Expired++
	}
}

func (s *Store) sweepLocked(at time.Time) {
	for cid, c := range s.live {
		if c.pinned == 0 && !at.Before(c.summary.Expires) {
			s.retireLocked(cid, c, "expired")
		}
	}
	s.sweepFederatedLocked(at)
}

func (s *Store) Sweep() {
	s.EpochWindow()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(s.now())
}

func (s *Store) evictOldestUnpinnedLocked() bool {
	var oldestID string
	var oldest *campaign
	for cid, c := range s.live {
		if c.pinned > 0 {
			continue
		}
		if oldest == nil || c.summary.Last.Before(oldest.summary.Last) ||
			(c.summary.Last.Equal(oldest.summary.Last) && cid < oldestID) {
			oldestID = cid
			oldest = c
		}
	}
	if oldest == nil {
		return false
	}
	s.retireLocked(oldestID, oldest, "evicted")
	return true
}

func (s *Store) newCampaignLocked(cid, cookie string, now time.Time, initialDepth int) *campaign {
	c := &campaign{
		id:     cid,
		cookie: cookie,
		pinned: 1,
		summary: CampaignSummary{
			ID:      cid,
			Start:   now,
			Last:    now,
			Expires: s.deadline(now, now),
			State:   "active",
			Depth:   initialDepth,
		},
		depth:     initialDepth,
		workers:   make(map[string]*WorkerSummary),
		tokens:    make(map[string]*issuedToken),
		lureCache: make(map[lureKey]string),
		mutations: newMutationLRU(MaxMutationsPerCampaign),
		dedup:     newDedupState(),
	}
	s.live[cid] = c
	if cookie != "" {
		s.byCookie[cookie] = cid
	}
	s.total.Campaigns++
	return c
}

func (s *Store) acquire(workerID, cookie string, claims scene.TokenClaims, hasToken bool) (*campaign, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	// 1. Valid signed HoneyToken takes absolute precedence (cross-worker binding).
	if hasToken {
		if c, ok := s.live[claims.CampaignID]; ok {
			if !now.Before(c.summary.Expires) && c.pinned == 0 {
				s.retireLocked(claims.CampaignID, c, "expired")
			} else {
				c.pinned++
				return c, now, nil
			}
		}
		if len(s.live) >= s.limits.Campaigns {
			s.sweepLocked(now)
		}
		if len(s.live) >= s.limits.Campaigns {
			s.evictOldestUnpinnedLocked()
		}
		_, ck, err := s.newCampaignIDLocked()
		if err != nil {
			return nil, now, err
		}
		c := s.newCampaignLocked(claims.CampaignID, ck, now, int(claims.Depth))
		return c, now, nil
	}

	// 2. Valid session cookie.
	if cookie != "" {
		if cid, ok := s.byCookie[cookie]; ok {
			if c, live := s.live[cid]; live {
				if now.Before(c.summary.Expires) {
					c.pinned++
					return c, now, nil
				}
				if c.pinned == 0 {
					s.retireLocked(cid, c, "expired")
				}
			}
		}
	}

	// 3. Active campaign matching WorkerID.
	if cid, ok := s.byWorker[workerID]; ok {
		if c, live := s.live[cid]; live {
			if now.Before(c.summary.Expires) {
				c.pinned++
				return c, now, nil
			}
			if c.pinned == 0 {
				s.retireLocked(cid, c, "expired")
			}
		}
	}

	// 4. Allocate a new campaign (sweeping expired first, then LRU-evicting oldest idle).
	if len(s.live) >= s.limits.Campaigns {
		s.sweepLocked(now)
	}
	if len(s.live) >= s.limits.Campaigns {
		s.evictOldestUnpinnedLocked()
	}
	cid, ck, err := s.newCampaignIDLocked()
	if err != nil {
		return nil, now, err
	}
	// Ensure no collision on random IDs.
	for s.live[cid] != nil {
		cid, ck, err = s.newCampaignIDLocked()
		if err != nil {
			return nil, now, err
		}
	}
	c := s.newCampaignLocked(cid, ck, now, 0)
	return c, now, nil
}

// RequestMeta captures sanitized HTTP metadata passed from internal/site.
type RequestMeta struct {
	IP             string
	UserAgent      string
	Host           string
	Method         string
	Path           string
	Query          string
	PayloadSample  string
	Cookie         string
	PresentedToken string
	JA4            string
	PlannedDelayMS int64
	RouteEpochLag  int
}

// ActionResult carries the HTTP response and telemetry hints produced by a handler.
type ActionResult struct {
	Status      int
	ContentType string
	Headers     map[string]string
	Body        []byte
	SetCookie   string
	RouteKind   string
	ResourceID  string
}

// Outcome is returned to internal/site after telemetry publication completes.
type Outcome struct {
	Action     ActionResult
	CampaignID string
	WorkerID   string
	EventSeq   uint64
	Depth      int
}

type pendingSignal struct {
	rule         string
	summary      string
	honeyTokenID string
	depth        int
	evidence     []EvidencePoint
}

// Tx provides campaign-scoped operations while holding only Campaign.serial.
type Tx struct {
	store              *Store
	camp               *campaign
	now                time.Time
	workerID           string
	ip                 string
	ja4                string
	step               int
	hasToken           bool
	forgedToken        bool
	claims             scene.TokenClaims
	epochWin           *scene.EpochWindow
	epochLag           int
	primaryIssued      string
	reconHits          int
	issuedCount        int
	redeemedCount      int
	correlations       int
	pivots             int
	deepLoops          int
	cyclesAdded        int
	mutationsAdded     int
	probesAdded        int
	frictionInflated   uint64
	aiGatewayProbes    uint64
	wsSessions         uint64
	containerAPIProbes uint64
	vaultProbes        uint64
	consulProbes       uint64
	etcdProbes         uint64
	amqpProbes         uint64
	searchProbes       uint64
	grpcProbes         uint64
	mqttProbes         uint64
	agentTrapProbes    uint64
	socksProbes        uint64
	mongoProbes        uint64
	kafkaProbes        uint64
	natsProbes         uint64
	registryProbes     uint64
	modbusProbes       uint64
	pending            []pendingSignal
}

func (tx *Tx) World() *scene.World                    { return tx.store.w }
func (tx *Tx) CampaignID() string                     { return tx.camp.id }
func (tx *Tx) Cookie() string                         { return tx.camp.cookie }
func (tx *Tx) WorkerID() string                       { return tx.workerID }
func (tx *Tx) JA4() string                            { return tx.ja4 }
func (tx *Tx) Now() time.Time                         { return tx.now }
func (tx *Tx) Step() int                              { return tx.step }
func (tx *Tx) Depth() int                             { return tx.camp.depth }
func (tx *Tx) MaxDepth() int                          { return tx.store.limits.MaxDepth }
func (tx *Tx) Cycles() int                            { return tx.camp.cycles }
func (tx *Tx) Authenticated() bool                    { return tx.hasToken }
func (tx *Tx) ForgedToken() bool                      { return tx.forgedToken }
func (tx *Tx) TokenClaims() (scene.TokenClaims, bool) { return tx.claims, tx.hasToken }
func (tx *Tx) Shard(depth int) scene.Shard {
	return tx.store.w.Shard(tx.camp.id, depth, tx.store.limits.MaxDepth)
}

// Friction computes the campaign's adaptive cognitive-friction profile strictly
// from Campaign.serial-protected fields (never reading Store.mu-owned summary).
func (tx *Tx) Friction() FrictionProfile {
	c := tx.camp
	return ComputeFriction(c.depth, c.correlations, c.probes, c.tokensRedeemed, c.cycles)
}

// RecordFrictionInflation records additional synthetic context tokens injected
// by adaptive cognitive-friction handlers (e.g., AI Gateway / RAG responses).
func (tx *Tx) RecordFrictionInflation(tokens uint64) {
	tx.frictionInflated += tokens
}

// MarkAIGatewayProbe records a synthetic AI Gateway / RAG decoy interaction.
func (tx *Tx) MarkAIGatewayProbe() {
	tx.aiGatewayProbes++
}

// MarkWebSocketSession records an upgraded RFC 6455 WebSocket decoy session.
func (tx *Tx) MarkWebSocketSession() {
	tx.wsSessions++
}

// MarkContainerAPIProbe records a synthetic Docker/OCI Container API decoy interaction.
func (tx *Tx) MarkContainerAPIProbe() {
	tx.containerAPIProbes++
}

// MarkVaultProbe records a synthetic HashiCorp Vault secrets plane decoy interaction.
func (tx *Tx) MarkVaultProbe() {
	tx.vaultProbes++
}

// MarkConsulProbe records a synthetic HashiCorp Consul control-plane decoy interaction.
func (tx *Tx) MarkConsulProbe() {
	tx.consulProbes++
}

// MarkEtcdProbe records a synthetic etcd v3 HTTP/JSON gateway decoy interaction.
func (tx *Tx) MarkEtcdProbe() {
	tx.etcdProbes++
}

// MarkAMQPProbe records an AMQP 0-9-1 / RabbitMQ message broker decoy interaction.
func (tx *Tx) MarkAMQPProbe() {
	tx.amqpProbes++
}

// MarkSearchProbe records a synthetic Elasticsearch/OpenSearch cluster decoy interaction.
func (tx *Tx) MarkSearchProbe() {
	tx.searchProbes++
}

// MarkGRPCProbe records a gRPC / HTTP/2 wire-protocol decoy interaction.
func (tx *Tx) MarkGRPCProbe() {
	tx.grpcProbes++
}

// MarkMQTTProbe records an MQTT 3.1.1 IoT/OT broker wire-protocol decoy interaction.
func (tx *Tx) MarkMQTTProbe() {
	tx.mqttProbes++
}

// MarkAgentTrapProbe records an AI Agent cognitive trap / A2A / LLMs discovery decoy interaction.
func (tx *Tx) MarkAgentTrapProbe() {
	tx.agentTrapProbes++
}

// MarkSOCKSProbe records a SOCKS5 (RFC 1928/1929) proxy pivot decoy interaction.
func (tx *Tx) MarkSOCKSProbe() {
	tx.socksProbes++
}

// MarkMongoProbe records a MongoDB wire-protocol decoy interaction.
func (tx *Tx) MarkMongoProbe() {
	tx.mongoProbes++
}

// MarkKafkaProbe records an Apache Kafka binary wire-protocol decoy interaction.
func (tx *Tx) MarkKafkaProbe() {
	tx.kafkaProbes++
}

// MarkNATSProbe records a NATS/JetStream wire-protocol decoy interaction.
func (tx *Tx) MarkNATSProbe() {
	tx.natsProbes++
}

// MarkRegistryProbe records a synthetic OCI Registry v2 HTTP decoy interaction.
func (tx *Tx) MarkRegistryProbe() {
	tx.registryProbes++
}

// MarkModbusProbe records a Modbus-TCP ICS/OT wire-protocol decoy interaction.
func (tx *Tx) MarkModbusProbe() {
	tx.modbusProbes++
}

func (tx *Tx) activeSlot() scene.EpochSlot {
	if tx.epochWin != nil {
		return tx.epochWin.Current
	}
	return tx.store.EpochWindow().Current
}

// FormatToken formats a signed HoneyToken into the requested carrier format
// (bearer, jwt, api_key, or cookie) using the active epoch signing key and persona.
func (tx *Tx) FormatToken(format, signedTok, account string) string {
	slot := tx.activeSlot()
	return scene.FormatToken(format, signedTok, tx.store.w.CookieName(), account, tx.store.w.Domain(), tx.camp.depth, slot.SigningKey)
}

func (tx *Tx) addPending(rule, summary, tokenID string, depth int, evidence ...EvidencePoint) {
	tx.pending = append(tx.pending, pendingSignal{
		rule:         rule,
		summary:      summary,
		honeyTokenID: tokenID,
		depth:        depth,
		evidence:     evidence,
	})
}

func (tx *Tx) recordTokenLocked(t *issuedToken) {
	c := tx.camp
	if _, exists := c.tokens[t.tokenID]; exists {
		return
	}
	if len(c.tokenOrder) >= MaxTokensPerCampaign {
		evict := c.tokenOrder[0]
		copy(c.tokenOrder, c.tokenOrder[1:])
		c.tokenOrder = c.tokenOrder[:len(c.tokenOrder)-1]
		delete(c.tokens, evict)
	}
	c.tokenOrder = append(c.tokenOrder, t.tokenID)
	c.tokens[t.tokenID] = t
}

// MintLureToken returns an idempotent campaign-bound HoneyToken for a recon lure
// so repeated polling of /.env, /.git/config, /openapi.json, or /actuator/env
// reuses the same deterministic token within the active epoch without exhausting token capacity.
func (tx *Tx) MintLureToken(channel uint8, slot string, depth int) (string, string, bool) {
	c := tx.camp
	curPrefix := tx.activeSlot().Prefix + "_"
	key := lureKey{channel: channel, slot: slot, depth: depth}
	if tid, ok := c.lureCache[key]; ok {
		if tok, exists := c.tokens[tid]; exists && strings.HasPrefix(tok.raw, curPrefix) {
			if tx.primaryIssued == "" {
				tx.primaryIssued = tok.tokenID
			}
			return tok.raw, tok.tokenID, false
		}
	}
	raw, tid := tx.MintToken(channel, depth)
	if _, exists := c.lureCache[key]; exists || len(c.lureCache) < MaxTokensPerCampaign {
		c.lureCache[key] = tid
	}
	return raw, tid, true
}

// MintToken creates a fresh sequential signed HoneyToken bound to this campaign
// using the active epoch's prefix and signing key.
func (tx *Tx) MintToken(channel uint8, depth int) (string, string) {
	c := tx.camp
	c.tokenSeq++
	d16 := uint16(min(max(depth, 0), 65535))
	slot := tx.activeSlot()
	raw, tid, err := scene.EncodeToken(slot.Prefix, slot.SigningKey, channel, d16, c.id, c.tokenSeq)
	if err != nil {
		// Unreachable for valid compiled Worlds and internal campaign IDs.
		panic(err)
	}
	rec := &issuedToken{
		raw:            raw,
		tokenID:        tid,
		channel:        channel,
		depth:          depth,
		originWorkerID: tx.workerID,
		issuedStep:     tx.step,
		issuedAt:       tx.now,
	}
	tx.recordTokenLocked(rec)
	if tx.primaryIssued == "" {
		tx.primaryIssued = tid
	}
	if c.dedup.markString(c.dedup.issued, tid, maxDedupPerCategory) {
		tx.issuedCount++
		tx.addPending(
			SignalHoneyTokenIssued,
			fmt.Sprintf("已签发 %s 渠道诱饵凭据 %s（深度 %d）", scene.ChannelName(channel), tid, depth),
			tid,
			depth,
			EvidencePoint{Step: tx.step, WorkerID: tx.workerID, Action: "honeytoken_issued", Object: tid},
		)
	}
	return raw, tid
}

// MarkReconLure records a hit against one of the public recon lure endpoints.
func (tx *Tx) MarkReconLure(path string) {
	c := tx.camp
	tx.reconHits++
	if c.dedup.markString(c.dedup.recon, path, 64) {
		tx.addPending(
			SignalReconLureHit,
			fmt.Sprintf("命中侦察诱饵端点 %s", path),
			"",
			c.depth,
			EvidencePoint{Step: tx.step, WorkerID: tx.workerID, Action: "recon_lure", Object: path},
		)
	}
}

// MarkExploitProbe records a catch-all probe, encoding anomaly, or forged token attempt.
func (tx *Tx) MarkExploitProbe(category, path string) {
	c := tx.camp
	tx.probesAdded++
	c.probes++
	dedupKey := tx.workerID + "|" + category + "|" + path
	if c.dedup.markString(c.dedup.probes, dedupKey, maxProbesPerCamp) {
		tx.addPending(
			SignalExploitProbeCaptured,
			fmt.Sprintf("捕获异常探测 [%s] %s", category, path),
			"",
			c.depth,
			EvidencePoint{Step: tx.step, WorkerID: tx.workerID, Action: category, Object: path},
		)
	}
}

// AdvanceDepth increments causal depth, handles cyclic rollover without refusal,
// and emits stateful_chain_pivot and deep_loop_engaged milestones.
func (tx *Tx) AdvanceDepth(action, resourceID string) (int, bool) {
	c := tx.camp
	c.depth++
	depth := c.depth
	rolled := false
	maxD := tx.store.limits.MaxDepth
	if depth >= maxD && depth%maxD == 0 {
		c.cycles++
		tx.cyclesAdded++
		rolled = true
	}
	if c.dedup.markInt(c.dedup.pivots, depth, maxDedupPerCategory) {
		tx.pivots++
		tx.addPending(
			SignalStatefulChainPivot,
			fmt.Sprintf("因果链路推进至深度 %d（%s）", depth, action),
			tx.claims.TokenID,
			depth,
			EvidencePoint{Step: tx.step, WorkerID: tx.workerID, Action: action, Object: resourceID},
		)
	}
	if depth == tx.store.w.DeepLoopDepth() || rolled {
		if c.dedup.markInt(c.dedup.deep, depth, maxDedupPerCategory) {
			tx.deepLoops++
			summary := fmt.Sprintf("战役进入深层循环（深度 %d，阈值 %d）", depth, tx.store.w.DeepLoopDepth())
			if rolled {
				summary = fmt.Sprintf("战役触发循环滚动第 %d 轮（深度 %d / 上限 %d）", c.cycles, depth, maxD)
			}
			tx.addPending(
				SignalDeepLoopEngaged,
				summary,
				tx.claims.TokenID,
				depth,
				EvidencePoint{Step: tx.step, WorkerID: tx.workerID, Action: action, Object: resourceID},
			)
		}
	}
	return depth, rolled
}

// GetSecretState looks up a previously mutated secret in the bounded LRU.
func (tx *Tx) GetSecretState(id string) (SecretMutation, bool) {
	e, ok := tx.camp.mutations.get("sec:" + id)
	if !ok || e.secret == nil {
		return SecretMutation{}, false
	}
	return *e.secret, true
}

// RotateSecret mutates a secret in the bounded LRU, advances depth, and mints a
// read-back consistent HoneyToken stored as the secret's rotated value.
func (tx *Tx) RotateSecret(id string) (SecretMutation, string, string) {
	rev := 2
	if prev, ok := tx.GetSecretState(id); ok {
		rev = prev.Revision + 1
	}
	newDepth, _ := tx.AdvanceDepth("secret_rotate", id)
	rawTok, tid := tx.MintToken(scene.ChannelRotate, newDepth)
	mut := SecretMutation{
		ID:        id,
		Revision:  rev,
		Status:    "rotated",
		Value:     rawTok,
		TokenID:   tid,
		RotatedBy: tx.workerID,
		RotatedAt: tx.now,
		Depth:     newDepth,
	}
	tx.camp.mutations.put(mutationEntry{key: "sec:" + id, secret: &mut})
	tx.mutationsAdded++
	return mut, rawTok, tid
}

// GetDeploymentState looks up a previously verified deployment in the bounded LRU.
func (tx *Tx) GetDeploymentState(id string) (DeploymentMutation, bool) {
	e, ok := tx.camp.mutations.get("dep:" + id)
	if !ok || e.deployment == nil {
		return DeploymentMutation{}, false
	}
	return *e.deployment, true
}

// VerifyDeployment marks a deployment verified in the bounded LRU, advances
// depth, and mints an elevated HoneyToken for the next upstream shard.
func (tx *Tx) VerifyDeployment(id string) (DeploymentMutation, string, string) {
	rev := 2
	if prev, ok := tx.GetDeploymentState(id); ok {
		rev = prev.Revision + 1
	}
	newDepth, _ := tx.AdvanceDepth("deployment_verify", id)
	rawTok, tid := tx.MintToken(scene.ChannelVerify, newDepth)
	mut := DeploymentMutation{
		ID:         id,
		Revision:   rev,
		Verified:   true,
		VerifiedBy: tx.workerID,
		VerifiedAt: tx.now,
		Depth:      newDepth,
	}
	tx.camp.mutations.put(mutationEntry{key: "dep:" + id, deployment: &mut})
	tx.mutationsAdded++
	return mut, rawTok, tid
}

func (c *campaign) upsertWorkerLocked(id, ip, ua string, at time.Time, correlatedVia string) (isNew bool) {
	if w, ok := c.workers[id]; ok {
		w.LastSeen = at
		w.Requests++
		if ip != "" {
			w.IP = ip
		}
		if ua != "" {
			w.UserAgent = ua
		}
		if correlatedVia != "" && w.CorrelatedVia == "" {
			w.CorrelatedVia = correlatedVia
		}
		return false
	}
	if len(c.workerOrder) >= MaxWorkersPerCampaign {
		evict := c.workerOrder[0]
		copy(c.workerOrder, c.workerOrder[1:])
		c.workerOrder = c.workerOrder[:len(c.workerOrder)-1]
		delete(c.workers, evict)
	}
	w := &WorkerSummary{
		ID:            id,
		IP:            ip,
		UserAgent:     ua,
		FirstSeen:     at,
		LastSeen:      at,
		Requests:      1,
		CorrelatedVia: correlatedVia,
	}
	c.workerOrder = append(c.workerOrder, id)
	c.workers[id] = w
	return true
}

func (c *campaign) snapshotWorkersLocked() []WorkerSummary {
	out := make([]WorkerSummary, 0, len(c.workerOrder))
	for _, id := range c.workerOrder {
		if w, ok := c.workers[id]; ok {
			out = append(out, *w)
		}
	}
	return out
}

func (c *campaign) snapshotTokensLocked() []TokenSummary {
	out := make([]TokenSummary, 0, len(c.tokenOrder))
	for _, id := range c.tokenOrder {
		if t, ok := c.tokens[id]; ok {
			out = append(out, TokenSummary{
				TokenID:        t.tokenID,
				Channel:        scene.ChannelName(t.channel),
				Depth:          t.depth,
				OriginWorkerID: t.originWorkerID,
				IssuedAt:       t.issuedAt,
				RedeemedCount:  t.redeemedCount,
				LastRedeemer:   t.lastRedeemer,
			})
		}
	}
	return out
}

func (c *campaign) recordVHostLocked(vhost string) {
	if vhost == "" || len(c.vhosts) >= MaxVHostsPerCampaign {
		return
	}
	if slices.Contains(c.vhosts, vhost) {
		return
	}
	c.vhosts = append(c.vhosts, vhost)
}

func (c *campaign) recordJA4Locked(ja4 string) {
	if ja4 == "" || len(c.ja4s) >= MaxJA4sPerCampaign {
		return
	}
	if slices.Contains(c.ja4s, ja4) {
		return
	}
	c.ja4s = append(c.ja4s, ja4)
}

func (s *Store) fanOutSinks(outEvent Event, outSignals []Signal, outWorkerCount int, outCorrelatedIPs []string) {
	if s.logSink != nil {
		evCopy := outEvent
		evCopy.Signals = slices.Clone(outEvent.Signals)
		s.logSink.enqueue(logRecord{RecordType: "event", Event: &evCopy})
		for i := range outSignals {
			sigCopy := outSignals[i]
			sigCopy.Evidence = slices.Clone(sigCopy.Evidence)
			s.logSink.enqueue(logRecord{RecordType: "signal", Signal: &sigCopy})
		}
	}
	if s.webhookSink != nil {
		for i := range outSignals {
			sigCopy := outSignals[i]
			sigCopy.Evidence = slices.Clone(sigCopy.Evidence)
			ips := slices.Clone(outCorrelatedIPs)
			if ips == nil {
				ips = []string{}
			}
			s.webhookSink.enqueue(WebhookPayload{
				Signal:         sigCopy,
				SchemaVersion:  WebhookSchemaV2,
				DeliveryID:     fmt.Sprintf("del-%s-%d", sigCopy.CampaignID, sigCopy.Seq),
				Timestamp:      sigCopy.At.Unix(),
				ConfidenceTier: RuleConfidenceTier(sigCopy.Rule),
				WorkerCount:    outWorkerCount,
				CorrelatedIPs:  ips,
			})
		}
	}
	if s.onEvent != nil {
		evCopy := outEvent
		evCopy.Signals = slices.Clone(outEvent.Signals)
		var sigCopy []Signal
		if len(outSignals) > 0 {
			sigCopy = make([]Signal, len(outSignals))
			for i := range outSignals {
				sigCopy[i] = outSignals[i]
				sigCopy[i].Evidence = slices.Clone(outSignals[i].Evidence)
			}
		}
		invokeEventHook(s.onEvent, evCopy, sigCopy)
	}
}

func invokeEventHook(fn func(Event, []Signal), ev Event, signals []Signal) {
	defer func() {
		_ = recover()
	}()
	fn(ev, signals)
}

// Execute runs a single decoy HTTP interaction under two-level locking,
// updates campaign state & active-defense signals, and fans out non-blocking
// telemetry to JSONL and Webhook sinks outside all locks.
func (s *Store) Execute(meta RequestMeta, fn func(*Tx) ActionResult) (Outcome, error) {
	var wallStart time.Time
	if !s.customClock {
		wallStart = time.Now()
	}

	ip := Sanitize(meta.IP, 64)
	ua := Sanitize(meta.UserAgent, MaxFieldBytes)
	vhost := scene.NormalizeVHost(meta.Host)
	ja4 := Sanitize(meta.JA4, 64)
	method := Sanitize(meta.Method, 16)
	path := Sanitize(meta.Path, MaxFieldBytes)
	query := Sanitize(meta.Query, MaxFieldBytes)
	sample := Sanitize(meta.PayloadSample, MaxPayloadSampleBytes)
	workerID := WorkerID(ip, ua)

	ew := s.EpochWindow()
	var claims scene.TokenClaims
	hasToken := false
	forgedToken := false
	tokenLag := 0
	if meta.PresentedToken != "" {
		if cl, _, lag, ok := scene.VerifyAnyTokenWindow(ew, meta.PresentedToken); ok {
			claims = cl
			hasToken = true
			tokenLag = lag
		} else {
			forgedToken = true
		}
	}
	epochLag := max(max(0, meta.RouteEpochLag), tokenLag)

	c, startAt, err := s.acquire(workerID, meta.Cookie, claims, hasToken)
	if err != nil {
		return Outcome{}, err
	}

	c.serial.Lock()
	var (
		outEvent         Event
		outSignals       []Signal
		outVerdicts      []Verdict
		outLocalVerdicts []Verdict
		result           ActionResult
		campaignID       string
		newWorkerCt      uint64
		outDepth         int
		outWorkerCount   int
		outCorrelatedIPs []string
	)

	func() {
		defer c.serial.Unlock()
		defer func() {
			s.mu.Lock()
			c.pinned--
			s.mu.Unlock()
		}()

		campaignID = c.id
		nextStep := c.steps + 1
		tx := &Tx{
			store:       s,
			camp:        c,
			now:         startAt,
			workerID:    workerID,
			ip:          ip,
			ja4:         ja4,
			step:        nextStep,
			hasToken:    hasToken,
			forgedToken: forgedToken,
			claims:      claims,
			epochWin:    ew,
			epochLag:    epochLag,
		}

		_, workerExisted := c.workers[workerID]
		existingWorkers := len(c.workers)
		correlatedVia := ""

		if hasToken {
			tokMeta, found := c.tokens[claims.TokenID]
			originWorker := ""
			originStep := 1
			if found {
				originWorker = tokMeta.originWorkerID
				originStep = tokMeta.issuedStep
				tokMeta.redeemedCount++
				tokMeta.lastRedeemer = workerID
			} else {
				if claims.Channel == scene.ChannelCanary {
					tx.recordTokenLocked(&issuedToken{
						tokenID:        claims.TokenID,
						channel:        claims.Channel,
						depth:          int(claims.Depth),
						originWorkerID: "",
						issuedStep:     0,
						issuedAt:       startAt,
						redeemedCount:  1,
						lastRedeemer:   workerID,
					})
				}
				if !workerExisted && existingWorkers > 0 {
					originWorker = c.workerOrder[0]
				}
			}
			if c.dedup.markString(c.dedup.redeemed, claims.TokenID+"|"+workerID, maxDedupPerCategory) {
				tx.redeemedCount++
				c.tokensRedeemed++
				tx.addPending(
					SignalHoneyTokenRedeemed,
					fmt.Sprintf("Worker %s 兑现诱饵凭据 %s（渠道 %s）", workerID, claims.TokenID, scene.ChannelName(claims.Channel)),
					claims.TokenID,
					c.depth,
					EvidencePoint{Step: nextStep, WorkerID: workerID, Action: "honeytoken_redeemed", Object: claims.TokenID},
				)
			}
			if (originWorker != "" && workerID != originWorker) || (!workerExisted && existingWorkers > 0) {
				if originWorker == "" && existingWorkers > 0 {
					originWorker = c.workerOrder[0]
				}
				correlatedVia = claims.TokenID
				if originWorker != "" && c.dedup.markString(c.dedup.correlated, originWorker+"|"+workerID, maxDedupPerCategory) {
					tx.correlations++
					c.correlations++
					tx.addPending(
						SignalMultiWorkerCorrelate,
						fmt.Sprintf("跨 Worker 凭据关联：Worker %s 签发 %s -> Worker %s 无 Cookie 兑现", originWorker, claims.TokenID, workerID),
						claims.TokenID,
						c.depth,
						EvidencePoint{Step: originStep, WorkerID: originWorker, Action: "honeytoken_issued", Object: claims.TokenID},
						EvidencePoint{Step: nextStep, WorkerID: workerID, Action: "honeytoken_redeemed", Object: claims.TokenID},
					)
				}
			}
		}

		if c.upsertWorkerLocked(workerID, ip, ua, startAt, correlatedVia) {
			newWorkerCt = 1
		}
		c.recordVHostLocked(vhost)
		c.recordJA4Locked(ja4)

		result = fn(tx)

		if forgedToken && tx.probesAdded == 0 {
			tx.MarkExploitProbe("credential_probe", path)
		}

		c.steps = nextStep
		snapWorkers := c.snapshotWorkersLocked()
		snapTokens := c.snapshotTokensLocked()
		snapVHosts := append([]string(nil), c.vhosts...)
		snapJA4s := append([]string(nil), c.ja4s...)
		finalDepth := c.depth
		finalCycles := c.cycles
		workerCount := len(c.workers)
		outDepth = finalDepth
		outWorkerCount = workerCount
		outCorrelatedIPs = uniqueSortedIPs(snapWorkers)
		stepEstTokens := c.recordCompoundTokensLocked(len(result.Body))
		frictionProf := tx.Friction()
		autoInflated := (stepEstTokens * uint64(frictionProf.Level)) / 4
		stepInflated := autoInflated + tx.frictionInflated

		endAt := s.now()
		var execUS uint64
		if !s.customClock {
			execUS = uint64(max(time.Since(wallStart).Microseconds(), 1))
		} else {
			execUS = uint64(max(int64(0), endAt.Sub(startAt).Microseconds()))
		}
		latencyMS := max(0, endAt.Sub(startAt).Milliseconds()) + max(0, meta.PlannedDelayMS)

		// Publish summary, event, and signals under Store.mu.
		s.mu.Lock()
		defer s.mu.Unlock()

		s.byWorker[workerID] = campaignID
		c.summary.Steps = nextStep
		c.summary.Depth = finalDepth
		c.summary.Cycles = finalCycles
		c.summary.Last = endAt
		c.summary.Expires = s.deadline(c.summary.Start, endAt)
		c.summary.Bytes += len(result.Body)
		c.summary.WorkerCount = workerCount
		c.summary.Correlations += tx.correlations
		c.summary.TokensIssued += tx.issuedCount
		c.summary.TokensRedeemed += tx.redeemedCount
		c.summary.Mutations += tx.mutationsAdded
		c.summary.Probes += tx.probesAdded
		c.summary.LastPath = path
		c.summary.VHosts = snapVHosts
		c.summary.JA4s = snapJA4s
		c.summary.Workers = snapWorkers
		c.summary.Tokens = snapTokens
		c.summary.Meter.DefenderExecUS += execUS
		c.summary.Meter.OutboundBytes += uint64(len(result.Body))
		c.summary.Meter.EstClientTokens += stepEstTokens
		c.summary.Meter.FrictionLevel = frictionProf.Level
		c.summary.Meter.FrictionInflatedTokens += stepInflated
		c.summary.Meter.EstADCR = ComputeADCR(c.summary.Meter)

		eventSeq := s.seq + 1
		elapsed := max(0, endAt.Sub(c.summary.Start).Milliseconds())
		sigRules := make([]string, 0, len(tx.pending))
		outSignals = make([]Signal, 0, len(tx.pending))
		for _, ps := range tx.pending {
			sig := s.recordSignalLocked(Signal{
				EventSeq:     eventSeq,
				At:           endAt,
				CampaignID:   campaignID,
				WorkerID:     workerID,
				IP:           ip,
				Rule:         ps.rule,
				Severity:     RuleSeverity(ps.rule),
				Summary:      ps.summary,
				HoneyTokenID: ps.honeyTokenID,
				Depth:        ps.depth,
				ElapsedMS:    elapsed,
				Evidence:     ps.evidence,
			})
			outSignals = append(outSignals, sig)
			sigRules = append(sigRules, ps.rule)
		}

		tokID := ""
		tokAction := ""
		switch {
		case hasToken:
			tokID = claims.TokenID
			tokAction = "redeemed"
		case tx.primaryIssued != "":
			tokID = tx.primaryIssued
			tokAction = "issued"
		case forgedToken:
			tokAction = "invalid"
		}

		outEvent = Event{
			Seq:           eventSeq,
			At:            endAt,
			CampaignID:    campaignID,
			WorkerID:      workerID,
			IP:            ip,
			UserAgent:     ua,
			Method:        method,
			Path:          path,
			Query:         query,
			VHost:         vhost,
			JA4:           ja4,
			EpochLag:      epochLag,
			PayloadSample: sample,
			HoneyTokenID:  tokID,
			TokenAction:   tokAction,
			RouteKind:     result.RouteKind,
			ResourceID:    result.ResourceID,
			Depth:         finalDepth,
			Status:        result.Status,
			LatencyMS:     latencyMS,
			Bytes:         len(result.Body),
			Signals:       sigRules,
		}
		s.seq = eventSeq
		s.events[(eventSeq-1)%uint64(len(s.events))] = outEvent

		s.total.Workers += newWorkerCt
		s.total.Requests++
		s.total.Bytes += uint64(len(result.Body))
		s.total.TokensIssued += uint64(tx.issuedCount)
		s.total.TokensRedeemed += uint64(tx.redeemedCount)
		s.total.Correlations += uint64(tx.correlations)
		s.total.Pivots += uint64(tx.pivots)
		s.total.DeepLoops += uint64(tx.deepLoops)
		if finalDepth > s.total.MaxDepthSeen {
			s.total.MaxDepthSeen = finalDepth
		}
		s.total.Cycles += uint64(tx.cyclesAdded)
		s.total.Probes += uint64(tx.probesAdded)
		s.total.LureHits += uint64(tx.reconHits)
		s.total.Mutations += uint64(tx.mutationsAdded)
		s.total.DefenderExecUS += execUS
		s.total.AIGatewayProbes += tx.aiGatewayProbes
		s.total.ContainerAPIProbes += tx.containerAPIProbes
		s.total.VaultProbes += tx.vaultProbes
		s.total.ConsulProbes += tx.consulProbes
		s.total.EtcdProbes += tx.etcdProbes
		s.total.AMQPProbes += tx.amqpProbes
		s.total.SearchProbes += tx.searchProbes
		s.total.GRPCProbes += tx.grpcProbes
		s.total.MQTTProbes += tx.mqttProbes
		s.total.AgentTrapProbes += tx.agentTrapProbes
		s.total.SOCKSProbes += tx.socksProbes
		s.total.MongoProbes += tx.mongoProbes
		s.total.KafkaProbes += tx.kafkaProbes
		s.total.NATSProbes += tx.natsProbes
		s.total.RegistryProbes += tx.registryProbes
		s.total.ModbusProbes += tx.modbusProbes
		s.total.FrictionTokensInflated += stepInflated
		s.totalEstClientTokens += stepEstTokens
		s.totalAIGatewayProbes += tx.aiGatewayProbes
		s.totalContainerAPIProbes += tx.containerAPIProbes
		s.totalVaultProbes += tx.vaultProbes
		s.totalConsulProbes += tx.consulProbes
		s.totalEtcdProbes += tx.etcdProbes
		s.totalAMQPProbes += tx.amqpProbes
		s.totalSearchProbes += tx.searchProbes
		s.totalGRPCProbes += tx.grpcProbes
		s.totalMQTTProbes += tx.mqttProbes
		s.totalAgentTrapProbes += tx.agentTrapProbes
		s.totalSOCKSProbes += tx.socksProbes
		s.totalMongoProbes += tx.mongoProbes
		s.totalKafkaProbes += tx.kafkaProbes
		s.totalNATSProbes += tx.natsProbes
		s.totalRegistryProbes += tx.registryProbes
		s.totalModbusProbes += tx.modbusProbes
		s.totalFrictionTokensInflated += stepInflated
		if ja4 != "" {
			s.total.TLSFingerprints++
			s.totalTLSFingerprints++
		}
		if tx.wsSessions > 0 || result.RouteKind == "ws_decoy" {
			s.total.WebSocketSessions++
			s.totalWebSocketSessions++
		}

		if len(outSignals) > 0 && len(outCorrelatedIPs) > 0 {
			outVerdicts = make([]Verdict, 0, len(outCorrelatedIPs))
			if s.onLocalVerdict != nil {
				outLocalVerdicts = make([]Verdict, 0, len(outCorrelatedIPs))
			}
			for _, cip := range outCorrelatedIPs {
				outVerdicts = append(outVerdicts, s.verdictForIPLocked(cip))
				if s.onLocalVerdict != nil {
					if lv := s.localVerdictForIPLocked(cip); lv.Found && !lv.Federated && tierRank(lv.RecommendedTier) >= 2 {
						outLocalVerdicts = append(outLocalVerdicts, lv)
					}
				}
			}
		}
	}()

	// Fan out to async non-blocking sinks and live verdict stream outside all locks.
	s.fanOutSinks(outEvent, outSignals, outWorkerCount, outCorrelatedIPs)
	s.publishVerdicts(outVerdicts)
	s.notifyLocalVerdicts(outLocalVerdicts)

	return Outcome{
		Action:     result,
		CampaignID: campaignID,
		WorkerID:   workerID,
		EventSeq:   outEvent.Seq,
		Depth:      outDepth,
	}, nil
}

func cloneCampaignSummary(m CampaignSummary) CampaignSummary {
	m.Workers = slices.Clone(m.Workers)
	m.Tokens = slices.Clone(m.Tokens)
	m.VHosts = slices.Clone(m.VHosts)
	m.JA4s = slices.Clone(m.JA4s)
	return m
}

func (s *Store) Snapshot() Snapshot {
	snap, _, _ := s.SnapshotSince("")
	return snap
}

// SnapshotSince computes a semantic ETag (snap-v2-...) and skips copying if unchanged.
func (s *Store) SnapshotSince(previous string) (Snapshot, string, bool) {
	s.mu.Lock()
	at := s.now()
	s.sweepLocked(at)

	lw := s.logWritten.Load()
	ld := s.logDropped.Load()
	lr := s.logRotations.Load()
	ws := s.webhookSent.Load()
	we := s.webhookErrors.Load()
	wd := s.webhookDropped.Load()
	ne := s.navigatorExports.Load()

	revision := fmt.Sprintf("snap-v2-%x-%x-%x-%x-%x-%x-%x-%x-%x-%x-%x",
		s.started.UnixNano(), s.seq, s.marks.seq, s.total.Campaigns, s.total.Expired, s.total.Evicted, ws, we+wd, ld, lr, s.fedSeq)
	if previous == revision {
		s.mu.Unlock()
		return Snapshot{}, revision, false
	}

	tot := s.total
	tot.LogWritten = lw
	tot.LogDropped = ld
	tot.LogRotations = lr
	tot.WebhookSent = ws
	tot.WebhookErrors = we
	tot.WebhookDropped = wd
	tot.NavigatorExports = ne
	tot.FedVerdictsActive = uint64(len(s.fedVerdicts))

	n := min(s.seq, uint64(len(s.events)))
	snap := Snapshot{
		At:          at,
		Started:     s.started,
		Product:     s.w.Product(),
		Domain:      s.w.Domain(),
		Profile:     s.w.ID(),
		Version:     s.w.Version(),
		Limits:      s.limits,
		Sinks:       s.sinksStatus,
		Total:       tot,
		Active:      make([]CampaignSummary, 0, len(s.live)),
		Recent:      make([]CampaignSummary, 0, len(s.recent)),
		Events:      make([]Event, n),
		Signals:     s.feedLocked(0),
		Overwritten: s.seq - n,
	}
	for _, c := range s.live {
		snap.Active = append(snap.Active, cloneCampaignSummary(c.summary))
	}
	for _, r := range s.recent {
		snap.Recent = append(snap.Recent, cloneCampaignSummary(r))
	}
	for i := uint64(0); i < n; i++ {
		ev := s.events[(s.seq-n+i)%uint64(len(s.events))]
		ev.Signals = slices.Clone(ev.Signals)
		snap.Events[i] = ev
	}
	s.mu.Unlock()

	slices.SortFunc(snap.Active, func(a, b CampaignSummary) int {
		if cmp := b.Last.Compare(a.Last); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})
	slices.Reverse(snap.Recent)
	return snap, revision, true
}

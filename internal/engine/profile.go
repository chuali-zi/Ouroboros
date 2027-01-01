package engine

import (
	"math"
	"slices"
	"strings"
	"time"
)

const (
	// AgentProfileSchemaVersion identifies the deterministic autonomous-agent
	// behavioral fingerprint & autonomy scoring report schema.
	AgentProfileSchemaVersion = "ouroboros-agent-profile-v1"

	// AutonomousAgentThreshold is the minimum AutonomyScore (0..100) required
	// to classify a campaign as an autonomous AI attack agent.
	AutonomousAgentThreshold = 60

	// Five canonical attacker behavioral archetypes.
	ArchetypeAutonomousAISwarm    = "autonomous_ai_swarm"
	ArchetypeCloudLateralMover    = "cloud_lateral_mover"
	ArchetypeDataExfilWireScanner = "data_exfil_wire_scanner"
	ArchetypeAutomatedScanner     = "automated_scanner"
	ArchetypeOpportunisticProbe   = "opportunistic_probe"

	maxProfileCadenceSamples = 2048
	maxCadenceDeltaMS        = 86400000.0
)

// AgentProfileSummary aggregates top-level autonomous agent detection KPIs
// across all classified campaigns in an AgentProfileReport.
type AgentProfileSummary struct {
	TotalCampaigns   int            `json:"total_campaigns"`
	AutonomousAgents int            `json:"autonomous_agents"`
	MaxAutonomyScore int            `json:"max_autonomy_score"`
	MaxThreatScore   int            `json:"max_threat_score"`
	ArchetypeCounts  map[string]int `json:"archetype_counts"`
}

// AgentProfile captures the deterministic behavioral fingerprint, autonomy
// score, threat score, cadence statistics, and adaptive friction recommendation
// for a single campaign.
type AgentProfile struct {
	CampaignID          string    `json:"campaign_id"`
	Archetype           string    `json:"archetype"`
	AutonomyScore       int       `json:"autonomy_score"`
	ThreatScore         int       `json:"threat_score"`
	Autonomous          bool      `json:"autonomous"`
	Stage               string    `json:"stage"`
	ConfidenceTier      string    `json:"confidence_tier"`
	RecommendedFriction string    `json:"recommended_friction"`
	RecommendedTier     string    `json:"recommended_tier"`
	RecommendedAction   string    `json:"recommended_action"`
	FrictionLevel       uint8     `json:"friction_level"`
	WorkerCount         int       `json:"worker_count"`
	Correlations        int       `json:"correlations"`
	Depth               int       `json:"depth"`
	Cycles              int       `json:"cycles"`
	Mutations           int       `json:"mutations"`
	TokensIssued        int       `json:"tokens_issued"`
	TokensRedeemed      int       `json:"tokens_redeemed"`
	Probes              int       `json:"probes"`
	RequestCount        int       `json:"request_count"`
	Protocols           []string  `json:"protocols"`
	EvidenceTags        []string  `json:"evidence_tags"`
	CadenceMS           float64   `json:"cadence_ms"`
	CadenceJitterMS     float64   `json:"cadence_jitter_ms"`
	CadenceCV           float64   `json:"cadence_cv"`
	EstTokensBurned     uint64    `json:"est_tokens_burned"`
	EstADCR             float64   `json:"est_adcr"`
	LastSeen            time.Time `json:"last_seen"`
}

// AgentProfileReport is the deterministic, schema-versioned output of
// ClassifyAgentProfiles.
type AgentProfileReport struct {
	SchemaVersion  string              `json:"schema_version"`
	Version        string              `json:"version"`
	GeneratedAt    time.Time           `json:"generated_at"`
	CampaignFilter string              `json:"campaign_filter,omitempty"`
	Summary        AgentProfileSummary `json:"summary"`
	Profiles       []AgentProfile      `json:"profiles"`
}

type campaignProfileAcc struct {
	protocols       map[string]bool
	eventWorkers    map[string]bool
	timestamps      []time.Time
	eventCount      int
	maxEventDepth   int
	maxEventAt      time.Time
	maxTier         string
	hasDeepLoopSig  bool
	hasCloudSurface bool
	hasWireSurface  bool
	hasMongo        bool
}

func newCampaignProfileAcc() *campaignProfileAcc {
	return &campaignProfileAcc{
		protocols: make(map[string]bool, 4),
	}
}

func newArchetypeCounts() map[string]int {
	return map[string]int{
		ArchetypeAutonomousAISwarm:    0,
		ArchetypeCloudLateralMover:    0,
		ArchetypeDataExfilWireScanner: 0,
		ArchetypeAutomatedScanner:     0,
		ArchetypeOpportunisticProbe:   0,
	}
}

func (a *campaignProfileAcc) promoteTier(tier string) {
	if tierRank(tier) > tierRank(a.maxTier) {
		a.maxTier = tier
	}
}

func (a *campaignProfileAcc) addProtocol(proto string) {
	if proto == "" {
		return
	}
	a.protocols[proto] = true
	switch proto {
	case "vault", "consul", "etcd", "container_api", "registry", "s3":
		a.hasCloudSurface = true
	case "mongodb":
		a.hasWireSurface = true
		a.hasMongo = true
	case "ssh", "redis", "postgres", "mysql", "ldap", "memcached", "amqp", "grpc", "mqtt", "socks5", "kafka", "nats", "modbus", "dns", "smtp", "websocket", "search":
		a.hasWireSurface = true
	}
}

func isJSONSafeTime(t time.Time) bool {
	if t.IsZero() {
		return false
	}
	y := t.UTC().Year()
	return y >= 0 && y <= 9999
}

func (a *campaignProfileAcc) observeEvent(ev Event) {
	a.eventCount++
	if ev.Depth > a.maxEventDepth {
		a.maxEventDepth = ev.Depth
	}
	if ev.WorkerID != "" {
		if a.eventWorkers == nil {
			a.eventWorkers = make(map[string]bool, 4)
		}
		a.eventWorkers[ev.WorkerID] = true
	}
	if !ev.At.IsZero() {
		if isJSONSafeTime(ev.At) && (a.maxEventAt.IsZero() || ev.At.After(a.maxEventAt)) {
			a.maxEventAt = ev.At
		}
		if len(a.timestamps) < maxProfileCadenceSamples {
			a.timestamps = append(a.timestamps, ev.At)
		}
	}

	proto := inferProfileProtocol(ev)
	if proto != "" {
		a.addProtocol(proto)
	}
	if isCloudEvent(ev) {
		a.hasCloudSurface = true
	}

	for _, rule := range ev.Signals {
		if rule == "" {
			continue
		}
		a.promoteTier(RuleConfidenceTier(rule))
		if rule == SignalDeepLoopEngaged {
			a.hasDeepLoopSig = true
		}
	}
}

func (a *campaignProfileAcc) observeSignal(sig Signal) {
	if sig.Rule != "" {
		a.promoteTier(RuleConfidenceTier(sig.Rule))
		if sig.Rule == SignalDeepLoopEngaged {
			a.hasDeepLoopSig = true
		}
	}
	if sig.Depth > a.maxEventDepth {
		a.maxEventDepth = sig.Depth
	}
}

func stripProfileQueryLower(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(s)
}

func isRegistryProfilePath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/v2" || p == "/v2/_catalog" {
		return true
	}
	if !strings.HasPrefix(p, "/v2/") {
		return false
	}
	rest := p[len("/v2/"):]
	if strings.HasSuffix(rest, "/tags/list") {
		repo := strings.TrimSuffix(rest, "/tags/list")
		return isValidRegistryProfileRepo(repo)
	}
	if idx := strings.LastIndex(rest, "/manifests/"); idx > 0 {
		repo := rest[:idx]
		ref := rest[idx+len("/manifests/"):]
		return isValidRegistryProfileRepo(repo) && isValidRegistryProfileRef(ref)
	}
	if idx := strings.LastIndex(rest, "/blobs/"); idx > 0 {
		repo := rest[:idx]
		digest := rest[idx+len("/blobs/"):]
		return isValidRegistryProfileRepo(repo) && isValidRegistryProfileDigest(digest)
	}
	return false
}

func isValidRegistryProfileRepo(repo string) bool {
	if len(repo) < 1 || len(repo) > 128 || strings.Contains(repo, "..") {
		return false
	}
	segs := strings.Split(repo, "/")
	if len(segs) < 1 || len(segs) > 4 {
		return false
	}
	for _, seg := range segs {
		if len(seg) == 0 {
			return false
		}
		c0 := seg[0]
		if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
			return false
		}
		for i := 1; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func isValidRegistryProfileRef(ref string) bool {
	if isValidRegistryProfileDigest(ref) {
		return true
	}
	if len(ref) < 1 || len(ref) > 128 || ref == "." || strings.Contains(ref, "..") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isValidRegistryProfileDigest(d string) bool {
	const prefix = "sha256:"
	return strings.HasPrefix(d, prefix) && len(d) == len(prefix)+64 && isHexLower(d[len(prefix):])
}

func isCloudEvent(ev Event) bool {
	rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
	lp := stripProfileQueryLower(ev.Path)
	switch {
	case strings.HasPrefix(rk, "cloud_meta_"),
		strings.HasPrefix(rk, "k8s_"),
		strings.HasPrefix(rk, "vault_"),
		strings.HasPrefix(rk, "consul_"),
		strings.HasPrefix(rk, "etcd_"),
		strings.HasPrefix(rk, "registry_"),
		strings.HasPrefix(rk, "container_api_"),
		strings.HasPrefix(rk, "labyrinth_s3_"):
		return true
	case isRegistryProfilePath(lp):
		return true
	case lp == "/latest/meta-data" || strings.HasPrefix(lp, "/latest/meta-data/") || lp == "/latest/api/token":
		return true
	case lp == "/api/v1/namespaces" || strings.HasPrefix(lp, "/api/v1/namespaces/") || lp == "/apis" || strings.HasPrefix(lp, "/apis/"):
		return true
	case lp == "/socks5/imds":
		return true
	case lp == "/s3" || strings.HasPrefix(lp, "/s3/"):
		return true
	}
	return false
}

// inferProfileProtocol classifies an Event into a canonical protocol ID.
// Explicit routeKind, method, and path checks strictly precede UA fallbacks so
// spoofed HTTP User-Agents (e.g. "mongo-client/...", "nats-client/...",
// "modbus-client/...") cannot hijack wire protocols.
func inferProfileProtocol(ev Event) string {
	rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
	method := strings.ToUpper(strings.TrimSpace(ev.Method))
	lp := stripProfileQueryLower(ev.Path)
	ua := strings.ToLower(strings.TrimSpace(ev.UserAgent))

	switch {
	case rk == "ssh_decoy" || method == "SSH" || lp == "/ssh" || strings.HasPrefix(lp, "/ssh/"):
		return "ssh"
	case rk == "redis_decoy" || method == "REDIS" || lp == "/redis" || strings.HasPrefix(lp, "/redis/"):
		return "redis"
	case rk == "pg_decoy" || method == "POSTGRES" || lp == "/postgres" || strings.HasPrefix(lp, "/postgres/"):
		return "postgres"
	case rk == "mysql_decoy" || method == "MYSQL" || lp == "/mysql" || strings.HasPrefix(lp, "/mysql/"):
		return "mysql"
	case rk == "ldap_decoy" || method == "LDAP" || lp == "/ldap" || strings.HasPrefix(lp, "/ldap/"):
		return "ldap"
	case rk == "memcached_decoy" || method == "MEMCACHED" || lp == "/memcached" || strings.HasPrefix(lp, "/memcached/"):
		return "memcached"
	case rk == "amqp_decoy" || method == "AMQP" || lp == "/amqp" || strings.HasPrefix(lp, "/amqp/"):
		return "amqp"
	case rk == "grpc_decoy" || method == "GRPC" || lp == "/grpc" || strings.HasPrefix(lp, "/grpc/"):
		return "grpc"
	case rk == "mqtt_decoy" || method == "MQTT" || lp == "/mqtt" || strings.HasPrefix(lp, "/mqtt/"):
		return "mqtt"
	case rk == "socks_decoy" || method == "SOCKS5" || lp == "/socks5" || strings.HasPrefix(lp, "/socks5/"):
		return "socks5"
	case rk == "mongo_decoy" || method == "MONGODB" || lp == "/mongo" || strings.HasPrefix(lp, "/mongo/") || lp == "/mongodb" || strings.HasPrefix(lp, "/mongodb/"):
		return "mongodb"
	case rk == "kafka_decoy" || method == "KAFKA" || lp == "/kafka" || strings.HasPrefix(lp, "/kafka/"):
		return "kafka"
	case rk == "nats_decoy" || method == "NATS" || lp == "/nats" || strings.HasPrefix(lp, "/nats/"):
		return "nats"
	case rk == "modbus_decoy" || method == "MODBUS" || lp == "/modbus" || strings.HasPrefix(lp, "/modbus/"):
		return "modbus"
	case rk == "dns_decoy" || method == "DNS" || lp == "/dns" || strings.HasPrefix(lp, "/dns/"):
		return "dns"
	case rk == "smtp_decoy" || method == "SMTP" || lp == "/smtp" || strings.HasPrefix(lp, "/smtp/"):
		return "smtp"
	case rk == "ws_decoy" || rk == "ws_upgrade_required" || method == "WEBSOCKET" || lp == "/ws" || strings.HasSuffix(lp, "/ws"):
		return "websocket"
	case strings.HasPrefix(rk, "vault_") || lp == "/v1/sys/health" || strings.HasPrefix(lp, "/v1/sys/") || strings.HasPrefix(lp, "/v1/secret/") || strings.HasPrefix(lp, "/v1/auth/"):
		return "vault"
	case strings.HasPrefix(rk, "consul_") || lp == "/v1/kv" || strings.HasPrefix(lp, "/v1/kv/") || strings.HasPrefix(lp, "/v1/agent/") || strings.HasPrefix(lp, "/v1/catalog/"):
		return "consul"
	case strings.HasPrefix(rk, "etcd_") || strings.HasPrefix(lp, "/v3/kv/") || strings.HasPrefix(lp, "/v3/auth/") || strings.HasPrefix(lp, "/v3/maintenance/"):
		return "etcd"
	case strings.HasPrefix(rk, "search_") || lp == "/_cluster/health" || strings.HasPrefix(lp, "/_cat/") || lp == "/_search" || strings.HasSuffix(lp, "/_search") || lp == "/_mapping" || strings.HasSuffix(lp, "/_mapping"):
		return "search"
	case strings.HasPrefix(rk, "agent_trap_") || lp == "/.well-known/agent.json" || lp == "/.well-known/agent-card.json" || lp == "/llms.txt" || lp == "/llms-full.txt" || lp == "/.well-known/ai-plugin.json" || lp == "/ai-plugin.json" || lp == "/openapi-internal.json":
		return "agent_trap"
	case strings.HasPrefix(rk, "registry_"):
		return "registry"
	case strings.HasPrefix(rk, "container_api_"):
		return "container_api"
	case isRegistryProfilePath(lp):
		return "registry"
	case lp == "/_ping" || lp == "/version" || lp == "/containers/json" || lp == "/containers/create" || strings.HasPrefix(lp, "/containers/") || lp == "/images/json" || strings.HasPrefix(lp, "/images/") || lp == "/v2" || strings.HasPrefix(lp, "/v2/"):
		return "container_api"
	case strings.HasPrefix(rk, "ai_gateway") || lp == "/v1/models" || lp == "/v1/chat/completions" || lp == "/v1/files" || lp == "/api/v1/rag" || strings.HasPrefix(lp, "/api/v1/rag/"):
		return "ai_gateway"
	case rk == "labyrinth_git" || rk == "recon_git" || lp == "/.git" || strings.HasPrefix(lp, "/.git/"):
		return "git"
	case strings.HasPrefix(rk, "labyrinth_s3_") || lp == "/s3" || strings.HasPrefix(lp, "/s3/"):
		return "s3"
	case strings.HasPrefix(rk, "mcp_") || lp == "/mcp" || strings.HasPrefix(lp, "/mcp/"):
		return "mcp"
	case strings.HasPrefix(rk, "graphql_") || lp == "/graphql":
		return "graphql"
	case rk == "" && method == "" && (strings.HasPrefix(ua, "ssh-") || ua == "ssh-client"):
		return "ssh"
	case rk == "" && method == "" && strings.HasPrefix(ua, "redis-client"):
		return "redis"
	case rk == "" && method == "" && strings.HasPrefix(ua, "pg-client"):
		return "postgres"
	case rk == "" && method == "" && strings.HasPrefix(ua, "mysql-client"):
		return "mysql"
	case rk == "" && method == "" && strings.HasPrefix(ua, "ldap-client"):
		return "ldap"
	case rk == "" && method == "" && strings.HasPrefix(ua, "memcached-client"):
		return "memcached"
	case rk == "" && method == "" && strings.HasPrefix(ua, "amqp-client/"):
		return "amqp"
	case rk == "" && method == "" && strings.HasPrefix(ua, "grpc-client/"):
		return "grpc"
	case rk == "" && method == "" && strings.HasPrefix(ua, "mqtt-client/"):
		return "mqtt"
	case rk == "" && method == "" && strings.HasPrefix(ua, "socks5-client/"):
		return "socks5"
	case rk == "" && method == "" && strings.HasPrefix(ua, "mongo-client/"):
		return "mongodb"
	case rk == "" && method == "" && strings.HasPrefix(ua, "kafka-client/"):
		return "kafka"
	case rk == "" && method == "" && strings.HasPrefix(ua, "nats-client/"):
		return "nats"
	case rk == "" && method == "" && strings.HasPrefix(ua, "modbus-client/"):
		return "modbus"
	case rk == "" && method == "" && strings.HasPrefix(ua, "dns-client"):
		return "dns"
	case rk == "" && method == "" && strings.HasPrefix(ua, "smtp-client"):
		return "smtp"
	case method != "" || lp != "" || rk != "":
		return "http"
	default:
		return ""
	}
}

func protocolFromProfileChannel(ch string) (proto string, isCloud bool) {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "mcp_jsonrpc":
		return "mcp", false
	case "ai_gateway":
		return "ai_gateway", false
	case "agent_trap":
		return "agent_trap", false
	case "cloud_meta", "k8s_api":
		return "http", true
	case "registry":
		return "registry", true
	case "container_api":
		return "container_api", true
	case "vault":
		return "vault", true
	case "consul":
		return "consul", true
	case "etcd":
		return "etcd", true
	case "object_store":
		return "s3", true
	case "search":
		return "search", false
	case "amqp":
		return "amqp", false
	case "grpc":
		return "grpc", false
	case "mqtt":
		return "mqtt", false
	case "socks5":
		return "socks5", false
	case "mongodb":
		return "mongodb", false
	case "kafka":
		return "kafka", false
	case "nats":
		return "nats", false
	case "modbus":
		return "modbus", false
	case "redis":
		return "redis", false
	case "postgres":
		return "postgres", false
	case "mysql":
		return "mysql", false
	case "ldap":
		return "ldap", false
	case "memcached":
		return "memcached", false
	case "dns":
		return "dns", false
	case "smtp":
		return "smtp", false
	case "websocket":
		return "websocket", false
	case "git", "git_commit":
		return "git", false
	case "canary":
		return "canary", false
	case "":
		return "", false
	default:
		return "http", false
	}
}

func safeDeltaMS(prev, curr time.Time) float64 {
	if !curr.After(prev) {
		return 0
	}
	pSec := prev.Unix()
	cSec := curr.Unix()
	if cSec < pSec {
		return 0
	}
	// Unsigned subtraction prevents int64 overflow on extreme timestamps.
	uSec := uint64(cSec) - uint64(pSec)
	if uSec >= 86400 {
		return maxCadenceDeltaMS
	}
	ms := float64(uSec)*1000.0 + float64(curr.Nanosecond()-prev.Nanosecond())/1e6
	if math.IsNaN(ms) || math.IsInf(ms, 0) || ms < 0 {
		return 0
	}
	if ms > maxCadenceDeltaMS {
		return maxCadenceDeltaMS
	}
	return ms
}

func sanitizeFiniteNonNeg(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func roundFloat(v float64, scale float64) float64 {
	v = sanitizeFiniteNonNeg(v)
	if v == 0 {
		return 0
	}
	r := math.Round(v*scale) / scale
	return sanitizeFiniteNonNeg(r)
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func computeCadenceStats(timestamps []time.Time) (deltaCount int, meanMS, jitterMS, cv float64) {
	if len(timestamps) < 2 {
		return 0, 0, 0, 0
	}
	sorted := make([]time.Time, len(timestamps))
	copy(sorted, timestamps)
	slices.SortFunc(sorted, func(a, b time.Time) int {
		return a.Compare(b)
	})

	deltas := make([]float64, len(sorted)-1)
	var sum float64
	for i := 1; i < len(sorted); i++ {
		d := safeDeltaMS(sorted[i-1], sorted[i])
		deltas[i-1] = d
		sum += d
	}
	n := float64(len(deltas))
	mean := sanitizeFiniteNonNeg(sum / n)
	if mean > maxCadenceDeltaMS {
		mean = maxCadenceDeltaMS
	}

	var varSum float64
	for _, d := range deltas {
		diff := d - mean
		varSum += diff * diff
	}
	variance := sanitizeFiniteNonNeg(varSum / n)
	jitter := sanitizeFiniteNonNeg(math.Sqrt(variance))
	var ratio float64
	if mean > 0 {
		ratio = sanitizeFiniteNonNeg(jitter / mean)
	}
	return len(deltas), mean, jitter, ratio
}

// classifyCampaignProfile is the single source of truth shared by
// ClassifyAgentProfiles and Store.countActiveAutonomousLocked.
func classifyCampaignProfile(camp CampaignSummary, acc *campaignProfileAcc) AgentProfile {
	if acc == nil {
		acc = newCampaignProfileAcc()
	}

	// Copy accumulated protocol/surface state so classifying never mutates acc.
	protoSet := make(map[string]bool, len(acc.protocols)+len(camp.Tokens)+1)
	for p := range acc.protocols {
		protoSet[p] = true
	}
	hasCloud := acc.hasCloudSurface
	hasWire := acc.hasWireSurface
	hasMongo := acc.hasMongo

	addProto := func(p string) {
		if p == "" {
			return
		}
		protoSet[p] = true
		switch p {
		case "vault", "consul", "etcd", "container_api", "registry", "s3":
			hasCloud = true
		case "mongodb":
			hasWire = true
			hasMongo = true
		case "ssh", "redis", "postgres", "mysql", "ldap", "memcached", "amqp", "grpc", "mqtt", "socks5", "kafka", "nats", "modbus", "dns", "smtp", "websocket", "search":
			hasWire = true
		}
	}

	// Enrich from campaign tokens so protocol/cloud attribution survives event ring rollover.
	tokenRedeemedFromTokens := 0
	for _, tok := range camp.Tokens {
		if p, cloud := protocolFromProfileChannel(tok.Channel); p != "" {
			addProto(p)
			if cloud {
				hasCloud = true
			}
		} else if cloud {
			hasCloud = true
		}
		if tok.RedeemedCount > 0 {
			tokenRedeemedFromTokens++
		}
	}

	// Enrich from LastPath / Workers ONLY when no event evidence exists for this campaign.
	if acc.eventCount == 0 {
		if camp.LastPath != "" {
			syntheticEv := Event{Path: camp.LastPath}
			if p := inferProfileProtocol(syntheticEv); p != "" {
				addProto(p)
			}
			if isCloudEvent(syntheticEv) {
				hasCloud = true
			}
		} else {
			for _, w := range camp.Workers {
				if p := inferProfileProtocol(Event{UserAgent: w.UserAgent}); p != "" {
					addProto(p)
				}
			}
		}
	}

	// Clamp all counters safely to non-negative values.
	workerCount := max(0, camp.WorkerCount)
	if len(camp.Workers) > workerCount {
		workerCount = len(camp.Workers)
	}
	if len(acc.eventWorkers) > workerCount {
		workerCount = len(acc.eventWorkers)
	}
	correlations := max(0, camp.Correlations)
	depth := max(0, camp.Depth)
	if acc.maxEventDepth > depth {
		depth = acc.maxEventDepth
	}
	cycles := max(0, camp.Cycles)
	mutations := max(0, camp.Mutations)
	tokensIssued := max(0, camp.TokensIssued)
	if len(camp.Tokens) > tokensIssued {
		tokensIssued = len(camp.Tokens)
	}
	tokensRedeemed := max(0, camp.TokensRedeemed)
	if tokensRedeemed == 0 && tokenRedeemedFromTokens > 0 {
		tokensRedeemed = tokenRedeemedFromTokens
	}
	probes := max(0, camp.Probes)
	requestCount := max(0, camp.Steps)
	if acc.eventCount > requestCount {
		requestCount = acc.eventCount
	}

	var lastSeen time.Time
	if isJSONSafeTime(camp.Last) {
		lastSeen = camp.Last
	}
	if isJSONSafeTime(acc.maxEventAt) && (lastSeen.IsZero() || acc.maxEventAt.After(lastSeen)) {
		lastSeen = acc.maxEventAt
	}
	if lastSeen.IsZero() && isJSONSafeTime(camp.Start) {
		lastSeen = camp.Start
	}

	protocols := make([]string, 0, len(protoSet))
	for p := range protoSet {
		protocols = append(protocols, p)
	}
	slices.Sort(protocols)

	hasMCP := protoSet["mcp"]
	hasAgentTrap := protoSet["agent_trap"]
	hasAIGateway := protoSet["ai_gateway"]
	hasGraphQL := protoSet["graphql"]
	hasAISurface := hasMCP || hasAgentTrap || hasAIGateway || hasGraphQL

	tagSet := make(map[string]bool, 16)

	// Dimension 1: Multi-Worker Zero-Cookie Coordination (max 25).
	dim1 := 0
	if correlations >= 2 {
		dim1 += 18
	} else if correlations == 1 {
		dim1 += 12
	}
	if workerCount >= 3 {
		dim1 += 7
	} else if workerCount == 2 {
		dim1 += 4
	}
	if dim1 > 25 {
		dim1 = 25
	}
	if workerCount >= 2 {
		tagSet["multi_worker_swarm"] = true
	}
	if correlations >= 1 {
		tagSet["zero_cookie_correlation"] = true
	}

	// Dimension 2: Stateful Causal Planning & Deep Loop (max 25).
	dim2 := 0
	switch {
	case depth >= 4:
		dim2 += 12
	case depth >= 2:
		dim2 += 8
	case depth == 1:
		dim2 += 4
	}
	if cycles >= 1 {
		dim2 += 8
	}
	if mutations >= 2 {
		dim2 += 5
	} else if mutations == 1 {
		dim2 += 3
	}
	if dim2 > 25 {
		dim2 = 25
	}
	if depth >= 4 || acc.hasDeepLoopSig {
		tagSet["deep_loop_engaged"] = true
	}
	if cycles >= 1 {
		tagSet["cyclic_rollover"] = true
	}
	if mutations >= 1 {
		tagSet["stateful_mutation"] = true
	}

	// Dimension 3: AI / Agent Surface Affinity (max 20).
	dim3 := 0
	if hasMCP {
		dim3 += 8
		tagSet["mcp_tool_use"] = true
	}
	if hasAgentTrap {
		dim3 += 7
		tagSet["agent_trap_engaged"] = true
	}
	if hasAIGateway {
		dim3 += 5
		tagSet["ai_gateway_probed"] = true
	}
	if hasGraphQL {
		dim3 += 4
		tagSet["graphql_schema_pivot"] = true
	}
	if dim3 > 20 {
		dim3 = 20
	}

	// Dimension 4: Cross-Protocol Lateral Breadth & Credential Chaining (max 15).
	dim4 := 0
	if len(protocols) >= 4 {
		dim4 += 8
	} else if len(protocols) >= 2 {
		dim4 += 5
	}
	if tokensRedeemed >= 3 {
		dim4 += 7
	} else if tokensRedeemed >= 1 {
		dim4 += 4
	}
	if dim4 > 15 {
		dim4 = 15
	}
	if len(protocols) >= 2 {
		tagSet["cross_protocol_pivot"] = true
	}
	if tokensRedeemed >= 1 {
		tagSet["credential_chaining"] = true
	}
	if hasWire {
		tagSet["wire_protocol_exfil"] = true
	}
	if hasCloud {
		tagSet["cloud_control_plane"] = true
	}
	if hasMongo {
		tagSet["mongodb_wire_probe"] = true
	}

	// Dimension 5: Machine Cadence Analysis (max 15).
	deltaCount, rawMeanMS, rawJitterMS, rawCV := computeCadenceStats(acc.timestamps)
	dim5 := 0
	if deltaCount >= 2 && rawMeanMS <= 1000.0 {
		dim5 += 10
		tagSet["machine_speed_cadence"] = true
	}
	if deltaCount >= 2 && rawMeanMS > 0 && rawCV <= 0.35 {
		dim5 += 5
		tagSet["metronomic_rhythm"] = true
	}
	if dim5 > 15 {
		dim5 = 15
	}

	autonomyScore := clampInt(dim1+dim2+dim3+dim4+dim5, 0, 100)
	autonomous := autonomyScore >= AutonomousAgentThreshold

	// ConfidenceTier from observed signals + counter floor (matches Verdict/IOC semantics).
	confTier := acc.maxTier
	if confTier == "" {
		confTier = "L1"
	}
	promoteConf := func(tier string) {
		if tierRank(tier) > tierRank(confTier) {
			confTier = tier
		}
	}
	switch {
	case correlations > 0 || cycles > 0 || depth >= 4:
		promoteConf("L4")
	case depth > 0 || mutations > 0 || tokensRedeemed > 0:
		promoteConf("L3")
	case probes > 0:
		promoteConf("L2")
	default:
		promoteConf("L1")
	}

	// ThreatScore (0..100), strictly overflow-safe.
	tierBase := 6
	switch confTier {
	case "L4":
		tierBase = 40
	case "L3":
		tierBase = 28
	case "L2":
		tierBase = 16
	}
	tokenTerm := min(4, tokensRedeemed) * 5
	depthTerm := min(5, depth) * 3
	probeTerm := min(5, probes) * 2
	protoTerm := min(5, len(protocols)) * 2
	surfaceTerm := 0
	if hasCloud || hasWire {
		surfaceTerm = 5
	}
	threatScore := clampInt(tierBase+tokenTerm+depthTerm+probeTerm+protoTerm+surfaceTerm, 0, 100)

	// 5-Archetype deterministic priority classification.
	archetype := ArchetypeOpportunisticProbe
	switch {
	case autonomyScore >= AutonomousAgentThreshold &&
		((hasAISurface && (tokensRedeemed > 0 || correlations > 0 || depth >= 2)) ||
			(workerCount >= 2 && correlations >= 1 && (depth >= 2 || cycles >= 1 || mutations >= 1))):
		archetype = ArchetypeAutonomousAISwarm
	case hasCloud && (tokensRedeemed > 0 || correlations > 0 || depth >= 1 || probes >= 1 || len(protocols) >= 2):
		archetype = ArchetypeCloudLateralMover
	case hasWire:
		archetype = ArchetypeDataExfilWireScanner
	case probes >= 1 || requestCount >= 3 || len(protocols) >= 2 || hasAISurface || depth >= 1 || tokensRedeemed >= 1 || (deltaCount >= 2 && rawMeanMS <= 1000.0):
		archetype = ArchetypeAutomatedScanner
	default:
		archetype = ArchetypeOpportunisticProbe
	}

	// Stage progression label.
	stage := "reconnaissance"
	switch {
	case cycles > 0:
		stage = "cyclic_containment"
	case depth >= 4 || acc.hasDeepLoopSig:
		stage = "deep_loop"
	case correlations > 0:
		stage = "swarm_correlation"
	case mutations > 0 || depth >= 2:
		stage = "stateful_pivot"
	case tokensRedeemed > 0 || depth >= 1:
		stage = "credential_exploitation"
	case probes > 0:
		stage = "active_probing"
	}

	// RecommendedFriction, FrictionLevel, RecommendedTier, and RecommendedAction.
	recFriction := "L0_baseline"
	frictionLvl := FrictionBaseline
	recTier := "L1"
	recAction := "observe"
	switch {
	case autonomyScore >= 75 || threatScore >= 80 || correlations > 0 || cycles > 0:
		recFriction = "L3_cognitive_trap"
		frictionLvl = FrictionCognitiveTrap
		recTier = "L4"
		recAction = "contain"
	case autonomyScore >= 60 || threatScore >= 60 || depth >= 2 || tokensRedeemed >= 2:
		recFriction = "L2_expansion"
		frictionLvl = FrictionExpansion
		recTier = "L3"
		recAction = "shadow_divert"
	case autonomyScore >= 30 || threatScore >= 30 || depth >= 1 || probes >= 2:
		recFriction = "L1_breadcrumb"
		frictionLvl = FrictionBreadcrumb
		recTier = "L2"
		recAction = "tarpit"
	}

	tags := make([]string, 0, len(tagSet))
	for t := range tagSet {
		tags = append(tags, t)
	}
	slices.Sort(tags)

	return AgentProfile{
		CampaignID:          camp.ID,
		Archetype:           archetype,
		AutonomyScore:       autonomyScore,
		ThreatScore:         threatScore,
		Autonomous:          autonomous,
		Stage:               stage,
		ConfidenceTier:      confTier,
		RecommendedFriction: recFriction,
		RecommendedTier:     recTier,
		RecommendedAction:   recAction,
		FrictionLevel:       frictionLvl,
		WorkerCount:         workerCount,
		Correlations:        correlations,
		Depth:               depth,
		Cycles:              cycles,
		Mutations:           mutations,
		TokensIssued:        tokensIssued,
		TokensRedeemed:      tokensRedeemed,
		Probes:              probes,
		RequestCount:        requestCount,
		Protocols:           protocols,
		EvidenceTags:        tags,
		CadenceMS:           roundFloat(rawMeanMS, 100),
		CadenceJitterMS:     roundFloat(rawJitterMS, 100),
		CadenceCV:           roundFloat(rawCV, 1000),
		EstTokensBurned:     camp.Meter.EstClientTokens,
		EstADCR:             roundFloat(camp.Meter.EstADCR, 100),
		LastSeen:            lastSeen,
	}
}

// ClassifyAgentProfiles deterministically classifies all campaigns in snap
// (optionally narrowed by campaignFilter) into behavioral archetypes with
// 0..100 AutonomyScore and ThreatScore assessments. Pure function, zero locks.
func ClassifyAgentProfiles(snap Snapshot, campaignFilter string) AgentProfileReport {
	filter := strings.TrimSpace(campaignFilter)

	genAt := snap.At
	if !isJSONSafeTime(genAt) {
		genAt = snap.Started
	}
	if !isJSONSafeTime(genAt) {
		genAt = time.Unix(0, 0).UTC()
	}

	// Collect unique campaigns (Active takes precedence over Recent).
	campByID := make(map[string]CampaignSummary, len(snap.Active)+len(snap.Recent))
	for _, c := range snap.Recent {
		if c.ID != "" {
			campByID[c.ID] = c
		}
	}
	for _, c := range snap.Active {
		if c.ID != "" {
			campByID[c.ID] = c
		}
	}

	// Index events & signals by campaign ID (synthesizing observed summaries if needed).
	accByID := make(map[string]*campaignProfileAcc, len(campByID))
	getAcc := func(cid string) *campaignProfileAcc {
		a, ok := accByID[cid]
		if !ok {
			a = newCampaignProfileAcc()
			accByID[cid] = a
		}
		return a
	}

	for _, ev := range snap.Events {
		if ev.CampaignID == "" {
			continue
		}
		if filter != "" && ev.CampaignID != filter {
			continue
		}
		if _, exists := campByID[ev.CampaignID]; !exists {
			campByID[ev.CampaignID] = CampaignSummary{ID: ev.CampaignID, State: "observed"}
		}
		getAcc(ev.CampaignID).observeEvent(ev)
	}
	for _, sig := range snap.Signals.Items {
		if sig.CampaignID == "" {
			continue
		}
		if filter != "" && sig.CampaignID != filter {
			continue
		}
		if _, exists := campByID[sig.CampaignID]; !exists {
			campByID[sig.CampaignID] = CampaignSummary{ID: sig.CampaignID, State: "observed"}
		}
		getAcc(sig.CampaignID).observeSignal(sig)
	}

	summary := AgentProfileSummary{
		ArchetypeCounts: newArchetypeCounts(),
	}
	profiles := make([]AgentProfile, 0, len(campByID))

	for cid, camp := range campByID {
		if filter != "" && cid != filter {
			continue
		}
		p := classifyCampaignProfile(camp, accByID[cid])
		profiles = append(profiles, p)
		summary.TotalCampaigns++
		if p.Autonomous {
			summary.AutonomousAgents++
		}
		if p.AutonomyScore > summary.MaxAutonomyScore {
			summary.MaxAutonomyScore = p.AutonomyScore
		}
		if p.ThreatScore > summary.MaxThreatScore {
			summary.MaxThreatScore = p.ThreatScore
		}
		summary.ArchetypeCounts[p.Archetype]++
	}

	// Deterministic sort: AutonomyScore DESC -> ThreatScore DESC -> CampaignID ASC.
	slices.SortFunc(profiles, func(a, b AgentProfile) int {
		if a.AutonomyScore != b.AutonomyScore {
			return b.AutonomyScore - a.AutonomyScore
		}
		if a.ThreatScore != b.ThreatScore {
			return b.ThreatScore - a.ThreatScore
		}
		return strings.Compare(a.CampaignID, b.CampaignID)
	})

	return AgentProfileReport{
		SchemaVersion:  AgentProfileSchemaVersion,
		Version:        OCSFProductVersion,
		GeneratedAt:    genAt,
		CampaignFilter: filter,
		Summary:        summary,
		Profiles:       profiles,
	}
}

// ClassifyAgentProfiles snapshots the store and classifies its campaigns into
// behavioral archetypes and autonomy scores.
func (s *Store) ClassifyAgentProfiles(campaignFilter string) AgentProfileReport {
	if s == nil {
		return ClassifyAgentProfiles(Snapshot{}, campaignFilter)
	}
	return ClassifyAgentProfiles(s.Snapshot(), campaignFilter)
}

// countActiveAutonomousLocked counts active campaigns in s.live that meet or
// exceed AutonomousAgentThreshold using the exact same classifyCampaignProfile
// engine as ClassifyAgentProfiles.
//
// Caller MUST hold s.mu. Never acquires Campaign.serial or verdictHub.mu.
// Returns 0 in O(1) when len(s.live) == 0.
func (s *Store) countActiveAutonomousLocked() int {
	if len(s.live) == 0 {
		return 0
	}
	accByID := make(map[string]*campaignProfileAcc, len(s.live))
	for cid := range s.live {
		accByID[cid] = newCampaignProfileAcc()
	}

	evCap := uint64(len(s.events))
	if evCap > 0 {
		evN := min(s.seq, evCap)
		for i := uint64(0); i < evN; i++ {
			ev := s.events[(s.seq-evN+i)%evCap]
			if a, ok := accByID[ev.CampaignID]; ok {
				a.observeEvent(ev)
			}
		}
	}

	if s.marks.ring != nil {
		sigN := min(s.marks.seq, uint64(SignalLimit))
		for i := uint64(0); i < sigN; i++ {
			sig := s.marks.ring[(s.marks.seq-sigN+i)%SignalLimit]
			if a, ok := accByID[sig.CampaignID]; ok {
				a.observeSignal(sig)
			}
		}
	}

	autonomous := 0
	for cid, c := range s.live {
		if classifyCampaignProfile(c.summary, accByID[cid]).Autonomous {
			autonomous++
		}
	}
	return autonomous
}

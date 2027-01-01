package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// AttackGraphSchemaVersion identifies the GET /control/attack-graph JSON schema.
	AttackGraphSchemaVersion = "ouroboros-graph-v1"

	DefaultAttackGraphMaxNodes = 128
	MinAttackGraphMaxNodes     = 8
	MaxAttackGraphMaxNodes     = 512
	MaxAttackGraphEdges        = 1024

	defaultAttackGraphRateLimit  = 120
	defaultAttackGraphRateWindow = 10 * time.Second

	maxAttackGraphQueryBytes    = 512
	maxAttackGraphCampaignBytes = 128
	maxGraphAttrSampleItems     = 6
	graphDeepLoopFloor          = 4
)

// AttackGraphOptions configures deterministic 5-layer attack topology projection.
type AttackGraphOptions struct {
	CampaignID string
	MaxNodes   int
}

// AttackGraphMeta summarizes bounded graph cardinality, truncation, and revision state.
type AttackGraphMeta struct {
	NodeCount        int    `json:"node_count"`
	EdgeCount        int    `json:"edge_count"`
	MaxNodes         int    `json:"max_nodes"`
	Truncated        bool   `json:"truncated"`
	CampaignCount    int    `json:"campaign_count"`
	CrossWorkerEdges int    `json:"cross_worker_edges"`
	CampaignFilter   string `json:"campaign_filter"`
	Revision         string `json:"revision"`
}

// AttackGraphNode is one entity in the 5-layer attack topology:
// layer 0 = campaign, 1 = worker, 2 = protocol, 3 = channel, 4 = mitre|verdict.
type AttackGraphNode struct {
	ID         string            `json:"id"`
	Layer      int               `json:"layer"`
	Kind       string            `json:"kind"` // campaign|worker|protocol|channel|mitre|verdict
	Label      string            `json:"label"`
	SubLabel   string            `json:"sub_label"`
	Severity   string            `json:"severity"`
	CampaignID string            `json:"campaign_id"`
	Count      int               `json:"count"`
	Attributes map[string]string `json:"attributes"`
}

// AttackGraphEdge is a directed relationship between two graph nodes.
type AttackGraphEdge struct {
	ID          string `json:"id"`
	Source      string `json:"source"`
	Target      string `json:"target"`
	Kind        string `json:"kind"`
	Label       string `json:"label"`
	Weight      int    `json:"weight"`
	CrossWorker bool   `json:"cross_worker"`
}

// AttackGraph is the bounded, deterministic JSON payload served by GET /control/attack-graph.
type AttackGraph struct {
	SchemaVersion string            `json:"schema_version"`
	GeneratedAt   string            `json:"generated_at"`
	Meta          AttackGraphMeta   `json:"meta"`
	Campaigns     []string          `json:"campaigns"`
	Nodes         []AttackGraphNode `json:"nodes"`
	Edges         []AttackGraphEdge `json:"edges"`
}

// fixedWindowLimiter is a zero-goroutine mutex-guarded fixed-window rate limiter.
type fixedWindowLimiter struct {
	mu          sync.Mutex
	limit       int
	window      time.Duration
	windowStart time.Time
	count       int
}

func (l *fixedWindowLimiter) configure(limit int, window time.Duration) {
	if limit <= 0 {
		limit = defaultAttackGraphRateLimit
	}
	if window <= 0 {
		window = defaultAttackGraphRateWindow
	}
	l.mu.Lock()
	l.limit = limit
	l.window = window
	l.windowStart = time.Time{}
	l.count = 0
	l.mu.Unlock()
}

func (l *fixedWindowLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	limit := l.limit
	if limit <= 0 {
		limit = defaultAttackGraphRateLimit
	}
	window := l.window
	if window <= 0 {
		window = defaultAttackGraphRateWindow
	}
	if l.windowStart.IsZero() || now.Before(l.windowStart) || now.Sub(l.windowStart) >= window {
		l.windowStart = now
		l.count = 1
		return true
	}
	if l.count >= limit {
		return false
	}
	l.count++
	return true
}

// parseAttackGraphQuery strictly validates raw query parameters for GET /control/attack-graph.
// Allowed keys:
//   - campaign:  [A-Za-z0-9._:-]{1,128}
//   - max_nodes: canonical decimal integer 8..512 (no leading zeros, no sign)
//
// Rejects duplicate keys, unknown keys, trailing/empty segments, semicolons, whitespace,
// percent encoding, leading zeros, out-of-range integers, and unsafe characters.
func parseAttackGraphQuery(rawQuery string) (AttackGraphOptions, error) {
	opts := AttackGraphOptions{
		MaxNodes: DefaultAttackGraphMaxNodes,
	}
	if rawQuery == "" {
		return opts, nil
	}
	if len(rawQuery) > maxAttackGraphQueryBytes {
		return AttackGraphOptions{}, errors.New("query exceeds maximum length")
	}
	if strings.ContainsAny(rawQuery, "?; \t\r\n\x00%+") {
		return AttackGraphOptions{}, errors.New("query contains disallowed character")
	}

	parts := strings.Split(rawQuery, "&")
	if len(parts) > 2 {
		return AttackGraphOptions{}, errors.New("too many query parameters")
	}

	var seenCampaign, seenMaxNodes bool
	for _, part := range parts {
		if part == "" {
			return AttackGraphOptions{}, errors.New("empty query parameter segment")
		}
		key, val, ok := strings.Cut(part, "=")
		if !ok || key == "" || val == "" {
			return AttackGraphOptions{}, errors.New("malformed query parameter")
		}
		switch key {
		case "campaign":
			if seenCampaign {
				return AttackGraphOptions{}, errors.New("duplicate campaign parameter")
			}
			if !isValidCampaignFilter(val) {
				return AttackGraphOptions{}, errors.New("invalid campaign parameter")
			}
			opts.CampaignID = val
			seenCampaign = true
		case "max_nodes":
			if seenMaxNodes {
				return AttackGraphOptions{}, errors.New("duplicate max_nodes parameter")
			}
			n, err := parseStrictMaxNodes(val)
			if err != nil {
				return AttackGraphOptions{}, err
			}
			opts.MaxNodes = n
			seenMaxNodes = true
		default:
			return AttackGraphOptions{}, errors.New("unknown query parameter")
		}
	}
	return opts, nil
}

func isValidCampaignFilter(s string) bool {
	if len(s) == 0 || len(s) > maxAttackGraphCampaignBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func parseStrictMaxNodes(s string) (int, error) {
	if len(s) == 0 || len(s) > 4 || s[0] == '0' {
		return 0, errors.New("invalid max_nodes")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit max_nodes")
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < MinAttackGraphMaxNodes || n > MaxAttackGraphMaxNodes || strconv.Itoa(n) != s {
		return 0, errors.New("max_nodes out of range")
	}
	return n, nil
}

func attackGraphQueryHash(opts AttackGraphOptions) string {
	maxN := clampAttackGraphMaxNodes(opts.MaxNodes)
	sum := sha256.Sum256([]byte("campaign=" + opts.CampaignID + "\x00max_nodes=" + strconv.Itoa(maxN)))
	return hex.EncodeToString(sum[:8])
}

func clampAttackGraphMaxNodes(n int) int {
	if n <= 0 {
		return DefaultAttackGraphMaxNodes
	}
	if n < MinAttackGraphMaxNodes {
		return MinAttackGraphMaxNodes
	}
	if n > MaxAttackGraphMaxNodes {
		return MaxAttackGraphMaxNodes
	}
	return n
}

func (c *Console) handleAttackGraph(w http.ResponseWriter, r *http.Request) {
	// 1. Authorization precedes rate limiting, query parsing, and ETag exposure.
	if !c.authorize(w, r) {
		return
	}
	h := w.Header()

	// 2. Zero-goroutine fixed-window rate limiter.
	if !c.graphLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		return
	}

	// 3. Strict query parameter validation.
	opts, err := parseAttackGraphQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 4. Single Store.SnapshotSince call with query-scoped weak ETag / 304.
	qhash := attackGraphQueryHash(opts)
	prefix := "graph-v1-" + qhash + "-"
	prior := validator(r.Header)
	priorSnap := ""
	if strings.HasPrefix(prior, prefix) {
		priorSnap = strings.TrimPrefix(prior, prefix)
	}

	snap, snapStamp, changed := c.store.SnapshotSince(priorSnap)
	graphTag := prefix + snapStamp
	h.Set("ETag", `W/"`+graphTag+`"`)
	if !changed && prior == graphTag {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	graph := BuildAttackGraphFromSnapshot(snap, opts)
	graph.Meta.Revision = graphTag
	h.Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(graph)
}

type graphMITRESpec struct {
	id     string
	name   string
	short  string
	tactic string
}

var graphMITRECatalog = []graphMITRESpec{
	{id: "T1595", name: "Active Scanning", short: "Active Scanning", tactic: "Reconnaissance"},
	{id: "T1552.001", name: "Unsecured Credentials: Credentials In Files", short: "Credentials In Files", tactic: "Credential Access"},
	{id: "T1552.005", name: "Unsecured Credentials: Cloud Instance Metadata API", short: "Cloud Metadata API", tactic: "Credential Access"},
	{id: "T1078", name: "Valid Accounts", short: "Valid Accounts", tactic: "Initial Access"},
	{id: "T1021.004", name: "Remote Services: SSH", short: "Remote SSH", tactic: "Lateral Movement"},
	{id: "T1048.003", name: "Exfiltration Over Alternative Protocol: Unencrypted Non-C2 Protocol", short: "DNS OOB Exfil", tactic: "Exfiltration"},
	{id: "T1213", name: "Data from Information Repositories", short: "Info Repositories", tactic: "Collection"},
	{id: "T1190", name: "Exploit Public-Facing Application", short: "Exploit Public App", tactic: "Initial Access"},
	{id: "T1592", name: "Gather Victim Host Information", short: "Gather Host Info", tactic: "Reconnaissance"},
	{id: "T1071.003", name: "Application Layer Protocol: Mail Protocols", short: "Mail Protocols", tactic: "Command and Control"},
	{id: "T1610", name: "Deploy Container", short: "Deploy Container", tactic: "Execution"},
	{id: "T1087.002", name: "Account Discovery: Domain Account", short: "Domain Account Disc.", tactic: "Discovery"},
	{id: "T1555.006", name: "Credentials from Password Stores: Cloud Secrets Management Stores", short: "Cloud Secrets Stores", tactic: "Credential Access"},
	{id: "T1530", name: "Data from Cloud Storage", short: "Cloud Storage Data", tactic: "Collection"},
}

var graphMITREByID = func() map[string]graphMITRESpec {
	m := make(map[string]graphMITRESpec, len(graphMITRECatalog))
	for _, s := range graphMITRECatalog {
		m[s.id] = s
	}
	return m
}()

var graphProtocolLabels = map[string]string{
	"vault":         "HashiCorp Vault",
	"consul":        "HashiCorp Consul",
	"etcd":          "etcd v3",
	"search":        "Search / ES",
	"container_api": "Docker / OCI",
	"registry":      "OCI Registry v2",
	"ldap":          "LDAPv3",
	"memcached":     "Memcached",
	"amqp":          "AMQP / RabbitMQ",
	"grpc":          "gRPC / HTTP/2",
	"mqtt":          "MQTT 3.1.1 IoT",
	"socks5":        "SOCKS5 Pivot",
	"mongodb":       "MongoDB Wire",
	"kafka":         "Kafka Broker",
	"nats":          "NATS Messaging",
	"modbus":        "Modbus-TCP ICS/OT",
	"agent_trap":    "AI Agent Trap",
	"mysql":         "MySQL v10",
	"postgres":      "PostgreSQL",
	"redis":         "Redis RESP",
	"smtp":          "SMTP / ESMTP",
	"dns":           "DNS OOB",
	"ssh":           "SSH / HASSH",
	"graphql":       "GraphQL",
	"mcp":           "MCP JSON-RPC",
	"websocket":     "WebSocket",
	"ai_gateway":    "AI Gateway",
	"git":           "Git Labyrinth",
	"s3":            "S3 Labyrinth",
	"canary":        "Canary Decoy",
	"http":          "HTTP / REST",
}

func graphSeverityRank(sev string) int {
	switch sev {
	case engine.SeverityLow:
		return 1
	case engine.SeverityMedium:
		return 2
	case engine.SeverityHigh:
		return 3
	case engine.SeverityCritical:
		return 4
	default:
		return 0
	}
}

func maxGraphSeverity(a, b string) string {
	if graphSeverityRank(b) > graphSeverityRank(a) {
		return b
	}
	if a == "" {
		return engine.SeverityLow
	}
	return a
}

func graphTierRank(tier string) int {
	switch tier {
	case "L1":
		return 1
	case "L2":
		return 2
	case "L3":
		return 3
	case "L4":
		return 4
	default:
		return 0
	}
}

func maxGraphTier(a, b string) string {
	if graphTierRank(b) > graphTierRank(a) {
		return b
	}
	if a == "" {
		return "L1"
	}
	return a
}

func graphActionForTier(tier string) string {
	switch tier {
	case "L4":
		return "contain"
	case "L3":
		return "shadow_divert"
	case "L2":
		return "tarpit"
	default:
		return "observe"
	}
}

func graphSeverityForTier(tier string) string {
	switch tier {
	case "L4":
		return engine.SeverityCritical
	case "L3":
		return engine.SeverityHigh
	case "L2":
		return engine.SeverityMedium
	default:
		return engine.SeverityLow
	}
}

type graphProtoAcc struct {
	proto     string
	count     int
	severity  string
	campaigns map[string]bool
	workers   map[string]bool
	routes    map[string]bool
}

type graphChannelAcc struct {
	channel        string
	issued         int
	redeemed       int
	crossWorkerCnt int
	severity       string
	campaigns      map[string]bool
	tokens         map[string]bool
}

type graphMITREAcc struct {
	spec       graphMITRESpec
	count      int
	severity   string
	campaigns  map[string]bool
	indicators map[string]bool
}

type graphVerdictAcc struct {
	tier         string
	action       string
	severity     string
	campaigns    map[string]bool
	maxDepth     int
	correlations int
}

type graphWorkerAcc struct {
	cid           string
	wid           string
	ip            string
	ua            string
	requests      int
	correlatedVia string
	severity      string
	crossWorker   bool
	ja4s          map[string]bool
	protocols     map[string]bool
}

type graphEdgeKey struct {
	source string
	target string
	kind   string
}

type graphEdgeAcc struct {
	source      string
	target      string
	kind        string
	label       string
	weight      int
	crossWorker bool
}

// BuildAttackGraphFromSnapshot deterministically projects an engine.Snapshot into a
// bounded 5-layer attack topology graph without acquiring any Store locks.
func BuildAttackGraphFromSnapshot(snap engine.Snapshot, opts AttackGraphOptions) AttackGraph {
	maxNodes := clampAttackGraphMaxNodes(opts.MaxNodes)
	filterCID := opts.CampaignID

	genAt := snap.At
	if genAt.IsZero() {
		genAt = snap.Started
	}
	if genAt.IsZero() {
		genAt = time.Unix(0, 0).UTC()
	}

	// 1. Collect all unique campaigns (Active takes precedence over Recent).
	campMap := make(map[string]engine.CampaignSummary, len(snap.Active)+len(snap.Recent))
	for _, c := range snap.Recent {
		if c.ID != "" {
			campMap[c.ID] = c
		}
	}
	for _, c := range snap.Active {
		if c.ID != "" {
			campMap[c.ID] = c
		}
	}
	for _, ev := range snap.Events {
		if ev.CampaignID != "" {
			if _, ok := campMap[ev.CampaignID]; !ok {
				campMap[ev.CampaignID] = engine.CampaignSummary{ID: ev.CampaignID, State: "observed"}
			}
		}
	}
	for _, sig := range snap.Signals.Items {
		if sig.CampaignID != "" {
			if _, ok := campMap[sig.CampaignID]; !ok {
				campMap[sig.CampaignID] = engine.CampaignSummary{ID: sig.CampaignID, State: "observed"}
			}
		}
	}

	allCampaignIDs := make([]string, 0, len(campMap))
	for cid := range campMap {
		allCampaignIDs = append(allCampaignIDs, cid)
	}
	slices.Sort(allCampaignIDs)

	selectedCIDs := make([]string, 0, len(allCampaignIDs))
	selectedSet := make(map[string]bool, len(allCampaignIDs))
	for _, cid := range allCampaignIDs {
		if filterCID != "" && cid != filterCID {
			continue
		}
		selectedCIDs = append(selectedCIDs, cid)
		selectedSet[cid] = true
	}

	if len(selectedCIDs) == 0 {
		rev := computeGraphRevision(snap, opts, 0, 0, false)
		return AttackGraph{
			SchemaVersion: AttackGraphSchemaVersion,
			GeneratedAt:   genAt.UTC().Format(time.RFC3339),
			Meta: AttackGraphMeta{
				MaxNodes:       maxNodes,
				CampaignFilter: filterCID,
				Revision:       rev,
			},
			Campaigns: allCampaignIDs,
			Nodes:     make([]AttackGraphNode, 0),
			Edges:     make([]AttackGraphEdge, 0),
		}
	}

	// Accumulators for all 5 layers and edges.
	campMaxSev := make(map[string]string, len(selectedCIDs))
	campMaxTier := make(map[string]string, len(selectedCIDs))
	campEventCnt := make(map[string]int, len(selectedCIDs))
	campChannels := make(map[string]map[string]bool, len(selectedCIDs))
	campProtos := make(map[string]map[string]bool, len(selectedCIDs))
	campWorkerOrder := make(map[string][]string, len(selectedCIDs))

	workers := make(map[string]*graphWorkerAcc) // key: worker:<cid>:<wid>
	protos := make(map[string]*graphProtoAcc)
	channels := make(map[string]*graphChannelAcc)
	mitres := make(map[string]*graphMITREAcc)
	verdicts := make(map[string]*graphVerdictAcc)
	edges := make(map[graphEdgeKey]*graphEdgeAcc)

	// Token provenance lookup: tokenID -> TokenSummary (+ campaignID).
	type tokenInfo struct {
		cid string
		tok engine.TokenSummary
	}
	tokenByID := make(map[string]tokenInfo)

	addEdge := func(src, dst, kind, label string, weight int, crossWorker bool) {
		if src == "" || dst == "" || src == dst {
			return
		}
		if weight < 1 {
			weight = 1
		}
		k := graphEdgeKey{source: src, target: dst, kind: kind}
		if e, ok := edges[k]; ok {
			e.weight += weight
			if crossWorker {
				e.crossWorker = true
				if label != "" {
					e.label = label
				}
			} else if e.label == "" && label != "" {
				e.label = label
			}
			return
		}
		edges[k] = &graphEdgeAcc{
			source:      src,
			target:      dst,
			kind:        kind,
			label:       label,
			weight:      weight,
			crossWorker: crossWorker,
		}
	}

	ensureWorker := func(cid, wid, ip, ua, correlatedVia string) *graphWorkerAcc {
		if cid == "" || wid == "" {
			return nil
		}
		key := workerNodeID(cid, wid)
		w, ok := workers[key]
		if !ok {
			w = &graphWorkerAcc{
				cid:       cid,
				wid:       wid,
				severity:  engine.SeverityLow,
				ja4s:      make(map[string]bool),
				protocols: make(map[string]bool),
			}
			workers[key] = w
			campWorkerOrder[cid] = append(campWorkerOrder[cid], wid)
		}
		if w.ip == "" && ip != "" {
			w.ip = ip
		}
		if w.ua == "" && ua != "" {
			w.ua = ua
		}
		if correlatedVia != "" {
			w.correlatedVia = correlatedVia
			w.crossWorker = true
			w.severity = engine.SeverityCritical
		}
		return w
	}

	ensureProto := func(proto, cid, wid, routeKind, sev string) *graphProtoAcc {
		if proto == "" {
			proto = "http"
		}
		p, ok := protos[proto]
		if !ok {
			p = &graphProtoAcc{
				proto:     proto,
				severity:  engine.SeverityLow,
				campaigns: make(map[string]bool),
				workers:   make(map[string]bool),
				routes:    make(map[string]bool),
			}
			protos[proto] = p
		}
		p.severity = maxGraphSeverity(p.severity, sev)
		if cid != "" {
			p.campaigns[cid] = true
			if campProtos[cid] == nil {
				campProtos[cid] = make(map[string]bool)
			}
			campProtos[cid][proto] = true
		}
		if wid != "" {
			p.workers[cid+":"+wid] = true
		}
		if routeKind != "" {
			p.routes[routeKind] = true
		}
		return p
	}

	ensureChannel := func(ch, cid, tokID, sev string) *graphChannelAcc {
		if ch == "" {
			ch = "unknown"
		}
		c, ok := channels[ch]
		if !ok {
			c = &graphChannelAcc{
				channel:   ch,
				severity:  engine.SeverityLow,
				campaigns: make(map[string]bool),
				tokens:    make(map[string]bool),
			}
			channels[ch] = c
		}
		c.severity = maxGraphSeverity(c.severity, sev)
		if cid != "" {
			c.campaigns[cid] = true
			if campChannels[cid] == nil {
				campChannels[cid] = make(map[string]bool)
			}
			campChannels[cid][ch] = true
		}
		if tokID != "" {
			c.tokens[tokID] = true
		}
		return c
	}

	recordMITRE := func(techID, indicator, cid, sev string) {
		spec, ok := graphMITREByID[techID]
		if !ok {
			return
		}
		m, exists := mitres[techID]
		if !exists {
			m = &graphMITREAcc{
				spec:       spec,
				severity:   engine.SeverityLow,
				campaigns:  make(map[string]bool),
				indicators: make(map[string]bool),
			}
			mitres[techID] = m
		}
		m.count++
		m.severity = maxGraphSeverity(m.severity, sev)
		if cid != "" {
			m.campaigns[cid] = true
		}
		if indicator != "" {
			m.indicators[indicator] = true
		}
	}

	// 2. Seed workers & tokens from CampaignSummary.
	for _, cid := range selectedCIDs {
		camp := campMap[cid]
		campMaxSev[cid] = engine.SeverityLow
		campMaxTier[cid] = "L1"

		// Counter-based floor consistent with engine/verdict.go.
		switch {
		case camp.Correlations > 0 || camp.Depth >= graphDeepLoopFloor || camp.Cycles > 0:
			campMaxSev[cid] = maxGraphSeverity(campMaxSev[cid], engine.SeverityCritical)
			campMaxTier[cid] = maxGraphTier(campMaxTier[cid], "L4")
		case camp.Depth > 0 || camp.Mutations > 0:
			campMaxSev[cid] = maxGraphSeverity(campMaxSev[cid], engine.SeverityHigh)
			campMaxTier[cid] = maxGraphTier(campMaxTier[cid], "L3")
		case camp.TokensRedeemed > 0:
			campMaxSev[cid] = maxGraphSeverity(campMaxSev[cid], engine.SeverityMedium)
			campMaxTier[cid] = maxGraphTier(campMaxTier[cid], "L3")
		case camp.Probes > 0:
			campMaxSev[cid] = maxGraphSeverity(campMaxSev[cid], engine.SeverityMedium)
			campMaxTier[cid] = maxGraphTier(campMaxTier[cid], "L2")
		}

		for _, ws := range camp.Workers {
			w := ensureWorker(cid, ws.ID, ws.IP, ws.UserAgent, ws.CorrelatedVia)
			if w != nil && ws.Requests > w.requests {
				w.requests = ws.Requests
			}
		}

		for _, tok := range camp.Tokens {
			if tok.TokenID != "" {
				tokenByID[tok.TokenID] = tokenInfo{cid: cid, tok: tok}
			}
			ch := tok.Channel
			if ch == "" {
				ch = "unknown"
			}
			chSev := engine.SeverityLow
			isCross := tok.OriginWorkerID != "" && tok.LastRedeemer != "" && tok.OriginWorkerID != tok.LastRedeemer
			if isCross {
				chSev = engine.SeverityCritical
			} else if tok.RedeemedCount > 0 {
				chSev = engine.SeverityMedium
			}
			chAcc := ensureChannel(ch, cid, tok.TokenID, chSev)
			chAcc.issued++
			chAcc.redeemed += tok.RedeemedCount
			if isCross {
				chAcc.crossWorkerCnt += max(1, tok.RedeemedCount)
			}

			// Ensure origin & redeemer workers exist.
			if tok.OriginWorkerID != "" {
				ow := ensureWorker(cid, tok.OriginWorkerID, "", "", "")
				if isCross && ow != nil {
					ow.crossWorker = true
					ow.severity = maxGraphSeverity(ow.severity, engine.SeverityCritical)
				}
			}
			if tok.LastRedeemer != "" {
				rw := ensureWorker(cid, tok.LastRedeemer, "", "", "")
				if isCross && rw != nil {
					rw.crossWorker = true
					rw.severity = maxGraphSeverity(rw.severity, engine.SeverityCritical)
				}
			}

			// Protocol inferred from token channel (guarantees connectivity even if event ring wrapped).
			issueProto := channelToGraphProtocol(ch)
			pAcc := ensureProto(issueProto, cid, tok.OriginWorkerID, "", chSev)
			if pAcc.count == 0 {
				pAcc.count = 1
			}
			addEdge(protocolNodeID(issueProto), channelNodeID(ch), "token_issued", "issue", 1, false)
			if tok.OriginWorkerID != "" {
				if ow := workers[workerNodeID(cid, tok.OriginWorkerID)]; ow != nil {
					ow.protocols[issueProto] = true
				}
			}

			if isCross {
				addEdge(
					workerNodeID(cid, tok.OriginWorkerID),
					workerNodeID(cid, tok.LastRedeemer),
					"cross_worker_relay",
					"relay:"+ch,
					max(1, tok.RedeemedCount),
					true,
				)
				addEdge(
					workerNodeID(cid, tok.LastRedeemer),
					channelNodeID(ch),
					"cross_worker_redeem",
					"cross-worker",
					max(1, tok.RedeemedCount),
					true,
				)
			}

			// Channel-level MITRE attribution (handles event ring wrap).
			if tok.RedeemedCount > 0 {
				sev := engine.SeverityMedium
				if isCross {
					sev = engine.SeverityCritical
				}
				recordMITRE("T1078", "channel:"+ch, cid, sev)
				addEdge(channelNodeID(ch), mitreNodeID("T1078"), "channel_mitre", "redeem", max(1, tok.RedeemedCount), false)
			}
			if tech := channelToGraphMITRE(ch); tech != "" {
				recordMITRE(tech, "channel:"+ch, cid, chSev)
				addEdge(channelNodeID(ch), mitreNodeID(tech), "channel_mitre", "channel", 1, false)
			}
		}
	}

	// 3. Process retained Signals for MITRE, verdicts, severity, and cross-worker evidence chains.
	for _, sig := range snap.Signals.Items {
		if !selectedSet[sig.CampaignID] {
			continue
		}
		cid := sig.CampaignID
		sigSev := sig.Severity
		if graphSeverityRank(sigSev) == 0 {
			sigSev = engine.RuleSeverity(sig.Rule)
		}
		campMaxSev[cid] = maxGraphSeverity(campMaxSev[cid], sigSev)
		campMaxTier[cid] = maxGraphTier(campMaxTier[cid], engine.RuleConfidenceTier(sig.Rule))

		if sig.WorkerID != "" {
			w := ensureWorker(cid, sig.WorkerID, sig.IP, "", "")
			if w != nil {
				w.severity = maxGraphSeverity(w.severity, sigSev)
			}
		}

		// Extract cross-worker relay from multi_worker_correlation evidence points.
		if sig.Rule == engine.SignalMultiWorkerCorrelate {
			var originW, redeemW string
			for _, ep := range sig.Evidence {
				switch ep.Action {
				case "honeytoken_issued":
					if ep.WorkerID != "" {
						originW = ep.WorkerID
					}
				case "honeytoken_redeemed":
					if ep.WorkerID != "" {
						redeemW = ep.WorkerID
					}
				}
			}
			if redeemW == "" {
				redeemW = sig.WorkerID
			}
			if originW != "" && redeemW != "" && originW != redeemW {
				ow := ensureWorker(cid, originW, "", "", "")
				rw := ensureWorker(cid, redeemW, sig.IP, "", sig.HoneyTokenID)
				if ow != nil {
					ow.crossWorker = true
					ow.severity = engine.SeverityCritical
				}
				if rw != nil {
					rw.crossWorker = true
					rw.severity = engine.SeverityCritical
				}
				ch := ""
				if ti, ok := tokenByID[sig.HoneyTokenID]; ok && ti.tok.Channel != "" {
					ch = ti.tok.Channel
				}
				lbl := "relay"
				if ch != "" {
					lbl = "relay:" + ch
				}
				addEdge(workerNodeID(cid, originW), workerNodeID(cid, redeemW), "cross_worker_relay", lbl, 1, true)
				if ch != "" {
					chAcc := ensureChannel(ch, cid, sig.HoneyTokenID, engine.SeverityCritical)
					chAcc.crossWorkerCnt++
					addEdge(workerNodeID(cid, redeemW), channelNodeID(ch), "cross_worker_redeem", "cross-worker", 1, true)
				}
			}
		}

		// Match MITRE from signal rule and evidence objects.
		extraPaths := make([]string, 0, len(sig.Evidence))
		for _, ep := range sig.Evidence {
			if ep.Object != "" {
				extraPaths = append(extraPaths, ep.Object)
			}
		}
		hits := matchGraphMITRE("", "", "", "", "", sig.Rule, nil, extraPaths, sig.Summary)
		for _, h := range hits {
			recordMITRE(h.id, h.indicator, cid, sigSev)
		}
	}

	// 4. Process retained Events for Layer 1->2->3->4 topology.
	for _, ev := range snap.Events {
		if !selectedSet[ev.CampaignID] {
			continue
		}
		cid := ev.CampaignID
		campEventCnt[cid]++

		evSev := engine.SeverityLow
		for _, r := range ev.Signals {
			evSev = maxGraphSeverity(evSev, engine.RuleSeverity(r))
			campMaxSev[cid] = maxGraphSeverity(campMaxSev[cid], engine.RuleSeverity(r))
			campMaxTier[cid] = maxGraphTier(campMaxTier[cid], engine.RuleConfidenceTier(r))
		}
		if ev.TokenAction == "redeemed" {
			evSev = maxGraphSeverity(evSev, engine.SeverityMedium)
		}
		if ev.TokenAction == "invalid" {
			evSev = maxGraphSeverity(evSev, engine.SeverityMedium)
		}

		proto := normalizeGraphProtocol(ev)
		w := ensureWorker(cid, ev.WorkerID, ev.IP, ev.UserAgent, "")
		if w != nil {
			w.severity = maxGraphSeverity(w.severity, evSev)
			w.protocols[proto] = true
			if ev.JA4 != "" {
				w.ja4s[ev.JA4] = true
			}
			if campEventCnt[cid] > 0 && w.requests == 0 {
				w.requests = 1
			}
		}

		pAcc := ensureProto(proto, cid, ev.WorkerID, ev.RouteKind, evSev)
		pAcc.count++

		if ev.WorkerID != "" {
			addEdge(workerNodeID(cid, ev.WorkerID), protocolNodeID(proto), "worker_protocol", proto, 1, false)
		}

		// Link protocol <-> HoneyToken channel when event references a HoneyToken.
		if ev.HoneyTokenID != "" && (ev.TokenAction == "issued" || ev.TokenAction == "redeemed") {
			ti, known := tokenByID[ev.HoneyTokenID]
			ch := ""
			if known && ti.tok.Channel != "" {
				ch = ti.tok.Channel
			} else {
				ch = protocolToFallbackChannel(proto)
			}
			isCross := false
			if ev.TokenAction == "redeemed" {
				if known && ti.tok.OriginWorkerID != "" && ev.WorkerID != "" && ti.tok.OriginWorkerID != ev.WorkerID {
					isCross = true
				}
				if slices.Contains(ev.Signals, engine.SignalMultiWorkerCorrelate) {
					isCross = true
				}
			}
			tokSev := evSev
			if isCross {
				tokSev = engine.SeverityCritical
			}
			chAcc := ensureChannel(ch, cid, ev.HoneyTokenID, tokSev)
			switch ev.TokenAction {
			case "issued":
				addEdge(protocolNodeID(proto), channelNodeID(ch), "token_issued", "issue", 1, false)
			case "redeemed":
				lbl := "redeem"
				if isCross {
					lbl = "cross-redeem"
					chAcc.crossWorkerCnt++
				}
				addEdge(protocolNodeID(proto), channelNodeID(ch), "token_redeemed", lbl, 1, isCross)
				if isCross && ev.WorkerID != "" {
					if w != nil {
						w.crossWorker = true
						w.severity = engine.SeverityCritical
					}
					addEdge(workerNodeID(cid, ev.WorkerID), channelNodeID(ch), "cross_worker_redeem", "cross-worker", 1, true)
					if known && ti.tok.OriginWorkerID != "" && ti.tok.OriginWorkerID != ev.WorkerID {
						if ow := ensureWorker(cid, ti.tok.OriginWorkerID, "", "", ""); ow != nil {
							ow.crossWorker = true
							ow.severity = engine.SeverityCritical
						}
						addEdge(workerNodeID(cid, ti.tok.OriginWorkerID), workerNodeID(cid, ev.WorkerID), "cross_worker_relay", "relay:"+ch, 1, true)
					}
				}
			}
		}

		// Evaluate all 14 MITRE ATT&CK techniques for this event.
		hits := matchGraphMITRE(ev.RouteKind, ev.Method, ev.Path, ev.UserAgent, ev.TokenAction, "", ev.Signals, nil, "")
		for _, h := range hits {
			recordMITRE(h.id, h.indicator, cid, evSev)
			addEdge(protocolNodeID(proto), mitreNodeID(h.id), "protocol_mitre", h.id, 1, false)
		}
	}

	// 5. Connect Layer 0 -> Layer 1, ensure worker -> protocol fallback, and build Layer 4 Verdicts.
	for _, cid := range selectedCIDs {
		camp := campMap[cid]
		campNode := campaignNodeID(cid)
		tier := campMaxTier[cid]
		if tier == "" {
			tier = "L1"
		}
		vAcc, ok := verdicts[tier]
		if !ok {
			vAcc = &graphVerdictAcc{
				tier:      tier,
				action:    graphActionForTier(tier),
				severity:  graphSeverityForTier(tier),
				campaigns: make(map[string]bool),
			}
			verdicts[tier] = vAcc
		}
		vAcc.campaigns[cid] = true
		if camp.Depth > vAcc.maxDepth {
			vAcc.maxDepth = camp.Depth
		}
		vAcc.correlations += camp.Correlations

		for _, wid := range campWorkerOrder[cid] {
			w := workers[workerNodeID(cid, wid)]
			if w == nil {
				continue
			}
			lbl := "worker"
			if w.correlatedVia != "" {
				lbl = "correlated"
			}
			addEdge(campNode, workerNodeID(cid, wid), "campaign_worker", lbl, max(1, w.requests), false)
			// Ensure every worker with inferred protocols has a worker_protocol edge.
			for proto := range w.protocols {
				k := graphEdgeKey{source: workerNodeID(cid, wid), target: protocolNodeID(proto), kind: "worker_protocol"}
				if _, exists := edges[k]; !exists {
					addEdge(workerNodeID(cid, wid), protocolNodeID(proto), "worker_protocol", proto, 1, false)
				}
			}
		}

		// Connect highest-level campaign layer (channels -> verdict, else protocols -> verdict, else campaign -> verdict).
		vNode := verdictNodeID(tier)
		if chSet := campChannels[cid]; len(chSet) > 0 {
			for ch := range chSet {
				addEdge(channelNodeID(ch), vNode, "verdict_escalation", tier, 1, false)
			}
		} else if pSet := campProtos[cid]; len(pSet) > 0 {
			for proto := range pSet {
				addEdge(protocolNodeID(proto), vNode, "verdict_escalation", tier, 1, false)
			}
		} else {
			addEdge(campNode, vNode, "verdict_escalation", tier, 1, false)
		}
	}

	// 6. Materialize all candidate nodes across the 5 layers.
	allNodes := make([]AttackGraphNode, 0, len(selectedCIDs)+len(workers)+len(protos)+len(channels)+len(mitres)+len(verdicts))

	// Layer 0: Campaigns.
	for _, cid := range selectedCIDs {
		camp := campMap[cid]
		tier := campMaxTier[cid]
		if tier == "" {
			tier = "L1"
		}
		state := camp.State
		if state == "" {
			state = "active"
		}
		wCount := max(camp.WorkerCount, len(campWorkerOrder[cid]))
		sub := fmt.Sprintf("%s · %dW · d%d", state, wCount, camp.Depth)
		if camp.Cycles > 0 {
			sub += fmt.Sprintf(" · c%d", camp.Cycles)
		}
		attrs := map[string]string{
			"campaign_id":      cid,
			"state":            state,
			"depth":            strconv.Itoa(camp.Depth),
			"cycles":           strconv.Itoa(camp.Cycles),
			"steps":            strconv.Itoa(max(camp.Steps, campEventCnt[cid])),
			"workers":          strconv.Itoa(wCount),
			"correlations":     strconv.Itoa(camp.Correlations),
			"tokens_issued":    strconv.Itoa(camp.TokensIssued),
			"tokens_redeemed":  strconv.Itoa(camp.TokensRedeemed),
			"mutations":        strconv.Itoa(camp.Mutations),
			"probes":           strconv.Itoa(camp.Probes),
			"recommended_tier": tier,
			"action":           graphActionForTier(tier),
		}
		if camp.LastPath != "" {
			attrs["last_path"] = engine.Sanitize(camp.LastPath, 128)
		}
		if len(camp.VHosts) > 0 {
			attrs["vhosts"] = joinSortedSample(camp.VHosts, maxGraphAttrSampleItems)
		}
		if len(camp.JA4s) > 0 {
			attrs["ja4s"] = joinSortedSample(camp.JA4s, maxGraphAttrSampleItems)
		}
		if camp.Meter.EstADCR > 0 {
			attrs["est_adcr"] = fmt.Sprintf("%.2fx", camp.Meter.EstADCR)
		}
		allNodes = append(allNodes, AttackGraphNode{
			ID:         campaignNodeID(cid),
			Layer:      0,
			Kind:       "campaign",
			Label:      cid,
			SubLabel:   sub,
			Severity:   campMaxSev[cid],
			CampaignID: cid,
			Count:      max(1, max(camp.Steps, campEventCnt[cid])),
			Attributes: attrs,
		})
	}

	// Layer 1: Workers.
	for _, w := range workers {
		sub := w.ip
		if sub == "" {
			sub = "unknown-ip"
		}
		if w.crossWorker {
			sub += " · x-worker"
		}
		attrs := map[string]string{
			"worker_id":    w.wid,
			"campaign_id":  w.cid,
			"ip":           w.ip,
			"requests":     strconv.Itoa(max(1, w.requests)),
			"cross_worker": strconv.FormatBool(w.crossWorker),
		}
		if w.ua != "" {
			attrs["user_agent"] = engine.Sanitize(w.ua, 128)
		}
		if w.correlatedVia != "" {
			attrs["correlated_via"] = w.correlatedVia
		}
		if len(w.protocols) > 0 {
			attrs["protocols"] = joinSortedMapKeys(w.protocols, maxGraphAttrSampleItems)
		}
		if len(w.ja4s) > 0 {
			attrs["ja4"] = joinSortedMapKeys(w.ja4s, 3)
		}
		allNodes = append(allNodes, AttackGraphNode{
			ID:         workerNodeID(w.cid, w.wid),
			Layer:      1,
			Kind:       "worker",
			Label:      w.wid,
			SubLabel:   sub,
			Severity:   w.severity,
			CampaignID: w.cid,
			Count:      max(1, w.requests),
			Attributes: attrs,
		})
	}

	// Layer 2: Protocols.
	for _, p := range protos {
		lbl := graphProtocolLabels[p.proto]
		if lbl == "" {
			lbl = p.proto
		}
		singleCID := singleMapKey(p.campaigns)
		attrs := map[string]string{
			"protocol":  p.proto,
			"events":    strconv.Itoa(max(1, p.count)),
			"workers":   strconv.Itoa(len(p.workers)),
			"campaigns": joinSortedMapKeys(p.campaigns, maxGraphAttrSampleItems),
		}
		if len(p.routes) > 0 {
			attrs["routes"] = joinSortedMapKeys(p.routes, maxGraphAttrSampleItems)
		}
		allNodes = append(allNodes, AttackGraphNode{
			ID:         protocolNodeID(p.proto),
			Layer:      2,
			Kind:       "protocol",
			Label:      lbl,
			SubLabel:   fmt.Sprintf("%s · %d ev", p.proto, max(1, p.count)),
			Severity:   p.severity,
			CampaignID: singleCID,
			Count:      max(1, p.count),
			Attributes: attrs,
		})
	}

	// Layer 3: HoneyToken Channels.
	for _, ch := range channels {
		singleCID := singleMapKey(ch.campaigns)
		sub := fmt.Sprintf("iss %d · red %d", ch.issued, ch.redeemed)
		if ch.crossWorkerCnt > 0 {
			sub += " · x-worker"
		}
		attrs := map[string]string{
			"channel":                  ch.channel,
			"tokens_issued":            strconv.Itoa(ch.issued),
			"tokens_redeemed":          strconv.Itoa(ch.redeemed),
			"cross_worker_redemptions": strconv.Itoa(ch.crossWorkerCnt),
			"campaigns":                joinSortedMapKeys(ch.campaigns, maxGraphAttrSampleItems),
		}
		if len(ch.tokens) > 0 {
			attrs["sample_tokens"] = joinSortedMapKeys(ch.tokens, maxGraphAttrSampleItems)
		}
		allNodes = append(allNodes, AttackGraphNode{
			ID:         channelNodeID(ch.channel),
			Layer:      3,
			Kind:       "channel",
			Label:      ch.channel,
			SubLabel:   sub,
			Severity:   ch.severity,
			CampaignID: singleCID,
			Count:      max(1, ch.issued+ch.redeemed),
			Attributes: attrs,
		})
	}

	// Layer 4: MITRE ATT&CK Techniques.
	for _, m := range mitres {
		singleCID := singleMapKey(m.campaigns)
		attrs := map[string]string{
			"technique_id": m.spec.id,
			"name":         m.spec.name,
			"tactic":       m.spec.tactic,
			"matches":      strconv.Itoa(max(1, m.count)),
			"campaigns":    joinSortedMapKeys(m.campaigns, maxGraphAttrSampleItems),
		}
		if len(m.indicators) > 0 {
			attrs["indicators"] = joinSortedMapKeys(m.indicators, maxGraphAttrSampleItems)
		}
		allNodes = append(allNodes, AttackGraphNode{
			ID:         mitreNodeID(m.spec.id),
			Layer:      4,
			Kind:       "mitre",
			Label:      m.spec.id,
			SubLabel:   m.spec.short,
			Severity:   m.severity,
			CampaignID: singleCID,
			Count:      max(1, m.count),
			Attributes: attrs,
		})
	}

	// Layer 4: Verdicts (L1..L4).
	for _, v := range verdicts {
		singleCID := singleMapKey(v.campaigns)
		attrs := map[string]string{
			"tier":         v.tier,
			"action":       v.action,
			"campaigns":    joinSortedMapKeys(v.campaigns, maxGraphAttrSampleItems),
			"max_depth":    strconv.Itoa(v.maxDepth),
			"correlations": strconv.Itoa(v.correlations),
		}
		allNodes = append(allNodes, AttackGraphNode{
			ID:         verdictNodeID(v.tier),
			Layer:      4,
			Kind:       "verdict",
			Label:      v.tier + " · " + v.action,
			SubLabel:   fmt.Sprintf("%d campaign(s)", len(v.campaigns)),
			Severity:   v.severity,
			CampaignID: singleCID,
			Count:      max(1, len(v.campaigns)),
			Attributes: attrs,
		})
	}

	// 7. Bounded deterministic truncation preserving high-priority layers.
	truncated := false
	finalNodes := allNodes
	if len(allNodes) > maxNodes {
		truncated = true
		finalNodes = truncateAttackGraphNodes(allNodes, maxNodes)
	}

	// Sort final nodes deterministically by (Layer, Kind, ID).
	slices.SortFunc(finalNodes, func(a, b AttackGraphNode) int {
		if a.Layer != b.Layer {
			return a.Layer - b.Layer
		}
		if cmp := strings.Compare(a.Kind, b.Kind); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})

	keptNodeIDs := make(map[string]bool, len(finalNodes))
	for _, n := range finalNodes {
		keptNodeIDs[n.ID] = true
	}

	// 8. Materialize edges strictly filtering any dangling endpoints and enforcing MaxAttackGraphEdges.
	finalEdges := make([]AttackGraphEdge, 0, min(len(edges), MaxAttackGraphEdges))
	for _, e := range edges {
		if !keptNodeIDs[e.source] || !keptNodeIDs[e.target] {
			continue
		}
		finalEdges = append(finalEdges, AttackGraphEdge{
			ID:          fmt.Sprintf("e:%s->%s:%s", e.source, e.target, e.kind),
			Source:      e.source,
			Target:      e.target,
			Kind:        e.kind,
			Label:       e.label,
			Weight:      e.weight,
			CrossWorker: e.crossWorker,
		})
	}

	if len(finalEdges) > MaxAttackGraphEdges {
		truncated = true
		// Prioritize cross-worker edges, then higher weight, then lexicographical ID.
		slices.SortFunc(finalEdges, func(a, b AttackGraphEdge) int {
			if a.CrossWorker != b.CrossWorker {
				if a.CrossWorker {
					return -1
				}
				return 1
			}
			if a.Weight != b.Weight {
				return b.Weight - a.Weight
			}
			return strings.Compare(a.ID, b.ID)
		})
		finalEdges = finalEdges[:MaxAttackGraphEdges]
	}

	// Sort final edges deterministically by (Source, Target, Kind, ID).
	slices.SortFunc(finalEdges, func(a, b AttackGraphEdge) int {
		if cmp := strings.Compare(a.Source, b.Source); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Target, b.Target); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Kind, b.Kind); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.ID, b.ID)
	})

	crossWorkerEdges := 0
	for _, e := range finalEdges {
		if e.CrossWorker {
			crossWorkerEdges++
		}
	}

	rev := computeGraphRevision(snap, opts, len(finalNodes), len(finalEdges), truncated)
	return AttackGraph{
		SchemaVersion: AttackGraphSchemaVersion,
		GeneratedAt:   genAt.UTC().Format(time.RFC3339),
		Meta: AttackGraphMeta{
			NodeCount:        len(finalNodes),
			EdgeCount:        len(finalEdges),
			MaxNodes:         maxNodes,
			Truncated:        truncated,
			CampaignCount:    len(selectedCIDs),
			CrossWorkerEdges: crossWorkerEdges,
			CampaignFilter:   filterCID,
			Revision:         rev,
		},
		Campaigns: allCampaignIDs,
		Nodes:     finalNodes,
		Edges:     finalEdges,
	}
}

func graphKindPriority(kind string) int {
	switch kind {
	case "verdict":
		return 0
	case "campaign":
		return 1
	case "mitre":
		return 2
	case "protocol":
		return 3
	case "channel":
		return 4
	case "worker":
		return 5
	default:
		return 6
	}
}

func compareNodePriority(a, b AttackGraphNode) int {
	pa, pb := graphKindPriority(a.Kind), graphKindPriority(b.Kind)
	if pa != pb {
		return pa - pb
	}
	sa, sb := graphSeverityRank(a.Severity), graphSeverityRank(b.Severity)
	if sa != sb {
		return sb - sa
	}
	if a.Count != b.Count {
		return b.Count - a.Count
	}
	return strings.Compare(a.ID, b.ID)
}

func truncateAttackGraphNodes(all []AttackGraphNode, maxNodes int) []AttackGraphNode {
	// Group by kind and sort each kind by (-severity, -count, ID).
	byKind := make(map[string][]AttackGraphNode, 6)
	for _, n := range all {
		byKind[n.Kind] = append(byKind[n.Kind], n)
	}
	for k := range byKind {
		slices.SortFunc(byKind[k], compareNodePriority)
	}

	kept := make([]AttackGraphNode, 0, maxNodes)
	used := make(map[string]bool, maxNodes)

	// Pass 1: reserve the highest-priority node from every populated kind (<=6 slots; maxNodes >= 8)
	// so every active layer remains visible even under tight max_nodes bounds.
	kindOrder := []string{"verdict", "campaign", "mitre", "protocol", "channel", "worker"}
	for _, k := range kindOrder {
		if len(kept) >= maxNodes {
			break
		}
		if list := byKind[k]; len(list) > 0 {
			kept = append(kept, list[0])
			used[list[0].ID] = true
		}
	}

	// Pass 2: fill remaining capacity in strict priority order (verdict -> campaign -> mitre -> protocol -> channel -> worker).
	remaining := make([]AttackGraphNode, 0, len(all)-len(kept))
	for _, n := range all {
		if !used[n.ID] {
			remaining = append(remaining, n)
		}
	}
	slices.SortFunc(remaining, compareNodePriority)
	for _, n := range remaining {
		if len(kept) >= maxNodes {
			break
		}
		kept = append(kept, n)
	}
	return kept
}

func computeGraphRevision(snap engine.Snapshot, opts AttackGraphOptions, nodes, edges int, truncated bool) string {
	raw := fmt.Sprintf("%d|%d|%d|%d|%d|%s|%d|%d|%d|%t",
		snap.Started.UnixNano(),
		snap.At.UnixNano(),
		snap.Total.Requests,
		snap.Total.Campaigns,
		snap.Signals.Latest,
		opts.CampaignID,
		clampAttackGraphMaxNodes(opts.MaxNodes),
		nodes,
		edges,
		truncated,
	)
	sum := sha256.Sum256([]byte(raw))
	return "graph-v1-" + hex.EncodeToString(sum[:8])
}

func campaignNodeID(cid string) string    { return "campaign:" + cid }
func workerNodeID(cid, wid string) string { return "worker:" + cid + ":" + wid }
func protocolNodeID(proto string) string  { return "protocol:" + proto }
func channelNodeID(ch string) string      { return "channel:" + ch }
func mitreNodeID(techID string) string    { return "mitre:" + techID }
func verdictNodeID(tier string) string    { return "verdict:" + tier }

func singleMapKey(m map[string]bool) string {
	if len(m) != 1 {
		return ""
	}
	for k := range m {
		return k
	}
	return ""
}

func joinSortedMapKeys(m map[string]bool, limit int) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if limit > 0 && len(keys) > limit {
		return strings.Join(keys[:limit], ", ") + ", ..."
	}
	return strings.Join(keys, ", ")
}

func joinSortedSample(items []string, limit int) string {
	if len(items) == 0 {
		return ""
	}
	cp := slices.Clone(items)
	slices.Sort(cp)
	cp = slices.Compact(cp)
	if limit > 0 && len(cp) > limit {
		return strings.Join(cp[:limit], ", ") + ", ..."
	}
	return strings.Join(cp, ", ")
}

func stripQueryLower(p string) string {
	if idx := strings.IndexByte(p, '?'); idx >= 0 {
		p = p[:idx]
	}
	return strings.ToLower(strings.TrimSpace(p))
}

func isGraphVaultPath(p string) bool {
	switch p {
	case "/v1/sys/health", "/v1/sys/seal-status", "/v1/sys/mounts", "/v1/auth/token/lookup-self", "/v1/secret/data", "/v1/secret/metadata":
		return true
	}
	return strings.HasPrefix(p, "/v1/secret/data/") || strings.HasPrefix(p, "/v1/secret/metadata/")
}

func isGraphConsulPath(p string) bool {
	switch p {
	case "/v1/agent/self", "/v1/catalog/services", "/v1/kv":
		return true
	}
	return strings.HasPrefix(p, "/v1/kv/")
}

func isGraphEtcdPath(p string) bool {
	switch p {
	case "/v3/kv/range", "/v3/maintenance/status", "/v3/cluster/member/list":
		return true
	}
	return false
}

func isGraphSearchPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	switch p {
	case "/_cluster/health", "/_cat/indices", "/_cat/nodes", "/_mapping", "/_search":
		return true
	}
	const searchSuffix = "/_search"
	if len(p) <= len(searchSuffix)+1 || !strings.HasPrefix(p, "/") || !strings.HasSuffix(p, searchSuffix) {
		return false
	}
	idx := p[1 : len(p)-len(searchSuffix)]
	return isGraphValidSearchIndex(idx)
}

func isGraphValidSearchIndex(idx string) bool {
	if len(idx) < 1 || len(idx) > 64 {
		return false
	}
	if strings.Contains(idx, "..") {
		return false
	}
	switch idx {
	case "s3", "v1", "v2", "v3", "api", "apis", "latest", "containers", "images", "mcp", "graphql", "ws":
		return false
	}
	c0 := idx[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(idx); i++ {
		c := idx[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isGraphAgentTrapPath(p string) bool {
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	switch p {
	case "/.well-known/agent.json",
		"/.well-known/agent-card.json",
		"/llms.txt",
		"/llms-full.txt",
		"/.well-known/ai-plugin.json",
		"/ai-plugin.json",
		"/openapi-internal.json":
		return true
	}
	return false
}

func isGraphHexLower(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isGraphRegistryPath(p string) bool {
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
		return isValidGraphRegistryRepoName(repo)
	}
	if idx := strings.LastIndex(rest, "/manifests/"); idx > 0 {
		repo := rest[:idx]
		ref := rest[idx+len("/manifests/"):]
		return isValidGraphRegistryRepoName(repo) && isValidGraphRegistryRef(ref)
	}
	if idx := strings.LastIndex(rest, "/blobs/"); idx > 0 {
		repo := rest[:idx]
		digest := rest[idx+len("/blobs/"):]
		return isValidGraphRegistryRepoName(repo) && isValidGraphRegistryDigest(digest)
	}
	return false
}

func isValidGraphRegistryRepoName(repo string) bool {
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

func isValidGraphRegistryRef(ref string) bool {
	if isValidGraphRegistryDigest(ref) {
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

func isValidGraphRegistryDigest(d string) bool {
	const prefix = "sha256:"
	return strings.HasPrefix(d, prefix) && len(d) == len(prefix)+64 && isGraphHexLower(d[len(prefix):])
}

// normalizeGraphProtocol normalizes an engine.Event's route_kind/method/path/user_agent into a canonical
// protocol identifier aligned with internal/forensics (Vault/Consul/etcd/Search/Agent Trap/OCI Registry checked
// before Container API/AI Gateway/S3, and amqp-client/ / grpc-client/ / mqtt-client/ / socks5-client/ /
// mongo-client/ / kafka-client/ / nats-client/ / modbus-client/ UA fallbacks checked only when rk == "" after
// explicit protocols to prevent spoofed UA hijacking).
func normalizeGraphProtocol(ev engine.Event) string {
	rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
	method := strings.ToUpper(strings.TrimSpace(ev.Method))
	lp := stripQueryLower(ev.Path)
	ua := strings.ToLower(strings.TrimSpace(ev.UserAgent))
	switch {
	case rk == "ssh_decoy" || method == "SSH" || lp == "/ssh" || strings.HasPrefix(lp, "/ssh/"):
		return "ssh"
	case rk == "redis_decoy" || method == "REDIS":
		return "redis"
	case rk == "pg_decoy" || method == "POSTGRES":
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
	case strings.HasPrefix(rk, "vault_") || isGraphVaultPath(lp):
		return "vault"
	case strings.HasPrefix(rk, "consul_") || isGraphConsulPath(lp):
		return "consul"
	case strings.HasPrefix(rk, "etcd_") || isGraphEtcdPath(lp):
		return "etcd"
	case strings.HasPrefix(rk, "search_") || isGraphSearchPath(lp):
		return "search"
	case strings.HasPrefix(rk, "agent_trap_") || isGraphAgentTrapPath(lp):
		return "agent_trap"
	case strings.HasPrefix(rk, "registry_"):
		return "registry"
	case strings.HasPrefix(rk, "container_api_"):
		return "container_api"
	case isGraphRegistryPath(lp):
		return "registry"
	case lp == "/_ping" ||
		lp == "/version" ||
		lp == "/containers/json" ||
		lp == "/containers/create" ||
		strings.HasPrefix(lp, "/containers/") ||
		lp == "/images/json" ||
		strings.HasPrefix(lp, "/images/") ||
		lp == "/v2" ||
		strings.HasPrefix(lp, "/v2/"):
		return "container_api"
	case strings.HasPrefix(rk, "ai_gateway") ||
		lp == "/v1/models" ||
		lp == "/v1/chat/completions" ||
		lp == "/v1/files" ||
		lp == "/api/v1/rag" ||
		strings.HasPrefix(lp, "/api/v1/rag/"):
		return "ai_gateway"
	case rk == "labyrinth_git" || rk == "recon_git" || lp == "/.git" || strings.HasPrefix(lp, "/.git/"):
		return "git"
	case strings.HasPrefix(rk, "labyrinth_s3_") || lp == "/s3" || strings.HasPrefix(lp, "/s3/"):
		return "s3"
	case strings.HasPrefix(rk, "mcp_") || lp == "/mcp" || strings.HasPrefix(lp, "/mcp/"):
		return "mcp"
	case strings.HasPrefix(rk, "graphql_") || lp == "/graphql":
		return "graphql"
	case rk == "" && strings.HasPrefix(ua, "amqp-client/"):
		return "amqp"
	case rk == "" && (method == "" || method == "POST") && strings.HasPrefix(ua, "grpc-client/"):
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
	default:
		return "http"
	}
}

func channelToGraphProtocol(ch string) string {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "vault":
		return "vault"
	case "consul":
		return "consul"
	case "etcd":
		return "etcd"
	case "search":
		return "search"
	case "container_api":
		return "container_api"
	case "registry":
		return "registry"
	case "ldap":
		return "ldap"
	case "memcached":
		return "memcached"
	case "amqp":
		return "amqp"
	case "grpc":
		return "grpc"
	case "mqtt":
		return "mqtt"
	case "socks5":
		return "socks5"
	case "mongodb", "mongo":
		return "mongodb"
	case "kafka":
		return "kafka"
	case "nats":
		return "nats"
	case "modbus":
		return "modbus"
	case "agent_trap":
		return "agent_trap"
	case "mysql":
		return "mysql"
	case "postgres":
		return "postgres"
	case "redis":
		return "redis"
	case "smtp":
		return "smtp"
	case "dns":
		return "dns"
	case "websocket":
		return "websocket"
	case "ai_gateway":
		return "ai_gateway"
	case "mcp_jsonrpc":
		return "mcp"
	case "git", "git_commit":
		return "git"
	case "object_store":
		return "s3"
	case "canary":
		return "canary"
	default:
		return "http"
	}
}

func protocolToFallbackChannel(proto string) string {
	switch proto {
	case "mcp":
		return "mcp_jsonrpc"
	case "s3":
		return "object_store"
	case "http":
		return "exchange"
	default:
		return proto
	}
}

func channelToGraphMITRE(ch string) string {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "vault", "consul", "etcd":
		return "T1555.006"
	case "search", "registry":
		return "T1530"
	case "container_api":
		return "T1610"
	case "ldap":
		return "T1087.002"
	case "smtp":
		return "T1071.003"
	case "dns":
		return "T1048.003"
	case "redis", "postgres", "mysql", "memcached", "amqp", "grpc", "mqtt", "mongodb", "kafka", "nats", "modbus", "ai_gateway", "object_store":
		return "T1213"
	case "cloud_meta":
		return "T1552.005"
	case "env", "git", "git_commit", "k8s_api", "secret", "rotate", "canary":
		return "T1552.001"
	case "openapi", "mcp_jsonrpc", "agent_trap":
		return "T1592"
	default:
		return ""
	}
}

type graphMITREHit struct {
	id        string
	indicator string
}

// matchGraphMITRE evaluates all 14 deterministic MITRE ATT&CK rules consistent with internal/forensics.
func matchGraphMITRE(routeKind, method, path, userAgent, tokAction, rule string, extraSignals, extraPaths []string, summary string) []graphMITREHit {
	rk := strings.ToLower(strings.TrimSpace(routeKind))
	meth := strings.ToUpper(strings.TrimSpace(method))
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	ta := strings.ToLower(strings.TrimSpace(tokAction))
	proto := normalizeGraphProtocol(engine.Event{
		RouteKind: routeKind,
		Method:    method,
		Path:      path,
		UserAgent: userAgent,
	})

	paths := make([]string, 0, 1+len(extraPaths))
	if path != "" {
		paths = append(paths, stripQueryLower(path))
	}
	for _, ep := range extraPaths {
		if ep != "" {
			paths = append(paths, stripQueryLower(ep))
		}
	}

	rules := make([]string, 0, 1+len(extraSignals))
	if rule != "" {
		rules = append(rules, strings.ToLower(rule))
	}
	for _, s := range extraSignals {
		if s != "" {
			rules = append(rules, strings.ToLower(s))
		}
	}

	hasRule := func(targets ...string) (string, bool) {
		for _, r := range rules {
			for _, t := range targets {
				if r == t {
					return r, true
				}
			}
		}
		return "", false
	}

	var hits []graphMITREHit

	// 1. T1595: Active Scanning
	if ind, ok := matchGraphT1595(rk, paths, hasRule); ok {
		hits = append(hits, graphMITREHit{id: "T1595", indicator: ind})
	}
	// 2. T1552.001: Credentials In Files
	if ind, ok := matchGraphT1552001(rk, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1552.001", indicator: ind})
	}
	// 3. T1552.005: Cloud Instance Metadata API
	if ind, ok := matchGraphT1552005(rk, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1552.005", indicator: ind})
	}
	// 4. T1078: Valid Accounts
	if ind, ok := matchGraphT1078(rk, ta, hasRule); ok {
		hits = append(hits, graphMITREHit{id: "T1078", indicator: ind})
	}
	// 5. T1021.004: Remote Services: SSH
	if ind, ok := matchGraphT1021004(rk, meth, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1021.004", indicator: ind})
	}
	// 6. T1048.003: Exfiltration Over Alternative Protocol (DNS)
	if ind, ok := matchGraphT1048003(rk, meth, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1048.003", indicator: ind})
	}
	// 7. T1213: Data from Information Repositories
	if ind, ok := matchGraphT1213(rk, meth, ua, proto, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1213", indicator: ind})
	}
	// 8. T1190: Exploit Public-Facing Application
	if ind, ok := matchGraphT1190(rk, ta, paths, hasRule); ok {
		hits = append(hits, graphMITREHit{id: "T1190", indicator: ind})
	}
	// 9. T1592: Gather Victim Host Information
	if ind, ok := matchGraphT1592(rk, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1592", indicator: ind})
	}
	// 10. T1071.003: Mail Protocols (SMTP)
	if ind, ok := matchGraphT1071003(rk, meth, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1071.003", indicator: ind})
	}
	// 11. T1610: Deploy Container (Docker/OCI)
	if ind, ok := matchGraphT1610(rk, paths, summary); ok {
		hits = append(hits, graphMITREHit{id: "T1610", indicator: ind})
	}
	// 12. T1087.002: Account Discovery: Domain Account (LDAPv3)
	if ind, ok := matchGraphT1087002(rk, meth, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1087.002", indicator: ind})
	}
	// 13. T1555.006: Cloud Secrets Management Stores (Vault/Consul/etcd)
	if ind, ok := matchGraphT1555006(rk, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1555.006", indicator: ind})
	}
	// 14. T1530: Data from Cloud Storage (Search / Elasticsearch / OpenSearch / OCI Registry v2)
	if ind, ok := matchGraphT1530(rk, paths); ok {
		hits = append(hits, graphMITREHit{id: "T1530", indicator: ind})
	}
	return hits
}

func matchGraphT1595(rk string, paths []string, hasRule func(...string) (string, bool)) (string, bool) {
	if r, ok := hasRule("recon_lure_hit"); ok {
		return "rule:" + r, true
	}
	if strings.HasPrefix(rk, "recon_") ||
		strings.HasPrefix(rk, "labyrinth_") ||
		strings.HasPrefix(rk, "catch_all") ||
		strings.HasPrefix(rk, "decoy_") ||
		strings.HasPrefix(rk, "agent_trap_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		switch p {
		case "/.env", "/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json", "/actuator":
			return "path:" + p, true
		}
		if strings.HasPrefix(p, "/actuator/") || isGraphAgentTrapPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1552001(rk string, paths []string) (string, bool) {
	switch rk {
	case "recon_env", "recon_git", "labyrinth_git", "labyrinth_s3_object", "k8s_secrets":
		return "route:" + rk, true
	}
	if strings.HasPrefix(rk, "secret_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		if p == "/.env" ||
			p == "/.git" ||
			strings.HasPrefix(p, "/.git/") ||
			p == "/api/v1/secrets" ||
			strings.HasPrefix(p, "/api/v1/secrets/") ||
			strings.Contains(p, "kubeconfig") ||
			strings.Contains(p, "iam-keys") ||
			strings.Contains(p, "terraform.tfstate") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1552005(rk string, paths []string) (string, bool) {
	if strings.HasPrefix(rk, "cloud_meta_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/latest/meta-data") || p == "/socks5/imds" || strings.HasPrefix(p, "/socks5/imds/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1078(rk, tokAction string, hasRule func(...string) (string, bool)) (string, bool) {
	if r, ok := hasRule("honeytoken_redeemed", "multi_worker_correlation", "stateful_chain_pivot"); ok {
		return "rule:" + r, true
	}
	if tokAction == "redeemed" {
		return "token_action:redeemed", true
	}
	if rk == "auth_login" || rk == "auth_exchange" {
		return "route:" + rk, true
	}
	return "", false
}

func matchGraphT1021004(rk, method string, paths []string) (string, bool) {
	if rk == "ssh_decoy" {
		return "route:ssh_decoy", true
	}
	if method == "SSH" {
		return "method:SSH", true
	}
	for _, p := range paths {
		if p == "/ssh" || strings.HasPrefix(p, "/ssh/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1048003(rk, method string, paths []string) (string, bool) {
	if rk == "dns_decoy" {
		return "route:dns_decoy", true
	}
	if method == "DNS" {
		return "method:DNS", true
	}
	for _, p := range paths {
		if p == "/dns" || strings.HasPrefix(p, "/dns/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1213(rk, method, ua, proto string, paths []string) (string, bool) {
	if rk == "labyrinth_git" ||
		strings.HasPrefix(rk, "labyrinth_s3_") ||
		rk == "redis_decoy" ||
		rk == "pg_decoy" ||
		rk == "mysql_decoy" ||
		rk == "memcached_decoy" ||
		rk == "amqp_decoy" ||
		rk == "grpc_decoy" ||
		rk == "mqtt_decoy" ||
		rk == "mongo_decoy" ||
		rk == "kafka_decoy" ||
		rk == "nats_decoy" ||
		rk == "modbus_decoy" ||
		strings.HasPrefix(rk, "registry_") ||
		strings.HasPrefix(rk, "ai_gateway") {
		return "route:" + rk, true
	}
	if method == "REDIS" || method == "POSTGRES" || method == "MYSQL" || method == "MEMCACHED" || method == "AMQP" || method == "GRPC" || method == "MQTT" || method == "MONGODB" || method == "KAFKA" || method == "NATS" || method == "MODBUS" {
		return "method:" + method, true
	}
	isLegacyContainerAPI := strings.HasPrefix(rk, "container_api_")
	for _, p := range paths {
		if p == "/s3" || strings.HasPrefix(p, "/s3/") ||
			p == "/mysql" || strings.HasPrefix(p, "/mysql/") ||
			p == "/memcached" || strings.HasPrefix(p, "/memcached/") ||
			p == "/amqp" || strings.HasPrefix(p, "/amqp/") ||
			p == "/grpc" || strings.HasPrefix(p, "/grpc/") ||
			p == "/mqtt" || strings.HasPrefix(p, "/mqtt/") ||
			p == "/mongo" || strings.HasPrefix(p, "/mongo/") ||
			p == "/mongodb" || strings.HasPrefix(p, "/mongodb/") ||
			p == "/kafka" || strings.HasPrefix(p, "/kafka/") ||
			p == "/nats" || strings.HasPrefix(p, "/nats/") ||
			p == "/modbus" || strings.HasPrefix(p, "/modbus/") ||
			(!isLegacyContainerAPI && isGraphRegistryPath(p)) ||
			p == "/v1/models" || p == "/v1/chat/completions" || p == "/v1/files" ||
			p == "/api/v1/rag" || strings.HasPrefix(p, "/api/v1/rag/") {
			return "path:" + p, true
		}
	}
	if proto == "amqp" && strings.HasPrefix(ua, "amqp-client/") {
		return "ua:" + ua, true
	}
	if proto == "grpc" && strings.HasPrefix(ua, "grpc-client/") {
		return "ua:" + ua, true
	}
	if proto == "mqtt" && strings.HasPrefix(ua, "mqtt-client/") {
		return "ua:" + ua, true
	}
	if proto == "mongodb" && strings.HasPrefix(ua, "mongo-client/") {
		return "ua:" + ua, true
	}
	if proto == "kafka" && strings.HasPrefix(ua, "kafka-client/") {
		return "ua:" + ua, true
	}
	if proto == "nats" && strings.HasPrefix(ua, "nats-client/") {
		return "ua:" + ua, true
	}
	if proto == "modbus" && strings.HasPrefix(ua, "modbus-client/") {
		return "ua:" + ua, true
	}
	return "", false
}

func matchGraphT1190(rk, tokAction string, paths []string, hasRule func(...string) (string, bool)) (string, bool) {
	if r, ok := hasRule("exploit_probe_captured"); ok {
		return "rule:" + r, true
	}
	if rk == "mcp_probe" || rk == "graphql_probe" || strings.HasPrefix(rk, "catch_all") || rk == "decoy_actuator" {
		return "route:" + rk, true
	}
	if tokAction == "invalid" {
		return "token_action:invalid", true
	}
	for _, p := range paths {
		if p == "/modbus/write" || strings.HasPrefix(p, "/modbus/write/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1592(rk string, paths []string) (string, bool) {
	switch rk {
	case "recon_openapi", "mcp_initialize", "mcp_tools_list", "graphql_introspection", "ai_gateway_models":
		return "route:" + rk, true
	}
	if strings.HasPrefix(rk, "service_") || strings.HasPrefix(rk, "node_") || strings.HasPrefix(rk, "agent_trap_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		switch p {
		case "/openapi.json", "/swagger.json", "/mcp", "/graphql", "/v1/models", "/modbus/device-id":
			return "path:" + p, true
		}
		if strings.HasPrefix(p, "/mcp/") ||
			strings.HasPrefix(p, "/api/v1/services") ||
			strings.HasPrefix(p, "/api/v1/nodes/") ||
			strings.HasPrefix(p, "/modbus/device-id/") ||
			isGraphAgentTrapPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1071003(rk, method string, paths []string) (string, bool) {
	if rk == "smtp_decoy" {
		return "route:smtp_decoy", true
	}
	if method == "SMTP" {
		return "method:SMTP", true
	}
	for _, p := range paths {
		if p == "/smtp" || strings.HasPrefix(p, "/smtp/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1610(rk string, paths []string, summary string) (string, bool) {
	if strings.HasPrefix(rk, "registry_") {
		return "", false
	}
	if strings.HasPrefix(rk, "container_api_") {
		return "route:" + rk, true
	}
	if strings.Contains(strings.ToLower(summary), "container_escape_attempt") {
		return "action:container_escape_attempt", true
	}
	for _, p := range paths {
		if p == "container_escape_attempt" ||
			p == "/containers/create" ||
			p == "/containers/json" ||
			p == "/images/json" ||
			((p == "/v2" || strings.HasPrefix(p, "/v2/")) && !isGraphRegistryPath(p)) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1087002(rk, method string, paths []string) (string, bool) {
	if rk == "ldap_decoy" {
		return "route:ldap_decoy", true
	}
	if method == "LDAP" {
		return "method:LDAP", true
	}
	for _, p := range paths {
		if p == "/ldap" || strings.HasPrefix(p, "/ldap/") {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1555006(rk string, paths []string) (string, bool) {
	if strings.HasPrefix(rk, "vault_") ||
		strings.HasPrefix(rk, "consul_") ||
		strings.HasPrefix(rk, "etcd_") {
		return "route:" + rk, true
	}
	for _, p := range paths {
		if isGraphVaultPath(p) || isGraphConsulPath(p) || isGraphEtcdPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

func matchGraphT1530(rk string, paths []string) (string, bool) {
	if strings.HasPrefix(rk, "search_") || strings.HasPrefix(rk, "registry_") {
		return "route:" + rk, true
	}
	isLegacyContainerAPI := strings.HasPrefix(rk, "container_api_")
	for _, p := range paths {
		if isGraphSearchPath(p) {
			return "path:" + p, true
		}
		if !isLegacyContainerAPI && isGraphRegistryPath(p) {
			return "path:" + p, true
		}
	}
	return "", false
}

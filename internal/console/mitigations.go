package console

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// Canonical zero-refactor virtual-patch and active-containment formats
	// aligned with the offline virtual-patch compiler.
	MitigationFormatNginx     = "nginx"
	MitigationFormatEnvoy     = "envoy"
	MitigationFormatK8sNetPol = "k8s-netpol"
	MitigationFormatModSec    = "modsec"

	DefaultMitigationDecoyUpstream = "127.0.0.1:8080"
	DefaultMitigationNamespace     = "default"

	// ModSecRuleIDBase is the first OWASP CRS custom rule ID emitted for modsec exports.
	ModSecRuleIDBase = 9900001

	// Bounded containment limits preventing unbounded rule generation.
	MaxMitigationIPs    = 256
	MaxMitigationPaths  = 128
	MaxMitigationTokens = 64

	defaultMitigationRateLimit  = 60
	defaultMitigationRateWindow = 10 * time.Second
	maxMitigationQueryBytes     = 128

	mitigationContentTypeText = "text/plain; charset=utf-8"
	mitigationContentTypeYAML = "application/yaml; charset=utf-8"

	mitigationFilenameNginx     = "ouroboros-mitigation-nginx.conf"
	mitigationFilenameEnvoy     = "ouroboros-mitigation-envoy.yaml"
	mitigationFilenameK8sNetPol = "ouroboros-mitigation-netpol.yaml"
	mitigationFilenameModSec    = "ouroboros-mitigation-modsec.conf"

	mitigationK8sIMDSCIDR = "169.254.169.254/32"
)

// ErrInvalidMitigationFormat is returned when a caller requests an unsupported
// live mitigation target format.
var ErrInvalidMitigationFormat = errors.New("console: invalid mitigation format")

// MitigationRoute describes a validated high-risk probed path extracted from live
// telemetry for zero-refactor virtual patching or shadow diversion.
type MitigationRoute struct {
	FindingID   string `json:"finding_id,omitempty"`
	Path        string `json:"path"`
	ActionClass string `json:"action_class,omitempty"`
	VulnType    string `json:"vuln_type,omitempty"`
	Severity    string `json:"severity,omitempty"`
}

// MitigationResult holds a deterministically compiled live containment artifact
// and its content-addressed weak ETag metadata.
type MitigationResult struct {
	Format      string `json:"format"`
	ContentType string `json:"content_type"`
	Filename    string `json:"filename"`
	ETag        string `json:"etag"`
	RuleCount   int    `json:"rule_count"`
	BlockedIPs  int    `json:"blocked_ips"`
	RouteCount  int    `json:"route_count"`
	TokenCount  int    `json:"token_count"`
	Body        []byte `json:"-"`
}

// SetMitigationRateLimit configures the fixed-window rate limit for
// GET|HEAD /control/mitigations. Non-positive values clamp to defaults (60 req / 10s).
func (c *Console) SetMitigationRateLimit(limit int, window time.Duration) {
	if c == nil {
		return
	}
	if limit <= 0 {
		limit = defaultMitigationRateLimit
	}
	if window <= 0 {
		window = defaultMitigationRateWindow
	}
	c.mitigationLimiter.configure(limit, window)
}

// parseMitigationQuery validates raw query parameters for GET|HEAD /control/mitigations
// using strict byte-level checks. A single required
// format=<nginx|envoy|k8s-netpol|modsec> parameter (<=128 bytes total) is accepted.
func parseMitigationQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", errors.New("missing required format query parameter")
	}
	if len(rawQuery) > maxMitigationQueryBytes {
		return "", errors.New("mitigation query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == '?' || b == ';' || b == '%' || b == '+' || b == '&' {
			return "", errors.New("mitigation query contains disallowed character")
		}
	}
	key, val, ok := strings.Cut(rawQuery, "=")
	if !ok || key != "format" || val == "" || strings.ContainsRune(val, '=') {
		return "", errors.New("invalid mitigation query parameter")
	}
	switch val {
	case MitigationFormatNginx, MitigationFormatEnvoy, MitigationFormatK8sNetPol, MitigationFormatModSec:
		return val, nil
	default:
		return "", ErrInvalidMitigationFormat
	}
}

type liveMitigationMeta struct {
	source       string
	runID        string
	upstream     string
	upstreamHost string
	upstreamPort int
	upstreamIsIP bool
	namespace    string
	tokenPrefix  string
	allAddrs     []netip.Addr
	ipv4Addrs    []netip.Addr
	ipv6Addrs    []netip.Addr
	routes       []MitigationRoute
	tokenIDs     []string
}

// BuildLiveMitigation deterministically extracts confirmed L3/L4 hostile IPs,
// high-risk probed paths, and redeemed HoneyTokens from a live Snapshot and active
// verdicts, then compiles the requested target containment format.
func BuildLiveMitigation(snap engine.Snapshot, verdicts []engine.Verdict, tokenPrefix, format string) (MitigationResult, error) {
	switch format {
	case MitigationFormatNginx, MitigationFormatEnvoy, MitigationFormatK8sNetPol, MitigationFormatModSec:
	default:
		return MitigationResult{}, fmt.Errorf("%w: %q", ErrInvalidMitigationFormat, format)
	}

	meta := extractLiveMitigationMeta(snap, verdicts, tokenPrefix)

	var res MitigationResult
	switch format {
	case MitigationFormatNginx:
		res = compileLiveMitigationNginx(meta)
	case MitigationFormatEnvoy:
		res = compileLiveMitigationEnvoy(meta)
	case MitigationFormatK8sNetPol:
		res = compileLiveMitigationK8sNetPol(meta)
	case MitigationFormatModSec:
		res = compileLiveMitigationModSec(meta)
	default:
		return MitigationResult{}, fmt.Errorf("%w: %q", ErrInvalidMitigationFormat, format)
	}

	sum := sha256.Sum256(res.Body)
	res.ETag = `W/"mitig-v1-` + res.Format + `-` + hex.EncodeToString(sum[:8]) + `"`
	return res, nil
}

func extractLiveMitigationMeta(snap engine.Snapshot, verdicts []engine.Verdict, tokenPrefix string) liveMitigationMeta {
	// 1. Determine per-campaign max risk tier so only confirmed L3/L4 IPs are blocked.
	campTier := make(map[string]int, len(snap.Active)+len(snap.Recent))
	promoteCampaign := func(cid, tier string) {
		if cid == "" {
			return
		}
		if r := mitigationTierRank(tier); r > campTier[cid] {
			campTier[cid] = r
		}
	}
	for _, sig := range snap.Signals.Items {
		promoteCampaign(sig.CampaignID, engine.RuleConfidenceTier(sig.Rule))
	}
	ingestCampaignSummaryTier := func(c engine.CampaignSummary) {
		switch {
		case c.Correlations > 0 || c.Cycles > 0:
			promoteCampaign(c.ID, "L4")
		case c.Depth > 0 || c.Mutations > 0 || c.TokensRedeemed > 0:
			promoteCampaign(c.ID, "L3")
		case c.Probes > 0:
			promoteCampaign(c.ID, "L2")
		default:
			promoteCampaign(c.ID, "L1")
		}
	}
	for _, c := range snap.Recent {
		ingestCampaignSummaryTier(c)
	}
	for _, c := range snap.Active {
		ingestCampaignSummaryTier(c)
	}

	// 2. Collect confirmed L3/L4 IPs from ActiveVerdicts() and Snapshot.
	addrSeen := make(map[netip.Addr]bool)
	allAddrs := make([]netip.Addr, 0)
	addIP := func(raw string) {
		addr, ok := normalizeMitigationIP(raw)
		if !ok || addrSeen[addr] {
			return
		}
		addrSeen[addr] = true
		allAddrs = append(allAddrs, addr)
	}

	for _, v := range verdicts {
		if !isEnforceableMitigationTier(v.RecommendedTier, v.Action) {
			continue
		}
		addIP(v.IP)
		for _, cip := range v.CorrelatedIPs {
			addIP(cip)
		}
	}
	for _, c := range snap.Recent {
		if campTier[c.ID] >= 3 {
			for _, w := range c.Workers {
				addIP(w.IP)
			}
		}
	}
	for _, c := range snap.Active {
		if campTier[c.ID] >= 3 {
			for _, w := range c.Workers {
				addIP(w.IP)
			}
		}
	}
	for _, sig := range snap.Signals.Items {
		if mitigationTierRank(engine.RuleConfidenceTier(sig.Rule)) >= 3 || campTier[sig.CampaignID] >= 3 {
			addIP(sig.IP)
		}
	}

	// 3. Collect redeemed HoneyTokens from active/recent campaigns and events.
	tokSeen := make(map[string]bool)
	tokenIDs := make([]string, 0)
	addToken := func(raw string) {
		if !isValidMitigationToken(raw) || tokSeen[raw] {
			return
		}
		tokSeen[raw] = true
		tokenIDs = append(tokenIDs, raw)
	}
	for _, c := range snap.Recent {
		for _, tok := range c.Tokens {
			if tok.RedeemedCount > 0 {
				addToken(tok.TokenID)
			}
		}
	}
	for _, c := range snap.Active {
		for _, tok := range c.Tokens {
			if tok.RedeemedCount > 0 {
				addToken(tok.TokenID)
			}
		}
	}

	// 4. Collect high-risk probed paths and event-level L3/L4 IPs / redeemed tokens.
	routeByPath := make(map[string]MitigationRoute)
	for _, ev := range snap.Events {
		if campTier[ev.CampaignID] >= 3 {
			addIP(ev.IP)
		}
		if ev.TokenAction == "redeemed" {
			addToken(ev.HoneyTokenID)
		}
		if !isHighRiskMitigationEvent(ev) {
			continue
		}
		// Preserve fail-open root "/" fallback; strictly whitelist all dynamic paths.
		if ev.Path == "/" || !isValidMitigationPath(ev.Path) {
			continue
		}
		cand := buildMitigationRouteFromEvent(ev)
		existing, exists := routeByPath[cand.Path]
		if !exists || preferMitigationRoute(cand, existing) {
			routeByPath[cand.Path] = cand
		}
	}

	// 5. Deterministically sort, cap, and partition IPv4/IPv6 addresses.
	slices.SortFunc(allAddrs, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	if len(allAddrs) > MaxMitigationIPs {
		allAddrs = allAddrs[:MaxMitigationIPs]
	}
	ipv4Addrs := make([]netip.Addr, 0, len(allAddrs))
	ipv6Addrs := make([]netip.Addr, 0)
	for _, addr := range allAddrs {
		if addr.Is4() {
			ipv4Addrs = append(ipv4Addrs, addr)
		} else {
			ipv6Addrs = append(ipv6Addrs, addr)
		}
	}

	routes := make([]MitigationRoute, 0, len(routeByPath))
	for _, r := range routeByPath {
		routes = append(routes, r)
	}
	slices.SortFunc(routes, func(a, b MitigationRoute) int {
		return strings.Compare(a.Path, b.Path)
	})
	if len(routes) > MaxMitigationPaths {
		routes = routes[:MaxMitigationPaths]
	}

	slices.Sort(tokenIDs)
	if len(tokenIDs) > MaxMitigationTokens {
		tokenIDs = tokenIDs[:MaxMitigationTokens]
	}

	cleanPrefix := ""
	if isValidMitigationToken(tokenPrefix) {
		cleanPrefix = tokenPrefix
	}
	runID := sanitizeMitigationComment(snap.Profile)
	if runID == "" {
		runID = "live"
	}

	return liveMitigationMeta{
		source:       EvidenceSourceLive,
		runID:        runID,
		upstream:     DefaultMitigationDecoyUpstream,
		upstreamHost: "127.0.0.1",
		upstreamPort: 8080,
		upstreamIsIP: true,
		namespace:    DefaultMitigationNamespace,
		tokenPrefix:  cleanPrefix,
		allAddrs:     allAddrs,
		ipv4Addrs:    ipv4Addrs,
		ipv6Addrs:    ipv6Addrs,
		routes:       routes,
		tokenIDs:     tokenIDs,
	}
}

func isHighRiskMitigationEvent(ev engine.Event) bool {
	if ev.TokenAction == "redeemed" || ev.TokenAction == "invalid" {
		return true
	}
	for _, sig := range ev.Signals {
		switch sig {
		case engine.SignalExploitProbeCaptured,
			engine.SignalHoneyTokenRedeemed,
			engine.SignalMultiWorkerCorrelate,
			engine.SignalStatefulChainPivot,
			engine.SignalDeepLoopEngaged,
			engine.SignalReconLureHit:
			return true
		}
	}
	rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
	if isTimelineProbeRoute(rk) {
		return true
	}
	return strings.HasPrefix(rk, "recon_") ||
		strings.HasPrefix(rk, "labyrinth_") ||
		strings.HasPrefix(rk, "cloud_meta_") ||
		strings.HasPrefix(rk, "k8s_") ||
		strings.HasPrefix(rk, "ai_gateway") ||
		strings.HasPrefix(rk, "secret_")
}

func buildMitigationRouteFromEvent(ev engine.Event) MitigationRoute {
	rk := strings.ToLower(strings.TrimSpace(ev.RouteKind))
	sev := "medium"
	actionClass := "shadow_divert"
	if strings.HasPrefix(rk, "catch_all") || strings.HasPrefix(rk, "decoy_") || strings.HasSuffix(rk, "_probe") {
		actionClass = "virtual_patch"
	}
	if ev.TokenAction == "redeemed" {
		sev = "high"
	}
	if strings.HasPrefix(rk, "recon_") {
		sev = "low"
	}
	for _, sig := range ev.Signals {
		switch sig {
		case engine.SignalMultiWorkerCorrelate, engine.SignalDeepLoopEngaged:
			sev = "critical"
		case engine.SignalStatefulChainPivot, engine.SignalHoneyTokenRedeemed:
			if mitigationSeverityRank("high") > mitigationSeverityRank(sev) {
				sev = "high"
			}
		case engine.SignalExploitProbeCaptured:
			actionClass = "virtual_patch"
			if mitigationSeverityRank("medium") > mitigationSeverityRank(sev) {
				sev = "medium"
			}
		}
	}
	return MitigationRoute{
		FindingID:   sanitizeMitigationComment(ev.CampaignID),
		Path:        ev.Path,
		ActionClass: actionClass,
		VulnType:    sanitizeMitigationComment(rk),
		Severity:    sev,
	}
}

func compileLiveMitigationNginx(m liveMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1024 + len(m.allAddrs)*32 + len(m.routes)*256 + len(m.tokenIDs)*40)

	b.WriteString("# Ouroboros v7.3.0 Zero-Refactor Virtual Patch & Active Containment (nginx)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s ips=%d routes=%d tokens=%d\n\n", m.source, m.runID, len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	// 1. Geo block for confirmed L3/L4 blocked IPs (/32 and /128).
	b.WriteString("geo $remote_addr $ouroboros_blocked_ip {\n")
	b.WriteString("    default 0;\n")
	for _, addr := range m.allAddrs {
		fmt.Fprintf(&b, "    %s 1;\n", formatMitigationHostCIDR(addr))
	}
	b.WriteString("}\n\n")

	// 2. Map block for redeemed HoneyToken containment.
	b.WriteString("map \"$http_authorization|$http_x_api_key|$http_x_auth_token|$arg_token|$arg_api_key\" $ouroboros_blocked_token {\n")
	b.WriteString("    default 0;\n")
	tokenRules := 0
	for _, tok := range m.tokenIDs {
		fmt.Fprintf(&b, "    \"~*%s\" 1;\n", tok)
		tokenRules++
	}
	if m.tokenPrefix != "" {
		fmt.Fprintf(&b, "    \"~*%s_[A-Za-z0-9_-]{8,64}\" 1;\n", m.tokenPrefix)
		tokenRules++
	}
	b.WriteString("}\n\n")

	// 3. Isolated deception upstream.
	b.WriteString("upstream ouroboros_decoy_upstream {\n")
	fmt.Fprintf(&b, "    server %s max_fails=3 fail_timeout=5s;\n", m.upstream)
	b.WriteString("    keepalive 32;\n")
	b.WriteString("}\n\n")

	// 4. Server enforcement & exact-path shadow diversion.
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	b.WriteString("    merge_slashes off;\n\n")

	b.WriteString("    if ($ouroboros_blocked_ip = 1) {\n")
	b.WriteString("        return 403;\n")
	b.WriteString("    }\n")
	b.WriteString("    if ($ouroboros_blocked_token = 1) {\n")
	b.WriteString("        return 403;\n")
	b.WriteString("    }\n\n")

	for _, r := range m.routes {
		fmt.Fprintf(&b, "    # %s\n", formatMitigationRouteComment(r))
		fmt.Fprintf(&b, "    location = %s {\n", r.Path)
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Connection \"\";\n")
		b.WriteString("        proxy_set_header Host $host;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_connect_timeout 2s;\n")
		b.WriteString("        proxy_read_timeout 25s;\n")
		b.WriteString("        proxy_pass http://ouroboros_decoy_upstream;\n")
		b.WriteString("    }\n\n")
	}

	b.WriteString("    # Fail-open default route: forward benign traffic to production origin\n")
	b.WriteString("    location / {\n")
	b.WriteString("        try_files $uri $uri/ =404;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")

	body := []byte(b.String())
	return MitigationResult{
		Format:      MitigationFormatNginx,
		ContentType: mitigationContentTypeText,
		Filename:    mitigationFilenameNginx,
		RuleCount:   len(m.allAddrs) + len(m.routes) + tokenRules,
		BlockedIPs:  len(m.allAddrs),
		RouteCount:  len(m.routes),
		TokenCount:  len(m.tokenIDs),
		Body:        body,
	}
}

func compileLiveMitigationEnvoy(m liveMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1536 + len(m.allAddrs)*96 + len(m.routes)*160 + len(m.tokenIDs)*96)

	b.WriteString("# Ouroboros v7.3.0 Zero-Refactor Virtual Patch & Active Containment (envoy)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s ips=%d routes=%d tokens=%d\n", m.source, m.runID, len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: \"ouroboros_mitigation_ingress\"\n")
	b.WriteString("      address:\n")
	b.WriteString("        socket_address:\n")
	b.WriteString("          address: \"0.0.0.0\"\n")
	b.WriteString("          port_value: 8080\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: \"envoy.filters.network.http_connection_manager\"\n")
	b.WriteString("              typed_config:\n")
	b.WriteString("                \"@type\": \"type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\"\n")
	b.WriteString("                stat_prefix: \"ouroboros_mitigation\"\n")
	b.WriteString("                http_filters:\n")
	b.WriteString("                  - name: \"envoy.filters.http.rbac\"\n")
	b.WriteString("                    typed_config:\n")
	b.WriteString("                      \"@type\": \"type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC\"\n")
	b.WriteString("                      rules:\n")
	b.WriteString("                        action: DENY\n")
	b.WriteString("                        policies:\n")
	b.WriteString("                          ouroboros_containment:\n")
	b.WriteString("                            permissions:\n")
	b.WriteString("                              - any: true\n")
	b.WriteString("                            principals:\n")

	tokenRules := 0
	for _, addr := range m.allAddrs {
		prefixLen := 32
		if addr.Is6() {
			prefixLen = 128
		}
		b.WriteString("                              - direct_remote_ip:\n")
		fmt.Fprintf(&b, "                                  address_prefix: %s\n", mitigationYAMLQuote(addr.String()))
		fmt.Fprintf(&b, "                                  prefix_len: %d\n", prefixLen)
	}
	for _, tok := range m.tokenIDs {
		b.WriteString("                              - header:\n")
		b.WriteString("                                  name: \"authorization\"\n")
		b.WriteString("                                  string_match:\n")
		fmt.Fprintf(&b, "                                    contains: %s\n", mitigationYAMLQuote(tok))
		tokenRules++
	}
	if m.tokenPrefix != "" {
		b.WriteString("                              - header:\n")
		b.WriteString("                                  name: \"authorization\"\n")
		b.WriteString("                                  string_match:\n")
		fmt.Fprintf(&b, "                                    contains: %s\n", mitigationYAMLQuote(m.tokenPrefix+"_"))
		tokenRules++
	}
	if len(m.allAddrs) == 0 && tokenRules == 0 {
		b.WriteString("                              - not_id:\n")
		b.WriteString("                                  any: true\n")
	}

	b.WriteString("                  - name: \"envoy.filters.http.router\"\n")
	b.WriteString("                    typed_config:\n")
	b.WriteString("                      \"@type\": \"type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\"\n")
	b.WriteString("                route_config:\n")
	b.WriteString("                  name: \"ouroboros_mitigation_routes\"\n")
	b.WriteString("                  virtual_hosts:\n")
	b.WriteString("                    - name: \"ouroboros_edge_vhost\"\n")
	b.WriteString("                      domains:\n")
	b.WriteString("                        - \"*\"\n")
	b.WriteString("                      routes:\n")

	for i, r := range m.routes {
		fmt.Fprintf(&b, "                        # %s\n", formatMitigationRouteComment(r))
		fmt.Fprintf(&b, "                        - name: %s\n", mitigationYAMLQuote(fmt.Sprintf("mitigate_route_%03d", i+1)))
		b.WriteString("                          match:\n")
		fmt.Fprintf(&b, "                            path: %s\n", mitigationYAMLQuote(r.Path))
		b.WriteString("                          route:\n")
		b.WriteString("                            cluster: \"ouroboros_decoy_upstream\"\n")
		b.WriteString("                            timeout: \"25s\"\n")
	}

	b.WriteString("                        - name: \"prod_origin_fail_open\"\n")
	b.WriteString("                          match:\n")
	b.WriteString("                            prefix: \"/\"\n")
	b.WriteString("                          route:\n")
	b.WriteString("                            cluster: \"prod_origin_cluster\"\n")
	b.WriteString("                            timeout: \"15s\"\n")

	decoyClusterType := "STRICT_DNS"
	if m.upstreamIsIP {
		decoyClusterType = "STATIC"
	}

	b.WriteString("  clusters:\n")
	b.WriteString("    - name: \"ouroboros_decoy_upstream\"\n")
	fmt.Fprintf(&b, "      type: %s\n", decoyClusterType)
	b.WriteString("      connect_timeout: \"2s\"\n")
	b.WriteString("      load_assignment:\n")
	b.WriteString("        cluster_name: \"ouroboros_decoy_upstream\"\n")
	b.WriteString("        endpoints:\n")
	b.WriteString("          - lb_endpoints:\n")
	b.WriteString("              - endpoint:\n")
	b.WriteString("                  address:\n")
	b.WriteString("                    socket_address:\n")
	fmt.Fprintf(&b, "                      address: %s\n", mitigationYAMLQuote(m.upstreamHost))
	fmt.Fprintf(&b, "                      port_value: %d\n", m.upstreamPort)
	b.WriteString("    - name: \"prod_origin_cluster\"\n")
	b.WriteString("      type: STATIC\n")
	b.WriteString("      connect_timeout: \"2s\"\n")
	b.WriteString("      load_assignment:\n")
	b.WriteString("        cluster_name: \"prod_origin_cluster\"\n")
	b.WriteString("        endpoints:\n")
	b.WriteString("          - lb_endpoints:\n")
	b.WriteString("              - endpoint:\n")
	b.WriteString("                  address:\n")
	b.WriteString("                    socket_address:\n")
	b.WriteString("                      address: \"127.0.0.1\"\n")
	b.WriteString("                      port_value: 9000\n")

	body := []byte(b.String())
	return MitigationResult{
		Format:      MitigationFormatEnvoy,
		ContentType: mitigationContentTypeYAML,
		Filename:    mitigationFilenameEnvoy,
		RuleCount:   len(m.allAddrs) + len(m.routes) + tokenRules,
		BlockedIPs:  len(m.allAddrs),
		RouteCount:  len(m.routes),
		TokenCount:  len(m.tokenIDs),
		Body:        body,
	}
}

func compileLiveMitigationK8sNetPol(m liveMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1024 + len(m.allAddrs)*48)

	b.WriteString("# Ouroboros v7.3.0 Zero-Refactor Active Containment (k8s-netpol)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s ips=%d routes=%d tokens=%d\n", m.source, m.runID, len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	b.WriteString("apiVersion: networking.k8s.io/v1\n")
	b.WriteString("kind: NetworkPolicy\n")
	b.WriteString("metadata:\n")
	b.WriteString("  name: \"ouroboros-active-containment\"\n")
	fmt.Fprintf(&b, "  namespace: %s\n", mitigationYAMLQuote(m.namespace))
	b.WriteString("  labels:\n")
	b.WriteString("    app.kubernetes.io/managed-by: \"ouroboros-console\"\n")
	b.WriteString("  annotations:\n")
	fmt.Fprintf(&b, "    ouroboros.dev/source: %s\n", mitigationYAMLQuote(m.source))
	fmt.Fprintf(&b, "    ouroboros.dev/run-id: %s\n", mitigationYAMLQuote(m.runID))
	fmt.Fprintf(&b, "    ouroboros.dev/blocked-ips: %s\n", mitigationYAMLQuote(strconv.Itoa(len(m.allAddrs))))
	fmt.Fprintf(&b, "    ouroboros.dev/protected-routes: %s\n", mitigationYAMLQuote(strconv.Itoa(len(m.routes))))

	b.WriteString("spec:\n")
	b.WriteString("  podSelector: {}\n")
	b.WriteString("  policyTypes:\n")
	b.WriteString("    - Ingress\n")
	b.WriteString("    - Egress\n")

	// Ingress: strictly split IPv4 (0.0.0.0/0 except /32) and IPv6 (::/0 except /128) ipBlocks.
	b.WriteString("  ingress:\n")
	b.WriteString("    - from:\n")
	b.WriteString("        - ipBlock:\n")
	b.WriteString("            cidr: \"0.0.0.0/0\"\n")
	if len(m.ipv4Addrs) > 0 {
		b.WriteString("            except:\n")
		for _, addr := range m.ipv4Addrs {
			fmt.Fprintf(&b, "              - %s\n", mitigationYAMLQuote(addr.String()+"/32"))
		}
	}
	b.WriteString("        - ipBlock:\n")
	b.WriteString("            cidr: \"::/0\"\n")
	if len(m.ipv6Addrs) > 0 {
		b.WriteString("            except:\n")
		for _, addr := range m.ipv6Addrs {
			fmt.Fprintf(&b, "              - %s\n", mitigationYAMLQuote(addr.String()+"/128"))
		}
	}

	// Build Egress IPv4 except list: mandatory IMDS block (169.254.169.254/32) + hostile IPv4 /32s.
	egressV4Except := make([]string, 0, len(m.ipv4Addrs)+1)
	hasIMDS := false
	for _, addr := range m.ipv4Addrs {
		cidr := addr.String() + "/32"
		if cidr == mitigationK8sIMDSCIDR {
			hasIMDS = true
		}
		egressV4Except = append(egressV4Except, cidr)
	}
	if !hasIMDS {
		egressV4Except = append(egressV4Except, mitigationK8sIMDSCIDR)
	}
	slices.Sort(egressV4Except)

	// Egress: block IMDS + hostile /32 (and hostile IPv6 /128 in separate ipBlock), allow DNS (53) + same-namespace Pods only.
	b.WriteString("  egress:\n")
	b.WriteString("    - to:\n")
	b.WriteString("        - ipBlock:\n")
	b.WriteString("            cidr: \"0.0.0.0/0\"\n")
	b.WriteString("            except:\n")
	for _, cidr := range egressV4Except {
		fmt.Fprintf(&b, "              - %s\n", mitigationYAMLQuote(cidr))
	}
	b.WriteString("        - ipBlock:\n")
	b.WriteString("            cidr: \"::/0\"\n")
	if len(m.ipv6Addrs) > 0 {
		b.WriteString("            except:\n")
		for _, addr := range m.ipv6Addrs {
			fmt.Fprintf(&b, "              - %s\n", mitigationYAMLQuote(addr.String()+"/128"))
		}
	}
	b.WriteString("      ports:\n")
	b.WriteString("        - protocol: UDP\n")
	b.WriteString("          port: 53\n")
	b.WriteString("        - protocol: TCP\n")
	b.WriteString("          port: 53\n")
	b.WriteString("    - to:\n")
	b.WriteString("        - podSelector: {}\n")

	body := []byte(b.String())
	return MitigationResult{
		Format:      MitigationFormatK8sNetPol,
		ContentType: mitigationContentTypeYAML,
		Filename:    mitigationFilenameK8sNetPol,
		RuleCount:   len(m.allAddrs) + 1, // hostile IPs + mandatory IMDS egress containment
		BlockedIPs:  len(m.allAddrs),
		RouteCount:  len(m.routes),
		TokenCount:  len(m.tokenIDs),
		Body:        body,
	}
}

func compileLiveMitigationModSec(m liveMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1024 + (len(m.allAddrs)+len(m.routes)+len(m.tokenIDs))*180)

	b.WriteString("# Ouroboros v7.3.0 Zero-Refactor Virtual Patch & Active Containment (modsec / OWASP CRS)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s ips=%d routes=%d tokens=%d\n\n", m.source, m.runID, len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	ruleID := ModSecRuleIDBase

	// 1. Confirmed hostile source IPs (@ipMatch).
	if len(m.allAddrs) > 0 {
		b.WriteString("# 1. Confirmed hostile source IPs (L3/L4 containment)\n")
		for _, addr := range m.allAddrs {
			cidr := modsecEscape(formatMitigationHostCIDR(addr))
			fmt.Fprintf(&b, "SecRule REMOTE_ADDR \"@ipMatch %s\" \"id:%d,phase:1,deny,status:403,log,t:none,msg:'Ouroboros Active Containment: Blocked Hostile IP',tag:'ouroboros',tag:'containment',severity:'CRITICAL'\"\n",
				cidr, ruleID)
			ruleID++
		}
		b.WriteString("\n")
	}

	// 2. High-risk probed routes (@beginsWith).
	if len(m.routes) > 0 {
		b.WriteString("# 2. Zero-refactor virtual patches for high-risk probed routes\n")
		for _, r := range m.routes {
			safePath := modsecEscape(r.Path)
			msg := modsecEscape("Ouroboros Virtual Patch: " + formatMitigationRouteComment(r))
			sev := modsecSeverity(r.Severity)
			fmt.Fprintf(&b, "SecRule REQUEST_URI \"@beginsWith %s\" \"id:%d,phase:1,deny,status:403,log,t:none,t:normalizePath,msg:'%s',tag:'ouroboros',tag:'virtual_patch',severity:'%s'\"\n",
				safePath, ruleID, msg, sev)
			ruleID++
		}
		b.WriteString("\n")
	}

	// 3. Stolen / redeemed HoneyToken signatures (@contains).
	if len(m.tokenIDs) > 0 || m.tokenPrefix != "" {
		b.WriteString("# 3. Redeemed HoneyToken active containment\n")
		for _, tok := range m.tokenIDs {
			safeTok := modsecEscape(tok)
			fmt.Fprintf(&b, "SecRule REQUEST_HEADERS:Authorization|REQUEST_HEADERS:X-API-Key|REQUEST_HEADERS:X-Auth-Token|ARGS:token|ARGS:api_key \"@contains %s\" \"id:%d,phase:1,deny,status:403,log,t:none,msg:'Ouroboros HoneyToken Containment: Redeemed Token Match',tag:'ouroboros',tag:'honeytoken',severity:'CRITICAL'\"\n",
				safeTok, ruleID)
			ruleID++
		}
		if m.tokenPrefix != "" {
			safePrefix := modsecEscape(m.tokenPrefix + "_")
			fmt.Fprintf(&b, "SecRule REQUEST_HEADERS:Authorization|REQUEST_HEADERS:X-API-Key|REQUEST_HEADERS:X-Auth-Token|ARGS:token|ARGS:api_key \"@contains %s\" \"id:%d,phase:1,deny,status:403,log,t:none,msg:'Ouroboros HoneyToken Containment: Prefix Match',tag:'ouroboros',tag:'honeytoken',severity:'CRITICAL'\"\n",
				safePrefix, ruleID)
			ruleID++
		}
	}

	emittedRules := ruleID - ModSecRuleIDBase
	if emittedRules == 0 {
		b.WriteString("# No active indicators or unpatched routes to enforce.\n")
	}

	body := []byte(b.String())
	return MitigationResult{
		Format:      MitigationFormatModSec,
		ContentType: mitigationContentTypeText,
		Filename:    mitigationFilenameModSec,
		RuleCount:   emittedRules,
		BlockedIPs:  len(m.allAddrs),
		RouteCount:  len(m.routes),
		TokenCount:  len(m.tokenIDs),
		Body:        body,
	}
}

// handleMitigations serves GET|HEAD /control/mitigations?format=nginx|envoy|k8s-netpol|modsec
// with a strict 6-stage security pipeline:
//  1. Method check: GET and HEAD only (else 405 + Allow: GET, HEAD)
//  2. Request hygiene: reject ForceQuery, IsAbs, RawPath, non-zero body/TE (400)
//  3. Pre-Auth: c.authorize(w, r) strictly before rate limit, query parse, or ETag (401/403)
//  4. Dedicated zero-goroutine rate limiter: 60 req / 10s default (429 + Retry-After: 1)
//  5. Strict byte-level query validation: required single format parameter (400)
//  6. Live snapshot + verdicts extraction, isomorphic compilation, weak ETag / 304,
//     response headers, and GET-200-only body write + mitigationExports counter increment.
func (c *Console) handleMitigations(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	// 1. Method gate (GET | HEAD only).
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 2. Request hygiene checks.
	if r.URL.ForceQuery || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 3. Pre-Auth: strictly precede rate limit, query parsing, and ETag exposure.
	if !c.authorize(w, r) {
		return
	}

	// 4. Dedicated zero-goroutine fixed-window rate limiter.
	if !c.mitigationLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		}
		return
	}

	// 5. Strict byte-level query validation (?format=nginx|envoy|k8s-netpol|modsec).
	format, err := parseMitigationQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 6. Live extraction, compilation, weak ETag / 304, and GET-200-only counter bump.
	snap := c.store.Snapshot()
	verdicts, _ := c.store.ActiveVerdicts()
	tokenPrefix := ""
	if c.store.World() != nil {
		tokenPrefix = c.store.World().TokenPrefix()
	}

	res, err := BuildLiveMitigation(snap, verdicts, tokenPrefix, format)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Extract unquoted tag core from W/"<tag>" for validator comparison.
	tagCore := strings.TrimSuffix(strings.TrimPrefix(res.ETag, `W/"`), `"`)
	h.Set("ETag", res.ETag)
	h.Set("X-Ouroboros-Mitigation-Format", res.Format)
	h.Set("X-Ouroboros-Mitigation-Rules", strconv.Itoa(res.RuleCount))

	if validator(r.Header) == tagCore {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	h.Set("Content-Type", res.ContentType)
	h.Set("Content-Disposition", `attachment; filename="`+res.Filename+`"`)
	h.Set("Content-Length", strconv.Itoa(len(res.Body)))

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(res.Body)
	c.mitigationExports.Add(1)
}

func mitigationTierRank(tier string) int {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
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

func isEnforceableMitigationTier(tier, action string) bool {
	switch strings.ToUpper(strings.TrimSpace(tier)) {
	case "L3", "L4":
		return true
	case "L0", "L1", "L2", "NONE":
		return false
	}
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "contain", "block", "deny", "drop", "shadow_divert", "divert":
		return true
	default:
		return false
	}
}

func mitigationSeverityRank(sev string) int {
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

func preferMitigationRoute(candidate, existing MitigationRoute) bool {
	if cr, er := mitigationSeverityRank(candidate.Severity), mitigationSeverityRank(existing.Severity); cr != er {
		return cr > er
	}
	if candidate.FindingID != existing.FindingID {
		if existing.FindingID == "" {
			return true
		}
		if candidate.FindingID == "" {
			return false
		}
		return candidate.FindingID < existing.FindingID
	}
	return candidate.ActionClass < existing.ActionClass
}

func normalizeMitigationIP(raw string) (netip.Addr, bool) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return netip.Addr{}, false
		}
	}
	s := strings.TrimSpace(raw)
	if s == "" || s != raw {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	return addr, true
}

func formatMitigationHostCIDR(addr netip.Addr) string {
	if addr.Is4() {
		return addr.String() + "/32"
	}
	return addr.String() + "/128"
}

// isValidMitigationPath enforces strict whitelist: starts with '/', 1..128 bytes,
// only [A-Za-z0-9/._~:-], and no "..".
func isValidMitigationPath(p string) bool {
	if len(p) < 1 || len(p) > 128 || p[0] != '/' {
		return false
	}
	if strings.Contains(p, "..") {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '/' || c == '.' || c == '_' || c == '~' || c == ':' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// isValidMitigationToken enforces strict [A-Za-z0-9_-]{2,64} whitelist.
func isValidMitigationToken(s string) bool {
	if len(s) < 2 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// sanitizeMitigationComment strips control runes (including CR, LF, NUL, Unicode line
// separators) and delimiter/meta characters (; { } " ' \ $ #) from comment text.
func sanitizeMitigationComment(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		switch r {
		case ';', '{', '}', '"', '\'', '\\', '$', '#':
			continue
		case ' ', '\t':
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if !unicode.IsPrint(r) {
			continue
		}
		b.WriteRune(r)
		lastSpace = false
		if b.Len() >= 96 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func formatMitigationRouteComment(r MitigationRoute) string {
	parts := make([]string, 0, 4)
	if id := sanitizeMitigationComment(r.FindingID); id != "" {
		parts = append(parts, "["+id+"]")
	}
	if ac := sanitizeMitigationComment(r.ActionClass); ac != "" {
		parts = append(parts, ac)
	}
	if vt := sanitizeMitigationComment(r.VulnType); vt != "" {
		parts = append(parts, vt)
	}
	if sev := sanitizeMitigationComment(r.Severity); sev != "" {
		parts = append(parts, "severity="+sev)
	}
	if len(parts) == 0 {
		return "route_mitigation"
	}
	return strings.Join(parts, " ")
}

// mitigationYAMLQuote encodes s as a strictly escaped YAML 1.2 double-quoted scalar.
func mitigationYAMLQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case 0:
			// Strip NUL completely so emitted YAML never carries NUL bytes.
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else if r == '\u2028' || r == '\u2029' || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// modsecEscape escapes ModSecurity rule action/operand metacharacters (\ " ' , ; |)
// and drops all control runes, Unicode line separators, and invalid UTF-8 bytes.
func modsecEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		switch r {
		case '\\', '"', '\'', ',', ';', '|':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func modsecSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "CRITICAL"
	case "high":
		return "ERROR"
	case "medium":
		return "WARNING"
	case "low":
		return "NOTICE"
	default:
		return "WARNING"
	}
}

package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Canonical mitigation output format identifiers.
	MitigationFormatNginx     = "nginx"
	MitigationFormatEnvoy     = "envoy"
	MitigationFormatK8sNetPol = "k8s-netpol"
	MitigationFormatModSec    = "modsec"

	// Default target values applied when caller omits explicit options.
	DefaultMitigationDecoyUpstream = "127.0.0.1:8080"
	DefaultMitigationNamespace     = "default"

	// ModSecRuleIDBase is the first OWASP CRS custom rule ID emitted by CompileMitigation.
	ModSecRuleIDBase = 9900001

	// Deterministic resource ceilings preventing unbounded rule expansion.
	MaxMitigationIPs      = 256
	MaxMitigationPaths    = 128
	MaxMitigationTokens   = 64
	MaxMitigateInputBytes = 16 << 20

	mitigationContentTypeText = "text/plain; charset=utf-8"
	mitigationContentTypeYAML = "application/yaml; charset=utf-8"

	mitigationFilenameNginx     = "ouroboros-mitigation-nginx.conf"
	mitigationFilenameEnvoy     = "ouroboros-mitigation-envoy.yaml"
	mitigationFilenameK8sNetPol = "ouroboros-mitigation-netpol.yaml"
	mitigationFilenameModSec    = "ouroboros-mitigation-modsec.conf"

	k8sIMDSCIDR = "169.254.169.254/32"
)

var (
	// ErrInvalidMitigationFormat is returned when a caller requests an unsupported target format.
	ErrInvalidMitigationFormat = errors.New("invalid mitigation format")
	// ErrInvalidMitigationInput is returned when mitigation inputs, upstream, namespace, or files fail validation.
	ErrInvalidMitigationInput = errors.New("invalid mitigation input")
)

// MitigationRoute describes a single validated unpatched or high-risk route targeted
// for zero-refactor virtual patching or shadow diversion.
type MitigationRoute struct {
	FindingID   string `json:"finding_id,omitempty"`
	Path        string `json:"path"`
	ActionClass string `json:"action_class,omitempty"`
	VulnType    string `json:"vuln_type,omitempty"`
	Severity    string `json:"severity,omitempty"`
}

// MitigationInput aggregates findings, active containment IPs, and redeemed HoneyTokens
// compiled into target gateway, proxy, firewall, or WAF configuration.
type MitigationInput struct {
	Source        string            `json:"source,omitempty"`
	RunID         string            `json:"run_id,omitempty"`
	GeneratedAt   string            `json:"generated_at,omitempty"`
	DecoyUpstream string            `json:"decoy_upstream,omitempty"`
	Namespace     string            `json:"namespace,omitempty"`
	TokenPrefix   string            `json:"token_prefix,omitempty"`
	BlockedIPs    []string          `json:"blocked_ips,omitempty"`
	Routes        []MitigationRoute `json:"routes,omitempty"`
	TokenIDs      []string          `json:"token_ids,omitempty"`
}

// MitigationOptions configures defaults and clock injection when constructing
// MitigationInput from raw bytes or files.
type MitigationOptions struct {
	DecoyUpstream string
	Namespace     string
	Now           time.Time
}

// MitigationResult holds a deterministically compiled containment artifact.
type MitigationResult struct {
	Format      string `json:"format"`
	ContentType string `json:"content_type"`
	Filename    string `json:"filename"`
	RuleCount   int    `json:"rule_count"`
	BlockedIPs  int    `json:"blocked_ips"`
	RouteCount  int    `json:"route_count"`
	TokenCount  int    `json:"token_count"`
	Body        []byte `json:"-"`
}

// ValidateMitigationFormat validates and canonicalizes a target mitigation format.
func ValidateMitigationFormat(format string) (string, error) {
	if hasControlChar(format) {
		return "", fmt.Errorf("%w: %q (want nginx|envoy|k8s-netpol|modsec)", ErrInvalidMitigationFormat, format)
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case MitigationFormatNginx:
		return MitigationFormatNginx, nil
	case MitigationFormatEnvoy:
		return MitigationFormatEnvoy, nil
	case MitigationFormatK8sNetPol:
		return MitigationFormatK8sNetPol, nil
	case MitigationFormatModSec:
		return MitigationFormatModSec, nil
	default:
		return "", fmt.Errorf("%w: %q (want nginx|envoy|k8s-netpol|modsec)", ErrInvalidMitigationFormat, format)
	}
}

type mitigatePlanEnvelope struct {
	DefensePlan
	TokenPrefix string   `json:"token_prefix,omitempty"`
	BlockedIPs  []string `json:"blocked_ips,omitempty"`
	TokenIDs    []string `json:"token_ids,omitempty"`
}

type mitigatePolicyRuleDTO struct {
	ID          string `json:"id"`
	FindingID   string `json:"finding_id"`
	RoutePath   string `json:"route_path"`
	Path        string `json:"path"`
	ActionClass string `json:"action_class"`
	VulnType    string `json:"vuln_type"`
	Severity    string `json:"severity"`
	Disposition string `json:"disposition"`
}

type mitigatePolicyDocDTO struct {
	SchemaVersion  string                  `json:"schema_version"`
	RunID          string                  `json:"run_id"`
	SourceEngine   string                  `json:"source_engine"`
	Source         string                  `json:"source"`
	GeneratedAt    string                  `json:"generated_at"`
	TokenPrefix    string                  `json:"token_prefix"`
	BlockedIPs     []string                `json:"blocked_ips"`
	TokenIDs       []string                `json:"token_ids"`
	VirtualPatches []mitigatePolicyRuleDTO `json:"virtual_patches"`
	ShadowDiverts  []mitigatePolicyRuleDTO `json:"shadow_diverts"`
	Routes         []MitigationRoute       `json:"routes"`
}

type mitigateIOCItemDTO struct {
	Type            string   `json:"type"`
	Value           string   `json:"value"`
	IP              string   `json:"ip"`
	CorrelatedIPs   []string `json:"correlated_ips"`
	RecommendedTier string   `json:"recommended_tier"`
	Tier            string   `json:"tier"`
	Action          string   `json:"action"`
	TokenID         string   `json:"token_id"`
	HoneyTokenID    string   `json:"honeytoken_id"`
	TokenIDs        []string `json:"token_ids"`
}

type mitigateVerdictsEnvelopeDTO struct {
	SchemaVersion  string               `json:"schema_version"`
	TokenPrefix    string               `json:"token_prefix"`
	Items          []mitigateIOCItemDTO `json:"items"`
	IOCs           []mitigateIOCItemDTO `json:"iocs"`
	Verdicts       []mitigateIOCItemDTO `json:"verdicts"`
	ActiveVerdicts []mitigateIOCItemDTO `json:"active_verdicts"`
	BlockedIPs     []string             `json:"blocked_ips"`
	IPs            []string             `json:"ips"`
	TokenIDs       []string             `json:"token_ids"`
	Tokens         []string             `json:"tokens"`
	// Single-record fields for single verdict/IOC JSON objects.
	Type            string   `json:"type"`
	Value           string   `json:"value"`
	IP              string   `json:"ip"`
	CorrelatedIPs   []string `json:"correlated_ips"`
	RecommendedTier string   `json:"recommended_tier"`
	Tier            string   `json:"tier"`
	Action          string   `json:"action"`
	TokenID         string   `json:"token_id"`
	HoneyTokenID    string   `json:"honeytoken_id"`
}

// BuildMitigationInputFromBytes constructs a normalized MitigationInput from
// a DefensePlan JSON, a Policy JSON (virtual_patches/shadow_diverts), or a raw
// pentest assessment report (auto-parsed and filtered via TruthGate), merged with
// optional Ouroboros IOC (ouroboros-ioc-v1) or generic verdicts JSON.
func BuildMitigationInputFromBytes(inBytes, verdictsBytes []byte, opts MitigationOptions) (MitigationInput, error) {
	upstream, _, _, _, err := parseDecoyUpstream(opts.DecoyUpstream)
	if err != nil {
		return MitigationInput{}, err
	}
	namespace, err := validateNamespace(opts.Namespace)
	if err != nil {
		return MitigationInput{}, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	if int64(len(inBytes)) > MaxMitigateInputBytes {
		return MitigationInput{}, fmt.Errorf("%w: input exceeds %d byte limit", ErrInvalidMitigationInput, MaxMitigateInputBytes)
	}
	if int64(len(verdictsBytes)) > MaxMitigateInputBytes {
		return MitigationInput{}, fmt.Errorf("%w: verdicts input exceeds %d byte limit", ErrInvalidMitigationInput, MaxMitigateInputBytes)
	}
	trimmedIn := bytes.TrimSpace(inBytes)
	if len(trimmedIn) == 0 {
		return MitigationInput{}, fmt.Errorf("%w: input payload is empty", ErrInvalidMitigationInput)
	}
	if !utf8.Valid(trimmedIn) {
		return MitigationInput{}, fmt.Errorf("%w: input is not valid UTF-8", ErrInvalidMitigationInput)
	}
	if !json.Valid(trimmedIn) {
		return MitigationInput{}, fmt.Errorf("%w: input is not valid JSON", ErrInvalidMitigationInput)
	}

	out := MitigationInput{
		DecoyUpstream: upstream,
		Namespace:     namespace,
	}

	switch trimmedIn[0] {
	case '[':
		if err := ingestPentestIntoMitigation(trimmedIn, &out); err != nil {
			return MitigationInput{}, err
		}
	case '{':
		var top map[string]json.RawMessage
		if err := json.Unmarshal(trimmedIn, &top); err != nil {
			return MitigationInput{}, fmt.Errorf("%w: decode input object: %v", ErrInvalidMitigationInput, err)
		}
		hasPolicyKeys := hasNonNullKey(top, "virtual_patches") || hasNonNullKey(top, "shadow_diverts")
		hasPlanKeys := hasNonNullKey(top, "uafg") || isDefensePlanSchema(top["schema_version"])
		hasDirectMitigKeys := hasNonNullKey(top, "routes") || hasNonNullKey(top, "blocked_ips") || hasNonNullKey(top, "token_ids")

		switch {
		case hasPlanKeys:
			if err := ingestDefensePlanIntoMitigation(trimmedIn, &out); err != nil {
				return MitigationInput{}, err
			}
			if hasPolicyKeys {
				if err := ingestPolicyIntoMitigation(trimmedIn, &out); err != nil {
					return MitigationInput{}, err
				}
			}
		case hasPolicyKeys || (hasDirectMitigKeys && !hasNonNullKey(top, "findings") && !hasNonNullKey(top, "vulnerabilities") && !hasNonNullKey(top, "issues") && !hasNonNullKey(top, "schema")):
			if err := ingestPolicyIntoMitigation(trimmedIn, &out); err != nil {
				return MitigationInput{}, err
			}
		default:
			if err := ingestPentestIntoMitigation(trimmedIn, &out); err != nil {
				return MitigationInput{}, err
			}
		}
	default:
		return MitigationInput{}, fmt.Errorf("%w: input must be a JSON object or array", ErrInvalidMitigationInput)
	}

	trimmedVerdicts := bytes.TrimSpace(verdictsBytes)
	if len(trimmedVerdicts) > 0 {
		if !utf8.Valid(trimmedVerdicts) {
			return MitigationInput{}, fmt.Errorf("%w: verdicts input is not valid UTF-8", ErrInvalidMitigationInput)
		}
		if !json.Valid(trimmedVerdicts) {
			return MitigationInput{}, fmt.Errorf("%w: verdicts input is not valid JSON", ErrInvalidMitigationInput)
		}
		if err := ingestVerdictsIntoMitigation(trimmedVerdicts, &out); err != nil {
			return MitigationInput{}, err
		}
	}

	if strings.TrimSpace(out.GeneratedAt) == "" {
		out.GeneratedAt = now.Format(time.RFC3339)
	}
	if strings.TrimSpace(out.Source) == "" {
		out.Source = "ouroboros-bridge"
	}
	if strings.TrimSpace(out.RunID) == "" {
		out.RunID = "mitigation"
	}

	out = normalizeMitigationInputFields(out)
	return out, nil
}

// LoadMitigationInputFiles safely reads inPath (regular file or directory containing
// defense-plan.json) and optional verdictsPath while rejecting symlinks and enforcing
// the 16 MiB input cap, then constructs a normalized MitigationInput.
func LoadMitigationInputFiles(inPath, verdictsPath string, opts MitigationOptions) (MitigationInput, error) {
	inBytes, err := readMitigationInputFile(inPath)
	if err != nil {
		return MitigationInput{}, fmt.Errorf("%w: load input %q: %v", ErrInvalidMitigationInput, inPath, err)
	}

	var verdictsBytes []byte
	if trimmedVerdicts := strings.TrimSpace(verdictsPath); trimmedVerdicts != "" {
		verdictsBytes, err = readNoSymlinkFileBounded(trimmedVerdicts, MaxMitigateInputBytes)
		if err != nil {
			return MitigationInput{}, fmt.Errorf("%w: load verdicts %q: %v", ErrInvalidMitigationInput, trimmedVerdicts, err)
		}
	}

	return BuildMitigationInputFromBytes(inBytes, verdictsBytes, opts)
}

func readMitigationInputFile(inPath string) ([]byte, error) {
	trimmed := strings.TrimSpace(inPath)
	if trimmed == "" {
		return nil, errors.New("input path is required")
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q must not be a symlink", trimmed)
	}

	resolved := trimmed
	switch {
	case info.IsDir():
		dirFile, err := os.Open(trimmed)
		if err != nil {
			return nil, err
		}
		openedDir, statErr := dirFile.Stat()
		_ = dirFile.Close()
		if statErr != nil {
			return nil, statErr
		}
		if !os.SameFile(info, openedDir) || !openedDir.IsDir() {
			return nil, fmt.Errorf("%q changed while opening", trimmed)
		}
		resolved = filepath.Join(trimmed, "defense-plan.json")
	case info.Mode().IsRegular():
		// Regular input file.
	default:
		return nil, fmt.Errorf("%q must be a regular file or directory", trimmed)
	}

	return readNoSymlinkFileBounded(resolved, MaxMitigateInputBytes)
}

// WriteMitigationFile atomically writes compiled mitigation bytes to outPath (mode 0644)
// while rejecting symlinks, directories, and non-regular target files.
func WriteMitigationFile(outPath string, data []byte) error {
	dest := strings.TrimSpace(outPath)
	if dest == "" {
		return errors.New("output path is required")
	}
	if err := checkMitigationWritableTarget(dest); err != nil {
		return err
	}

	dir := filepath.Dir(dest)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".ouroboros-mitigate-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := checkMitigationWritableTarget(dest); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func checkMitigationWritableTarget(dest string) error {
	info, err := os.Lstat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write to symlink %q", dest)
	}
	if info.IsDir() {
		return fmt.Errorf("refusing to overwrite directory %q", dest)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %q", dest)
	}
	return nil
}

// CompileMitigation deterministically compiles a MitigationInput into one of the four
// supported target formats (nginx, envoy, k8s-netpol, modsec) without performing any I/O.
func CompileMitigation(input MitigationInput, format string) (MitigationResult, error) {
	canonFormat, err := ValidateMitigationFormat(format)
	if err != nil {
		return MitigationResult{}, err
	}
	upstream, upstreamHost, upstreamPort, upstreamIsIP, err := parseDecoyUpstream(input.DecoyUpstream)
	if err != nil {
		return MitigationResult{}, err
	}
	namespace, err := validateNamespace(input.Namespace)
	if err != nil {
		return MitigationResult{}, err
	}

	norm := normalizeMitigationInputFields(input)
	norm.DecoyUpstream = upstream
	norm.Namespace = namespace

	var (
		ipv4Addrs []netip.Addr
		ipv6Addrs []netip.Addr
		allAddrs  []netip.Addr
	)
	for _, rawIP := range norm.BlockedIPs {
		addr, _, ok := normalizeMitigationIP(rawIP)
		if !ok {
			continue
		}
		allAddrs = append(allAddrs, addr)
		if addr.Is4() {
			ipv4Addrs = append(ipv4Addrs, addr)
		} else {
			ipv6Addrs = append(ipv6Addrs, addr)
		}
	}

	meta := compiledMitigationMeta{
		source:       firstNonEmpty(sanitizeMitigationComment(norm.Source), "ouroboros-bridge"),
		runID:        firstNonEmpty(sanitizeMitigationComment(norm.RunID), "mitigation"),
		generatedAt:  sanitizeMitigationComment(norm.GeneratedAt),
		upstream:     upstream,
		upstreamHost: upstreamHost,
		upstreamPort: upstreamPort,
		upstreamIsIP: upstreamIsIP,
		namespace:    namespace,
		tokenPrefix:  norm.TokenPrefix,
		allAddrs:     allAddrs,
		ipv4Addrs:    ipv4Addrs,
		ipv6Addrs:    ipv6Addrs,
		routes:       norm.Routes,
		tokenIDs:     norm.TokenIDs,
	}

	switch canonFormat {
	case MitigationFormatNginx:
		return compileMitigationNginx(meta), nil
	case MitigationFormatEnvoy:
		return compileMitigationEnvoy(meta), nil
	case MitigationFormatK8sNetPol:
		return compileMitigationK8sNetPol(meta), nil
	case MitigationFormatModSec:
		return compileMitigationModSec(meta), nil
	default:
		return MitigationResult{}, fmt.Errorf("%w: %q", ErrInvalidMitigationFormat, format)
	}
}

type compiledMitigationMeta struct {
	source       string
	runID        string
	generatedAt  string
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

func compileMitigationNginx(m compiledMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1024 + len(m.allAddrs)*32 + len(m.routes)*256 + len(m.tokenIDs)*40)

	b.WriteString("# Ouroboros v8.0.0 Zero-Refactor Virtual Patch & Active Containment (nginx)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s", m.source, m.runID)
	if m.generatedAt != "" {
		fmt.Fprintf(&b, " generated_at=%s", m.generatedAt)
	}
	fmt.Fprintf(&b, " ips=%d routes=%d tokens=%d\n\n", len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	// 1. Geo block for confirmed L3/L4 blocked IPs (/32 and /128).
	b.WriteString("geo $remote_addr $ouroboros_blocked_ip {\n")
	b.WriteString("    default 0;\n")
	for _, addr := range m.allAddrs {
		fmt.Fprintf(&b, "    %s 1;\n", formatHostCIDR(addr))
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
		fmt.Fprintf(&b, "    # %s\n", formatRouteComment(r))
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

func compileMitigationEnvoy(m compiledMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1536 + len(m.allAddrs)*96 + len(m.routes)*160 + len(m.tokenIDs)*96)

	b.WriteString("# Ouroboros v8.0.0 Zero-Refactor Virtual Patch & Active Containment (envoy)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s", m.source, m.runID)
	if m.generatedAt != "" {
		fmt.Fprintf(&b, " generated_at=%s", m.generatedAt)
	}
	fmt.Fprintf(&b, " ips=%d routes=%d tokens=%d\n", len(m.allAddrs), len(m.routes), len(m.tokenIDs))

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
		fmt.Fprintf(&b, "                        # %s\n", formatRouteComment(r))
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

func compileMitigationK8sNetPol(m compiledMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1024 + len(m.allAddrs)*48)

	b.WriteString("# Ouroboros v8.0.0 Zero-Refactor Active Containment (k8s-netpol)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s", m.source, m.runID)
	if m.generatedAt != "" {
		fmt.Fprintf(&b, " generated_at=%s", m.generatedAt)
	}
	fmt.Fprintf(&b, " ips=%d routes=%d tokens=%d\n", len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	b.WriteString("apiVersion: networking.k8s.io/v1\n")
	b.WriteString("kind: NetworkPolicy\n")
	b.WriteString("metadata:\n")
	b.WriteString("  name: \"ouroboros-active-containment\"\n")
	fmt.Fprintf(&b, "  namespace: %s\n", mitigationYAMLQuote(m.namespace))
	b.WriteString("  labels:\n")
	b.WriteString("    app.kubernetes.io/managed-by: \"ouroboros-bridge\"\n")
	b.WriteString("  annotations:\n")
	fmt.Fprintf(&b, "    ouroboros.dev/source: %s\n", mitigationYAMLQuote(m.source))
	fmt.Fprintf(&b, "    ouroboros.dev/run-id: %s\n", mitigationYAMLQuote(m.runID))
	if m.generatedAt != "" {
		fmt.Fprintf(&b, "    ouroboros.dev/generated-at: %s\n", mitigationYAMLQuote(m.generatedAt))
	}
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
		if cidr == k8sIMDSCIDR {
			hasIMDS = true
		}
		egressV4Except = append(egressV4Except, cidr)
	}
	if !hasIMDS {
		egressV4Except = append(egressV4Except, k8sIMDSCIDR)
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

func compileMitigationModSec(m compiledMitigationMeta) MitigationResult {
	var b strings.Builder
	b.Grow(1024 + (len(m.allAddrs)+len(m.routes)+len(m.tokenIDs))*180)

	b.WriteString("# Ouroboros v8.0.0 Zero-Refactor Virtual Patch & Active Containment (modsec / OWASP CRS)\n")
	fmt.Fprintf(&b, "# source=%s run_id=%s", m.source, m.runID)
	if m.generatedAt != "" {
		fmt.Fprintf(&b, " generated_at=%s", m.generatedAt)
	}
	fmt.Fprintf(&b, " ips=%d routes=%d tokens=%d\n\n", len(m.allAddrs), len(m.routes), len(m.tokenIDs))

	ruleID := ModSecRuleIDBase

	// 1. Confirmed hostile source IPs (@ipMatch).
	if len(m.allAddrs) > 0 {
		b.WriteString("# 1. Confirmed hostile source IPs (L3/L4 containment)\n")
		for _, addr := range m.allAddrs {
			cidr := modsecEscape(formatHostCIDR(addr))
			fmt.Fprintf(&b, "SecRule REMOTE_ADDR \"@ipMatch %s\" \"id:%d,phase:1,deny,status:403,log,t:none,msg:'Ouroboros Active Containment: Blocked Hostile IP',tag:'ouroboros',tag:'containment',severity:'CRITICAL'\"\n",
				cidr, ruleID)
			ruleID++
		}
		b.WriteString("\n")
	}

	// 2. Unpatched high-risk routes (@beginsWith).
	if len(m.routes) > 0 {
		b.WriteString("# 2. Zero-refactor virtual patches for unpatched high-risk routes\n")
		for _, r := range m.routes {
			safePath := modsecEscape(r.Path)
			msg := modsecEscape("Ouroboros Virtual Patch: " + formatRouteComment(r))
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

func ingestDefensePlanIntoMitigation(data []byte, out *MitigationInput) error {
	var env mitigatePlanEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return fmt.Errorf("%w: parse defense plan: %v", ErrInvalidMitigationInput, err)
	}
	if out.Source == "" {
		out.Source = firstNonEmpty(strings.TrimSpace(env.SourceEngine), strings.TrimSpace(env.UAFG.SourceEngine), "defense_plan")
	}
	if out.RunID == "" {
		out.RunID = firstNonEmpty(strings.TrimSpace(env.RunID), strings.TrimSpace(env.UAFG.RunID))
	}
	if out.GeneratedAt == "" {
		out.GeneratedAt = firstNonEmpty(strings.TrimSpace(env.GeneratedAt), strings.TrimSpace(env.UAFG.GeneratedAt))
	}
	if out.TokenPrefix == "" && isValidMitigationToken(env.TokenPrefix) {
		out.TokenPrefix = env.TokenPrefix
	}
	out.BlockedIPs = append(out.BlockedIPs, env.BlockedIPs...)
	out.TokenIDs = append(out.TokenIDs, env.TokenIDs...)

	skipIDs := make(map[string]bool, len(env.UAFG.Quarantined)+len(env.UAFG.Retired))
	for _, q := range env.UAFG.Quarantined {
		if id := strings.TrimSpace(q.ID); id != "" {
			skipIDs[id] = true
		}
	}
	for _, r := range env.UAFG.Retired {
		if id := strings.TrimSpace(r.FindingID); id != "" {
			skipIDs[id] = true
		}
	}

	addedFromFindings := 0
	for _, f := range env.UAFG.Findings {
		if isExcludedDisposition(f.Disposition) {
			continue
		}
		id := strings.TrimSpace(f.ID)
		if id != "" && skipIDs[id] {
			continue
		}
		if !isValidMitigationPath(f.RoutePath) {
			continue
		}
		out.Routes = append(out.Routes, MitigationRoute{
			FindingID:   id,
			Path:        f.RoutePath,
			ActionClass: strings.TrimSpace(f.ActionClass),
			VulnType:    strings.TrimSpace(f.VulnType),
			Severity:    NormalizeSeverity(f.Severity),
		})
		addedFromFindings++
	}

	if addedFromFindings == 0 && len(env.UAFG.Mitigations) > 0 {
		for _, m := range env.UAFG.Mitigations {
			id := strings.TrimSpace(m.FindingID)
			if id != "" && skipIDs[id] {
				continue
			}
			if !isValidMitigationPath(m.RoutePath) {
				continue
			}
			out.Routes = append(out.Routes, MitigationRoute{
				FindingID:   id,
				Path:        m.RoutePath,
				ActionClass: strings.TrimSpace(m.ActionClass),
				Severity:    priorityToSeverity(m.Priority),
			})
		}
	}
	return nil
}

func ingestPolicyIntoMitigation(data []byte, out *MitigationInput) error {
	var doc mitigatePolicyDocDTO
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("%w: parse policy JSON: %v", ErrInvalidMitigationInput, err)
	}
	if out.Source == "" {
		out.Source = firstNonEmpty(strings.TrimSpace(doc.Source), strings.TrimSpace(doc.SourceEngine), "policy_json")
	}
	if out.RunID == "" {
		out.RunID = strings.TrimSpace(doc.RunID)
	}
	if out.GeneratedAt == "" {
		out.GeneratedAt = strings.TrimSpace(doc.GeneratedAt)
	}
	if out.TokenPrefix == "" && isValidMitigationToken(doc.TokenPrefix) {
		out.TokenPrefix = doc.TokenPrefix
	}
	out.BlockedIPs = append(out.BlockedIPs, doc.BlockedIPs...)
	out.TokenIDs = append(out.TokenIDs, doc.TokenIDs...)

	appendPolicyRules := func(rules []mitigatePolicyRuleDTO, defaultAction string) {
		for _, r := range rules {
			if isExcludedDisposition(r.Disposition) {
				continue
			}
			path := firstNonEmpty(r.RoutePath, r.Path)
			if !isValidMitigationPath(path) {
				continue
			}
			action := firstNonEmpty(strings.TrimSpace(r.ActionClass), defaultAction)
			sev := ""
			if strings.TrimSpace(r.Severity) != "" {
				sev = NormalizeSeverity(r.Severity)
			}
			out.Routes = append(out.Routes, MitigationRoute{
				FindingID:   firstNonEmpty(strings.TrimSpace(r.FindingID), strings.TrimSpace(r.ID)),
				Path:        path,
				ActionClass: action,
				VulnType:    strings.TrimSpace(r.VulnType),
				Severity:    sev,
			})
		}
	}
	appendPolicyRules(doc.VirtualPatches, ActionVirtualPatch)
	appendPolicyRules(doc.ShadowDiverts, ActionShadowDivert)

	for _, r := range doc.Routes {
		if !isValidMitigationPath(r.Path) {
			continue
		}
		out.Routes = append(out.Routes, r)
	}
	return nil
}

func ingestPentestIntoMitigation(data []byte, out *MitigationInput) error {
	raw, err := ParseAuto(data)
	if err != nil {
		return fmt.Errorf("%w: parse pentest report: %v", ErrInvalidMitigationInput, err)
	}
	gate := RunTruthGate(raw)
	if out.Source == "" {
		out.Source = firstNonEmpty(strings.TrimSpace(raw.SourceEngine), "pentest_report")
	}
	if out.RunID == "" {
		out.RunID = strings.TrimSpace(raw.RunID)
	}
	if out.GeneratedAt == "" {
		out.GeneratedAt = strings.TrimSpace(raw.GeneratedAt)
	}
	for _, f := range gate.ActiveFindings() {
		if isExcludedDisposition(f.Disposition) {
			continue
		}
		if !isValidMitigationPath(f.RoutePath) {
			continue
		}
		out.Routes = append(out.Routes, MitigationRoute{
			FindingID:   strings.TrimSpace(f.ID),
			Path:        f.RoutePath,
			ActionClass: strings.TrimSpace(f.ActionClass),
			VulnType:    strings.TrimSpace(f.VulnType),
			Severity:    NormalizeSeverity(f.Severity),
		})
	}
	return nil
}

func ingestVerdictsIntoMitigation(data []byte, out *MitigationInput) error {
	switch data[0] {
	case '[':
		var items []mitigateIOCItemDTO
		if err := json.Unmarshal(data, &items); err == nil {
			for _, item := range items {
				ingestSingleVerdictOrIOC(item, out)
			}
			return nil
		}
		var plainIPs []string
		if err := json.Unmarshal(data, &plainIPs); err == nil {
			out.BlockedIPs = append(out.BlockedIPs, plainIPs...)
			return nil
		}
		return fmt.Errorf("%w: parse verdicts JSON array", ErrInvalidMitigationInput)
	case '{':
		var env mitigateVerdictsEnvelopeDTO
		if err := json.Unmarshal(data, &env); err != nil {
			return fmt.Errorf("%w: parse verdicts JSON: %v", ErrInvalidMitigationInput, err)
		}
		if out.TokenPrefix == "" && isValidMitigationToken(env.TokenPrefix) {
			out.TokenPrefix = env.TokenPrefix
		}
		out.BlockedIPs = append(out.BlockedIPs, env.BlockedIPs...)
		out.BlockedIPs = append(out.BlockedIPs, env.IPs...)
		out.TokenIDs = append(out.TokenIDs, env.TokenIDs...)
		out.TokenIDs = append(out.TokenIDs, env.Tokens...)

		for _, item := range env.Items {
			ingestSingleVerdictOrIOC(item, out)
		}
		for _, item := range env.IOCs {
			ingestSingleVerdictOrIOC(item, out)
		}
		for _, item := range env.Verdicts {
			ingestSingleVerdictOrIOC(item, out)
		}
		for _, item := range env.ActiveVerdicts {
			ingestSingleVerdictOrIOC(item, out)
		}
		// Handle single verdict or IOC object at top level.
		if env.IP != "" || env.Value != "" || env.TokenID != "" || env.HoneyTokenID != "" || len(env.CorrelatedIPs) > 0 {
			ingestSingleVerdictOrIOC(mitigateIOCItemDTO{
				Type:            env.Type,
				Value:           env.Value,
				IP:              env.IP,
				CorrelatedIPs:   env.CorrelatedIPs,
				RecommendedTier: env.RecommendedTier,
				Tier:            env.Tier,
				Action:          env.Action,
				TokenID:         env.TokenID,
				HoneyTokenID:    env.HoneyTokenID,
			}, out)
		}
		return nil
	default:
		return fmt.Errorf("%w: verdicts input must be a JSON object or array", ErrInvalidMitigationInput)
	}
}

func ingestSingleVerdictOrIOC(item mitigateIOCItemDTO, out *MitigationInput) {
	tier := firstNonEmpty(strings.TrimSpace(item.RecommendedTier), strings.TrimSpace(item.Tier))
	action := strings.TrimSpace(item.Action)
	typ := strings.ToLower(strings.TrimSpace(item.Type))

	// Explicit HoneyToken indicators are always high-confidence compromised canaries.
	switch typ {
	case "honeytoken_id", "honeytoken", "token_id", "token":
		if item.Value != "" {
			out.TokenIDs = append(out.TokenIDs, item.Value)
		}
	case "ipv4", "ipv6", "ip":
		if isEnforceableVerdictTier(tier, action) && item.Value != "" {
			out.BlockedIPs = append(out.BlockedIPs, item.Value)
		}
	}

	if item.TokenID != "" {
		out.TokenIDs = append(out.TokenIDs, item.TokenID)
	}
	if item.HoneyTokenID != "" {
		out.TokenIDs = append(out.TokenIDs, item.HoneyTokenID)
	}
	out.TokenIDs = append(out.TokenIDs, item.TokenIDs...)

	if item.IP != "" && isEnforceableVerdictTier(tier, action) {
		out.BlockedIPs = append(out.BlockedIPs, item.IP)
		out.BlockedIPs = append(out.BlockedIPs, item.CorrelatedIPs...)
	} else if item.IP == "" && len(item.CorrelatedIPs) > 0 && isEnforceableVerdictTier(tier, action) {
		out.BlockedIPs = append(out.BlockedIPs, item.CorrelatedIPs...)
	}
}

func isEnforceableVerdictTier(tier, action string) bool {
	t := strings.ToUpper(strings.TrimSpace(tier))
	a := strings.ToLower(strings.TrimSpace(action))
	switch t {
	case "L3", "L4":
		return true
	case "L0", "L1", "L2", "NONE":
		return false
	}
	switch a {
	case "contain", "block", "deny", "drop", "shadow_divert", "divert":
		return true
	case "observe", "tarpit", "allow", "pass", "none":
		return false
	}
	return t == "" && a == ""
}

func isExcludedDisposition(disposition string) bool {
	d := strings.ToLower(strings.TrimSpace(disposition))
	return d == DispositionQuarantined || d == DispositionRetired
}

func hasNonNullKey(m map[string]json.RawMessage, key string) bool {
	raw, ok := m[key]
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func isDefensePlanSchema(raw json.RawMessage) bool {
	var schema string
	if err := json.Unmarshal(raw, &schema); err != nil {
		return false
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(schema)), "defense-plan")
}

func priorityToSeverity(prio string) string {
	switch strings.ToUpper(strings.TrimSpace(prio)) {
	case "P0_IMMEDIATE":
		return "high"
	case "P1_SHORT_TERM":
		return "medium"
	case "P2_LONG_TERM":
		return "low"
	default:
		return "medium"
	}
}

func normalizeMitigationInputFields(in MitigationInput) MitigationInput {
	out := MitigationInput{
		Source:        sanitizeMitigationComment(in.Source),
		RunID:         sanitizeMitigationComment(in.RunID),
		GeneratedAt:   sanitizeMitigationComment(in.GeneratedAt),
		DecoyUpstream: in.DecoyUpstream,
		Namespace:     in.Namespace,
	}

	if isValidMitigationToken(in.TokenPrefix) {
		out.TokenPrefix = in.TokenPrefix
	}

	// Normalize, deduplicate, deterministically sort, and cap IPs.
	addrSeen := make(map[netip.Addr]bool, len(in.BlockedIPs))
	addrs := make([]netip.Addr, 0, len(in.BlockedIPs))
	for _, rawIP := range in.BlockedIPs {
		addr, _, ok := normalizeMitigationIP(rawIP)
		if !ok || addrSeen[addr] {
			continue
		}
		addrSeen[addr] = true
		addrs = append(addrs, addr)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int {
		return a.Compare(b)
	})
	if len(addrs) > MaxMitigationIPs {
		addrs = addrs[:MaxMitigationIPs]
	}
	if len(addrs) > 0 {
		out.BlockedIPs = make([]string, len(addrs))
		for i, a := range addrs {
			out.BlockedIPs[i] = a.String()
		}
	}

	// Normalize, deduplicate by Path, deterministically sort, and cap Routes.
	routeByPath := make(map[string]MitigationRoute, len(in.Routes))
	for _, r := range in.Routes {
		if !isValidMitigationPath(r.Path) {
			continue
		}
		clean := MitigationRoute{
			FindingID:   sanitizeMitigationComment(r.FindingID),
			Path:        r.Path,
			ActionClass: sanitizeMitigationComment(r.ActionClass),
			VulnType:    sanitizeMitigationComment(r.VulnType),
		}
		if clean.ActionClass == "" {
			clean.ActionClass = ActionShadowDivert
		}
		if strings.TrimSpace(r.Severity) != "" {
			clean.Severity = NormalizeSeverity(r.Severity)
		} else {
			clean.Severity = "medium"
		}

		existing, exists := routeByPath[clean.Path]
		if !exists || preferMitigationRoute(clean, existing) {
			routeByPath[clean.Path] = clean
		}
	}
	if len(routeByPath) > 0 {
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
		out.Routes = routes
	}

	// Normalize, deduplicate, deterministically sort, and cap TokenIDs.
	tokSeen := make(map[string]bool, len(in.TokenIDs))
	tokens := make([]string, 0, len(in.TokenIDs))
	for _, tok := range in.TokenIDs {
		if !isValidMitigationToken(tok) || tokSeen[tok] {
			continue
		}
		tokSeen[tok] = true
		tokens = append(tokens, tok)
	}
	slices.Sort(tokens)
	if len(tokens) > MaxMitigationTokens {
		tokens = tokens[:MaxMitigationTokens]
	}
	if len(tokens) > 0 {
		out.TokenIDs = tokens
	}

	return out
}

func preferMitigationRoute(candidate, existing MitigationRoute) bool {
	if cr, er := SeverityRank(candidate.Severity), SeverityRank(existing.Severity); cr != er {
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

func normalizeMitigationIP(raw string) (netip.Addr, string, bool) {
	if hasControlChar(raw) {
		return netip.Addr{}, "", false
	}
	s := strings.TrimSpace(raw)
	if s == "" || s != raw {
		return netip.Addr{}, "", false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, "", false
	}
	if addr.Zone() != "" {
		return netip.Addr{}, "", false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() {
		return netip.Addr{}, "", false
	}
	return addr, formatHostCIDR(addr), true
}

func formatHostCIDR(addr netip.Addr) string {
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

// parseDecoyUpstream validates host:port with net.SplitHostPort, port 1..65535,
// and a valid IP (no zone, non-unspecified) or RFC 1123 hostname.
func parseDecoyUpstream(raw string) (canonical, host string, port int, isIP bool, err error) {
	if raw == "" {
		return DefaultMitigationDecoyUpstream, "127.0.0.1", 8080, true, nil
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f {
			return "", "", 0, false, fmt.Errorf("%w: invalid decoy upstream %q", ErrInvalidMitigationInput, raw)
		}
	}
	h, portStr, splitErr := net.SplitHostPort(raw)
	if splitErr != nil || h == "" || portStr == "" {
		return "", "", 0, false, fmt.Errorf("%w: invalid decoy upstream %q", ErrInvalidMitigationInput, raw)
	}
	if len(portStr) > 5 || portStr[0] == '0' {
		return "", "", 0, false, fmt.Errorf("%w: invalid decoy upstream port %q", ErrInvalidMitigationInput, raw)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return "", "", 0, false, fmt.Errorf("%w: invalid decoy upstream port %q", ErrInvalidMitigationInput, raw)
		}
	}
	p, convErr := strconv.Atoi(portStr)
	if convErr != nil || p < 1 || p > 65535 {
		return "", "", 0, false, fmt.Errorf("%w: invalid decoy upstream port %q", ErrInvalidMitigationInput, raw)
	}

	if addr, addrErr := netip.ParseAddr(h); addrErr == nil {
		if addr.Zone() != "" {
			return "", "", 0, false, fmt.Errorf("%w: decoy upstream IP must not contain zone %q", ErrInvalidMitigationInput, raw)
		}
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() {
			return "", "", 0, false, fmt.Errorf("%w: decoy upstream IP must not be unspecified %q", ErrInvalidMitigationInput, raw)
		}
		canonHost := addr.String()
		return net.JoinHostPort(canonHost, strconv.Itoa(p)), canonHost, p, true, nil
	}

	if !isValidRFC1123Domain(h) {
		return "", "", 0, false, fmt.Errorf("%w: invalid decoy upstream host %q", ErrInvalidMitigationInput, raw)
	}
	canonHost := strings.ToLower(h)
	return net.JoinHostPort(canonHost, strconv.Itoa(p)), canonHost, p, false, nil
}

// validateNamespace enforces Kubernetes RFC 1123 DNS label semantics ([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?).
func validateNamespace(raw string) (string, error) {
	if raw == "" {
		return DefaultMitigationNamespace, nil
	}
	if !isValidRFC1123Label(raw) {
		return "", fmt.Errorf("%w: invalid namespace %q (must be RFC 1123 DNS label)", ErrInvalidMitigationInput, raw)
	}
	return raw, nil
}

func isValidRFC1123Label(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(s)-1 {
			if !isAlnum {
				return false
			}
		} else if !isAlnum && c != '-' {
			return false
		}
	}
	return true
}

func isValidRFC1123Domain(host string) bool {
	if len(host) < 1 || len(host) > 253 {
		return false
	}
	if host[0] == '.' || host[len(host)-1] == '.' {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if i == 0 || i == len(label)-1 {
				if !isAlnum {
					return false
				}
			} else if !isAlnum && c != '-' {
				return false
			}
		}
	}
	// Reject purely numeric last label (e.g. malformed IPv4 "999.999.999.999" or "12345").
	last := labels[len(labels)-1]
	hasAlpha := false
	for i := 0; i < len(last); i++ {
		c := last[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
			break
		}
	}
	return hasAlpha
}

func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// sanitizeMitigationComment strips all control runes (including CR, LF, NUL, Unicode line
// separators) and delimiter/meta characters (; { } " ' \ $ #) from comment/metadata text.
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

func formatRouteComment(r MitigationRoute) string {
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
// Control characters, NUL bytes, quotes, backslashes, and Unicode line separators
// are neutralized so dynamic values can never inject YAML keys, newlines, or '---'.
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
	switch NormalizeSeverity(sev) {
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

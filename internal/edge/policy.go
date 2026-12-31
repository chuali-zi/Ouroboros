// Package edge implements Ouroboros v6.0.0 ouroboros-edge: a pure-Go,
// stdlib-only, Fail-Open L1-L4 shadow-diversion and surgical virtual-patching
// reverse proxy backed by defense-plan.json, signed policy bundle distribution,
// multi-decoy consistent-hash pools, adaptive L3/L4 tarpit, per-IP burst
// auto-diversion, and the Ouroboros Console verdict bus (HTTP RPC + SSE).
package edge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/bridge"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	// Version is the semantic version of ouroboros-edge.
	Version = "v6.0.0"

	// MaxPolicyBytes caps a loaded defense-plan.json document at 8 MiB.
	MaxPolicyBytes = 8 << 20

	// MaxExploitPatternBytes caps any single compiled RE2 exploit pattern.
	MaxExploitPatternBytes = 512

	// MaxDecoyPoolSize caps the maximum number of decoy upstream nodes in an edge pool.
	MaxDecoyPoolSize = 16

	// MaxTarpitDuration caps the maximum adaptive shadow-diversion tarpit delay.
	MaxTarpitDuration = 5 * time.Second

	// ModeEnforce actively enforces virtual patches and shadow diversion.
	ModeEnforce = "enforce"

	// ModeAlertOnly observes and counts virtual-patch matches while forwarding all traffic to origin.
	ModeAlertOnly = "alert-only"
)

// Rule is a compiled edge enforcement rule derived from a non-quarantined
// bridge.Finding (either virtual_patch or shadow_divert).
type Rule struct {
	FindingID      string
	ActionClass    string
	Host           string
	RoutePath      string
	Param          string
	Methods        []string
	VulnType       string
	ExploitPattern string
	ExploitRegex   *regexp.Regexp
	ExactHoneypot  bool
}

// Policy holds the compiled, immutable edge proxy ruleset loaded from defense-plan.json.
type Policy struct {
	SchemaVersion      string
	RunID              string
	SourceEngine       string
	GeneratedAt        string
	TokenPrefix        string
	Allowlist          []netip.Prefix
	VirtualPatches     []Rule
	ShadowDiverts      []Rule
	CircuitBreaker     bridge.CircuitBreakerConfig
	QuarantinedSkipped int
}

type planEnvelope struct {
	bridge.DefensePlan
	TokenPrefix string   `json:"token_prefix,omitempty"`
	Allowlist   []string `json:"allowlist,omitempty"`
}

// LoadPolicyBytes validates and compiles raw defense-plan.json bytes into an
// immutable Policy. Quarantined findings are always ignored; invalid UTF-8,
// oversized documents, malformed allowlist CIDRs, or invalid/oversized regex
// patterns fail fast.
func LoadPolicyBytes(raw []byte) (*Policy, error) {
	if len(raw) == 0 {
		return nil, errors.New("edge policy: empty input")
	}
	if len(raw) > MaxPolicyBytes {
		return nil, fmt.Errorf("edge policy: size %d exceeds %d byte limit", len(raw), MaxPolicyBytes)
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("edge policy: input is not valid UTF-8")
	}

	var env planEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("edge policy: decode defense-plan JSON: %w", err)
	}
	schema := strings.TrimSpace(env.SchemaVersion)
	if schema == "" {
		return nil, errors.New("edge policy: missing schema_version")
	}

	allowlist, err := ParseAllowlist(env.Allowlist)
	if err != nil {
		return nil, fmt.Errorf("edge policy: allowlist: %w", err)
	}

	prefix := strings.TrimSpace(env.TokenPrefix)
	if prefix != "" && !validTokenPrefix(prefix) {
		return nil, fmt.Errorf("edge policy: invalid token_prefix %q", prefix)
	}

	pol := &Policy{
		SchemaVersion:  schema,
		RunID:          strings.TrimSpace(env.RunID),
		SourceEngine:   strings.TrimSpace(env.SourceEngine),
		GeneratedAt:    strings.TrimSpace(env.GeneratedAt),
		TokenPrefix:    prefix,
		Allowlist:      allowlist,
		CircuitBreaker: env.CircuitBreaker,
	}

	for i, f := range env.UAFG.Findings {
		if strings.EqualFold(strings.TrimSpace(f.Disposition), bridge.DispositionQuarantined) {
			pol.QuarantinedSkipped++
			continue
		}

		action := strings.ToLower(strings.TrimSpace(f.ActionClass))
		if action != bridge.ActionVirtualPatch && action != bridge.ActionShadowDivert {
			continue
		}

		routePath, ok := normalizeRulePath(f.RoutePath)
		if !ok {
			return nil, fmt.Errorf("edge policy: finding[%d] (%s) has invalid route_path %q", i, f.ID, f.RoutePath)
		}

		if len(f.ExploitPattern) > MaxExploitPatternBytes {
			return nil, fmt.Errorf("edge policy: finding[%d] (%s) exploit_pattern exceeds %d bytes", i, f.ID, MaxExploitPatternBytes)
		}
		var re *regexp.Regexp
		if f.ExploitPattern != "" {
			re, err = regexp.Compile(f.ExploitPattern)
			if err != nil {
				return nil, fmt.Errorf("edge policy: finding[%d] (%s) invalid exploit_pattern: %w", i, f.ID, err)
			}
		}

		if action == bridge.ActionVirtualPatch && routePath == "/" && re == nil {
			return nil, fmt.Errorf("edge policy: finding[%d] (%s) virtual_patch on root path requires exploit_pattern", i, f.ID)
		}

		methods := normalizeMethods(f.Methods)
		host := normalizeHost(f.Host)
		param := strings.TrimSpace(f.Param)
		vulnType := strings.ToLower(strings.TrimSpace(f.VulnType))

		rule := Rule{
			FindingID:      strings.TrimSpace(f.ID),
			ActionClass:    action,
			Host:           host,
			RoutePath:      routePath,
			Param:          param,
			Methods:        methods,
			VulnType:       vulnType,
			ExploitPattern: f.ExploitPattern,
			ExploitRegex:   re,
		}

		if action == bridge.ActionVirtualPatch {
			pol.VirtualPatches = append(pol.VirtualPatches, rule)
		} else {
			if routePath != "/" && (re == nil || (param == "" && isDirectExposureVuln(vulnType, f.CWE))) {
				rule.ExactHoneypot = true
			}
			pol.ShadowDiverts = append(pol.ShadowDiverts, rule)
		}
	}

	return pol, nil
}

// LoadPolicyFile loads a defense-plan.json file or a directory containing
// defense-plan.json. Symlinks are rejected via Lstat/SameFile verification.
// If token_prefix is unset in the defense plan and a sibling scenario.json
// exists within scene.MaxConfigBytes, its token_prefix is extracted automatically.
func LoadPolicyFile(path string) (*Policy, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, errors.New("edge policy: path is empty")
	}

	info, err := os.Lstat(trimmed)
	if err != nil {
		return nil, fmt.Errorf("edge policy: stat %q: %w", trimmed, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("edge policy: %q must not be a symlink", trimmed)
	}

	var planPath, dir string
	switch {
	case info.IsDir():
		dir = trimmed
		planPath = filepath.Join(trimmed, "defense-plan.json")
	case info.Mode().IsRegular():
		planPath = trimmed
		dir = filepath.Dir(trimmed)
	default:
		return nil, fmt.Errorf("edge policy: %q must be a regular file or directory", trimmed)
	}

	raw, err := readRegularFileBounded(planPath, MaxPolicyBytes)
	if err != nil {
		return nil, fmt.Errorf("edge policy: %w", err)
	}

	pol, err := LoadPolicyBytes(raw)
	if err != nil {
		return nil, err
	}

	if pol.TokenPrefix == "" {
		sibling := filepath.Join(dir, "scenario.json")
		if pfx := extractSiblingTokenPrefix(sibling); pfx != "" {
			pol.TokenPrefix = pfx
		}
	}

	return pol, nil
}

func readRegularFileBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%q must not be a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, limit)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > limit {
		return nil, fmt.Errorf("%q changed while opening", path)
	}

	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%q exceeds %d byte limit", path, limit)
	}
	return b, nil
}

func extractSiblingTokenPrefix(path string) string {
	b, err := readRegularFileBounded(path, scene.MaxConfigBytes)
	if err != nil {
		return ""
	}
	return extractScenarioTokenPrefix(b)
}

func extractScenarioTokenPrefix(raw []byte) string {
	if len(raw) == 0 || len(raw) > scene.MaxConfigBytes || !utf8.Valid(raw) {
		return ""
	}
	var partial struct {
		TokenPrefix string `json:"token_prefix"`
	}
	if err := json.Unmarshal(raw, &partial); err != nil {
		return ""
	}
	pfx := strings.TrimSpace(partial.TokenPrefix)
	if validTokenPrefix(pfx) {
		return pfx
	}
	return ""
}

// ParseAllowlist parses CIDR prefixes and bare IPv4/IPv6 addresses into
// normalized, unmapped netip.Prefix entries (bare IPs become /32 or /128).
func ParseAllowlist(entries []string) ([]netip.Prefix, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var pfx netip.Prefix
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || p.Addr().Zone() != "" {
				return nil, fmt.Errorf("invalid CIDR %q", s)
			}
			addr := p.Addr()
			bits := p.Bits()
			if addr.Is4In6() {
				addr = addr.Unmap()
				bits -= 96
				if bits < 0 {
					bits = 0
				}
			}
			pfx = netip.PrefixFrom(addr, bits).Masked()
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("invalid IP %q", s)
			}
			a = a.Unmap()
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		if !slices.Contains(out, pfx) {
			out = append(out, pfx)
		}
	}
	return out, nil
}

// ParseDecoyURLs parses a comma-separated list of http/https decoy upstream URLs,
// trims whitespace, validates scheme and non-empty host, deduplicates by canonical
// URL while preserving order, and enforces MaxDecoyPoolSize (1..16 nodes).
func ParseDecoyURLs(raw string) ([]*url.URL, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("edge policy: decoy URL is required")
	}
	parts := strings.Split(raw, ",")
	out := make([]*url.URL, 0, min(len(parts), MaxDecoyPoolSize))
	seen := make(map[string]struct{}, min(len(parts), MaxDecoyPoolSize))
	for _, part := range parts {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		parsed, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("edge policy: invalid decoy URL %q: %w", s, err)
		}
		norm, canon, err := canonicalizeDecoyURL(parsed)
		if err != nil {
			return nil, fmt.Errorf("edge policy: %w", err)
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		if len(out) >= MaxDecoyPoolSize {
			return nil, fmt.Errorf("edge policy: decoy pool exceeds maximum of %d nodes", MaxDecoyPoolSize)
		}
		seen[canon] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, errors.New("edge policy: decoy URL is required")
	}
	return out, nil
}

func normalizeDecoyURLs(in []*url.URL) ([]*url.URL, error) {
	if len(in) == 0 {
		return nil, errors.New("edge proxy: decoy URL is required")
	}
	out := make([]*url.URL, 0, min(len(in), MaxDecoyPoolSize))
	seen := make(map[string]struct{}, min(len(in), MaxDecoyPoolSize))
	for i, u := range in {
		if u == nil {
			return nil, fmt.Errorf("edge proxy: decoy URL at index %d is nil", i)
		}
		norm, canon, err := canonicalizeDecoyURL(u)
		if err != nil {
			return nil, fmt.Errorf("edge proxy: %w", err)
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		if len(out) >= MaxDecoyPoolSize {
			return nil, fmt.Errorf("edge proxy: decoy pool exceeds maximum of %d nodes", MaxDecoyPoolSize)
		}
		seen[canon] = struct{}{}
		out = append(out, norm)
	}
	if len(out) == 0 {
		return nil, errors.New("edge proxy: decoy URL is required")
	}
	return out, nil
}

func canonicalizeDecoyURL(in *url.URL) (*url.URL, string, error) {
	if in == nil {
		return nil, "", errors.New("nil decoy URL")
	}
	u := *in
	u.Scheme = strings.ToLower(strings.TrimSpace(u.Scheme))
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", fmt.Errorf("invalid decoy URL %q: scheme must be http or https", in.String())
	}
	if u.Opaque != "" {
		return nil, "", fmt.Errorf("invalid decoy URL %q", in.String())
	}
	u.Host = strings.ToLower(strings.TrimSpace(u.Host))
	if u.Host == "" || u.Hostname() == "" {
		return nil, "", fmt.Errorf("invalid decoy URL %q: missing host", in.String())
	}
	if err := validateHostPort(u.Host); err != nil {
		return nil, "", fmt.Errorf("invalid decoy URL %q: %w", in.String(), err)
	}
	if u.Path == "/" && u.RawPath == "" {
		u.Path = ""
	}
	return &u, u.String(), nil
}

func validateHostPort(hostport string) error {
	if strings.HasPrefix(hostport, "[") {
		if strings.HasSuffix(hostport, "]") {
			if len(hostport) <= 2 {
				return errors.New("empty IPv6 host")
			}
			return nil
		}
		host, port, err := net.SplitHostPort(hostport)
		if err != nil || host == "" {
			return errors.New("invalid host:port")
		}
		return validatePortNumber(port)
	}
	if strings.Contains(hostport, ":") {
		host, port, err := net.SplitHostPort(hostport)
		if err != nil || host == "" {
			return errors.New("invalid host:port")
		}
		return validatePortNumber(port)
	}
	return nil
}

func validatePortNumber(port string) error {
	if len(port) == 0 || len(port) > 5 {
		return errors.New("invalid port")
	}
	var n int
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return errors.New("invalid port")
		}
		n = n*10 + int(port[i]-'0')
	}
	if n < 1 || n > 65535 {
		return errors.New("port out of range")
	}
	return nil
}

// IsAllowlisted reports whether ip falls inside any configured allowlist CIDR.
// IPv4-in-IPv6 mapped addresses are normalized before matching.
func (p *Policy) IsAllowlisted(ip string) bool {
	if p == nil || len(p.Allowlist) == 0 {
		return false
	}
	return ipInPrefixes(ip, p.Allowlist)
}

func ipInPrefixes(ip string, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

// MatchesRequest checks host, method, and exact/segment-prefix path alignment
// before evaluating ExploitRegex (or ExactHoneypot for shadow_divert rules).
func (rule Rule) MatchesRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if rule.Host != "" {
		if normalizeHost(r.Host) != rule.Host {
			return false
		}
	}
	if len(rule.Methods) > 0 {
		m := strings.ToUpper(r.Method)
		if !slices.Contains(rule.Methods, m) {
			return false
		}
	}
	if !pathMatchesPrefix(r.URL.Path, rule.RoutePath) {
		return false
	}
	if rule.ActionClass == bridge.ActionShadowDivert {
		if rule.ExactHoneypot {
			return true
		}
		if rule.ExploitRegex != nil {
			return matchExploitRegex(rule.ExploitRegex, rule.Param, r)
		}
		return false
	}
	// ActionVirtualPatch
	if rule.ExploitRegex == nil {
		return rule.RoutePath != "/"
	}
	return matchExploitRegex(rule.ExploitRegex, rule.Param, r)
}

func matchExploitRegex(re *regexp.Regexp, param string, r *http.Request) bool {
	if re == nil || r == nil || r.URL == nil {
		return false
	}
	if param != "" {
		rawQ := r.URL.RawQuery
		if rawQ != "" {
			for _, pair := range strings.Split(rawQ, "&") {
				if pair == "" {
					continue
				}
				k, rawVal, _ := strings.Cut(pair, "=")
				if !paramKeyMatches(k, param) {
					continue
				}
				if re.MatchString(pair) || re.MatchString(rawVal) {
					return true
				}
				if decoded, err := url.QueryUnescape(rawVal); err == nil && decoded != rawVal {
					if re.MatchString(decoded) {
						return true
					}
				}
				if decodedPair, err := url.QueryUnescape(pair); err == nil && decodedPair != pair {
					if re.MatchString(decodedPair) {
						return true
					}
				}
			}
		}
		return false
	}

	reqURI := r.URL.RequestURI()
	if re.MatchString(reqURI) {
		return true
	}
	if r.URL.Path != "" && re.MatchString(r.URL.Path) {
		return true
	}
	if unescapedPath, err := url.PathUnescape(r.URL.Path); err == nil && unescapedPath != r.URL.Path {
		if re.MatchString(unescapedPath) {
			return true
		}
	}
	if r.URL.RawQuery != "" {
		if re.MatchString(r.URL.RawQuery) {
			return true
		}
		if decodedQ, err := url.QueryUnescape(r.URL.RawQuery); err == nil && decodedQ != r.URL.RawQuery {
			if re.MatchString(decodedQ) {
				return true
			}
		}
	}
	return false
}

// paramKeyMatches returns true when a raw query parameter key equals param or
// represents an array-style subscript of param (e.g. rating_filter[] or rating_filter%5B%5D).
func paramKeyMatches(rawKey, param string) bool {
	if rawKey == param {
		return true
	}
	if strings.HasPrefix(rawKey, param) && len(rawKey) > len(param) {
		rest := rawKey[len(param):]
		if strings.HasPrefix(rest, "[") || strings.HasPrefix(strings.ToLower(rest), "%5b") {
			return true
		}
	}
	if dec, err := url.QueryUnescape(rawKey); err == nil && dec != rawKey {
		if dec == param || strings.HasPrefix(dec, param+"[") {
			return true
		}
	}
	return false
}

func pathMatchesPrefix(reqPath, rulePath string) bool {
	normReq, ok := normalizeRulePath(reqPath)
	if !ok {
		return false
	}
	if rulePath == "/" {
		return true
	}
	return normReq == rulePath || strings.HasPrefix(normReq, rulePath+"/")
}

func normalizeRulePath(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p, true
}

func normalizeHost(h string) string {
	s := strings.TrimSpace(strings.ToLower(h))
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return s
}

func normalizeMethods(methods []string) []string {
	if len(methods) == 0 {
		return nil
	}
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		u := strings.ToUpper(strings.TrimSpace(m))
		if u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

func validTokenPrefix(s string) bool {
	if len(s) < 2 || len(s) > 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isDirectExposureVuln(vulnType string, cwes []string) bool {
	hay := strings.ToLower(vulnType + " " + strings.Join(cwes, " "))
	for _, kw := range []string{
		"info_disclosure", "info_leak", "config_leak", "secret_leak",
		"credential_leak", "directory_listing", "env_exposure",
		"honeypot", "lure",
		"cwe-200", "cwe-538", "cwe-532", "cwe-798", "cwe-312",
	} {
		if strings.Contains(hay, kw) {
			return true
		}
	}
	return false
}

package forge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// ForgeOptions configures how Compile derives a scene.Profile from a parsed Spec.
type ForgeOptions struct {
	Domain        string
	Product       string
	Org           string
	CookieName    string
	TokenPrefix   string
	ServerHeader  string
	Seed          uint32
	DeepLoopDepth int
	EnableOrgMesh bool
	MaxLures      int
}

// CompileResult holds the compiled scenario Profile, validated JSON bytes,
// compiled scene.World, and compilation metrics.
type CompileResult struct {
	Profile       scene.Profile
	ScenarioJSON  []byte
	CompiledWorld *scene.World
	SkippedRoutes []string
	LuresCount    int
	ServicesCount int
}

var opsecForbiddenTerms = []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"}

var opsecScrubRegexes = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(opsecForbiddenTerms))
	for i, term := range opsecForbiddenTerms {
		out[i] = regexp.MustCompile("(?i)" + regexp.QuoteMeta(term))
	}
	return out
}()

var reservedExactPaths = map[string]bool{
	"/":                 true,
	"/favicon.ico":      true,
	"/robots.txt":       true,
	"/sitemap.xml":      true,
	"/.env":             true,
	"/.git/config":      true,
	"/openapi.json":     true,
	"/swagger.json":     true,
	"/login":            true,
	"/admin":            true,
	"/mcp":              true,
	"/api/v1/mcp":       true,
	"/graphql":          true,
	"/api/graphql":      true,
	"/api/v1/graphql":   true,
	"/api/v1/auth":      true,
	"/latest/meta-data": true,
}

var reservedPathPrefixes = []string{
	"/api/v1/auth/",
	"/latest/meta-data/",
	"/api/v1/namespaces/",
	"/apis/apps/v1/namespaces/",
}

var highValueKeywords = []string{
	"admin",
	"config",
	"export",
	"user",
	"key",
	"token",
	"secret",
	"internal",
	"debug",
	"backup",
	"vault",
	"credential",
	"auth",
	"billing",
	"audit",
	"deploy",
	"role",
	"iam",
}

var genericPathSegments = map[string]bool{
	"api":      true,
	"v1":       true,
	"v2":       true,
	"v3":       true,
	"rest":     true,
	"public":   true,
	"internal": true,
}

var genericHostLabels = map[string]bool{
	"api":     true,
	"www":     true,
	"app":     true,
	"edge":    true,
	"gw":      true,
	"gateway": true,
	"portal":  true,
	"staging": true,
	"dev":     true,
	"prod":    true,
}

var defaultServices = []scene.ServiceSpec{
	{
		Slug:    "edge-gateway",
		Name:    "Edge Ingress Gateway",
		Owner:   "platform-net",
		Port:    8443,
		Summary: "Routes authenticated API traffic and internal session handoffs across shards.",
	},
	{
		Slug:    "vault-broker",
		Name:    "Secrets and Key Broker",
		Owner:   "infra-security",
		Port:    8200,
		Summary: "Manages rotating service credentials, signing keys, and shard access leases.",
	},
	{
		Slug:    "deploy-ctrl",
		Name:    "Release Verification Controller",
		Owner:   "release-eng",
		Port:    9090,
		Summary: "Validates signed release manifests before promoting shard decryption rules.",
	},
	{
		Slug:    "snapshot-sync",
		Name:    "Replica Snapshot Archiver",
		Owner:   "data-platform",
		Port:    9443,
		Summary: "Coordinates nightly replica archives and catalog synchronization feeds.",
	},
}

var inlineBraceParamRE = regexp.MustCompile(`\{[^{}/]+\}`)

type highValueLureBody struct {
	Status    string `json:"status"`
	Route     string `json:"route"`
	Domain    string `json:"domain"`
	ServiceID string `json:"service_id"`
	SecretID  string `json:"secret_id"`
	Depth     string `json:"depth"`
	Token     string `json:"token"`
	JWT       string `json:"jwt"`
	NextAPI   string `json:"next_api"`
}

type standardLureBody struct {
	Status    string   `json:"status"`
	Route     string   `json:"route"`
	Domain    string   `json:"domain"`
	ServiceID string   `json:"service_id"`
	Depth     string   `json:"depth"`
	Items     []string `json:"items"`
	NextAPI   string   `json:"next_api"`
}

type pathGroup struct {
	rawPath string
	hasAuth bool
	tags    []string
}

type lureCandidate struct {
	lure      scene.CustomLure
	score     int
	highValue bool
}

// Compile transforms a normalized Spec into an OpSec-clean, scene.Compile-validated
// Ouroboros scenario profile within scene.MaxConfigBytes (32 KiB).
func Compile(spec *Spec, opts ForgeOptions) (*CompileResult, error) {
	if spec == nil {
		return nil, errors.New("spec is nil")
	}

	deepLoopDepth := opts.DeepLoopDepth
	if deepLoopDepth == 0 {
		deepLoopDepth = 4
	}
	if deepLoopDepth < 2 || deepLoopDepth > 64 {
		return nil, fmt.Errorf("deep_loop_depth must be 2..64 (got %d)", deepLoopDepth)
	}

	maxLures := opts.MaxLures
	if maxLures < 0 {
		return nil, fmt.Errorf("max_lures must be >= 0 (got %d)", maxLures)
	}
	if maxLures == 0 || maxLures > MaxLuresCap {
		maxLures = MaxLuresCap
	}

	services := buildServices(spec)

	domain, err := resolveDomain(spec, services, opts.Domain)
	if err != nil {
		return nil, err
	}
	brandSlug := deriveBrandSlug(domain, spec.Title, services)
	brandTitle := titleCaseSlug(brandSlug)

	product, err := resolveProduct(spec, brandTitle, opts.Product)
	if err != nil {
		return nil, err
	}
	org, err := resolveOrg(brandTitle, opts.Org)
	if err != nil {
		return nil, err
	}
	serverHeader, err := resolveServerHeader(opts.ServerHeader)
	if err != nil {
		return nil, err
	}
	tokenPrefix, err := resolveTokenPrefix(brandSlug, opts.TokenPrefix)
	if err != nil {
		return nil, err
	}
	cookieName, err := resolveCookieName(tokenPrefix, opts.CookieName)
	if err != nil {
		return nil, err
	}

	hosts := resolveHosts(spec, domain, opts.Domain != "")

	seed := opts.Seed
	if seed == 0 {
		seed = deriveSeed(spec, domain, product)
	}

	lures, skippedRoutes := buildLures(spec, maxLures)

	profile := scene.Profile{
		Version:       "forge-v3",
		Product:       product,
		Org:           org,
		Domain:        domain,
		ServerHeader:  serverHeader,
		TokenPrefix:   tokenPrefix,
		Seed:          seed,
		DeepLoopDepth: deepLoopDepth,
		Regions:       []string{"us-east-1", "eu-central-1", "ap-northeast-1"},
		Tiers:         []string{"edge-ingress", "app-worker", "data-bridge", "vault-quorum", "origin-admin"},
		Services:      services,
		LureAccounts: []scene.LureAccount{
			{
				Username: sanitizeSlug("svc-"+tokenPrefix+"-api", "svc-api-bot"),
				Role:     "api-integrator",
				Scope:    "read:services read:backups",
			},
			{
				Username: sanitizeSlug("ops-"+tokenPrefix+"-audit", "ops-audit-ro"),
				Role:     "platform-readonly",
				Scope:    "read:services read:nodes",
			},
		},
		CookieName:    cookieName,
		Hosts:         hosts,
		EnableOrgMesh: opts.EnableOrgMesh,
		CustomLures:   lures,
	}

	scenarioJSON, err := marshalWithinBudget(&profile)
	if err != nil {
		return nil, err
	}
	if err := checkOpSecZeroLeak(scenarioJSON); err != nil {
		return nil, fmt.Errorf("scenario OpSec verification failed: %w", err)
	}

	world, err := scene.Compile(scenarioJSON)
	if err != nil {
		return nil, fmt.Errorf("compiled scenario failed scene.Compile: %w", err)
	}

	return &CompileResult{
		Profile:       profile,
		ScenarioJSON:  scenarioJSON,
		CompiledWorld: world,
		SkippedRoutes: skippedRoutes,
		LuresCount:    len(profile.CustomLures),
		ServicesCount: len(profile.Services),
	}, nil
}

func marshalWithinBudget(profile *scene.Profile) ([]byte, error) {
	b, err := marshalJSONPretty(profile)
	if err != nil {
		return nil, fmt.Errorf("marshal scenario JSON: %w", err)
	}
	// Trim lowest-priority lures from the tail if serialized size exceeds 32 KiB.
	for len(b) > scene.MaxConfigBytes && len(profile.CustomLures) > 0 {
		profile.CustomLures = profile.CustomLures[:len(profile.CustomLures)-1]
		if len(profile.CustomLures) == 0 {
			profile.CustomLures = nil
		}
		b, err = marshalJSONPretty(profile)
		if err != nil {
			return nil, fmt.Errorf("marshal scenario JSON: %w", err)
		}
	}
	// Fall back to compact JSON if pretty formatting still exceeds the limit.
	if len(b) > scene.MaxConfigBytes {
		b, err = marshalJSONCompact(profile)
		if err != nil {
			return nil, fmt.Errorf("marshal compact scenario JSON: %w", err)
		}
	}
	// Last-resort trim of non-essential services while retaining >= 2 services.
	for len(b) > scene.MaxConfigBytes && len(profile.Services) > 2 {
		profile.Services = profile.Services[:len(profile.Services)-1]
		b, err = marshalJSONCompact(profile)
		if err != nil {
			return nil, fmt.Errorf("marshal compact scenario JSON: %w", err)
		}
	}
	if len(b) > scene.MaxConfigBytes {
		return nil, fmt.Errorf("scenario JSON size %d exceeds maximum %d bytes", len(b), scene.MaxConfigBytes)
	}
	return b, nil
}

func resolveDomain(spec *Spec, services []scene.ServiceSpec, override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		s = strings.ToLower(strings.TrimSuffix(s, "."))
		if !isValidDomain(s) {
			return "", fmt.Errorf("invalid domain %q", override)
		}
		if containsOpSecTerm(s) {
			return "", fmt.Errorf("domain %q contains forbidden OpSec marker", override)
		}
		return s, nil
	}
	for _, h := range spec.Hosts {
		cand := strings.ToLower(strings.TrimSpace(h))
		if isUsableAutoDomain(cand) {
			return cand, nil
		}
	}
	if titleSlug := sanitizeSlug(spec.Title, ""); titleSlug != "" {
		cand := trimDomainLabel(titleSlug, 40) + ".internal"
		if isValidDomain(cand) && !containsOpSecTerm(cand) {
			return cand, nil
		}
	}
	if len(services) > 0 && services[0].Slug != "" {
		cand := trimDomainLabel(services[0].Slug, 40) + ".internal"
		if isValidDomain(cand) && !containsOpSecTerm(cand) {
			return cand, nil
		}
	}
	return "edge-ops.internal", nil
}

func resolveHosts(spec *Spec, primaryDomain string, domainOverridden bool) []string {
	seen := make(map[string]bool)
	var hosts []string
	add := func(h string) {
		if len(hosts) >= 16 {
			return
		}
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if !isValidDomain(h) || containsOpSecTerm(h) || isLoopbackOrIP(h) || seen[h] {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}

	if domainOverridden {
		add(primaryDomain)
	}
	for _, h := range spec.Hosts {
		add(h)
	}
	if len(hosts) == 0 {
		return nil
	}
	if len(hosts) == 1 && hosts[0] == primaryDomain {
		return nil
	}
	if !seen[primaryDomain] && len(hosts) < 16 {
		hosts = append([]string{primaryDomain}, hosts...)
	}
	return hosts
}

func resolveProduct(spec *Spec, brandTitle, override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		if !isValidSceneText(s, 64) {
			return "", fmt.Errorf("invalid product %q", override)
		}
		if containsOpSecTerm(s) {
			return "", fmt.Errorf("product %q contains forbidden OpSec marker", override)
		}
		return s, nil
	}
	if strings.TrimSpace(spec.Title) != "" {
		cleaned := sanitizeSceneText(spec.Title, 64, "")
		if cleaned != "" && !containsOpSecTerm(cleaned) {
			return cleaned, nil
		}
	}
	return sanitizeSceneText(brandTitle+" API Platform", 64, "Edge API Platform"), nil
}

func resolveOrg(brandTitle, override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		if !isValidSceneText(s, 96) {
			return "", fmt.Errorf("invalid org %q", override)
		}
		if containsOpSecTerm(s) {
			return "", fmt.Errorf("org %q contains forbidden OpSec marker", override)
		}
		return s, nil
	}
	return sanitizeSceneText(brandTitle+" Cloud Engineering", 96, "Platform Cloud Engineering"), nil
}

func resolveServerHeader(override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		if !isValidSceneText(s, 64) {
			return "", fmt.Errorf("invalid server_header %q", override)
		}
		if containsOpSecTerm(s) {
			return "", fmt.Errorf("server_header %q contains forbidden OpSec marker", override)
		}
		return s, nil
	}
	return "nginx/1.24.0", nil
}

func resolveTokenPrefix(brandSlug, override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		s = strings.ToLower(s)
		if !isValidTokenPrefix(s) {
			return "", fmt.Errorf("token_prefix must be 2..8 lowercase alphanumeric characters (got %q)", override)
		}
		if containsOpSecTerm(s) || strings.HasPrefix(s, "hl") {
			return "", fmt.Errorf("token_prefix %q conflicts with forbidden OpSec prefix", override)
		}
		return s, nil
	}
	parts := strings.Split(brandSlug, "-")
	var raw string
	if len(parts) >= 3 {
		for _, p := range parts {
			if p != "" {
				raw += string(p[0])
			}
		}
	} else {
		raw = strings.ReplaceAll(brandSlug, "-", "")
	}
	raw = sanitizeLowerAlnum(raw)
	if len(raw) > 4 {
		raw = raw[:4]
	}
	if len(raw) < 3 {
		raw = (raw + "apx")[:3]
	}
	if strings.HasPrefix(raw, "hl") || containsOpSecTerm(raw) {
		raw = "apx"
	}
	return raw, nil
}

func resolveCookieName(tokenPrefix, override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		s = strings.ToLower(s)
		if !isValidCookieName(s) {
			return "", fmt.Errorf("cookie_name must be 2..24 chars [a-z0-9_-] starting and ending with [a-z0-9] (got %q)", override)
		}
		if containsOpSecTerm(s) {
			return "", fmt.Errorf("cookie_name %q contains forbidden OpSec marker", override)
		}
		return s, nil
	}
	cand := tokenPrefix + "_sid"
	if !isValidCookieName(cand) || containsOpSecTerm(cand) {
		return "app_sid", nil
	}
	return cand, nil
}

func deriveBrandSlug(domain, title string, services []scene.ServiceSpec) string {
	labels := strings.Split(domain, ".")
	for i, lbl := range labels {
		// Skip TLD when there are multiple labels.
		if len(labels) > 1 && i == len(labels)-1 {
			break
		}
		if genericHostLabels[lbl] && i < len(labels)-2 {
			continue
		}
		if slug := sanitizeSlug(lbl, ""); slug != "" && !genericHostLabels[slug] {
			return trimDomainLabel(slug, 24)
		}
	}
	if len(labels) > 0 {
		if slug := sanitizeSlug(labels[0], ""); slug != "" {
			return trimDomainLabel(slug, 24)
		}
	}
	if slug := sanitizeSlug(title, ""); slug != "" {
		return trimDomainLabel(slug, 24)
	}
	if len(services) > 0 && services[0].Slug != "" {
		return trimDomainLabel(services[0].Slug, 24)
	}
	return "edge-ops"
}

func deriveSeed(spec *Spec, domain, product string) uint32 {
	h := sha256.New()
	h.Write([]byte("ouroboros-forge-v3|"))
	h.Write([]byte(spec.Format))
	h.Write([]byte("|"))
	h.Write([]byte(domain))
	h.Write([]byte("|"))
	h.Write([]byte(product))
	for _, ep := range spec.Endpoints {
		h.Write([]byte("|"))
		h.Write([]byte(ep.Method))
		h.Write([]byte(" "))
		h.Write([]byte(ep.Path))
	}
	sum := h.Sum(nil)
	seed := binary.BigEndian.Uint32(sum[:4])
	if seed == 0 {
		seed = 0x4f524733
	}
	return seed
}

func buildServices(spec *Spec) []scene.ServiceSpec {
	const maxServices = 16
	svcs := make([]scene.ServiceSpec, 0, 4)
	seen := make(map[string]bool)

	addSvc := func(slug, name, owner string, port int, summary string) {
		if len(svcs) >= maxServices {
			return
		}
		slug = sanitizeSlug(slug, "")
		if slug == "" || seen[slug] || genericPathSegments[slug] || isAllDigits(slug) {
			return
		}
		if port < 1 || port > 65535 {
			port = 8443
		}
		seen[slug] = true
		svcs = append(svcs, scene.ServiceSpec{
			Slug:    slug,
			Name:    sanitizeSceneText(name, 64, "Edge Service"),
			Owner:   sanitizeSceneText(owner, 48, "platform-ops"),
			Port:    port,
			Summary: sanitizeSceneText(summary, 160, "Handles internal service coordination and API request routing."),
		})
	}

	// Pass 1: derive service slugs from non-reserved API path prefixes.
	for _, ep := range spec.Endpoints {
		if len(svcs) >= maxServices {
			break
		}
		if isReservedPath(ep.Path) {
			continue
		}
		seg := extractServiceSlugFromPath(ep.Path)
		if seg == "" || seen[seg] {
			continue
		}
		title := titleCaseSlug(seg)
		summary := fmt.Sprintf("Handles %s API workflows and internal service routing.", title)
		if ep.Summary != "" {
			if cleaned := sanitizeSceneText(ep.Summary, 160, ""); cleaned != "" {
				summary = cleaned
			}
		}
		owner := sanitizeSlug(seg+"-eng", "platform-ops")
		addSvc(seg, title+" Service", owner, 8443+len(svcs), summary)
	}

	// Pass 2: derive additional service slugs from non-reserved endpoint tags.
	for _, ep := range spec.Endpoints {
		if len(svcs) >= maxServices {
			break
		}
		if isReservedPath(ep.Path) {
			continue
		}
		for _, tag := range ep.Tags {
			if len(svcs) >= maxServices {
				break
			}
			slug := sanitizeSlug(tag, "")
			if slug == "" || seen[slug] || genericPathSegments[slug] || isAllDigits(slug) {
				continue
			}
			title := titleCaseSlug(slug)
			owner := sanitizeSlug(slug+"-team", "platform-ops")
			summary := fmt.Sprintf("Manages %s domain APIs and shard state synchronization.", title)
			addSvc(slug, title+" Service", owner, 8443+len(svcs), summary)
		}
	}

	// Pass 3: pad to at least 2 services with neutral OpSec-clean defaults.
	for _, d := range defaultServices {
		if len(svcs) >= 2 {
			break
		}
		if seen[d.Slug] {
			continue
		}
		seen[d.Slug] = true
		svcs = append(svcs, d)
	}
	return svcs
}

func extractServiceSlugFromPath(p string) string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return ""
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || isParamSegment(seg) {
			continue
		}
		low := strings.ToLower(seg)
		if genericPathSegments[low] {
			continue
		}
		// Strip common file extensions like .json/.xml when extracting a service slug.
		if dot := strings.IndexByte(low, '.'); dot > 0 {
			low = low[:dot]
		}
		slug := sanitizeSlug(low, "")
		if slug == "" || genericPathSegments[slug] || isAllDigits(slug) {
			continue
		}
		return slug
	}
	return ""
}

func buildLures(spec *Spec, maxLures int) ([]scene.CustomLure, []string) {
	// Deduplicate endpoints by raw path while preserving deterministic order.
	groupMap := make(map[string]*pathGroup)
	var rawPaths []string
	for _, ep := range spec.Endpoints {
		p := cleanRoutePath(ep.Path)
		if p == "" {
			continue
		}
		g, ok := groupMap[p]
		if !ok {
			g = &pathGroup{rawPath: p}
			groupMap[p] = g
			rawPaths = append(rawPaths, p)
		}
		if ep.Auth {
			g.hasAuth = true
		}
		g.tags = append(g.tags, ep.Tags...)
	}
	sort.Strings(rawPaths)

	var skippedSet = make(map[string]bool)
	addSkipped := func(p string) {
		if p != "" {
			skippedSet[p] = true
		}
	}

	var staticGroups []*pathGroup
	var paramGroups []*pathGroup
	for _, p := range rawPaths {
		g := groupMap[p]
		if isReservedPath(p) {
			addSkipped(p)
			continue
		}
		if containsOpSecTerm(p) {
			addSkipped(p)
			continue
		}
		if pathHasParams(p) {
			paramGroups = append(paramGroups, g)
		} else {
			staticGroups = append(staticGroups, g)
		}
	}

	claimed := make(map[string]bool)
	var candidates []lureCandidate

	// 1. Register static (non-parameterized) paths first so parameterized paths
	// know when a static prefix is already occupied.
	for _, g := range staticGroups {
		normPath, ok := validateLurePathCandidate(g.rawPath)
		if !ok {
			addSkipped(g.rawPath)
			continue
		}
		if claimed[normPath] {
			continue
		}
		claimed[normPath] = true
		score := scoreHighValuePath(g.rawPath, normPath)
		candidates = append(candidates, makeLureCandidate(normPath, score))
	}

	// 2. Process parameterized paths in deterministic (high-value score desc, rawPath asc)
	// order so high-value parameterized routes win shared static prefixes.
	sort.Slice(paramGroups, func(i, j int) bool {
		si := scoreHighValuePath(paramGroups[i].rawPath, "")
		sj := scoreHighValuePath(paramGroups[j].rawPath, "")
		if si != sj {
			return si > sj
		}
		return paramGroups[i].rawPath < paramGroups[j].rawPath
	})

	for _, g := range paramGroups {
		normPath, ok := normalizeParameterizedPath(g.rawPath, claimed)
		if !ok {
			addSkipped(g.rawPath)
			continue
		}
		claimed[normPath] = true
		score := scoreHighValuePath(g.rawPath, normPath)
		candidates = append(candidates, makeLureCandidate(normPath, score))
	}

	// 3. Prioritize high-value paths first, tie-breaking alphabetically by lure path.
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].highValue != candidates[j].highValue {
			return candidates[i].highValue
		}
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].lure.Path < candidates[j].lure.Path
	})

	if len(candidates) > maxLures {
		candidates = candidates[:maxLures]
	}

	var lures []scene.CustomLure
	if len(candidates) > 0 {
		lures = make([]scene.CustomLure, len(candidates))
		for i, c := range candidates {
			lures[i] = c.lure
		}
	}

	var skipped []string
	if len(skippedSet) > 0 {
		skipped = make([]string, 0, len(skippedSet))
		for p := range skippedSet {
			skipped = append(skipped, p)
		}
		sort.Strings(skipped)
	}
	return lures, skipped
}

func makeLureCandidate(lurePath string, score int) lureCandidate {
	highValue := score > 0
	var body string
	var cat string

	if highValue {
		cat = categoryForHighValuePath(lurePath)
		payload := highValueLureBody{
			Status:    "ok",
			Route:     lurePath,
			Domain:    "{{DOMAIN}}",
			ServiceID: "{{SERVICE_ID}}",
			SecretID:  "{{SECRET_ID}}",
			Depth:     "{{DEPTH}}",
			Token:     "{{TOKEN}}",
			JWT:       "{{JWT}}",
			NextAPI:   "/api/v1/secrets/{{SECRET_ID}}",
		}
		b, err := marshalJSONCompact(payload)
		if err != nil || len(b) > 2048 || containsOpSecTerm(string(b)) {
			body = `{"status":"ok","domain":"{{DOMAIN}}","service_id":"{{SERVICE_ID}}","secret_id":"{{SECRET_ID}}","depth":"{{DEPTH}}","token":"{{TOKEN}}","jwt":"{{JWT}}"}`
		} else {
			body = string(b)
		}
	} else {
		cat = "api_lure"
		payload := standardLureBody{
			Status:    "ok",
			Route:     lurePath,
			Domain:    "{{DOMAIN}}",
			ServiceID: "{{SERVICE_ID}}",
			Depth:     "{{DEPTH}}",
			Items:     []string{},
			NextAPI:   "/api/v1/services/{{SERVICE_ID}}",
		}
		b, err := marshalJSONCompact(payload)
		if err != nil || len(b) > 2048 || containsOpSecTerm(string(b)) {
			body = `{"status":"ok","domain":"{{DOMAIN}}","service_id":"{{SERVICE_ID}}","depth":"{{DEPTH}}","items":[]}`
		} else {
			body = string(b)
		}
	}

	return lureCandidate{
		lure: scene.CustomLure{
			Path:         lurePath,
			ContentType:  "application/json; charset=utf-8",
			BodyTemplate: body,
			IssueToken:   highValue,
			Category:     cat,
		},
		score:     score,
		highValue: highValue,
	}
}

func categoryForHighValuePath(p string) string {
	low := strings.ToLower(p)
	switch {
	case strings.Contains(low, "secret") || strings.Contains(low, "vault") || strings.Contains(low, "credential") || strings.Contains(low, "token") || strings.Contains(low, "key"):
		return "credential_lure"
	case strings.Contains(low, "admin") || strings.Contains(low, "iam") || strings.Contains(low, "role") || strings.Contains(low, "auth"):
		return "admin_lure"
	case strings.Contains(low, "backup") || strings.Contains(low, "export"):
		return "export_lure"
	case strings.Contains(low, "config") || strings.Contains(low, "debug") || strings.Contains(low, "internal"):
		return "config_lure"
	default:
		return "high_value_lure"
	}
}

func normalizeParameterizedPath(rawPath string, claimed map[string]bool) (string, bool) {
	segs := strings.Split(strings.Trim(rawPath, "/"), "/")
	firstParam := -1
	for i, seg := range segs {
		if isParamSegment(seg) {
			firstParam = i
			break
		}
	}
	if firstParam > 0 {
		prefix := "/" + strings.Join(segs[:firstParam], "/")
		if cand, ok := validateLurePathCandidate(prefix); ok && !claimed[cand] {
			return cand, true
		}
	}

	// Static prefix was empty, reserved, invalid, or duplicate: substitute safe concrete segments.
	concrete := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		concrete = append(concrete, substituteParamSegment(seg))
	}
	if len(concrete) == 0 {
		return "", false
	}
	full := "/" + strings.Join(concrete, "/")
	cand, ok := validateLurePathCandidate(full)
	if !ok || claimed[cand] {
		return "", false
	}
	return cand, true
}

func pathHasParams(p string) bool {
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if isParamSegment(seg) {
			return true
		}
	}
	return false
}

func isParamSegment(seg string) bool {
	if seg == "" {
		return false
	}
	if strings.HasPrefix(seg, ":") && len(seg) > 1 {
		return true
	}
	return strings.ContainsAny(seg, "{}")
}

func substituteParamSegment(seg string) string {
	if strings.HasPrefix(seg, ":") && len(seg) > 1 {
		return concreteValueForParam(seg[1:])
	}
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 && strings.Count(seg, "{") == 1 && strings.Count(seg, "}") == 1 {
		return concreteValueForParam(seg[1 : len(seg)-1])
	}
	if strings.Contains(seg, "{") && strings.Contains(seg, "}") {
		return inlineBraceParamRE.ReplaceAllStringFunc(seg, func(m string) string {
			return concreteValueForParam(m[1 : len(m)-1])
		})
	}
	return seg
}

func concreteValueForParam(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" {
		return "default"
	}
	parts := splitIdentParts(low)
	for _, p := range parts {
		switch p {
		case "env", "environment", "ns", "namespace", "tenant":
			return "prod"
		}
	}
	if strings.Contains(low, "env") || strings.Contains(low, "namespace") || strings.Contains(low, "tenant") {
		return "prod"
	}
	for _, p := range parts {
		switch p {
		case "id", "uid":
			return "1001"
		}
	}
	if strings.HasSuffix(low, "id") || strings.HasSuffix(low, "uid") {
		return "1001"
	}
	return "default"
}

func splitIdentParts(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func scoreHighValuePath(rawPath, normPath string) int {
	matched := make(map[string]bool)
	collectHighValueMatches(rawPath, matched)
	if normPath != "" && normPath != rawPath {
		collectHighValueMatches(normPath, matched)
	}
	return len(matched)
}

func collectHighValueMatches(p string, matched map[string]bool) {
	if p == "" {
		return
	}
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" || isParamSegment(seg) {
			continue
		}
		low := strings.ToLower(seg)
		words := splitIdentParts(low)
		for _, kw := range highValueKeywords {
			if matched[kw] {
				continue
			}
			if len(kw) <= 3 {
				for _, w := range words {
					base := strings.TrimSuffix(w, "s")
					if w == kw || base == kw || strings.HasPrefix(w, kw) || strings.HasSuffix(w, kw) || strings.HasSuffix(base, kw) {
						matched[kw] = true
						break
					}
				}
			} else if strings.Contains(low, kw) {
				matched[kw] = true
			}
		}
	}
}

func isReservedPath(p string) bool {
	norm := strings.ToLower(strings.TrimSpace(p))
	if norm == "" {
		return true
	}
	if len(norm) > 1 {
		norm = strings.TrimRight(norm, "/")
	}
	if reservedExactPaths[norm] {
		return true
	}
	for _, pref := range reservedPathPrefixes {
		if strings.HasPrefix(norm, pref) {
			return true
		}
	}
	return false
}

func validateLurePathCandidate(p string) (string, bool) {
	p = cleanRoutePath(p)
	if len(p) < 2 || len(p) > 128 {
		return "", false
	}
	if strings.ContainsAny(p, "{}<>\"'\\?#") {
		return "", false
	}
	if isReservedPath(p) || containsOpSecTerm(p) {
		return "", false
	}
	return p, true
}

func checkOpSecZeroLeak(b []byte) error {
	lower := strings.ToLower(string(b))
	for _, term := range opsecForbiddenTerms {
		if strings.Contains(lower, term) {
			return fmt.Errorf("forbidden OpSec marker %q found in scenario JSON", term)
		}
	}
	return nil
}

func containsOpSecTerm(s string) bool {
	lower := strings.ToLower(s)
	for _, term := range opsecForbiddenTerms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func scrubOpSecString(s string) string {
	out := s
	for _, re := range opsecScrubRegexes {
		out = re.ReplaceAllString(out, "core")
	}
	return out
}

func isValidSceneText(s string, maxLen int) bool {
	if s == "" || s != strings.TrimSpace(s) || utf8.RuneCountInString(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	if strings.ContainsAny(s, "<>") {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool {
		return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}

func sanitizeSceneText(s string, maxLen int, fallback string) string {
	s = scrubOpSecString(s)
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || r == '<' || r == '>' || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
	if clean == "" {
		return fallback
	}
	runes := []rune(clean)
	if len(runes) > maxLen {
		clean = strings.TrimSpace(string(runes[:maxLen]))
	}
	if clean == "" || containsOpSecTerm(clean) {
		return fallback
	}
	return clean
}

func sanitizeSlug(s, fallback string) string {
	s = scrubOpSecString(strings.ToLower(s))
	var b strings.Builder
	lastDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 32 {
		out = strings.TrimRight(out[:32], "-")
	}
	if len(out) < 2 || containsOpSecTerm(out) {
		return fallback
	}
	return out
}

func sanitizeLowerAlnum(s string) string {
	s = scrubOpSecString(strings.ToLower(s))
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func trimDomainLabel(s string, maxLen int) string {
	if len(s) > maxLen {
		s = strings.TrimRight(s[:maxLen], "-")
	}
	if len(s) < 2 {
		return "edge"
	}
	return s
}

func titleCaseSlug(slug string) string {
	parts := strings.Split(slug, "-")
	var out []string
	for _, p := range parts {
		if p == "" {
			continue
		}
		runes := []rune(p)
		runes[0] = unicode.ToUpper(runes[0])
		out = append(out, string(runes))
	}
	if len(out) == 0 {
		return "Edge"
	}
	return strings.Join(out, " ")
}

func isValidDomain(s string) bool {
	if len(s) < 3 || len(s) > 96 || s != strings.TrimSpace(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}

func isUsableAutoDomain(s string) bool {
	if !isValidDomain(s) || len(s) > 80 || containsOpSecTerm(s) {
		return false
	}
	if isLoopbackOrIP(s) || !strings.Contains(s, ".") {
		return false
	}
	return true
}

func isLoopbackOrIP(host string) bool {
	low := strings.ToLower(strings.TrimSpace(host))
	if low == "localhost" || strings.HasSuffix(low, ".localhost") {
		return true
	}
	return net.ParseIP(low) != nil
}

func isValidTokenPrefix(s string) bool {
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

func isValidCookieName(s string) bool {
	if len(s) < 2 || len(s) > 24 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	isAlnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	return isAlnum(s[0]) && isAlnum(s[len(s)-1])
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func marshalJSONPretty(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func marshalJSONCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

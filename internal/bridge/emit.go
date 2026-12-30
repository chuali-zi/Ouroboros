package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

var (
	// ErrStrictQuarantine is returned by Compile when Strict=true and TruthGate quarantined any finding.
	ErrStrictQuarantine = errors.New("truthgate quarantined one or more findings in strict mode")
	// ErrScenarioCompile is returned when emitted scenario.json fails scene.Compile validation.
	ErrScenarioCompile = errors.New("emitted scenario failed scene.Compile validation")
)

// CompileOptions configures multi-target defense artifact compilation.
type CompileOptions struct {
	UpstreamAddr   string         // Ouroboros decoy upstream address (default "127.0.0.1:8080")
	OriginAddr     string         // Real production app origin address (default "127.0.0.1:9000")
	StickyGeoPath  string         // Nginx dynamic sticky IP geo include path
	GovernancePath string         // Optional path to Zhuying governance.json for auto-retire
	Governance     *GovernanceDoc // Optional pre-parsed governance document (takes precedence over GovernancePath)
	Nodes          []string       // Optional multi-node federation mesh node IDs (empty = 4-artifact output)
	Strict         bool           // Fail Compile if TruthGate quarantined any finding
	Now            time.Time
}

// EmitResult holds all compiled UAFG, Min-Cut, and multi-target defense artifacts in memory.
type EmitResult struct {
	RunID              string
	Document           Document
	Gate               GateResult
	Cut                CutResult
	Retired            []RetiredFinding
	ScenarioJSON       []byte
	CompiledWorld      *scene.World
	NginxConfig        []byte
	EnvoyRoutesJSON    []byte
	DefensePlanJSON    []byte
	FederationMeshJSON []byte
	ManifestSHA256     map[string]string
}

// TriageSummary summarizes counts across TruthGate dispositions and TG-06 action classes.
type TriageSummary struct {
	TotalFindings    int `json:"total_findings"`
	Accepted         int `json:"accepted"`
	Downgraded       int `json:"downgraded"`
	Quarantined      int `json:"quarantined"`
	Retired          int `json:"retired,omitempty"`
	VirtualPatch     int `json:"virtual_patch"`
	ShadowDivert     int `json:"shadow_divert"`
	ChokePointCut    int `json:"choke_point_cut"`
	CodeFixMandatory int `json:"code_fix_mandatory"`
}

// SOARRule defines a confidence-tiered automated response rule aligned with Ouroboros signals.
type SOARRule struct {
	Tier        string   `json:"tier"`
	MatchRules  []string `json:"match_rules"`
	Severity    string   `json:"severity"`
	Action      string   `json:"action"`
	TTLSeconds  int      `json:"ttl_seconds,omitempty"`
	Description string   `json:"description"`
}

// CircuitBreakerConfig protects production traffic against mass-blocking misconfigurations.
type CircuitBreakerConfig struct {
	WindowSeconds            int    `json:"window_seconds"`
	MaxAutoBlocksPerWindow   int    `json:"max_auto_blocks_per_window"`
	MaxIAMRevocationsPerWin  int    `json:"max_iam_revocations_per_window"`
	OnTrip                   string `json:"on_trip"`
}

// DefensePlan is the canonical schema for defense-plan.json.
type DefensePlan struct {
	SchemaVersion  string               `json:"schema_version"`
	RunID          string               `json:"run_id"`
	SourceEngine   string               `json:"source_engine"`
	GeneratedAt    string               `json:"generated_at"`
	UAFG           Document             `json:"uafg"`
	MinCut         CutResult            `json:"min_cut"`
	TriageSummary  TriageSummary        `json:"triage_summary"`
	SOARRules      []SOARRule           `json:"soar_rules"`
	CircuitBreaker CircuitBreakerConfig `json:"circuit_breaker"`
	Artifacts      map[string]string    `json:"artifacts,omitempty"`
}

// emittedCustomLure matches v1.5 scene.CustomLure with strictly [a-z_] keys and omitempty.
type emittedCustomLure struct {
	Path         string `json:"path"`
	ContentType  string `json:"content_type,omitempty"`
	BodyTemplate string `json:"body_template"`
	IssueToken   bool   `json:"issue_token,omitempty"`
	Category     string `json:"category,omitempty"`
}

// emittedProfile matches v1.5 scene.Profile with strictly [a-z_] keys and zero null slices.
type emittedProfile struct {
	Version       string              `json:"version"`
	Product       string              `json:"product"`
	Org           string              `json:"org"`
	Domain        string              `json:"domain"`
	ServerHeader  string              `json:"server_header"`
	TokenPrefix   string              `json:"token_prefix"`
	Seed          uint32              `json:"seed"`
	DeepLoopDepth int                 `json:"deep_loop_depth"`
	Regions       []string            `json:"regions"`
	Tiers         []string            `json:"tiers"`
	Services      []scene.ServiceSpec `json:"services"`
	LureAccounts  []scene.LureAccount `json:"lure_accounts"`
	CookieName    string              `json:"cookie_name,omitempty"`
	Hosts         []string            `json:"hosts,omitempty"`
	CustomLures   []emittedCustomLure `json:"custom_lures,omitempty"`
}

// EnvoyRoutesSpec models envoy-routes.json with fail-open ext_proc guidance.
type EnvoyRoutesSpec struct {
	SchemaVersion   string            `json:"schema_version"`
	RunID           string            `json:"run_id"`
	TokenPrefix     string            `json:"token_prefix"`
	Domains         []string          `json:"domains"`
	ExtProcGuidance EnvoyExtProcSpec  `json:"ext_proc_guidance"`
	Clusters        []EnvoyClusterRef `json:"clusters"`
	Routes          []EnvoyRouteEntry `json:"routes"`
}

type EnvoyExtProcSpec struct {
	FilterName       string `json:"filter_name"`
	GRPCCluster      string `json:"grpc_cluster"`
	TimeoutMS        int    `json:"timeout_ms"`
	FailureModeAllow bool   `json:"failure_mode_allow"`
	ClearRouteCache  bool   `json:"clear_route_cache"`
	DivertHeader     string `json:"divert_header"`
	DivertPrefix     string `json:"divert_prefix"`
}

type EnvoyClusterRef struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Role    string `json:"role"`
}

type EnvoyRouteEntry struct {
	Name           string              `json:"name"`
	FindingID      string              `json:"finding_id,omitempty"`
	Action         string              `json:"action"`
	Match          EnvoyRouteMatch     `json:"match"`
	TargetCluster  string              `json:"target_cluster,omitempty"`
	DirectResponse *EnvoyDirectResp    `json:"direct_response,omitempty"`
	TimeoutSeconds int                 `json:"timeout_seconds,omitempty"`
	HeadersToAdd   map[string]string   `json:"headers_to_add,omitempty"`
}

type EnvoyRouteMatch struct {
	Prefix          string            `json:"prefix,omitempty"`
	Path            string            `json:"path,omitempty"`
	Headers         []EnvoyHeaderCond `json:"headers,omitempty"`
	QueryParameters []EnvoyQueryCond  `json:"query_parameters,omitempty"`
}

type EnvoyHeaderCond struct {
	Name       string `json:"name"`
	Prefix     string `json:"prefix,omitempty"`
	SafeRegex  string `json:"safe_regex,omitempty"`
	Present    *bool  `json:"present_match,omitempty"`
	Invert     bool   `json:"invert_match,omitempty"`
}

type EnvoyQueryCond struct {
	Name      string `json:"name"`
	SafeRegex string `json:"safe_regex,omitempty"`
}

type EnvoyDirectResp struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

var opsecForbiddenTerms = []string{"helios", "hl_sid", "hlia", "ouroboros"}

// Compile runs TruthGate -> UAFG IR -> Edmonds-Karp Min-Cut -> 4-target artifact emission
// and validates scenario.json directly with scene.Compile().
func Compile(raw *RawAssessment, opts CompileOptions) (*EmitResult, error) {
	if raw == nil {
		return nil, errors.New("raw assessment is nil")
	}
	if opts.UpstreamAddr == "" {
		opts.UpstreamAddr = "127.0.0.1:8080"
	}
	if opts.OriginAddr == "" {
		opts.OriginAddr = "127.0.0.1:9000"
	}
	if opts.StickyGeoPath == "" {
		opts.StickyGeoPath = "/etc/nginx/uafg-dynamic/sticky_shadow_ips.geo"
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	generatedAt := raw.GeneratedAt
	if generatedAt == "" {
		generatedAt = now.Format(time.RFC3339)
	}

	gov := opts.Governance
	if gov == nil && strings.TrimSpace(opts.GovernancePath) != "" {
		loaded, err := LoadGovernanceFile(opts.GovernancePath)
		if err != nil {
			return nil, fmt.Errorf("load governance %q: %w", opts.GovernancePath, err)
		}
		gov = loaded
	} else if gov != nil {
		if err := ValidateGovernance(gov); err != nil {
			return nil, fmt.Errorf("validate governance: %w", err)
		}
	}

	gate := RunTruthGate(raw)
	if opts.Strict && gate.HasFatal {
		return nil, fmt.Errorf("%w: %d quarantined finding(s)", ErrStrictQuarantine, len(gate.Quarantined))
	}

	assets := normalizeAssets(raw)
	active := gate.ActiveFindings()
	var retired []RetiredFinding
	if gov != nil {
		active, retired = ApplyGovernance(active, gov, now)
	}
	edges := BuildAttackGraph(assets, active)
	cut, err := SolveMinCut(edges, SuperSource, SuperSink)
	if err != nil {
		return nil, fmt.Errorf("min-cut solver: %w", err)
	}

	mitigations := buildMitigations(active, cut)
	doc := Document{
		SchemaVersion: UAFGSchemaVersion,
		RunID:         firstNonEmpty(raw.RunID, "bridge-run"),
		SourceEngine:  firstNonEmpty(raw.SourceEngine, "unknown"),
		Title:         raw.Title,
		GeneratedAt:   generatedAt,
		Assets:        assets,
		Findings:      active,
		Quarantined:   gate.Quarantined,
		Retired:       retired,
		Edges:         edges,
		ChokePoints:   cut.ChokePoints,
		Mitigations:   mitigations,
		Audit:         gate.Audit,
	}

	// 1. Build and validate scenario.json via scene.Compile().
	prof := buildScenarioProfile(doc)
	scenarioBytes, err := marshalJSONPretty(prof)
	if err != nil {
		return nil, fmt.Errorf("marshal scenario.json: %w", err)
	}
	if err := checkOpSecZeroLeak(scenarioBytes); err != nil {
		return nil, fmt.Errorf("scenario OpSec check failed: %w", err)
	}
	if len(scenarioBytes) > scene.MaxConfigBytes {
		return nil, fmt.Errorf("%w: scenario.json size %d exceeds %d bytes", ErrScenarioCompile, len(scenarioBytes), scene.MaxConfigBytes)
	}
	world, err := scene.Compile(scenarioBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScenarioCompile, err)
	}

	// 2. Build nginx-defense.conf (Fail-Open virtual-patch + silent shadow diversion).
	nginxBytes := buildNginxConfig(doc, prof, opts)

	// 3. Build envoy-routes.json (Fail-Open ext_proc + virtual-patch + shadow diversion).
	envoySpec := buildEnvoyRoutes(doc, prof, opts)
	envoyBytes, err := marshalJSONPretty(envoySpec)
	if err != nil {
		return nil, fmt.Errorf("marshal envoy-routes.json: %w", err)
	}

	// 3b. Optional 5th artifact: federation-mesh.json when CompileOptions.Nodes is non-empty.
	var meshBytes []byte
	if len(opts.Nodes) > 0 {
		var meshErr error
		_, meshBytes, meshErr = BuildFederationMesh(doc, world, opts)
		if meshErr != nil {
			return nil, fmt.Errorf("build %s: %w", FederationMeshArtifactName, meshErr)
		}
	}

	// 4. Build defense-plan.json (UAFG IR + Min-Cut + triage counts + L1-L4 SOAR + circuit breaker).
	manifest := map[string]string{
		"scenario.json":      sha256Hex(scenarioBytes),
		"nginx-defense.conf": sha256Hex(nginxBytes),
		"envoy-routes.json":  sha256Hex(envoyBytes),
	}
	if len(meshBytes) > 0 {
		manifest[FederationMeshArtifactName] = sha256Hex(meshBytes)
	}
	plan := DefensePlan{
		SchemaVersion: "defense-plan-v1.0",
		RunID:         doc.RunID,
		SourceEngine:  doc.SourceEngine,
		GeneratedAt:   doc.GeneratedAt,
		UAFG:          doc,
		MinCut:        cut,
		TriageSummary: buildTriageSummary(gate, active, retired),
		SOARRules:     defaultSOARRules(),
		CircuitBreaker: CircuitBreakerConfig{
			WindowSeconds:           300,
			MaxAutoBlocksPerWindow:  50,
			MaxIAMRevocationsPerWin: 5,
			OnTrip:                  "degrade_to_alert_only",
		},
		Artifacts: manifest,
	}
	planBytes, err := marshalJSONPretty(plan)
	if err != nil {
		return nil, fmt.Errorf("marshal defense-plan.json: %w", err)
	}

	fullManifest := map[string]string{
		"scenario.json":      manifest["scenario.json"],
		"nginx-defense.conf": manifest["nginx-defense.conf"],
		"envoy-routes.json":  manifest["envoy-routes.json"],
		"defense-plan.json":  sha256Hex(planBytes),
	}
	if len(meshBytes) > 0 {
		fullManifest[FederationMeshArtifactName] = manifest[FederationMeshArtifactName]
	}

	return &EmitResult{
		RunID:              doc.RunID,
		Document:           doc,
		Gate:               gate,
		Cut:                cut,
		Retired:            retired,
		ScenarioJSON:       scenarioBytes,
		CompiledWorld:      world,
		NginxConfig:        nginxBytes,
		EnvoyRoutesJSON:    envoyBytes,
		DefensePlanJSON:    planBytes,
		FederationMeshJSON: meshBytes,
		ManifestSHA256:     fullManifest,
	}, nil
}

// WriteArtifacts atomically writes scenario.json, nginx-defense.conf, envoy-routes.json,
// defense-plan.json, and (when present) federation-mesh.json into outDir and returns their paths.
func WriteArtifacts(res *EmitResult, outDir string) ([]string, error) {
	if res == nil {
		return nil, errors.New("emit result is nil")
	}
	if strings.TrimSpace(outDir) == "" {
		return nil, errors.New("output directory is required")
	}
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return nil, fmt.Errorf("create output directory %q: %w", outDir, err)
	}

	files := []struct {
		name string
		data []byte
	}{
		{name: "scenario.json", data: res.ScenarioJSON},
		{name: "nginx-defense.conf", data: res.NginxConfig},
		{name: "envoy-routes.json", data: res.EnvoyRoutesJSON},
		{name: "defense-plan.json", data: res.DefensePlanJSON},
	}
	if len(res.FederationMeshJSON) > 0 {
		files = append(files, struct {
			name string
			data []byte
		}{name: FederationMeshArtifactName, data: res.FederationMeshJSON})
	}

	written := make([]string, 0, len(files))
	for _, f := range files {
		dest := filepath.Join(outDir, f.name)
		if err := atomicWriteFile(dest, f.data, 0644); err != nil {
			return nil, fmt.Errorf("write %s: %w", dest, err)
		}
		written = append(written, dest)
	}
	return written, nil
}

func atomicWriteFile(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".bridge-tmp-*")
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
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func normalizeAssets(raw *RawAssessment) []Asset {
	out := make([]Asset, 0, len(raw.Assets))
	seen := make(map[string]bool)
	for i, a := range raw.Assets {
		id := firstNonEmpty(strings.TrimSpace(a.ID), fmt.Sprintf("ASSET-%02d", i+1))
		if seen[id] {
			continue
		}
		seen[id] = true
		host := extractHostname(a.AddressOrPath)
		if host == "" {
			host = fmt.Sprintf("app-%02d.internal", i+1)
		}
		brand := brandSlugFromHost(host)
		out = append(out, Asset{
			ID:             id,
			Name:           firstNonEmpty(strings.TrimSpace(a.Name), host),
			Kind:           firstNonEmpty(strings.TrimSpace(a.Type), "web_app"),
			Hostname:       host,
			InternalDomain: brand + ".internal",
			AddressOrPath:  a.AddressOrPath,
			Ports:          inferPorts(a.AddressOrPath),
			Technologies:   slices.Clone(a.Technologies),
			ServerHeader:   inferServerHeader(a.Technologies),
			CrownJewelTier: 2,
			Notes:          a.Notes,
		})
	}
	if len(out) == 0 {
		out = append(out, Asset{
			ID:             "ASSET-01",
			Name:           "Primary Edge Application",
			Kind:           "web_app",
			Hostname:       "edge-app.internal",
			InternalDomain: "edge-app.internal",
			Ports:          []int{443},
			ServerHeader:   "nginx/1.24.0",
			CrownJewelTier: 2,
		})
	}
	return out
}

func buildScenarioProfile(doc Document) emittedProfile {
	// Select primary asset: prefer an asset referenced by an active finding.
	primaryAsset := doc.Assets[0]
	if len(doc.Findings) > 0 {
		byID := make(map[string]Asset, len(doc.Assets))
		for _, a := range doc.Assets {
			byID[a.ID] = a
		}
		for _, f := range doc.Findings {
			if a, ok := byID[f.AssetID]; ok {
				primaryAsset = a
				break
			}
		}
	}

	brandSlug := brandSlugFromHost(primaryAsset.Hostname)
	brandTitle := titleCaseSlug(brandSlug)
	domain := sanitizeDomain(brandSlug + ".internal")
	prefix := deriveTokenPrefix(brandSlug)
	cookieName := prefix + "_sid"
	serverHeader := sanitizeSceneText(firstNonEmpty(primaryAsset.ServerHeader, "nginx/1.24.0"), 64, "nginx/1.24.0")

	// Collect up to 16 unique valid hostnames (primary active hosts first, then remaining assets).
	hosts := collectValidHosts(doc, domain)

	// Deterministic non-zero seed from RunID + domain.
	seedHash := sha256.Sum256([]byte(doc.RunID + "|" + domain))
	seed := binary.BigEndian.Uint32(seedHash[:4])
	if seed == 0 {
		seed = 419402026
	}

	services := buildSceneServices(doc, brandTitle)
	lures := buildCustomLures(doc, brandSlug)

	return emittedProfile{
		Version:       sanitizeSceneText("uafg-v2", 32, "uafg-v2"),
		Product:       sanitizeSceneText(brandTitle+" Platform Operations", 64, "Edge Platform Operations"),
		Org:           sanitizeSceneText(brandTitle+" Infrastructure Ops", 96, "Platform Infrastructure Ops"),
		Domain:        domain,
		ServerHeader:  serverHeader,
		TokenPrefix:   prefix,
		Seed:          seed,
		DeepLoopDepth: 4,
		Regions:       []string{"us-east-1", "eu-central-1", "ap-northeast-1"},
		Tiers:         []string{"edge-ingress", "app-worker", "data-bridge", "vault-quorum", "origin-admin"},
		Services:      services,
		LureAccounts: []scene.LureAccount{
			{
				Username: sanitizeSlug("svc-"+prefix+"-sync", "svc-sync-bot"),
				Role:     "service-integrator",
				Scope:    "read:services read:backups",
			},
			{
				Username: sanitizeSlug("ops-"+prefix+"-audit", "ops-audit-ro"),
				Role:     "platform-readonly",
				Scope:    "read:services read:nodes",
			},
		},
		CookieName:  cookieName,
		Hosts:       hosts,
		CustomLures: lures,
	}
}

func collectValidHosts(doc Document, fallbackDomain string) []string {
	seen := make(map[string]bool)
	var hosts []string
	add := func(h string) {
		if len(hosts) >= 16 {
			return
		}
		h = strings.ToLower(strings.TrimSpace(h))
		if !isValidSceneDomain(h) || seen[h] || containsOpSecTerm(h) {
			return
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	for _, f := range doc.Findings {
		add(f.Host)
	}
	for _, a := range doc.Assets {
		add(a.Hostname)
	}
	add(fallbackDomain)
	return hosts
}

func buildSceneServices(doc Document, brandTitle string) []scene.ServiceSpec {
	var svcs []scene.ServiceSpec
	seen := make(map[string]bool)

	addSvc := func(slug, name, owner string, port int, summary string) {
		if len(svcs) >= 16 {
			return
		}
		slug = sanitizeSlug(slug, "")
		if slug == "" || seen[slug] {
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
			Summary: sanitizeSceneText(summary, 160, "Handles internal service coordination and request routing."),
		})
	}

	// Derive targeted services from active findings first.
	for i, f := range doc.Findings {
		seg := firstPathSegment(f.RoutePath)
		slug := sanitizeSlug(seg+"-gw", fmt.Sprintf("edge-svc-%d", i+1))
		name := titleCaseSlug(seg) + " Application Gateway"
		if seg == "" {
			name = fmt.Sprintf("%s Service Node %d", brandTitle, i+1)
		}
		owner := sanitizeSceneText(firstNonEmpty(f.Owner, "app-security"), 48, "app-security")
		summary := fmt.Sprintf("Handles application API routing and session coordination on %s.", f.RoutePath)
		addSvc(slug, name, owner, 8443+i, summary)
	}

	// Ensure at least 4 realistic services exist for deep cyclic pivoting.
	defaults := []scene.ServiceSpec{
		{
			Slug:    "edge-gateway",
			Name:    "Edge Ingress Gateway",
			Owner:   "platform-net",
			Port:    443,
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
	for _, d := range defaults {
		if len(svcs) >= 4 {
			break
		}
		addSvc(d.Slug, d.Name, d.Owner, d.Port, d.Summary)
	}
	return svcs
}

func buildCustomLures(doc Document, brandSlug string) []emittedCustomLure {
	var lures []emittedCustomLure
	seen := make(map[string]bool)

	for _, f := range doc.Findings {
		if f.ActionClass != ActionShadowDivert {
			continue
		}
		if len(lures) >= 32 {
			break
		}
		lurePath := normalizeCustomLurePath(f.RoutePath)
		if lurePath == "" || seen[lurePath] || containsOpSecTerm(lurePath) {
			continue
		}
		seen[lurePath] = true

		cat := sanitizeCategory(f.VulnType, "shadow_lure")
		body := buildCustomLureBody(f, brandSlug, lurePath)
		lures = append(lures, emittedCustomLure{
			Path:         lurePath,
			ContentType:  "application/json; charset=utf-8",
			BodyTemplate: body,
			IssueToken:   true,
			Category:     cat,
		})
	}
	return lures
}

func buildCustomLureBody(f Finding, brandSlug, lurePath string) string {
	// Keep templates compact, valid UTF-8, strictly free of OpSec terms, and rich in
	// deterministic placeholders ({{TOKEN}}, {{JWT}}, {{API_KEY}}, {{DOMAIN}}, {{SERVICE_ID}}, {{SECRET_ID}}, {{DEPTH}}).
	var payload map[string]any
	switch {
	case strings.Contains(f.VulnType, "xss"):
		payload = map[string]any{
			"status":         "ok",
			"product":        "{{PRODUCT}}",
			"route":          lurePath,
			"search_context": map[string]any{"domain": "{{DOMAIN}}", "depth": "{{DEPTH}}", "service_id": "{{SERVICE_ID}}"},
			"debug_session":  map[string]any{"token": "{{TOKEN}}", "jwt": "{{JWT}}", "cookie": "{{COOKIE_NAME}}"},
			"next_api":       "/api/v1/services/{{SERVICE_ID}}",
		}
	case strings.Contains(f.VulnType, "auth_bypass") || strings.Contains(f.VulnType, "info"):
		payload = map[string]any{
			"directory":   lurePath,
			"tenant":      brandSlug,
			"domain":      "{{DOMAIN}}",
			"depth":       "{{DEPTH}}",
			"entries":     []string{"staging-export.csv", "replica-manifest.json", "vault-sync.env"},
			"access_hint": map[string]any{"api_key": "{{API_KEY}}", "bearer": "{{TOKEN}}", "secret_id": "{{SECRET_ID}}"},
			"next_api":    "/api/v1/secrets/{{SECRET_ID}}",
		}
	default:
		payload = map[string]any{
			"status":     "ok",
			"service":    "{{PRODUCT}}",
			"domain":     "{{DOMAIN}}",
			"route":      lurePath,
			"depth":      "{{DEPTH}}",
			"service_id": "{{SERVICE_ID}}",
			"secret_id":  "{{SECRET_ID}}",
			"token":      "{{TOKEN}}",
			"api_key":    "{{API_KEY}}",
		}
	}
	b, err := json.Marshal(payload)
	if err != nil || len(b) > 2000 {
		return `{"status":"ok","domain":"{{DOMAIN}}","token":"{{TOKEN}}","depth":"{{DEPTH}}"}`
	}
	s := scrubOpSecString(string(b))
	if len(s) > 2048 {
		s = `{"status":"ok","domain":"{{DOMAIN}}","token":"{{TOKEN}}","depth":"{{DEPTH}}"}`
	}
	return s
}

func normalizeCustomLurePath(raw string) string {
	p := strings.TrimSpace(raw)
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if len(p) < 2 || len(p) > 128 {
		return ""
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "?# \t\r\n<>\"\\") {
		return ""
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x21 || c > 0x7e {
			return ""
		}
	}
	lower := strings.ToLower(p)
	// Reject paths reserved by Ouroboros core routes per #56.
	if lower == "/" || lower == "/favicon.ico" || lower == "/mcp" || lower == "/api/v1/mcp" ||
		lower == "/api/v1/auth" || strings.HasPrefix(lower, "/api/v1/auth/") {
		return ""
	}
	return p
}

func buildNginxConfig(doc Document, prof emittedProfile, opts CompileOptions) []byte {
	var b strings.Builder
	b.WriteString("# Auto-generated by ouroboros-bridge (Fail-Open Virtual Patch + Silent Shadow Diversion)\n")
	if len(doc.Retired) > 0 {
		fmt.Fprintf(&b, "# run_id=%s generated_at=%s accepted_or_active=%d quarantined=%d retired=%d\n",
			sanitizeNginxComment(doc.RunID), sanitizeNginxComment(doc.GeneratedAt), len(doc.Findings), len(doc.Quarantined), len(doc.Retired))
	} else {
		fmt.Fprintf(&b, "# run_id=%s generated_at=%s accepted_or_active=%d quarantined=%d\n",
			sanitizeNginxComment(doc.RunID), sanitizeNginxComment(doc.GeneratedAt), len(doc.Findings), len(doc.Quarantined))
	}
	if len(doc.Quarantined) > 0 {
		ids := make([]string, 0, len(doc.Quarantined))
		for _, q := range doc.Quarantined {
			ids = append(ids, sanitizeNginxComment(q.ID))
		}
		fmt.Fprintf(&b, "# QUARANTINED by TruthGate (excluded from enforcement pending human review): %s\n", strings.Join(ids, ", "))
	}
	if len(doc.Retired) > 0 {
		parts := make([]string, 0, len(doc.Retired))
		for _, r := range doc.Retired {
			parts = append(parts, fmt.Sprintf("%s(%s)", sanitizeNginxComment(r.FindingID), sanitizeNginxComment(r.Status)))
		}
		fmt.Fprintf(&b, "# AUTO-RETIRED by governance (excluded from active enforcement): %s\n", strings.Join(parts, ", "))
	}
	b.WriteString("\n")

	// 1. HoneyToken sticky cross-worker detection map.
	fmt.Fprintf(&b, "map \"$http_authorization|$http_x_api_key|$http_x_auth_token|$arg_token|$arg_api_key\" $uafg_has_honeytoken {\n")
	b.WriteString("    default 0;\n")
	fmt.Fprintf(&b, "    \"~*(?:^|[|:=\\s])%s_[A-Za-z0-9_-]{32}(?:$|[|&\\s])\" 1;\n", prof.TokenPrefix)
	b.WriteString("}\n\n")

	// 2. Per-finding exploit signature maps.
	type findingNginxVar struct {
		f       Finding
		varName string
	}
	var activeMaps []findingNginxVar
	for i, f := range doc.Findings {
		if f.ActionClass != ActionShadowDivert && f.ActionClass != ActionVirtualPatch {
			continue
		}
		varName := fmt.Sprintf("$uafg_match_%02d", i+1)
		activeMaps = append(activeMaps, findingNginxVar{f: f, varName: varName})
		targetVar := "$request_uri"
		if f.Param != "" && isSafeNginxIdentifier(f.Param) {
			targetVar = "$arg_" + f.Param
		}
		pat := sanitizeNginxRegex(f.ExploitPattern)
		fmt.Fprintf(&b, "# [%s] %s (%s on %s)\n", sanitizeNginxComment(f.ID), sanitizeNginxComment(f.ActionClass), sanitizeNginxComment(f.VulnType), sanitizeNginxComment(f.RoutePath))
		fmt.Fprintf(&b, "map %s %s {\n", targetVar, varName)
		b.WriteString("    default 0;\n")
		fmt.Fprintf(&b, "    \"~*%s\" 1;\n", pat)
		b.WriteString("}\n\n")
	}

	// 3. Dynamic sticky attacker IP table (updated by feedback pipeline).
	b.WriteString("geo $remote_addr $uafg_sticky_attacker {\n")
	b.WriteString("    default 0;\n")
	fmt.Fprintf(&b, "    # include %s;\n", sanitizeNginxPath(opts.StickyGeoPath))
	b.WriteString("}\n\n")

	// 4. Isolated upstreams (decoy failure never impacts benign production origin traffic).
	b.WriteString("upstream ouroboros_decoy_upstream {\n")
	fmt.Fprintf(&b, "    server %s max_fails=3 fail_timeout=5s;\n", sanitizeNginxAddr(opts.UpstreamAddr, "127.0.0.1:8080"))
	b.WriteString("    keepalive 32;\n")
	b.WriteString("}\n\n")

	b.WriteString("upstream prod_app_origin {\n")
	fmt.Fprintf(&b, "    server %s max_fails=3 fail_timeout=5s;\n", sanitizeNginxAddr(opts.OriginAddr, "127.0.0.1:9000"))
	b.WriteString("    keepalive 64;\n")
	b.WriteString("}\n\n")

	// 5. Server block.
	serverNames := slices.Clone(prof.Hosts)
	if len(serverNames) == 0 {
		serverNames = []string{prof.Domain}
	}
	b.WriteString("server {\n")
	b.WriteString("    listen 80;\n")
	fmt.Fprintf(&b, "    server_name %s;\n", strings.Join(serverNames, " "))
	b.WriteString("    merge_slashes off;\n\n")

	// Internal silent shadow-diversion endpoint.
	b.WriteString("    # Internal silent shadow-diversion gateway (trusted $remote_addr XFF overwrite)\n")
	b.WriteString("    location ^~ /__shadow_divert/ {\n")
	b.WriteString("        internal;\n")
	b.WriteString("        rewrite ^/__shadow_divert/([^/]+)(/.*)$ $2 break;\n")
	b.WriteString("        proxy_http_version 1.1;\n")
	b.WriteString("        proxy_set_header Connection \"\";\n")
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Shadow-Finding-Id $1;\n")
	b.WriteString("        proxy_connect_timeout 2s;\n")
	b.WriteString("        proxy_read_timeout 25s;\n")
	b.WriteString("        proxy_intercept_errors off;\n")
	b.WriteString("        proxy_pass http://ouroboros_decoy_upstream;\n")
	b.WriteString("    }\n\n")

	b.WriteString("    set $uafg_divert_tag \"\";\n")
	b.WriteString("    if ($uafg_has_honeytoken = 1) { set $uafg_divert_tag \"HONEYTOKEN_STICKY\"; }\n")
	b.WriteString("    if ($uafg_sticky_attacker = 1) { set $uafg_divert_tag \"CAMPAIGN_STICKY\"; }\n\n")

	// Emit per-route locations deduplicated by path.
	seenLoc := make(map[string]bool)
	for _, item := range activeMaps {
		f := item.f
		locPath := sanitizeNginxLocation(f.RoutePath)
		if locPath == "" || locPath == "/" || seenLoc[locPath] {
			continue
		}
		seenLoc[locPath] = true
		safeID := sanitizeFindingTag(f.ID)

		if f.ActionClass == ActionShadowDivert {
			fmt.Fprintf(&b, "    # [%s] Silent Shadow Diversion (%s)\n", safeID, sanitizeNginxComment(f.VulnType))
			fmt.Fprintf(&b, "    location ^~ %s {\n", locPath)
			fmt.Fprintf(&b, "        if (%s = 1) { set $uafg_divert_tag \"%s\"; }\n", item.varName, safeID)
			if strings.Contains(f.VulnType, "auth_bypass") {
				fmt.Fprintf(&b, "        if ($http_authorization = \"\") { set $uafg_divert_tag \"%s\"; }\n", safeID)
			}
			b.WriteString("        if ($uafg_divert_tag != \"\") {\n")
			b.WriteString("            rewrite ^ /__shadow_divert/$uafg_divert_tag$request_uri last;\n")
			b.WriteString("        }\n")
			if strings.Contains(f.VulnType, "xss") {
				b.WriteString("        add_header X-Content-Type-Options \"nosniff\" always;\n")
			}
			b.WriteString("        proxy_pass http://prod_app_origin;\n")
			b.WriteString("    }\n\n")
		} else if f.ActionClass == ActionVirtualPatch {
			fmt.Fprintf(&b, "    # [%s] Surgical Virtual Patch (%s)\n", safeID, sanitizeNginxComment(f.VulnType))
			fmt.Fprintf(&b, "    location ^~ %s {\n", locPath)
			fmt.Fprintf(&b, "        if (%s = 1) {\n", item.varName)
			b.WriteString("            default_type application/json;\n")
			b.WriteString("            return 400 '{\"error\":\"invalid_request_parameter\"}\\n';\n")
			b.WriteString("        }\n")
			b.WriteString("        if ($uafg_divert_tag != \"\") {\n")
			b.WriteString("            rewrite ^ /__shadow_divert/$uafg_divert_tag$request_uri last;\n")
			b.WriteString("        }\n")
			b.WriteString("        proxy_pass http://prod_app_origin;\n")
			b.WriteString("    }\n\n")
		}
	}

	b.WriteString("    # Fail-Open default production route with sticky HoneyToken diversion\n")
	b.WriteString("    location / {\n")
	b.WriteString("        if ($uafg_divert_tag != \"\") {\n")
	b.WriteString("            rewrite ^ /__shadow_divert/$uafg_divert_tag$request_uri last;\n")
	b.WriteString("        }\n")
	b.WriteString("        proxy_pass http://prod_app_origin;\n")
	b.WriteString("    }\n")
	b.WriteString("}\n")

	return []byte(b.String())
}

func buildEnvoyRoutes(doc Document, prof emittedProfile, opts CompileOptions) EnvoyRoutesSpec {
	domains := slices.Clone(prof.Hosts)
	if len(domains) == 0 {
		domains = []string{prof.Domain}
	}

	routes := []EnvoyRouteEntry{
		{
			Name:          "uafg_honeytoken_sticky_divert",
			Action:        ActionShadowDivert,
			TargetCluster: "ouroboros_decoy_cluster",
			TimeoutSeconds: 25,
			Match: EnvoyRouteMatch{
				Prefix: "/",
				Headers: []EnvoyHeaderCond{
					{
						Name:      "authorization",
						SafeRegex: fmt.Sprintf(`.*%s_[A-Za-z0-9_-]{32}.*`, prof.TokenPrefix),
					},
				},
			},
			HeadersToAdd: map[string]string{
				"x-shadow-finding-id": "HONEYTOKEN_STICKY",
			},
		},
		{
			Name:           "uafg_extproc_shadow_divert",
			Action:         ActionShadowDivert,
			TargetCluster:  "ouroboros_decoy_cluster",
			TimeoutSeconds: 25,
			Match: EnvoyRouteMatch{
				Prefix: "/",
				Headers: []EnvoyHeaderCond{
					{
						Name:   "x-ouroboros-divert",
						Prefix: "uafg:",
					},
				},
			},
		},
	}

	for _, f := range doc.Findings {
		if f.ActionClass != ActionShadowDivert && f.ActionClass != ActionVirtualPatch {
			continue
		}
		match := EnvoyRouteMatch{
			Prefix: f.RoutePath,
		}
		if f.Param != "" {
			match.QueryParameters = []EnvoyQueryCond{
				{
					Name:      f.Param,
					SafeRegex: f.ExploitPattern,
				},
			}
		} else if strings.Contains(f.VulnType, "auth_bypass") {
			present := true
			match.Headers = []EnvoyHeaderCond{
				{
					Name:    "authorization",
					Present: &present,
					Invert:  true,
				},
			}
		}

		if f.ActionClass == ActionVirtualPatch {
			routes = append(routes, EnvoyRouteEntry{
				Name:      "uafg_vpatch_" + strings.ToLower(sanitizeFindingTag(f.ID)),
				FindingID: f.ID,
				Action:    ActionVirtualPatch,
				Match:     match,
				DirectResponse: &EnvoyDirectResp{
					Status: 400,
					Body:   `{"error":"invalid_request_parameter"}`,
				},
			})
		} else {
			routes = append(routes, EnvoyRouteEntry{
				Name:           "uafg_shadow_" + strings.ToLower(sanitizeFindingTag(f.ID)),
				FindingID:      f.ID,
				Action:         ActionShadowDivert,
				Match:          match,
				TargetCluster:  "ouroboros_decoy_cluster",
				TimeoutSeconds: 25,
				HeadersToAdd: map[string]string{
					"x-shadow-finding-id": sanitizeFindingTag(f.ID),
				},
			})
		}
	}

	// Default Fail-Open fallback route to real production origin.
	routes = append(routes, EnvoyRouteEntry{
		Name:           "uafg_default_origin_fail_open",
		Action:         "pass_through",
		Match:          EnvoyRouteMatch{Prefix: "/"},
		TargetCluster:  "prod_origin_cluster",
		TimeoutSeconds: 15,
	})

	return EnvoyRoutesSpec{
		SchemaVersion: "envoy-uafg-v1",
		RunID:         doc.RunID,
		TokenPrefix:   prof.TokenPrefix,
		Domains:       domains,
		ExtProcGuidance: EnvoyExtProcSpec{
			FilterName:       "envoy.filters.http.ext_proc",
			GRPCCluster:      "ouroboros_bridge_extproc",
			TimeoutMS:        50,
			FailureModeAllow: true,
			ClearRouteCache:  true,
			DivertHeader:     "x-ouroboros-divert",
			DivertPrefix:     "uafg:",
		},
		Clusters: []EnvoyClusterRef{
			{
				Name:    "ouroboros_decoy_cluster",
				Address: opts.UpstreamAddr,
				Role:    "deception_tarpit",
			},
			{
				Name:    "prod_origin_cluster",
				Address: opts.OriginAddr,
				Role:    "production_origin",
			},
		},
		Routes: routes,
	}
}

func buildMitigations(active []Finding, cut CutResult) []MitigationAction {
	inCut := make(map[string]bool, len(cut.ChokePoints))
	for _, cp := range cut.ChokePoints {
		if cp.FindingID != "" {
			inCut[cp.FindingID] = true
		}
	}

	out := make([]MitigationAction, 0, len(active))
	for _, f := range active {
		ttl := 30
		targets := []string{"defense-plan.json"}
		switch f.ActionClass {
		case ActionShadowDivert:
			ttl = 30
			targets = []string{"scenario.json", "nginx-defense.conf", "envoy-routes.json"}
		case ActionVirtualPatch:
			ttl = 90
			targets = []string{"nginx-defense.conf", "envoy-routes.json"}
		case ActionChokePointCut:
			ttl = 14
			targets = []string{"defense-plan.json", "envoy-routes.json"}
		case ActionCodeFixMandatory:
			ttl = 7
			targets = []string{"defense-plan.json"}
		}
		prio := firstNonEmpty(f.Wave, priorityFromSeverity(f.Severity, inCut[f.ID]))
		summary := fmt.Sprintf("[%s] %s on %s", f.ActionClass, f.VulnType, f.RoutePath)
		if inCut[f.ID] {
			summary += " (min-cut choke point)"
		}
		out = append(out, MitigationAction{
			FindingID:   f.ID,
			AssetID:     f.AssetID,
			Host:        f.Host,
			RoutePath:   f.RoutePath,
			Param:       f.Param,
			ActionClass: f.ActionClass,
			Layer:       layerForAction(f.ActionClass),
			Priority:    prio,
			TTLDays:     ttl,
			Summary:     summary,
			Targets:     targets,
		})
	}
	return out
}

func buildTriageSummary(gate GateResult, active []Finding, retired []RetiredFinding) TriageSummary {
	var accepted, downgraded int
	for _, f := range active {
		if f.Disposition == DispositionDowngraded {
			downgraded++
		} else {
			accepted++
		}
	}
	s := TriageSummary{
		TotalFindings: len(gate.Accepted) + len(gate.Downgraded) + len(gate.Quarantined),
		Accepted:      accepted,
		Downgraded:    downgraded,
		Quarantined:   len(gate.Quarantined),
		Retired:       len(retired),
	}
	for _, f := range active {
		switch f.ActionClass {
		case ActionVirtualPatch:
			s.VirtualPatch++
		case ActionShadowDivert:
			s.ShadowDivert++
		case ActionChokePointCut:
			s.ChokePointCut++
		case ActionCodeFixMandatory:
			s.CodeFixMandatory++
		}
	}
	return s
}

func defaultSOARRules() []SOARRule {
	return []SOARRule{
		{
			Tier:        "L1",
			MatchRules:  []string{"recon_lure_hit", "honeytoken_issued"},
			Severity:    "low",
			Action:      "observe",
			Description: "SIEM/OCSF logging only; never block benign scanners or crawlers.",
		},
		{
			Tier:        "L2",
			MatchRules:  []string{"exploit_probe_captured"},
			Severity:    "medium",
			Action:      "tarpit",
			TTLSeconds:  1800,
			Description: "Increase tarpit jitter profile and monitor source campaign.",
		},
		{
			Tier:        "L3",
			MatchRules:  []string{"honeytoken_redeemed", "stateful_chain_pivot"},
			Severity:    "high",
			Action:      "shadow_divert",
			TTLSeconds:  3600,
			Description: "Pin source IP/token to silent shadow diversion and mark governance item targeted.",
		},
		{
			Tier:        "L4",
			MatchRules:  []string{"multi_worker_correlation", "deep_loop_engaged"},
			Severity:    "critical",
			Action:      "contain",
			TTLSeconds:  86400,
			Description: "Contain correlated worker IPs (subject to 5-min circuit breaker) and elevate governance wave to P0_IMMEDIATE.",
		},
	}
}

func priorityFromSeverity(sev string, isChoke bool) string {
	switch NormalizeSeverity(sev) {
	case "critical", "high":
		return "P0_IMMEDIATE"
	case "medium":
		if isChoke {
			return "P0_IMMEDIATE"
		}
		return "P1_SHORT_TERM"
	default:
		return "P2_LONG_TERM"
	}
}

func checkOpSecZeroLeak(b []byte) error {
	lower := strings.ToLower(string(b))
	for _, term := range opsecForbiddenTerms {
		if strings.Contains(lower, term) {
			return fmt.Errorf("forbidden OpSec marker %q found in emitted scenario.json", term)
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

var opsecForbiddenRegexes = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(opsecForbiddenTerms))
	for i, term := range opsecForbiddenTerms {
		out[i] = regexp.MustCompile("(?i)" + regexp.QuoteMeta(term))
	}
	return out
}()

func scrubOpSecString(s string) string {
	if !containsOpSecTerm(s) {
		return s
	}
	out := s
	for _, re := range opsecForbiddenRegexes {
		out = re.ReplaceAllString(out, "edge")
	}
	return out
}

func brandSlugFromHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimPrefix(h, "www.")
	label := h
	if dot := strings.IndexByte(label, '.'); dot > 0 {
		label = label[:dot]
	}
	label = scrubOpSecString(label)
	slug := sanitizeSlug(label, "edge-ops")
	if len(slug) > 24 {
		slug = strings.TrimRight(slug[:24], "-")
	}
	if len(slug) < 2 {
		return "edge-ops"
	}
	return slug
}

func deriveTokenPrefix(brandSlug string) string {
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
	raw = sanitizeTokenChars(raw)
	if len(raw) > 4 {
		raw = raw[:4]
	}
	if len(raw) < 3 {
		raw = (raw + "app")[:3]
	}
	if strings.HasPrefix(raw, "hl") {
		raw = "ap" + raw[2:]
	}
	return raw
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

func sanitizeSceneText(s string, maxLen int, fallback string) string {
	s = scrubOpSecString(s)
	var b strings.Builder
	for _, r := range s {
		if r == '<' || r == '>' || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	clean := strings.TrimSpace(strings.Join(strings.Fields(b.String()), " "))
	if clean == "" {
		clean = fallback
	}
	runes := []rune(clean)
	if len(runes) > maxLen {
		clean = strings.TrimSpace(string(runes[:maxLen]))
	}
	if clean == "" {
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
	if len(out) < 2 {
		return fallback
	}
	return out
}

func sanitizeCategory(s, fallback string) string {
	s = scrubOpSecString(strings.ToLower(strings.TrimSpace(s)))
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if len(out) > 32 {
		out = strings.TrimRight(out[:32], "_-")
	}
	if len(out) < 2 {
		return fallback
	}
	return out
}

func sanitizeDomain(s string) string {
	s = scrubOpSecString(strings.ToLower(strings.TrimSpace(s)))
	if isValidSceneDomain(s) {
		return s
	}
	return "edge-ops.internal"
}

func isValidSceneDomain(s string) bool {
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

func firstPathSegment(p string) string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return ""
	}
	if idx := strings.IndexByte(trimmed, '/'); idx > 0 {
		trimmed = trimmed[:idx]
	}
	return sanitizeSlug(trimmed, "")
}

func inferPorts(addr string) []int {
	if strings.HasPrefix(strings.ToLower(addr), "http://") {
		return []int{80}
	}
	return []int{443}
}

func inferServerHeader(tech []string) string {
	joined := strings.ToLower(strings.Join(tech, " "))
	switch {
	case strings.Contains(joined, "nginx"):
		return "nginx/1.24.0"
	case strings.Contains(joined, "apache"):
		return "Apache/2.4.58"
	case strings.Contains(joined, "caddy"):
		return "Caddy"
	case strings.Contains(joined, "envoy"):
		return "envoy"
	default:
		return "nginx/1.24.0"
	}
}

func sanitizeNginxComment(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " ")
}

func sanitizeNginxRegex(pat string) string {
	// Escape double quotes, strip newlines and NULs, and drop redundant leading (?i) since Nginx ~* is case-insensitive.
	s := strings.ReplaceAll(pat, "\x00", "")
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
	s = strings.TrimPrefix(s, "(?i)")
	s = strings.ReplaceAll(s, "\"", `\"`)
	if s == "" {
		return `(\.\./|<script)`
	}
	return s
}

func sanitizeNginxPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "/etc/nginx/uafg-dynamic/sticky_shadow_ips.geo"
	}
	return b.String()
}

func sanitizeNginxAddr(addr, fallback string) string {
	var b strings.Builder
	for i := 0; i < len(addr); i++ {
		c := addr[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == ':' || c == '-' || c == '[' || c == ']' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func sanitizeNginxLocation(p string) string {
	if !isValidConcreteRoutePath(p) {
		return ""
	}
	if strings.ContainsAny(p, ";{}'$") {
		return ""
	}
	return p
}

func sanitizeFindingTag(id string) string {
	var b strings.Builder
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "FINDING"
	}
	return b.String()
}

func isSafeNginxIdentifier(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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

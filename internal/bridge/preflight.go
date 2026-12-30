package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	// maxPreflightPolicyBytes mirrors internal/edge.MaxPolicyBytes (8 MiB) without
	// importing internal/edge (preserving the acyclic import DAG).
	maxPreflightPolicyBytes int64 = 8 << 20

	// maxPreflightExploitPatternBytes mirrors internal/edge.MaxExploitPatternBytes.
	maxPreflightExploitPatternBytes = 512
)

// PolicyValidatorFunc validates raw defense-plan.json bytes using an external
// policy loader (e.g. internal/edge.LoadPolicyBytes injected by cmd/ouroboros-bridge)
// while keeping internal/bridge strictly free of any dependency on internal/edge.
type PolicyValidatorFunc func(raw []byte) (virtualPatches int, shadowDiverts int, tokenPrefix string, err error)

// PreflightOptions configures offline preflight verification of a compiled
// ouroboros-bridge output directory.
type PreflightOptions struct {
	GovernancePath  string
	PolicyValidator PolicyValidatorFunc // When nil, falls back to built-in schema + RE2 validation.
	Now             time.Time
}

// PreflightCheck records the deterministic result of one offline preflight gate.
type PreflightCheck struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Skipped bool   `json:"skipped,omitempty"`
	Detail  string `json:"detail"`
}

// PreflightReport summarizes all 8 deterministic offline preflight checks on a
// compiled defense artifact directory.
type PreflightReport struct {
	Dir            string           `json:"dir"`
	Passed         bool             `json:"passed"`
	WorldID        string           `json:"world_id,omitempty"`
	TokenPrefix    string           `json:"token_prefix,omitempty"`
	VirtualPatches int              `json:"virtual_patches"`
	ShadowDiverts  int              `json:"shadow_diverts"`
	Checks         []PreflightCheck `json:"checks"`
	Errors         []string         `json:"errors,omitempty"`
}

var (
	rePreflightTokenPrefix    = regexp.MustCompile(`(?:^|[^a-z0-9_])([a-z0-9]{2,8})_\[A-Za-z0-9_-\]\{32\}`)
	reNginxUpstreamDecoy      = regexp.MustCompile(`\bupstream\s+ouroboros_decoy_upstream\s*\{`)
	reNginxUpstreamOrigin     = regexp.MustCompile(`\bupstream\s+prod_app_origin\s*\{`)
	reNginxShadowDivertLoc    = regexp.MustCompile(`\blocation\s+\^~\s+/__shadow_divert/\s*\{`)
	reNginxRootLoc            = regexp.MustCompile(`\blocation\s+/\s*\{`)
	reNginxInternalDirective  = regexp.MustCompile(`\binternal\s*;`)
	reNginxXFFRemoteAddr      = regexp.MustCompile(`\bproxy_set_header\s+X-Forwarded-For\s+\$remote_addr\s*;`)
	reNginxProxyPassOrigin    = regexp.MustCompile(`\bproxy_pass\s+https?://prod_app_origin\s*;`)
)

// PreflightDir runs all 8 deterministic offline validation gates against a
// compiled ouroboros-bridge output directory. All file reads reject symlinks
// via Lstat and enforce strict size bounds.
func PreflightDir(dir string, opts PreflightOptions) (*PreflightReport, error) {
	trimmedDir := strings.TrimSpace(dir)
	if trimmedDir == "" {
		return nil, errors.New("preflight directory is required")
	}
	info, err := os.Lstat(trimmedDir)
	if err != nil {
		return nil, fmt.Errorf("stat preflight directory %q: %w", trimmedDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("preflight directory %q must not be a symlink", trimmedDir)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("preflight path %q must be a directory", trimmedDir)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	rep := &PreflightReport{
		Dir:    trimmedDir,
		Checks: make([]PreflightCheck, 0, 8),
	}

	// Read core artifact files once with symlink rejection and bounded sizes.
	scenarioPath := filepath.Join(trimmedDir, "scenario.json")
	planPath := filepath.Join(trimmedDir, "defense-plan.json")
	envoyPath := filepath.Join(trimmedDir, "envoy-routes.json")
	nginxPath := filepath.Join(trimmedDir, "nginx-defense.conf")

	scenarioBytes, scenarioReadErr := readNoSymlinkFileBounded(scenarioPath, scene.MaxConfigBytes)
	planBytes, planReadErr := readNoSymlinkFileBounded(planPath, maxPreflightPolicyBytes)
	envoyBytes, envoyReadErr := readNoSymlinkFileBounded(envoyPath, MaxIngestBytes)
	nginxBytes, nginxReadErr := readNoSymlinkFileBounded(nginxPath, MaxIngestBytes)

	var (
		world           *scene.World
		plan            *DefensePlan
		planTokenPrefix string
		envoySpec       *EnvoyRoutesSpec
	)

	// Check 1: scenario_compile
	c1 := PreflightCheck{Name: "scenario_compile"}
	switch {
	case scenarioReadErr != nil:
		c1.Detail = fmt.Sprintf("read scenario.json: %v", scenarioReadErr)
	case !utf8.Valid(scenarioBytes):
		c1.Detail = "scenario.json is not valid UTF-8"
	case len(scenarioBytes) > scene.MaxConfigBytes:
		c1.Detail = fmt.Sprintf("scenario.json size %d exceeds %d byte limit", len(scenarioBytes), scene.MaxConfigBytes)
	default:
		if opErr := checkOpSecZeroLeak(scenarioBytes); opErr != nil {
			c1.Detail = opErr.Error()
		} else if w, compErr := scene.Compile(scenarioBytes); compErr != nil {
			c1.Detail = fmt.Sprintf("scene.Compile failed: %v", compErr)
		} else {
			world = w
			rep.WorldID = w.ID()
			rep.TokenPrefix = w.TokenPrefix()
			c1.Passed = true
			c1.Detail = fmt.Sprintf("world=%s size=%dB token_prefix=%s services=%d lures=%d",
				w.ID(), len(scenarioBytes), w.TokenPrefix(), len(w.Services()), len(w.CustomLures()))
		}
	}
	rep.Checks = append(rep.Checks, c1)

	// Check 2: defense_plan_policy
	c2 := PreflightCheck{Name: "defense_plan_policy"}
	validator := opts.PolicyValidator
	if validator == nil {
		validator = defaultPolicyValidator
	}
	switch {
	case planReadErr != nil:
		c2.Detail = fmt.Sprintf("read defense-plan.json: %v", planReadErr)
	case !utf8.Valid(planBytes):
		c2.Detail = "defense-plan.json is not valid UTF-8"
	default:
		vp, sd, pfx, valErr := validator(planBytes)
		if valErr != nil {
			c2.Detail = fmt.Sprintf("policy validation failed: %v", valErr)
		} else {
			var parsed DefensePlan
			if err := json.Unmarshal(planBytes, &parsed); err != nil {
				c2.Detail = fmt.Sprintf("decode defense-plan.json: %v", err)
			} else {
				plan = &parsed
				planTokenPrefix = strings.TrimSpace(pfx)
				rep.VirtualPatches = vp
				rep.ShadowDiverts = sd
				c2.Passed = true
				c2.Detail = fmt.Sprintf("schema=%s run_id=%s virtual_patches=%d shadow_diverts=%d",
					parsed.SchemaVersion, parsed.RunID, vp, sd)
			}
		}
	}
	rep.Checks = append(rep.Checks, c2)

	// If validator failed, still attempt best-effort DefensePlan decode for manifest/governance diagnostics.
	if plan == nil && planReadErr == nil && utf8.Valid(planBytes) {
		var parsed DefensePlan
		if err := json.Unmarshal(planBytes, &parsed); err == nil {
			plan = &parsed
		}
	}

	// Check 3: artifact_manifest
	c3 := PreflightCheck{Name: "artifact_manifest"}
	if plan == nil {
		c3.Detail = "cannot verify artifact manifest: defense-plan.json unreadable or invalid"
	} else if len(plan.Artifacts) == 0 {
		c3.Detail = "defense-plan.json contains no artifact SHA-256 manifest entries"
	} else {
		requiredArtifacts := []string{"scenario.json", "nginx-defense.conf", "envoy-routes.json"}
		cachedBytes := map[string][]byte{
			"scenario.json":      scenarioBytes,
			"nginx-defense.conf": nginxBytes,
			"envoy-routes.json":  envoyBytes,
		}
		cachedErrs := map[string]error{
			"scenario.json":      scenarioReadErr,
			"nginx-defense.conf": nginxReadErr,
			"envoy-routes.json":  envoyReadErr,
		}
		var manifestErrs []string
		for _, req := range requiredArtifacts {
			if strings.TrimSpace(plan.Artifacts[req]) == "" {
				manifestErrs = append(manifestErrs, fmt.Sprintf("missing digest for %s", req))
			}
		}
		verified := 0
		for _, name := range sortedKeys(plan.Artifacts) {
			expected := strings.TrimSpace(plan.Artifacts[name])
			if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) {
				manifestErrs = append(manifestErrs, fmt.Sprintf("invalid manifest artifact name %q", name))
				continue
			}
			if expected == "" {
				manifestErrs = append(manifestErrs, fmt.Sprintf("empty SHA-256 digest for %s", name))
				continue
			}
			var raw []byte
			var readErr error
			if b, ok := cachedBytes[name]; ok {
				raw = b
				readErr = cachedErrs[name]
			} else {
				raw, readErr = readNoSymlinkFileBounded(filepath.Join(trimmedDir, name), MaxIngestBytes)
			}
			if readErr != nil {
				manifestErrs = append(manifestErrs, fmt.Sprintf("read %s: %v", name, readErr))
				continue
			}
			actual := sha256Hex(raw)
			if !strings.EqualFold(actual, expected) {
				manifestErrs = append(manifestErrs, fmt.Sprintf("%s SHA-256 mismatch (expected %s, got %s)",
					name, shortHex(expected), shortHex(actual)))
				continue
			}
			verified++
		}
		if len(manifestErrs) > 0 {
			c3.Detail = strings.Join(manifestErrs, "; ")
		} else {
			c3.Passed = true
			c3.Detail = fmt.Sprintf("verified %d artifact SHA-256 digest(s)", verified)
		}
	}
	rep.Checks = append(rep.Checks, c3)

	// Parse envoy-routes.json for Checks 4 and 5.
	var envoyParseErr error
	if envoyReadErr == nil {
		if !utf8.Valid(envoyBytes) {
			envoyParseErr = errors.New("envoy-routes.json is not valid UTF-8")
		} else {
			var spec EnvoyRoutesSpec
			if err := json.Unmarshal(envoyBytes, &spec); err != nil {
				envoyParseErr = fmt.Errorf("decode envoy-routes.json: %w", err)
			} else {
				envoySpec = &spec
			}
		}
	} else {
		envoyParseErr = fmt.Errorf("read envoy-routes.json: %w", envoyReadErr)
	}

	// Check 4: token_prefix_consistency
	c4 := checkTokenPrefixConsistency(world, envoySpec, envoyParseErr, nginxBytes, nginxReadErr, planTokenPrefix)
	rep.Checks = append(rep.Checks, c4)

	// Check 5: envoy_routes
	c5 := checkEnvoyRoutes(envoySpec, envoyParseErr)
	rep.Checks = append(rep.Checks, c5)

	// Check 6: nginx_defense_conf
	c6 := checkNginxDefenseConf(nginxBytes, nginxReadErr)
	rep.Checks = append(rep.Checks, c6)

	// Check 7: governance_optional
	c7 := checkGovernanceOptional(trimmedDir, opts.GovernancePath, plan, now)
	rep.Checks = append(rep.Checks, c7)

	// Check 8: federation_mesh_optional
	c8 := checkFederationMeshOptional(trimmedDir, plan)
	rep.Checks = append(rep.Checks, c8)

	allPassed := true
	for _, c := range rep.Checks {
		if !c.Passed {
			allPassed = false
			rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %s", c.Name, c.Detail))
		}
	}
	rep.Passed = allPassed

	return rep, nil
}

// FormatText returns a deterministic human-readable summary of all preflight checks.
func (r *PreflightReport) FormatText() string {
	var b strings.Builder
	status := "FAIL"
	if r.Passed {
		status = "PASS"
	}
	fmt.Fprintf(&b, "Preflight %s · dir=%s", status, r.Dir)
	if r.WorldID != "" {
		fmt.Fprintf(&b, " · world=%s", r.WorldID)
	}
	if r.TokenPrefix != "" {
		fmt.Fprintf(&b, " · token_prefix=%s", r.TokenPrefix)
	}
	fmt.Fprintf(&b, " · virtual_patches=%d shadow_diverts=%d\n", r.VirtualPatches, r.ShadowDiverts)
	for _, c := range r.Checks {
		tag := "FAIL"
		if c.Passed && c.Skipped {
			tag = "SKIP"
		} else if c.Passed {
			tag = "PASS"
		}
		fmt.Fprintf(&b, "  [%s] %s: %s\n", tag, c.Name, c.Detail)
	}
	return b.String()
}

func checkTokenPrefixConsistency(
	world *scene.World,
	envoySpec *EnvoyRoutesSpec,
	envoyErr error,
	nginxBytes []byte,
	nginxErr error,
	planTokenPrefix string,
) PreflightCheck {
	c := PreflightCheck{Name: "token_prefix_consistency"}
	if world == nil {
		c.Detail = "cannot verify token_prefix: scenario.json did not compile"
		return c
	}
	expected := strings.TrimSpace(world.TokenPrefix())
	if expected == "" {
		c.Detail = "scenario.json token_prefix is empty"
		return c
	}

	var mismatches []string

	// Verify envoy-routes.json token_prefix and safe_regex consistency.
	if envoyErr != nil || envoySpec == nil {
		mismatches = append(mismatches, fmt.Sprintf("envoy-routes.json unavailable (%v)", envoyErr))
	} else {
		if strings.TrimSpace(envoySpec.TokenPrefix) != expected {
			mismatches = append(mismatches, fmt.Sprintf("envoy-routes.json token_prefix=%q != scenario %q",
				envoySpec.TokenPrefix, expected))
		}
		foundEnvoyRegex := false
		for _, r := range envoySpec.Routes {
			for _, h := range r.Match.Headers {
				if h.SafeRegex == "" {
					continue
				}
				for _, m := range rePreflightTokenPrefix.FindAllStringSubmatch(h.SafeRegex, -1) {
					foundEnvoyRegex = true
					if m[1] != expected {
						mismatches = append(mismatches, fmt.Sprintf("envoy route %q header regex prefix=%q != %q", r.Name, m[1], expected))
					}
				}
			}
			for _, q := range r.Match.QueryParameters {
				if q.SafeRegex == "" {
					continue
				}
				for _, m := range rePreflightTokenPrefix.FindAllStringSubmatch(q.SafeRegex, -1) {
					foundEnvoyRegex = true
					if m[1] != expected {
						mismatches = append(mismatches, fmt.Sprintf("envoy route %q query regex prefix=%q != %q", r.Name, m[1], expected))
					}
				}
			}
		}
		if !foundEnvoyRegex {
			mismatches = append(mismatches, fmt.Sprintf("envoy-routes.json missing sticky honeytoken regex for %s_[A-Za-z0-9_-]{32}", expected))
		}
	}

	// Verify nginx-defense.conf sticky honeytoken map regex consistency.
	if nginxErr != nil {
		mismatches = append(mismatches, fmt.Sprintf("nginx-defense.conf unavailable (%v)", nginxErr))
	} else {
		activeNginx := stripNginxComments(nginxBytes)
		nginxMatches := rePreflightTokenPrefix.FindAllStringSubmatch(activeNginx, -1)
		if len(nginxMatches) == 0 {
			mismatches = append(mismatches, fmt.Sprintf("nginx-defense.conf missing sticky honeytoken pattern %s_[A-Za-z0-9_-]{32}", expected))
		}
		for _, m := range nginxMatches {
			if m[1] != expected {
				mismatches = append(mismatches, fmt.Sprintf("nginx-defense.conf token_prefix=%q != scenario %q", m[1], expected))
			}
		}
	}

	// Verify optional defense-plan.json token_prefix if explicitly set.
	if planTokenPrefix != "" && planTokenPrefix != expected {
		mismatches = append(mismatches, fmt.Sprintf("defense-plan.json token_prefix=%q != scenario %q", planTokenPrefix, expected))
	}

	if len(mismatches) > 0 {
		c.Detail = strings.Join(mismatches, "; ")
		return c
	}
	c.Passed = true
	if planTokenPrefix != "" {
		c.Detail = fmt.Sprintf("token_prefix=%q consistent across scenario, envoy, nginx, and defense-plan", expected)
	} else {
		c.Detail = fmt.Sprintf("token_prefix=%q consistent across scenario, envoy, and nginx", expected)
	}
	return c
}

func checkEnvoyRoutes(spec *EnvoyRoutesSpec, parseErr error) PreflightCheck {
	c := PreflightCheck{Name: "envoy_routes"}
	if parseErr != nil || spec == nil {
		c.Detail = fmt.Sprintf("%v", parseErr)
		return c
	}
	var errs []string
	if strings.TrimSpace(spec.SchemaVersion) == "" {
		errs = append(errs, "missing schema_version")
	}
	if len(spec.Clusters) < 2 {
		errs = append(errs, fmt.Sprintf("expected >= 2 clusters, got %d", len(spec.Clusters)))
	}
	if !spec.ExtProcGuidance.FailureModeAllow {
		errs = append(errs, "ext_proc_guidance.failure_mode_allow must be true")
	}

	hasFailOpenRoot := false
	regexCount := 0
	for i, r := range spec.Routes {
		if r.Match.Prefix == "/" &&
			len(r.Match.Headers) == 0 &&
			len(r.Match.QueryParameters) == 0 &&
			r.DirectResponse == nil &&
			strings.TrimSpace(r.TargetCluster) != "" &&
			strings.EqualFold(strings.TrimSpace(r.Action), "pass_through") {
			hasFailOpenRoot = true
		}
		for _, h := range r.Match.Headers {
			if h.SafeRegex != "" {
				regexCount++
				if _, err := regexp.Compile(h.SafeRegex); err != nil {
					errs = append(errs, fmt.Sprintf("route[%d] (%s) header %q invalid RE2: %v", i, r.Name, h.Name, err))
				}
			}
		}
		for _, q := range r.Match.QueryParameters {
			if q.SafeRegex != "" {
				regexCount++
				if _, err := regexp.Compile(q.SafeRegex); err != nil {
					errs = append(errs, fmt.Sprintf("route[%d] (%s) query %q invalid RE2: %v", i, r.Name, q.Name, err))
				}
			}
		}
	}
	if !hasFailOpenRoot {
		errs = append(errs, "missing default '/' fail-open pass_through route")
	}

	if len(errs) > 0 {
		c.Detail = strings.Join(errs, "; ")
		return c
	}
	c.Passed = true
	c.Detail = fmt.Sprintf("schema=%s clusters=%d routes=%d regexes=%d failure_mode_allow=true",
		spec.SchemaVersion, len(spec.Clusters), len(spec.Routes), regexCount)
	return c
}

func checkNginxDefenseConf(raw []byte, readErr error) PreflightCheck {
	c := PreflightCheck{Name: "nginx_defense_conf"}
	if readErr != nil {
		c.Detail = fmt.Sprintf("read nginx-defense.conf: %v", readErr)
		return c
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		c.Detail = "nginx-defense.conf is empty"
		return c
	}
	if !utf8.Valid(raw) {
		c.Detail = "nginx-defense.conf is not valid UTF-8"
		return c
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		c.Detail = "nginx-defense.conf contains NUL byte"
		return c
	}
	if err := checkNginxBracesBalanced(raw); err != nil {
		c.Detail = err.Error()
		return c
	}

	var errs []string
	active := stripNginxComments(raw)
	activeLower := strings.ToLower(active)
	if strings.Contains(activeLower, "x-ouroboros-") || strings.Contains(activeLower, "$http_x_ouroboros_") {
		errs = append(errs, "forbidden X-Ouroboros- header detected")
	}

	if !reNginxUpstreamDecoy.MatchString(active) {
		errs = append(errs, "missing upstream ouroboros_decoy_upstream")
	}
	if !reNginxUpstreamOrigin.MatchString(active) {
		errs = append(errs, "missing upstream prod_app_origin")
	}

	shadowBlock, hasShadow := extractNginxBlock(active, reNginxShadowDivertLoc)
	if !hasShadow {
		errs = append(errs, "missing location ^~ /__shadow_divert/ block")
	} else {
		if !reNginxInternalDirective.MatchString(shadowBlock) {
			errs = append(errs, "location ^~ /__shadow_divert/ missing internal; directive")
		}
		if !reNginxXFFRemoteAddr.MatchString(shadowBlock) {
			errs = append(errs, "location ^~ /__shadow_divert/ missing proxy_set_header X-Forwarded-For $remote_addr;")
		}
	}

	rootBlock, hasRoot := extractNginxBlock(active, reNginxRootLoc)
	if !hasRoot {
		errs = append(errs, "missing default location / block")
	} else if !reNginxProxyPassOrigin.MatchString(rootBlock) {
		errs = append(errs, "location / does not proxy_pass to prod_app_origin")
	}

	if len(errs) > 0 {
		c.Detail = strings.Join(errs, "; ")
		return c
	}
	c.Passed = true
	c.Detail = fmt.Sprintf("valid UTF-8 (%dB), balanced braces, fail-open origin + internal shadow divert verified, zero X-Ouroboros- headers", len(raw))
	return c
}

func checkGovernanceOptional(dir, explicitGovPath string, plan *DefensePlan, now time.Time) PreflightCheck {
	c := PreflightCheck{Name: "governance_optional"}
	govPath := strings.TrimSpace(explicitGovPath)
	if govPath == "" {
		candidate := filepath.Join(dir, "governance.json")
		if _, err := os.Lstat(candidate); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				c.Passed = true
				c.Skipped = true
				c.Detail = "no governance.json provided or present in output directory"
				return c
			}
			c.Detail = fmt.Sprintf("stat %s: %v", candidate, err)
			return c
		}
		govPath = candidate
	}

	gov, err := LoadGovernanceFile(govPath)
	if err != nil {
		c.Detail = fmt.Sprintf("load governance %s: %v", govPath, err)
		return c
	}
	if plan == nil {
		c.Detail = "cannot verify governance retirement against unreadable defense-plan.json"
		return c
	}

	var stale []string
	for _, f := range plan.UAFG.Findings {
		if strings.EqualFold(strings.TrimSpace(f.Disposition), DispositionQuarantined) {
			continue
		}
		if rf, retired := evaluateFindingRetirement(f, gov, now); retired {
			stale = append(stale, fmt.Sprintf("%s(%s)", f.ID, rf.Status))
		}
	}
	if len(stale) > 0 {
		c.Detail = fmt.Sprintf("defense-plan.json contains %d stale active finding(s) retired by governance: %s",
			len(stale), strings.Join(stale, ", "))
		return c
	}

	c.Passed = true
	c.Detail = fmt.Sprintf("governance %s valid (%d item(s)); 0 stale active findings in defense-plan.json",
		govPath, len(gov.Items))
	return c
}

func checkFederationMeshOptional(dir string, plan *DefensePlan) PreflightCheck {
	c := PreflightCheck{Name: "federation_mesh_optional"}
	meshPath := filepath.Join(dir, FederationMeshArtifactName)

	declaredDigest := ""
	if plan != nil && plan.Artifacts != nil {
		declaredDigest = strings.TrimSpace(plan.Artifacts[FederationMeshArtifactName])
	}

	_, lstatErr := os.Lstat(meshPath)
	if declaredDigest == "" && errors.Is(lstatErr, os.ErrNotExist) {
		c.Passed = true
		c.Skipped = true
		c.Detail = "no federation-mesh.json present or declared in defense-plan.json"
		return c
	}
	if lstatErr != nil {
		c.Detail = fmt.Sprintf("stat %s: %v", FederationMeshArtifactName, lstatErr)
		return c
	}

	raw, readErr := readNoSymlinkFileBounded(meshPath, MaxIngestBytes)
	if readErr != nil {
		c.Detail = fmt.Sprintf("read %s: %v", FederationMeshArtifactName, readErr)
		return c
	}

	var errs []string
	spec, valErr := ValidateFederationMeshBytes(raw)
	if valErr != nil {
		errs = append(errs, valErr.Error())
	}

	if plan == nil {
		errs = append(errs, "cannot verify SHA-256: defense-plan.json unreadable or invalid")
	} else if declaredDigest == "" {
		errs = append(errs, fmt.Sprintf("%s present on disk but missing from defense-plan.json artifacts manifest", FederationMeshArtifactName))
	} else {
		actual := sha256Hex(raw)
		if !strings.EqualFold(actual, declaredDigest) {
			errs = append(errs, fmt.Sprintf("%s SHA-256 mismatch (expected %s, got %s)",
				FederationMeshArtifactName, shortHex(declaredDigest), shortHex(actual)))
		}
	}

	if len(errs) > 0 {
		c.Detail = strings.Join(errs, "; ")
		return c
	}

	c.Passed = true
	c.Detail = fmt.Sprintf("schema=%s nodes=%d pool_size=%d sha256=%s",
		spec.SchemaVersion, len(spec.Nodes), len(spec.Nodes), shortHex(declaredDigest))
	return c
}

// checkNginxBracesBalanced verifies that { and } braces in nginx configuration
// are strictly balanced while ignoring # line comments and single/double-quoted strings.
func checkNginxBracesBalanced(src []byte) error {
	depth := 0
	blocks := 0
	inComment := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inComment {
			if c == '\n' {
				inComment = false
			}
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '#':
			inComment = true
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '{':
			depth++
			blocks++
		case '}':
			depth--
			if depth < 0 {
				return errors.New("nginx-defense.conf has unmatched closing brace '}'")
			}
		}
	}
	if inSingle || inDouble {
		return errors.New("nginx-defense.conf has unterminated quoted string")
	}
	if depth != 0 {
		return fmt.Errorf("nginx-defense.conf has %d unclosed brace(s)", depth)
	}
	if blocks == 0 {
		return errors.New("nginx-defense.conf contains no configuration blocks")
	}
	return nil
}

// stripNginxComments removes # comments outside single/double-quoted strings,
// preserving newlines so line-oriented patterns remain well-formed.
func stripNginxComments(src []byte) string {
	var b strings.Builder
	b.Grow(len(src))
	inComment := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inComment {
			if c == '\n' {
				inComment = false
				b.WriteByte('\n')
			}
			continue
		}
		if inDouble {
			b.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			b.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '#':
			inComment = true
		case '"':
			inDouble = true
			b.WriteByte(c)
		case '\'':
			inSingle = true
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// extractNginxBlock extracts the interior body of the first block matching headerRe
// (whose match ends with '{') in comment-stripped nginx config text.
func extractNginxBlock(active string, headerRe *regexp.Regexp) (string, bool) {
	loc := headerRe.FindStringIndex(active)
	if loc == nil {
		return "", false
	}
	start := loc[1]
	depth := 1
	inSingle := false
	inDouble := false
	escaped := false
	for i := start; i < len(active); i++ {
		c := active[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return active[start:i], true
			}
		}
	}
	return "", false
}

// defaultPolicyValidator performs built-in schema, allowlist CIDR, route path,
// token_prefix, and RE2 exploit_pattern validation when PreflightOptions.PolicyValidator is nil.
func defaultPolicyValidator(raw []byte) (virtualPatches int, shadowDiverts int, tokenPrefix string, err error) {
	if len(raw) == 0 {
		return 0, 0, "", errors.New("empty defense-plan.json")
	}
	if int64(len(raw)) > maxPreflightPolicyBytes {
		return 0, 0, "", fmt.Errorf("size %d exceeds %d byte limit", len(raw), maxPreflightPolicyBytes)
	}
	if !utf8.Valid(raw) {
		return 0, 0, "", errors.New("input is not valid UTF-8")
	}

	var env struct {
		DefensePlan
		TokenPrefix string   `json:"token_prefix,omitempty"`
		Allowlist   []string `json:"allowlist,omitempty"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return 0, 0, "", fmt.Errorf("decode defense-plan JSON: %w", err)
	}
	if strings.TrimSpace(env.SchemaVersion) == "" {
		return 0, 0, "", errors.New("missing schema_version")
	}

	for _, entry := range env.Allowlist {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || p.Addr().Zone() != "" {
				return 0, 0, "", fmt.Errorf("invalid allowlist CIDR %q", s)
			}
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return 0, 0, "", fmt.Errorf("invalid allowlist IP %q", s)
			}
		}
	}

	prefix := strings.TrimSpace(env.TokenPrefix)
	if prefix != "" && !validPreflightTokenPrefix(prefix) {
		return 0, 0, "", fmt.Errorf("invalid token_prefix %q", prefix)
	}

	for i, f := range env.UAFG.Findings {
		if strings.EqualFold(strings.TrimSpace(f.Disposition), DispositionQuarantined) {
			continue
		}
		action := strings.ToLower(strings.TrimSpace(f.ActionClass))
		if action != ActionVirtualPatch && action != ActionShadowDivert {
			continue
		}
		routePath := strings.TrimSpace(f.RoutePath)
		if routePath == "" || !strings.HasPrefix(routePath, "/") {
			return 0, 0, "", fmt.Errorf("finding[%d] (%s) has invalid route_path %q", i, f.ID, f.RoutePath)
		}
		for strings.Contains(routePath, "//") {
			routePath = strings.ReplaceAll(routePath, "//", "/")
		}
		if len(routePath) > 1 {
			routePath = strings.TrimRight(routePath, "/")
			if routePath == "" {
				routePath = "/"
			}
		}
		if len(f.ExploitPattern) > maxPreflightExploitPatternBytes {
			return 0, 0, "", fmt.Errorf("finding[%d] (%s) exploit_pattern exceeds %d bytes", i, f.ID, maxPreflightExploitPatternBytes)
		}
		var re *regexp.Regexp
		if f.ExploitPattern != "" {
			re, err = regexp.Compile(f.ExploitPattern)
			if err != nil {
				return 0, 0, "", fmt.Errorf("finding[%d] (%s) invalid exploit_pattern: %w", i, f.ID, err)
			}
		}
		if action == ActionVirtualPatch && routePath == "/" && re == nil {
			return 0, 0, "", fmt.Errorf("finding[%d] (%s) virtual_patch on root path requires exploit_pattern", i, f.ID)
		}
		if action == ActionVirtualPatch {
			virtualPatches++
		} else {
			shadowDiverts++
		}
	}

	return virtualPatches, shadowDiverts, prefix, nil
}

func validPreflightTokenPrefix(s string) bool {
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

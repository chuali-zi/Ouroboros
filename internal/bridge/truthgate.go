package bridge

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// GateResult aggregates deterministic TruthGate (TG-01..TG-06) outcomes.
type GateResult struct {
	Accepted    []Finding    `json:"accepted"`
	Downgraded  []Finding    `json:"downgraded,omitempty"`
	Quarantined []Finding    `json:"quarantined,omitempty"`
	Audit       []TruthAudit `json:"audit"`
	HasFatal    bool         `json:"has_fatal"`
}

// ActiveFindings returns all non-quarantined findings (accepted + downgraded) in deterministic order.
func (g GateResult) ActiveFindings() []Finding {
	out := make([]Finding, 0, len(g.Accepted)+len(g.Downgraded))
	out = append(out, g.Accepted...)
	out = append(out, g.Downgraded...)
	return out
}

var (
	reDoubleBrace = regexp.MustCompile(`\{\{[^}]+\}\}`)
	reTBDMarker   = regexp.MustCompile(`(?i)\b(?:TBD|TODO|FIXME)\b`)
	reAngleToken  = regexp.MustCompile(`<[^<>\r\n&;]{1,64}>`)
	reURLInText   = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%<>{}-]+`)
	reMethodPath  = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?:https?://[^/\s]+|\.\.\.)?(/[A-Za-z0-9._~/%@!$&'()*+,;=:<>{}-]*)`)
	reVisitPath   = regexp.MustCompile(`(?:访问|请求|路径|endpoint|path|route)[:：\s]+(?:https?://[^/\s]+)?(/[A-Za-z0-9._~/%@!$&'()*+,;=:<>{}-]*)`)
	reParamArray  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_-]{0,47})\[\]`)
	reQueryParam  = regexp.MustCompile(`[?&]([A-Za-z_][A-Za-z0-9_-]{0,47})(?:\[\]|%5[bB]%5[dD])?=`)
)

// knownHTMLTags prevents legitimate XSS PoC payloads (e.g. <script>, <img src=...>)
// from being misclassified as unresolved report template placeholders.
var knownHTMLTags = map[string]bool{
	"script": true, "img": true, "svg": true, "iframe": true, "body": true,
	"input": true, "div": true, "span": true, "style": true, "object": true,
	"embed": true, "form": true, "a": true, "p": true, "br": true, "hr": true,
	"meta": true, "link": true, "details": true, "video": true, "audio": true,
	"math": true, "html": true, "head": true, "title": true, "center": true,
	"pre": true, "code": true, "marquee": true, "button": true, "select": true,
	"textarea": true, "table": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true,
}

// RunTruthGate evaluates every raw finding through the 6 deterministic anti-hallucination
// rules TG-01..TG-06 and returns separated Accepted, Downgraded, Quarantined, and Audit views.
func RunTruthGate(raw *RawAssessment) GateResult {
	var res GateResult
	if raw == nil {
		return res
	}

	assetHost := make(map[string]string, len(raw.Assets))
	for _, a := range raw.Assets {
		if h := extractHostname(a.AddressOrPath); h != "" && a.ID != "" {
			assetHost[a.ID] = h
		}
	}

	reviewerOK := hasReviewerApproval(raw.Tasks)

	for _, rf := range raw.Findings {
		f, audit := evaluateFinding(rf, assetHost, reviewerOK)
		res.Audit = append(res.Audit, audit)
		switch f.Disposition {
		case DispositionAccepted:
			res.Accepted = append(res.Accepted, f)
		case DispositionDowngraded:
			res.Downgraded = append(res.Downgraded, f)
		default:
			res.Quarantined = append(res.Quarantined, f)
			res.HasFatal = true
		}
	}
	return res
}

func evaluateFinding(rf RawFinding, assetHost map[string]string, reviewerOK bool) (Finding, TruthAudit) {
	evCount := rf.EvidenceCount
	if len(rf.Evidence) > evCount {
		evCount = len(rf.Evidence)
	}

	host := firstNonEmpty(extractHostname(rf.Host), extractHostname(rf.Location), assetHost[rf.AssetID])
	locPath, locParam := extractPathAndParam(rf.Location, rf.ExplicitPath, rf.ExplicitParam)
	stepPaths := extractPathsFromTexts(rf.Steps)
	evPaths := extractPathsFromEvidence(rf.Evidence)

	routePath := locPath
	if routePath == "" && len(stepPaths) > 0 {
		routePath = stepPaths[0]
	}
	param := locParam
	if param == "" {
		param = extractParamFromTexts(rf.Steps)
	}
	if param == "" {
		param = extractParamFromTexts([]string{rf.Title, rf.Description})
	}

	methods := slices.Clone(rf.Methods)
	if len(methods) == 0 {
		methods = inferHTTPMethods(rf.Steps, rf.Location)
	}
	if len(methods) == 0 {
		methods = []string{"GET"}
	}

	f := Finding{
		ID:                rf.ID,
		Title:             rf.Title,
		Severity:          NormalizeSeverity(rf.Severity),
		Confidence:        strings.ToLower(strings.TrimSpace(rf.Confidence)),
		VulnType:          strings.ToLower(strings.TrimSpace(rf.VulnType)),
		CWE:               slices.Clone(rf.CWE),
		CVSS:              rf.CVSS,
		AssetID:           rf.AssetID,
		Host:              host,
		RoutePath:         routePath,
		Param:             param,
		Methods:           methods,
		RawLocation:       rf.Location,
		Wave:              rf.Wave,
		Owner:             rf.Owner,
		CompletenessTier:  rf.CompletenessTier,
		POCVerified:       rf.POCVerified,
		EvidenceCount:     evCount,
		ReviewerSigned:    rf.ReviewerSigned || reviewerOK,
		BoundaryGuardCode: rf.BoundaryGuardCode,
	}

	audit := TruthAudit{
		FindingID: rf.ID,
	}
	addRule := func(rule, reason string) {
		if !slices.Contains(audit.RulesFired, rule) {
			audit.RulesFired = append(audit.RulesFired, rule)
		}
		audit.Reasons = append(audit.Reasons, reason)
		f.Reasons = append(f.Reasons, reason)
	}

	quarantine := func(rule, reason string) (Finding, TruthAudit) {
		addRule(rule, reason)
		f.Disposition = DispositionQuarantined
		f.ActionClass = ""
		audit.Disposition = DispositionQuarantined
		return f, audit
	}

	// TG-02 (always runs first so non-full_context AI-synthesized guards are stripped regardless of later verdict).
	if strings.ToLower(strings.TrimSpace(rf.CompletenessTier)) != "full_context" {
		if rf.BoundaryGuardCode != "" || rf.PermanentFixDiff != "" {
			f.BoundaryGuardCode = ""
			f.BoundaryGuardStripped = true
			audit.StrippedGuard = true
			addRule("TG-02", fmt.Sprintf("completeness_tier=%q != full_context: stripped unverified boundary guard snippet", rf.CompletenessTier))
		}
	}

	// TG-01: Quarantine placeholder templates (<...>, {{...}}, TBD, TODO, FIXME) in
	// path, param, or unanchored steps (allowing concrete verified PoC steps when
	// location summary text merely mentions <payload>).
	if ph := findPlaceholders(routePath); len(ph) > 0 {
		return quarantine("TG-01", fmt.Sprintf("placeholder template %q detected in route path %q", ph[0], routePath))
	}
	if ph := findPlaceholders(param); len(ph) > 0 {
		return quarantine("TG-01", fmt.Sprintf("placeholder template %q detected in parameter %q", ph[0], param))
	}
	if len(rf.Steps) > 0 {
		concreteSteps := 0
		primaryPlaceholder := ""
		anyPlaceholder := ""
		for _, step := range rf.Steps {
			ph := findPlaceholders(step)
			if len(ph) == 0 {
				concreteSteps++
				continue
			}
			if anyPlaceholder == "" {
				anyPlaceholder = ph[0]
			}
			if !isNegativeControlStep(step) && primaryPlaceholder == "" {
				primaryPlaceholder = ph[0]
			}
		}
		if concreteSteps == 0 && anyPlaceholder != "" {
			return quarantine("TG-01", fmt.Sprintf("placeholder template %q in reproduction steps with no concrete PoC step", anyPlaceholder))
		}
		if primaryPlaceholder != "" {
			return quarantine("TG-01", fmt.Sprintf("placeholder template %q in primary reproduction step", primaryPlaceholder))
		}
	} else {
		// No reproduction steps at all: any placeholder in location or title/description is unanchored.
		if ph := findPlaceholders(rf.Location); len(ph) > 0 {
			return quarantine("TG-01", fmt.Sprintf("placeholder template %q in location with no concrete reproduction steps", ph[0]))
		}
	}
	if rf.CompletenessTier == "full_context" && rf.BoundaryGuardCode != "" {
		if ph := findPlaceholders(rf.BoundaryGuardCode); len(ph) > 0 {
			return quarantine("TG-01", fmt.Sprintf("placeholder template %q in full_context boundary guard", ph[0]))
		}
	}

	// TG-03: Validate concrete route path (starts with '/', no whitespace, '..', templates, control chars).
	if !isValidConcreteRoutePath(routePath) {
		return quarantine("TG-03", fmt.Sprintf("invalid or missing concrete route path %q", routePath))
	}

	// TG-04: Detect hallucinated/drifted route paths (location vs evidence/steps contradiction).
	observedPaths := dedupStrings(append(stepPaths, evPaths...))
	if locPath != "" && len(observedPaths) > 0 {
		if !routePathsConsistent(locPath, observedPaths) {
			return quarantine("TG-04", fmt.Sprintf("route path drift: location %q contradicts concrete steps/evidence %v", locPath, observedPaths))
		}
	}

	// TG-05: Quarantine unverified claims; downgrade unanchored/self-certified findings to shadow-only.
	if !f.POCVerified && f.Confidence != "confirmed" && f.EvidenceCount == 0 {
		return quarantine("TG-05", "unverified claim: poc_verified=false, confidence!=confirmed, evidence_count=0")
	}

	downgraded := false
	if !f.POCVerified {
		downgraded = true
		addRule("TG-05", "poc_verified=false: downgraded to shadow_divert only")
	} else if f.Confidence != "confirmed" && !f.ReviewerSigned {
		downgraded = true
		addRule("TG-05", fmt.Sprintf("confidence=%q without reviewer signoff: downgraded to shadow_divert only", f.Confidence))
	} else if f.EvidenceCount == 0 && !f.ReviewerSigned {
		downgraded = true
		addRule("TG-05", "unanchored self-certified finding (evidence_count=0, no reviewer signoff): downgraded to shadow_divert only")
	}

	if downgraded {
		f.Disposition = DispositionDowngraded
	} else {
		f.Disposition = DispositionAccepted
	}

	// TG-06: Classify verified findings into one of the 4 canonical defensive action classes.
	f.ActionClass = classifyAction(f)
	f.FrictionCost = frictionCostForFinding(f)
	f.MitreTechnique = mitreTechniqueForFinding(f)
	f.ExploitPattern, f.LegitimateRegex = signaturesForFinding(f)
	addRule("TG-06", fmt.Sprintf("classified as %s (friction=%d)", f.ActionClass, f.FrictionCost))

	audit.Disposition = f.Disposition
	audit.ActionClass = f.ActionClass
	return f, audit
}

// findPlaceholders detects unresolved template placeholders (<...>, {{...}}, TBD, TODO, FIXME)
// while ignoring known HTML/XSS tags (e.g. <script>, <img src=x>) and closing tags (</...>).
func findPlaceholders(s string) []string {
	if s == "" {
		return nil
	}
	var hits []string
	for _, m := range reDoubleBrace.FindAllString(s, -1) {
		hits = append(hits, m)
	}
	for _, m := range reTBDMarker.FindAllString(s, -1) {
		hits = append(hits, m)
	}
	for _, m := range reAngleToken.FindAllString(s, -1) {
		inner := m[1 : len(m)-1]
		if inner == "" {
			continue
		}
		firstRune := rune(inner[0])
		// Reject closing tags (</script>), comments (<!--), or math/comparison fragments (< 8.0, <=, <10).
		if strings.HasPrefix(inner, "/") || strings.HasPrefix(inner, "!") ||
			unicode.IsSpace(firstRune) || unicode.IsDigit(firstRune) ||
			firstRune == '=' || firstRune == '<' || firstRune == '>' {
			continue
		}
		// Extract tag token before whitespace/slash to ignore real HTML/XSS tags.
		tag := inner
		if idx := strings.IndexAny(tag, " \t/"); idx >= 0 {
			tag = tag[:idx]
		}
		if knownHTMLTags[strings.ToLower(tag)] {
			continue
		}
		hits = append(hits, m)
	}
	return dedupStrings(hits)
}

func isNegativeControlStep(step string) bool {
	s := strings.TrimSpace(step)
	lower := strings.ToLower(s)
	return strings.HasPrefix(s, "对照") ||
		strings.HasPrefix(s, "负控") ||
		strings.HasPrefix(lower, "negative control") ||
		strings.HasPrefix(lower, "control:") ||
		strings.HasPrefix(lower, "control ")
}

func isValidConcreteRoutePath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || len(p) > 256 {
		return false
	}
	if strings.Contains(p, "..") {
		return false
	}
	if strings.ContainsAny(p, " \t\r\n?#<>{}\"\\") {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return false
		}
	}
	return true
}

func extractPathAndParam(location, explicitPath, explicitParam string) (string, string) {
	path := strings.TrimSpace(explicitPath)
	param := strings.TrimSpace(explicitParam)

	if path != "" {
		var p string
		path, p = splitPathQuery(path)
		if param == "" {
			param = p
		}
	}

	if location != "" {
		// Look for full URL first.
		if m := reURLInText.FindString(location); m != "" {
			pPath, pParam := parseRawURLPathAndParam(m)
			if path == "" {
				path = pPath
			}
			if param == "" {
				param = pParam
			}
		} else if strings.HasPrefix(strings.TrimSpace(location), "/") {
			tok := scanRawPathToken(strings.TrimSpace(location))
			pPath, pParam := splitPathQuery(tok)
			if path == "" {
				path = pPath
			}
			if param == "" {
				param = pParam
			}
		} else if m := reMethodPath.FindStringSubmatch(location); len(m) > 1 {
			pPath, pParam := splitPathQuery(m[1])
			if path == "" {
				path = pPath
			}
			if param == "" {
				param = pParam
			}
		}
		if param == "" {
			if m := reParamArray.FindStringSubmatch(location); len(m) > 1 {
				param = m[1]
			} else if m := reQueryParam.FindStringSubmatch(location); len(m) > 1 {
				param = m[1]
			}
		}
	}

	return path, param
}

func parseRawURLPathAndParam(rawURL string) (string, string) {
	// Split query manually so placeholders like <id> in the path aren't mangled by url.Parse.
	withoutScheme := rawURL
	if idx := strings.Index(withoutScheme, "://"); idx >= 0 {
		withoutScheme = withoutScheme[idx+3:]
	}
	slash := strings.IndexByte(withoutScheme, '/')
	if slash < 0 {
		return "/", ""
	}
	rest := withoutScheme[slash:]
	return splitPathQuery(rest)
}

func splitPathQuery(raw string) (string, string) {
	s := scanRawPathToken(raw)
	if idx := strings.IndexByte(s, '#'); idx >= 0 {
		s = s[:idx]
	}
	var query string
	if idx := strings.IndexByte(s, '?'); idx >= 0 {
		query = s[idx+1:]
		s = s[:idx]
	}
	param := ""
	if query != "" {
		parts := strings.Split(query, "&")
		for _, part := range parts {
			if part == "" {
				continue
			}
			k := part
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				k = part[:eq]
			}
			k = strings.TrimSuffix(k, "[]")
			k = strings.TrimSuffix(k, "%5B%5D")
			k = strings.TrimSuffix(k, "%5b%5d")
			if k != "" {
				param = k
				break
			}
		}
	}
	return s, param
}

func scanRawPathToken(s string) string {
	cut := strings.IndexFunc(s, func(r rune) bool {
		return r > 0x7e || unicode.IsSpace(r) || r == '"' || r == '\'' || r == ',' || r == ';' || r == ')' || r == ']'
	})
	if cut >= 0 {
		return s[:cut]
	}
	return s
}

func extractPathsFromTexts(texts []string) []string {
	var paths []string
	for _, t := range texts {
		if t == "" {
			continue
		}
		for _, m := range reMethodPath.FindAllStringSubmatch(t, -1) {
			if len(m) > 1 {
				p, _ := splitPathQuery(m[1])
				if isValidConcreteRoutePath(p) {
					paths = append(paths, p)
				}
			}
		}
		for _, m := range reURLInText.FindAllString(t, -1) {
			p, _ := parseRawURLPathAndParam(m)
			if isValidConcreteRoutePath(p) && p != "/" {
				paths = append(paths, p)
			}
		}
		for _, m := range reVisitPath.FindAllStringSubmatch(t, -1) {
			if len(m) > 1 {
				p, _ := splitPathQuery(m[1])
				if isValidConcreteRoutePath(p) {
					paths = append(paths, p)
				}
			}
		}
	}
	return dedupStrings(paths)
}

func extractPathsFromEvidence(evs []RawEvidence) []string {
	var texts []string
	for _, ev := range evs {
		if ev.Summary != "" {
			texts = append(texts, ev.Summary)
		}
		if ev.Excerpt != "" {
			texts = append(texts, ev.Excerpt)
		}
	}
	return extractPathsFromTexts(texts)
}

func extractParamFromTexts(texts []string) string {
	for _, t := range texts {
		if m := reParamArray.FindStringSubmatch(t); len(m) > 1 {
			return m[1]
		}
		if m := reQueryParam.FindStringSubmatch(t); len(m) > 1 {
			return m[1]
		}
	}
	return ""
}

func inferHTTPMethods(steps []string, location string) []string {
	var methods []string
	all := append([]string{location}, steps...)
	for _, s := range all {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"} {
			if strings.Contains(s, m+" ") || strings.Contains(s, m+"/") {
				methods = append(methods, m)
			}
		}
	}
	return dedupStrings(methods)
}

func routePathsConsistent(locPath string, observed []string) bool {
	normLoc := normalizeComparePath(locPath)
	for _, obs := range observed {
		normObs := normalizeComparePath(obs)
		if normLoc == normObs {
			return true
		}
		// Allow parent/child directory consistency (e.g. /import-files/ vs /import-files/products.csv.zip).
		if strings.HasPrefix(normObs, normLoc+"/") || strings.HasPrefix(normLoc, normObs+"/") {
			return true
		}
	}
	return false
}

func normalizeComparePath(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

func hasReviewerApproval(tasks []RawTask) bool {
	for _, t := range tasks {
		if t.Role == "reviewer" && (t.Status == "completed" || t.Outcome == "succeeded") {
			return true
		}
	}
	return false
}

func classifyAction(f Finding) string {
	if f.Disposition == DispositionDowngraded {
		return ActionShadowDivert
	}
	hay := strings.ToLower(f.VulnType + " " + f.Title + " " + strings.Join(f.CWE, " "))

	// 1. Code fix mandatory: race/TOCTOU, crypto/weak-JWT, supply-chain.
	if containsAny(hay,
		"race", "toctou", "cwe-362", "cwe-367",
		"crypto", "weak_jwt", "weak-jwt", "jwt_none", "weak_cipher", "weak_hash", "insecure_random",
		"cwe-326", "cwe-327", "cwe-328", "cwe-330", "cwe-347",
		"supply_chain", "supply-chain", "dependency_confusion", "cwe-1357", "cwe-829",
	) {
		return ActionCodeFixMandatory
	}

	// 2. Choke-point cut: SSRF, IAM/RBAC/lateral, RCE egress.
	if containsAny(hay,
		"ssrf", "imds", "metadata_service", "cwe-918",
		"iam", "rbac", "priv_esc", "privesc", "privilege_escalation", "lateral", "cwe-269", "cwe-266", "cwe-732",
		"rce", "cmdi", "command_injection", "os_command", "remote_code", "egress", "cwe-78", "cwe-77", "cwe-94",
	) {
		return ActionChokePointCut
	}

	// 3. Shadow divert: info/config/secret leaks, reflected XSS, auth bypass config, IDOR.
	if containsAny(hay,
		"info_disclosure", "info_leak", "config_leak", "secret_leak", "credential_leak", "directory_listing", "env_exposure",
		"cwe-200", "cwe-538", "cwe-532", "cwe-798", "cwe-312",
		"reflected_xss", "xss", "cwe-79",
		"auth_bypass_config", "auth_bypass", "cwe-288", "cwe-552", "cwe-287", "cwe-306",
		"idor", "bola", "cwe-639",
	) {
		return ActionShadowDivert
	}

	// 4. Virtual patch: deterministic input/robustness/SQLi/CRLF/traversal bugs.
	if containsAny(hay,
		"sqli", "sql_injection", "cwe-89",
		"crlf", "header_injection", "cwe-93", "cwe-113",
		"path_traversal", "directory_traversal", "lfi", "cwe-22",
		"robustness", "type_error", "typeerror", "input_validation", "cwe-20", "cwe-704",
		"xxe", "cwe-611", "ssti", "open_redirect",
	) {
		return ActionVirtualPatch
	}

	if NormalizeSeverity(f.Severity) == "info" {
		return ActionShadowDivert
	}
	return ActionVirtualPatch
}

func frictionCostForFinding(f Finding) int {
	switch f.ActionClass {
	case ActionChokePointCut:
		return 4
	case ActionShadowDivert:
		return 5
	case ActionVirtualPatch:
		return 6
	case ActionCodeFixMandatory:
		return 20
	default:
		return 10
	}
}

func mitreTechniqueForFinding(f Finding) string {
	hay := strings.ToLower(f.VulnType + " " + strings.Join(f.CWE, " "))
	switch {
	case containsAny(hay, "rce", "command_injection", "cwe-78"):
		return "T1059"
	case containsAny(hay, "ssrf", "cwe-918"):
		return "T1552.005"
	case containsAny(hay, "iam", "rbac", "privesc", "cwe-269"):
		return "T1078"
	case containsAny(hay, "auth_bypass", "cwe-288", "cwe-287"):
		return "T1190"
	case containsAny(hay, "info_disclosure", "secret_leak", "cwe-200", "cwe-538"):
		return "T1083"
	case containsAny(hay, "sqli", "xss", "crlf", "traversal", "robustness"):
		return "T1190"
	default:
		return "T1190"
	}
}

func signaturesForFinding(f Finding) (exploitPat, legitRegex string) {
	hay := strings.ToLower(f.VulnType + " " + strings.Join(f.CWE, " "))
	switch {
	case containsAny(hay, "xss", "cwe-79"):
		return `(%22|%27|"|').*(%5b|\[)|on[a-z]+(%3d|=)|javascript(%3a|:)|(%3c|<)script`, `^[A-Za-z0-9 ._-]{0,128}$`
	case containsAny(hay, "sqli", "sql_injection", "cwe-89"):
		return `(?i)(union\s+select|sleep\s*\(|benchmark\s*\(|'\s*or\s*'1'='1|--\s|/\*)`, `^[A-Za-z0-9 ._-]{0,64}$`
	case containsAny(hay, "crlf", "cwe-93", "cwe-113"):
		return `(?i)(%0d|%0a|\r|\n|set-cookie:)`, `^[A-Za-z0-9._-]{1,64}$`
	case containsAny(hay, "traversal", "lfi", "cwe-22"):
		return `(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd)`, `^[A-Za-z0-9._/-]{1,128}$`
	case containsAny(hay, "robustness", "cwe-20", "cwe-704"):
		if f.Param != "" {
			return fmt.Sprintf(`(?i)(?:^|&)%s(?:\[|%%5b)`, regexp.QuoteMeta(f.Param)), `^[A-Za-z0-9_-]{1,32}$`
		}
		return `(?i)(?:\[\]|%5b%5d)`, `^[A-Za-z0-9_-]{1,32}$`
	case containsAny(hay, "auth_bypass", "cwe-288", "cwe-552"):
		return `(?i)\.(zip|tar\.gz|tgz|rar|7z|bak|sql|gz|bz2|xz)$`, `^/[A-Za-z0-9._/-]+$`
	case containsAny(hay, "ssrf", "cwe-918"):
		return `(?i)(169\.254\.169\.254|127\.0\.0\.1|localhost|metadata\.google\.internal|file://)`, `^https://[a-z0-9.-]+/`
	default:
		return `(?i)(%2e%2e|\.\./|<script|union\s+select)`, `^[A-Za-z0-9 ._-]{0,128}$`
	}
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

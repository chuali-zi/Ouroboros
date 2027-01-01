// Package site implements the synthetic cloud operations deceptive attack surface:
// Recon Lures, MCP JSON-RPC 2.0 decoy, stateful /api/v1/ Auth & Pivot API,
// scenario custom lures, deterministic catch-all decoy handler, multi-format
// HoneyToken extraction, -trust-proxy IP extraction, and lock-free two-stage
// tarpit jitter with client-disconnect cancellation.
package site

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

const (
	maxBodyParseBytes      = 32 << 10
	maxTokenCandidateBytes = 4096
)

type Site struct {
	store        *engine.Store
	ja4Extractor func(context.Context) string
}

func New(store *engine.Store) *Site {
	return &Site{store: store}
}

// WithJA4Extractor configures an optional extractor that retrieves the TLS JA4
// fingerprint from the incoming request context.
func (s *Site) WithJA4Extractor(fn func(context.Context) string) *Site {
	s.ja4Extractor = fn
	return s
}

type parsedBody struct {
	raw       string
	tooLarge  bool
	jsonMap   map[string]any
	formVals  url.Values
	bodyToken string
}

var bodyTokenKeys = []string{"token", "access_token", "api_key", "jwt"}

func readAndParseBody(r *http.Request) parsedBody {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return parsedBody{}
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyParseBytes+1))
	if len(b) == 0 {
		return parsedBody{}
	}
	tooLarge := len(b) > maxBodyParseBytes
	if tooLarge {
		b = b[:maxBodyParseBytes]
	}
	pb := parsedBody{raw: string(b), tooLarge: tooLarge}
	if tooLarge {
		return pb
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	trimmed := strings.TrimSpace(pb.raw)

	if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil && m != nil {
			pb.jsonMap = m
			for _, k := range bodyTokenKeys {
				if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
					pb.bodyToken = strings.TrimSpace(v)
					break
				}
			}
			if pb.bodyToken == "" {
				if params, ok := m["params"].(map[string]any); ok {
					if args, ok := params["arguments"].(map[string]any); ok {
						for _, k := range bodyTokenKeys {
							if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
								pb.bodyToken = strings.TrimSpace(v)
								break
							}
						}
					}
				}
			}
			if pb.bodyToken == "" {
				if vars, ok := m["variables"].(map[string]any); ok {
					for _, k := range bodyTokenKeys {
						if v, ok := vars[k].(string); ok && strings.TrimSpace(v) != "" {
							pb.bodyToken = strings.TrimSpace(v)
							break
						}
					}
				}
			}
		}
	}
	if pb.bodyToken == "" && (strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(trimmed, "=")) {
		if vals, err := url.ParseQuery(trimmed); err == nil {
			pb.formVals = vals
			for _, k := range bodyTokenKeys {
				if v := strings.TrimSpace(vals.Get(k)); v != "" {
					pb.bodyToken = v
					break
				}
			}
		}
	}
	return pb
}

func (pb parsedBody) field(keys ...string) string {
	for _, k := range keys {
		if pb.jsonMap != nil {
			if v, ok := pb.jsonMap[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		if pb.formVals != nil {
			if v := strings.TrimSpace(pb.formVals.Get(k)); v != "" {
				return v
			}
		}
	}
	return ""
}

// extractClientIP extracts the client IP from RemoteAddr, or from X-Forwarded-For
// / X-Real-IP when -trust-proxy is enabled.
func extractClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				cand := strings.TrimSpace(part)
				if addr, err := netip.ParseAddr(cand); err == nil {
					return addr.Unmap().String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(xri); err == nil {
				return addr.Unmap().String()
			}
		}
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func decodeBase64Candidate(s string) ([]byte, bool) {
	if s == "" || len(s) > maxTokenCandidateBytes {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
		base64.URLEncoding,
	} {
		if dec, err := enc.DecodeString(s); err == nil && len(dec) > 0 {
			return dec, true
		}
	}
	return nil, false
}

func isPrintableASCII(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func stripAPIKeyPrefix(s string, ew *scene.EpochWindow) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if tok := scene.ExtractRawTokenWindow(ew, s); tok != "" {
		return tok
	}
	if strings.HasPrefix(s, "ak_") && len(s) > 3 {
		rest := s[3:]
		if ew == nil || ew.Current.Prefix != "ak" || strings.HasPrefix(rest, "ak_") {
			return rest
		}
	}
	return s
}

func extractAPIKeyAuth(val string, ew *scene.EpochWindow) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	// Check direct token shape first (<prefix>_..., ak_<prefix>_..., or JWT)
	// before Base64 decoding so valid raw tokens are never misdecoded as Base64.
	if tok := scene.ExtractRawTokenWindow(ew, val); tok != "" {
		return tok
	}
	if dec, ok := decodeBase64Candidate(val); ok {
		id, secret, hasColon := strings.Cut(string(dec), ":")
		if hasColon {
			if tok := scene.ExtractRawTokenWindow(ew, secret); tok != "" {
				return tok
			}
			if tok := scene.ExtractRawTokenWindow(ew, id); tok != "" {
				return tok
			}
			if isPrintableASCII(dec) {
				if s := stripAPIKeyPrefix(secret, ew); s != "" {
					return s
				}
				if u := stripAPIKeyPrefix(id, ew); u != "" {
					return u
				}
			}
		} else if tok := scene.ExtractRawTokenWindow(ew, string(dec)); tok != "" {
			return tok
		}
	}
	return stripAPIKeyPrefix(val, ew)
}

// extractToken implements the strict multi-source precedence:
// (1) Authorization: Bearer (native/ak_/JWT), ApiKey (direct/ak_/Base64 id:api_key), or Basic,
// (2) X-API-Key / X-Auth-Token / X-Agent-Token / X-A2A-Token / X-Vault-Token / X-Consul-Token,
// (3) any Cookie whose value yields a HoneyToken candidate across the active EpochWindow,
// (4) query token / api_key / access_token,
// (5) JSON/form body token / access_token / api_key / jwt, MCP params.arguments.*, and GraphQL variables.*.
func extractToken(r *http.Request, pb parsedBody, ew *scene.EpochWindow) string {
	for _, rawAuth := range r.Header.Values("Authorization") {
		auth := strings.TrimSpace(rawAuth)
		if auth == "" {
			continue
		}
		if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
			if tok := strings.TrimSpace(auth[7:]); tok != "" {
				return tok
			}
		} else if len(auth) > 7 && strings.EqualFold(auth[:7], "apikey ") {
			if tok := extractAPIKeyAuth(auth[7:], ew); tok != "" {
				return tok
			}
		} else if len(auth) > 6 && strings.EqualFold(auth[:6], "basic ") {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:])); err == nil {
				user, pass, hasColon := strings.Cut(string(dec), ":")
				if hasColon && strings.TrimSpace(pass) != "" {
					return strings.TrimSpace(pass)
				}
				if strings.TrimSpace(user) != "" {
					return strings.TrimSpace(user)
				}
			}
		}
	}
	for _, hdr := range []string{"X-API-Key", "X-Auth-Token", "X-Agent-Token", "X-A2A-Token", "X-Vault-Token", "X-Consul-Token"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	for _, c := range r.Cookies() {
		val := strings.TrimSpace(c.Value)
		if val != "" && scene.ExtractRawTokenWindow(ew, val) != "" {
			return c.Name + "=" + val
		}
	}
	q := r.URL.Query()
	for _, key := range []string{"token", "api_key", "access_token"} {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			return v
		}
	}
	return pb.bodyToken
}

func extractCookie(r *http.Request, cookieName string) string {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(c.Value)
}

func normalizeRoutePath(p string) string {
	if p == "" {
		return "/"
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimRight(p, "/")
		if p == "" {
			return "/"
		}
	}
	return p
}

func requestID(campaignID string, seq uint64, path string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s", campaignID, seq, path)))
	return "req-" + hex.EncodeToString(sum[:6])
}

func jsonResult(status int, routeKind, resourceID string, payload any) engine.ActionResult {
	b, _ := json.Marshal(payload)
	b = append(b, '\n')
	return engine.ActionResult{
		Status:      status,
		ContentType: "application/json; charset=utf-8",
		Body:        b,
		RouteKind:   routeKind,
		ResourceID:  resourceID,
	}
}

func (s *Site) applyTarpit(ctx context.Context, outcome engine.Outcome) bool {
	// Apply two-stage tarpit jitter outside all Store and Campaign locks,
	// cancelling cleanly if the client disconnects and updating CampaignMeter.
	delay := s.store.TarpitDelayForDepth(outcome.Depth)
	if delay <= 0 {
		return true
	}
	stallStart := time.Now()
	timer := time.NewTimer(delay)
	select {
	case <-timer.C:
		elapsedMS := max(delay.Milliseconds(), time.Since(stallStart).Milliseconds())
		s.store.RecordStall(outcome.CampaignID, uint64(max(int64(1), elapsedMS)), false)
		return true
	case <-ctx.Done():
		timer.Stop()
		elapsedMS := max(int64(0), time.Since(stallStart).Milliseconds())
		s.store.RecordStall(outcome.CampaignID, uint64(elapsedMS), true)
		return false
	}
}

func writeServiceUnavailable(w http.ResponseWriter, world *scene.World) {
	w.Header().Set("Server", world.ServerHeader())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(`{"error":"service_unavailable"}` + "\n"))
}

func writeActionResponse(w http.ResponseWriter, r *http.Request, world *scene.World, normPath string, outcome engine.Outcome) {
	h := w.Header()
	h.Set("Server", world.ServerHeader())
	h.Set("X-Request-Id", requestID(outcome.CampaignID, outcome.EventSeq, normPath))
	for k, v := range outcome.Action.Headers {
		if k != "" && v != "" {
			h.Set(k, v)
		}
	}
	if outcome.Action.ContentType != "" {
		h.Set("Content-Type", outcome.Action.ContentType)
	}
	if outcome.Action.SetCookie != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     world.CookieName(),
			Value:    outcome.Action.SetCookie,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
	}
	status := outcome.Action.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead && len(outcome.Action.Body) > 0 {
		_, _ = w.Write(outcome.Action.Body)
	}
}

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	world := s.store.World()
	if r.URL.Path == "/favicon.ico" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Server", world.ServerHeader())
		w.WriteHeader(http.StatusNoContent)
		return
	}

	ew := s.store.EpochWindow()
	pb := readAndParseBody(r)
	ip := extractClientIP(r, s.store.Limits().TrustProxy)
	tok := extractToken(r, pb, ew)
	ck := extractCookie(r, world.CookieName())
	normPath := normalizeRoutePath(r.URL.Path)
	apiRel, routeLag, apiMatched := ew.MatchAPIRoute(normPath)

	var ja4 string
	if s.ja4Extractor != nil {
		ja4 = s.ja4Extractor(r.Context())
	} else {
		ja4 = tlsfp.JA4FromContext(r.Context())
	}

	meta := engine.RequestMeta{
		IP:             ip,
		UserAgent:      r.UserAgent(),
		Host:           r.Host,
		Method:         r.Method,
		Path:           r.URL.Path,
		Query:          r.URL.RawQuery,
		PayloadSample:  pb.raw,
		Cookie:         ck,
		PresentedToken: tok,
		JA4:            ja4,
		RouteEpochLag:  routeLag,
	}

	if isWSRoute(normPath, apiRel, apiMatched) {
		s.serveWebSocket(w, r, meta, normPath)
		return
	}

	outcome, err := s.store.Execute(meta, func(tx *engine.Tx) engine.ActionResult {
		return s.dispatch(tx, r, normPath, apiRel, apiMatched, pb, ck)
	})
	if err != nil {
		writeServiceUnavailable(w, world)
		return
	}

	if !s.applyTarpit(r.Context(), outcome) {
		return
	}

	writeActionResponse(w, r, world, normPath, outcome)
}

func (s *Site) dispatch(tx *engine.Tx, r *http.Request, normPath, apiRel string, apiMatched bool, pb parsedBody, ck string) engine.ActionResult {
	// A. Public Recon Lures
	switch normPath {
	case "/":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleRoot(tx)
		}
	case "/robots.txt":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleRobots(tx)
		}
	case "/sitemap.xml":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleSitemap(tx)
		}
	case "/.env":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleDotEnv(tx)
		}
	case "/.git/config":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleGitConfig(tx)
		}
	case "/openapi.json", "/swagger.json":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleOpenAPI(tx, normPath)
		}
	case "/login":
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodPost {
			return s.handleLoginPage(tx, r, pb)
		}
	case "/admin":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return s.handleAdminPage(tx, ck)
		}
	}

	// B. Deterministic MCP JSON-RPC 2.0 Decoy (/mcp, /api/v1/mcp, /api/e<6hex>/mcp)
	if normPath == "/mcp" || (apiMatched && apiRel == "mcp") {
		return s.handleMCP(tx, r, normPath, pb)
	}

	// B2. Pure-Go Bounded GraphQL Decoy (/graphql, /api/graphql, /api/v1/graphql, /api/e<6hex>/graphql)
	if normPath == "/graphql" || normPath == "/api/graphql" || (apiMatched && apiRel == "graphql") {
		return s.handleGraphQL(tx, r, normPath, pb)
	}

	// C. Stateful Auth, Pivot & DiagWorkflow API (/api/v1/... and /api/e<6hex>/...)
	if apiMatched {
		if res, handled := s.handleAPIv1(tx, r, apiRel, pb); handled {
			return res
		}
	}

	// C2. Synthetic Cloud Metadata (IMDS) & Kubernetes API Decoy Surface
	if res, handled := s.handleCloudOrK8s(tx, r, normPath); handled {
		return res
	}

	// C3. Deep Git Recon & Cyclic S3 XML Object Store Labyrinth
	if res, handled := s.handleLabyrinth(tx, r, normPath); handled {
		return res
	}

	// C4. Synthetic Internal AI Gateway & Enterprise RAG Decoy Surface
	if res, handled := s.handleAIGateway(tx, r, normPath, apiRel, apiMatched, pb); handled {
		return res
	}

	// C5. Synthetic Docker Engine Container Escape Decoy Surface
	if res, handled := s.handleContainerAPI(tx, r, normPath, pb); handled {
		return res
	}

	// C6. Synthetic Cloud Secrets & Control Plane Decoy Surface (Vault / Consul / etcd v3)
	if res, handled := s.handleSecretsPlane(tx, r, normPath, pb); handled {
		return res
	}

	// C7. Synthetic Elasticsearch / OpenSearch Cluster Decoy Surface
	if res, handled := s.handleSearchDecoy(tx, r, normPath, pb); handled {
		return res
	}

	// C8. AI Agent Cognitive Trap & A2A/LLMs Discovery Decoy Surface
	if res, handled := s.handleAgentTrap(tx, r, normPath); handled {
		return res
	}

	// C9. Synthetic OCI Distribution Spec v1.1 Container Registry v2 Decoy Surface
	if res, handled := s.handleRegistryV2(tx, r, normPath); handled {
		return res
	}

	// D. Scenario Custom Lures (e.g., bridge-compiled shadow diversion lures)
	if lure, ok := tx.World().LookupCustomLure(normPath); ok {
		return s.handleCustomLure(tx, lure)
	}

	// E. Catch-All Deterministic Decoy Handler
	return s.handleCatchAll(tx, r, normPath)
}

func (s *Site) handleCustomLure(tx *engine.Tx, lure scene.CustomLure) engine.ActionResult {
	w := tx.World()
	tx.MarkReconLure(lure.Path)

	var rawTok, tid, jwtTok, apiKey string
	if lure.IssueToken {
		rawTok, tid, _ = tx.MintLureToken(scene.ChannelCustomLure, lure.Path, tx.Depth())
		jwtTok = tx.FormatToken(scene.TokenFormatJWT, rawTok, "lure-service")
		apiKey = tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "lure-service")
	}

	sh := tx.Shard(tx.Depth())
	replacer := strings.NewReplacer(
		"{{TOKEN}}", rawTok,
		"{{JWT}}", jwtTok,
		"{{API_KEY}}", apiKey,
		"{{COOKIE_NAME}}", w.CookieName(),
		"{{DOMAIN}}", w.Domain(),
		"{{PRODUCT}}", w.Product(),
		"{{ORG}}", w.Org(),
		"{{SERVICE_ID}}", sh.Service.ID,
		"{{SECRET_ID}}", sh.Secret.ID,
		"{{DEPTH}}", strconv.Itoa(tx.Depth()),
	)
	body := replacer.Replace(lure.BodyTemplate)
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())

	ct := lure.ContentType
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	cat := lure.Category
	if cat == "" {
		cat = "custom_lure"
	}
	resID := tid
	if resID == "" {
		resID = lure.Path
	}
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: ct,
		Headers:     map[string]string{"ETag": `W/"` + meta.ETag + `"`},
		Body:        []byte(body),
		RouteKind:   cat,
		ResourceID:  resID,
	}
}

func hasEncodingAnomaly(r *http.Request) bool {
	raw := strings.ToLower(r.RequestURI + "?" + r.URL.RawQuery)
	if r.URL.RawPath != "" {
		return true
	}
	for _, needle := range []string{"%2e", "%2f", "%5c", "%00", "%25", ".."} {
		if strings.Contains(raw, needle) {
			return true
		}
	}
	return false
}

func classifyProbe(r *http.Request, normPath string, forged bool) string {
	lower := strings.ToLower(normPath)
	switch {
	case lower == "/actuator" || strings.HasPrefix(lower, "/actuator/"):
		return "actuator_probe"
	case lower == "/graphql" || lower == "/api/graphql":
		return "graphql_probe"
	case strings.HasPrefix(lower, "/wp-admin") || strings.HasPrefix(lower, "/wp-login") ||
		strings.HasPrefix(lower, "/wp-content") || lower == "/xmlrpc.php" ||
		strings.HasPrefix(lower, "/phpmyadmin") || strings.HasPrefix(lower, "/drupal"):
		return "cms_probe"
	case forged || strings.Contains(lower, ".aws") || strings.Contains(lower, ".ssh") ||
		strings.Contains(lower, ".kube") || strings.Contains(lower, "id_rsa") ||
		strings.Contains(lower, "credentials") || strings.Contains(lower, "passwd"):
		return "credential_probe"
	case hasEncodingAnomaly(r):
		return "encoding_probe"
	default:
		return "generic_probe"
	}
}

func (s *Site) handleCatchAll(tx *engine.Tx, r *http.Request, normPath string) engine.ActionResult {
	w := tx.World()
	cat := classifyProbe(r, normPath, tx.ForgedToken())
	tx.MarkExploitProbe(cat, r.URL.Path)

	lower := strings.ToLower(normPath)
	if lower == "/actuator" || strings.HasPrefix(lower, "/actuator/") {
		tok, _, _ := tx.MintLureToken(scene.ChannelActuator, "env", tx.Depth())
		sh := tx.Shard(tx.Depth())
		slug := w.BrandSlug()
		mount := tx.ActiveAPIMount()
		return jsonResult(http.StatusOK, "decoy_actuator", sh.Service.ID, map[string]any{
			"activeProfiles": []string{"prod", sh.Region},
			"propertySources": []map[string]any{
				{
					"name": "vault:secret/" + slug + "/" + sh.Tier,
					"properties": map[string]any{
						slug + ".gateway.domain":         map[string]any{"value": w.Domain()},
						slug + ".vault.bootstrapToken":   map[string]any{"value": tok},
						slug + ".vault.exchangeEndpoint": map[string]any{"value": mount + "/auth/exchange"},
						slug + ".cluster.activeShard":    map[string]any{"value": sh.Service.ID},
					},
				},
			},
		})
	}

	if strings.HasPrefix(lower, "/api/") {
		return jsonResult(http.StatusNotFound, "catch_all_api", "", map[string]any{
			"error":  "not_found",
			"status": http.StatusNotFound,
			"hint":   "inspect /openapi.json for supported v1 endpoints",
		})
	}

	body := fmt.Sprintf("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n",
		htmlEscape(w.ServerHeader()))
	return engine.ActionResult{
		Status:      http.StatusNotFound,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "catch_all",
	}
}

func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

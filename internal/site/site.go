// Package site implements the Helios Cloud Ops deceptive attack surface:
// Recon Lures, the stateful /api/v1/ Auth & Pivot API, the deterministic
// catch-all decoy handler, multi-source HoneyToken extraction, -trust-proxy IP
// extraction, and lock-free tarpit jitter with client-disconnect cancellation.
package site

import (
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
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	sessionCookieName = "hl_sid"
	maxBodyParseBytes = 16 << 10
)

type Site struct {
	store *engine.Store
}

func New(store *engine.Store) *Site {
	return &Site{store: store}
}

type parsedBody struct {
	raw       string
	jsonMap   map[string]any
	formVals  url.Values
	bodyToken string
}

func readAndParseBody(r *http.Request) parsedBody {
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return parsedBody{}
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyParseBytes))
	if len(b) == 0 {
		return parsedBody{}
	}
	pb := parsedBody{raw: string(b)}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	trimmed := strings.TrimSpace(pb.raw)

	if strings.Contains(ct, "application/json") || strings.HasPrefix(trimmed, "{") {
		var m map[string]any
		if json.Unmarshal(b, &m) == nil && m != nil {
			pb.jsonMap = m
			for _, k := range []string{"token", "access_token", "api_key"} {
				if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
					pb.bodyToken = strings.TrimSpace(v)
					break
				}
			}
		}
	}
	if pb.bodyToken == "" && (strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(trimmed, "=")) {
		if vals, err := url.ParseQuery(trimmed); err == nil {
			pb.formVals = vals
			for _, k := range []string{"token", "access_token", "api_key"} {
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

// extractToken implements the strict multi-source precedence:
// (1) Authorization: Bearer / Basic password, (2) X-API-Key / X-Auth-Token,
// (3) query token / api_key, (4) JSON/form body token / access_token / api_key.
func extractToken(r *http.Request, pb parsedBody) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		lower := strings.ToLower(auth)
		if strings.HasPrefix(lower, "bearer ") {
			if tok := strings.TrimSpace(auth[7:]); tok != "" {
				return tok
			}
		} else if strings.HasPrefix(lower, "basic ") {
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
	for _, hdr := range []string{"X-API-Key", "X-Auth-Token"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			return v
		}
	}
	q := r.URL.Query()
	for _, key := range []string{"token", "api_key"} {
		if v := strings.TrimSpace(q.Get(key)); v != "" {
			return v
		}
	}
	return pb.bodyToken
}

func extractCookie(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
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

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/favicon.ico" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.Header().Set("Server", s.store.World().ServerHeader())
		w.WriteHeader(http.StatusNoContent)
		return
	}

	pb := readAndParseBody(r)
	ip := extractClientIP(r, s.store.Limits().TrustProxy)
	tok := extractToken(r, pb)
	ck := extractCookie(r)
	normPath := normalizeRoutePath(r.URL.Path)

	delay := s.store.TarpitDelay()

	meta := engine.RequestMeta{
		IP:             ip,
		UserAgent:      r.UserAgent(),
		Method:         r.Method,
		Path:           r.URL.Path,
		Query:          r.URL.RawQuery,
		PayloadSample:  pb.raw,
		Cookie:         ck,
		PresentedToken: tok,
		PlannedDelayMS: delay.Milliseconds(),
	}

	outcome, err := s.store.Execute(meta, func(tx *engine.Tx) engine.ActionResult {
		return s.dispatch(tx, r, normPath, pb, ck)
	})
	if err != nil {
		w.Header().Set("Server", s.store.World().ServerHeader())
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"service_unavailable"}` + "\n"))
		return
	}

	// Apply tarpit jitter outside all Store and Campaign locks, cancelling
	// cleanly if the client disconnects.
	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
	}

	h := w.Header()
	h.Set("Server", s.store.World().ServerHeader())
	h.Set("X-Request-Id", requestID(outcome.CampaignID, outcome.EventSeq, normPath))
	if outcome.Action.ContentType != "" {
		h.Set("Content-Type", outcome.Action.ContentType)
	}
	if outcome.Action.SetCookie != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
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

func (s *Site) dispatch(tx *engine.Tx, r *http.Request, normPath string, pb parsedBody, ck string) engine.ActionResult {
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

	// B. Stateful Auth & Pivot API (/api/v1/...)
	if strings.HasPrefix(normPath, "/api/v1/") {
		if res, handled := s.handleAPIv1(tx, r, normPath, pb); handled {
			return res
		}
	}

	// C. Catch-All Deterministic Decoy Handler
	return s.handleCatchAll(tx, r, normPath)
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
		return jsonResult(http.StatusOK, "decoy_actuator", sh.Service.ID, map[string]any{
			"activeProfiles": []string{"prod", sh.Region},
			"propertySources": []map[string]any{
				{
					"name": "vault:secret/helios/" + sh.Tier,
					"properties": map[string]any{
						"helios.gateway.domain":         map[string]any{"value": w.Domain()},
						"helios.vault.bootstrapToken":   map[string]any{"value": tok},
						"helios.vault.exchangeEndpoint": map[string]any{"value": "/api/v1/auth/exchange"},
						"helios.cluster.activeShard":    map[string]any{"value": sh.Service.ID},
					},
				},
			},
		})
	}

	if lower == "/graphql" || lower == "/api/graphql" {
		return jsonResult(http.StatusOK, "decoy_graphql", "", map[string]any{
			"data": map[string]any{
				"gatewayStatus": map[string]any{
					"product": w.Product(),
					"domain":  w.Domain(),
					"status":  "migrated_to_rest_v1",
				},
			},
			"extensions": map[string]any{
				"schema_doc":        "/openapi.json",
				"exchange_endpoint": "/api/v1/auth/exchange",
				"services_endpoint": "/api/v1/services",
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

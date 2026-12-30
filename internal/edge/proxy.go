package edge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxReplayBodyBytes      = 64 << 10
	defaultDecoyDialTimeout = 2 * time.Second
	defaultDecoyRespTimeout = 25 * time.Second
	maxQueryTokenScan       = 16
	maxTokenCandidateBytes  = 4096
)

var reGenericNativeToken = regexp.MustCompile(`^[a-z0-9]{2,8}_[A-Za-z0-9_-]{32}$`)

// ProxyConfig configures a dual-upstream Fail-Open Ouroboros Edge proxy.
type ProxyConfig struct {
	OriginURL          string
	DecoyURL           string
	Policy             *Policy
	Console            *ConsoleClient
	Breaker            *Breaker
	Mode               string
	VirtualPatchStatus int
	TokenPrefix        string
	Allowlist          []netip.Prefix
	TrustProxy         bool
	DecoyTimeout       time.Duration
	OriginTransport    http.RoundTripper
	DecoyTransport     http.RoundTripper
}

// Stats is a point-in-time snapshot of edge proxy counters and health flags,
// served by GET /edge/stats on the loopback admin listener.
type Stats struct {
	Mode              string `json:"mode"`
	TotalRequests     uint64 `json:"total_requests"`
	OriginForwarded   uint64 `json:"origin_forwarded"`
	ShadowDiverted    uint64 `json:"shadow_diverted"`
	VirtualPatched    uint64 `json:"virtual_patched"`
	AllowlistBypassed uint64 `json:"allowlist_bypassed"`
	FailOpenFallbacks uint64 `json:"fail_open_fallbacks"`
	DecoyErrors       uint64 `json:"decoy_errors"`
	BreakerOpen       bool   `json:"breaker_open"`
	DivertedUniqueIPs int    `json:"diverted_unique_ips"`
	SSEConnected      bool   `json:"sse_connected"`
}

// Proxy implements the 4-stage Fail-Open L1-L4 Shadow-Diversion Reverse Proxy.
type Proxy struct {
	mode               string
	virtualPatchStatus int
	tokenPrefix        string
	trustProxy         bool

	policy      *Policy
	allowlist   []netip.Prefix
	console     *ConsoleClient
	breaker     *Breaker
	originProxy *httputil.ReverseProxy
	decoyProxy  *httputil.ReverseProxy

	totalRequests     atomic.Uint64
	originForwarded   atomic.Uint64
	shadowDiverted    atomic.Uint64
	virtualPatched    atomic.Uint64
	allowlistBypassed atomic.Uint64
	failOpenFallbacks atomic.Uint64
	decoyErrors       atomic.Uint64
}

type ctxKeyClientIP struct{}
type ctxKeyFallback struct{}

type decoyFallback struct {
	origReq    *http.Request
	body       []byte
	replayable bool
}

type compositeReadCloser struct {
	io.Reader
	io.Closer
}

// NewProxy validates cfg and constructs a ready-to-serve Fail-Open Edge Proxy.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	originURL, err := parseUpstreamURL("origin", cfg.OriginURL)
	if err != nil {
		return nil, err
	}
	decoyURL, err := parseUpstreamURL("decoy", cfg.DecoyURL)
	if err != nil {
		return nil, err
	}

	mode := strings.TrimSpace(cfg.Mode)
	if mode == "" {
		mode = ModeEnforce
	}
	if mode != ModeEnforce && mode != ModeAlertOnly {
		return nil, fmt.Errorf("edge proxy: invalid mode %q (expected %q or %q)", mode, ModeEnforce, ModeAlertOnly)
	}

	vpStatus := cfg.VirtualPatchStatus
	if vpStatus == 0 {
		vpStatus = http.StatusForbidden
	}
	if vpStatus != http.StatusForbidden && vpStatus != http.StatusBadRequest {
		return nil, fmt.Errorf("edge proxy: invalid virtual patch status %d (expected 403 or 400)", vpStatus)
	}

	tokenPrefix := strings.TrimSpace(cfg.TokenPrefix)
	if tokenPrefix != "" && !validTokenPrefix(tokenPrefix) {
		return nil, fmt.Errorf("edge proxy: invalid token prefix %q", tokenPrefix)
	}
	if tokenPrefix == "" && cfg.Policy != nil {
		tokenPrefix = cfg.Policy.TokenPrefix
	}

	breaker := cfg.Breaker
	if breaker == nil {
		breaker = NewBreaker(DefaultMaxDivertIPs, DefaultBreakerWindow, nil)
	}

	var mergedAllow []netip.Prefix
	if cfg.Policy != nil && len(cfg.Policy.Allowlist) > 0 {
		mergedAllow = append(mergedAllow, cfg.Policy.Allowlist...)
	}
	for _, pfx := range cfg.Allowlist {
		if !slices.Contains(mergedAllow, pfx) {
			mergedAllow = append(mergedAllow, pfx)
		}
	}

	originTransport := cfg.OriginTransport
	if originTransport == nil {
		originTransport = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   5 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   64,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}
	}

	decoyTransport := cfg.DecoyTransport
	if decoyTransport == nil {
		dialTimeout := defaultDecoyDialTimeout
		respTimeout := defaultDecoyRespTimeout
		if cfg.DecoyTimeout > 0 {
			dialTimeout = min(cfg.DecoyTimeout, defaultDecoyDialTimeout)
			respTimeout = cfg.DecoyTimeout
		}
		decoyTransport = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   dialTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          64,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: respTimeout,
		}
	}

	p := &Proxy{
		mode:               mode,
		virtualPatchStatus: vpStatus,
		tokenPrefix:        tokenPrefix,
		trustProxy:         cfg.TrustProxy,
		policy:             cfg.Policy,
		allowlist:          mergedAllow,
		console:            cfg.Console,
		breaker:            breaker,
	}

	discardLog := log.New(io.Discard, "", 0)

	p.originProxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(originURL)
			if pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			}
			stripOuroborosHeaders(pr.Out.Header)
			setCleanForwardHeaders(pr.Out.Header, clientIPFromCtx(pr.In.Context()))
		},
		ModifyResponse: func(resp *http.Response) error {
			stripOuroborosHeaders(resp.Header)
			return nil
		},
		Transport: originTransport,
		ErrorLog:  discardLog,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			if r.Context().Err() != nil {
				return
			}
			writeJSONError(w, http.StatusBadGateway, "bad_gateway")
		},
	}

	p.decoyProxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(decoyURL)
			if pr.In.Host != "" {
				pr.Out.Host = pr.In.Host
			}
			stripOuroborosHeaders(pr.Out.Header)
			setCleanForwardHeaders(pr.Out.Header, clientIPFromCtx(pr.In.Context()))
		},
		ModifyResponse: func(resp *http.Response) error {
			stripOuroborosHeaders(resp.Header)
			return nil
		},
		Transport: decoyTransport,
		ErrorLog:  discardLog,
		ErrorHandler: func(w http.ResponseWriter, outReq *http.Request, _ error) {
			if outReq.Context().Err() != nil {
				return
			}
			p.decoyErrors.Add(1)
			p.failOpenFallbacks.Add(1)
			p.originForwarded.Add(1)

			fb := decoyFallbackFromCtx(outReq.Context())
			var fallbackReq *http.Request
			if fb != nil && fb.origReq != nil {
				fallbackReq = fb.origReq.Clone(outReq.Context())
				if fb.replayable {
					if len(fb.body) > 0 {
						fallbackReq.Body = io.NopCloser(bytes.NewReader(fb.body))
						fallbackReq.ContentLength = int64(len(fb.body))
						fallbackReq.TransferEncoding = nil
					} else {
						fallbackReq.Body = http.NoBody
						fallbackReq.ContentLength = 0
						fallbackReq.TransferEncoding = nil
					}
				} else {
					fallbackReq.Body = http.NoBody
					fallbackReq.ContentLength = 0
					fallbackReq.TransferEncoding = nil
				}
			} else {
				fallbackReq = outReq.Clone(outReq.Context())
				fallbackReq.URL.Scheme = ""
				fallbackReq.URL.Host = ""
				fallbackReq.Body = http.NoBody
				fallbackReq.ContentLength = 0
				fallbackReq.TransferEncoding = nil
			}
			p.originProxy.ServeHTTP(w, fallbackReq)
		},
	}

	return p, nil
}

// ServeHTTP executes the strict 4-stage Fail-Open pipeline:
//  1. Allowlist CIDR/IP bypass -> always origin.
//  2. Virtual-Patch match -> 403/400 in enforce mode, pass-through in alert-only.
//  3. Shadow-Diversion (enforce mode only): Console L3/L4 verdict OR verified
//     HoneyToken OR Policy ShadowDiverts match, gated by Breaker -> silent decoy
//     forward with Fail-Open fallback to origin on dead decoy.
//  4. Default transparent pass-through to origin.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.totalRequests.Add(1)

	clientIP := extractClientIP(r, p.trustProxy)
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyClientIP{}, clientIP))

	// Stage 1: Allowlist bypass -> always origin.
	if ipInPrefixes(clientIP, p.allowlist) {
		p.allowlistBypassed.Add(1)
		p.originForwarded.Add(1)
		p.originProxy.ServeHTTP(w, r)
		return
	}

	// Stage 2: Surgical Virtual-Patch.
	if p.matchVirtualPatch(r) {
		p.virtualPatched.Add(1)
		if p.mode == ModeEnforce {
			writeJSONError(w, p.virtualPatchStatus, "request_blocked")
			return
		}
		p.originForwarded.Add(1)
		p.originProxy.ServeHTTP(w, r)
		return
	}

	// Stage 3: Shadow-Diversion (enforce mode only).
	if p.mode == ModeEnforce {
		divert := false

		// (a) Console IP verdict (cache-first, SSE-warmed, 50ms hard Fail-Open timeout).
		if p.console != nil && clientIP != "" {
			v, ok := p.console.QueryVerdict(r.Context(), clientIP)
			if !ok {
				p.failOpenFallbacks.Add(1)
			} else if v.Found && (v.RecommendedTier == "L3" || v.RecommendedTier == "L4") {
				divert = true
			}
		}

		// (b) HoneyToken candidate cross-worker verification via Console /control/verify-token.
		if !divert && p.console != nil {
			if cand := extractTokenCandidate(r, p.tokenPrefix); cand != "" {
				tv, ok := p.console.VerifyToken(r.Context(), cand)
				if !ok {
					p.failOpenFallbacks.Add(1)
				} else if tv.Valid {
					divert = true
				}
			}
		}

		// (c) Policy ShadowDiverts match (ExactHoneypot or ExploitRegex).
		if !divert && p.matchShadowDivert(r) {
			divert = true
		}

		if divert {
			if p.breaker.AllowDivert(clientIP) {
				p.shadowDiverted.Add(1)
				p.forwardToDecoyWithFallback(w, r)
				return
			}
			// Circuit breaker tripped -> Fail-Open degradation to origin.
			p.failOpenFallbacks.Add(1)
		}
	}

	// Stage 4: Default transparent pass-through to origin.
	p.originForwarded.Add(1)
	p.originProxy.ServeHTTP(w, r)
}

func (p *Proxy) forwardToDecoyWithFallback(w http.ResponseWriter, r *http.Request) {
	fb := &decoyFallback{replayable: true}
	if r.Body != nil && r.Body != http.NoBody {
		buf, err := io.ReadAll(io.LimitReader(r.Body, maxReplayBodyBytes+1))
		if err != nil {
			fb.replayable = false
		} else if len(buf) <= maxReplayBodyBytes {
			_ = r.Body.Close()
			fb.body = buf
			fb.replayable = true
			r.Body = io.NopCloser(bytes.NewReader(buf))
			r.ContentLength = int64(len(buf))
			r.TransferEncoding = nil
		} else {
			fb.replayable = false
			r.Body = &compositeReadCloser{
				Reader: io.MultiReader(bytes.NewReader(buf), r.Body),
				Closer: r.Body,
			}
		}
	}

	fb.origReq = r.Clone(r.Context())
	decoyReq := r.WithContext(context.WithValue(r.Context(), ctxKeyFallback{}, fb))
	p.decoyProxy.ServeHTTP(w, decoyReq)
}

func (p *Proxy) matchVirtualPatch(r *http.Request) bool {
	if p.policy == nil {
		return false
	}
	for _, rule := range p.policy.VirtualPatches {
		if rule.MatchesRequest(r) {
			return true
		}
	}
	return false
}

func (p *Proxy) matchShadowDivert(r *http.Request) bool {
	if p.policy == nil {
		return false
	}
	for _, rule := range p.policy.ShadowDiverts {
		if rule.MatchesRequest(r) {
			return true
		}
	}
	return false
}

// Stats returns a point-in-time snapshot of all edge proxy counters and flags.
func (p *Proxy) Stats() Stats {
	if p == nil {
		return Stats{}
	}
	return Stats{
		Mode:              p.mode,
		TotalRequests:     p.totalRequests.Load(),
		OriginForwarded:   p.originForwarded.Load(),
		ShadowDiverted:    p.shadowDiverted.Load(),
		VirtualPatched:    p.virtualPatched.Load(),
		AllowlistBypassed: p.allowlistBypassed.Load(),
		FailOpenFallbacks: p.failOpenFallbacks.Load(),
		DecoyErrors:       p.decoyErrors.Load(),
		BreakerOpen:       p.breaker.IsOpen(),
		DivertedUniqueIPs: p.breaker.UniqueCount(),
		SSEConnected:      p.console != nil && p.console.SSEConnected(),
	}
}

// NewAdminHandler returns the loopback-only HTTP handler serving GET /edge/stats
// and GET /edge/metrics. It enforces method=GET (405 Allow: GET), rejects query
// parameters and request bodies (400), returns 404 for unknown paths, and sets
// Cache-Control: private, no-store.
func NewAdminHandler(p *Proxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "private, no-store")

		if r.URL.Path != "/edge/stats" && r.URL.Path != "/edge/metrics" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet {
			h.Set("Allow", http.MethodGet)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		st := p.Stats()
		if r.URL.Path == "/edge/metrics" {
			body := RenderMetrics(st)
			h.Set("Content-Type", MetricsContentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
			return
		}

		h.Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(st)
	})
}

func writeJSONError(w http.ResponseWriter, status int, errCode string) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "{\"error\":%q,\"status\":%d}\n", errCode, status)
}

func parseUpstreamURL(role, raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("edge proxy: %s URL is required", role)
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("edge proxy: invalid %s URL %q", role, raw)
	}
	return u, nil
}

func stripOuroborosHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-ouroboros-") {
			delete(h, k)
		}
	}
}

func setCleanForwardHeaders(h http.Header, clientIP string) {
	h.Del("Forwarded")
	h.Del("X-Forwarded-For")
	h.Del("X-Real-IP")
	if clientIP != "" {
		h.Set("X-Forwarded-For", clientIP)
		h.Set("X-Real-IP", clientIP)
	}
}

func clientIPFromCtx(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyClientIP{}).(string); ok {
		return v
	}
	return ""
}

func decoyFallbackFromCtx(ctx context.Context) *decoyFallback {
	if v, ok := ctx.Value(ctxKeyFallback{}).(*decoyFallback); ok {
		return v
	}
	return nil
}

func extractClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				cand := strings.TrimSpace(part)
				if addr, err := netip.ParseAddr(cand); err == nil && addr.Zone() == "" {
					return addr.Unmap().String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if addr, err := netip.ParseAddr(xri); err == nil && addr.Zone() == "" {
				return addr.Unmap().String()
			}
		}
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.Unmap().String()
	}
	return host
}

// extractTokenCandidate inspects Authorization, X-API-Key, X-Auth-Token,
// Cookie, and query parameters for a HoneyToken shape matching tokenPrefix
// (or any generic [a-z0-9]{2,8}_[A-Za-z0-9_-]{32} / JWT jti when prefix is unset).
func extractTokenCandidate(r *http.Request, tokenPrefix string) string {
	if r == nil {
		return ""
	}
	extract := func(raw string) string {
		if tokenPrefix != "" {
			return scene.ExtractRawToken(tokenPrefix, raw)
		}
		return extractGenericTokenCandidate(raw)
	}

	// 1. Authorization (Bearer, raw, or Basic user:pass).
	for _, auth := range r.Header.Values("Authorization") {
		if tok := extract(auth); tok != "" {
			return tok
		}
		trimmed := strings.TrimSpace(auth)
		if len(trimmed) > 6 && strings.EqualFold(trimmed[:6], "basic ") {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(trimmed[6:])); err == nil {
				user, pass, hasColon := strings.Cut(string(dec), ":")
				if hasColon {
					if tok := extract(pass); tok != "" {
						return tok
					}
				}
				if tok := extract(user); tok != "" {
					return tok
				}
			}
		}
	}

	// 2. X-API-Key / X-Auth-Token.
	for _, hdr := range []string{"X-API-Key", "X-Auth-Token"} {
		for _, v := range r.Header.Values(hdr) {
			if tok := extract(v); tok != "" {
				return tok
			}
		}
	}

	// 3. Cookie headers.
	for _, cookieHdr := range r.Header.Values("Cookie") {
		if tok := extract(cookieHdr); tok != "" {
			return tok
		}
	}

	// 4. Query parameters (prioritize canonical token keys, then scan bounded remainder).
	if r.URL != nil && r.URL.RawQuery != "" {
		q := r.URL.Query()
		for _, k := range []string{"token", "api_key", "access_token", "jwt"} {
			for _, v := range q[k] {
				if tok := extract(v); tok != "" {
					return tok
				}
			}
		}
		scanned := 0
		for _, vals := range q {
			for _, v := range vals {
				scanned++
				if scanned > maxQueryTokenScan {
					return ""
				}
				if tok := extract(v); tok != "" {
					return tok
				}
			}
		}
	}

	return ""
}

func extractGenericTokenCandidate(raw string) string {
	if len(raw) == 0 || len(raw) > maxTokenCandidateBytes {
		return ""
	}
	s := strings.TrimSpace(raw)
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if tok := unwrapGenericCandidate(s); tok != "" {
		return tok
	}
	if strings.Contains(s, "=") {
		for _, seg := range strings.Split(s, ";") {
			_, val, ok := strings.Cut(strings.TrimSpace(seg), "=")
			if !ok {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			if tok := unwrapGenericCandidate(val); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func unwrapGenericCandidate(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if reGenericNativeToken.MatchString(s) {
		return s
	}
	if strings.HasPrefix(s, "ak_") && reGenericNativeToken.MatchString(s[3:]) {
		return s[3:]
	}
	if jti, ok := extractGenericJWTJTI(s); ok {
		if reGenericNativeToken.MatchString(jti) {
			return jti
		}
		if strings.HasPrefix(jti, "ak_") && reGenericNativeToken.MatchString(jti[3:]) {
			return jti[3:]
		}
	}
	return ""
}

func extractGenericJWTJTI(s string) (string, bool) {
	if strings.Count(s, ".") != 2 {
		return "", false
	}
	p1 := strings.IndexByte(s, '.')
	p2 := strings.LastIndexByte(s, '.')
	if p1 <= 0 || p2 <= p1+1 || p2 >= len(s)-1 {
		return "", false
	}
	payRaw, err := base64.RawURLEncoding.DecodeString(s[p1+1 : p2])
	if err != nil {
		return "", false
	}
	var payload struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(payRaw, &payload); err != nil {
		return "", false
	}
	jti := strings.TrimSpace(payload.JTI)
	if jti == "" {
		return "", false
	}
	return jti, true
}

// ValidateMode reports whether mode is ModeEnforce or ModeAlertOnly.
func ValidateMode(mode string) error {
	if mode != ModeEnforce && mode != ModeAlertOnly {
		return errors.New("mode must be enforce or alert-only")
	}
	return nil
}

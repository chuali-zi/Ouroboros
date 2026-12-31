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
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bundle"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxReplayBodyBytes            = 64 << 10
	defaultDecoyDialTimeout       = 2 * time.Second
	defaultDecoyRespTimeout       = 25 * time.Second
	defaultDecoyUnhealthyCooldown = 5 * time.Second
	maxQueryTokenScan             = 16
	maxTokenCandidateBytes        = 4096

	fnvOffset64 uint64 = 14695981039346656037
	fnvPrime64  uint64 = 1099511628211
)

// ErrNoPolicyPath is returned by ReloadPolicyFile when neither an explicit path
// nor ProxyConfig.PolicyPath is configured on the proxy.
var ErrNoPolicyPath = errors.New("edge proxy: no policy path configured")

var reGenericNativeToken = regexp.MustCompile(`^[a-z0-9]{2,8}_[A-Za-z0-9_-]{32}$`)

// ProxyConfig configures a dual-upstream Fail-Open Ouroboros Edge proxy.
type ProxyConfig struct {
	OriginURL          string
	DecoyURL           string
	DecoyURLs          []*url.URL
	Policy             *Policy
	PolicyPath         string
	Console            *ConsoleClient
	Breaker            *Breaker
	Mode               string
	VirtualPatchStatus int
	TokenPrefix        string
	Allowlist          []netip.Prefix
	TrustProxy         bool
	DecoyTimeout       time.Duration
	TarpitMin          time.Duration
	TarpitMax          time.Duration
	AutoDivertBurst    int
	AutoDivertWindow   time.Duration
	AutoDivertTTL      time.Duration
	BurstTracker       *BurstTracker
	OriginTransport    http.RoundTripper
	DecoyTransport     http.RoundTripper
}

// Stats is a point-in-time snapshot of edge proxy counters and health flags,
// served by GET /edge/stats on the loopback admin listener.
type Stats struct {
	Mode               string `json:"mode"`
	TotalRequests      uint64 `json:"total_requests"`
	OriginForwarded    uint64 `json:"origin_forwarded"`
	ShadowDiverted     uint64 `json:"shadow_diverted"`
	VirtualPatched     uint64 `json:"virtual_patched"`
	AllowlistBypassed  uint64 `json:"allowlist_bypassed"`
	FailOpenFallbacks  uint64 `json:"fail_open_fallbacks"`
	DecoyErrors        uint64 `json:"decoy_errors"`
	BreakerOpen        bool   `json:"breaker_open"`
	DivertedUniqueIPs  int    `json:"diverted_unique_ips"`
	SSEConnected       bool   `json:"sse_connected"`
	PolicyReloads      uint64 `json:"policy_reloads"`
	PolicyReloadErrors uint64 `json:"policy_reload_errors"`
	LastReloadUnix     int64  `json:"last_reload_unix"`
	DecoyPoolSize      int    `json:"decoy_pool_size"`
	DecoyFailovers     uint64 `json:"decoy_failovers"`
	TarpitTotalMS      uint64 `json:"tarpit_total_ms"`
	AutoDiverts        uint64 `json:"auto_diverts"`
	BurstTrackedIPs    int    `json:"burst_tracked_ips"`
	BundleRevision     uint64 `json:"bundle_revision"`
	BundlePulls        uint64 `json:"bundle_pulls"`
	BundleRejections   uint64 `json:"bundle_rejections"`
}

// BundleApplyResult describes a signed policy bundle verified and atomically
// activated by Proxy.ApplyBundleBytes.
type BundleApplyResult struct {
	BundleID     string `json:"bundle_id"`
	Revision     uint64 `json:"revision"`
	Issuer       string `json:"issuer"`
	KeyID        string `json:"key_id"`
	PolicySHA256 string `json:"policy_sha256"`
	RawSHA256    string `json:"raw_sha256"`
}

// ReloadResponse is returned as JSON by POST /edge/reload on a successful
// zero-downtime atomic policy reload.
type ReloadResponse struct {
	Reloaded       bool   `json:"reloaded"`
	PolicyReloads  uint64 `json:"policy_reloads"`
	VirtualPatches int    `json:"virtual_patches"`
	ShadowDiverts  int    `json:"shadow_diverts"`
	TokenPrefix    string `json:"token_prefix"`
	LastReloadUnix int64  `json:"last_reload_unix"`
}

type adminReloadError struct {
	Reloaded bool   `json:"reloaded"`
	Error    string `json:"error"`
	Status   int    `json:"status"`
}

type decoyNode struct {
	url            *url.URL
	proxy          *httputil.ReverseProxy
	unhealthyUntil atomic.Int64
}

func (n *decoyNode) isHealthy(nowNano int64) bool {
	until := n.unhealthyUntil.Load()
	return until == 0 || nowNano >= until
}

func (n *decoyNode) markHealthy() {
	if n.unhealthyUntil.Load() != 0 {
		n.unhealthyUntil.Store(0)
	}
}

func (n *decoyNode) markUnhealthy(nowNano int64, cooldown time.Duration) {
	if cooldown <= 0 {
		return
	}
	n.unhealthyUntil.Store(nowNano + int64(cooldown))
}

// Proxy implements the 4-stage Fail-Open L1-L4 Shadow-Diversion Reverse Proxy.
type Proxy struct {
	mode                string
	virtualPatchStatus  int
	overrideTokenPrefix string
	trustProxy          bool

	policy        atomic.Pointer[Policy]
	baseAllowlist []netip.Prefix
	policyPath    string
	reloadMu      sync.Mutex

	console       *ConsoleClient
	breaker       *Breaker
	burst         *BurstTracker
	originProxy   *httputil.ReverseProxy
	decoys        []*decoyNode
	decoyCooldown time.Duration
	nowFunc       func() time.Time
	tarpitMin     time.Duration
	tarpitMax     time.Duration

	totalRequests      atomic.Uint64
	originForwarded    atomic.Uint64
	shadowDiverted     atomic.Uint64
	virtualPatched     atomic.Uint64
	allowlistBypassed  atomic.Uint64
	failOpenFallbacks  atomic.Uint64
	decoyErrors        atomic.Uint64
	decoyFailovers     atomic.Uint64
	tarpitTotalMS      atomic.Uint64
	autoDiverts        atomic.Uint64
	policyReloads      atomic.Uint64
	policyReloadErrors atomic.Uint64
	lastReloadUnix     atomic.Int64
	bundleRevision     atomic.Uint64
	bundlePulls        atomic.Uint64
	bundleRejections   atomic.Uint64
}

type ctxKeyClientIP struct{}
type ctxKeyFallback struct{}

type decoyFallback struct {
	origReq    *http.Request
	body       []byte
	replayable bool
	primaryIdx int
	triedMask  uint32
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

	var decoyURLs []*url.URL
	if len(cfg.DecoyURLs) > 0 {
		decoyURLs, err = normalizeDecoyURLs(cfg.DecoyURLs)
	} else {
		decoyURLs, err = ParseDecoyURLs(cfg.DecoyURL)
	}
	if err != nil {
		return nil, err
	}

	tarpitMin := cfg.TarpitMin
	tarpitMax := cfg.TarpitMax
	if tarpitMin < 0 || tarpitMax < 0 {
		return nil, errors.New("edge proxy: tarpit duration must not be negative")
	}
	if tarpitMin > 0 && tarpitMax == 0 {
		tarpitMax = tarpitMin
	}
	if tarpitMin > tarpitMax {
		return nil, fmt.Errorf("edge proxy: tarpit min %s exceeds max %s", tarpitMin, tarpitMax)
	}
	if tarpitMax > MaxTarpitDuration {
		return nil, fmt.Errorf("edge proxy: tarpit max %s exceeds maximum %s", tarpitMax, MaxTarpitDuration)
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

	overrideTokenPrefix := strings.TrimSpace(cfg.TokenPrefix)
	if overrideTokenPrefix != "" && !validTokenPrefix(overrideTokenPrefix) {
		return nil, fmt.Errorf("edge proxy: invalid token prefix %q", overrideTokenPrefix)
	}

	breaker := cfg.Breaker
	if breaker == nil {
		breaker = NewBreaker(DefaultMaxDivertIPs, DefaultBreakerWindow, nil)
	}

	if cfg.AutoDivertBurst < 0 || cfg.AutoDivertBurst > MaxAutoDivertBurst {
		return nil, fmt.Errorf("edge proxy: auto-divert burst %d out of range (0..%d)", cfg.AutoDivertBurst, MaxAutoDivertBurst)
	}
	if cfg.AutoDivertWindow < 0 {
		return nil, errors.New("edge proxy: auto-divert window must not be negative")
	}
	if cfg.AutoDivertTTL < 0 {
		return nil, errors.New("edge proxy: auto-divert ttl must not be negative")
	}
	burst := cfg.BurstTracker
	if burst == nil && cfg.AutoDivertBurst > 0 {
		burst = NewBurstTracker(cfg.AutoDivertBurst, cfg.AutoDivertWindow, cfg.AutoDivertTTL, MaxBurstTrackedIPs, nil)
	}

	var baseAllow []netip.Prefix
	for _, pfx := range cfg.Allowlist {
		if !slices.Contains(baseAllow, pfx) {
			baseAllow = append(baseAllow, pfx)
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
			MaxIdleConns:          max(64, len(decoyURLs)*8),
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       60 * time.Second,
			ResponseHeaderTimeout: respTimeout,
		}
	}

	p := &Proxy{
		mode:                mode,
		virtualPatchStatus:  vpStatus,
		overrideTokenPrefix: overrideTokenPrefix,
		trustProxy:          cfg.TrustProxy,
		baseAllowlist:       baseAllow,
		policyPath:          strings.TrimSpace(cfg.PolicyPath),
		console:             cfg.Console,
		breaker:             breaker,
		burst:               burst,
		decoyCooldown:       defaultDecoyUnhealthyCooldown,
		nowFunc:             time.Now,
		tarpitMin:           tarpitMin,
		tarpitMax:           tarpitMax,
	}
	if cfg.Policy != nil {
		p.policy.Store(cfg.Policy)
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

	p.decoys = make([]*decoyNode, len(decoyURLs))
	for i, u := range decoyURLs {
		idx := i
		target := u
		node := &decoyNode{url: target}
		node.proxy = &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.SetURL(target)
				if pr.In.Host != "" {
					pr.Out.Host = pr.In.Host
				}
				stripOuroborosHeaders(pr.Out.Header)
				setCleanForwardHeaders(pr.Out.Header, clientIPFromCtx(pr.In.Context()))
			},
			ModifyResponse: func(resp *http.Response) error {
				node.markHealthy()
				stripOuroborosHeaders(resp.Header)
				return nil
			},
			Transport: decoyTransport,
			ErrorLog:  discardLog,
			ErrorHandler: func(w http.ResponseWriter, outReq *http.Request, _ error) {
				p.handleDecoyError(idx, node, w, outReq)
			},
		}
		p.decoys[idx] = node
	}

	return p, nil
}

// SelectDecoyIndex maps clientIP to its primary decoy node index in
// [0, poolSize-1] using lock-free, zero-allocation FNV-1a 64-bit hashing
// combined with Jump Consistent Hash for campaign stickiness.
func (p *Proxy) SelectDecoyIndex(clientIP string) int {
	if p == nil || len(p.decoys) <= 1 {
		return 0
	}
	return jumpConsistentHash(fnv1a64String(clientIP), len(p.decoys))
}

func fnv1a64String(s string) uint64 {
	h := fnvOffset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= fnvPrime64
	}
	return h
}

func fnv1a64Pair(a, b string) uint64 {
	h := fnvOffset64
	for i := 0; i < len(a); i++ {
		h ^= uint64(a[i])
		h *= fnvPrime64
	}
	h ^= uint64('|')
	h *= fnvPrime64
	for i := 0; i < len(b); i++ {
		h ^= uint64(b[i])
		h *= fnvPrime64
	}
	return h
}

func jumpConsistentHash(key uint64, numBuckets int) int {
	if numBuckets <= 1 {
		return 0
	}
	var b int64 = -1
	var j int64
	n := int64(numBuckets)
	for j < n {
		b = j
		key = key*2862933555777941757 + 1
		j = int64(float64(b+1) * (float64(int64(1)<<31) / float64((key>>33)+1)))
	}
	return int(b)
}

func (p *Proxy) now() time.Time {
	if p != nil && p.nowFunc != nil {
		return p.nowFunc()
	}
	return time.Now()
}

// ServeHTTP executes the strict 4-stage Fail-Open pipeline:
//  1. Allowlist CIDR/IP bypass -> always origin (never enters burst tracking).
//  2. Virtual-Patch match -> 403/400 in enforce mode, pass-through in alert-only.
//  3. Shadow-Diversion (enforce mode only): Console L3/L4 verdict OR verified
//     HoneyToken OR Policy ShadowDiverts match OR optional per-IP burst
//     auto-diversion, gated by Breaker -> optional adaptive tarpit -> silent
//     consistent-hash decoy pool forward with ring-order decoy failover and
//     Fail-Open fallback to origin when all decoys are unavailable.
//  4. Default transparent pass-through to origin.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.totalRequests.Add(1)

	pol := p.policy.Load()

	clientIP := extractClientIP(r, p.trustProxy)
	r = r.WithContext(context.WithValue(r.Context(), ctxKeyClientIP{}, clientIP))

	// Stage 1: Allowlist bypass -> always origin.
	if ipInPrefixes(clientIP, p.baseAllowlist) || pol.IsAllowlisted(clientIP) {
		p.allowlistBypassed.Add(1)
		p.originForwarded.Add(1)
		p.originProxy.ServeHTTP(w, r)
		return
	}

	// Stage 2: Surgical Virtual-Patch.
	if matchVirtualPatch(pol, r) {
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
		autoDiverted := false
		isL4 := false

		// (a) Console IP verdict (cache-first, SSE-warmed, 50ms hard Fail-Open timeout).
		if p.console != nil && clientIP != "" {
			v, ok := p.console.QueryVerdict(r.Context(), clientIP)
			if !ok {
				p.failOpenFallbacks.Add(1)
			} else if v.Found && (v.RecommendedTier == "L3" || v.RecommendedTier == "L4") {
				divert = true
				if v.RecommendedTier == "L4" {
					isL4 = true
				}
			}
		}

		// (b) HoneyToken candidate cross-worker verification via Console /control/verify-token.
		if !divert && p.console != nil {
			if cand := extractTokenCandidate(r, p.effectiveTokenPrefix(pol)); cand != "" {
				tv, ok := p.console.VerifyToken(r.Context(), cand)
				if !ok {
					p.failOpenFallbacks.Add(1)
				} else if tv.Valid {
					divert = true
				}
			}
		}

		// (c) Policy ShadowDiverts match (ExactHoneypot or ExploitRegex).
		if !divert && matchShadowDivert(pol, r) {
			divert = true
		}

		// (d) Adaptive per-IP burst auto-diversion (only when (a)/(b)/(c) did not match).
		if !divert && p.burst != nil && p.burst.Observe(clientIP) {
			divert = true
			autoDiverted = true
		}

		if divert {
			if p.breaker.AllowDivert(clientIP) {
				if autoDiverted {
					p.autoDiverts.Add(1)
				}
				p.shadowDiverted.Add(1)
				var reqPath string
				if r.URL != nil {
					reqPath = r.URL.Path
				}
				if !p.applyTarpit(r.Context(), clientIP, reqPath, isL4) {
					return
				}
				p.forwardToDecoyWithFallback(w, r, clientIP)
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

func (p *Proxy) computeTarpitDelay(clientIP, reqPath string, isL4 bool) time.Duration {
	if p == nil || p.tarpitMax <= 0 {
		return 0
	}
	span := p.tarpitMax - p.tarpitMin
	if span <= 0 {
		return p.tarpitMin
	}
	half := span / 2
	var lo, hi time.Duration
	if isL4 {
		lo = p.tarpitMin + half
		hi = p.tarpitMax
	} else {
		lo = p.tarpitMin
		hi = p.tarpitMin + half
	}
	width := hi - lo
	if width <= 0 {
		return lo
	}
	h := fnv1a64Pair(clientIP, reqPath)
	return lo + time.Duration(h%uint64(width+1))
}

func (p *Proxy) applyTarpit(ctx context.Context, clientIP, reqPath string, isL4 bool) bool {
	delay := p.computeTarpitDelay(clientIP, reqPath, isL4)
	if delay <= 0 {
		return ctx.Err() == nil
	}
	if ctx.Err() != nil {
		return false
	}

	start := time.Now()
	timer := time.NewTimer(delay)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	select {
	case <-timer.C:
		ms := time.Since(start).Milliseconds()
		if ms < 1 {
			ms = 1
		}
		p.tarpitTotalMS.Add(uint64(ms))
		return true
	case <-ctx.Done():
		ms := time.Since(start).Milliseconds()
		if ms > 0 {
			p.tarpitTotalMS.Add(uint64(ms))
		}
		return false
	}
}

// Policy returns the currently active immutable Policy snapshot without locking.
func (p *Proxy) Policy() *Policy {
	if p == nil {
		return nil
	}
	return p.policy.Load()
}

// PolicyPath returns the configured defense-plan file or directory path used by
// ReloadPolicyFile when invoked with an empty path.
func (p *Proxy) PolicyPath() string {
	if p == nil {
		return ""
	}
	return p.policyPath
}

// ReloadPolicy atomically activates pol for subsequent requests without blocking
// in-flight traffic or resetting VerdictCache / Breaker state.
func (p *Proxy) ReloadPolicy(pol *Policy) {
	if p == nil {
		return
	}
	p.policy.Store(pol)
	p.lastReloadUnix.Store(time.Now().Unix())
	p.policyReloads.Add(1)
}

// ReloadPolicyFile reloads, validates, and atomically swaps the active policy
// from path (or the configured PolicyPath when path is empty). Concurrent file
// reloads are serialized via reloadMu to prevent ABA overwrites. If loading or
// validation fails, the existing policy remains active without interruption and
// policy_reload_errors is incremented.
func (p *Proxy) ReloadPolicyFile(path string) error {
	if p == nil {
		return ErrNoPolicyPath
	}
	target := strings.TrimSpace(path)
	if target == "" {
		target = p.policyPath
	}
	if target == "" {
		return ErrNoPolicyPath
	}

	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	pol, err := LoadPolicyFile(target)
	if err != nil {
		p.policyReloadErrors.Add(1)
		return err
	}
	p.ReloadPolicy(pol)
	return nil
}

// BundleRevision returns the monotonic revision of the most recently applied
// signed policy bundle (0 if no signed bundle has been applied yet).
func (p *Proxy) BundleRevision() uint64 {
	if p == nil {
		return 0
	}
	return p.bundleRevision.Load()
}

func (p *Proxy) incBundlePulls() {
	if p != nil {
		p.bundlePulls.Add(1)
	}
}

func (p *Proxy) incBundleRejections() {
	if p != nil {
		p.bundleRejections.Add(1)
	}
}

func (p *Proxy) incPolicyReloadErrors() {
	if p != nil {
		p.policyReloadErrors.Add(1)
	}
}

// ApplyBundleBytes verifies raw as a signed policy distribution bundle using
// key at time now, enforces strict monotonic anti-rollback (revision > current
// bundle revision), compiles the embedded defense-plan policy (extracting
// token_prefix from any embedded scenario payload when policy token_prefix is
// unset), and atomically activates the new policy under reloadMu.
//
// Fail-Safe invariant: on any verification, expiration, rollback, or policy
// compilation failure, the active policy and bundle revision remain completely
// untouched, while bundle_rejections and policy_reload_errors are incremented.
func (p *Proxy) ApplyBundleBytes(raw, key []byte, now time.Time) (BundleApplyResult, error) {
	if p == nil {
		return BundleApplyResult{}, errors.New("edge proxy: nil proxy")
	}
	if now.IsZero() {
		now = p.now()
	}

	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	curRev := p.bundleRevision.Load()
	verified, err := bundle.Verify(raw, bundle.VerifyOptions{
		Key:           key,
		Now:           now,
		MinRevision:   curRev,
		StrictGreater: true,
	})
	if err != nil {
		p.bundleRejections.Add(1)
		p.policyReloadErrors.Add(1)
		return BundleApplyResult{}, err
	}

	pol, err := LoadPolicyBytes(verified.PolicyBytes)
	if err != nil {
		p.bundleRejections.Add(1)
		p.policyReloadErrors.Add(1)
		return BundleApplyResult{}, err
	}
	if pol.TokenPrefix == "" && len(verified.ScenarioBytes) > 0 {
		if pfx := extractScenarioTokenPrefix(verified.ScenarioBytes); pfx != "" {
			pol.TokenPrefix = pfx
		}
	}

	p.ReloadPolicy(pol)
	p.bundleRevision.Store(verified.Bundle.Revision)

	return BundleApplyResult{
		BundleID:     verified.Bundle.BundleID,
		Revision:     verified.Bundle.Revision,
		Issuer:       verified.Bundle.Issuer,
		KeyID:        verified.Bundle.KeyID,
		PolicySHA256: verified.Bundle.PolicySHA256,
		RawSHA256:    verified.RawSHA256,
	}, nil
}

func (p *Proxy) effectiveTokenPrefix(pol *Policy) string {
	if p == nil {
		return ""
	}
	if p.overrideTokenPrefix != "" {
		return p.overrideTokenPrefix
	}
	if pol != nil {
		return pol.TokenPrefix
	}
	return ""
}

func (p *Proxy) selectInitialDecoy(primaryIdx int, nowNano int64) int {
	n := len(p.decoys)
	if n <= 1 {
		return 0
	}
	for off := 0; off < n; off++ {
		idx := (primaryIdx + off) % n
		if p.decoys[idx].isHealthy(nowNano) {
			return idx
		}
	}
	// All decoy nodes are in cooldown -> probe recovery starting from primaryIdx.
	return primaryIdx
}

func (p *Proxy) selectNextDecoy(failedIdx int, triedMask uint32, nowNano int64) (int, bool) {
	n := len(p.decoys)
	for off := 1; off < n; off++ {
		idx := (failedIdx + off) % n
		if triedMask&(1<<uint(idx)) != 0 {
			continue
		}
		if p.decoys[idx].isHealthy(nowNano) {
			return idx, true
		}
	}
	for off := 1; off < n; off++ {
		idx := (failedIdx + off) % n
		if triedMask&(1<<uint(idx)) == 0 {
			return idx, true
		}
	}
	return -1, false
}

func (p *Proxy) handleDecoyError(idx int, node *decoyNode, w http.ResponseWriter, outReq *http.Request) {
	if outReq.Context().Err() != nil {
		return
	}
	nowNano := p.now().UnixNano()
	node.markUnhealthy(nowNano, p.decoyCooldown)
	p.decoyErrors.Add(1)

	fb := decoyFallbackFromCtx(outReq.Context())
	if fb != nil && fb.origReq != nil && fb.replayable && len(p.decoys) > 1 {
		if nextIdx, ok := p.selectNextDecoy(idx, fb.triedMask, nowNano); ok {
			fb.triedMask |= 1 << uint(nextIdx)
			p.decoyFailovers.Add(1)
			retryReq := cloneReplayRequest(fb, outReq)
			p.decoys[nextIdx].proxy.ServeHTTP(w, retryReq)
			return
		}
	}

	p.failOpenFallbacks.Add(1)
	p.originForwarded.Add(1)
	fallbackReq := cloneOriginFallbackRequest(fb, outReq)
	p.originProxy.ServeHTTP(w, fallbackReq)
}

func cloneReplayRequest(fb *decoyFallback, outReq *http.Request) *http.Request {
	req := fb.origReq.Clone(outReq.Context())
	if len(fb.body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(fb.body))
		req.ContentLength = int64(len(fb.body))
		req.TransferEncoding = nil
	} else {
		req.Body = http.NoBody
		req.ContentLength = 0
		req.TransferEncoding = nil
	}
	return req
}

func cloneOriginFallbackRequest(fb *decoyFallback, outReq *http.Request) *http.Request {
	if fb != nil && fb.origReq != nil {
		fallbackReq := fb.origReq.Clone(outReq.Context())
		if fb.replayable && len(fb.body) > 0 {
			fallbackReq.Body = io.NopCloser(bytes.NewReader(fb.body))
			fallbackReq.ContentLength = int64(len(fb.body))
			fallbackReq.TransferEncoding = nil
		} else {
			fallbackReq.Body = http.NoBody
			fallbackReq.ContentLength = 0
			fallbackReq.TransferEncoding = nil
		}
		return fallbackReq
	}
	fallbackReq := outReq.Clone(outReq.Context())
	fallbackReq.URL.Scheme = ""
	fallbackReq.URL.Host = ""
	fallbackReq.Body = http.NoBody
	fallbackReq.ContentLength = 0
	fallbackReq.TransferEncoding = nil
	return fallbackReq
}

func (p *Proxy) forwardToDecoyWithFallback(w http.ResponseWriter, r *http.Request, clientIP string) {
	fb := &decoyFallback{
		replayable: true,
		primaryIdx: p.SelectDecoyIndex(clientIP),
	}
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

	orig := r.Clone(r.Context())
	orig.Body = http.NoBody
	fb.origReq = orig

	startIdx := p.selectInitialDecoy(fb.primaryIdx, p.now().UnixNano())
	fb.triedMask = 1 << uint(startIdx)
	decoyReq := r.WithContext(context.WithValue(r.Context(), ctxKeyFallback{}, fb))
	p.decoys[startIdx].proxy.ServeHTTP(w, decoyReq)
}

func matchVirtualPatch(pol *Policy, r *http.Request) bool {
	if pol == nil {
		return false
	}
	for _, rule := range pol.VirtualPatches {
		if rule.MatchesRequest(r) {
			return true
		}
	}
	return false
}

func matchShadowDivert(pol *Policy, r *http.Request) bool {
	if pol == nil {
		return false
	}
	for _, rule := range pol.ShadowDiverts {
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
		Mode:               p.mode,
		TotalRequests:      p.totalRequests.Load(),
		OriginForwarded:    p.originForwarded.Load(),
		ShadowDiverted:     p.shadowDiverted.Load(),
		VirtualPatched:     p.virtualPatched.Load(),
		AllowlistBypassed:  p.allowlistBypassed.Load(),
		FailOpenFallbacks:  p.failOpenFallbacks.Load(),
		DecoyErrors:        p.decoyErrors.Load(),
		BreakerOpen:        p.breaker.IsOpen(),
		DivertedUniqueIPs:  p.breaker.UniqueCount(),
		SSEConnected:       p.console != nil && p.console.SSEConnected(),
		PolicyReloads:      p.policyReloads.Load(),
		PolicyReloadErrors: p.policyReloadErrors.Load(),
		LastReloadUnix:     p.lastReloadUnix.Load(),
		DecoyPoolSize:      len(p.decoys),
		DecoyFailovers:     p.decoyFailovers.Load(),
		TarpitTotalMS:      p.tarpitTotalMS.Load(),
		AutoDiverts:        p.autoDiverts.Load(),
		BurstTrackedIPs:    p.burst.TrackedCount(),
		BundleRevision:     p.bundleRevision.Load(),
		BundlePulls:        p.bundlePulls.Load(),
		BundleRejections:   p.bundleRejections.Load(),
	}
}

// NewAdminHandler returns the loopback-only HTTP handler serving GET /edge/stats,
// GET /edge/metrics, and POST /edge/reload. It enforces strict HTTP methods
// (405 with Allow), rejects query parameters, RawPath encodings, absolute URIs,
// and request bodies (400), returns 404 for unknown paths, and sets
// Cache-Control: private, no-store.
func NewAdminHandler(p *Proxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "private, no-store")

		switch r.URL.Path {
		case "/edge/stats", "/edge/metrics":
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

		case "/edge/reload":
			if r.Method != http.MethodPost {
				h.Set("Allow", http.MethodPost)
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if r.URL.ForceQuery || r.URL.RawQuery != "" || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
				writeAdminReloadError(w, http.StatusBadRequest, "bad_request")
				return
			}
			if r.Body != nil && r.Body != http.NoBody {
				var probe [1]byte
				if n, _ := r.Body.Read(probe[:]); n > 0 {
					writeAdminReloadError(w, http.StatusBadRequest, "bad_request")
					return
				}
			}

			if err := p.ReloadPolicyFile(""); err != nil {
				if errors.Is(err, ErrNoPolicyPath) {
					writeAdminReloadError(w, http.StatusConflict, err.Error())
					return
				}
				writeAdminReloadError(w, http.StatusBadRequest, err.Error())
				return
			}

			pol := p.Policy()
			st := p.Stats()
			resp := ReloadResponse{
				Reloaded:       true,
				PolicyReloads:  st.PolicyReloads,
				TokenPrefix:    p.effectiveTokenPrefix(pol),
				LastReloadUnix: st.LastReloadUnix,
			}
			if pol != nil {
				resp.VirtualPatches = len(pol.VirtualPatches)
				resp.ShadowDiverts = len(pol.ShadowDiverts)
			}
			h.Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func writeAdminReloadError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(adminReloadError{
		Reloaded: false,
		Error:    msg,
		Status:   status,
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
// X-Vault-Token, X-Consul-Token, Cookie, and query parameters for a HoneyToken
// shape matching tokenPrefix (or any generic [a-z0-9]{2,8}_[A-Za-z0-9_-]{32} /
// JWT jti when prefix is unset).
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

	extractAPIKeyPart := func(part string) string {
		part = strings.TrimSpace(part)
		if part == "" || len(part) > maxTokenCandidateBytes {
			return ""
		}
		if tok := extract(part); tok != "" {
			return tok
		}
		if strings.HasPrefix(part, "ak_") {
			if tok := extract(part[3:]); tok != "" {
				return tok
			}
		}
		return ""
	}

	// 1. Authorization (Bearer, ApiKey direct/Base64(id:api_key), raw, or Basic user:pass).
	for _, auth := range r.Header.Values("Authorization") {
		if tok := extract(auth); tok != "" {
			return tok
		}
		trimmed := strings.TrimSpace(auth)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "apikey ") {
			val := strings.TrimSpace(trimmed[7:])
			if val != "" && len(val) <= maxTokenCandidateBytes {
				if tok := extractAPIKeyPart(val); tok != "" {
					return tok
				}
				if dec, ok := decodeBase64Candidate(val); ok {
					id, secret, hasColon := strings.Cut(string(dec), ":")
					if hasColon {
						if tok := extractAPIKeyPart(secret); tok != "" {
							return tok
						}
					}
					if tok := extractAPIKeyPart(id); tok != "" {
						return tok
					}
				}
			}
		}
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

	// 2. X-API-Key / X-Auth-Token / X-Vault-Token / X-Consul-Token.
	for _, hdr := range []string{"X-API-Key", "X-Auth-Token", "X-Vault-Token", "X-Consul-Token"} {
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

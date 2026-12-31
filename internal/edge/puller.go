package edge

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/bundle"
)

const (
	// DefaultBundlePollInterval is the default polling cadence for BundlePuller.
	DefaultBundlePollInterval = 30 * time.Second
	// MinBundlePollInterval is the minimum CLI-accepted polling interval for remote bundles.
	MinBundlePollInterval = 1 * time.Second
	// MaxBundlePollInterval is the maximum CLI-accepted polling interval for remote bundles.
	MaxBundlePollInterval = 24 * time.Hour
	// DefaultBundleFetchTimeout is the default per-request HTTP fetch timeout for BundlePuller.
	DefaultBundleFetchTimeout = 10 * time.Second

	bundleTimestampHeader = "X-Ouroboros-Fed-Timestamp"
	bundleSignatureHeader = "X-Ouroboros-Fed-Sig"
	bundleSigPrefix       = "sha256="
)

// BundlePullerConfig configures a remote signed policy bundle puller that
// periodically fetches HMAC-authenticated bundles and applies them atomically
// to Proxy with Fail-Safe anti-rollback protection.
type BundlePullerConfig struct {
	URL          string
	Key          []byte
	Proxy        *Proxy
	PollInterval time.Duration
	FetchTimeout time.Duration
	HTTPClient   *http.Client
	Clock        func() time.Time
	OnEvent      func(event string, err error)
}

// BundlePuller fetches signed Ouroboros policy bundles over HTTP(S),
// authenticating GET requests with HMAC-SHA256 headers compatible with
// Ouroboros federation bundle endpoints, supporting ETag conditional requests
// and same-bytes deduplication for static HTTP servers, and applying verified
// bundles atomically to Proxy.
type BundlePuller struct {
	urlStr       string
	signPath     string
	redactedURL  string
	key          []byte
	proxy        *Proxy
	pollInterval time.Duration
	fetchTimeout time.Duration
	client       *http.Client
	clock        func() time.Time
	onEvent      func(event string, err error)

	mu                sync.Mutex
	etag              string
	lastAppliedSHA256 string
	lastResult        BundleApplyResult
}

// ValidateBundleURL validates that raw is an http:// or https:// URL with a
// valid host, no embedded credentials, no fragment, and no control characters.
func ValidateBundleURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("bundle URL is required")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return nil, errors.New("bundle URL contains forbidden control character")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("invalid bundle URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("bundle URL scheme must be http or https")
	}
	if u.Opaque != "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("bundle URL must not contain opaque data, userinfo, or fragment")
	}
	host := strings.TrimSpace(u.Host)
	if host == "" || u.Hostname() == "" {
		return nil, errors.New("bundle URL missing host")
	}
	if err := validateHostPort(host); err != nil {
		return nil, fmt.Errorf("invalid bundle URL host: %w", err)
	}
	norm := *u
	norm.Scheme = scheme
	norm.Host = host
	return &norm, nil
}

// NewBundlePuller validates cfg and constructs a ready-to-use BundlePuller.
// Key bytes are defensively copied and never exposed in logs or error strings.
func NewBundlePuller(cfg BundlePullerConfig) (*BundlePuller, error) {
	u, err := ValidateBundleURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("edge bundle puller: %w", err)
	}
	if len(cfg.Key) < bundle.MinKeyBytes || len(cfg.Key) > bundle.MaxKeyBytes {
		return nil, fmt.Errorf("edge bundle puller: %w: key length must be %d..%d bytes, got %d",
			bundle.ErrKeyInvalid, bundle.MinKeyBytes, bundle.MaxKeyBytes, len(cfg.Key))
	}
	if cfg.Proxy == nil {
		return nil, errors.New("edge bundle puller: proxy is required")
	}

	pollInterval := cfg.PollInterval
	if pollInterval < 0 {
		return nil, errors.New("edge bundle puller: poll interval must not be negative")
	}
	if pollInterval == 0 {
		pollInterval = DefaultBundlePollInterval
	}

	fetchTimeout := cfg.FetchTimeout
	if fetchTimeout < 0 {
		return nil, errors.New("edge bundle puller: fetch timeout must not be negative")
	}
	if fetchTimeout == 0 {
		fetchTimeout = DefaultBundleFetchTimeout
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	var client *http.Client
	if cfg.HTTPClient != nil {
		cp := *cfg.HTTPClient
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = noRedirect
		}
		client = &cp
	} else {
		dialTimeout := min(fetchTimeout, 5*time.Second)
		client = &http.Client{
			Transport: &http.Transport{
				DialContext: (&net.Dialer{
					Timeout:   dialTimeout,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ResponseHeaderTimeout: fetchTimeout,
				MaxIdleConns:          4,
				MaxIdleConnsPerHost:   4,
				IdleConnTimeout:       60 * time.Second,
			},
			CheckRedirect: noRedirect,
		}
	}

	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	signPath := u.Path
	if signPath == "" {
		signPath = "/"
	}
	redacted := u.Scheme + "://" + u.Host + signPath

	keyCopy := make([]byte, len(cfg.Key))
	copy(keyCopy, cfg.Key)

	return &BundlePuller{
		urlStr:       u.String(),
		signPath:     signPath,
		redactedURL:  redacted,
		key:          keyCopy,
		proxy:        cfg.Proxy,
		pollInterval: pollInterval,
		fetchTimeout: fetchTimeout,
		client:       client,
		clock:        clock,
		onEvent:      cfg.OnEvent,
	}, nil
}

func (b *BundlePuller) now() time.Time {
	if b != nil && b.clock != nil {
		return b.clock()
	}
	return time.Now()
}

func (b *BundlePuller) emit(event string, err error) {
	if b != nil && b.onEvent != nil {
		b.onEvent(event, err)
	}
}

func (b *BundlePuller) currentETag() string {
	b.mu.Lock()
	etag := b.etag
	b.mu.Unlock()
	return etag
}

// signBundleGET computes the canonical HMAC-SHA256 request authentication
// headers over "GET\n<path>\n<unix_ts>" compatible with Ouroboros federation.
func signBundleGET(key []byte, urlPath string, now time.Time) (ts, sig string) {
	ts = strconv.FormatInt(now.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("GET\n" + urlPath + "\n" + ts))
	return ts, bundleSigPrefix + hex.EncodeToString(mac.Sum(nil))
}

// CloseIdleConnections releases idle HTTP connections held by the puller client.
func (b *BundlePuller) CloseIdleConnections() {
	if b != nil && b.client != nil {
		b.client.CloseIdleConnections()
	}
}

// PullOnce executes a single remote bundle fetch, verification, and atomic
// policy hot-update cycle. All network I/O runs completely outside Proxy.reloadMu.
//
// Behavior summary:
//   - Always increments proxy bundle_pulls.
//   - HTTP 304 Not Modified returns (false, {}, nil) without error.
//   - Network errors or non-200 HTTP statuses increment policy_reload_errors
//     (never bundle_rejections) and preserve the active policy; caller context
//     cancellation (ctx.Err() != nil, distinct from per-request fetchTimeout)
//     returns the error without incrementing policy_reload_errors.
//   - HTTP 200 OK reads up to bundle.MaxBundleBytes+1 bytes; oversized bodies
//     increment bundle_rejections + policy_reload_errors.
//   - HTTP 200 OK whose raw SHA-256 matches the currently applied bundle returns
//     (false, lastResult, nil) silently (preventing false rollback alarms on
//     static HTTP servers that omit ETag).
//   - Otherwise delegates to Proxy.ApplyBundleBytes; on success updates ETag and
//     lastAppliedSHA256.
func (b *BundlePuller) PullOnce(ctx context.Context) (applied bool, res BundleApplyResult, err error) {
	if b == nil || b.proxy == nil {
		return false, BundleApplyResult{}, errors.New("edge bundle puller: nil puller")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	b.proxy.incBundlePulls()

	fetchCtx, cancel := context.WithTimeout(ctx, b.fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, b.urlStr, nil)
	if err != nil {
		wrapErr := fmt.Errorf("edge bundle puller: build request: %w", err)
		if ctx.Err() == nil {
			b.proxy.incPolicyReloadErrors()
			b.emit("error", wrapErr)
		}
		return false, BundleApplyResult{}, wrapErr
	}
	req.Header.Set("Accept", "application/json")

	ts, sig := signBundleGET(b.key, b.signPath, b.now())
	req.Header.Set(bundleTimestampHeader, ts)
	req.Header.Set(bundleSignatureHeader, sig)
	if etag := b.currentETag(); etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := b.client.Do(req)
	if err != nil {
		wrapErr := fmt.Errorf("edge bundle puller: fetch %s: %w", b.redactedURL, err)
		if ctx.Err() == nil {
			b.proxy.incPolicyReloadErrors()
			b.emit("error", wrapErr)
		}
		return false, BundleApplyResult{}, wrapErr
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if respETag := strings.TrimSpace(resp.Header.Get("ETag")); respETag != "" {
			b.mu.Lock()
			b.etag = respETag
			b.mu.Unlock()
		}
		b.emit("not_modified", nil)
		return false, BundleApplyResult{}, nil
	}

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		b.proxy.incPolicyReloadErrors()
		statusErr := fmt.Errorf("edge bundle puller: fetch %s returned HTTP %d", b.redactedURL, resp.StatusCode)
		b.emit("error", statusErr)
		return false, BundleApplyResult{}, statusErr
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, bundle.MaxBundleBytes+1))
	if err != nil {
		readErr := fmt.Errorf("edge bundle puller: read %s: %w", b.redactedURL, err)
		if ctx.Err() == nil {
			b.proxy.incPolicyReloadErrors()
			b.emit("error", readErr)
		}
		return false, BundleApplyResult{}, readErr
	}
	if len(raw) > bundle.MaxBundleBytes {
		b.proxy.incBundleRejections()
		b.proxy.incPolicyReloadErrors()
		sizeErr := fmt.Errorf("%w: remote bundle exceeds maximum size (%d bytes)", bundle.ErrInvalidBundle, bundle.MaxBundleBytes)
		b.emit("rejected", sizeErr)
		return false, BundleApplyResult{}, sizeErr
	}

	sum := sha256.Sum256(raw)
	rawSHA := hex.EncodeToString(sum[:])

	b.mu.Lock()
	if b.lastAppliedSHA256 != "" && rawSHA == b.lastAppliedSHA256 {
		lastRes := b.lastResult
		if respETag := strings.TrimSpace(resp.Header.Get("ETag")); respETag != "" {
			b.etag = respETag
		}
		b.mu.Unlock()
		b.emit("unchanged", nil)
		return false, lastRes, nil
	}
	b.mu.Unlock()

	res, err = b.proxy.ApplyBundleBytes(raw, b.key, b.now())
	if err != nil {
		b.emit("rejected", err)
		return false, BundleApplyResult{}, err
	}

	respETag := strings.TrimSpace(resp.Header.Get("ETag"))
	b.mu.Lock()
	if res.Revision >= b.lastResult.Revision {
		b.etag = respETag
		b.lastAppliedSHA256 = rawSHA
		b.lastResult = res
	}
	b.mu.Unlock()
	b.emit("applied", nil)
	return true, res, nil
}

// Start spawns a single background goroutine that performs an immediate initial
// pull and then polls periodically on PollInterval until ctx is canceled or the
// returned stop function is called. stop is idempotent and waits cleanly for
// goroutine termination before closing idle HTTP connections.
func (b *BundlePuller) Start(ctx context.Context) (stop func()) {
	if b == nil {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	pullCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var stopOnce sync.Once

	wg.Add(1)
	go func() {
		defer wg.Done()

		if pullCtx.Err() == nil {
			_, _, _ = b.PullOnce(pullCtx)
		}
		if pullCtx.Err() != nil {
			return
		}

		ticker := time.NewTicker(b.pollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-pullCtx.Done():
				return
			case <-ticker.C:
				if pullCtx.Err() != nil {
					return
				}
				_, _, _ = b.PullOnce(pullCtx)
			}
		}
	}()

	return func() {
		stopOnce.Do(func() {
			cancel()
			wg.Wait()
			b.CloseIdleConnections()
		})
	}
}

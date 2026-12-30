package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// DefaultVerdictTimeout is the hard Fail-Open timeout for Console RPC calls.
	DefaultVerdictTimeout = 50 * time.Millisecond

	maxConsoleRespBytes = 64 << 10
	maxSSELineBytes     = 64 << 10
	sseBackoffMin       = 100 * time.Millisecond
	sseBackoffMax       = 2 * time.Second
)

// ConsoleClient queries the loopback Ouroboros Console verdict and HoneyToken
// verification APIs under a strict Fail-Open timeout and maintains an optional
// background SSE subscriber to warm the local VerdictCache in real time.
type ConsoleClient struct {
	baseURL      string
	bearerKey    string
	timeout      time.Duration
	cache        *VerdictCache
	rpcClient    *http.Client
	sseClient    *http.Client
	sseConnected atomic.Bool
}

// NewConsoleClient constructs a validated ConsoleClient. bearerKey is never
// logged or included in error strings.
func NewConsoleClient(baseURL, bearerKey string, timeout time.Duration, cache *VerdictCache) (*ConsoleClient, error) {
	rawURL := strings.TrimSpace(baseURL)
	if rawURL == "" {
		return nil, errors.New("edge console client: base URL is empty")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("edge console client: invalid console URL %q", rawURL)
	}
	key := strings.TrimSpace(bearerKey)
	if key == "" || strings.ContainsAny(key, " \t\r\n") {
		return nil, errors.New("edge console client: invalid bearer key")
	}
	if timeout <= 0 {
		timeout = DefaultVerdictTimeout
	}
	if cache == nil {
		cache = NewVerdictCache(DefaultVerdictCacheTTL, MaxVerdictCacheEntries, nil)
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	rpcTransport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}

	sseTransport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConns:          4,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       60 * time.Second,
	}

	return &ConsoleClient{
		baseURL:   strings.TrimRight(u.String(), "/"),
		bearerKey: key,
		timeout:   timeout,
		cache:     cache,
		rpcClient: &http.Client{
			Transport:     rpcTransport,
			CheckRedirect: noRedirect,
		},
		sseClient: &http.Client{
			Transport:     sseTransport,
			CheckRedirect: noRedirect,
		},
	}, nil
}

// Cache returns the underlying VerdictCache used by this client.
func (c *ConsoleClient) Cache() *VerdictCache {
	if c == nil {
		return nil
	}
	return c.cache
}

// SSEConnected reports whether the background SSE subscriber has received
// event: ready and is actively connected to /control/verdicts/stream.
func (c *ConsoleClient) SSEConnected() bool {
	if c == nil {
		return false
	}
	return c.sseConnected.Load()
}

// CloseIdleConnections releases idle HTTP connections held by RPC and SSE transports.
func (c *ConsoleClient) CloseIdleConnections() {
	if c == nil {
		return
	}
	if c.rpcClient != nil {
		c.rpcClient.CloseIdleConnections()
	}
	if c.sseClient != nil {
		c.sseClient.CloseIdleConnections()
	}
}

// QueryVerdict checks the local VerdictCache first, falling back to
// GET /control/verdict?ip=... under the hard Fail-Open timeout. Any transport
// error, timeout, non-200 status, or decode failure returns (Verdict{}, false).
func (c *ConsoleClient) QueryVerdict(ctx context.Context, ip string) (engine.Verdict, bool) {
	if c == nil {
		return engine.Verdict{}, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return engine.Verdict{}, false
	}
	normIP := addr.Unmap().String()

	if v, ok := c.cache.Get(normIP); ok {
		return v, true
	}

	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	endpoint := c.baseURL + "/control/verdict?ip=" + url.QueryEscape(normIP)
	req, err := http.NewRequestWithContext(rpcCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return engine.Verdict{}, false
	}
	req.Header.Set("Authorization", "Bearer "+c.bearerKey)
	req.Header.Set("Accept", "application/json")

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return engine.Verdict{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return engine.Verdict{}, false
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxConsoleRespBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxConsoleRespBytes {
		return engine.Verdict{}, false
	}

	var v engine.Verdict
	if err := json.Unmarshal(raw, &v); err != nil {
		return engine.Verdict{}, false
	}
	if v.IP == "" {
		v.IP = normIP
	}
	c.cache.Set(normIP, v)
	return v, true
}

// VerifyToken validates a HoneyToken candidate via POST /control/verify-token
// under the hard Fail-Open timeout. Any error, timeout, or non-200 returns
// (TokenVerification{}, false).
func (c *ConsoleClient) VerifyToken(ctx context.Context, rawToken string) (engine.TokenVerification, bool) {
	if c == nil {
		return engine.TokenVerification{}, false
	}
	tok := strings.TrimSpace(rawToken)
	if tok == "" || len(tok) > 4096 {
		return engine.TokenVerification{}, false
	}

	payload, err := json.Marshal(struct {
		Token string `json:"token"`
	}{Token: tok})
	if err != nil {
		return engine.TokenVerification{}, false
	}

	rpcCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	endpoint := c.baseURL + "/control/verify-token"
	req, err := http.NewRequestWithContext(rpcCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return engine.TokenVerification{}, false
	}
	req.Header.Set("Authorization", "Bearer "+c.bearerKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.rpcClient.Do(req)
	if err != nil {
		return engine.TokenVerification{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return engine.TokenVerification{}, false
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxConsoleRespBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxConsoleRespBytes {
		return engine.TokenVerification{}, false
	}

	var tv engine.TokenVerification
	if err := json.Unmarshal(raw, &tv); err != nil {
		return engine.TokenVerification{}, false
	}
	return tv, true
}

// StartSSE spawns a single background goroutine subscribing to
// GET /control/verdicts/stream, warming the VerdictCache on every pushed
// event: verdict frame, and reconnecting with cancellable backoff (100ms..2s).
// Calling the returned stop function cancels the stream and waits cleanly for
// goroutine exit.
func (c *ConsoleClient) StartSSE(ctx context.Context) (stop func()) {
	if c == nil {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	subCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	var stopOnce sync.Once

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer c.sseConnected.Store(false)

		backoff := sseBackoffMin
		for subCtx.Err() == nil {
			hadReady := c.consumeSSEOnce(subCtx)
			c.sseConnected.Store(false)

			if subCtx.Err() != nil {
				return
			}
			if hadReady {
				backoff = sseBackoffMin
			}

			timer := time.NewTimer(backoff)
			select {
			case <-subCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > sseBackoffMax {
				backoff = sseBackoffMax
			}
		}
	}()

	return func() {
		stopOnce.Do(func() {
			cancel()
			wg.Wait()
			c.sseConnected.Store(false)
			c.sseClient.CloseIdleConnections()
		})
	}
}

func (c *ConsoleClient) consumeSSEOnce(ctx context.Context) bool {
	endpoint := c.baseURL + "/control/verdicts/stream"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+c.bearerKey)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), maxSSELineBytes)

	var (
		eventType string
		dataLines []string
		hadReady  bool
	)

	dispatch := func() {
		if len(dataLines) == 0 && eventType == "" {
			return
		}
		payload := strings.Join(dataLines, "\n")
		switch eventType {
		case "ready":
			c.sseConnected.Store(true)
			hadReady = true
		case "verdict":
			if payload != "" {
				var v engine.Verdict
				if err := json.Unmarshal([]byte(payload), &v); err == nil && v.IP != "" {
					if addr, err := netip.ParseAddr(strings.TrimSpace(v.IP)); err == nil && addr.Zone() == "" {
						normIP := addr.Unmap().String()
						v.IP = normIP
						c.cache.Set(normIP, v)
					}
				}
			}
		}
		eventType = ""
		dataLines = dataLines[:0]
	}

	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			dispatch()
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment (e.g. ": keepalive")
			continue
		}
		field, value, hasColon := strings.Cut(line, ":")
		if !hasColon {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			eventType = strings.TrimSpace(value)
		case "data":
			dataLines = append(dataLines, value)
		}
	}

	return hadReady
}

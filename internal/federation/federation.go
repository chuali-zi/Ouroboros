// Package federation implements a standalone, zero-dependency HMAC-SHA256
// multi-node verdict federation hub for Ouroboros.
//
// It intentionally depends only on the Go standard library so it forms a pure
// leaf package in the import DAG, decoupled from internal/engine and
// internal/scene via value DTOs and callbacks.
package federation

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// SchemaVersion identifies the wire envelope schema for Ouroboros federation.
	SchemaVersion = "ouroboros-fed-v1"
	// SignatureHeader carries "sha256=<hex>" HMAC-SHA256 signatures over the raw HTTP body.
	SignatureHeader = "X-Ouroboros-Fed-Sig"
	// IngestPath is the sole inbound HTTP path served by Hub.Handler.
	IngestPath = "/federation/ingest"

	// MaxIngestBodyBytes caps inbound federation HTTP payloads at 256 KiB.
	MaxIngestBodyBytes = 256 << 10
	// MaxBatchSize caps the number of verdicts accepted or pushed per envelope.
	MaxBatchSize = 64
	// MaxClockSkew is the default allowed absolute difference between now and Envelope.SentAt.
	MaxClockSkew = 5 * time.Minute
	// NonceRingCap bounds the replay-detection nonce ring buffer.
	NonceRingCap = 4096
	// PeerTableCap bounds the active federated peer verdict table.
	PeerTableCap = 8192
	// DefaultVerdictTTL is the default time-to-live for federated verdicts.
	DefaultVerdictTTL = 10 * time.Minute
	// DefaultPushTimeout is the default per-request outbound HTTP push timeout.
	DefaultPushTimeout = 2 * time.Second
	// DefaultPushInterval is the default batch flush cadence for StartPusher.
	DefaultPushInterval = 250 * time.Millisecond
	// DefaultOutboxCap bounds the asynchronous outbound verdict queue.
	DefaultOutboxCap = 1024
	// MinKeyBytes is the minimum allowed HMAC shared key length in bytes.
	MinKeyBytes = 32
	// MaxKeyBytes is the maximum allowed HMAC shared key length in bytes.
	MaxKeyBytes = 128
	// MaxPeers caps the number of configured outbound peer endpoints.
	MaxPeers = 32

	minNonceLen     = 16
	maxNonceLen     = 64
	maxNodeIDLen    = 128
	maxCampaignLen  = 128
	maxActionLen    = 64
	maxSeverityLen  = 32
	maxKeyFileBytes = MaxKeyBytes + 16
	sigPrefix       = "sha256="
)

// PeerVerdict is the wire-format and table DTO representing an active-defense
// verdict shared across federated Ouroboros nodes.
type PeerVerdict struct {
	IP              string    `json:"ip"`
	CampaignID      string    `json:"campaign_id,omitempty"`
	OriginNodeID    string    `json:"origin_node_id,omitempty"`
	RecommendedTier string    `json:"recommended_tier"`
	Action          string    `json:"action,omitempty"`
	MaxSeverity     string    `json:"max_severity,omitempty"`
	Depth           int       `json:"depth,omitempty"`
	WorkerCount     int       `json:"worker_count,omitempty"`
	Correlations    int       `json:"correlations,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
}

// Envelope wraps a signed batch of PeerVerdicts transmitted between peers.
type Envelope struct {
	SchemaVersion string        `json:"schema_version"`
	NodeID        string        `json:"node_id"`
	SentAt        time.Time     `json:"sent_at"`
	Nonce         string        `json:"nonce"`
	Verdicts      []PeerVerdict `json:"verdicts"`
}

// Stats captures a point-in-time snapshot of federation health and counters.
type Stats struct {
	NodeID           string `json:"node_id"`
	PeersConfigured  int    `json:"peers_configured"`
	ActiveVerdicts   int    `json:"active_verdicts"`
	EnvelopesSent    uint64 `json:"envelopes_sent"`
	EnvelopesRecv    uint64 `json:"envelopes_recv"`
	VerdictsSent     uint64 `json:"verdicts_sent"`
	VerdictsIngested uint64 `json:"verdicts_ingested"`
	AuthFailures     uint64 `json:"auth_failures"`
	ReplayRejected   uint64 `json:"replay_rejected"`
	LoopIgnored      uint64 `json:"loop_ignored"`
	PushErrors       uint64 `json:"push_errors"`
	Dropped          uint64 `json:"dropped"`
}

// Config configures a federation Hub instance.
type Config struct {
	NodeID        string
	SharedKey     []byte
	Peers         []string
	VerdictTTL    time.Duration
	ClockSkew     time.Duration
	PushTimeout   time.Duration
	PushInterval  time.Duration
	Clock         func() time.Time
	HTTPClient    *http.Client
	OnPeerVerdict func(PeerVerdict)
}

type tableEntry struct {
	verdict PeerVerdict
	prev    *tableEntry
	next    *tableEntry
}

type nonceRing struct {
	ring [NonceRingCap]string
	set  map[string]struct{}
	idx  int
}

func newNonceRing() nonceRing {
	return nonceRing{
		set: make(map[string]struct{}, 256),
	}
}

// seenOrAdd reports whether nonce is already present in the bounded ring.
// If not present, it records nonce and evicts the oldest entry when full.
func (r *nonceRing) seenOrAdd(nonce string) bool {
	if _, exists := r.set[nonce]; exists {
		return true
	}
	if old := r.ring[r.idx]; old != "" {
		delete(r.set, old)
	}
	r.ring[r.idx] = nonce
	r.set[nonce] = struct{}{}
	r.idx = (r.idx + 1) % NonceRingCap
	return false
}

// Hub coordinates inbound HMAC-authenticated verdict ingestion, bounded
// replay-protected peer verdict storage, and asynchronous batched fan-out to
// configured federation peers.
type Hub struct {
	nodeID        string
	sharedKey     []byte
	peers         []string
	verdictTTL    time.Duration
	clockSkew     time.Duration
	pushTimeout   time.Duration
	pushInterval  time.Duration
	clock         func() time.Time
	httpClient    *http.Client
	ownTransport  *http.Transport
	onPeerVerdict func(PeerVerdict)

	outbox        chan PeerVerdict
	pusherRunning atomic.Bool

	mu            sync.Mutex
	table         map[string]*tableEntry
	head          *tableEntry
	tail          *tableEntry
	lastFullSweep time.Time
	nonces        nonceRing

	envelopesSent    atomic.Uint64
	envelopesRecv    atomic.Uint64
	verdictsSent     atomic.Uint64
	verdictsIngested atomic.Uint64
	authFailures     atomic.Uint64
	replayRejected   atomic.Uint64
	loopIgnored      atomic.Uint64
	pushErrors       atomic.Uint64
	dropped          atomic.Uint64
}

// LoadKeyFile loads an HMAC shared secret from a regular, non-symlink file with
// owner-only (0600/0400) permissions. It verifies Lstat/Fstat identity via
// os.SameFile to defend against symlink swaps and TOCTOU races, and requires
// the trimmed key length to be within [MinKeyBytes, MaxKeyBytes] (32..128 bytes).
func LoadKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("federation key file path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("federation key file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("federation key file must be a regular file")
	}
	if info.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("federation key file exceeds size limit (%d bytes)", maxKeyFileBytes)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0177 != 0 {
		return nil, errors.New("federation key file must have owner-only permissions (0600)")
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > maxKeyFileBytes {
		return nil, errors.New("federation key file changed while opening")
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0177 != 0 {
		return nil, errors.New("federation key file must have owner-only permissions (0600)")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("federation key file exceeds size limit (%d bytes)", maxKeyFileBytes)
	}

	key := bytes.TrimSpace(raw)
	if len(key) < MinKeyBytes || len(key) > MaxKeyBytes {
		return nil, fmt.Errorf("federation key length must be %d..%d bytes, got %d", MinKeyBytes, MaxKeyBytes, len(key))
	}
	return append([]byte(nil), key...), nil
}

// SignBody returns "sha256=" + lowercase hex(HMAC-SHA256(key, body)).
// Returns an empty string if key is empty.
func SignBody(key, body []byte) string {
	if len(key) == 0 {
		return ""
	}
	var sum [sha256.Size]byte
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	mac.Sum(sum[:0])

	var out [len(sigPrefix) + sha256.Size*2]byte
	copy(out[:len(sigPrefix)], sigPrefix)
	hex.Encode(out[len(sigPrefix):], sum[:])
	return string(out[:])
}

// VerifySignature validates a "sha256=<hex>" HMAC-SHA256 header in constant time.
func VerifySignature(key, body []byte, sigHeader string) bool {
	if len(key) == 0 || !strings.HasPrefix(sigHeader, sigPrefix) {
		return false
	}
	hexPart := sigHeader[len(sigPrefix):]
	if len(hexPart) != sha256.Size*2 {
		return false
	}
	var hexBuf [sha256.Size * 2]byte
	copy(hexBuf[:], hexPart)
	var got [sha256.Size]byte
	if _, err := hex.Decode(got[:], hexBuf[:]); err != nil {
		return false
	}
	var expected [sha256.Size]byte
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	mac.Sum(expected[:0])
	return hmac.Equal(got[:], expected[:])
}

// NewHub validates cfg and constructs a federation Hub ready to serve inbound
// envelopes via Handler() and push outbound batches via StartPusher(ctx).
func NewHub(cfg Config) (*Hub, error) {
	nodeID := strings.TrimSpace(cfg.NodeID)
	if !validTokenString(nodeID, 1, maxNodeIDLen) {
		return nil, errors.New("federation node_id must be 1..128 printable non-whitespace ASCII characters")
	}
	if len(cfg.SharedKey) < MinKeyBytes || len(cfg.SharedKey) > MaxKeyBytes {
		return nil, fmt.Errorf("federation shared key must be %d..%d bytes, got %d", MinKeyBytes, MaxKeyBytes, len(cfg.SharedKey))
	}

	peers, err := normalizePeers(cfg.Peers)
	if err != nil {
		return nil, err
	}

	verdictTTL := cfg.VerdictTTL
	if verdictTTL <= 0 {
		verdictTTL = DefaultVerdictTTL
	}
	clockSkew := cfg.ClockSkew
	if clockSkew <= 0 {
		clockSkew = MaxClockSkew
	}
	pushTimeout := cfg.PushTimeout
	if pushTimeout <= 0 {
		pushTimeout = DefaultPushTimeout
	}
	pushInterval := cfg.PushInterval
	if pushInterval <= 0 {
		pushInterval = DefaultPushInterval
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	var (
		client       *http.Client
		ownTransport *http.Transport
	)
	if cfg.HTTPClient == nil {
		ownTransport = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   pushTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ResponseHeaderTimeout: pushTimeout,
			MaxIdleConns:          MaxPeers * 2,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       60 * time.Second,
		}
		client = &http.Client{
			Transport:     ownTransport,
			Timeout:       pushTimeout,
			CheckRedirect: noRedirect,
		}
	} else {
		copied := *cfg.HTTPClient
		if copied.Timeout <= 0 {
			copied.Timeout = pushTimeout
		}
		copied.CheckRedirect = noRedirect
		client = &copied
	}

	return &Hub{
		nodeID:        nodeID,
		sharedKey:     append([]byte(nil), cfg.SharedKey...),
		peers:         peers,
		verdictTTL:    verdictTTL,
		clockSkew:     clockSkew,
		pushTimeout:   pushTimeout,
		pushInterval:  pushInterval,
		clock:         clock,
		httpClient:    client,
		ownTransport:  ownTransport,
		onPeerVerdict: cfg.OnPeerVerdict,
		outbox:        make(chan PeerVerdict, DefaultOutboxCap),
		table:         make(map[string]*tableEntry, 256),
		nonces:        newNonceRing(),
	}, nil
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func normalizePeers(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	peers := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		u, err := url.Parse(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid federation peer URL %q: %w", trimmed, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if (scheme != "http" && scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("federation peer URL %q must use http:// or https:// with a host", trimmed)
		}
		if u.User != nil {
			return nil, fmt.Errorf("federation peer URL %q must not contain userinfo", trimmed)
		}
		if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, fmt.Errorf("federation peer URL %q must not contain query or fragment", trimmed)
		}
		u.Scheme = scheme
		if u.Path == "" || u.Path == "/" {
			u.Path = IngestPath
		}
		norm := u.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		peers = append(peers, norm)
		if len(peers) > MaxPeers {
			return nil, fmt.Errorf("federation peers exceed maximum (%d)", MaxPeers)
		}
	}
	return peers, nil
}

// NodeID returns the local node identifier configured on this Hub.
func (h *Hub) NodeID() string {
	if h == nil {
		return ""
	}
	return h.nodeID
}

// Handler returns the HTTP handler serving POST /federation/ingest.
func (h *Hub) Handler() http.Handler {
	return http.HandlerFunc(h.serveIngest)
}

// Enqueue queues a local verdict for asynchronous batched fan-out to peers.
// It independently rejects any verdict whose OriginNodeID belongs to a remote
// node (anti-broadcast-storm guard) and never blocks when the outbox is full.
func (h *Hub) Enqueue(v PeerVerdict) bool {
	if h == nil {
		return false
	}
	origin := strings.TrimSpace(v.OriginNodeID)
	if origin != "" && origin != h.nodeID {
		h.loopIgnored.Add(1)
		return false
	}
	normIP, ok := normalizeIP(v.IP)
	if !ok || tierRank(v.RecommendedTier) == 0 {
		return false
	}

	now := h.clock().UTC()
	v.IP = normIP
	v.OriginNodeID = h.nodeID
	if v.Action == "" {
		v.Action = actionForTier(v.RecommendedTier)
	}
	if v.MaxSeverity == "" {
		v.MaxSeverity = severityForTier(v.RecommendedTier)
	}
	if v.Depth < 0 {
		v.Depth = 0
	}
	if v.WorkerCount < 0 {
		v.WorkerCount = 0
	}
	if v.Correlations < 0 {
		v.Correlations = 0
	}
	if v.ObservedAt.IsZero() {
		v.ObservedAt = now
	} else {
		v.ObservedAt = v.ObservedAt.UTC()
	}
	if v.ExpiresAt.IsZero() {
		v.ExpiresAt = now.Add(h.verdictTTL)
	} else {
		v.ExpiresAt = v.ExpiresAt.UTC()
	}

	select {
	case h.outbox <- v:
		return true
	default:
		h.dropped.Add(1)
		return false
	}
}

// StartPusher runs the asynchronous outbound federation batch pusher until ctx
// is canceled, returning nil on graceful shutdown.
func (h *Hub) StartPusher(ctx context.Context) error {
	if h == nil {
		return errors.New("nil federation hub")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !h.pusherRunning.CompareAndSwap(false, true) {
		return errors.New("federation pusher already running")
	}
	defer func() {
		if h.ownTransport != nil {
			h.ownTransport.CloseIdleConnections()
		}
		h.pusherRunning.Store(false)
	}()

	if len(h.peers) == 0 {
		<-ctx.Done()
		return nil
	}

	ticker := time.NewTicker(h.pushInterval)
	defer ticker.Stop()

	batch := make([]PeerVerdict, 0, MaxBatchSize)
	flush := func() {
		if len(batch) == 0 || ctx.Err() != nil {
			batch = batch[:0]
			return
		}
		h.pushBatch(ctx, batch)
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case v := <-h.outbox:
			batch = append(batch, v)
		drainLoop:
			for len(batch) < MaxBatchSize {
				select {
				case more := <-h.outbox:
					batch = append(batch, more)
				default:
					break drainLoop
				}
			}
			if len(batch) >= MaxBatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (h *Hub) pushBatch(ctx context.Context, batch []PeerVerdict) {
	nonce, err := generateNonce()
	if err != nil {
		h.pushErrors.Add(uint64(len(h.peers)))
		return
	}
	env := Envelope{
		SchemaVersion: SchemaVersion,
		NodeID:        h.nodeID,
		SentAt:        h.clock().UTC(),
		Nonce:         nonce,
		Verdicts:      batch,
	}
	body, err := json.Marshal(env)
	if err != nil {
		h.pushErrors.Add(uint64(len(h.peers)))
		return
	}
	sig := SignBody(h.sharedKey, body)

	if len(h.peers) == 1 {
		h.sendToPeer(ctx, h.peers[0], body, sig, len(batch))
		return
	}

	var wg sync.WaitGroup
	wg.Add(len(h.peers))
	for _, peerURL := range h.peers {
		target := peerURL
		go func() {
			defer wg.Done()
			h.sendToPeer(ctx, target, body, sig, len(batch))
		}()
	}
	wg.Wait()
}

func (h *Hub) sendToPeer(ctx context.Context, peerURL string, body []byte, sig string, verdictCount int) {
	reqCtx, cancel := context.WithTimeout(ctx, h.pushTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, peerURL, bytes.NewReader(body))
	if err != nil {
		h.pushErrors.Add(1)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Ouroboros-Federation/1.0")
	req.Header.Set(SignatureHeader, sig)

	resp, err := h.httpClient.Do(req)
	if err != nil {
		h.pushErrors.Add(1)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		h.envelopesSent.Add(1)
		h.verdictsSent.Add(uint64(verdictCount))
		return
	}
	h.pushErrors.Add(1)
}

// Lookup returns the active federated PeerVerdict for ip if present and not expired.
func (h *Hub) Lookup(ip string) (PeerVerdict, bool) {
	if h == nil {
		return PeerVerdict{}, false
	}
	normIP, ok := normalizeIP(ip)
	if !ok {
		return PeerVerdict{}, false
	}
	now := h.clock().UTC()

	h.mu.Lock()
	e, exists := h.table[normIP]
	if !exists {
		h.mu.Unlock()
		return PeerVerdict{}, false
	}
	if !e.verdict.ExpiresAt.After(now) {
		h.removeEntryLocked(e)
		h.mu.Unlock()
		return PeerVerdict{}, false
	}
	v := e.verdict
	h.mu.Unlock()
	return v, true
}

// ActiveCount returns the number of currently active (non-expired) federated verdicts.
func (h *Hub) ActiveCount() int {
	if h == nil {
		return 0
	}
	now := h.clock().UTC()
	h.mu.Lock()
	h.sweepAllExpiredLocked(now)
	n := len(h.table)
	h.mu.Unlock()
	return n
}

// Stats returns a point-in-time snapshot of federation metrics and table occupancy.
func (h *Hub) Stats() Stats {
	if h == nil {
		return Stats{}
	}
	active := h.ActiveCount()
	return Stats{
		NodeID:           h.nodeID,
		PeersConfigured:  len(h.peers),
		ActiveVerdicts:   active,
		EnvelopesSent:    h.envelopesSent.Load(),
		EnvelopesRecv:    h.envelopesRecv.Load(),
		VerdictsSent:     h.verdictsSent.Load(),
		VerdictsIngested: h.verdictsIngested.Load(),
		AuthFailures:     h.authFailures.Load(),
		ReplayRejected:   h.replayRejected.Load(),
		LoopIgnored:      h.loopIgnored.Load(),
		PushErrors:       h.pushErrors.Load(),
		Dropped:          h.dropped.Load(),
	}
}

func (h *Hub) serveIngest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if r.URL.Path != IngestPath {
		writeJSONError(w, http.StatusNotFound, "not_found")
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeJSONError(w, http.StatusBadRequest, "query_not_allowed")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if r.ContentLength > MaxIngestBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}

	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(io.LimitReader(r.Body, MaxIngestBodyBytes+1))
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
				return
			}
			writeJSONError(w, http.StatusBadRequest, "invalid_body")
			return
		}
	}
	if len(body) > MaxIngestBodyBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}

	sigs := r.Header.Values(SignatureHeader)
	if len(sigs) != 1 || !VerifySignature(h.sharedKey, body, sigs[0]) {
		h.authFailures.Add(1)
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	env, err := parseAndValidateEnvelope(body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_envelope")
		return
	}

	if env.NodeID == h.nodeID {
		h.loopIgnored.Add(1)
		writeJSONResponse(w, http.StatusOK, ingestResponse{
			Status: "ignored",
			Reason: "self_loop",
		})
		return
	}

	now := h.clock().UTC()
	if env.SentAt.Before(now.Add(-h.clockSkew)) || env.SentAt.After(now.Add(h.clockSkew)) {
		h.replayRejected.Add(1)
		writeJSONError(w, http.StatusConflict, "clock_skew_exceeded")
		return
	}

	h.mu.Lock()
	if h.nonces.seenOrAdd(env.Nonce) {
		h.mu.Unlock()
		h.replayRejected.Add(1)
		writeJSONError(w, http.StatusConflict, "replay_detected")
		return
	}

	accepted, loopIgnored, promoted := h.mergeBatchLocked(now, env.NodeID, env.Verdicts)
	h.mu.Unlock()

	h.envelopesRecv.Add(1)
	if accepted > 0 {
		h.verdictsIngested.Add(uint64(accepted))
	}
	if loopIgnored > 0 {
		h.loopIgnored.Add(uint64(loopIgnored))
	}

	// Strictly invoke OnPeerVerdict after releasing Hub.mu to obey L3 lock order
	// and prevent callback re-entrancy deadlocks.
	if h.onPeerVerdict != nil {
		for _, pv := range promoted {
			h.onPeerVerdict(pv)
		}
	}

	writeJSONResponse(w, http.StatusOK, ingestResponse{
		Status:   "ok",
		Accepted: accepted,
		Promoted: len(promoted),
	})
}

type ingestResponse struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Accepted int    `json:"accepted,omitempty"`
	Promoted int    `json:"promoted,omitempty"`
}

func parseAndValidateEnvelope(body []byte) (Envelope, error) {
	if !utf8.Valid(body) {
		return Envelope{}, errors.New("invalid UTF-8")
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Envelope{}, errors.New("expected JSON object")
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var env Envelope
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return Envelope{}, errors.New("trailing JSON data")
	}

	if env.SchemaVersion != SchemaVersion {
		return Envelope{}, errors.New("unsupported schema_version")
	}
	if !validTokenString(env.NodeID, 1, maxNodeIDLen) {
		return Envelope{}, errors.New("invalid node_id")
	}
	if env.SentAt.IsZero() {
		return Envelope{}, errors.New("missing sent_at")
	}
	if !validTokenString(env.Nonce, minNonceLen, maxNonceLen) {
		return Envelope{}, errors.New("invalid nonce")
	}
	if len(env.Verdicts) < 1 || len(env.Verdicts) > MaxBatchSize {
		return Envelope{}, errors.New("verdicts batch size out of range")
	}

	for i := range env.Verdicts {
		v := &env.Verdicts[i]
		normIP, ok := normalizeIP(v.IP)
		if !ok {
			return Envelope{}, errors.New("invalid verdict ip")
		}
		v.IP = normIP

		if tierRank(v.RecommendedTier) == 0 {
			return Envelope{}, errors.New("invalid recommended_tier")
		}
		if v.OriginNodeID != "" && !validTokenString(v.OriginNodeID, 1, maxNodeIDLen) {
			return Envelope{}, errors.New("invalid origin_node_id")
		}
		if v.CampaignID != "" && !validPrintableString(v.CampaignID, maxCampaignLen) {
			return Envelope{}, errors.New("invalid campaign_id")
		}
		if v.Action == "" {
			v.Action = actionForTier(v.RecommendedTier)
		} else if !validPrintableString(v.Action, maxActionLen) {
			return Envelope{}, errors.New("invalid action")
		}
		if v.MaxSeverity == "" {
			v.MaxSeverity = severityForTier(v.RecommendedTier)
		} else if !validPrintableString(v.MaxSeverity, maxSeverityLen) {
			return Envelope{}, errors.New("invalid max_severity")
		}
		if v.Depth < 0 || v.WorkerCount < 0 || v.Correlations < 0 {
			return Envelope{}, errors.New("negative verdict counters")
		}
	}

	return env, nil
}

func (h *Hub) mergeBatchLocked(now time.Time, senderNodeID string, verdicts []PeerVerdict) (accepted int, loopIgnored int, promoted []PeerVerdict) {
	maxExp := now.Add(h.verdictTTL)
	var promotedIdx map[string]int

	for _, v := range verdicts {
		if v.OriginNodeID == "" {
			v.OriginNodeID = senderNodeID
		}
		if v.OriginNodeID == h.nodeID {
			loopIgnored++
			continue
		}
		if v.ObservedAt.IsZero() {
			v.ObservedAt = now
		} else {
			v.ObservedAt = v.ObservedAt.UTC()
		}
		if v.ExpiresAt.IsZero() {
			v.ExpiresAt = maxExp
		} else {
			v.ExpiresAt = v.ExpiresAt.UTC()
			if v.ExpiresAt.After(maxExp) {
				v.ExpiresAt = maxExp
			}
		}
		if !v.ExpiresAt.After(now) {
			continue
		}

		merged, isPromoted := h.mergeOneLocked(v, now)
		accepted++
		if isPromoted {
			if promotedIdx == nil {
				promotedIdx = make(map[string]int, len(verdicts))
			}
			if idx, exists := promotedIdx[merged.IP]; exists {
				promoted[idx] = merged
			} else {
				promotedIdx[merged.IP] = len(promoted)
				promoted = append(promoted, merged)
			}
		}
	}
	return accepted, loopIgnored, promoted
}

// mergeOneLocked merges a pre-validated, non-expired PeerVerdict into the
// bounded PeerVerdictTable under Hub.mu. It returns the resulting stored
// verdict and whether the entry was newly added or promoted to a higher tier.
func (h *Hub) mergeOneLocked(v PeerVerdict, now time.Time) (PeerVerdict, bool) {
	h.evictExpiredHeadLocked(now)

	if cur, exists := h.table[v.IP]; exists {
		if !cur.verdict.ExpiresAt.After(now) {
			h.removeEntryLocked(cur)
		} else {
			newRank := tierRank(v.RecommendedTier)
			curRank := tierRank(cur.verdict.RecommendedTier)
			switch {
			case newRank > curRank:
				if cur.verdict.ExpiresAt.After(v.ExpiresAt) {
					v.ExpiresAt = cur.verdict.ExpiresAt
				}
				cur.verdict = v
				h.moveToBackLocked(cur)
				return cur.verdict, true
			case newRank == curRank:
				updated := false
				if v.ExpiresAt.After(cur.verdict.ExpiresAt) {
					cur.verdict.ExpiresAt = v.ExpiresAt
					updated = true
				}
				if v.ObservedAt.After(cur.verdict.ObservedAt) {
					cur.verdict.ObservedAt = v.ObservedAt
				}
				if v.Depth > cur.verdict.Depth {
					cur.verdict.Depth = v.Depth
				}
				if v.WorkerCount > cur.verdict.WorkerCount {
					cur.verdict.WorkerCount = v.WorkerCount
				}
				if v.Correlations > cur.verdict.Correlations {
					cur.verdict.Correlations = v.Correlations
				}
				if severityRank(v.MaxSeverity) > severityRank(cur.verdict.MaxSeverity) {
					cur.verdict.MaxSeverity = v.MaxSeverity
				}
				if updated {
					h.moveToBackLocked(cur)
				}
				return cur.verdict, false
			default:
				// Lower tier never downgrades an active verdict.
				return cur.verdict, false
			}
		}
	}

	if len(h.table) >= PeerTableCap {
		if h.lastFullSweep.IsZero() || now.Sub(h.lastFullSweep) >= time.Second {
			h.sweepAllExpiredLocked(now)
			h.lastFullSweep = now
		}
		for len(h.table) >= PeerTableCap && h.head != nil {
			h.removeEntryLocked(h.head)
		}
	}

	entry := &tableEntry{verdict: v}
	h.pushBackLocked(entry)
	h.table[v.IP] = entry
	return entry.verdict, true
}

func (h *Hub) evictExpiredHeadLocked(now time.Time) {
	for h.head != nil && !h.head.verdict.ExpiresAt.After(now) {
		h.removeEntryLocked(h.head)
	}
}

func (h *Hub) sweepAllExpiredLocked(now time.Time) {
	for cur := h.head; cur != nil; {
		next := cur.next
		if !cur.verdict.ExpiresAt.After(now) {
			h.removeEntryLocked(cur)
		}
		cur = next
	}
}

func (h *Hub) pushBackLocked(e *tableEntry) {
	e.prev = h.tail
	e.next = nil
	if h.tail != nil {
		h.tail.next = e
	} else {
		h.head = e
	}
	h.tail = e
}

func (h *Hub) moveToBackLocked(e *tableEntry) {
	if h.tail == e {
		return
	}
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		h.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	}
	e.prev = h.tail
	e.next = nil
	if h.tail != nil {
		h.tail.next = e
	} else {
		h.head = e
	}
	h.tail = e
}

func (h *Hub) removeEntryLocked(e *tableEntry) {
	delete(h.table, e.verdict.IP)
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		h.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		h.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func generateNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func normalizeIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || addr.Zone() != "" {
		return "", false
	}
	return addr.Unmap().String(), true
}

func tierRank(tier string) int {
	switch tier {
	case "L1":
		return 1
	case "L2":
		return 2
	case "L3":
		return 3
	case "L4":
		return 4
	default:
		return 0
	}
}

func actionForTier(tier string) string {
	switch tier {
	case "L4":
		return "contain"
	case "L3":
		return "shadow_divert"
	case "L2":
		return "tarpit"
	default:
		return "observe"
	}
}

func severityForTier(tier string) string {
	switch tier {
	case "L4":
		return "critical"
	case "L3":
		return "high"
	case "L2":
		return "medium"
	default:
		return "low"
	}
}

func severityRank(sev string) int {
	switch sev {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	default:
		return 0
	}
}

func validTokenString(s string, minLen, maxLen int) bool {
	if len(s) < minLen || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validPrintableString(s string, maxLen int) bool {
	if len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	writeJSONResponse(w, status, struct {
		Error string `json:"error"`
	}{Error: code})
}

func writeJSONResponse(w http.ResponseWriter, status int, payload any) {
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

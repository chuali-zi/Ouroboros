package engine

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logQueueCap          = 1024
	webhookQueueCap      = 256
	webhookTimeout       = 3 * time.Second
	webhookDrainMax      = 2 * time.Second
	DefaultLogMaxBackups = 3
	MaxLogMaxBackups     = 16

	WebhookSchemaV2 = "ouroboros.webhook.v2"
)

var webhookRetryBackoffs = [2]time.Duration{
	50 * time.Millisecond,
	150 * time.Millisecond,
}

type logRecord struct {
	RecordType string  `json:"record_type"`
	Event      *Event  `json:"event,omitempty"`
	Signal     *Signal `json:"signal,omitempty"`
}

// WebhookPayload embeds Signal flat at the top level for v1.0 compatibility
// while adding v2 delivery metadata, confidence tier, and correlated campaign IPs.
type WebhookPayload struct {
	Signal
	SchemaVersion  string   `json:"schema_version"`
	DeliveryID     string   `json:"delivery_id"`
	Timestamp      int64    `json:"timestamp"`
	ConfidenceTier string   `json:"confidence_tier"`
	WorkerCount    int      `json:"worker_count"`
	CorrelatedIPs  []string `json:"correlated_ips"`
}

// RuleConfidenceTier maps each canonical active-defense signal rule to its L1..L4 confidence tier.
func RuleConfidenceTier(rule string) string {
	switch rule {
	case SignalReconLureHit, SignalHoneyTokenIssued:
		return "L1"
	case SignalExploitProbeCaptured:
		return "L2"
	case SignalHoneyTokenRedeemed, SignalStatefulChainPivot:
		return "L3"
	case SignalMultiWorkerCorrelate, SignalDeepLoopEngaged:
		return "L4"
	default:
		return "L1"
	}
}

// SignWebhookBody returns "sha256=" + hex(HMAC-SHA256(secret, body)).
func SignWebhookBody(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhookSignature validates an X-Ouroboros-Signature-256 header in constant time.
func VerifyWebhookSignature(secret string, body []byte, sigHeader string) bool {
	if secret == "" || !strings.HasPrefix(sigHeader, "sha256=") {
		return false
	}
	got, err := hex.DecodeString(sigHeader[len("sha256="):])
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// ValidateWebhookURL checks that raw is a valid http:// or https:// URL with a host.
func ValidateWebhookURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return errors.New("webhook URL must use http:// or https:// with a host")
	}
	return nil
}

func rejectSymlinkIfExists(path string) (os.FileInfo, bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, true, fmt.Errorf("log path %q must not be a symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, true, fmt.Errorf("log path %q must be a regular file", path)
	}
	return fi, true, nil
}

func resolveLogRotationOptions(opts Options) (int64, int, error) {
	if opts.LogMaxBytes < 0 {
		return 0, 0, errors.New("log max bytes must be >= 0")
	}
	if opts.LogMaxBackups < 0 || opts.LogMaxBackups > MaxLogMaxBackups {
		return 0, 0, fmt.Errorf("log max backups must be 0..%d", MaxLogMaxBackups)
	}
	if opts.LogMaxBytes == 0 {
		return 0, 0, nil
	}
	if opts.LogWriter == nil || opts.LogTarget == "" || opts.LogTarget == "-" {
		return 0, 0, errors.New("log rotation requires a file log target")
	}
	if _, ok := opts.LogWriter.(*os.File); !ok {
		return 0, 0, errors.New("log rotation requires an *os.File log writer")
	}
	backups := opts.LogMaxBackups
	if backups == 0 {
		backups = DefaultLogMaxBackups
	}
	return opts.LogMaxBytes, backups, nil
}

// OpenLogWriter opens a JSONL/OCSF log destination: "-" writes to stdout without
// closing it; any file path rejects symlinks/non-regular files via Lstat + SameFile
// TOCTOU verification and is opened with O_CREATE|O_APPEND|O_WRONLY and strict 0600.
func OpenLogWriter(path string, stdout io.Writer) (io.Writer, io.Closer, error) {
	if path == "" {
		return nil, nil, nil
	}
	if path == "-" {
		if stdout == nil {
			stdout = os.Stdout
		}
		return stdout, nil, nil
	}
	preInfo, existed, err := rejectSymlinkIfExists(path)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("log path %q must be a regular file", path)
	}
	if existed && !os.SameFile(preInfo, fi) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("log path %q changed while opening", path)
	}
	if fi.Mode().Perm() != 0600 {
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			return nil, nil, fmt.Errorf("enforce 0600 on log file %q: %w", path, err)
		}
	}
	return f, f, nil
}

type logSink struct {
	ch         chan logRecord
	w          io.Writer
	closer     io.Closer
	target     string
	format     string
	maxBytes   int64
	maxBackups int
	curBytes   int64
	done       chan struct{}
	written    *atomic.Uint64
	dropped    *atomic.Uint64
	rotations  *atomic.Uint64
	mu         sync.Mutex
	closed     bool
}

func newLogSink(w io.Writer, closer io.Closer, target, format string, maxBytes int64, maxBackups int, written, dropped, rotations *atomic.Uint64) *logSink {
	if format == "" {
		format = LogFormatJSONL
	}
	var curBytes int64
	if maxBytes > 0 {
		if f, ok := w.(*os.File); ok {
			if fi, err := f.Stat(); err == nil {
				curBytes = fi.Size()
			}
		}
	}
	ls := &logSink{
		ch:         make(chan logRecord, logQueueCap),
		w:          w,
		closer:     closer,
		target:     target,
		format:     format,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
		curBytes:   curBytes,
		done:       make(chan struct{}),
		written:    written,
		dropped:    dropped,
		rotations:  rotations,
	}
	go ls.run()
	return ls
}

func (ls *logSink) enqueue(rec logRecord) {
	ls.mu.Lock()
	if ls.closed {
		ls.mu.Unlock()
		return
	}
	select {
	case ls.ch <- rec:
	default:
		ls.dropped.Add(1)
	}
	ls.mu.Unlock()
}

// rotate runs exclusively inside ls.run()'s single background goroutine and
// never acquires Store.mu or any other engine lock.
func (ls *logSink) rotate() error {
	if ls.maxBytes <= 0 || ls.target == "" || ls.target == "-" {
		return nil
	}
	if _, _, err := rejectSymlinkIfExists(ls.target); err != nil {
		return err
	}
	for i := 1; i <= ls.maxBackups; i++ {
		if _, _, err := rejectSymlinkIfExists(fmt.Sprintf("%s.%d", ls.target, i)); err != nil {
			return err
		}
	}

	if ls.closer != nil {
		_ = ls.closer.Close()
	}
	ls.w = nil
	ls.closer = nil

	oldest := fmt.Sprintf("%s.%d", ls.target, ls.maxBackups)
	if err := os.Remove(oldest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for i := ls.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", ls.target, i)
		dst := fmt.Sprintf("%s.%d", ls.target, i+1)
		if err := os.Rename(src, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(ls.target, ls.target+".1"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}

	f, err := os.OpenFile(ls.target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if fi, statErr := f.Stat(); statErr == nil && fi.Mode().Perm() != 0600 {
		_ = f.Chmod(0600)
	}
	ls.w = f
	ls.closer = f
	ls.curBytes = 0
	if ls.rotations != nil {
		ls.rotations.Add(1)
	}
	return nil
}

func (ls *logSink) run() {
	defer close(ls.done)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for rec := range ls.ch {
		var item any = rec
		if ls.format == LogFormatOCSF {
			if rec.RecordType == "event" && rec.Event != nil {
				item = FormatOCSFEvent(*rec.Event)
			} else if rec.RecordType == "signal" && rec.Signal != nil {
				item = FormatOCSFSignal(*rec.Signal)
			}
		}
		buf.Reset()
		if err := enc.Encode(item); err != nil {
			ls.dropped.Add(1)
			continue
		}
		line := buf.Bytes()
		if ls.maxBytes > 0 && ls.curBytes > 0 && ls.curBytes+int64(len(line)) > ls.maxBytes {
			if err := ls.rotate(); err != nil {
				ls.dropped.Add(1)
				continue
			}
		}
		if ls.w == nil {
			ls.dropped.Add(1)
			continue
		}
		n, err := ls.w.Write(line)
		if err == nil && n == len(line) {
			ls.curBytes += int64(n)
			ls.written.Add(1)
		} else {
			if n > 0 {
				ls.curBytes += int64(n)
			}
			ls.dropped.Add(1)
		}
	}
}

func (ls *logSink) close() error {
	ls.mu.Lock()
	if ls.closed {
		ls.mu.Unlock()
		return nil
	}
	ls.closed = true
	close(ls.ch)
	ls.mu.Unlock()
	<-ls.done
	if ls.closer != nil {
		return ls.closer.Close()
	}
	return nil
}

type webhookSink struct {
	ch      chan WebhookPayload
	target  string
	secret  string
	client  *http.Client
	done    chan struct{}
	stopCtx context.Context
	stop    context.CancelFunc
	sent    *atomic.Uint64
	errs    *atomic.Uint64
	dropped *atomic.Uint64
	mu      sync.Mutex
	closed  bool
}

func newWebhookSink(target, secret string, client *http.Client, sent, errs, dropped *atomic.Uint64) *webhookSink {
	if client == nil {
		client = &http.Client{Timeout: webhookTimeout}
	}
	ctx, cancel := context.WithCancel(context.Background())
	ws := &webhookSink{
		ch:      make(chan WebhookPayload, webhookQueueCap),
		target:  target,
		secret:  secret,
		client:  client,
		done:    make(chan struct{}),
		stopCtx: ctx,
		stop:    cancel,
		sent:    sent,
		errs:    errs,
		dropped: dropped,
	}
	go ws.run()
	return ws
}

func (ws *webhookSink) enqueue(payload WebhookPayload) {
	ws.mu.Lock()
	if ws.closed {
		ws.mu.Unlock()
		return
	}
	select {
	case ws.ch <- payload:
	default:
		ws.dropped.Add(1)
	}
	ws.mu.Unlock()
}

func (ws *webhookSink) deliverOnce(payload WebhookPayload, body []byte, sigHeader string) (ok bool, retryable bool) {
	reqCtx, cancel := context.WithTimeout(ws.stopCtx, webhookTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, ws.target, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Ouroboros-Alert/1.0")
	req.Header.Set("X-Ouroboros-Event", payload.Rule)
	req.Header.Set("X-Ouroboros-Severity", payload.Severity)
	req.Header.Set("X-Ouroboros-Confidence-Tier", payload.ConfidenceTier)
	req.Header.Set("X-Ouroboros-Delivery-Id", payload.DeliveryID)
	req.Header.Set("X-Ouroboros-Timestamp", strconv.FormatInt(payload.Timestamp, 10))
	if sigHeader != "" {
		req.Header.Set("X-Ouroboros-Signature-256", sigHeader)
	}
	resp, err := ws.client.Do(req)
	if err != nil {
		return false, true
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, false
	}
	if resp.StatusCode >= 500 && resp.StatusCode <= 599 {
		return false, true
	}
	return false, false
}

func (ws *webhookSink) run() {
	defer close(ws.done)
	for payload := range ws.ch {
		if ws.stopCtx.Err() != nil {
			ws.dropped.Add(1)
			continue
		}
		body, err := json.Marshal(payload)
		if err != nil {
			ws.errs.Add(1)
			continue
		}
		sigHeader := ""
		if ws.secret != "" {
			sigHeader = SignWebhookBody(ws.secret, body)
		}

		delivered := false
		for attempt := 0; attempt <= len(webhookRetryBackoffs); attempt++ {
			ok, retryable := ws.deliverOnce(payload, body, sigHeader)
			if ok {
				ws.sent.Add(1)
				delivered = true
				break
			}
			if !retryable || attempt == len(webhookRetryBackoffs) || ws.stopCtx.Err() != nil {
				break
			}
			timer := time.NewTimer(webhookRetryBackoffs[attempt])
			select {
			case <-timer.C:
			case <-ws.stopCtx.Done():
				timer.Stop()
				attempt = len(webhookRetryBackoffs)
			}
		}
		if !delivered {
			ws.errs.Add(1)
		}
	}
}

func (ws *webhookSink) close() {
	ws.mu.Lock()
	if ws.closed {
		ws.mu.Unlock()
		return
	}
	ws.closed = true
	close(ws.ch)
	ws.mu.Unlock()

	timer := time.NewTimer(webhookDrainMax)
	defer timer.Stop()
	select {
	case <-ws.done:
	case <-timer.C:
		ws.stop()
		<-ws.done
	}
}

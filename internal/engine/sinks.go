package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	logQueueCap     = 1024
	webhookQueueCap = 256
	webhookTimeout  = 3 * time.Second
	webhookDrainMax = 2 * time.Second
)

type logRecord struct {
	RecordType string  `json:"record_type"`
	Event      *Event  `json:"event,omitempty"`
	Signal     *Signal `json:"signal,omitempty"`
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

// OpenLogWriter opens a JSONL log destination: "-" writes to stdout without
// closing it; any file path is opened with O_CREATE|O_APPEND|O_WRONLY and 0600.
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
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, err
	}
	return f, f, nil
}

type logSink struct {
	ch      chan logRecord
	w       io.Writer
	closer  io.Closer
	target  string
	done    chan struct{}
	written *atomic.Uint64
	dropped *atomic.Uint64
	mu      sync.Mutex
	closed  bool
}

func newLogSink(w io.Writer, closer io.Closer, target string, written, dropped *atomic.Uint64) *logSink {
	ls := &logSink{
		ch:      make(chan logRecord, logQueueCap),
		w:       w,
		closer:  closer,
		target:  target,
		done:    make(chan struct{}),
		written: written,
		dropped: dropped,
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

func (ls *logSink) run() {
	defer close(ls.done)
	enc := json.NewEncoder(ls.w)
	enc.SetEscapeHTML(false)
	for rec := range ls.ch {
		if err := enc.Encode(rec); err == nil {
			ls.written.Add(1)
		} else {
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
	ch      chan Signal
	target  string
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

func newWebhookSink(target string, client *http.Client, sent, errs, dropped *atomic.Uint64) *webhookSink {
	if client == nil {
		client = &http.Client{Timeout: webhookTimeout}
	}
	ctx, cancel := context.WithCancel(context.Background())
	ws := &webhookSink{
		ch:      make(chan Signal, webhookQueueCap),
		target:  target,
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

func (ws *webhookSink) enqueue(sig Signal) {
	ws.mu.Lock()
	if ws.closed {
		ws.mu.Unlock()
		return
	}
	select {
	case ws.ch <- sig:
	default:
		ws.dropped.Add(1)
	}
	ws.mu.Unlock()
}

func (ws *webhookSink) run() {
	defer close(ws.done)
	for sig := range ws.ch {
		if ws.stopCtx.Err() != nil {
			ws.dropped.Add(1)
			continue
		}
		body, err := json.Marshal(sig)
		if err != nil {
			ws.errs.Add(1)
			continue
		}
		reqCtx, cancel := context.WithTimeout(ws.stopCtx, webhookTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, ws.target, bytes.NewReader(body))
		if err != nil {
			cancel()
			ws.errs.Add(1)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Ouroboros-Alert/1.0")
		req.Header.Set("X-Ouroboros-Event", sig.Rule)
		req.Header.Set("X-Ouroboros-Severity", sig.Severity)
		resp, err := ws.client.Do(req)
		cancel()
		if err != nil {
			ws.errs.Add(1)
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			ws.sent.Add(1)
		} else {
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

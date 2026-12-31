package siem

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Dispatcher asynchronously formats and delivers SIEM events via a single
// background worker goroutine using fail-open bounded queueing. Enqueue never
// blocks callers; when the buffer is full, excess events are dropped and counted.
type Dispatcher struct {
	format         string
	targetRedacted string
	opts           FormatOptions
	token          []byte
	tx             transport

	mu       sync.RWMutex
	closed   bool
	ch       chan Event
	queueCap int

	workerCtx    context.Context
	workerCancel context.CancelFunc
	done         chan struct{}
	cleanupOnce  sync.Once

	delivered atomic.Uint64
	dropped   atomic.Uint64
	errors    atomic.Uint64
}

// NewDispatcher validates cfg, initializes the configured transport, and starts
// the single background delivery goroutine.
func NewDispatcher(cfg Config) (*Dispatcher, error) {
	if err := ValidateFormat(cfg.Format); err != nil {
		return nil, err
	}
	format := NormalizeFormat(cfg.Format)
	parsedURL, err := parseAndValidateTargetURL(cfg.TargetURL)
	if err != nil {
		return nil, err
	}

	var tokenCopy []byte
	if len(cfg.Token) > 0 {
		if err := validateToken(cfg.Token); err != nil {
			return nil, err
		}
		tokenCopy = make([]byte, len(cfg.Token))
		copy(tokenCopy, cfg.Token)
	}

	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = DefaultWriteTimeout
	}

	queueCap := clampQueueSize(cfg.QueueSize)
	redacted := RedactTargetURL(cfg.TargetURL)

	tx, err := newTransport(
		parsedURL,
		strings.TrimSpace(cfg.TargetURL),
		redacted,
		format,
		tokenCopy,
		cfg.HTTPClient,
		cfg.TLSConfig,
		dialTimeout,
		writeTimeout,
	)
	if err != nil {
		clear(tokenCopy)
		return nil, err
	}

	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		host = "ouroboros"
	}
	opts := FormatOptions{
		Host:       host,
		PID:        strconv.Itoa(os.Getpid()),
		Index:      cfg.Index,
		Source:     "ouroboros",
		SourceType: "ouroboros:telemetry",
		ProductVer: Version,
	}

	workerCtx, workerCancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		format:         format,
		targetRedacted: redacted,
		opts:           opts,
		token:          tokenCopy,
		tx:             tx,
		ch:             make(chan Event, queueCap),
		queueCap:       queueCap,
		workerCtx:      workerCtx,
		workerCancel:   workerCancel,
		done:           make(chan struct{}),
	}
	go d.run()
	return d, nil
}

// Enqueue attempts a non-blocking handoff of ev to the async SIEM queue.
// It returns true if accepted, or false if the dispatcher is nil/closed or the
// bounded queue is full (in which case Dropped is incremented). It never blocks.
func (d *Dispatcher) Enqueue(ev Event) bool {
	if d == nil {
		return false
	}
	cloned := cloneEvent(ev)
	if cloned.Timestamp.IsZero() {
		cloned.Timestamp = time.Now().UTC()
	} else {
		cloned.Timestamp = cloned.Timestamp.UTC()
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return false
	}
	select {
	case d.ch <- cloned:
		d.mu.RUnlock()
		return true
	default:
		d.dropped.Add(1)
		d.mu.RUnlock()
		return false
	}
}

// Stats returns a point-in-time snapshot of Dispatcher metrics and redacted target info.
func (d *Dispatcher) Stats() Stats {
	if d == nil {
		return Stats{}
	}
	return Stats{
		Enabled:        true,
		Format:         d.format,
		TargetRedacted: d.targetRedacted,
		QueueDepth:     len(d.ch),
		QueueCapacity:  d.queueCap,
		Delivered:      d.delivered.Load(),
		Dropped:        d.dropped.Load(),
		Errors:         d.errors.Load(),
	}
}

// Close idempotently stops accepting new events, flushes queued events within ctx
// (defaulting to DefaultFlushTimeout if ctx is nil or has no deadline), cancels any
// in-flight transport I/O if the deadline expires, waits for the worker goroutine to
// exit with zero leaks, closes the underlying transport, and zeroes token memory.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), DefaultFlushTimeout)
		defer cancel()
	} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultFlushTimeout)
		defer cancel()
	}

	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.ch)
	}
	d.mu.Unlock()

	var closeErr error
	select {
	case <-d.done:
	default:
		select {
		case <-d.done:
		case <-ctx.Done():
			d.workerCancel()
			<-d.done
			closeErr = ctx.Err()
		}
	}

	d.cleanupOnce.Do(func() {
		d.workerCancel()
		txErr := d.tx.Close()
		clear(d.token)
		d.token = nil
		if closeErr == nil && txErr != nil {
			closeErr = txErr
		}
	})
	return closeErr
}

func (d *Dispatcher) run() {
	defer close(d.done)
	for ev := range d.ch {
		if d.workerCtx.Err() != nil {
			d.dropped.Add(1)
			continue
		}
		payload, err := FormatEvent(d.format, ev, d.opts)
		if err != nil {
			d.errors.Add(1)
			continue
		}
		if err := d.tx.Send(d.workerCtx, payload); err != nil {
			d.errors.Add(1)
			continue
		}
		d.delivered.Add(1)
	}
}

package siem

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sync"
	"time"
)

type transport interface {
	Send(ctx context.Context, payload []byte) error
	Close() error
}

func newTransport(
	u *url.URL,
	rawURL string,
	redactedURL string,
	format string,
	token []byte,
	httpClient *http.Client,
	tlsCfg *tls.Config,
	dialTimeout time.Duration,
	writeTimeout time.Duration,
) (transport, error) {
	switch u.Scheme {
	case "udp":
		return &udpTransport{
			addr:         u.Host,
			redactedURL:  redactedURL,
			dialTimeout:  dialTimeout,
			writeTimeout: writeTimeout,
		}, nil

	case "tcp":
		return &streamTransport{
			addr:          u.Host,
			redactedURL:   redactedURL,
			useTLS:        false,
			useOctetCount: format == FormatSyslog,
			dialTimeout:   dialTimeout,
			writeTimeout:  writeTimeout,
		}, nil

	case "tls":
		host, _, _ := net.SplitHostPort(u.Host)
		return &streamTransport{
			addr:          u.Host,
			redactedURL:   redactedURL,
			useTLS:        true,
			tlsConfig:     cloneTLSConfig(tlsCfg, host),
			useOctetCount: format == FormatSyslog,
			dialTimeout:   dialTimeout,
			writeTimeout:  writeTimeout,
		}, nil

	case "http", "https":
		return newHTTPTransport(rawURL, redactedURL, format, token, httpClient, tlsCfg, dialTimeout, writeTimeout), nil

	case "file":
		filePath, err := extractFileTargetPath(u)
		if err != nil {
			return nil, err
		}
		f, err := openHardenedAppendFile(filePath)
		if err != nil {
			return nil, err
		}
		return &fileTransport{
			f:           f,
			redactedURL: redactedURL,
		}, nil

	default:
		return nil, fmt.Errorf("%w: unsupported transport scheme", ErrInvalidTarget)
	}
}

func cloneTLSConfig(base *tls.Config, serverName string) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if cfg.ServerName == "" && serverName != "" {
		cfg.ServerName = serverName
	}
	return cfg
}

func writeConnWithContext(ctx context.Context, conn net.Conn, data []byte, writeTimeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(writeTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetWriteDeadline(time.Now())
	})
	defer stop()

	_, err := conn.Write(data)
	return err
}

// udpTransport sends each formatted record as a single UDP datagram.
type udpTransport struct {
	addr         string
	redactedURL  string
	dialTimeout  time.Duration
	writeTimeout time.Duration

	mu     sync.Mutex
	conn   net.Conn
	closed bool
}

func (t *udpTransport) dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: t.dialTimeout}
	return d.DialContext(ctx, "udp", t.addr)
}

func (t *udpTransport) Send(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for attempt := 0; attempt < 2; attempt++ {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return ErrClosed
		}
		conn := t.conn
		t.mu.Unlock()

		if conn == nil {
			var err error
			conn, err = t.dial(ctx)
			if err != nil {
				return fmt.Errorf("siem udp dial %s failed", t.redactedURL)
			}
			t.mu.Lock()
			if t.closed {
				t.mu.Unlock()
				_ = conn.Close()
				return ErrClosed
			}
			t.conn = conn
			t.mu.Unlock()
		}

		if err := writeConnWithContext(ctx, conn, payload, t.writeTimeout); err != nil {
			t.resetConn(conn)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		return nil
	}
	return fmt.Errorf("siem udp write to %s failed", t.redactedURL)
}

func (t *udpTransport) resetConn(expected net.Conn) {
	t.mu.Lock()
	if t.conn == expected {
		t.conn = nil
	}
	t.mu.Unlock()
	if expected != nil {
		_ = expected.Close()
	}
}

func (t *udpTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	conn := t.conn
	t.conn = nil
	t.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

// streamTransport delivers records over TCP or TLS with automatic on-demand reconnect.
// Syslog uses RFC 6587 octet counting; other formats use newline framing.
type streamTransport struct {
	addr          string
	redactedURL   string
	useTLS        bool
	tlsConfig     *tls.Config
	useOctetCount bool
	dialTimeout   time.Duration
	writeTimeout  time.Duration

	mu     sync.Mutex
	conn   net.Conn
	closed bool
}

func (t *streamTransport) dial(ctx context.Context) (net.Conn, error) {
	nd := &net.Dialer{Timeout: t.dialTimeout}
	if !t.useTLS {
		return nd.DialContext(ctx, "tcp", t.addr)
	}
	td := &tls.Dialer{
		NetDialer: nd,
		Config:    t.tlsConfig,
	}
	return td.DialContext(ctx, "tcp", t.addr)
}

func (t *streamTransport) frame(payload []byte) []byte {
	if t.useOctetCount {
		return FrameSyslogOctetCount(payload)
	}
	wire := make([]byte, len(payload)+1)
	copy(wire, payload)
	wire[len(payload)] = '\n'
	return wire
}

func (t *streamTransport) Send(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	wire := t.frame(payload)

	for attempt := 0; attempt < 2; attempt++ {
		t.mu.Lock()
		if t.closed {
			t.mu.Unlock()
			return ErrClosed
		}
		conn := t.conn
		t.mu.Unlock()

		if conn == nil {
			var err error
			conn, err = t.dial(ctx)
			if err != nil {
				return fmt.Errorf("siem stream dial %s failed", t.redactedURL)
			}
			t.mu.Lock()
			if t.closed {
				t.mu.Unlock()
				_ = conn.Close()
				return ErrClosed
			}
			t.conn = conn
			t.mu.Unlock()
		}

		if err := writeConnWithContext(ctx, conn, wire, t.writeTimeout); err != nil {
			t.resetConn(conn)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			continue
		}
		return nil
	}
	return fmt.Errorf("siem stream write to %s failed", t.redactedURL)
}

func (t *streamTransport) resetConn(expected net.Conn) {
	t.mu.Lock()
	if t.conn == expected {
		t.conn = nil
	}
	t.mu.Unlock()
	if expected != nil {
		_ = expected.Close()
	}
}

func (t *streamTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	conn := t.conn
	t.conn = nil
	t.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

// httpTransport posts single-record payloads to HTTP/HTTPS SIEM endpoints
// (Splunk HEC, Elastic ECS, or generic HTTP collectors) with bounded timeouts,
// bounded response body draining, redirect blocking, and strict secret hygiene.
type httpTransport struct {
	targetURL   string
	redactedURL string
	contentType string
	authScheme  string
	timeout     time.Duration
	client      *http.Client
	ownsClient  bool

	mu     sync.Mutex
	token  []byte
	closed bool
}

func newHTTPTransport(
	rawURL string,
	redactedURL string,
	format string,
	token []byte,
	customClient *http.Client,
	tlsCfg *tls.Config,
	dialTimeout time.Duration,
	writeTimeout time.Duration,
) *httpTransport {
	contentType := "text/plain; charset=utf-8"
	if format == FormatSplunkHEC || format == FormatECS {
		contentType = "application/json"
	}
	authScheme := "Bearer "
	if format == FormatSplunkHEC {
		authScheme = "Splunk "
	}

	httpTimeout := DefaultHTTPTimeout
	if writeTimeout > 0 {
		httpTimeout = writeTimeout
	}

	var client *http.Client
	ownsClient := false
	if customClient != nil {
		client = customClient
	} else {
		ownsClient = true
		tr := &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   dialTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSClientConfig:       cloneTLSConfig(tlsCfg, ""),
			MaxIdleConns:          4,
			MaxIdleConnsPerHost:   2,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   dialTimeout,
			ExpectContinueTimeout: 1 * time.Second,
			ForceAttemptHTTP2:     true,
		}
		client = &http.Client{
			Transport: tr,
			Timeout:   httpTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	var tokCopy []byte
	if len(token) > 0 {
		tokCopy = make([]byte, len(token))
		copy(tokCopy, token)
	}

	return &httpTransport{
		targetURL:   rawURL,
		redactedURL: redactedURL,
		contentType: contentType,
		authScheme:  authScheme,
		timeout:     httpTimeout,
		client:      client,
		ownsClient:  ownsClient,
		token:       tokCopy,
	}
}

func (t *httpTransport) Send(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return ErrClosed
	}
	var authHeader string
	if len(t.token) > 0 {
		authHeader = t.authScheme + string(t.token)
	}
	t.mu.Unlock()

	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		reqCtx, cancel = context.WithTimeout(ctx, t.timeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, t.targetURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("siem http request build for %s failed", t.redactedURL)
	}
	req.Header.Set("Content-Type", t.contentType)
	req.Header.Set("User-Agent", "Ouroboros/"+Version)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}

	resp, err := t.client.Do(req)
	if err != nil {
		// Never return raw net/url.Error because it embeds the unredacted URL.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("siem http post to %s failed", t.redactedURL)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPResponseDrain))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("siem http post to %s returned status %d", t.redactedURL, resp.StatusCode)
	}
	return nil
}

func (t *httpTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	clear(t.token)
	t.token = nil
	t.mu.Unlock()

	if t.ownsClient && t.client != nil {
		t.client.CloseIdleConnections()
	}
	return nil
}

// fileTransport appends newline-delimited records to a regular, non-symlink 0600 file.
type fileTransport struct {
	redactedURL string

	mu     sync.Mutex
	f      *os.File
	closed bool
}

func openHardenedAppendFile(path string) (*os.File, error) {
	if path == "" {
		return nil, fmt.Errorf("%w: file path is empty", ErrInvalidTarget)
	}
	var preInfo os.FileInfo
	existed := false
	info, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: cannot stat target file", ErrInvalidTarget)
		}
	} else {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: file target must not be a symlink", ErrInvalidTarget)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: file target must be a regular file", ErrInvalidTarget)
		}
		preInfo = info
		existed = true
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open target file", ErrInvalidTarget)
	}

	opened, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: cannot stat opened target file", ErrInvalidTarget)
	}
	if !opened.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: file target must be a regular file", ErrInvalidTarget)
	}
	if existed && !os.SameFile(preInfo, opened) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: file target changed while opening", ErrInvalidTarget)
	}
	postInfo, err := os.Lstat(path)
	if err != nil || postInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(postInfo, opened) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: file target symlink or TOCTOU detected", ErrInvalidTarget)
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm() != 0600 {
		if err := f.Chmod(0600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("%w: cannot enforce 0600 permissions on target file", ErrInvalidTarget)
		}
	}
	return f, nil
}

func (t *fileTransport) Send(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	line := make([]byte, len(payload)+1)
	copy(line, payload)
	line[len(payload)] = '\n'

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.f == nil {
		return ErrClosed
	}
	if _, err := t.f.Write(line); err != nil {
		return fmt.Errorf("siem file write to %s failed", t.redactedURL)
	}
	return nil
}

func (t *fileTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	f := t.f
	t.f = nil
	t.mu.Unlock()
	if f != nil {
		return f.Close()
	}
	return nil
}

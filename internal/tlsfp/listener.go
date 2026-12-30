package tlsfp

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultHandshakePeekTimeout bounds the initial TLS ClientHello peek when no
// explicit read deadline has been set on the connection.
const DefaultHandshakePeekTimeout = 5 * time.Second

const (
	maxUnwrapDepth = 8
	initialPeekBuf = 2048
	maxEmptyReads  = 16
)

type ctxKey struct{}

type ja4Holder struct {
	info atomic.Pointer[Info]
}

type holderProvider interface {
	ja4Holder() *ja4Holder
}

type ja4Provider interface {
	JA4() Info
}

type netConnWrapper interface {
	NetConn() net.Conn
}

type connUnwrapper interface {
	Unwrap() net.Conn
}

type tlsListener struct {
	inner  net.Listener
	tlsCfg *tls.Config
}

// WrapListener wraps inner so each accepted TCP connection is wrapped in a
// non-blocking ClientHello-peeking prefixConn and returned as a concrete
// *tls.Conn via tls.Server.
//
// Accept never performs network I/O on the accepted socket, preventing slow
// clients from stalling the accept loop. Callers can pass tlsfp.ConnContext to
// http.Server.ConnContext to retrieve the JA4 fingerprint in HTTP/1.1 and
// HTTP/2 handlers via FromContext or JA4FromContext.
func WrapListener(inner net.Listener, tlsCfg *tls.Config) net.Listener {
	if inner == nil {
		return nil
	}
	var cfg *tls.Config
	if tlsCfg == nil {
		cfg = &tls.Config{}
	} else {
		cfg = tlsCfg.Clone()
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	return &tlsListener{
		inner:  inner,
		tlsCfg: cfg,
	}
}

func (l *tlsListener) Accept() (net.Conn, error) {
	raw, err := l.inner.Accept()
	if err != nil {
		return nil, err
	}
	pc := newPrefixConn(raw, DefaultHandshakePeekTimeout)
	return tls.Server(pc, l.tlsCfg), nil
}

func (l *tlsListener) Close() error {
	return l.inner.Close()
}

func (l *tlsListener) Addr() net.Addr {
	return l.inner.Addr()
}

type prefixConn struct {
	net.Conn
	holder      *ja4Holder
	peekTimeout time.Duration

	deadlineMu      sync.Mutex
	readDeadlineSet bool
	deadlineGen     uint64

	passthrough atomic.Bool
	readMu      sync.Mutex
	peekDone    bool
	buf         []byte
	off         int
	peekErr     error
}

func newPrefixConn(inner net.Conn, peekTimeout time.Duration) *prefixConn {
	return &prefixConn{
		Conn:        inner,
		holder:      &ja4Holder{},
		peekTimeout: peekTimeout,
	}
}

// JA4 returns the parsed TLS ClientHello fingerprint Info once the initial
// ClientHello record has been observed, or a zero Info otherwise.
func (c *prefixConn) JA4() Info {
	if p := c.holder.info.Load(); p != nil {
		return *p
	}
	return Info{}
}

func (c *prefixConn) ja4Holder() *ja4Holder {
	return c.holder
}

// Unwrap returns the underlying net.Conn wrapped by prefixConn.
func (c *prefixConn) Unwrap() net.Conn {
	return c.Conn
}

func (c *prefixConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadlineSet = !t.IsZero()
	c.deadlineGen++
	err := c.Conn.SetDeadline(t)
	c.deadlineMu.Unlock()
	return err
}

func (c *prefixConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadlineSet = !t.IsZero()
	c.deadlineGen++
	err := c.Conn.SetReadDeadline(t)
	c.deadlineMu.Unlock()
	return err
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.passthrough.Load() {
		return c.Conn.Read(p)
	}
	if len(p) == 0 {
		return 0, nil
	}

	c.readMu.Lock()
	if !c.peekDone {
		c.peek()
	}
	if c.off < len(c.buf) {
		n := copy(p, c.buf[c.off:])
		c.off += n
		if c.off >= len(c.buf) {
			c.buf = nil
			c.off = 0
			err := c.peekErr
			c.peekErr = nil
			c.passthrough.Store(true)
			c.readMu.Unlock()
			return n, err
		}
		c.readMu.Unlock()
		return n, nil
	}
	if c.peekErr != nil {
		err := c.peekErr
		c.peekErr = nil
		c.passthrough.Store(true)
		c.readMu.Unlock()
		return 0, err
	}
	c.passthrough.Store(true)
	c.readMu.Unlock()
	return c.Conn.Read(p)
}

func (c *prefixConn) peek() {
	c.peekDone = true

	var appliedGen uint64
	var appliedTimeout bool
	if c.peekTimeout > 0 {
		c.deadlineMu.Lock()
		if !c.readDeadlineSet {
			if err := c.Conn.SetReadDeadline(time.Now().Add(c.peekTimeout)); err == nil {
				appliedTimeout = true
				appliedGen = c.deadlineGen
			}
		}
		c.deadlineMu.Unlock()
	}
	defer func() {
		if appliedTimeout {
			c.deadlineMu.Lock()
			if c.deadlineGen == appliedGen {
				_ = c.Conn.SetReadDeadline(time.Time{})
			}
			c.deadlineMu.Unlock()
		}
	}()

	buf := make([]byte, initialPeekBuf)
	var have int
	var readErr error

	for empty := 0; empty < maxEmptyReads; empty++ {
		n, err := c.Conn.Read(buf)
		if n > 0 {
			have = n
			readErr = err
			break
		}
		if err != nil {
			c.peekErr = err
			return
		}
	}
	if have == 0 {
		return
	}

	// Non-TLS first byte: replay immediately without waiting for more bytes.
	if buf[0] != recordTypeHandshake {
		c.buf = buf[:have]
		c.peekErr = readErr
		return
	}

	// Read until we have the 5-byte TLS record header.
	empty := 0
	for have < 5 && readErr == nil {
		n, err := c.Conn.Read(buf[have:5])
		if n > 0 {
			have += n
			empty = 0
		}
		if err != nil {
			readErr = err
			break
		}
		if n == 0 {
			empty++
			if empty >= maxEmptyReads {
				break
			}
		}
	}
	if have < 5 {
		c.buf = buf[:have]
		c.peekErr = readErr
		return
	}

	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	totalLen := 5 + recLen
	if recLen < 4 || totalLen > MaxClientHelloBytes {
		c.buf = buf[:have]
		c.peekErr = readErr
		return
	}

	if have > 5 && buf[5] != handshakeTypeClientHello {
		c.buf = buf[:have]
		c.peekErr = readErr
		return
	}

	if totalLen > len(buf) {
		grown := make([]byte, totalLen)
		copy(grown, buf[:have])
		buf = grown
	}

	// Read the remainder of the first TLS record without reading past totalLen.
	empty = 0
	for have < totalLen && readErr == nil {
		n, err := c.Conn.Read(buf[have:totalLen])
		if n > 0 {
			have += n
			empty = 0
			if have > 5 && buf[5] != handshakeTypeClientHello {
				break
			}
		}
		if err != nil {
			readErr = err
			break
		}
		if n == 0 {
			empty++
			if empty >= maxEmptyReads {
				break
			}
		}
	}

	if have >= totalLen {
		if info, err := ParseClientHello(buf[:totalLen]); err == nil {
			c.holder.info.Store(&info)
		}
	}

	c.buf = buf[:have]
	c.peekErr = readErr
}

func nextConn(c net.Conn) net.Conn {
	if nc, ok := c.(netConnWrapper); ok {
		if inner := nc.NetConn(); inner != nil && inner != c {
			return inner
		}
	}
	if u, ok := c.(connUnwrapper); ok {
		if inner := u.Unwrap(); inner != nil && inner != c {
			return inner
		}
	}
	return nil
}

func findHolder(c net.Conn) *ja4Holder {
	for depth := 0; c != nil && depth <= maxUnwrapDepth; depth++ {
		if hp, ok := c.(holderProvider); ok {
			if h := hp.ja4Holder(); h != nil {
				return h
			}
		}
		c = nextConn(c)
	}
	return nil
}

// ConnInfo extracts the parsed TLS ClientHello Info from c by inspecting JA4()
// directly or unwrapping via NetConn() / Unwrap() up to 8 layers deep.
func ConnInfo(c net.Conn) (Info, bool) {
	for depth := 0; c != nil && depth <= maxUnwrapDepth; depth++ {
		if hp, ok := c.(holderProvider); ok {
			if h := hp.ja4Holder(); h != nil {
				if p := h.info.Load(); p != nil && p.JA4 != "" {
					return *p, true
				}
			}
		}
		if jp, ok := c.(ja4Provider); ok {
			info := jp.JA4()
			if info.JA4 != "" {
				return info, true
			}
		}
		c = nextConn(c)
	}
	return Info{}, false
}

// ConnContext attaches the connection's atomic JA4 holder to ctx in O(1) time
// without performing any network I/O. It is designed to be assigned directly
// to http.Server.ConnContext.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if h := findHolder(c); h != nil {
		return context.WithValue(ctx, ctxKey{}, h)
	}
	if info, ok := ConnInfo(c); ok {
		h := &ja4Holder{}
		h.info.Store(&info)
		return context.WithValue(ctx, ctxKey{}, h)
	}
	return ctx
}

// FromContext retrieves the TLS ClientHello fingerprint Info recorded on the
// connection bound to ctx via ConnContext.
func FromContext(ctx context.Context) (Info, bool) {
	if ctx == nil {
		return Info{}, false
	}
	h, ok := ctx.Value(ctxKey{}).(*ja4Holder)
	if !ok || h == nil {
		return Info{}, false
	}
	p := h.info.Load()
	if p == nil || p.JA4 == "" {
		return Info{}, false
	}
	return *p, true
}

// JA4FromContext returns the 36-byte JA4 fingerprint string from ctx, or "" if
// no TLS ClientHello fingerprint is available.
func JA4FromContext(ctx context.Context) string {
	info, ok := FromContext(ctx)
	if !ok {
		return ""
	}
	return info.JA4
}

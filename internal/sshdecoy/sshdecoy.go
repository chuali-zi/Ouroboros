package sshdecoy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	DefaultBanner      = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
	DefaultMaxConns    = 64
	DefaultReadTimeout = 5 * time.Second
	MaxBannerBytes     = 255
	MaxPacketBytes     = 8 << 10 // 8 KiB

	maxConnsUpperBound = 512
)

var errBannerTooLong = errors.New("sshdecoy: client banner exceeds MaxBannerBytes")

// Config controls the SSH banner + HASSH tarpit decoy listener.
type Config struct {
	Banner      string        // default DefaultBanner (sanitized single-line)
	MaxConns    int           // default 64, clamp 1..512
	DelayMin    time.Duration // clamp >= 0
	DelayMax    time.Duration // clamp >= DelayMin
	ReadTimeout time.Duration // default 5s
}

// DefaultConfig returns safe default settings for the SSH decoy listener.
func DefaultConfig() Config {
	return Config{
		Banner:      DefaultBanner,
		MaxConns:    DefaultMaxConns,
		ReadTimeout: DefaultReadTimeout,
	}
}

// Server accepts raw TCP connections, performs an RFC 4253 banner exchange and
// SSH_MSG_KEXINIT capture to compute a HASSH client fingerprint, applies an
// optional context-cancellable tarpit delay, reports telemetry to engine.Store,
// and closes the socket with zero authentication or shell execution.
type Server struct {
	store  *engine.Store
	cfg    Config
	banner string
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(store *engine.Store, cfg Config) *Server {
	banner := sanitizeServerBanner(cfg.Banner)
	cfg.Banner = banner

	switch {
	case cfg.MaxConns == 0:
		cfg.MaxConns = DefaultMaxConns
	case cfg.MaxConns < 1:
		cfg.MaxConns = 1
	case cfg.MaxConns > maxConnsUpperBound:
		cfg.MaxConns = maxConnsUpperBound
	}

	if cfg.DelayMin < 0 {
		cfg.DelayMin = 0
	}
	if cfg.DelayMax < cfg.DelayMin {
		cfg.DelayMax = cfg.DelayMin
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}

	return &Server{
		store:  store,
		cfg:    cfg,
		banner: banner,
	}
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("sshdecoy: nil listener")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	serveDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-serveDone:
		}
	}()
	defer close(serveDone)

	sem := make(chan struct{}, s.cfg.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil
		}

		conn, err := ln.Accept()
		if err != nil {
			<-sem
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()

	// Arm deadline before registering AfterFunc so a concurrent ctx cancel
	// cannot be overwritten by the initial handshake deadline.
	_ = conn.SetDeadline(time.Now().Add(s.cfg.ReadTimeout))
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	if ctx.Err() != nil {
		return
	}

	remoteIP := remoteAddrIP(conn.RemoteAddr())

	// RFC 4253 §4.2: server immediately transmits its identification string.
	if _, err := io.WriteString(conn, s.banner+"\r\n"); err != nil {
		return
	}

	br := bufio.NewReaderSize(conn, 4096)
	clientBanner, bannerBytes, bannerErr := readClientBanner(br)
	totalBytes := bannerBytes

	var hassh, hasshRaw string
	if bannerErr == nil && strings.HasPrefix(clientBanner, "SSH-") {
		payload, pktBytes, pktErr := ReadPacket(br, MaxPacketBytes)
		totalBytes += pktBytes
		if pktErr == nil {
			if h, raw, err := ComputeHASSH(payload); err == nil {
				hassh = h
				hasshRaw = raw
			}
		}
	}

	var stallMS int64
	if ctx.Err() == nil {
		if d := s.pickDelay(); d > 0 {
			stallStart := time.Now()
			timer := time.NewTimer(d)
			select {
			case <-timer.C:
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			}
			stallMS = time.Since(stallStart).Milliseconds()
		}
	}

	// Record telemetry before conn.Close() so callers observing EOF see
	// the updated store snapshot immediately without races.
	if s.store != nil && (totalBytes > 0 || ctx.Err() == nil) {
		_, _ = s.store.RecordSSHProbe(engine.SSHProbe{
			IP:           remoteIP,
			ClientBanner: clientBanner,
			HASSH:        hassh,
			HASSHRaw:     hasshRaw,
			BytesRead:    totalBytes,
			StallMS:      stallMS,
		})
	}
}

func (s *Server) pickDelay() time.Duration {
	if s.cfg.DelayMax <= 0 {
		return 0
	}
	if s.cfg.DelayMax <= s.cfg.DelayMin {
		return s.cfg.DelayMin
	}
	span := int64(s.cfg.DelayMax - s.cfg.DelayMin)
	if span == math.MaxInt64 {
		return s.cfg.DelayMin + time.Duration(mrand.Int64N(span))
	}
	// math/rand/v2 top-level functions are lock-free and goroutine-safe.
	return s.cfg.DelayMin + time.Duration(mrand.Int64N(span+1))
}

func readClientBanner(br *bufio.Reader) (string, int, error) {
	var buf [MaxBannerBytes]byte
	n := 0
	for n < MaxBannerBytes {
		b, err := br.ReadByte()
		if err != nil {
			if n > 0 {
				return sanitizeClientBanner(string(buf[:n])), n, err
			}
			return "", n, err
		}
		buf[n] = b
		n++
		if b == '\n' {
			line := bytes.TrimRight(buf[:n], "\r\n")
			return sanitizeClientBanner(string(line)), n, nil
		}
	}
	return sanitizeClientBanner(string(buf[:n])), n, errBannerTooLong
}

func sanitizeServerBanner(raw string) string {
	// Cut at first CR/LF to prevent multi-line banner injection.
	if idx := strings.IndexAny(raw, "\r\n"); idx >= 0 {
		raw = raw[:idx]
	}
	clean := sanitizeClientBanner(raw)
	if clean == "" {
		return DefaultBanner
	}
	if !strings.HasPrefix(clean, "SSH-") {
		clean = "SSH-2.0-" + clean
	}
	// Reserve 2 bytes for trailing "\r\n" within RFC 4253 255-byte limit.
	const maxLen = MaxBannerBytes - 2
	if len(clean) > maxLen {
		clean = clean[:maxLen]
	}
	return clean
}

func sanitizeClientBanner(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), MaxBannerBytes))
	for i := 0; i < len(raw) && b.Len() < MaxBannerBytes; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func remoteAddrIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host := addr.String()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if parsed, err := netip.ParseAddr(host); err == nil {
		return parsed.Unmap().String()
	}
	return host
}

package socksdecoy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxProbeAuthMethods   = 16
	maxProbeIssuedTokens  = 16
	maxRecordedFieldBytes = 128
	maxUsernameBytes      = 64
	maxTokenScanBytes     = 4096
	maxTokenCandidates    = 16

	tunnelFirstReadCap = 500 * time.Millisecond
	tunnelContReadCap  = 100 * time.Millisecond
)

var httpMethodPrefixes = []struct {
	prefix []byte
	name   string
}{
	{prefix: []byte("GET "), name: "GET"},
	{prefix: []byte("POST "), name: "POST"},
	{prefix: []byte("HEAD "), name: "HEAD"},
	{prefix: []byte("PUT "), name: "PUT"},
	{prefix: []byte("DELETE "), name: "DELETE"},
	{prefix: []byte("OPTIONS "), name: "OPTIONS"},
}

// MintRequest carries session context when socksdecoy requests a fresh
// Channel 37 HoneyToken to embed inside a synthetic CONNECT tunnel response.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during a SOCKS5 session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes sanitized telemetry captured from a single SOCKS5 TCP
// connection. Plaintext passwords from RFC 1929 authentication are strictly
// never stored; only PasswordLen is recorded.
type Probe struct {
	RemoteAddr      string
	IP              string
	ProtocolVersion uint8
	AuthMethods     []uint8 // cap 16
	SelectedMethod  uint8
	AuthAttempted   bool
	Username        string // sanitized <=64B
	PasswordLen     int    // raw password is never stored
	Command         uint8
	CommandName     string // "CONNECT" | "BIND" | "UDP_ASSOCIATE" | "UNKNOWN"
	AddressType     uint8
	TargetHost      string // <=255B
	TargetPort      uint16
	TargetClass     string
	TunnelProtocol  string // "http" | "raw" | ""
	TunnelMethod    string
	TunnelPath      string // <=128B
	TunnelSnippet   string // <=128B
	TokenIssued     string
	IssuedTokens    []IssuedToken // cap 16
	TokenRedeemed   bool
	TokenFormat     string
	TokenEpochLag   int
	RedeemedClaims  scene.TokenClaims
	RedeemedChannel string
	RedeemedWorker  string
	ForgedToken     bool
	BytesRead       int
	BytesWritten    int
	StallMS         int64
}

// Config controls the pure-Go SOCKS5 RFC 1928/1929 wire-protocol decoy listener.
type Config struct {
	World              *scene.World
	MaxConns           int
	IdleTimeout        time.Duration
	ConnMaxDuration    time.Duration
	MaxTunnelReadBytes int
	DelayMin           time.Duration
	DelayMax           time.Duration
	TokenChannel       uint8
	SigningKey         [32]byte
	BindIPv4           string
	BindPort           uint16
	VerifyToken        func(string) (scene.TokenClaims, string, int, bool)
	MintToken          func(MintRequest) (string, string, bool)
	OnProbe            func(Probe)
}

// DefaultConfig returns safe default settings for the SOCKS5 decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:           DefaultMaxConns,
		IdleTimeout:        DefaultIdleTimeout,
		ConnMaxDuration:    DefaultConnMaxDuration,
		MaxTunnelReadBytes: DefaultMaxTunnelReadBytes,
		TokenChannel:       DefaultTokenChannel,
		BindIPv4:           DefaultBindIPv4,
		BindPort:           DefaultBindPort,
	}
}

type brandProfile struct {
	slug         string
	domain       string
	org          string
	product      string
	serverHeader string
	tokenPrefix  string
	worldPrefix  string // non-empty only when World != nil
	seed         uint32
	region       string
	tier         string
	service0     string
	svcAccount   string
	svcRole      string
	svcScope     string
}

// Server accepts raw TCP connections, speaks RFC 1928 / RFC 1929 SOCKS5 wire
// framing, captures cross-channel HoneyTokens from RFC 1929 credentials and
// bounded CONNECT tunnel payloads, terminates all tunnels in-process with zero
// outbound network connections, embeds idempotent Channel 37 HoneyTokens in
// world-branded synthetic responses, and reports completed telemetry via OnProbe.
type Server struct {
	cfg         Config
	bindIP      [4]byte
	brand       brandProfile
	fallbackSeq atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	switch {
	case cfg.MaxConns == 0:
		cfg.MaxConns = DefaultMaxConns
	case cfg.MaxConns < 1:
		cfg.MaxConns = 1
	case cfg.MaxConns > MaxConnsUpperBound:
		cfg.MaxConns = MaxConnsUpperBound
	}

	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.ConnMaxDuration <= 0 {
		cfg.ConnMaxDuration = DefaultConnMaxDuration
	}
	switch {
	case cfg.MaxTunnelReadBytes <= 0:
		cfg.MaxTunnelReadBytes = DefaultMaxTunnelReadBytes
	case cfg.MaxTunnelReadBytes > DefaultMaxTunnelReadBytes:
		cfg.MaxTunnelReadBytes = DefaultMaxTunnelReadBytes
	}
	if cfg.DelayMin < 0 {
		cfg.DelayMin = 0
	}
	if cfg.DelayMax < cfg.DelayMin {
		cfg.DelayMax = cfg.DelayMin
	}
	if cfg.TokenChannel == 0 {
		cfg.TokenChannel = DefaultTokenChannel
	}

	bindIP := parseBindIPv4(cfg.BindIPv4)
	cfg.BindIPv4 = netip.AddrFrom4(bindIP).String()
	if cfg.BindPort == 0 {
		cfg.BindPort = DefaultBindPort
	}

	return &Server{
		cfg:    cfg,
		bindIP: bindIP,
		brand:  buildBrandProfile(cfg.World),
	}
}

func parseBindIPv4(raw string) [4]byte {
	def := netip.MustParseAddr(DefaultBindIPv4).As4()
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return def
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return def
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return def
	}
	return addr.As4()
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:         "egress-mesh",
		domain:       "corp.internal",
		org:          "Enterprise Network Operations",
		product:      "Enterprise Internal Gateway",
		serverHeader: "edge-proxy/2.4",
		tokenPrefix:  "tok",
		seed:         0x534F434B, // "SOCK"
		region:       "us-east-1",
		tier:         "prod",
		service0:     "internal-api",
		svcAccount:   "svc-egress-gw",
		svcRole:      "egress-operator",
		svcScope:     "net:egress api:internal",
	}

	if w != nil {
		if slug := w.BrandSlug(); slug != "" {
			bp.slug = slug
		}
		if dom := w.Domain(); dom != "" {
			bp.domain = dom
		}
		if org := w.Org(); org != "" {
			bp.org = org
		}
		if prod := w.Product(); prod != "" {
			bp.product = prod
		} else if bp.org != "" {
			bp.product = bp.org
		}
		if hdr := sanitizeField(w.ServerHeader(), 64); hdr != "" {
			bp.serverHeader = hdr
		}
		if pfx := w.TokenPrefix(); pfx != "" {
			bp.tokenPrefix = pfx
			bp.worldPrefix = pfx
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		if regs := w.Regions(); len(regs) > 0 {
			bp.region = regs[0]
		}
		if tiers := w.Tiers(); len(tiers) > 0 {
			bp.tier = tiers[0]
		}
		if svcs := w.Services(); len(svcs) > 0 {
			bp.service0 = svcs[0].Slug
		}
		if accs := w.LureAccounts(); len(accs) > 0 {
			bp.svcAccount = accs[0].Username
			if accs[0].Role != "" {
				bp.svcRole = accs[0].Role
			}
			if accs[0].Scope != "" {
				bp.svcScope = accs[0].Scope
			}
		}
	}

	return bp
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("socksdecoy: nil listener")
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

type mintedEntry struct {
	rawToken string
	tokenID  string
}

type socksSession struct {
	ip         string
	campaignID string
	depth      int
	minted     map[string]mintedEntry
	probe      *Probe
}

func (sess *socksSession) clientTag(worldPrefix string) string {
	if u := sess.probe.Username; u != "" && isCleanClientTag(worldPrefix, u) {
		return u
	}
	if tc := sess.probe.TargetClass; tc != "" {
		return tc
	}
	return "unknown"
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe runs
	// to completion BEFORE the peer observes TCP EOF, eliminating telemetry races.
	defer func() { _ = conn.Close() }()

	probe := Probe{
		RemoteAddr: remoteAddrString(conn.RemoteAddr()),
		IP:         remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if s.cfg.OnProbe != nil && (probe.BytesRead > 0 || probe.BytesWritten > 0 || ctx.Err() == nil) {
			s.cfg.OnProbe(probe)
		}
	}()

	var cancelled atomic.Bool
	connDeadline := time.Now().Add(s.cfg.ConnMaxDuration)
	armDeadline := func() bool {
		if cancelled.Load() || ctx.Err() != nil {
			return false
		}
		now := time.Now()
		if !now.Before(connDeadline) {
			return false
		}
		d := now.Add(s.cfg.IdleTimeout)
		if d.After(connDeadline) {
			d = connDeadline
		}
		_ = conn.SetDeadline(d)
		if cancelled.Load() || ctx.Err() != nil {
			_ = conn.SetDeadline(time.Now())
			return false
		}
		return true
	}

	if !armDeadline() {
		return
	}
	stopCancel := context.AfterFunc(ctx, func() {
		cancelled.Store(true)
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()
	if cancelled.Load() || ctx.Err() != nil {
		return
	}

	writeBytes := func(data []byte) error {
		if len(data) == 0 {
			return nil
		}
		if !armDeadline() {
			return context.Canceled
		}
		n, err := conn.Write(data)
		probe.BytesWritten += n
		return err
	}

	sess := &socksSession{
		ip:     probe.IP,
		minted: make(map[string]mintedEntry, 2),
		probe:  &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	// Stage 1: RFC 1928 Greeting (VER, NMETHODS, METHODS).
	if !armDeadline() {
		return
	}
	greeting, rn, err := ParseGreeting(br)
	probe.BytesRead += rn
	probe.ProtocolVersion = greeting.Version
	if len(greeting.Methods) > 0 {
		n := min(len(greeting.Methods), maxProbeAuthMethods)
		probe.AuthMethods = make([]uint8, n)
		copy(probe.AuthMethods, greeting.Methods[:n])
	}
	if err != nil {
		if errors.Is(err, ErrInvalidVersion) || errors.Is(err, ErrNoMethods) {
			probe.SelectedMethod = MethodNoAcceptable
			_ = writeBytes([]byte{VersionSOCKS5, MethodNoAcceptable})
		}
		return
	}

	selected := SelectAuthMethod(greeting.Methods)
	probe.SelectedMethod = selected
	if err := writeBytes([]byte{VersionSOCKS5, selected}); err != nil {
		return
	}
	if selected == MethodNoAcceptable {
		return
	}

	// Stage 2: RFC 1929 Username/Password sub-negotiation when 0x02 selected.
	if selected == MethodUserPass {
		probe.AuthAttempted = true
		if !armDeadline() {
			return
		}
		auth, an, aerr := ParseUserPassAuth(br)
		probe.BytesRead += an
		if aerr != nil {
			clear(auth.Password)
			if errors.Is(aerr, ErrInvalidAuthVersion) {
				_ = writeBytes([]byte{AuthUserPassVersion, AuthStatusFail})
			}
			return
		}
		s.processUserPassAuth(sess, auth)
		if err := writeBytes([]byte{AuthUserPassVersion, AuthStatusOK}); err != nil {
			return
		}
	}

	// Stage 3: RFC 1928 Request (VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT).
	if !armDeadline() {
		return
	}
	req, qn, qerr := ParseRequest(br)
	probe.BytesRead += qn
	if qn >= 4 {
		probe.Command = req.Command
		probe.CommandName = CommandName(req.Command)
		probe.AddressType = req.AddressType
	}
	if qerr != nil {
		switch {
		case errors.Is(qerr, ErrUnsupportedAddrType):
			_ = writeBytes(BuildReply(RepAddrTypeNotSupported, s.bindIP, s.cfg.BindPort))
		case errors.Is(qerr, ErrInvalidVersion), errors.Is(qerr, ErrInvalidReserved), errors.Is(qerr, ErrInvalidDomain):
			_ = writeBytes(BuildReply(RepGeneralFailure, s.bindIP, s.cfg.BindPort))
		}
		return
	}

	probe.Command = req.Command
	probe.CommandName = CommandName(req.Command)
	probe.AddressType = req.AddressType
	probe.TargetHost = sanitizeField(req.TargetHost, maxTargetHostBytes)
	probe.TargetPort = req.TargetPort
	probe.TargetClass = ClassifyTarget(probe.TargetHost, s.brand.domain)

	if probe.TokenRedeemed && probe.RedeemedWorker == "socks5-client/unknown" && probe.TargetClass != "" {
		probe.RedeemedWorker = "socks5-client/" + sess.clientTag(s.brand.worldPrefix)
	}

	// BIND (0x02), UDP ASSOCIATE (0x03), and unknown commands -> REP=0x07 and close.
	if req.Command != CmdConnect {
		_ = writeBytes(BuildReply(RepCmdNotSupported, s.bindIP, s.cfg.BindPort))
		return
	}

	// Stage 4: CONNECT (0x01) -> REP=0x00 + synthetic bind address, zero outbound connections.
	if err := writeBytes(BuildReply(RepSucceeded, s.bindIP, s.cfg.BindPort)); err != nil {
		return
	}
	if !s.applyTarpitDelay(ctx, connDeadline, &probe) {
		return
	}

	// Read first bounded in-tunnel payload (<= 8 KiB).
	payload, aborted := s.readBoundedTunnelPayload(ctx, conn, br, connDeadline, &cancelled)
	probe.BytesRead += len(payload)
	if aborted {
		return
	}

	if len(payload) > 0 {
		probe.TunnelSnippet = sanitizeSnippet(payload, maxRecordedFieldBytes)
		s.scanTextForTokens(sess, boundedScanString(payload))
	}

	// Mint idempotent Channel 37 HoneyToken (slot "socks5:"+targetClass).
	slot := "socks5:" + normalizeTargetClass(probe.TargetClass)
	rawToken := s.mintSessionToken(sess, slot)

	proto, httpMethod, httpPath, resp := s.BuildTunnelResponse(probe.TargetClass, probe.TargetPort, payload, rawToken)
	probe.TunnelProtocol = proto
	probe.TunnelMethod = httpMethod
	probe.TunnelPath = httpPath

	_ = writeBytes(resp)
}

func (s *Server) processUserPassAuth(sess *socksSession, auth UserPassAuth) {
	// Zero password buffer immediately upon returning from credential inspection.
	defer clear(auth.Password)

	sess.probe.Username = sanitizeField(auth.Username, maxUsernameBytes)
	sess.probe.PasswordLen = len(auth.Password)

	if len(auth.Password) > 0 {
		s.scanTextForTokens(sess, boundedScanString(auth.Password))
	}
	if !sess.probe.TokenRedeemed && auth.Username != "" {
		s.scanTextForTokens(sess, boundedScanString([]byte(auth.Username)))
	}
}

func (s *Server) readBoundedTunnelPayload(
	ctx context.Context,
	conn net.Conn,
	br *bufio.Reader,
	connDeadline time.Time,
	cancelled *atomic.Bool,
) ([]byte, bool) {
	maxRead := s.cfg.MaxTunnelReadBytes
	if maxRead <= 0 {
		maxRead = DefaultMaxTunnelReadBytes
	}

	firstWait := min(s.cfg.IdleTimeout, tunnelFirstReadCap)
	contWait := min(s.cfg.IdleTimeout, tunnelContReadCap)

	buf := make([]byte, 0, min(maxRead, 1024))
	var chunk [1024]byte

	for len(buf) < maxRead {
		if cancelled.Load() || ctx.Err() != nil {
			return buf, true
		}

		wait := firstWait
		if len(buf) > 0 {
			wait = contWait
		}
		now := time.Now()
		if !now.Before(connDeadline) {
			break
		}
		dl := now.Add(wait)
		if dl.After(connDeadline) {
			dl = connDeadline
		}
		_ = conn.SetReadDeadline(dl)
		if cancelled.Load() || ctx.Err() != nil {
			_ = conn.SetReadDeadline(time.Now())
			return buf, true
		}

		want := min(len(chunk), maxRead-len(buf))
		n, err := br.Read(chunk[:want])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			if cancelled.Load() || ctx.Err() != nil {
				return buf, true
			}
			if errors.Is(err, io.EOF) {
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			break
		}

		if shouldFinishTunnelRead(buf, br.Buffered(), maxRead) {
			break
		}
	}

	return buf, false
}

func shouldFinishTunnelRead(buf []byte, buffered int, maxRead int) bool {
	if len(buf) >= maxRead {
		return true
	}
	if len(buf) == 0 {
		return false
	}

	// If the payload clearly matches an HTTP method prefix, wait until "\r\n\r\n"
	// (and any bounded Content-Length body) has arrived so headers/tokens aren't split.
	if _, _, isHTTP := parseHTTPRequestHead(buf); isHTTP {
		hdrEnd := bytes.Index(buf, []byte("\r\n\r\n"))
		if hdrEnd < 0 {
			return false
		}
		bodyStart := hdrEnd + 4
		cl := parseHTTPContentLength(buf[:hdrEnd])
		if cl > 0 {
			targetTotal := min(bodyStart+cl, maxRead)
			return len(buf) >= targetTotal
		}
		return buffered == 0
	}

	// If we only received a tiny partial prefix that could still become an HTTP
	// method (e.g. "GE" before "T / HTTP/1.1"), allow one continuation read.
	if isPartialHTTPMethodPrefix(buf) {
		return false
	}

	// Non-HTTP raw payload: drain any already-buffered bytes, then respond immediately.
	return buffered == 0
}

func isPartialHTTPMethodPrefix(buf []byte) bool {
	if len(buf) == 0 || len(buf) >= 8 {
		return false
	}
	for _, m := range httpMethodPrefixes {
		if len(buf) < len(m.prefix) && bytes.HasPrefix(m.prefix, buf) {
			return true
		}
	}
	return false
}

func parseHTTPRequestHead(payload []byte) (method, path string, ok bool) {
	for _, m := range httpMethodPrefixes {
		if bytes.HasPrefix(payload, m.prefix) {
			rest := payload[len(m.prefix):]
			if nl := bytes.IndexAny(rest, "\r\n"); nl >= 0 {
				rest = rest[:nl]
			}
			if sp := bytes.IndexAny(rest, " \t"); sp >= 0 {
				rest = rest[:sp]
			}
			rawTarget := string(rest)
			if q := strings.IndexAny(rawTarget, "?#"); q >= 0 {
				rawTarget = rawTarget[:q]
			}
			return m.name, sanitizeField(rawTarget, maxRecordedFieldBytes), true
		}
	}
	return "", "", false
}

func parseHTTPContentLength(headers []byte) int {
	for len(headers) > 0 {
		var line []byte
		if idx := bytes.IndexByte(headers, '\n'); idx >= 0 {
			line = headers[:idx]
			headers = headers[idx+1:]
		} else {
			line = headers
			headers = nil
		}
		line = bytes.TrimRight(line, "\r")
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		name := strings.TrimSpace(string(line[:colon]))
		if !strings.EqualFold(name, "content-length") {
			continue
		}
		val := strings.TrimSpace(string(line[colon+1:]))
		n, err := strconv.Atoi(val)
		if err != nil || n <= 0 {
			return 0
		}
		return n
	}
	return 0
}

// --- Synthetic In-Tunnel Response Builders (Zero User Input Reflection) ---

type imdsCredentialsJSON struct {
	Code            string `json:"Code"`
	LastUpdated     string `json:"LastUpdated"`
	Type            string `json:"Type"`
	AccessKeyId     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
	RoleName        string `json:"RoleName"`
	Region          string `json:"Region"`
}

type internalServiceJSON struct {
	Status       string `json:"status"`
	Org          string `json:"org"`
	Product      string `json:"product"`
	Domain       string `json:"domain"`
	Region       string `json:"region"`
	Tier         string `json:"tier"`
	Service      string `json:"service"`
	TargetClass  string `json:"target_class"`
	ServicePort  uint16 `json:"service_port"`
	ServiceToken string `json:"service_token"`
	APIExchange  string `json:"api_exchange"`
}

// BuildTunnelResponse synthesizes an in-process world-branded response for a
// SOCKS5 CONNECT tunnel without reflecting any attacker-supplied input.
//
// When tunnelPayload begins with an HTTP method (GET, POST, HEAD, PUT, DELETE,
// OPTIONS), it returns an HTTP/1.1 200 OK JSON response (cloud IMDS credentials
// with SecretAccessKey and HS256 JWT Token for TargetClassIMDS; branded internal
// service JSON with service_token for all other target classes). Otherwise, it
// returns a branded internal service welcome banner embedding rawToken.
func (s *Server) BuildTunnelResponse(targetClass string, targetPort uint16, tunnelPayload []byte, rawToken string) (proto, httpMethod, httpPath string, resp []byte) {
	tc := normalizeTargetClass(targetClass)
	tok := sanitizeField(rawToken, 256)
	if tok == "" {
		tok = s.derivePlaceholderToken("", "", "socks5:"+tc)
	}

	if method, path, isHTTP := parseHTTPRequestHead(tunnelPayload); isHTTP {
		var body []byte
		if tc == TargetClassIMDS {
			jwtKey := s.cfg.SigningKey
			if isZeroKey(jwtKey) {
				jwtKey = s.deriveHash("socks5-jwt-fallback-key")
			}
			roleName := s.brand.slug + "-workload-role"
			jwtTok := scene.FormatJWT(tok, roleName, s.brand.domain, 0, jwtKey)
			body, _ = json.Marshal(imdsCredentialsJSON{
				Code:            "Success",
				LastUpdated:     "2028-01-01T00:00:00Z",
				Type:            "AWS-HMAC",
				AccessKeyId:     s.imdsAccessKeyID(),
				SecretAccessKey: tok,
				Token:           jwtTok,
				Expiration:      "2028-01-01T06:00:00Z",
				RoleName:        roleName,
				Region:          s.brand.region,
			})
		} else {
			body, _ = json.Marshal(internalServiceJSON{
				Status:       "ok",
				Org:          s.brand.org,
				Product:      s.brand.product,
				Domain:       s.brand.domain,
				Region:       s.brand.region,
				Tier:         s.brand.tier,
				Service:      s.brand.service0,
				TargetClass:  tc,
				ServicePort:  targetPort,
				ServiceToken: tok,
				APIExchange:  "https://" + s.brand.domain + "/api/v1/auth/exchange",
			})
		}

		var out bytes.Buffer
		out.Grow(len(body) + 192)
		out.WriteString("HTTP/1.1 200 OK\r\n")
		out.WriteString("Server: ")
		out.WriteString(s.brand.serverHeader)
		out.WriteString("\r\n")
		out.WriteString("Content-Type: application/json\r\n")
		out.WriteString("Content-Length: ")
		out.WriteString(strconv.Itoa(len(body)))
		out.WriteString("\r\n")
		out.WriteString("Connection: close\r\n")
		out.WriteString("\r\n")
		out.Write(body)
		return "http", method, path, out.Bytes()
	}

	banner := fmt.Sprintf(
		"220 %s-gw.%s internal service ready (region=%s tier=%s target_class=%s port=%d token=%s)\r\n",
		s.brand.slug, s.brand.domain, s.brand.region, s.brand.tier, tc, targetPort, tok,
	)
	return "raw", "", "", []byte(banner)
}

func (s *Server) imdsAccessKeyID() string {
	p := strings.ToUpper(s.brand.tokenPrefix)
	if len(p) > 4 {
		p = p[:4]
	}
	for len(p) < 4 {
		p += "K"
	}
	d := s.deriveHash("socks5-imds-access-key")
	return p + strings.ToUpper(hex.EncodeToString(d[:8]))
}

// --- Cross-Channel HoneyToken Scanning & Idempotent Minting ---

func boundedScanString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > maxTokenScanBytes {
		b = b[:maxTokenScanBytes]
	}
	return string(b)
}

func (s *Server) scanTextForTokens(sess *socksSession, raw string) {
	if raw == "" || sess.probe.TokenRedeemed {
		return
	}
	cands := extractTokenCandidates(s.brand.worldPrefix, raw)
	var forged bool
	for _, cand := range cands {
		valid, looksForged := s.verifyTokenCandidate(cand, sess)
		if valid {
			return
		}
		if looksForged {
			forged = true
		}
	}
	if forged && !sess.probe.TokenRedeemed {
		sess.probe.ForgedToken = true
	}
}

func (s *Server) verifyTokenCandidate(candidate string, sess *socksSession) (valid, looksForged bool) {
	cand := strings.TrimSpace(stripNUL(candidate))
	if cand == "" || len(cand) > maxTokenScanBytes {
		return false, false
	}
	if len(cand) > 7 && strings.EqualFold(cand[:7], "bearer ") {
		cand = strings.TrimSpace(cand[7:])
	}
	if cand == "" {
		return false, false
	}

	probe := sess.probe
	recordValid := func(claims scene.TokenClaims, format string, lag int) {
		probe.TokenRedeemed = true
		probe.ForgedToken = false
		probe.TokenFormat = format
		probe.TokenEpochLag = lag
		probe.RedeemedClaims = claims
		probe.RedeemedChannel = channelLabel(claims.Channel)
		probe.RedeemedWorker = "socks5-client/" + sess.clientTag(s.brand.worldPrefix)
		sess.campaignID = claims.CampaignID
		sess.depth = int(claims.Depth)
	}

	if s.cfg.VerifyToken != nil {
		if claims, format, lag, ok := s.cfg.VerifyToken(cand); ok {
			recordValid(claims, format, lag)
			return true, false
		}
		return false, looksLikeTokenCandidate(s.brand.worldPrefix, cand)
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) {
		prefix := s.cfg.World.TokenPrefix()
		if claims, format, ok := scene.VerifyAnyToken(prefix, s.cfg.SigningKey, cand); ok {
			recordValid(claims, format, 0)
			return true, false
		}
		return false, looksLikeTokenCandidate(prefix, cand)
	}

	return false, looksLikeTokenCandidate(s.brand.worldPrefix, cand)
}

func (s *Server) mintSessionToken(sess *socksSession, slot string) string {
	if entry, ok := sess.minted[slot]; ok {
		return entry.rawToken
	}

	ch := s.cfg.TokenChannel
	if s.cfg.MintToken != nil {
		rawTok, tokID, ok := s.cfg.MintToken(MintRequest{
			IP:         sess.ip,
			CampaignID: sess.campaignID,
			Slot:       slot,
			Depth:      sess.depth,
			Channel:    ch,
		})
		if ok && rawTok != "" {
			sess.minted[slot] = mintedEntry{rawToken: rawTok, tokenID: tokID}
			if sess.probe.TokenIssued == "" {
				if tokID != "" {
					sess.probe.TokenIssued = tokID
				} else {
					sess.probe.TokenIssued = rawTok
				}
			}
			if len(sess.probe.IssuedTokens) < maxProbeIssuedTokens {
				sess.probe.IssuedTokens = append(sess.probe.IssuedTokens, IssuedToken{
					TokenID: tokID,
					Slot:    slot,
					Channel: ch,
					Depth:   sess.depth,
				})
			}
			return rawTok
		}
	}

	if s.cfg.World != nil && !isZeroKey(s.cfg.SigningKey) && scene.ChannelName(ch) != "unknown" {
		cid := sess.campaignID
		if !isHex12(cid) {
			cid = s.deriveFallbackCampaignID(sess.ip)
		}
		depth16 := uint16(0)
		if sess.depth > 0 {
			if sess.depth > math.MaxUint16 {
				depth16 = math.MaxUint16
			} else {
				depth16 = uint16(sess.depth)
			}
		}
		seq := s.fallbackSeq.Add(1)
		if rawTok, tokID, err := scene.EncodeToken(s.cfg.World.TokenPrefix(), s.cfg.SigningKey, ch, depth16, cid, seq); err == nil {
			sess.minted[slot] = mintedEntry{rawToken: rawTok, tokenID: tokID}
			if sess.probe.TokenIssued == "" {
				if tokID != "" {
					sess.probe.TokenIssued = tokID
				} else {
					sess.probe.TokenIssued = rawTok
				}
			}
			if len(sess.probe.IssuedTokens) < maxProbeIssuedTokens {
				sess.probe.IssuedTokens = append(sess.probe.IssuedTokens, IssuedToken{
					TokenID: tokID,
					Slot:    slot,
					Channel: ch,
					Depth:   sess.depth,
				})
			}
			return rawTok
		}
	}

	placeholder := s.derivePlaceholderToken(sess.ip, sess.campaignID, slot)
	sess.minted[slot] = mintedEntry{rawToken: placeholder}
	return placeholder
}

func (s *Server) deriveHash(tag string) [32]byte {
	h := sha256.New()
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], s.brand.seed)
	h.Write(seedBuf[:])
	h.Write([]byte("|"))
	h.Write([]byte(s.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(tag))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *Server) derivePlaceholderToken(ip, campaignID, slot string) string {
	sum := s.deriveHash("socks5-placeholder|" + ip + "|" + campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("socks5-cid|" + ip)
	return hex.EncodeToString(sum[:6])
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
	return s.cfg.DelayMin + time.Duration(mrand.Int64N(span+1))
}

func (s *Server) applyTarpitDelay(ctx context.Context, connDeadline time.Time, probe *Probe) bool {
	d := s.pickDelay()
	if d <= 0 {
		return ctx.Err() == nil
	}
	if ctx.Err() != nil {
		return false
	}
	rem := time.Until(connDeadline)
	if rem <= 0 {
		return false
	}
	if d > rem {
		d = rem
	}
	stallStart := time.Now()
	timer := time.NewTimer(d)
	select {
	case <-timer.C:
		probe.StallMS += time.Since(stallStart).Milliseconds()
		return true
	case <-ctx.Done():
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		probe.StallMS += time.Since(stallStart).Milliseconds()
		return false
	}
}

// --- Sanitization & Token Detection Helpers ---

func channelLabel(ch uint8) string {
	if name := scene.ChannelName(ch); name != "unknown" {
		return name
	}
	if ch == DefaultTokenChannel {
		return "socks5"
	}
	return "unknown"
}

func isCleanClientTag(worldPrefix, raw string) bool {
	if raw == "" || looksLikeTokenCandidate(worldPrefix, raw) {
		return false
	}
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || isTokenSplitByte(raw[i]) {
			if i > start && looksLikeTokenCandidate(worldPrefix, raw[start:i]) {
				return false
			}
			start = i + 1
		}
	}
	return true
}

func extractTokenCandidates(prefix, raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	out := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	add := func(c string) {
		c = strings.TrimSpace(c)
		if c == "" || len(c) > maxTokenScanBytes || len(out) >= maxTokenCandidates {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	if len(trimmed) <= maxTokenScanBytes {
		add(trimmed)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "bearer ") {
			add(trimmed[7:])
		}
	}

	start := 0
	for i := 0; i <= len(trimmed) && len(out) < maxTokenCandidates; i++ {
		if i == len(trimmed) || isTokenSplitByte(trimmed[i]) {
			if i > start {
				seg := trimmed[start:i]
				if looksLikeTokenCandidate(prefix, seg) {
					add(seg)
				}
			}
			start = i + 1
		}
	}
	return out
}

func isTokenSplitByte(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '\'', '{', '}', '[', ']', '(', ')', '<', '>', ',', ';', ':', '=', '/', '\\', '@', '?', '&', '#', 0:
		return true
	default:
		return false
	}
}

func looksLikeTokenCandidate(prefix, raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxTokenScanBytes {
		return false
	}
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if prefix != "" {
		if scene.ExtractRawToken(prefix, s) != "" {
			return true
		}
		if strings.HasPrefix(s, prefix+"_") || strings.HasPrefix(s, "ak_"+prefix+"_") {
			return true
		}
	}
	if hasGenericNativeTokenShape(s) {
		return true
	}
	if strings.HasPrefix(s, "ak_") && (hasGenericNativeTokenShape(s[3:]) || strings.IndexByte(s[3:], '_') >= 2) {
		return true
	}
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 {
		return true
	}
	return false
}

func hasGenericNativeTokenShape(s string) bool {
	idx := strings.IndexByte(s, '_')
	if idx < 2 || idx > 8 {
		return false
	}
	for i := 0; i < idx; i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	body := s[idx+1:]
	if len(body) != 32 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func stripNUL(s string) string {
	if idx := strings.IndexByte(s, 0); idx >= 0 {
		return s[:idx]
	}
	return s
}

func isZeroKey(k [32]byte) bool {
	var zero [32]byte
	return k == zero
}

func isHex12(s string) bool {
	if len(s) != 12 {
		return false
	}
	for i := 0; i < 12; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sanitizeSnippet(raw []byte, maxBytes int) string {
	if len(raw) == 0 || maxBytes <= 0 {
		return ""
	}
	limit := maxBytes * 4
	if len(raw) > limit {
		raw = raw[:limit]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	lastSpace := false
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		raw = raw[size:]
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		if r == ' ' {
			if lastSpace || b.Len() == 0 {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func remoteAddrString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return sanitizeField(addr.String(), maxRecordedFieldBytes)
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
	return sanitizeField(host, 64)
}

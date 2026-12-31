package grpcdecoy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxProbeServices      = 16
	maxProbeMethods       = 32
	maxProbeIssuedTokens  = 16
	maxRecordedFieldBytes = 128
	maxTokenScanBytes     = 4096
	maxTokenCandidates    = 16
	maxStreamBufferBytes  = MaxGRPCMessageBytes + 5
)

// MintRequest carries session context when grpcdecoy requests a fresh HoneyToken
// to embed inside a synthetic gRPC Protobuf response message.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during a gRPC session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes telemetry captured from a single gRPC / HTTP/2 Cleartext (h2c)
// TCP connection.
type Probe struct {
	RemoteAddr        string
	IP                string
	Authority         string
	UserAgent         string
	ClientTag         string
	Methods           []string // cap 32
	Services          []string // cap 16
	ReflectionQueried bool
	HealthChecked     bool
	CompressedFrame   bool
	FramesSeen        int
	StreamsSeen       int
	TokenIssued       string
	IssuedTokens      []IssuedToken // cap 16
	TokenRedeemed     bool
	TokenFormat       string
	TokenEpochLag     int
	RedeemedClaims    scene.TokenClaims
	RedeemedChannel   string
	RedeemedWorker    string
	ForgedToken       bool
	BytesRead         int
	BytesWritten      int
	StallMS           int64
}

// Config controls the pure-Go gRPC / HTTP/2 Cleartext (h2c) wire-protocol decoy listener.
type Config struct {
	World           *scene.World
	ServerHeader    string
	MaxConns        int
	MaxFrames       int
	MaxStreams      int
	IdleTimeout     time.Duration
	ConnMaxDuration time.Duration
	DelayMin        time.Duration
	DelayMax        time.Duration
	TokenChannel    uint8
	SigningKey      [32]byte
	VerifyToken     func(string) (scene.TokenClaims, string, int, bool)
	MintToken       func(MintRequest) (string, string, bool)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe default settings for the gRPC / HTTP/2 Cleartext decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:        DefaultMaxConns,
		MaxFrames:       DefaultMaxFrames,
		MaxStreams:      DefaultMaxStreams,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug         string
	protoPkg     string
	domain       string
	org          string
	product      string
	serverHeader string
	tokenPrefix  string
	worldPrefix  string // non-empty only when World != nil
	seed         uint32
	services     [4]string
	region       string
	tier         string
	service0     string
	service1     string
	svcAccount   string
	svcRole      string
	svcScope     string
}

// Server accepts raw TCP connections, speaks HTTP/2 Cleartext (h2c) + HPACK/Huffman
// + gRPC Length-Prefixed Protobuf framing, captures cross-channel HoneyTokens from
// HTTP/2 metadata and Protobuf request strings, serves gRPC Health, ServerReflection
// (bidirectional streaming), and 3 world-branded synthetic RPC services minting
// idempotent Channel 34 HoneyTokens with zero input reflection, and emits completed
// connection telemetry via OnProbe.
type Server struct {
	cfg          Config
	serverHeader string
	brand        brandProfile
	fallbackSeq  atomic.Uint32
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

	switch {
	case cfg.MaxFrames == 0:
		cfg.MaxFrames = DefaultMaxFrames
	case cfg.MaxFrames < 1:
		cfg.MaxFrames = 1
	case cfg.MaxFrames > MaxFramesUpperBound:
		cfg.MaxFrames = MaxFramesUpperBound
	}

	switch {
	case cfg.MaxStreams == 0:
		cfg.MaxStreams = DefaultMaxStreams
	case cfg.MaxStreams < 1:
		cfg.MaxStreams = 1
	case cfg.MaxStreams > MaxStreamsUpperBound:
		cfg.MaxStreams = MaxStreamsUpperBound
	}

	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.ConnMaxDuration <= 0 {
		cfg.ConnMaxDuration = DefaultConnMaxDuration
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

	brand := buildBrandProfile(cfg.World)
	srvHdr := sanitizeHeaderValue(cfg.ServerHeader, 64)
	if srvHdr == "" {
		srvHdr = brand.serverHeader
	}
	if srvHdr == "" {
		srvHdr = DefaultServerHeader
	}
	cfg.ServerHeader = srvHdr

	return &Server{
		cfg:          cfg,
		serverHeader: srvHdr,
		brand:        brand,
	}
}

// CanonicalServices returns the four deterministic world-branded gRPC service names
// advertised by Health/List and ServerReflection.
func (s *Server) CanonicalServices() []string {
	out := make([]string, len(s.brand.services))
	copy(out, s.brand.services[:])
	return out
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:         "grpc-mesh",
		domain:       "corp.internal",
		org:          "Enterprise RPC Services",
		product:      "Enterprise gRPC Mesh",
		serverHeader: DefaultServerHeader,
		tokenPrefix:  "tok",
		seed:         0x67525043, // "gRPC"
		region:       "us-east-1",
		tier:         "prod",
		service0:     "vault-gateway",
		service1:     "ledger-core",
		svcAccount:   "svc-grpc-mesh",
		svcRole:      "rpc-operator",
		svcScope:     "grpc:auth grpc:secrets grpc:billing",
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
		if sh := sanitizeHeaderValue(w.ServerHeader(), 64); sh != "" {
			bp.serverHeader = sh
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
			if len(svcs) >= 2 {
				bp.service1 = svcs[1].Slug
			} else {
				bp.service1 = svcs[0].Slug
			}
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

	bp.protoPkg = strings.ReplaceAll(bp.slug, "-", "_")
	bp.services = [4]string{
		bp.protoPkg + ".auth.v1.TokenService",
		bp.protoPkg + ".secrets.v1.VaultService",
		bp.protoPkg + ".billing.v1.LedgerService",
		"grpc.health.v1.Health",
	}
	return bp
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("grpcdecoy: nil listener")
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

type routeKind uint8

const (
	routeUnknown routeKind = iota
	routeHealthCheck
	routeHealthList
	routeReflection
	routeTokenService
	routeVaultService
	routeLedgerService
)

type mintedEntry struct {
	rawToken string
	tokenID  string
}

type streamState struct {
	id              uint32
	route           routeKind
	service         string
	method          string
	respHeadersSent bool
	dataBuf         []byte
}

type grpcSession struct {
	ip               string
	campaignID       string
	depth            int
	hpack            *hpackDecoder
	lastStreamID     uint32
	expectContStream uint32
	contEndStream    bool
	contBuf          []byte
	streams          map[uint32]*streamState
	minted           map[string]mintedEntry
	seenServices     map[string]struct{}
	seenMethods      map[string]struct{}
	probe            *Probe
}

func (sess *grpcSession) recordService(svc string) {
	if svc == "" || len(sess.probe.Services) >= maxProbeServices {
		return
	}
	if _, ok := sess.seenServices[svc]; ok {
		return
	}
	sess.seenServices[svc] = struct{}{}
	sess.probe.Services = append(sess.probe.Services, svc)
}

func (sess *grpcSession) recordMethod(method string) {
	if method == "" || len(sess.probe.Methods) >= maxProbeMethods {
		return
	}
	if _, ok := sess.seenMethods[method]; ok {
		return
	}
	sess.seenMethods[method] = struct{}{}
	sess.probe.Methods = append(sess.probe.Methods, method)
}

func (sess *grpcSession) clientTag(worldPrefix string) string {
	if c := sess.probe.ClientTag; c != "" && isCleanClientTag(worldPrefix, c) {
		return c
	}
	if c := sess.probe.UserAgent; c != "" && isCleanClientTag(worldPrefix, c) {
		return c
	}
	if c := sess.probe.Authority; c != "" && isCleanClientTag(worldPrefix, c) {
		return c
	}
	return "unknown"
}

func (sess *grpcSession) refreshClientTag(worldPrefix string) {
	if c := sess.probe.UserAgent; c != "" && isCleanClientTag(worldPrefix, c) {
		sess.probe.ClientTag = c
		return
	}
	if c := sess.probe.Authority; c != "" && isCleanClientTag(worldPrefix, c) {
		sess.probe.ClientTag = c
		return
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Register conn.Close() FIRST and OnProbe() SECOND (LIFO) so OnProbe runs
	// to completion BEFORE the peer observes TCP EOF, preventing telemetry races.
	defer func() { _ = conn.Close() }()

	probe := Probe{
		RemoteAddr: remoteAddrString(conn.RemoteAddr()),
		IP:         remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if probe.ClientTag == "" && (probe.UserAgent != "" || probe.Authority != "" || probe.TokenRedeemed) {
			probe.ClientTag = "unknown"
		}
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

	// Arm initial deadline before registering AfterFunc so a concurrent ctx
	// cancel cannot be overwritten by the initial read deadline.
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

	sess := &grpcSession{
		ip:           probe.IP,
		hpack:        newHPACKDecoder(),
		streams:      make(map[uint32]*streamState, 4),
		minted:       make(map[string]mintedEntry, 4),
		seenServices: make(map[string]struct{}, 4),
		seenMethods:  make(map[string]struct{}, 4),
		probe:        &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	// Step 1: Read and validate the 24-byte HTTP/2 client connection preface.
	var preface [len(ClientPreface)]byte
	pn, perr := io.ReadFull(br, preface[:])
	probe.BytesRead += pn
	if perr != nil || string(preface[:]) != ClientPreface {
		if pn > 0 && !cancelled.Load() && ctx.Err() == nil {
			_ = writeBytes(EncodeGoAway(0, ErrCodeProtocolError, []byte("invalid client preface")))
		}
		return
	}

	// Step 2: Immediately send Server initial SETTINGS frame.
	initSettings := EncodeSettings(
		Setting{ID: SettingHeaderTableSize, Val: 0},
		Setting{ID: SettingEnablePush, Val: 0},
		Setting{ID: SettingMaxConcurrentStreams, Val: uint32(s.cfg.MaxStreams)},
		Setting{ID: SettingInitialWindowSize, Val: DefaultInitialWindowSize},
		Setting{ID: SettingMaxFrameSize, Val: MaxFramePayloadBytes},
		Setting{ID: SettingMaxHeaderListSize, Val: MaxHeaderBlockBytes},
	)
	if err := writeBytes(initSettings); err != nil {
		return
	}

	// Step 3: Bounded HTTP/2 frame processing loop.
	for i := 0; i < s.cfg.MaxFrames; i++ {
		if !armDeadline() {
			return
		}
		frame, rn, err := ReadFrame(br, MaxFramePayloadBytes)
		probe.BytesRead += rn
		if err != nil {
			if errors.Is(err, io.EOF) || cancelled.Load() || ctx.Err() != nil {
				return
			}
			switch {
			case errors.Is(err, ErrFrameTooLarge):
				_ = writeBytes(EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("frame exceeds maximum size")))
			case errors.Is(err, ErrTruncated), errors.Is(err, ErrProtocol):
				_ = writeBytes(EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("malformed frame")))
			}
			return
		}

		probe.FramesSeen++

		resp, closeAfter := s.dispatchFrame(ctx, connDeadline, sess, frame)
		if len(resp) > 0 {
			if err := writeBytes(resp); err != nil {
				return
			}
		}
		if closeAfter {
			return
		}
	}
}

func (s *Server) dispatchFrame(ctx context.Context, connDeadline time.Time, sess *grpcSession, f Frame) ([]byte, bool) {
	// RFC 7540 §6.10: while assembling a header block, ONLY CONTINUATION frames
	// on the exact same stream are permitted.
	if sess.expectContStream != 0 {
		if f.Header.Type != FrameContinuation || f.Header.StreamID != sess.expectContStream {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("expected continuation frame")), true
		}
	}

	switch f.Header.Type {
	case FrameSettings:
		return s.handleSettingsFrame(sess, f)
	case FramePing:
		return s.handlePingFrame(sess, f)
	case FrameWindowUpdate:
		return s.handleWindowUpdateFrame(sess, f)
	case FramePriority:
		if f.Header.StreamID == 0 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("priority on stream 0")), true
		}
		if len(f.Payload) != 5 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("invalid priority length")), true
		}
		return nil, false
	case FrameRSTStream:
		if f.Header.StreamID == 0 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("rst_stream on stream 0")), true
		}
		if len(f.Payload) != 4 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("invalid rst_stream length")), true
		}
		delete(sess.streams, f.Header.StreamID)
		return nil, false
	case FrameGoAway:
		if f.Header.StreamID != 0 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("goaway on non-zero stream")), true
		}
		if len(f.Payload) < 8 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("invalid goaway length")), true
		}
		return nil, true
	case FramePushPromise:
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("client push_promise forbidden")), true
	case FrameHeaders:
		return s.handleHeadersFrame(ctx, connDeadline, sess, f)
	case FrameContinuation:
		return s.handleContinuationFrame(ctx, connDeadline, sess, f)
	case FrameData:
		return s.handleDataFrame(ctx, connDeadline, sess, f)
	default:
		// RFC 7540 §4.1: Ignore unknown extension frame types cleanly.
		return nil, false
	}
}

func (s *Server) handleSettingsFrame(sess *grpcSession, f Frame) ([]byte, bool) {
	if f.Header.StreamID != 0 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("settings on non-zero stream")), true
	}
	if f.Header.Flags&FlagAck != 0 {
		if len(f.Payload) != 0 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("non-empty settings ack")), true
		}
		return nil, false
	}
	if len(f.Payload)%6 != 0 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("invalid settings length")), true
	}
	for off := 0; off < len(f.Payload); off += 6 {
		id := binary.BigEndian.Uint16(f.Payload[off : off+2])
		val := binary.BigEndian.Uint32(f.Payload[off+2 : off+6])
		switch id {
		case SettingEnablePush:
			if val > 1 {
				return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("invalid enable_push")), true
			}
		case SettingInitialWindowSize:
			if val > 0x7FFFFFFF {
				return EncodeGoAway(sess.lastStreamID, ErrCodeFlowControlError, []byte("invalid initial_window_size")), true
			}
		case SettingMaxFrameSize:
			if val < 16384 || val > 16777215 {
				return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("invalid max_frame_size")), true
			}
		}
	}
	return EncodeSettingsAck(), false
}

func (s *Server) handlePingFrame(sess *grpcSession, f Frame) ([]byte, bool) {
	if f.Header.StreamID != 0 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("ping on non-zero stream")), true
	}
	if len(f.Payload) != 8 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("invalid ping length")), true
	}
	if f.Header.Flags&FlagAck != 0 {
		return nil, false
	}
	var data [8]byte
	copy(data[:], f.Payload)
	return EncodePing(true, data), false
}

func (s *Server) handleWindowUpdateFrame(sess *grpcSession, f Frame) ([]byte, bool) {
	if len(f.Payload) != 4 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeFrameSizeError, []byte("invalid window_update length")), true
	}
	inc := binary.BigEndian.Uint32(f.Payload) & 0x7FFFFFFF
	if inc == 0 {
		if f.Header.StreamID == 0 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("zero window_update increment")), true
		}
		delete(sess.streams, f.Header.StreamID)
		return EncodeRSTStream(f.Header.StreamID, ErrCodeProtocolError), false
	}
	return nil, false
}

func (s *Server) handleHeadersFrame(ctx context.Context, connDeadline time.Time, sess *grpcSession, f Frame) ([]byte, bool) {
	sid := f.Header.StreamID
	if sid == 0 || sid&1 == 0 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("invalid client stream id")), true
	}

	frag := f.Payload
	padLen := 0
	if f.Header.Flags&FlagPadded != 0 {
		if len(frag) < 1 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("truncated headers padding")), true
		}
		padLen = int(frag[0])
		frag = frag[1:]
	}
	if f.Header.Flags&FlagPriority != 0 {
		if len(frag) < 5 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("truncated headers priority")), true
		}
		frag = frag[5:]
	}
	if padLen > len(frag) {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("headers padding exceeds payload")), true
	}
	frag = frag[:len(frag)-padLen]

	if len(frag) > MaxHeaderBlockBytes {
		return EncodeGoAway(sess.lastStreamID, ErrCodeCompressionError, []byte("header block exceeds limit")), true
	}

	endStream := f.Header.Flags&FlagEndStream != 0
	if f.Header.Flags&FlagEndHeaders == 0 {
		sess.expectContStream = sid
		sess.contEndStream = endStream
		sess.contBuf = append(sess.contBuf[:0], frag...)
		return nil, false
	}

	return s.processHeaderBlock(ctx, connDeadline, sess, sid, frag, endStream)
}

func (s *Server) handleContinuationFrame(ctx context.Context, connDeadline time.Time, sess *grpcSession, f Frame) ([]byte, bool) {
	if sess.expectContStream == 0 || f.Header.StreamID != sess.expectContStream {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("unexpected continuation frame")), true
	}
	if len(sess.contBuf)+len(f.Payload) > MaxHeaderBlockBytes {
		return EncodeGoAway(sess.lastStreamID, ErrCodeCompressionError, []byte("continuation header block exceeds limit")), true
	}
	sess.contBuf = append(sess.contBuf, f.Payload...)
	if f.Header.Flags&FlagEndHeaders == 0 {
		return nil, false
	}

	sid := sess.expectContStream
	endStream := sess.contEndStream
	block := make([]byte, len(sess.contBuf))
	copy(block, sess.contBuf)
	sess.expectContStream = 0
	sess.contEndStream = false
	sess.contBuf = sess.contBuf[:0]

	return s.processHeaderBlock(ctx, connDeadline, sess, sid, block, endStream)
}

func (s *Server) processHeaderBlock(ctx context.Context, connDeadline time.Time, sess *grpcSession, sid uint32, block []byte, endStream bool) ([]byte, bool) {
	headers, err := sess.hpack.decode(block)
	if err != nil {
		return EncodeGoAway(sess.lastStreamID, ErrCodeCompressionError, []byte("hpack decode error")), true
	}

	// Pass 1: Extract routing and client identity metadata before token verification
	// so RedeemedWorker captures the clean clientTag rather than "unknown".
	var path string
	for _, hf := range headers {
		name := strings.ToLower(hf.Name)
		switch name {
		case ":path":
			path = hf.Value
		case ":authority":
			if v := sanitizeField(hf.Value, maxRecordedFieldBytes); v != "" && sess.probe.Authority == "" {
				sess.probe.Authority = v
			}
		case "user-agent":
			if v := sanitizeField(hf.Value, maxRecordedFieldBytes); v != "" && sess.probe.UserAgent == "" {
				sess.probe.UserAgent = v
			}
		}
	}
	sess.refreshClientTag(s.brand.worldPrefix)

	// Pass 2: Scan all credential-bearing HTTP/2 metadata headers for cross-channel HoneyTokens.
	for _, hf := range headers {
		switch strings.ToLower(hf.Name) {
		case "authorization", "x-api-key", "x-auth-token", "x-vault-token", "x-consul-token":
			s.scanMetadataValue(sess, hf.Value)
		}
	}

	// Existing stream (e.g. client trailing HEADERS with END_STREAM).
	if st, exists := sess.streams[sid]; exists {
		if endStream {
			return s.finishStream(ctx, connDeadline, sess, st)
		}
		return nil, false
	}

	if sid <= sess.lastStreamID {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("non-monotonic stream id")), true
	}
	if len(sess.streams) >= s.cfg.MaxStreams {
		return EncodeRSTStream(sid, ErrCodeRefusedStream), false
	}

	sess.lastStreamID = sid
	sess.probe.StreamsSeen++

	rk, canonicalSvc, canonicalMethod := s.classifyRoute(path)
	if rk == routeHealthCheck || rk == routeHealthList {
		sess.probe.HealthChecked = true
	}
	if rk == routeReflection {
		sess.probe.ReflectionQueried = true
	}
	sess.recordService(canonicalSvc)
	sess.recordMethod(canonicalMethod)

	st := &streamState{
		id:      sid,
		route:   rk,
		service: canonicalSvc,
		method:  canonicalMethod,
	}
	sess.streams[sid] = st

	if endStream {
		return s.finishStream(ctx, connDeadline, sess, st)
	}
	return nil, false
}

func (s *Server) handleDataFrame(ctx context.Context, connDeadline time.Time, sess *grpcSession, f Frame) ([]byte, bool) {
	sid := f.Header.StreamID
	if sid == 0 {
		return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("data on stream 0")), true
	}

	rawLen := len(f.Payload)
	data := f.Payload
	if f.Header.Flags&FlagPadded != 0 {
		if len(data) < 1 {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("truncated data padding")), true
		}
		padLen := int(data[0])
		data = data[1:]
		if padLen > len(data) {
			return EncodeGoAway(sess.lastStreamID, ErrCodeProtocolError, []byte("data padding exceeds payload")), true
		}
		data = data[:len(data)-padLen]
	}

	endStream := f.Header.Flags&FlagEndStream != 0

	var out []byte
	if rawLen > 0 {
		out = append(out, EncodeWindowUpdate(0, uint32(rawLen))...)
	}

	st, ok := sess.streams[sid]
	if !ok {
		out = append(out, EncodeRSTStream(sid, ErrCodeStreamClosed)...)
		return out, false
	}

	if rawLen > 0 && !endStream {
		out = append(out, EncodeWindowUpdate(sid, uint32(rawLen))...)
	}

	// Enforce bounded per-stream receive buffer before appending.
	if len(st.dataBuf)+len(data) > maxStreamBufferBytes {
		delete(sess.streams, sid)
		out = append(out, s.encodeTrailersOnly(sid, GRPCStatusResourceExhausted, "message%20exceeds%20limit")...)
		return out, false
	}
	st.dataBuf = append(st.dataBuf, data...)

	// Early check on the 5-byte gRPC message header length ceiling (64 KiB).
	if len(st.dataBuf) >= 5 {
		if binary.BigEndian.Uint32(st.dataBuf[1:5]) > MaxGRPCMessageBytes {
			delete(sess.streams, sid)
			out = append(out, s.encodeTrailersOnly(sid, GRPCStatusResourceExhausted, "message%20exceeds%20limit")...)
			return out, false
		}
	}

	// Bidirectional ServerReflectionInfo: immediately emit HEADERS + DATA(response)
	// upon every complete 5-byte gRPC request message to prevent client deadlocks.
	if st.route == routeReflection {
		for len(st.dataBuf) >= 5 {
			msgPayload, compressed, consumed, err := DecodeGRPCMessage(st.dataBuf, MaxGRPCMessageBytes)
			if errors.Is(err, ErrTruncated) {
				break
			}
			if err != nil {
				delete(sess.streams, sid)
				if st.respHeadersSent {
					out = append(out, s.encodeTrailers(sid, GRPCStatusResourceExhausted, "message%20exceeds%20limit")...)
				} else {
					out = append(out, s.encodeTrailersOnly(sid, GRPCStatusResourceExhausted, "message%20exceeds%20limit")...)
				}
				return out, false
			}
			remaining := len(st.dataBuf) - consumed
			if remaining == 0 {
				st.dataBuf = st.dataBuf[:0]
			} else {
				copy(st.dataBuf, st.dataBuf[consumed:])
				st.dataBuf = st.dataBuf[:remaining]
			}

			var respProto []byte
			if compressed {
				sess.probe.CompressedFrame = true
				respProto = encodeReflectionListServices(s.brand.domain, s.brand.services[:])
			} else {
				s.scanProtoPayload(sess, msgPayload)
				switch parseReflectionRequestKind(msgPayload) {
				case reflectionDescriptorQuery:
					respProto = encodeReflectionError(s.brand.domain, GRPCStatusNotFound, "descriptor not available")
				default:
					respProto = encodeReflectionListServices(s.brand.domain, s.brand.services[:])
				}
			}

			if !st.respHeadersSent {
				out = append(out, s.encodeResponseHeaders(sid)...)
				st.respHeadersSent = true
			}
			out = append(out, EncodeFrame(Frame{
				Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: sid},
				Payload: EncodeGRPCMessage(respProto, false),
			})...)
		}

		if endStream {
			if !st.respHeadersSent {
				out = append(out, s.encodeResponseHeaders(sid)...)
				respProto := encodeReflectionListServices(s.brand.domain, s.brand.services[:])
				out = append(out, EncodeFrame(Frame{
					Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: sid},
					Payload: EncodeGRPCMessage(respProto, false),
				})...)
				st.respHeadersSent = true
			}
			out = append(out, s.encodeTrailers(sid, GRPCStatusOK, "")...)
			delete(sess.streams, sid)
		}
		return out, false
	}

	// Unary RPCs wait until END_STREAM so the full request payload is scanned first.
	if endStream {
		resp, closeAfter := s.finishStream(ctx, connDeadline, sess, st)
		out = append(out, resp...)
		return out, closeAfter
	}
	return out, false
}

func (s *Server) finishStream(ctx context.Context, connDeadline time.Time, sess *grpcSession, st *streamState) ([]byte, bool) {
	delete(sess.streams, st.id)

	if st.route == routeReflection {
		var out []byte
		if !st.respHeadersSent {
			out = append(out, s.encodeResponseHeaders(st.id)...)
			respProto := encodeReflectionListServices(s.brand.domain, s.brand.services[:])
			out = append(out, EncodeFrame(Frame{
				Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: st.id},
				Payload: EncodeGRPCMessage(respProto, false),
			})...)
		}
		out = append(out, s.encodeTrailers(st.id, GRPCStatusOK, "")...)
		return out, false
	}

	// Drain any complete gRPC request messages from st.dataBuf and scan Protobuf strings.
	buf := st.dataBuf
	for len(buf) >= 5 {
		msgPayload, compressed, consumed, err := DecodeGRPCMessage(buf, MaxGRPCMessageBytes)
		if err != nil {
			if errors.Is(err, ErrMessageTooLarge) {
				return s.encodeTrailersOnly(st.id, GRPCStatusResourceExhausted, "message%20exceeds%20limit"), false
			}
			break
		}
		buf = buf[consumed:]
		if compressed {
			sess.probe.CompressedFrame = true
			// Never decompress compressed gRPC frames (anti-compression-bomb).
			continue
		}
		s.scanProtoPayload(sess, msgPayload)
	}

	if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
		return nil, true
	}

	var respProto []byte
	switch st.route {
	case routeHealthCheck:
		respProto = encodeHealthCheckServing()
	case routeHealthList:
		respProto = encodeHealthListResponse(s.brand.services[:])
	case routeTokenService:
		tok := s.mintSessionToken(sess, "grpc:auth")
		respProto = encodeTokenServiceResponse(
			tok,
			s.brand.svcAccount,
			s.brand.svcScope,
			"https://auth."+s.brand.domain,
		)
	case routeVaultService:
		tok := s.mintSessionToken(sess, "grpc:vault")
		respProto = encodeVaultServiceResponse(
			fmt.Sprintf("sec/%s/%s/runtime-credentials", s.brand.tier, s.brand.service0),
			tok,
			"v4",
			s.brand.region,
			s.brand.service0,
		)
	case routeLedgerService:
		tok := s.mintSessionToken(sess, "grpc:ledger")
		respProto = encodeLedgerServiceResponse(
			fmt.Sprintf("acct-%s-001", s.brand.slug),
			s.brand.service1,
			tok,
			s.brand.region,
			"ledger."+s.brand.domain,
			s.brand.tier,
		)
	default:
		// Unknown RPC: compliant gRPC Trailers-Only UNIMPLEMENTED (12), zero input reflection.
		return s.encodeTrailersOnly(st.id, GRPCStatusUnimplemented, "unknown%20service%20method"), false
	}

	var out []byte
	out = append(out, s.encodeResponseHeaders(st.id)...)
	out = append(out, EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: st.id},
		Payload: EncodeGRPCMessage(respProto, false),
	})...)
	out = append(out, s.encodeTrailers(st.id, GRPCStatusOK, "")...)
	return out, false
}

func (s *Server) encodeResponseHeaders(streamID uint32) []byte {
	block := EncodeHeadersLiteral([]HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "application/grpc"},
		{Name: "server", Value: s.serverHeader},
	})
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: streamID},
		Payload: block,
	})
}

func (s *Server) encodeTrailers(streamID uint32, grpcStatus int, grpcMessage string) []byte {
	fields := []HeaderField{
		{Name: "grpc-status", Value: fmt.Sprintf("%d", grpcStatus)},
	}
	if grpcMessage != "" {
		fields = append(fields, HeaderField{Name: "grpc-message", Value: grpcMessage})
	}
	block := EncodeHeadersLiteral(fields)
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: streamID},
		Payload: block,
	})
}

func (s *Server) encodeTrailersOnly(streamID uint32, grpcStatus int, grpcMessage string) []byte {
	fields := []HeaderField{
		{Name: ":status", Value: "200"},
		{Name: "content-type", Value: "application/grpc"},
		{Name: "server", Value: s.serverHeader},
		{Name: "grpc-status", Value: fmt.Sprintf("%d", grpcStatus)},
	}
	if grpcMessage != "" {
		fields = append(fields, HeaderField{Name: "grpc-message", Value: grpcMessage})
	}
	block := EncodeHeadersLiteral(fields)
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: streamID},
		Payload: block,
	})
}

func (s *Server) classifyRoute(rawPath string) (routeKind, string, string) {
	if len(rawPath) < 4 || rawPath[0] != '/' {
		return routeUnknown, "", sanitizeField(rawPath, maxRecordedFieldBytes)
	}
	rest := rawPath[1:]
	svc, method, ok := strings.Cut(rest, "/")
	if !ok || svc == "" || method == "" || strings.ContainsRune(method, '/') {
		return routeUnknown, sanitizeField(svc, maxRecordedFieldBytes), sanitizeField(rawPath, maxRecordedFieldBytes)
	}

	if svc == "grpc.health.v1.Health" {
		switch method {
		case "Check":
			return routeHealthCheck, "grpc.health.v1.Health", "/grpc.health.v1.Health/Check"
		case "List":
			return routeHealthList, "grpc.health.v1.Health", "/grpc.health.v1.Health/List"
		default:
			return routeUnknown, "grpc.health.v1.Health", sanitizeField(rawPath, maxRecordedFieldBytes)
		}
	}

	if (svc == "grpc.reflection.v1.ServerReflection" || svc == "grpc.reflection.v1alpha.ServerReflection") &&
		method == "ServerReflectionInfo" {
		return routeReflection, svc, "/" + svc + "/ServerReflectionInfo"
	}

	// Normalize '-' to '_' in the package prefix so both <protoPkg> and raw <slug> route cleanly.
	normSvc := svc
	if dot := strings.IndexByte(svc, '.'); dot > 0 {
		normSvc = strings.ReplaceAll(svc[:dot], "-", "_") + svc[dot:]
	}

	cleanMethod := sanitizeField(method, 64)
	switch normSvc {
	case s.brand.services[0]:
		return routeTokenService, s.brand.services[0], "/" + s.brand.services[0] + "/" + cleanMethod
	case s.brand.services[1]:
		return routeVaultService, s.brand.services[1], "/" + s.brand.services[1] + "/" + cleanMethod
	case s.brand.services[2]:
		return routeLedgerService, s.brand.services[2], "/" + s.brand.services[2] + "/" + cleanMethod
	default:
		return routeUnknown, sanitizeField(svc, maxRecordedFieldBytes), sanitizeField(rawPath, maxRecordedFieldBytes)
	}
}

// --- Cross-Channel HoneyToken Scanning & Idempotent Minting ---

func (s *Server) scanMetadataValue(sess *grpcSession, raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxTokenScanBytes {
		return
	}
	if len(trimmed) > 6 && strings.EqualFold(trimmed[:6], "basic ") {
		b64 := strings.TrimSpace(trimmed[6:])
		if decoded, err := base64.StdEncoding.DecodeString(b64); err == nil && len(decoded) > 0 && len(decoded) <= maxTokenScanBytes {
			user, pass, hasColon := strings.Cut(string(decoded), ":")
			if hasColon && pass != "" {
				s.scanTextForTokens(sess, pass)
			}
			if user != "" {
				s.scanTextForTokens(sess, user)
			}
		}
	}
	s.scanTextForTokens(sess, trimmed)
}

func (s *Server) scanProtoPayload(sess *grpcSession, payload []byte) {
	for _, str := range ExtractProtoStrings(payload) {
		s.scanTextForTokens(sess, str)
	}
}

func (s *Server) scanTextForTokens(sess *grpcSession, raw string) {
	if raw == "" {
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

func (s *Server) verifyTokenCandidate(candidate string, sess *grpcSession) (valid, looksForged bool) {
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
		probe.RedeemedWorker = "grpc-client/" + sess.clientTag(s.brand.worldPrefix)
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

func (s *Server) mintSessionToken(sess *grpcSession, slot string) string {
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

	// Deterministic OpSec-clean branded placeholder fallback when MintToken is
	// unset or Channel 34 is not yet registered in internal/scene.
	placeholder := s.derivePlaceholderToken(sess, slot)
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

func (s *Server) derivePlaceholderToken(sess *grpcSession, slot string) string {
	sum := s.deriveHash("grpc-placeholder|" + sess.ip + "|" + sess.campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("grpc-cid|" + ip)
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
		return "grpc"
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
	case ' ', '\t', '\r', '\n', '"', '\'', '{', '}', '[', ']', ',', ';', ':', '=', '/', '\\', 0:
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

func sanitizeField(raw string, maxBytes int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeHeaderValue(raw string, maxBytes int) string {
	return sanitizeField(raw, maxBytes)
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

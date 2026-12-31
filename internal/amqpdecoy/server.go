package amqpdecoy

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
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	maxProbeQueues         = 16
	maxProbeOperations     = 32
	maxProbeIssuedTokens   = 16
	maxRecordedFieldBytes  = 128
	maxMechanismBytes      = 32
	maxPasswordBytes       = 4096
	maxTokenCandidates     = 16
	maxPublishBodyBytes    = 1 << 20 // 1 MiB absolute body size ceiling (never buffered in full)
	publishScanOverlapSize = 256
)

// MintRequest carries session context when amqpdecoy requests a fresh HoneyToken
// to embed inside a synthetic AMQP queue message.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during an AMQP session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// AuthInfo summarizes sanitized authentication telemetry observed during
// AMQP Connection.Start-Ok (10, 11). Raw passwords are never stored.
type AuthInfo struct {
	RemoteAddr     string
	IP             string
	Mechanism      string
	Username       string
	PasswordLen    int
	ClientProduct  string
	ClientPlatform string
	ConnectionName string
	TokenRedeemed  bool
	ForgedToken    bool
}

// Probe summarizes telemetry captured from a single AMQP 0-9-1 TCP connection.
type Probe struct {
	RemoteAddr      string
	IP              string
	ClientProduct   string
	ClientPlatform  string
	ConnectionName  string
	Mechanism       string
	Username        string
	PasswordLen     int
	VHost           string
	AuthAttempted   bool
	QueuesAccessed  []string // cap 16, canonical world-branded queue names
	Operations      []string // cap 32
	FramesSeen      int
	WriteAttempted  bool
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

// Config controls the pure-Go AMQP 0-9-1 / RabbitMQ wire-protocol decoy listener.
type Config struct {
	World           *scene.World
	ServerVersion   string
	MaxConns        int
	MaxFrames       int
	MaxChannels     int
	IdleTimeout     time.Duration
	ConnMaxDuration time.Duration
	DelayMin        time.Duration
	DelayMax        time.Duration
	TokenChannel    uint8
	SigningKey      [32]byte
	VerifyToken     func(string) (scene.TokenClaims, string, int, bool)
	MintToken       func(MintRequest) (string, string, bool)
	OnAuth          func(AuthInfo)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe default settings for the AMQP 0-9-1 decoy listener.
func DefaultConfig() Config {
	return Config{
		ServerVersion:   DefaultServerVersion,
		MaxConns:        DefaultMaxConns,
		MaxFrames:       DefaultMaxFrames,
		MaxChannels:     DefaultMaxChannels,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug        string
	domain      string
	org         string
	product     string
	tokenPrefix string
	worldPrefix string // non-empty only when World != nil
	seed        uint32
	exchange    string
	queues      [4]string
	region      string
	tier        string
	service0    string
	service1    string
	svcAccount  string
	svcRole     string
	svcScope    string
	auditorUser string
	auditorRole string
}

// Server accepts raw TCP connections, speaks AMQP 0-9-1 / RabbitMQ binary framing,
// captures SASL PLAIN / AMQPLAIN credentials and HoneyTokens, serves deterministic
// world-branded synthetic queue messages carrying idempotently minted Channel 31
// HoneyTokens with zero queue memory retention and zero input reflection, and
// emits completed connection telemetry via OnProbe.
type Server struct {
	cfg           Config
	serverVersion string
	brand         brandProfile
	fallbackSeq   atomic.Uint32
}

// New constructs a Server with normalized and strictly bounded configuration.
func New(cfg Config) *Server {
	ver := sanitizeField(cfg.ServerVersion, 64)
	if ver == "" {
		ver = DefaultServerVersion
	}
	cfg.ServerVersion = ver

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
	case cfg.MaxChannels == 0:
		cfg.MaxChannels = DefaultMaxChannels
	case cfg.MaxChannels < 1:
		cfg.MaxChannels = 1
	case cfg.MaxChannels > MaxChannelsUpperBound:
		cfg.MaxChannels = MaxChannelsUpperBound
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

	return &Server{
		cfg:           cfg,
		serverVersion: ver,
		brand:         buildBrandProfile(cfg.World),
	}
}

// CanonicalQueues returns the four deterministic world-branded queue names
// served by this AMQP decoy instance.
func (s *Server) CanonicalQueues() []string {
	out := make([]string, len(s.brand.queues))
	copy(out, s.brand.queues[:])
	return out
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "broker",
		domain:      "corp.internal",
		org:         "Enterprise Messaging Services",
		product:     "Enterprise AMQP Broker",
		tokenPrefix: "tok",
		seed:        0x414D5150, // "AMQP"
		region:      "us-east-1",
		tier:        "prod",
		service0:    "settlement-worker",
		service1:    "billing-dispatch",
		svcAccount:  "svc-broker-worker",
		svcRole:     "queue-operator",
		svcScope:    "read:queues publish:events",
		auditorUser: "sec-auditor",
		auditorRole: "audit-readonly",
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
			if len(accs) >= 2 {
				bp.auditorUser = accs[1].Username
				if accs[1].Role != "" {
					bp.auditorRole = accs[1].Role
				}
			}
		}
	}

	bp.exchange = bp.slug + ".events"
	bp.queues = [4]string{
		bp.slug + ".settlement.jobs",
		bp.slug + ".audit.events",
		bp.slug + ".credential.sync",
		bp.slug + ".billing.dispatch",
	}
	return bp
}

// Serve accepts connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("amqpdecoy: nil listener")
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

type connState uint8

const (
	stateWaitStartOk connState = iota
	stateWaitTuneOk
	stateWaitOpen
	stateOpen
)

type mintedEntry struct {
	rawToken string
	tokenID  string
}

type publishState struct {
	active       bool
	expectHeader bool
	bodyExpected uint64
	bodyReceived uint64
	scanTail     []byte
}

type channelState struct {
	deliverySeq uint64
	publishSeq  uint64
	confirmMode bool
	lastCTag    string
	pub         publishState
}

type amqpSession struct {
	ip         string
	state      connState
	campaignID string
	depth      int
	queueSeq   uint32
	ctagSeq    uint32
	channels   map[uint16]*channelState
	minted     map[string]mintedEntry
	seenQueues map[string]struct{}
	probe      *Probe
}

func (sess *amqpSession) recordOp(name string) {
	if len(sess.probe.Operations) < maxProbeOperations {
		sess.probe.Operations = append(sess.probe.Operations, name)
	}
}

func (sess *amqpSession) recordQueue(canonical string) {
	if canonical == "" || len(sess.probe.QueuesAccessed) >= maxProbeQueues {
		return
	}
	if _, exists := sess.seenQueues[canonical]; exists {
		return
	}
	sess.seenQueues[canonical] = struct{}{}
	sess.probe.QueuesAccessed = append(sess.probe.QueuesAccessed, canonical)
}

func (sess *amqpSession) clientTag(worldPrefix string) string {
	if c := sess.probe.ConnectionName; c != "" && !looksLikeTokenCandidate(worldPrefix, c) {
		return c
	}
	if c := sess.probe.ClientProduct; c != "" && !looksLikeTokenCandidate(worldPrefix, c) {
		return c
	}
	if c := sess.probe.Username; c != "" && !looksLikeTokenCandidate(worldPrefix, c) {
		return c
	}
	return "unknown"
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

	sess := &amqpSession{
		ip:         probe.IP,
		state:      stateWaitStartOk,
		channels:   make(map[uint16]*channelState, 4),
		minted:     make(map[string]mintedEntry, 4),
		seenQueues: make(map[string]struct{}, 4),
		probe:      &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	// Step 1: Read and validate the 8-byte AMQP 0-9-1 protocol header.
	var protoHdr [8]byte
	hn, herr := io.ReadFull(br, protoHdr[:])
	probe.BytesRead += hn
	if herr != nil {
		if hn > 0 && !cancelled.Load() && ctx.Err() == nil && !bytes.HasPrefix(ProtocolHeader[:], protoHdr[:hn]) {
			sess.recordOp("ProtocolHeaderMismatch")
			_ = writeBytes(ProtocolHeader[:])
		}
		return
	}
	if protoHdr != ProtocolHeader {
		sess.recordOp("ProtocolHeaderMismatch")
		_ = writeBytes(ProtocolHeader[:])
		return
	}

	// Step 2: Send world-branded Connection.Start (10, 10) on channel 0.
	if err := writeBytes(s.encodeServerStart()); err != nil {
		return
	}

	// Step 3: Bounded AMQP 0-9-1 frame processing loop.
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
				_ = writeBytes(EncodeConnectionClose(ReplyFrameError, "frame exceeds maximum size", 0, 0))
			case errors.Is(err, ErrInvalidFrameEnd):
				_ = writeBytes(EncodeConnectionClose(ReplyFrameError, "invalid frame end octet", 0, 0))
			case errors.Is(err, ErrInvalidFrameType):
				_ = writeBytes(EncodeConnectionClose(ReplyFrameError, "invalid frame type", 0, 0))
			case errors.Is(err, ErrProtocol):
				_ = writeBytes(EncodeConnectionClose(ReplyFrameError, "frame protocol error", 0, 0))
			case errors.Is(err, ErrTruncated):
				_ = writeBytes(EncodeConnectionClose(ReplyFrameError, "truncated frame", 0, 0))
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

func (s *Server) encodeServerStart() []byte {
	props := map[string]any{
		"capabilities": map[string]any{
			"authentication_failure_close": true,
			"basic.nack":                   true,
			"connection.blocked":           true,
			"consumer_cancel_notify":       true,
			"consumer_priorities":          true,
			"direct_reply_to":              true,
			"exchange_exchange_bindings":   true,
			"per_consumer_qos":             true,
			"publisher_confirms":           true,
		},
		"cluster_name": "rabbit@mq." + s.brand.domain,
		"copyright":    fmt.Sprintf("Copyright (c) 2007-2026 %s.", s.brand.org),
		"information":  fmt.Sprintf("Managed AMQP 0-9-1 broker for %s (%s)", s.brand.org, s.brand.domain),
		"platform":     "Erlang/OTP 26.2.5",
		"product":      fmt.Sprintf("RabbitMQ (%s)", s.brand.product),
		"version":      s.serverVersion,
	}
	return EncodeConnectionStart(props, "PLAIN AMQPLAIN", "en_US")
}

func (s *Server) dispatchFrame(ctx context.Context, connDeadline time.Time, sess *amqpSession, f Frame) ([]byte, bool) {
	switch f.Type {
	case FrameHeartbeat:
		sess.recordOp("Heartbeat")
		return EncodeHeartbeatFrame(), false

	case FrameHeader:
		return s.handleContentHeader(sess, f)

	case FrameBody:
		return s.handleContentBody(sess, f)

	case FrameMethod:
		classID, methodID, args, err := DecodeMethodHeader(f.Payload)
		if err != nil {
			return EncodeConnectionClose(ReplyFrameError, "truncated method frame", 0, 0), true
		}
		return s.dispatchMethod(ctx, connDeadline, sess, f.Channel, classID, methodID, args)

	default:
		return EncodeConnectionClose(ReplyFrameError, "invalid frame type", 0, 0), true
	}
}

func (s *Server) dispatchMethod(ctx context.Context, connDeadline time.Time, sess *amqpSession, ch, classID, methodID uint16, args []byte) ([]byte, bool) {
	// Connection.Close (10, 50) and Connection.Close-Ok (10, 51) are valid in any state on channel 0.
	if classID == ClassConnection && ch == 0 {
		switch methodID {
		case MethodConnectionClose:
			sess.recordOp("Connection.Close")
			return EncodeConnectionCloseOk(), true
		case MethodConnectionCloseOk:
			sess.recordOp("Connection.Close-Ok")
			return nil, true
		}
	}

	// Reject methods on a channel currently expecting content header/body frames.
	if ch != 0 {
		if st, ok := sess.channels[ch]; ok && st.pub.active {
			return EncodeConnectionClose(ReplyUnexpectedFrame, "expected content frame", classID, methodID), true
		}
	}

	switch classID {
	case ClassConnection:
		if ch != 0 {
			return EncodeConnectionClose(ReplyChannelError, "connection method on non-zero channel", classID, methodID), true
		}
		return s.handleConnectionMethod(ctx, connDeadline, sess, methodID, args)

	case ClassChannel:
		if sess.state != stateOpen {
			return EncodeConnectionClose(ReplyCommandInvalid, "connection not open", classID, methodID), true
		}
		if ch == 0 {
			return EncodeConnectionClose(ReplyChannelError, "channel method on channel 0", classID, methodID), true
		}
		return s.handleChannelMethod(sess, ch, methodID, args)

	case ClassExchange:
		if sess.state != stateOpen {
			return EncodeConnectionClose(ReplyCommandInvalid, "connection not open", classID, methodID), true
		}
		if _, ok := sess.channels[ch]; !ok {
			return EncodeConnectionClose(ReplyChannelError, "channel not open", classID, methodID), true
		}
		return s.handleExchangeMethod(sess, ch, methodID, args)

	case ClassQueue:
		if sess.state != stateOpen {
			return EncodeConnectionClose(ReplyCommandInvalid, "connection not open", classID, methodID), true
		}
		if _, ok := sess.channels[ch]; !ok {
			return EncodeConnectionClose(ReplyChannelError, "channel not open", classID, methodID), true
		}
		return s.handleQueueMethod(sess, ch, methodID, args)

	case ClassBasic:
		if sess.state != stateOpen {
			return EncodeConnectionClose(ReplyCommandInvalid, "connection not open", classID, methodID), true
		}
		st, ok := sess.channels[ch]
		if !ok {
			return EncodeConnectionClose(ReplyChannelError, "channel not open", classID, methodID), true
		}
		return s.handleBasicMethod(sess, ch, st, methodID, args)

	case ClassConfirm:
		if sess.state != stateOpen {
			return EncodeConnectionClose(ReplyCommandInvalid, "connection not open", classID, methodID), true
		}
		st, ok := sess.channels[ch]
		if !ok {
			return EncodeConnectionClose(ReplyChannelError, "channel not open", classID, methodID), true
		}
		if methodID == MethodConfirmSelect {
			if len(args) < 1 {
				return EncodeConnectionClose(ReplySyntaxError, "invalid confirm.select", classID, methodID), true
			}
			sess.recordOp("Confirm.Select")
			st.confirmMode = true
			if args[0]&0x01 != 0 {
				return nil, false
			}
			return EncodeConfirmSelectOk(ch), false
		}
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported confirm method", classID, methodID), true

	default:
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported method class", classID, methodID), true
	}
}

func (s *Server) handleConnectionMethod(ctx context.Context, connDeadline time.Time, sess *amqpSession, methodID uint16, args []byte) ([]byte, bool) {
	switch methodID {
	case MethodConnectionStartOk:
		if sess.state != stateWaitStartOk {
			return EncodeConnectionClose(ReplyCommandInvalid, "unexpected connection.start-ok", ClassConnection, methodID), true
		}
		return s.handleStartOk(ctx, connDeadline, sess, args)

	case MethodConnectionTuneOk:
		if sess.state != stateWaitTuneOk {
			return EncodeConnectionClose(ReplyCommandInvalid, "unexpected connection.tune-ok", ClassConnection, methodID), true
		}
		if len(args) < 8 {
			return EncodeConnectionClose(ReplySyntaxError, "truncated connection.tune-ok", ClassConnection, methodID), true
		}
		sess.recordOp("Connection.Tune-Ok")
		sess.state = stateWaitOpen
		return nil, false

	case MethodConnectionOpen:
		if sess.state != stateWaitOpen && sess.state != stateWaitTuneOk {
			return EncodeConnectionClose(ReplyCommandInvalid, "unexpected connection.open", ClassConnection, methodID), true
		}
		vhost, n, err := DecodeShortString(args)
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid connection.open", ClassConnection, methodID), true
		}
		// Validate remaining reserved-1 short-string + reserved-2 bit if present.
		if n < len(args) {
			if _, rn, rerr := DecodeShortString(args[n:]); rerr != nil {
				return EncodeConnectionClose(ReplySyntaxError, "invalid connection.open", ClassConnection, methodID), true
			} else if n+rn+1 > len(args) {
				return EncodeConnectionClose(ReplySyntaxError, "invalid connection.open", ClassConnection, methodID), true
			}
		}
		sess.recordOp("Connection.Open")
		cleanVHost := sanitizeField(vhost, maxRecordedFieldBytes)
		if cleanVHost == "" {
			cleanVHost = "/"
		}
		sess.probe.VHost = cleanVHost
		sess.state = stateOpen
		return EncodeConnectionOpenOk(), false

	default:
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported connection method", ClassConnection, methodID), true
	}
}

func (s *Server) handleStartOk(ctx context.Context, connDeadline time.Time, sess *amqpSession, args []byte) ([]byte, bool) {
	sess.recordOp("Connection.Start-Ok")
	sess.probe.AuthAttempted = true

	pos := 0
	clientProps, n, err := ParseFieldTable(args[pos:])
	if err != nil {
		return EncodeConnectionClose(ReplyFrameError, "invalid client properties", ClassConnection, MethodConnectionStartOk), true
	}
	pos += n

	mechRaw, n, err := DecodeShortString(args[pos:])
	if err != nil {
		return EncodeConnectionClose(ReplySyntaxError, "invalid mechanism", ClassConnection, MethodConnectionStartOk), true
	}
	pos += n

	saslResp, n, err := DecodeLongString(args[pos:])
	if err != nil {
		return EncodeConnectionClose(ReplySyntaxError, "invalid sasl response", ClassConnection, MethodConnectionStartOk), true
	}
	pos += n

	// Locale short-string (optional resilience if truncated, standard AMQP always includes it).
	if pos < len(args) {
		if _, _, lerr := DecodeShortString(args[pos:]); lerr != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid locale", ClassConnection, MethodConnectionStartOk), true
		}
	}

	if v, ok := clientProps["connection_name"].(string); ok {
		sess.probe.ConnectionName = sanitizeField(v, maxRecordedFieldBytes)
	}
	if v, ok := clientProps["product"].(string); ok {
		sess.probe.ClientProduct = sanitizeField(v, maxRecordedFieldBytes)
	}
	if v, ok := clientProps["platform"].(string); ok {
		sess.probe.ClientPlatform = sanitizeField(v, maxRecordedFieldBytes)
	}

	mech := sanitizeMechanism(mechRaw)
	if mech == "" {
		mech = "PLAIN"
	}
	sess.probe.Mechanism = mech

	authzid, user, pass, extraParts := parseSASLCredentials(mech, saslResp)
	sess.probe.Username = sanitizeField(user, maxRecordedFieldBytes)
	sess.probe.PasswordLen = len(pass)

	// Verify HoneyTokens across BOTH password and username (and authzid / extra parts).
	s.verifyAuthCredentials(sess, pass, user, authzid, extraParts)

	if s.cfg.OnAuth != nil {
		s.cfg.OnAuth(AuthInfo{
			RemoteAddr:     sess.probe.RemoteAddr,
			IP:             sess.probe.IP,
			Mechanism:      sess.probe.Mechanism,
			Username:       sess.probe.Username,
			PasswordLen:    sess.probe.PasswordLen,
			ClientProduct:  sess.probe.ClientProduct,
			ClientPlatform: sess.probe.ClientPlatform,
			ConnectionName: sess.probe.ConnectionName,
			TokenRedeemed:  sess.probe.TokenRedeemed,
			ForgedToken:    sess.probe.ForgedToken,
		})
	}

	if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
		return nil, true
	}

	sess.state = stateWaitTuneOk
	return EncodeConnectionTune(uint16(s.cfg.MaxChannels), uint32(MaxFramePayloadBytes), 60), false
}

func parseSASLCredentials(mech string, resp []byte) (authzid, user, pass string, extra []string) {
	if len(resp) == 0 {
		return "", "", "", nil
	}
	if strings.EqualFold(mech, "AMQPLAIN") {
		// Standard RabbitMQ AMQPLAIN stores raw field-table entries inside the
		// Start-Ok long-string (without a second 4-byte length prefix).
		budget := maxTotalFieldValues
		tbl, err := parseFieldTableEntries(resp, 1, &budget)
		if err != nil && len(resp) >= 4 {
			// Also accept a length-prefixed field-table encoded by custom clients.
			if t2, consumed, err2 := ParseFieldTable(resp); err2 == nil && consumed == len(resp) {
				tbl = t2
				err = nil
			}
		}
		if err == nil {
			for k, v := range tbl {
				sv, ok := v.(string)
				if !ok {
					if bv, bok := v.([]byte); bok {
						sv = string(bv)
					} else {
						continue
					}
				}
				switch strings.ToUpper(k) {
				case "LOGIN", "USER", "USERNAME":
					user = sv
				case "PASSWORD", "PASS":
					pass = sv
				default:
					if sv != "" {
						extra = append(extra, sv)
					}
				}
			}
			return "", user, pass, extra
		}
		// Fallback to raw bytes if malformed AMQPLAIN.
		return "", "", string(resp), nil
	}

	// RFC 4616 SASL PLAIN: [authzid] NUL authcid NUL passwd
	if bytes.IndexByte(resp, 0) >= 0 {
		parts := bytes.Split(resp, []byte{0})
		switch len(parts) {
		case 3:
			return string(parts[0]), string(parts[1]), string(parts[2]), nil
		case 2:
			return "", string(parts[0]), string(parts[1]), nil
		default:
			if len(parts) > 3 {
				for _, p := range parts[3:] {
					if len(p) > 0 {
						extra = append(extra, string(p))
					}
				}
				return string(parts[0]), string(parts[1]), string(parts[2]), extra
			}
		}
	}
	return "", "", string(resp), nil
}

func (s *Server) handleChannelMethod(sess *amqpSession, ch, methodID uint16, args []byte) ([]byte, bool) {
	switch methodID {
	case MethodChannelOpen:
		if _, _, err := DecodeShortString(args); err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid channel.open", ClassChannel, methodID), true
		}
		sess.recordOp("Channel.Open")
		if _, exists := sess.channels[ch]; !exists {
			if len(sess.channels) >= s.cfg.MaxChannels {
				return EncodeConnectionClose(ReplyCommandInvalid, "channel limit exceeded", ClassChannel, methodID), true
			}
			sess.channels[ch] = &channelState{}
		}
		return EncodeChannelOpenOk(ch), false

	case MethodChannelFlow:
		if len(args) < 1 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid channel.flow", ClassChannel, methodID), true
		}
		if _, ok := sess.channels[ch]; !ok {
			return EncodeConnectionClose(ReplyChannelError, "channel not open", ClassChannel, methodID), true
		}
		sess.recordOp("Channel.Flow")
		return EncodeChannelFlowOk(ch, args[0]&0x01 != 0), false

	case MethodChannelClose:
		sess.recordOp("Channel.Close")
		delete(sess.channels, ch)
		return EncodeChannelCloseOk(ch), false

	case MethodChannelCloseOk:
		sess.recordOp("Channel.Close-Ok")
		delete(sess.channels, ch)
		return nil, false

	default:
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported channel method", ClassChannel, methodID), true
	}
}

func (s *Server) handleExchangeMethod(sess *amqpSession, ch, methodID uint16, args []byte) ([]byte, bool) {
	switch methodID {
	case MethodExchangeDeclare:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid exchange.declare", ClassExchange, methodID), true
		}
		pos := 2 // reserved-1
		_, n, err := DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid exchange name", ClassExchange, methodID), true
		}
		pos += n
		_, n, err = DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid exchange type", ClassExchange, methodID), true
		}
		pos += n
		if pos >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "missing exchange.declare flags", ClassExchange, methodID), true
		}
		bits := args[pos]
		pos++
		if _, _, err := ParseFieldTable(args[pos:]); err != nil {
			return EncodeConnectionClose(ReplyFrameError, "invalid exchange.declare arguments", ClassExchange, methodID), true
		}
		sess.recordOp("Exchange.Declare")
		if bits&(1<<4) != 0 { // no-wait
			return nil, false
		}
		return EncodeExchangeDeclareOk(ch), false

	case MethodExchangeDelete:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid exchange.delete", ClassExchange, methodID), true
		}
		pos := 2
		_, n, err := DecodeShortString(args[pos:])
		if err != nil || pos+n >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "invalid exchange.delete", ClassExchange, methodID), true
		}
		bits := args[pos+n]
		sess.recordOp("Exchange.Delete")
		sess.probe.WriteAttempted = true
		if bits&(1<<1) != 0 { // no-wait
			return nil, false
		}
		return EncodeMethodFrame(ch, ClassExchange, MethodExchangeDeleteOk, nil), false

	default:
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported exchange method", ClassExchange, methodID), true
	}
}

func (s *Server) handleQueueMethod(sess *amqpSession, ch, methodID uint16, args []byte) ([]byte, bool) {
	switch methodID {
	case MethodQueueDeclare:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.declare", ClassQueue, methodID), true
		}
		pos := 2 // reserved-1
		rawQueue, n, err := DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue name", ClassQueue, methodID), true
		}
		pos += n
		if pos >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "missing queue.declare flags", ClassQueue, methodID), true
		}
		bits := args[pos]
		pos++
		if _, _, err := ParseFieldTable(args[pos:]); err != nil {
			return EncodeConnectionClose(ReplyFrameError, "invalid queue.declare arguments", ClassQueue, methodID), true
		}
		sess.recordOp("Queue.Declare")
		canonicalQ := s.resolveCanonicalQueue(sess, rawQueue)
		sess.recordQueue(canonicalQ)
		if bits&(1<<4) != 0 { // no-wait
			return nil, false
		}
		msgCount, consCount := s.queueCounts(canonicalQ)
		return EncodeQueueDeclareOk(ch, canonicalQ, msgCount, consCount), false

	case MethodQueueBind:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.bind", ClassQueue, methodID), true
		}
		pos := 2 // reserved-1
		rawQueue, n, err := DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.bind queue", ClassQueue, methodID), true
		}
		pos += n
		_, n, err = DecodeShortString(args[pos:]) // exchange
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.bind exchange", ClassQueue, methodID), true
		}
		pos += n
		_, n, err = DecodeShortString(args[pos:]) // routing-key
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.bind routing-key", ClassQueue, methodID), true
		}
		pos += n
		if pos >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "missing queue.bind no-wait", ClassQueue, methodID), true
		}
		noWait := args[pos]&0x01 != 0
		pos++
		if _, _, err := ParseFieldTable(args[pos:]); err != nil {
			return EncodeConnectionClose(ReplyFrameError, "invalid queue.bind arguments", ClassQueue, methodID), true
		}
		sess.recordOp("Queue.Bind")
		canonicalQ := s.resolveCanonicalQueue(sess, rawQueue)
		sess.recordQueue(canonicalQ)
		if noWait {
			return nil, false
		}
		return EncodeQueueBindOk(ch), false

	case MethodQueuePurge:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.purge", ClassQueue, methodID), true
		}
		rawQueue, n, err := DecodeShortString(args[2:])
		if err != nil || 2+n >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.purge", ClassQueue, methodID), true
		}
		noWait := args[2+n]&0x01 != 0
		sess.recordOp("Queue.Purge")
		sess.probe.WriteAttempted = true
		sess.recordQueue(s.resolveCanonicalQueue(sess, rawQueue))
		if noWait {
			return nil, false
		}
		return EncodeMethodFrame(ch, ClassQueue, MethodQueuePurgeOk, []byte{0, 0, 0, 0}), false

	case MethodQueueDelete:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.delete", ClassQueue, methodID), true
		}
		rawQueue, n, err := DecodeShortString(args[2:])
		if err != nil || 2+n >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "invalid queue.delete", ClassQueue, methodID), true
		}
		noWait := args[2+n]&(1<<2) != 0
		sess.recordOp("Queue.Delete")
		sess.probe.WriteAttempted = true
		sess.recordQueue(s.resolveCanonicalQueue(sess, rawQueue))
		if noWait {
			return nil, false
		}
		return EncodeMethodFrame(ch, ClassQueue, MethodQueueDeleteOk, []byte{0, 0, 0, 0}), false

	default:
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported queue method", ClassQueue, methodID), true
	}
}

func (s *Server) handleBasicMethod(sess *amqpSession, ch uint16, st *channelState, methodID uint16, args []byte) ([]byte, bool) {
	switch methodID {
	case MethodBasicQos:
		if len(args) < 7 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.qos", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Qos")
		return EncodeBasicQosOk(ch), false

	case MethodBasicGet:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.get", ClassBasic, methodID), true
		}
		rawQueue, n, err := DecodeShortString(args[2:])
		if err != nil || 2+n >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.get", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Get")
		canonicalQ := s.resolveCanonicalQueue(sess, rawQueue)
		sess.recordQueue(canonicalQ)

		st.deliverySeq++
		tok := s.mintSessionToken(sess, "amqp:"+canonicalQ)
		body := s.renderQueueMessage(canonicalQ, tok, st.deliverySeq)
		msgCount, _ := s.queueCounts(canonicalQ)
		if msgCount > 0 {
			msgCount--
		}

		getOk := EncodeBasicGetOk(ch, st.deliverySeq, false, s.brand.exchange, canonicalQ, msgCount)
		hdr, bodyFrame := s.encodeContentFrames(ch, canonicalQ, st.deliverySeq, body)

		out := make([]byte, 0, len(getOk)+len(hdr)+len(bodyFrame))
		out = append(out, getOk...)
		out = append(out, hdr...)
		out = append(out, bodyFrame...)
		return out, false

	case MethodBasicConsume:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.consume", ClassBasic, methodID), true
		}
		pos := 2 // reserved-1
		rawQueue, n, err := DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.consume queue", ClassBasic, methodID), true
		}
		pos += n
		// Parse client consumer-tag for framing validation only; NEVER reflect it.
		_, n, err = DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.consume tag", ClassBasic, methodID), true
		}
		pos += n
		if pos >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "missing basic.consume flags", ClassBasic, methodID), true
		}
		bits := args[pos]
		pos++
		if _, _, err := ParseFieldTable(args[pos:]); err != nil {
			return EncodeConnectionClose(ReplyFrameError, "invalid basic.consume arguments", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Consume")
		canonicalQ := s.resolveCanonicalQueue(sess, rawQueue)
		sess.recordQueue(canonicalQ)

		sess.ctagSeq++
		ctag := fmt.Sprintf("ctag-%s-%d", s.brand.slug, sess.ctagSeq)
		st.lastCTag = ctag

		st.deliverySeq++
		tok := s.mintSessionToken(sess, "amqp:"+canonicalQ)
		body := s.renderQueueMessage(canonicalQ, tok, st.deliverySeq)

		var out []byte
		if bits&(1<<3) == 0 { // !no-wait
			out = append(out, EncodeBasicConsumeOk(ch, ctag)...)
		}
		deliver := EncodeBasicDeliver(ch, ctag, st.deliverySeq, false, s.brand.exchange, canonicalQ)
		hdr, bodyFrame := s.encodeContentFrames(ch, canonicalQ, st.deliverySeq, body)
		out = append(out, deliver...)
		out = append(out, hdr...)
		out = append(out, bodyFrame...)
		return out, false

	case MethodBasicCancel:
		_, n, err := DecodeShortString(args)
		if err != nil || n >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.cancel", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Cancel")
		if args[n]&0x01 != 0 { // no-wait
			return nil, false
		}
		ctag := st.lastCTag
		if ctag == "" {
			ctag = fmt.Sprintf("ctag-%s-0", s.brand.slug)
		}
		return EncodeMethodFrame(ch, ClassBasic, MethodBasicCancelOk, EncodeShortString(ctag)), false

	case MethodBasicPublish:
		if len(args) < 2 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.publish", ClassBasic, methodID), true
		}
		pos := 2 // reserved-1
		exchange, n, err := DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.publish exchange", ClassBasic, methodID), true
		}
		pos += n
		routingKey, n, err := DecodeShortString(args[pos:])
		if err != nil {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.publish routing-key", ClassBasic, methodID), true
		}
		pos += n
		if pos >= len(args) {
			return EncodeConnectionClose(ReplySyntaxError, "missing basic.publish flags", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Publish")
		sess.probe.WriteAttempted = true
		if routingKey != "" {
			sess.recordQueue(s.resolveCanonicalQueue(sess, routingKey))
			s.scanTextForTokens(sess, routingKey)
		} else if exchange != "" {
			sess.recordQueue(s.resolveCanonicalQueue(sess, exchange))
		}
		if exchange != "" {
			s.scanTextForTokens(sess, exchange)
		}
		st.pub = publishState{
			active:       true,
			expectHeader: true,
		}
		return nil, false

	case MethodBasicAck:
		if len(args) < 9 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.ack", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Ack")
		return nil, false

	case MethodBasicReject:
		if len(args) < 9 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.reject", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Reject")
		return nil, false

	case MethodBasicNack:
		if len(args) < 9 {
			return EncodeConnectionClose(ReplySyntaxError, "invalid basic.nack", ClassBasic, methodID), true
		}
		sess.recordOp("Basic.Nack")
		return nil, false

	default:
		return EncodeConnectionClose(ReplyCommandInvalid, "unsupported basic method", ClassBasic, methodID), true
	}
}

func (s *Server) handleContentHeader(sess *amqpSession, f Frame) ([]byte, bool) {
	if sess.state != stateOpen || f.Channel == 0 {
		return EncodeConnectionClose(ReplyUnexpectedFrame, "unexpected content header", 0, 0), true
	}
	st, ok := sess.channels[f.Channel]
	if !ok || !st.pub.active || !st.pub.expectHeader {
		return EncodeConnectionClose(ReplyUnexpectedFrame, "unexpected content header", 0, 0), true
	}
	hdr, err := ParseContentHeader(f.Payload)
	if err != nil {
		return EncodeConnectionClose(ReplyFrameError, "invalid content header", ClassBasic, MethodBasicPublish), true
	}
	if hdr.ClassID != ClassBasic {
		return EncodeConnectionClose(ReplyUnexpectedFrame, "content header class mismatch", ClassBasic, MethodBasicPublish), true
	}
	if hdr.BodySize > maxPublishBodyBytes {
		return EncodeConnectionClose(ReplyFrameError, "published body exceeds limit", ClassBasic, MethodBasicPublish), true
	}

	// Scan Basic properties & headers table for HoneyTokens.
	s.scanBasicProperties(sess, hdr.Props)

	st.pub.expectHeader = false
	st.pub.bodyExpected = hdr.BodySize
	st.pub.bodyReceived = 0

	if hdr.BodySize == 0 {
		st.pub = publishState{}
		if st.confirmMode {
			st.publishSeq++
			return EncodeBasicAck(f.Channel, st.publishSeq, false), false
		}
	}
	return nil, false
}

func (s *Server) handleContentBody(sess *amqpSession, f Frame) ([]byte, bool) {
	if sess.state != stateOpen || f.Channel == 0 {
		return EncodeConnectionClose(ReplyUnexpectedFrame, "unexpected content body", 0, 0), true
	}
	st, ok := sess.channels[f.Channel]
	if !ok || !st.pub.active || st.pub.expectHeader {
		return EncodeConnectionClose(ReplyUnexpectedFrame, "unexpected content body", 0, 0), true
	}

	// Scan body bytes (with a tiny bounded rolling overlap to catch tokens split
	// across consecutive body frames) and discard immediately: zero queue storage.
	if len(f.Payload) > 0 {
		var window string
		if len(st.pub.scanTail) > 0 {
			combined := make([]byte, 0, len(st.pub.scanTail)+len(f.Payload))
			combined = append(combined, st.pub.scanTail...)
			combined = append(combined, f.Payload...)
			window = string(combined)
		} else {
			window = string(f.Payload)
		}
		s.scanTextForTokens(sess, window)

		if len(f.Payload) > publishScanOverlapSize {
			st.pub.scanTail = append(st.pub.scanTail[:0], f.Payload[len(f.Payload)-publishScanOverlapSize:]...)
		} else {
			st.pub.scanTail = append(st.pub.scanTail[:0], f.Payload...)
		}
	}

	st.pub.bodyReceived += uint64(len(f.Payload))
	if st.pub.bodyReceived >= st.pub.bodyExpected {
		st.pub = publishState{}
		if st.confirmMode {
			st.publishSeq++
			return EncodeBasicAck(f.Channel, st.publishSeq, false), false
		}
	}
	return nil, false
}

func (s *Server) encodeContentFrames(ch uint16, canonicalQ string, deliverySeq uint64, body []byte) ([]byte, []byte) {
	h := s.deriveHash("msg-id|" + canonicalQ + "|" + fmt.Sprint(deliverySeq))
	props := BasicProperties{
		ContentType:     "application/json",
		ContentEncoding: "utf-8",
		Headers: map[string]any{
			"x-cluster": s.brand.domain,
			"x-queue":   canonicalQ,
		},
		DeliveryMode: 2, // persistent
		MessageID:    fmt.Sprintf("msg-%s-%s", s.brand.slug, hex.EncodeToString(h[:6])),
		AppID:        s.brand.slug + "-dispatcher",
	}
	hdrFrame := EncodeFrame(Frame{
		Type:    FrameHeader,
		Channel: ch,
		Payload: EncodeContentHeader(ClassBasic, uint64(len(body)), props),
	})
	bodyFrame := EncodeFrame(Frame{
		Type:    FrameBody,
		Channel: ch,
		Payload: body,
	})
	return hdrFrame, bodyFrame
}

func (s *Server) resolveCanonicalQueue(sess *amqpSession, requested string) string {
	lo := strings.ToLower(strings.TrimSpace(requested))
	for _, q := range s.brand.queues {
		if lo == q {
			return q
		}
	}
	switch {
	case strings.Contains(lo, "cred") || strings.Contains(lo, "secret") || strings.Contains(lo, "token") || strings.Contains(lo, "auth") || strings.Contains(lo, "sync"):
		return s.brand.queues[2] // <slug>.credential.sync
	case strings.Contains(lo, "audit") || strings.Contains(lo, "event") || strings.Contains(lo, "log"):
		return s.brand.queues[1] // <slug>.audit.events
	case strings.Contains(lo, "bill") || strings.Contains(lo, "pay") || strings.Contains(lo, "invoice") || strings.Contains(lo, "dispatch"):
		return s.brand.queues[3] // <slug>.billing.dispatch
	case strings.Contains(lo, "settle") || strings.Contains(lo, "job") || strings.Contains(lo, "task"):
		return s.brand.queues[0] // <slug>.settlement.jobs
	case lo == "":
		idx := int(sess.queueSeq % uint32(len(s.brand.queues)))
		sess.queueSeq++
		return s.brand.queues[idx]
	default:
		h := s.deriveHash("queue-map|" + lo)
		return s.brand.queues[int(h[0])%len(s.brand.queues)]
	}
}

func (s *Server) queueCounts(canonicalQ string) (msgCount, consumerCount uint32) {
	h := s.deriveHash("queue-counts|" + canonicalQ)
	msgCount = 8 + uint32(h[0])%24
	consumerCount = 1 + uint32(h[1])%2
	return msgCount, consumerCount
}

func (s *Server) renderQueueMessage(canonicalQ, tok string, seq uint64) []byte {
	h := s.deriveHash("msg|" + canonicalQ + "|" + fmt.Sprint(seq))
	idHex := hex.EncodeToString(h[:6])

	switch canonicalQ {
	case s.brand.queues[1]: // <slug>.audit.events
		b, _ := json.Marshal(struct {
			EventID         string `json:"event_id"`
			Queue           string `json:"queue"`
			Org             string `json:"org"`
			Domain          string `json:"domain"`
			Actor           string `json:"actor"`
			Role            string `json:"role"`
			ArchiveEndpoint string `json:"archive_endpoint"`
			Token           string `json:"token"`
			RetentionDays   int    `json:"retention_days"`
		}{
			EventID:         "evt-" + s.brand.slug + "-" + idHex,
			Queue:           canonicalQ,
			Org:             s.brand.org,
			Domain:          s.brand.domain,
			Actor:           s.brand.auditorUser,
			Role:            s.brand.auditorRole,
			ArchiveEndpoint: "https://audit." + s.brand.domain + "/v1/exports",
			Token:           tok,
			RetentionDays:   365,
		})
		return b

	case s.brand.queues[2]: // <slug>.credential.sync
		b, _ := json.Marshal(struct {
			SyncID        string `json:"sync_id"`
			Queue         string `json:"queue"`
			Domain        string `json:"domain"`
			Region        string `json:"region"`
			Account       string `json:"account"`
			Role          string `json:"role"`
			Scope         string `json:"scope"`
			TargetBroker  string `json:"target_broker"`
			Token         string `json:"token"`
			RotationEpoch int    `json:"rotation_epoch"`
		}{
			SyncID:        "sync-" + s.brand.slug + "-" + idHex,
			Queue:         canonicalQ,
			Domain:        s.brand.domain,
			Region:        s.brand.region,
			Account:       s.brand.svcAccount,
			Role:          s.brand.svcRole,
			Scope:         s.brand.svcScope,
			TargetBroker:  fmt.Sprintf("amqp://%s@mq.%s:5672/%s", s.brand.svcAccount, s.brand.domain, s.brand.slug),
			Token:         tok,
			RotationEpoch: 42,
		})
		return b

	case s.brand.queues[3]: // <slug>.billing.dispatch
		b, _ := json.Marshal(struct {
			DispatchID string `json:"dispatch_id"`
			Queue      string `json:"queue"`
			Service    string `json:"service"`
			Domain     string `json:"domain"`
			Region     string `json:"region"`
			Tier       string `json:"tier"`
			WebhookURL string `json:"webhook_url"`
			Token      string `json:"token"`
			Attempt    int    `json:"attempt"`
		}{
			DispatchID: "dsp-" + s.brand.slug + "-" + idHex,
			Queue:      canonicalQ,
			Service:    s.brand.service1,
			Domain:     s.brand.domain,
			Region:     s.brand.region,
			Tier:       s.brand.tier,
			WebhookURL: "https://billing." + s.brand.domain + "/hooks/v2/invoice",
			Token:      tok,
			Attempt:    1,
		})
		return b

	default: // <slug>.settlement.jobs
		b, _ := json.Marshal(struct {
			JobID       string `json:"job_id"`
			Queue       string `json:"queue"`
			Cluster     string `json:"cluster"`
			Region      string `json:"region"`
			Tier        string `json:"tier"`
			Service     string `json:"service"`
			InitiatedBy string `json:"initiated_by"`
			CallbackURL string `json:"callback_url"`
			Token       string `json:"token"`
			Status      string `json:"status"`
		}{
			JobID:       "job-" + s.brand.slug + "-" + idHex,
			Queue:       canonicalQ,
			Cluster:     "mq." + s.brand.domain,
			Region:      s.brand.region,
			Tier:        s.brand.tier,
			Service:     s.brand.service0,
			InitiatedBy: s.brand.svcAccount + "@" + s.brand.domain,
			CallbackURL: "https://api." + s.brand.domain + "/api/v1/settlements/dispatch",
			Token:       tok,
			Status:      "queued",
		})
		return b
	}
}

// --- Credential Verification, Payload Token Scanning & Idempotent Minting ---

func (s *Server) verifyAuthCredentials(sess *amqpSession, pass, user, authzid string, extra []string) {
	candidates := make([]string, 0, 4+len(extra))
	if pass != "" {
		candidates = append(candidates, pass)
	}
	if user != "" {
		candidates = append(candidates, user)
	}
	if authzid != "" {
		candidates = append(candidates, authzid)
	}
	candidates = append(candidates, extra...)

	var forged bool
	for _, raw := range candidates {
		if len(raw) > maxPasswordBytes {
			continue
		}
		valid, looksForged := s.verifyTokenCandidate(raw, sess)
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

func (s *Server) scanBasicProperties(sess *amqpSession, props BasicProperties) {
	for _, field := range []string{
		props.CorrelationID,
		props.ReplyTo,
		props.MessageID,
		props.Type,
		props.UserID,
		props.AppID,
	} {
		if field != "" {
			s.scanTextForTokens(sess, field)
		}
	}
	if len(props.Headers) > 0 {
		s.scanFieldTableForTokens(sess, props.Headers, 1)
	}
}

func (s *Server) scanFieldTableForTokens(sess *amqpSession, tbl map[string]any, depth int) {
	if depth > MaxFieldTableDepth {
		return
	}
	for _, v := range tbl {
		switch val := v.(type) {
		case string:
			if val != "" {
				s.scanTextForTokens(sess, val)
			}
		case []byte:
			if len(val) > 0 {
				s.scanTextForTokens(sess, string(val))
			}
		case map[string]any:
			s.scanFieldTableForTokens(sess, val, depth+1)
		case []any:
			if depth < MaxFieldTableDepth {
				for _, item := range val {
					if sv, ok := item.(string); ok && sv != "" {
						s.scanTextForTokens(sess, sv)
					} else if sub, ok := item.(map[string]any); ok {
						s.scanFieldTableForTokens(sess, sub, depth+1)
					}
				}
			}
		}
	}
}

func (s *Server) scanTextForTokens(sess *amqpSession, raw string) {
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

func (s *Server) verifyTokenCandidate(candidate string, sess *amqpSession) (valid, looksForged bool) {
	cand := strings.TrimSpace(stripNUL(candidate))
	if cand == "" || len(cand) > maxPasswordBytes {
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
		probe.RedeemedWorker = "amqp-client/" + sess.clientTag(s.brand.worldPrefix)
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

func (s *Server) mintSessionToken(sess *amqpSession, slot string) string {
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
	// unset or the configured channel is not yet registered in internal/scene.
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

func (s *Server) derivePlaceholderToken(sess *amqpSession, slot string) string {
	sum := s.deriveHash("amqp-placeholder|" + sess.ip + "|" + sess.campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("amqp-cid|" + ip)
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
		return "amqp"
	}
	return "unknown"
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
		if c == "" || len(c) > maxPasswordBytes || len(out) >= maxTokenCandidates {
			return
		}
		if _, dup := seen[c]; dup {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	if len(trimmed) <= maxPasswordBytes {
		add(trimmed)
	}

	// Scan delimiter-separated fragments for embedded tokens inside JSON or text.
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
	if s == "" || len(s) > maxPasswordBytes {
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

func sanitizeMechanism(raw string) string {
	var b strings.Builder
	b.Grow(min(len(raw), maxMechanismBytes))
	for i := 0; i < len(raw) && b.Len() < maxMechanismBytes; i++ {
		c := raw[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		}
	}
	return b.String()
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

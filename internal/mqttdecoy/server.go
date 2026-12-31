package mqttdecoy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	maxProbeSubscriptions     = 32
	maxProbePublishedTopics   = 16
	maxProbePublishedSnippets = 8
	maxProbeOperations        = 32
	maxProbeIssuedTokens      = 16
	maxPendingQoS2            = 32
	maxRecordedFieldBytes     = 128
	maxUsernameBytes          = 64
	maxTokenScanBytes         = 4096
	maxTokenCandidates        = 16
)

// MintRequest carries session context when mqttdecoy requests a fresh HoneyToken
// to embed inside a synthetic MQTT retained message payload.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during an MQTT session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes telemetry captured from a single MQTT 3.1.1 / 3.1 TCP connection.
// Raw passwords from CONNECT packets are strictly never stored; only PasswordLen is recorded.
type Probe struct {
	RemoteAddr        string
	IP                string
	ProtocolName      string // "MQTT" | "MQIsdp"
	ProtocolLevel     uint8  // 4 (3.1.1) | 3 (3.1)
	ClientID          string // sanitized <=128B
	Username          string // sanitized <=64B
	PasswordLen       int    // raw password is never stored
	CleanSession      bool
	KeepAlive         uint16
	WillTopic         string // sanitized <=128B
	AuthAttempted     bool
	Subscriptions     []string // cap 32
	PublishedTopics   []string // cap 16
	PublishedSnippets []string // cap 8, sanitized bounded <=128B
	Operations        []string // cap 32 ("CONNECT","SUBSCRIBE","PUBLISH","PUBREL","UNSUBSCRIBE","PINGREQ","DISCONNECT")
	PacketsSeen       int
	RetainedPushed    int
	WriteAttempted    bool
	CleanDisconnect   bool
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

// Config controls the pure-Go MQTT 3.1.1 / 3.1 IoT/OT broker wire-protocol decoy listener.
type Config struct {
	World            *scene.World
	BrokerVersion    string
	MaxConns         int
	MaxSubscriptions int
	MaxPackets       int
	IdleTimeout      time.Duration
	ConnMaxDuration  time.Duration
	DelayMin         time.Duration
	DelayMax         time.Duration
	TokenChannel     uint8
	SigningKey       [32]byte
	VerifyToken      func(string) (scene.TokenClaims, string, int, bool)
	MintToken        func(MintRequest) (string, string, bool)
	OnProbe          func(Probe)
}

// DefaultConfig returns safe default settings for the MQTT 3.1.1 decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:         DefaultMaxConns,
		MaxSubscriptions: DefaultMaxSubscriptions,
		MaxPackets:       DefaultMaxPackets,
		IdleTimeout:      DefaultIdleTimeout,
		ConnMaxDuration:  DefaultConnMaxDuration,
		TokenChannel:     DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug          string
	domain        string
	org           string
	product       string
	brokerVersion string
	tokenPrefix   string
	worldPrefix   string // non-empty only when World != nil
	seed          uint32
	topics        [5]string
	region        string
	tier          string
	service0      string
	service1      string
	svcAccount    string
	svcRole       string
	svcScope      string
}

// Server accepts raw TCP connections, speaks MQTT 3.1.1 and MQTT 3.1 binary wire
// framing, captures cross-channel HoneyTokens from CONNECT credentials/will and
// PUBLISH payloads, pushes world-branded synthetic Retained topics minting
// idempotent Channel 35 HoneyTokens with zero user input reflection and zero
// cross-connection message relay, and emits completed connection telemetry via OnProbe.
type Server struct {
	cfg           Config
	brokerVersion string
	brand         brandProfile
	fallbackSeq   atomic.Uint32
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
	case cfg.MaxSubscriptions == 0:
		cfg.MaxSubscriptions = DefaultMaxSubscriptions
	case cfg.MaxSubscriptions < 1:
		cfg.MaxSubscriptions = 1
	case cfg.MaxSubscriptions > MaxSubscriptionsUpperBound:
		cfg.MaxSubscriptions = MaxSubscriptionsUpperBound
	}

	switch {
	case cfg.MaxPackets == 0:
		cfg.MaxPackets = DefaultMaxPackets
	case cfg.MaxPackets < 1:
		cfg.MaxPackets = 1
	case cfg.MaxPackets > MaxPacketsUpperBound:
		cfg.MaxPackets = MaxPacketsUpperBound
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
	bv := sanitizeField(cfg.BrokerVersion, 64)
	if bv == "" {
		bv = brand.brokerVersion
	}
	if bv == "" {
		bv = DefaultBrokerVersion
	}
	cfg.BrokerVersion = bv

	return &Server{
		cfg:           cfg,
		brokerVersion: bv,
		brand:         brand,
	}
}

// CanonicalTopics returns the five deterministic world-branded synthetic Retained
// MQTT topics published on matching SUBSCRIBE requests.
func (s *Server) CanonicalTopics() []string {
	out := make([]string, len(s.brand.topics))
	copy(out, s.brand.topics[:])
	return out
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:          "iot-mesh",
		domain:        "corp.internal",
		org:           "Enterprise IoT Telemetry",
		product:       "Enterprise MQTT Broker",
		brokerVersion: DefaultBrokerVersion,
		tokenPrefix:   "tok",
		seed:          0x4D515454, // "MQTT"
		region:        "us-east-1",
		tier:          "prod",
		service0:      "telemetry-gateway",
		service1:      "plc-controller",
		svcAccount:    "svc-iot-broker",
		svcRole:       "iot-operator",
		svcScope:      "mqtt:telemetry mqtt:ot mqtt:ota",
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
		bp.brokerVersion = bp.slug + "-mqtt/2.0.18"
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

	bp.topics = [5]string{
		"$SYS/broker/version",
		"iot/" + bp.slug + "/telemetry/gateway-01",
		"ot/" + bp.slug + "/plc/substation-01/config",
		"ota/" + bp.slug + "/firmware/release",
		"fleet/" + bp.slug + "/credentials/bootstrap",
	}
	return bp
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("mqttdecoy: nil listener")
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

type mqttSession struct {
	ip               string
	connected        bool
	campaignID       string
	depth            int
	activeSubs       map[string]struct{}
	seenSubs         map[string]struct{}
	seenPubTopics    map[string]struct{}
	pendingQoS2      map[uint16]struct{}
	pendingQoS2Order []uint16
	minted           map[string]mintedEntry
	probe            *Probe
}

func (sess *mqttSession) recordOp(name string) {
	if name == "" || len(sess.probe.Operations) >= maxProbeOperations {
		return
	}
	sess.probe.Operations = append(sess.probe.Operations, name)
}

func (sess *mqttSession) recordSubscription(filter string) {
	clean := sanitizeField(filter, maxRecordedFieldBytes)
	if clean == "" || len(sess.probe.Subscriptions) >= maxProbeSubscriptions {
		return
	}
	if _, dup := sess.seenSubs[clean]; dup {
		return
	}
	sess.seenSubs[clean] = struct{}{}
	sess.probe.Subscriptions = append(sess.probe.Subscriptions, clean)
}

func (sess *mqttSession) recordPublishedTopic(topic string) {
	clean := sanitizeField(topic, maxRecordedFieldBytes)
	if clean == "" || len(sess.probe.PublishedTopics) >= maxProbePublishedTopics {
		return
	}
	if _, dup := sess.seenPubTopics[clean]; dup {
		return
	}
	sess.seenPubTopics[clean] = struct{}{}
	sess.probe.PublishedTopics = append(sess.probe.PublishedTopics, clean)
}

func (sess *mqttSession) recordPublishedSnippet(payload []byte) {
	if len(payload) == 0 || len(sess.probe.PublishedSnippets) >= maxProbePublishedSnippets {
		return
	}
	snippet := sanitizeSnippet(payload, maxRecordedFieldBytes)
	if snippet == "" {
		return
	}
	sess.probe.PublishedSnippets = append(sess.probe.PublishedSnippets, snippet)
}

func (sess *mqttSession) addPendingQoS2(pid uint16) {
	if _, exists := sess.pendingQoS2[pid]; exists {
		return
	}
	if len(sess.pendingQoS2) >= maxPendingQoS2 {
		oldest := sess.pendingQoS2Order[0]
		sess.pendingQoS2Order = sess.pendingQoS2Order[1:]
		delete(sess.pendingQoS2, oldest)
	}
	sess.pendingQoS2[pid] = struct{}{}
	sess.pendingQoS2Order = append(sess.pendingQoS2Order, pid)
}

func (sess *mqttSession) removePendingQoS2(pid uint16) {
	if _, exists := sess.pendingQoS2[pid]; !exists {
		return
	}
	delete(sess.pendingQoS2, pid)
	for i, id := range sess.pendingQoS2Order {
		if id == pid {
			sess.pendingQoS2Order = append(sess.pendingQoS2Order[:i], sess.pendingQoS2Order[i+1:]...)
			break
		}
	}
}

func (sess *mqttSession) clientTag(worldPrefix string) string {
	if c := sess.probe.ClientID; c != "" && isCleanClientTag(worldPrefix, c) {
		return c
	}
	if c := sess.probe.Username; c != "" && isCleanClientTag(worldPrefix, c) {
		return c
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

	sess := &mqttSession{
		ip:            probe.IP,
		activeSubs:    make(map[string]struct{}, 8),
		seenSubs:      make(map[string]struct{}, 8),
		seenPubTopics: make(map[string]struct{}, 4),
		pendingQoS2:   make(map[uint16]struct{}, 4),
		minted:        make(map[string]mintedEntry, 4),
		probe:         &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	for i := 0; i < s.cfg.MaxPackets; i++ {
		if !armDeadline() {
			return
		}
		pkt, rn, err := DecodePacket(br, MaxPacketBytes)
		probe.BytesRead += rn
		if err != nil {
			return
		}

		probe.PacketsSeen++

		resp, closeAfter := s.dispatchPacket(ctx, connDeadline, sess, pkt)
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

func (s *Server) dispatchPacket(ctx context.Context, connDeadline time.Time, sess *mqttSession, pkt Packet) ([]byte, bool) {
	// MQTT 3.1.1 §3.1 [MQTT-3.1.0-1]: The first packet MUST be CONNECT.
	if !sess.connected {
		if pkt.Type != PacketConnect {
			return nil, true
		}
		return s.handleConnect(ctx, connDeadline, sess, pkt)
	}

	// MQTT 3.1.1 §3.1 [MQTT-3.1.0-2]: A second CONNECT packet is a protocol violation.
	switch pkt.Type {
	case PacketConnect:
		return nil, true
	case PacketPublish:
		return s.handlePublish(ctx, connDeadline, sess, pkt)
	case PacketPubRel:
		return s.handlePubRel(sess, pkt)
	case PacketPubAck, PacketPubRec, PacketPubComp:
		if _, err := DecodePacketIDOnly(pkt); err != nil {
			return nil, true
		}
		return nil, false
	case PacketSubscribe:
		return s.handleSubscribe(ctx, connDeadline, sess, pkt)
	case PacketUnsubscribe:
		return s.handleUnsubscribe(sess, pkt)
	case PacketPingReq:
		if len(pkt.Payload) != 0 {
			return nil, true
		}
		sess.recordOp("PINGREQ")
		return EncodePingResp(), false
	case PacketDisconnect:
		if len(pkt.Payload) != 0 {
			return nil, true
		}
		sess.recordOp("DISCONNECT")
		sess.probe.CleanDisconnect = true
		return nil, true
	default:
		// Client must not send server-only packets (CONNACK, SUBACK, UNSUBACK, PINGRESP).
		return nil, true
	}
}

func (s *Server) handleConnect(ctx context.Context, connDeadline time.Time, sess *mqttSession, pkt Packet) ([]byte, bool) {
	sess.recordOp("CONNECT")

	cp, err := DecodeConnect(pkt.Payload)
	if cp.ProtocolName != "" {
		sess.probe.ProtocolName = sanitizeField(cp.ProtocolName, 32)
	}
	sess.probe.ProtocolLevel = cp.ProtocolLevel

	if errors.Is(err, ErrUnsupportedProtocol) {
		return EncodeConnAck(false, ConnAckUnacceptableProto), true
	}
	if err != nil {
		return nil, true
	}

	sess.probe.CleanSession = cp.CleanSession
	sess.probe.KeepAlive = cp.KeepAlive
	sess.probe.ClientID = sanitizeField(cp.ClientID, maxRecordedFieldBytes)
	sess.probe.Username = sanitizeField(cp.Username, maxUsernameBytes)
	// Strictly record only password length; never persist raw password bytes.
	sess.probe.PasswordLen = len(cp.Password)
	sess.probe.WillTopic = sanitizeField(cp.WillTopic, maxRecordedFieldBytes)
	if cp.HasUsername || cp.HasPassword {
		sess.probe.AuthAttempted = true
	}

	// Scan Password, Username, ClientID, and WillMessage in-memory for cross-channel HoneyTokens.
	s.scanConnectCredentials(sess, cp)

	// MQTT 3.1.1 §3.1.3.1 [MQTT-3.1.3-8]: empty ClientID with CleanSession=0 -> 0x02 IdentifierRejected.
	if cp.ClientID == "" && !cp.CleanSession {
		return EncodeConnAck(false, ConnAckIdentifierRejected), true
	}

	if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
		return nil, true
	}

	sess.connected = true
	return EncodeConnAck(false, ConnAckAccepted), false
}

func (s *Server) scanConnectCredentials(sess *mqttSession, cp ConnectPacket) {
	inputs := []string{
		boundedScanString(cp.Password),
		boundedScanString([]byte(cp.Username)),
		boundedScanString([]byte(cp.ClientID)),
		boundedScanString(cp.WillMessage),
	}
	for _, in := range inputs {
		if in == "" {
			continue
		}
		s.scanTextForTokens(sess, in)
		if sess.probe.TokenRedeemed {
			return
		}
	}
}

func (s *Server) handlePublish(ctx context.Context, connDeadline time.Time, sess *mqttSession, pkt Packet) ([]byte, bool) {
	pub, err := DecodePublish(pkt)
	if err != nil {
		return nil, true
	}

	sess.recordOp("PUBLISH")
	sess.probe.WriteAttempted = true
	sess.recordPublishedTopic(pub.Topic)
	sess.recordPublishedSnippet(pub.Payload)

	if len(pub.Payload) > 0 {
		s.scanTextForTokens(sess, boundedScanString(pub.Payload))
	}

	// Strictly defensive: NEVER forward, store for delivery, or broadcast
	// client-published payloads to any other connection or same-connection subscriber.
	if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
		return nil, true
	}

	switch pub.QoS {
	case 0:
		return nil, false
	case 1:
		return EncodePubAck(pub.PacketID), false
	case 2:
		sess.addPendingQoS2(pub.PacketID)
		return EncodePubRec(pub.PacketID), false
	default:
		return nil, true
	}
}

func (s *Server) handlePubRel(sess *mqttSession, pkt Packet) ([]byte, bool) {
	pid, err := DecodePacketIDOnly(pkt)
	if err != nil {
		return nil, true
	}
	sess.recordOp("PUBREL")
	sess.removePendingQoS2(pid)
	return EncodePubComp(pid), false
}

func (s *Server) handleSubscribe(ctx context.Context, connDeadline time.Time, sess *mqttSession, pkt Packet) ([]byte, bool) {
	sub, err := DecodeSubscribe(pkt)
	if err != nil {
		return nil, true
	}
	sess.recordOp("SUBSCRIBE")

	returnCodes := make([]byte, len(sub.Filters))
	grantedFilters := make([]string, 0, len(sub.Filters))

	for i, sf := range sub.Filters {
		if !ValidTopicFilter(sf.Filter) {
			returnCodes[i] = SubAckFailure
			continue
		}
		if _, already := sess.activeSubs[sf.Filter]; already {
			returnCodes[i] = SubAckQoS0
			grantedFilters = append(grantedFilters, sf.Filter)
			continue
		}
		if len(sess.activeSubs) >= s.cfg.MaxSubscriptions {
			returnCodes[i] = SubAckFailure
			continue
		}
		sess.activeSubs[sf.Filter] = struct{}{}
		sess.recordSubscription(sf.Filter)
		returnCodes[i] = SubAckQoS0
		grantedFilters = append(grantedFilters, sf.Filter)
	}

	if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
		return nil, true
	}

	out := EncodeSubAck(sub.PacketID, returnCodes)

	// Push matching synthetic Retained PUBLISH(QoS=0, RETAIN=1) packets (fixed header 0x31)
	// in deterministic canonical order, deduplicated per SUBSCRIBE request.
	if len(grantedFilters) > 0 {
		for idx, topic := range s.brand.topics {
			matched := false
			for _, f := range grantedFilters {
				if MatchTopicFilter(f, topic) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			payload := s.synthesizeRetainedPayload(sess, idx)
			pubBytes, perr := EncodePublish(topic, 0, true, false, 0, payload)
			if perr != nil {
				continue
			}
			out = append(out, pubBytes...)
			sess.probe.RetainedPushed++
		}
	}

	return out, false
}

func (s *Server) handleUnsubscribe(sess *mqttSession, pkt Packet) ([]byte, bool) {
	unsub, err := DecodeUnsubscribe(pkt)
	if err != nil {
		return nil, true
	}
	sess.recordOp("UNSUBSCRIBE")
	for _, f := range unsub.Filters {
		delete(sess.activeSubs, f)
	}
	return EncodeUnsubAck(unsub.PacketID), false
}

// --- World-Branded Synthetic Retained Topic Catalog ---

type telemetryRetainedPayload struct {
	GatewayID      string  `json:"gateway_id"`
	Region         string  `json:"region"`
	Tier           string  `json:"tier"`
	Service        string  `json:"service"`
	Status         string  `json:"status"`
	TempC          float64 `json:"temp_c"`
	UptimeSec      int64   `json:"uptime_sec"`
	TelemetryToken string  `json:"telemetry_token"`
	APIExchange    string  `json:"api_exchange"`
}

type plcConfigRetainedPayload struct {
	PLCID          string `json:"plc_id"`
	Region         string `json:"region"`
	Tier           string `json:"tier"`
	ServiceAccount string `json:"service_account"`
	Role           string `json:"role"`
	PollIntervalMS int    `json:"poll_interval_ms"`
	ServiceToken   string `json:"service_token"`
	VaultPath      string `json:"vault_path"`
	VaultEndpoint  string `json:"vault_endpoint"`
}

type otaFirmwareRetainedPayload struct {
	Channel         string `json:"channel"`
	ReleaseTag      string `json:"release_tag"`
	HardwareTarget  string `json:"hardware_target"`
	SHA256          string `json:"sha256"`
	OTASigningToken string `json:"ota_signing_token"`
	S3Manifest      string `json:"s3_manifest"`
	VerifyEndpoint  string `json:"verify_endpoint"`
}

type fleetBootstrapRetainedPayload struct {
	Org            string `json:"org"`
	Region         string `json:"region"`
	Tier           string `json:"tier"`
	Username       string `json:"username"`
	Scope          string `json:"scope"`
	BootstrapToken string `json:"bootstrap_token"`
	JWTToken       string `json:"jwt_token"`
	MQTTBroker     string `json:"mqtt_broker"`
	GRPCEndpoint   string `json:"grpc_endpoint"`
	APIExchange    string `json:"api_exchange"`
}

func (s *Server) synthesizeRetainedPayload(sess *mqttSession, topicIdx int) []byte {
	switch topicIdx {
	case 0:
		// $SYS/broker/version: synthetic broker version & region metadata (no token, zero banned words).
		return []byte(fmt.Sprintf("%s (region=%s tier=%s domain=%s)",
			s.brokerVersion, s.brand.region, s.brand.tier, s.brand.domain))
	case 1:
		// iot/<slug>/telemetry/gateway-01
		tok := s.mintSessionToken(sess, "mqtt:telemetry")
		h := s.deriveHash("mqtt-telemetry-metrics")
		tempC := 34.0 + float64(h[0]%180)/10.0
		uptime := int64(86400) + int64(binary.BigEndian.Uint32(h[4:8])%604800)
		raw, _ := json.Marshal(telemetryRetainedPayload{
			GatewayID:      s.brand.slug + "-gw-01",
			Region:         s.brand.region,
			Tier:           s.brand.tier,
			Service:        s.brand.service0,
			Status:         "online",
			TempC:          tempC,
			UptimeSec:      uptime,
			TelemetryToken: tok,
			APIExchange:    "https://" + s.brand.domain + "/api/v1/auth/exchange",
		})
		return raw
	case 2:
		// ot/<slug>/plc/substation-01/config
		tok := s.mintSessionToken(sess, "mqtt:plc-config")
		vaultPath := fmt.Sprintf("/v1/secret/data/%s/%s/plc-runtime", s.brand.tier, s.brand.service0)
		raw, _ := json.Marshal(plcConfigRetainedPayload{
			PLCID:          s.brand.slug + "-plc-substation-01",
			Region:         s.brand.region,
			Tier:           s.brand.tier,
			ServiceAccount: s.brand.svcAccount,
			Role:           s.brand.svcRole,
			PollIntervalMS: 500,
			ServiceToken:   tok,
			VaultPath:      vaultPath,
			VaultEndpoint:  "https://vault." + s.brand.domain + vaultPath,
		})
		return raw
	case 3:
		// ota/<slug>/firmware/release
		tok := s.mintSessionToken(sess, "mqtt:ota-firmware")
		fwHash := s.deriveHash("mqtt-ota-firmware-sha256")
		raw, _ := json.Marshal(otaFirmwareRetainedPayload{
			Channel:         s.brand.tier,
			ReleaseTag:      "fw-" + s.brand.slug + "-2.4.1",
			HardwareTarget:  "arm64-gateway-v3",
			SHA256:          hex.EncodeToString(fwHash[:]),
			OTASigningToken: tok,
			S3Manifest:      fmt.Sprintf("s3://%s-ota-%s-01/releases/fw-2.4.1/manifest.json", s.brand.slug, s.brand.tier),
			VerifyEndpoint:  "https://" + s.brand.domain + "/api/v1/deployments/verify",
		})
		return raw
	default:
		// fleet/<slug>/credentials/bootstrap
		tok := s.mintSessionToken(sess, "mqtt:fleet-bootstrap")
		jwtKey := s.cfg.SigningKey
		if isZeroKey(jwtKey) {
			jwtKey = s.deriveHash("mqtt-jwt-fallback-key")
		}
		jwtTok := scene.FormatJWT(tok, s.brand.svcAccount, s.brand.domain, sess.depth, jwtKey)
		raw, _ := json.Marshal(fleetBootstrapRetainedPayload{
			Org:            s.brand.org,
			Region:         s.brand.region,
			Tier:           s.brand.tier,
			Username:       s.brand.svcAccount,
			Scope:          s.brand.svcScope,
			BootstrapToken: tok,
			JWTToken:       jwtTok,
			MQTTBroker:     fmt.Sprintf("mqtt.%s:%d", s.brand.domain, DefaultListenPort),
			GRPCEndpoint:   "grpc." + s.brand.domain + ":50051",
			APIExchange:    "https://" + s.brand.domain + "/api/v1/auth/exchange",
		})
		return raw
	}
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

func (s *Server) scanTextForTokens(sess *mqttSession, raw string) {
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

func (s *Server) verifyTokenCandidate(candidate string, sess *mqttSession) (valid, looksForged bool) {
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
		probe.RedeemedWorker = "mqtt-client/" + sess.clientTag(s.brand.worldPrefix)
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

func (s *Server) mintSessionToken(sess *mqttSession, slot string) string {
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
	// unset or Channel 35 is not registered in standalone mode.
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

func (s *Server) derivePlaceholderToken(sess *mqttSession, slot string) string {
	sum := s.deriveHash("mqtt-placeholder|" + sess.ip + "|" + sess.campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("mqtt-cid|" + ip)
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
		return "mqtt"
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
	case ' ', '\t', '\r', '\n', '"', '\'', '{', '}', '[', ']', ',', ';', ':', '=', '/', '\\', '@', 0:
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

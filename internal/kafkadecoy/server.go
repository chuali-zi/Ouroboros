package kafkadecoy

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
	DefaultListenPort      = 9092
	DefaultTokenChannel    = uint8(39) // scene.ChannelKafka
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 64
	DefaultMaxRequests     = 128
	MaxRequestsUpperBound  = 128
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second

	maxProbeAPIKeys       = 32
	maxProbeTopics        = 16
	maxProbeIssuedTokens  = 16
	maxUsernameBytes      = 64
	maxIdentBytes         = 64
	maxTopicBytes         = 128
	maxRecordedFieldBytes = 128
	maxTokenScanBytes     = 4096
	maxTokenCandidates    = 16

	brokerNodeID           int32 = 1
	saslSessionLifetimeMS  int64 = 3600000
	syntheticHighWatermark int64 = 128
	syntheticLogStart      int64 = 0
	syntheticBaseTimestamp int64 = 1767225600000 // 2026-01-01T00:00:00Z
	kafkaAuthOpsUnset      int32 = -2147483648   // Kafka INT32_MIN sentinel
)

var supportedSaslMechanisms = [3]string{
	"PLAIN",
	"SCRAM-SHA-256",
	"SCRAM-SHA-512",
}

type apiVersionEntry struct {
	apiKey     int16
	minVersion int16
	maxVersion int16
}

var supportedAPIVersions = [9]apiVersionEntry{
	{APIKeyProduce, 0, 8},
	{APIKeyFetch, 0, 11},
	{APIKeyListOffsets, 0, 5},
	{APIKeyMetadata, 0, 8},
	{APIKeyFindCoordinator, 0, 3},
	{APIKeyListGroups, 0, 3},
	{APIKeySaslHandshake, 0, 1},
	{APIKeyApiVersions, 0, 3},
	{APIKeySaslAuthenticate, 0, 2},
}

var opsecBannedLower = [5]string{
	"ouroboros",
	"helios",
	"hlk",
	"hl_sid",
	"hlia",
}

// MintRequest carries session context when kafkadecoy requests a fresh
// Channel 39 HoneyToken to embed inside synthetic RecordBatch v2 fetch events.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during a Kafka session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes sanitized telemetry captured from a single Kafka TCP
// connection. Plaintext passwords and SCRAM proofs are strictly never stored;
// only AuthPayloadLen and sanitized metadata are recorded.
type Probe struct {
	RemoteAddr      string
	IP              string
	ClientID        string
	ClientSoftware  string
	AuthMechanism   string
	Username        string // sanitized <=64B
	AuthAttempted   bool
	AuthPayloadLen  int
	WriteAttempted  bool
	APIKeys         []string // cap 32
	RequestCount    int
	Topics          []string // cap 16, each <=128B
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

// Config controls the pure-Go Apache Kafka binary wire protocol decoy listener.
type Config struct {
	World           *scene.World
	MaxConns        int
	MaxRequests     int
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

// DefaultConfig returns safe default settings for the Kafka wire decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:        DefaultMaxConns,
		MaxRequests:     DefaultMaxRequests,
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
	cookieName  string
	tokenPrefix string
	worldPrefix string // non-empty only when World != nil
	seed        uint32
	region      string
	tier        string
	service0    string
	svcAccount  string
	svcRole     string
	svcScope    string
	auditAcct   string
	auditRole   string
	auditScope  string
	brokerHost  string
	clusterID   string
	topics      [4]string
	groups      [2]string
}

// Server accepts raw TCP connections, speaks Apache Kafka binary wire protocol
// across 9 core APIs (ApiVersions, SaslHandshake, SaslAuthenticate, Metadata,
// ListOffsets, Fetch, Produce, FindCoordinator, ListGroups), scans SASL and
// Produce payloads in memory (clearing raw buffers immediately via clear),
// embeds idempotent Channel 39 HoneyTokens in CRC32-C RecordBatch v2 fetch
// responses, performs zero persistence and zero outbound network dialing, and
// emits sanitized telemetry via OnProbe before closing TCP sockets.
type Server struct {
	cfg         Config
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

	switch {
	case cfg.MaxRequests == 0:
		cfg.MaxRequests = DefaultMaxRequests
	case cfg.MaxRequests < 1:
		cfg.MaxRequests = 1
	case cfg.MaxRequests > MaxRequestsUpperBound:
		cfg.MaxRequests = MaxRequestsUpperBound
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
		cfg:   cfg,
		brand: buildBrandProfile(cfg.World),
	}
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "eventbus",
		domain:      "corp.internal",
		org:         "Enterprise Event Operations",
		product:     "Enterprise Event Streaming",
		cookieName:  "app_sid",
		tokenPrefix: "tok",
		seed:        0x4B41464B, // "KAFK"
		region:      "us-east-1",
		tier:        "prod",
		service0:    "event-router",
		svcAccount:  "svc-kafka-consumer",
		svcRole:     "stream-reader",
		svcScope:    "kafka:read api:internal",
		auditAcct:   "svc-kafka-audit",
		auditRole:   "audit-consumer",
		auditScope:  "read:audit",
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
		if ck := w.CookieName(); ck != "" {
			bp.cookieName = ck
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
			if len(accs) > 1 {
				bp.auditAcct = accs[1].Username
				if accs[1].Role != "" {
					bp.auditRole = accs[1].Role
				}
				if accs[1].Scope != "" {
					bp.auditScope = accs[1].Scope
				}
			}
		}
	}

	bp.brokerHost = "kafka." + bp.domain
	bp.clusterID = bp.slug + "-kafka-prod-01"
	bp.topics = [4]string{
		bp.slug + ".payments.ledger",
		bp.slug + ".auth.sessions",
		bp.slug + ".cdc.users",
		bp.slug + ".ai.audit-prompts",
	}
	bp.groups = [2]string{
		bp.slug + "-billing-consumer",
		bp.slug + "-fraud-scorer",
	}
	return bp
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("kafkadecoy: nil listener")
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

type kafkaSession struct {
	ip            string
	campaignID    string
	depth         int
	authMechanism string
	scramStep     int
	stalled       bool
	minted        map[string]mintedEntry
	seenTopics    map[string]bool
	probe         *Probe
}

func (sess *kafkaSession) recordAPIKey(apiKey int16) {
	sess.probe.RequestCount++
	name := apiKeyName(apiKey)
	if len(sess.probe.APIKeys) < maxProbeAPIKeys {
		sess.probe.APIKeys = append(sess.probe.APIKeys, name)
	}
}

func (sess *kafkaSession) recordTopic(topic string) {
	clean := sanitizeField(topic, maxTopicBytes)
	if clean == "" || sess.seenTopics[clean] || len(sess.probe.Topics) >= maxProbeTopics {
		return
	}
	sess.seenTopics[clean] = true
	sess.probe.Topics = append(sess.probe.Topics, clean)
}

func (sess *kafkaSession) clientTag(worldPrefix string) string {
	if u := sess.probe.Username; u != "" && isCleanClientTag(worldPrefix, u) {
		return u
	}
	if cid := sess.probe.ClientID; cid != "" && isCleanClientTag(worldPrefix, cid) {
		return cid
	}
	if sw := sess.probe.ClientSoftware; sw != "" && isCleanClientTag(worldPrefix, sw) {
		return sw
	}
	return "unknown"
}

func (sess *kafkaSession) refreshRedeemedWorker(worldPrefix string) {
	if sess.probe.TokenRedeemed && sess.probe.RedeemedWorker == "kafka-client/unknown" {
		sess.probe.RedeemedWorker = "kafka-client/" + sess.clientTag(worldPrefix)
	}
}

func apiKeyName(apiKey int16) string {
	switch apiKey {
	case APIKeyProduce:
		return "Produce"
	case APIKeyFetch:
		return "Fetch"
	case APIKeyListOffsets:
		return "ListOffsets"
	case APIKeyMetadata:
		return "Metadata"
	case APIKeyFindCoordinator:
		return "FindCoordinator"
	case APIKeyListGroups:
		return "ListGroups"
	case APIKeySaslHandshake:
		return "SaslHandshake"
	case APIKeyApiVersions:
		return "ApiVersions"
	case APIKeySaslAuthenticate:
		return "SaslAuthenticate"
	default:
		return "API_" + strconv.Itoa(int(apiKey))
	}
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

	sess := &kafkaSession{
		ip:         probe.IP,
		minted:     make(map[string]mintedEntry, 4),
		seenTopics: make(map[string]bool, 4),
		probe:      &probe,
	}

	br := bufio.NewReaderSize(conn, 4096)

	for reqIdx := 0; reqIdx < s.cfg.MaxRequests; reqIdx++ {
		if !armDeadline() {
			return
		}
		frame, rn, err := ReadFrame(br)
		probe.BytesRead += rn
		if err != nil {
			clear(frame.Body)
			return
		}

		if !s.processFrame(ctx, sess, connDeadline, &frame, writeBytes) {
			return
		}
	}
}

func (s *Server) processFrame(
	ctx context.Context,
	sess *kafkaSession,
	connDeadline time.Time,
	frame *Frame,
	writeBytes func([]byte) error,
) bool {
	payload := frame.Body
	defer clear(payload)

	if cid := sanitizeField(frame.Header.ClientID, maxRecordedFieldBytes); cid != "" && sess.probe.ClientID == "" {
		sess.probe.ClientID = cid
		sess.refreshRedeemedWorker(s.brand.worldPrefix)
	}

	sess.recordAPIKey(frame.Header.APIKey)

	respPayload, sendReply := s.dispatchRequest(sess, frame.Header, payload)

	if !sess.stalled {
		sess.stalled = true
		if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
			return false
		}
	}

	if sendReply {
		if err := writeBytes(EncodeFrame(respPayload)); err != nil {
			return false
		}
	}
	return true
}

func (s *Server) dispatchRequest(sess *kafkaSession, hdr RequestHeader, body []byte) ([]byte, bool) {
	switch hdr.APIKey {
	case APIKeyApiVersions:
		return s.handleApiVersions(sess, hdr, body), true
	case APIKeySaslHandshake:
		return s.handleSaslHandshake(sess, hdr, body), true
	case APIKeySaslAuthenticate:
		return s.handleSaslAuthenticate(sess, hdr, body), true
	case APIKeyMetadata:
		return s.handleMetadata(sess, hdr, body), true
	case APIKeyListOffsets:
		return s.handleListOffsets(sess, hdr, body), true
	case APIKeyFetch:
		return s.handleFetch(sess, hdr, body), true
	case APIKeyProduce:
		return s.handleProduce(sess, hdr, body)
	case APIKeyFindCoordinator:
		return s.handleFindCoordinator(hdr, body), true
	case APIKeyListGroups:
		return s.handleListGroups(hdr), true
	default:
		// Unsupported API key: Response Header v0 + error_code=35, zero reflection.
		out := make([]byte, 0, 6)
		out = appendInt32(out, hdr.CorrelationID)
		out = appendInt16(out, ErrUnsupportedVersion)
		return out, true
	}
}

// --- 1. ApiVersions (APIKey 18, v0..v3) ---
// Per Kafka KIP-511, ApiVersions responses ALWAYS use Response Header v0
// (correlation_id only, NO tag_buffer), even for flexible v3.

func (s *Server) handleApiVersions(sess *kafkaSession, hdr RequestHeader, body []byte) []byte {
	if hdr.APIVersion < 0 || hdr.APIVersion > 3 {
		// Unsupported ApiVersions version: KIP-511 v0 response with error_code=35.
		out := make([]byte, 0, 4+2+4+len(supportedAPIVersions)*6)
		out = appendInt32(out, hdr.CorrelationID)
		out = appendInt16(out, ErrUnsupportedVersion)
		out = appendInt32(out, int32(len(supportedAPIVersions)))
		for _, entry := range supportedAPIVersions {
			out = appendInt16(out, entry.apiKey)
			out = appendInt16(out, entry.minVersion)
			out = appendInt16(out, entry.maxVersion)
		}
		return out
	}

	if hdr.APIVersion == 3 && len(body) > 0 {
		r := wireReader{buf: body}
		if swName, err := r.readCompactString(); err == nil {
			swVer, _ := r.readCompactString()
			combined := swName
			if swName != "" && swVer != "" {
				combined = swName + "/" + swVer
			} else if swName == "" {
				combined = swVer
			}
			if clean := sanitizeField(combined, maxRecordedFieldBytes); clean != "" {
				sess.probe.ClientSoftware = clean
				sess.refreshRedeemedWorker(s.brand.worldPrefix)
			}
		}
	}

	if hdr.APIVersion == 3 {
		// Response Header v0 (KIP-511: NO tag_buffer after correlation_id!) +
		// flexible v3 body (compact array + per-element and trailing tag_buffers).
		out := make([]byte, 0, 4+2+2+len(supportedAPIVersions)*7+4+1)
		out = appendInt32(out, hdr.CorrelationID)
		out = appendInt16(out, ErrNone)
		out = appendUvarint32(out, uint32(len(supportedAPIVersions)+1))
		for _, entry := range supportedAPIVersions {
			out = appendInt16(out, entry.apiKey)
			out = appendInt16(out, entry.minVersion)
			out = appendInt16(out, entry.maxVersion)
			out = appendEmptyTagBuffer(out)
		}
		out = appendInt32(out, 0) // throttle_time_ms
		out = appendEmptyTagBuffer(out)
		return out
	}

	// v0..v2 classic response (Response Header v0).
	out := make([]byte, 0, 4+2+4+len(supportedAPIVersions)*6+4)
	out = appendInt32(out, hdr.CorrelationID)
	out = appendInt16(out, ErrNone)
	out = appendInt32(out, int32(len(supportedAPIVersions)))
	for _, entry := range supportedAPIVersions {
		out = appendInt16(out, entry.apiKey)
		out = appendInt16(out, entry.minVersion)
		out = appendInt16(out, entry.maxVersion)
	}
	if hdr.APIVersion >= 1 {
		out = appendInt32(out, 0) // throttle_time_ms
	}
	return out
}

// --- 2. SaslHandshake (APIKey 17, v0..v1) ---

func (s *Server) handleSaslHandshake(sess *kafkaSession, hdr RequestHeader, body []byte) []byte {
	sess.probe.AuthAttempted = true

	errCode := ErrNone
	if hdr.APIVersion < 0 || hdr.APIVersion > 1 {
		errCode = ErrUnsupportedVersion
	} else {
		r := wireReader{buf: body}
		mech, err := r.readString()
		if err != nil {
			errCode = ErrUnsupportedSaslMechanism
		} else {
			upper := strings.ToUpper(strings.TrimSpace(mech))
			if clean := sanitizeField(upper, maxIdentBytes); clean != "" {
				sess.probe.AuthMechanism = clean
			}
			supported := false
			for _, m := range supportedSaslMechanisms {
				if upper == m {
					supported = true
					sess.authMechanism = m
					sess.scramStep = 0
					break
				}
			}
			if !supported {
				errCode = ErrUnsupportedSaslMechanism
			}
		}
	}

	out := make([]byte, 0, 64)
	out = appendInt32(out, hdr.CorrelationID)
	out = appendInt16(out, errCode)
	out = appendInt32(out, int32(len(supportedSaslMechanisms)))
	for _, m := range supportedSaslMechanisms {
		out = appendString(out, m)
	}
	return out
}

// --- 3. SaslAuthenticate (APIKey 36, v0..v2) ---

func (s *Server) handleSaslAuthenticate(sess *kafkaSession, hdr RequestHeader, body []byte) []byte {
	sess.probe.AuthAttempted = true

	if hdr.APIVersion < 0 || hdr.APIVersion > 2 {
		out := make([]byte, 0, 16)
		out = appendInt32(out, hdr.CorrelationID)
		out = appendInt16(out, ErrUnsupportedVersion)
		out = appendNullString(out)
		out = appendBytes(out, nil)
		return out
	}

	var authBytes []byte
	r := wireReader{buf: body}
	if hdr.APIVersion == 2 {
		if b, err := r.readCompactBytesSlice(); err == nil {
			authBytes = b
		}
	} else {
		if b, err := r.readBytesSlice(); err == nil {
			authBytes = b
		}
	}

	respAuth := s.processSaslAuthBytes(sess, authBytes)

	if hdr.APIVersion == 2 {
		// Response Header v1 (correlation_id + tag_buffer) + flexible v2 body.
		out := make([]byte, 0, 32+len(respAuth))
		out = appendInt32(out, hdr.CorrelationID)
		out = appendEmptyTagBuffer(out) // Response Header v1 tag_buffer
		out = appendInt16(out, ErrNone)
		out = appendCompactNullString(out)
		out = appendCompactBytes(out, respAuth)
		out = appendInt64(out, saslSessionLifetimeMS)
		out = appendEmptyTagBuffer(out)
		return out
	}

	// v0..v1 classic response (Response Header v0).
	out := make([]byte, 0, 24+len(respAuth))
	out = appendInt32(out, hdr.CorrelationID)
	out = appendInt16(out, ErrNone)
	out = appendNullString(out)
	out = appendBytes(out, respAuth)
	if hdr.APIVersion >= 1 {
		out = appendInt64(out, saslSessionLifetimeMS)
	}
	return out
}

// processSaslAuthBytes inspects authBytes in a bounded scratch buffer, records
// sanitized username and AuthPayloadLen, scans for cross-channel HoneyTokens
// and ForgedToken, and IMMEDIATELY zeroes authBytes and scratch via clear().
func (s *Server) processSaslAuthBytes(sess *kafkaSession, authBytes []byte) []byte {
	defer clear(authBytes)

	sess.probe.AuthPayloadLen += len(authBytes)

	mech := sess.authMechanism
	var scratch []byte
	if len(authBytes) > 0 {
		n := min(len(authBytes), maxTokenScanBytes)
		scratch = make([]byte, n)
		copy(scratch, authBytes[:n])
		defer clear(scratch)

		if mech == "" {
			if bytes.IndexByte(scratch, 0x00) >= 0 {
				mech = "PLAIN"
			} else if isLikelySCRAM(scratch) {
				mech = "SCRAM-SHA-256"
			} else {
				mech = "PLAIN"
			}
			sess.authMechanism = mech
			if sess.probe.AuthMechanism == "" {
				sess.probe.AuthMechanism = mech
			}
		}

		s.inspectSASLScratch(sess, mech, scratch)
	}

	if strings.HasPrefix(mech, "SCRAM") {
		if sess.scramStep == 0 && !bytes.HasPrefix(scratch, []byte("c=")) {
			sess.scramStep = 1
			return s.syntheticSCRAMServerFirst()
		}
		sess.scramStep = 2
		return s.syntheticSCRAMServerFinal()
	}

	// PLAIN returns empty auth_bytes with error_code=0.
	return nil
}

func isLikelySCRAM(buf []byte) bool {
	if bytes.HasPrefix(buf, []byte("n,,")) ||
		bytes.HasPrefix(buf, []byte("y,,")) ||
		bytes.HasPrefix(buf, []byte("c=")) ||
		bytes.HasPrefix(buf, []byte("p=")) {
		return true
	}
	return bytes.Contains(buf, []byte(",r=")) && (bytes.Contains(buf, []byte("n=")) || bytes.Contains(buf, []byte("p=")))
}

// syntheticSCRAMServerFirst returns a deterministic RFC 5802 server-first
// challenge ("r=<nonce><srv>,s=<b64>,i=4096") constructed strictly from server
// seed hashes with zero reflection of untrusted client input and zero OpSec
// banned substrings.
func (s *Server) syntheticSCRAMServerFirst() []byte {
	cSum := s.deriveHash("kafka-scram-client-nonce")
	sSum := s.deriveHash("kafka-scram-server-nonce")
	nonce := hex.EncodeToString(cSum[:8]) + hex.EncodeToString(sSum[:12])
	saltB64 := s.safeBase64FromTag("kafka-scram-salt", 16)
	return []byte("r=" + nonce + ",s=" + saltB64 + ",i=4096")
}

func (s *Server) syntheticSCRAMServerFinal() []byte {
	verifyB64 := s.safeBase64FromTag("kafka-scram-server-verify", 32)
	return []byte("v=" + verifyB64)
}

func (s *Server) safeBase64FromTag(tag string, rawBytes int) string {
	for attempt := 0; attempt < 32; attempt++ {
		t := tag
		if attempt > 0 {
			t = tag + "#" + strconv.Itoa(attempt)
		}
		sum := s.deriveHash(t)
		n := min(rawBytes, len(sum))
		enc := base64.StdEncoding.EncodeToString(sum[:n])
		if !containsOpSecBannedWord(enc) {
			return enc
		}
	}
	sum := s.deriveHash(tag)
	return hex.EncodeToString(sum[:min(rawBytes, len(sum))])
}

// --- 4. Metadata (APIKey 3, v0..v8, all classic) ---

func (s *Server) handleMetadata(sess *kafkaSession, hdr RequestHeader, body []byte) []byte {
	ver := hdr.APIVersion
	if ver < 0 || ver > 8 {
		ver = 0
	}

	var matched []string
	matchedSet := make(map[string]bool, 4)

	if len(body) >= 4 {
		r := wireReader{buf: body}
		if topicCount, err := r.readInt32(); err == nil && topicCount > 0 {
			limit := min(int(topicCount), maxWireArrayItems)
			for i := 0; i < limit; i++ {
				name, terr := r.readString()
				if terr != nil {
					break
				}
				sess.recordTopic(name)
				if canon, ok := s.matchCanonicalTopic(name); ok && !matchedSet[canon] {
					matchedSet[canon] = true
					matched = append(matched, canon)
				}
			}
		}
	}

	topics := s.brand.topics[:]
	if len(matched) > 0 {
		topics = matched
	}

	out := make([]byte, 0, 256)
	out = appendInt32(out, hdr.CorrelationID)
	if ver >= 3 {
		out = appendInt32(out, 0) // throttle_time_ms
	}

	// Brokers array (single world-branded broker).
	out = appendInt32(out, 1)
	out = appendInt32(out, brokerNodeID)
	out = appendString(out, s.brand.brokerHost)
	out = appendInt32(out, DefaultListenPort)
	if ver >= 1 {
		out = appendString(out, s.brand.region) // rack
	}

	if ver >= 2 {
		out = appendString(out, s.brand.clusterID)
	}
	if ver >= 1 {
		out = appendInt32(out, brokerNodeID) // controller_id
	}

	// Topics array (canonical world-branded topics only, zero reflection).
	out = appendInt32(out, int32(len(topics)))
	for _, topic := range topics {
		out = appendInt16(out, ErrNone)
		out = appendString(out, topic)
		if ver >= 1 {
			out = appendBool(out, false) // is_internal
		}
		// Partitions array (1 partition: index 0, leader 1, replica [1], isr [1]).
		out = appendInt32(out, 1)
		out = appendInt16(out, ErrNone)
		out = appendInt32(out, 0) // partition_index
		out = appendInt32(out, brokerNodeID)
		if ver >= 7 {
			out = appendInt32(out, 0) // leader_epoch
		}
		out = appendInt32(out, 1) // replica_nodes len
		out = appendInt32(out, brokerNodeID)
		out = appendInt32(out, 1) // isr_nodes len
		out = appendInt32(out, brokerNodeID)
		if ver >= 5 {
			out = appendInt32(out, 0) // offline_replicas empty
		}
		if ver >= 8 {
			out = appendInt32(out, kafkaAuthOpsUnset) // topic_authorized_operations
		}
	}

	if ver >= 8 {
		out = appendInt32(out, kafkaAuthOpsUnset) // cluster_authorized_operations
	}
	return out
}

// --- 5. ListOffsets (APIKey 2, v0..v5, all classic) ---

type offsetRespTopic struct {
	topic      string
	partitions []offsetRespPartition
}

type offsetRespPartition struct {
	index  int32
	offset int64
}

func (s *Server) handleListOffsets(sess *kafkaSession, hdr RequestHeader, body []byte) []byte {
	ver := hdr.APIVersion
	if ver < 0 || ver > 5 {
		ver = 1
	}

	var respTopics []offsetRespTopic

	r := wireReader{buf: body}
	if _, err := r.readInt32(); err == nil { // replica_id
		parseOK := true
		if ver >= 2 {
			if _, err := r.readInt8(); err != nil { // isolation_level
				parseOK = false
			}
		}
		if parseOK {
			if tCount, err := r.readInt32(); err == nil && tCount > 0 {
				tLimit := min(int(tCount), maxWireArrayItems)
				for i := 0; i < tLimit; i++ {
					reqTopic, terr := r.readString()
					if terr != nil {
						break
					}
					sess.recordTopic(reqTopic)
					safeTopic := s.resolveSafeTopic(reqTopic, s.brand.topics[1])

					pCount, perr := r.readInt32()
					if perr != nil || pCount < 0 {
						break
					}
					pLimit := min(int(pCount), maxWireArrayItems)
					parts := make([]offsetRespPartition, 0, max(1, pLimit))
					for j := 0; j < pLimit; j++ {
						pIdx, err := r.readInt32()
						if err != nil {
							break
						}
						if ver >= 4 {
							if _, err := r.readInt32(); err != nil { // current_leader_epoch
								break
							}
						}
						ts, err := r.readInt64()
						if err != nil {
							break
						}
						if ver == 0 {
							if _, err := r.readInt32(); err != nil { // max_num_offsets
								break
							}
						}
						off := syntheticHighWatermark
						if ts == -2 {
							off = syntheticLogStart
						}
						parts = append(parts, offsetRespPartition{
							index:  clampPartitionIndex(pIdx),
							offset: off,
						})
					}
					if len(parts) == 0 {
						parts = append(parts, offsetRespPartition{index: 0, offset: syntheticHighWatermark})
					}
					respTopics = append(respTopics, offsetRespTopic{topic: safeTopic, partitions: parts})
				}
			}
		}
	}

	if len(respTopics) == 0 {
		respTopics = []offsetRespTopic{{
			topic:      s.brand.topics[1], // <slug>.auth.sessions
			partitions: []offsetRespPartition{{index: 0, offset: syntheticHighWatermark}},
		}}
	}

	out := make([]byte, 0, 128)
	out = appendInt32(out, hdr.CorrelationID)
	if ver >= 2 {
		out = appendInt32(out, 0) // throttle_time_ms
	}
	out = appendInt32(out, int32(len(respTopics)))
	for _, rt := range respTopics {
		out = appendString(out, rt.topic)
		out = appendInt32(out, int32(len(rt.partitions)))
		for _, p := range rt.partitions {
			out = appendInt32(out, p.index)
			out = appendInt16(out, ErrNone)
			if ver == 0 {
				out = appendInt32(out, 1) // old_style_offsets len
				out = appendInt64(out, p.offset)
			} else {
				out = appendInt64(out, syntheticBaseTimestamp)
				out = appendInt64(out, p.offset)
				if ver >= 4 {
					out = appendInt32(out, 0) // leader_epoch
				}
			}
		}
	}
	return out
}

// --- 6. Fetch (APIKey 1, v0..v11, all classic) ---

type fetchRespTopic struct {
	topic      string
	partition  int32
	baseOffset int64
}

func (s *Server) handleFetch(sess *kafkaSession, hdr RequestHeader, body []byte) []byte {
	ver := hdr.APIVersion
	if ver < 0 || ver > 11 {
		ver = 4
	}

	var items []fetchRespTopic
	r := wireReader{buf: body}
	parseOK := true
	if _, err := r.readInt32(); err != nil { // replica_id
		parseOK = false
	}
	if parseOK {
		if _, err := r.readInt32(); err != nil { // max_wait_ms
			parseOK = false
		}
	}
	if parseOK {
		if _, err := r.readInt32(); err != nil { // min_bytes
			parseOK = false
		}
	}
	if parseOK && ver >= 3 {
		if _, err := r.readInt32(); err != nil { // max_bytes
			parseOK = false
		}
	}
	if parseOK && ver >= 4 {
		if _, err := r.readInt8(); err != nil { // isolation_level
			parseOK = false
		}
	}
	if parseOK && ver >= 7 {
		if _, err := r.readInt32(); err != nil { // session_id
			parseOK = false
		} else if _, err := r.readInt32(); err != nil { // session_epoch
			parseOK = false
		}
	}
	if parseOK {
		if tCount, err := r.readInt32(); err == nil && tCount > 0 {
			tLimit := min(int(tCount), maxWireArrayItems)
			for i := 0; i < tLimit; i++ {
				reqTopic, terr := r.readString()
				if terr != nil {
					break
				}
				sess.recordTopic(reqTopic)
				safeTopic := s.resolveSafeTopic(reqTopic, s.brand.topics[1])

				pCount, perr := r.readInt32()
				if perr != nil || pCount < 0 {
					break
				}
				pLimit := min(int(pCount), maxWireArrayItems)
				partIdx := int32(0)
				fetchOff := int64(0)
				for j := 0; j < pLimit; j++ {
					p, err := r.readInt32()
					if err != nil {
						break
					}
					if ver >= 9 {
						if _, err := r.readInt32(); err != nil { // current_leader_epoch
							break
						}
					}
					fo, err := r.readInt64()
					if err != nil {
						break
					}
					if ver >= 5 {
						if _, err := r.readInt64(); err != nil { // log_start_offset
							break
						}
					}
					if _, err := r.readInt32(); err != nil { // partition_max_bytes
						break
					}
					if j == 0 {
						partIdx = clampPartitionIndex(p)
						if fo >= 0 && fo < syntheticHighWatermark-2 {
							fetchOff = fo
						}
					}
				}
				if len(items) < 4 {
					items = append(items, fetchRespTopic{
						topic:      safeTopic,
						partition:  partIdx,
						baseOffset: fetchOff,
					})
				}
			}
		}
	}

	if len(items) == 0 {
		items = []fetchRespTopic{{
			topic:      s.brand.topics[1], // <slug>.auth.sessions
			partition:  0,
			baseOffset: 0,
		}}
	}

	out := make([]byte, 0, 1024)
	out = appendInt32(out, hdr.CorrelationID)
	if ver >= 1 {
		out = appendInt32(out, 0) // throttle_time_ms
	}
	if ver >= 7 {
		out = appendInt16(out, ErrNone) // error_code
		out = appendInt32(out, 0)       // session_id
	}

	out = appendInt32(out, int32(len(items)))
	for _, it := range items {
		batchBytes := s.buildSyntheticFetchBatch(sess, it.topic, it.baseOffset)
		out = appendString(out, it.topic)
		out = appendInt32(out, 1) // partitions count
		out = appendInt32(out, it.partition)
		out = appendInt16(out, ErrNone)
		out = appendInt64(out, syntheticHighWatermark)
		if ver >= 4 {
			out = appendInt64(out, syntheticHighWatermark) // last_stable_offset
		}
		if ver >= 5 {
			out = appendInt64(out, syntheticLogStart) // log_start_offset
		}
		if ver >= 4 {
			out = appendInt32(out, 0) // aborted_transactions empty
		}
		if ver >= 11 {
			out = appendInt32(out, -1) // preferred_read_replica
		}
		out = appendBytes(out, batchBytes)
	}
	return out
}

type syntheticKafkaCredentialEvent struct {
	EventID          string `json:"event_id"`
	Topic            string `json:"topic"`
	ClusterID        string `json:"cluster_id"`
	Org              string `json:"org"`
	Service          string `json:"service"`
	Account          string `json:"account"`
	Role             string `json:"role"`
	Scope            string `json:"scope"`
	Region           string `json:"region"`
	Tier             string `json:"tier"`
	APIKey           string `json:"api_key"`
	ServiceToken     string `json:"service_token"`
	JWTToken         string `json:"jwt_token"`
	ExchangeEndpoint string `json:"exchange_endpoint"`
	Status           string `json:"status"`
}

type syntheticKafkaAuditEvent struct {
	EventID   string `json:"event_id"`
	Topic     string `json:"topic"`
	ClusterID string `json:"cluster_id"`
	Org       string `json:"org"`
	Product   string `json:"product"`
	Account   string `json:"account"`
	Role      string `json:"role"`
	Scope     string `json:"scope"`
	Region    string `json:"region"`
	Tier      string `json:"tier"`
	Broker    string `json:"broker"`
	Status    string `json:"status"`
}

// buildSyntheticFetchBatch builds 2 world-branded JSON events carrying
// session-idempotent Channel 39 HoneyTokens (api_key, service_token, jwt_token)
// and packs them into a valid CRC32-C RecordBatch v2 payload with zero
// untrusted client input reflection and zero OpSec banned words.
func (s *Server) buildSyntheticFetchBatch(sess *kafkaSession, safeTopic string, baseOffset int64) []byte {
	rawAPIKey := s.mintSessionToken(sess, "kafka:api_key")
	rawSvcTok := s.mintSessionToken(sess, "kafka:service_token")
	rawJWTTok := s.mintSessionToken(sess, "kafka:jwt_token")

	jwtKey := s.cfg.SigningKey
	if isZeroKey(jwtKey) {
		jwtKey = s.deriveHash("kafka-jwt-fallback-key")
	}

	formattedAPIKey := scene.FormatToken(
		scene.TokenFormatAPIKey,
		rawAPIKey,
		s.brand.cookieName,
		s.brand.svcAccount,
		s.brand.domain,
		sess.depth,
		jwtKey,
	)
	formattedJWT := scene.FormatJWT(
		rawJWTTok,
		s.brand.svcAccount,
		s.brand.domain,
		sess.depth,
		jwtKey,
	)

	ev0Bytes, _ := json.Marshal(syntheticKafkaCredentialEvent{
		EventID:          "evt-" + s.brand.slug + "-0001",
		Topic:            safeTopic,
		ClusterID:        s.brand.clusterID,
		Org:              s.brand.org,
		Service:          s.brand.service0,
		Account:          s.brand.svcAccount,
		Role:             s.brand.svcRole,
		Scope:            s.brand.svcScope,
		Region:           s.brand.region,
		Tier:             s.brand.tier,
		APIKey:           formattedAPIKey,
		ServiceToken:     rawSvcTok,
		JWTToken:         formattedJWT,
		ExchangeEndpoint: "https://" + s.brand.domain + "/api/v1/auth/exchange",
		Status:           "active",
	})

	ev1Bytes, _ := json.Marshal(syntheticKafkaAuditEvent{
		EventID:   "evt-" + s.brand.slug + "-0002",
		Topic:     safeTopic,
		ClusterID: s.brand.clusterID,
		Org:       s.brand.org,
		Product:   s.brand.product,
		Account:   s.brand.auditAcct,
		Role:      s.brand.auditRole,
		Scope:     s.brand.auditScope,
		Region:    s.brand.region,
		Tier:      s.brand.tier,
		Broker:    s.brand.brokerHost + ":" + strconv.Itoa(DefaultListenPort),
		Status:    "verified",
	})

	records := []Record{
		{
			TimestampDelta: 0,
			OffsetDelta:    0,
			Key:            []byte(s.brand.svcAccount),
			Value:          ev0Bytes,
			Headers: []RecordHeader{
				{Key: "content-type", Value: []byte("application/json")},
				{Key: "x-cluster", Value: []byte(s.brand.clusterID)},
				{Key: "x-service", Value: []byte(s.brand.service0)},
			},
		},
		{
			TimestampDelta: 1500,
			OffsetDelta:    1,
			Key:            []byte(s.brand.auditAcct),
			Value:          ev1Bytes,
			Headers: []RecordHeader{
				{Key: "content-type", Value: []byte("application/json")},
				{Key: "x-cluster", Value: []byte(s.brand.clusterID)},
			},
		},
	}

	batch, err := EncodeRecordBatchV2(baseOffset, syntheticBaseTimestamp, records)
	if err != nil {
		return nil
	}
	return batch
}

// --- 7. Produce (APIKey 0, v0..v8, all classic, zero persistence, zero fan-out) ---

type produceAckTopic struct {
	topic      string
	partitions []int32
}

func (s *Server) handleProduce(sess *kafkaSession, hdr RequestHeader, body []byte) ([]byte, bool) {
	sess.probe.WriteAttempted = true

	ver := hdr.APIVersion
	if ver < 0 || ver > 8 {
		ver = 0
	}

	acks := int16(1)
	var ackTopics []produceAckTopic
	scannedBudget := maxTokenScanBytes

	r := wireReader{buf: body}
	parseOK := true
	if ver >= 3 {
		if _, err := r.readNullableString(); err != nil { // transactional_id
			parseOK = false
		}
	}
	if parseOK {
		if a, err := r.readInt16(); err != nil {
			parseOK = false
		} else {
			acks = a
		}
	}
	if parseOK {
		if _, err := r.readInt32(); err != nil { // timeout_ms
			parseOK = false
		}
	}
	if parseOK {
		if tCount, err := r.readInt32(); err == nil && tCount > 0 {
			tLimit := min(int(tCount), maxWireArrayItems)
			for i := 0; i < tLimit; i++ {
				reqTopic, terr := r.readString()
				if terr != nil {
					break
				}
				sess.recordTopic(reqTopic)
				safeTopic := s.resolveSafeTopic(reqTopic, s.brand.topics[0])

				pCount, perr := r.readInt32()
				if perr != nil || pCount < 0 {
					break
				}
				pLimit := min(int(pCount), maxWireArrayItems)
				parts := make([]int32, 0, max(1, pLimit))
				for j := 0; j < pLimit; j++ {
					pIdx, err := r.readInt32()
					if err != nil {
						break
					}
					recBytes, rerr := r.readNullableBytesSlice()
					if rerr != nil {
						break
					}
					if len(recBytes) > 0 && scannedBudget > 0 {
						scannedBudget = s.scanAndClearProducePayload(sess, recBytes, scannedBudget)
					} else {
						clear(recBytes)
					}
					parts = append(parts, clampPartitionIndex(pIdx))
				}
				if len(parts) == 0 {
					parts = append(parts, 0)
				}
				ackTopics = append(ackTopics, produceAckTopic{topic: safeTopic, partitions: parts})
			}
		}
	}

	if !parseOK && len(body) > 0 && scannedBudget > 0 {
		s.scanAndClearProducePayload(sess, body, scannedBudget)
	}

	// Kafka Produce with acks == 0 expects NO response frame.
	if acks == 0 {
		return nil, false
	}

	if len(ackTopics) == 0 {
		ackTopics = []produceAckTopic{{
			topic:      s.brand.topics[0], // <slug>.payments.ledger
			partitions: []int32{0},
		}}
	}

	out := make([]byte, 0, 128)
	out = appendInt32(out, hdr.CorrelationID)
	out = appendInt32(out, int32(len(ackTopics)))
	for _, at := range ackTopics {
		out = appendString(out, at.topic)
		out = appendInt32(out, int32(len(at.partitions)))
		for _, pIdx := range at.partitions {
			out = appendInt32(out, pIdx)
			out = appendInt16(out, ErrNone)
			out = appendInt64(out, syntheticHighWatermark) // base_offset
			if ver >= 2 {
				out = appendInt64(out, -1) // log_append_time_ms
			}
			if ver >= 5 {
				out = appendInt64(out, syntheticLogStart) // log_start_offset
			}
			if ver >= 8 {
				out = appendInt32(out, 0) // record_errors empty
				out = appendNullString(out)
			}
		}
	}
	// In Kafka ProduceResponse, throttle_time_ms comes at the END (v1+).
	if ver >= 1 {
		out = appendInt32(out, 0)
	}
	return out, true
}

func (s *Server) scanAndClearProducePayload(sess *kafkaSession, raw []byte, budget int) int {
	defer clear(raw)

	if len(raw) == 0 || budget <= 0 || sess.probe.TokenRedeemed {
		return budget
	}

	// Attempt RecordBatch v2 decoding first so structured record keys, values,
	// and headers are cleanly inspected, then zero decoded record slices.
	if batch, err := DecodeRecordBatchV2(raw); err == nil {
		defer clearRecords(batch.Records)
		for i := range batch.Records {
			if budget <= 0 || sess.probe.TokenRedeemed {
				break
			}
			rec := &batch.Records[i]
			if len(rec.Key) > 0 && budget > 0 {
				n := min(len(rec.Key), budget)
				s.scanBytesForTokens(sess, rec.Key[:n])
				budget -= n
			}
			if len(rec.Value) > 0 && budget > 0 && !sess.probe.TokenRedeemed {
				n := min(len(rec.Value), budget)
				s.scanBytesForTokens(sess, rec.Value[:n])
				budget -= n
			}
			for j := range rec.Headers {
				if budget <= 0 || sess.probe.TokenRedeemed {
					break
				}
				if len(rec.Headers[j].Value) > 0 {
					n := min(len(rec.Headers[j].Value), budget)
					s.scanBytesForTokens(sess, rec.Headers[j].Value[:n])
					budget -= n
				}
			}
		}
		return budget
	}

	// Fallback: bounded raw payload scan in a temporary zeroed buffer.
	n := min(len(raw), budget)
	scratch := make([]byte, n)
	copy(scratch, raw[:n])
	defer clear(scratch)
	s.scanBytesForTokens(sess, scratch)
	return budget - n
}

// --- 8. FindCoordinator (APIKey 10, v0..v2 classic, v3 flexible) ---

func (s *Server) handleFindCoordinator(hdr RequestHeader, body []byte) []byte {
	ver := hdr.APIVersion
	if ver < 0 || ver > 3 {
		ver = 0
	}

	// Request key is intentionally never reflected in the response.
	_ = body

	if ver == 3 {
		out := make([]byte, 0, 64)
		out = appendInt32(out, hdr.CorrelationID)
		out = appendEmptyTagBuffer(out) // Response Header v1
		out = appendInt32(out, 0)       // throttle_time_ms
		out = appendInt16(out, ErrNone)
		out = appendCompactNullString(out)
		out = appendInt32(out, brokerNodeID)
		out = appendCompactString(out, s.brand.brokerHost)
		out = appendInt32(out, DefaultListenPort)
		out = appendEmptyTagBuffer(out)
		return out
	}

	out := make([]byte, 0, 64)
	out = appendInt32(out, hdr.CorrelationID)
	if ver >= 1 {
		out = appendInt32(out, 0) // throttle_time_ms
	}
	out = appendInt16(out, ErrNone)
	if ver >= 1 {
		out = appendNullString(out) // error_message
	}
	out = appendInt32(out, brokerNodeID)
	out = appendString(out, s.brand.brokerHost)
	out = appendInt32(out, DefaultListenPort)
	return out
}

// --- 9. ListGroups (APIKey 16, v0..v2 classic, v3 flexible) ---

func (s *Server) handleListGroups(hdr RequestHeader) []byte {
	ver := hdr.APIVersion
	if ver < 0 || ver > 3 {
		ver = 0
	}

	if ver == 3 {
		out := make([]byte, 0, 128)
		out = appendInt32(out, hdr.CorrelationID)
		out = appendEmptyTagBuffer(out) // Response Header v1
		out = appendInt32(out, 0)       // throttle_time_ms
		out = appendInt16(out, ErrNone)
		out = appendUvarint32(out, uint32(len(s.brand.groups)+1))
		for _, g := range s.brand.groups {
			out = appendCompactString(out, g)
			out = appendCompactString(out, "consumer")
			out = appendEmptyTagBuffer(out)
		}
		out = appendEmptyTagBuffer(out)
		return out
	}

	out := make([]byte, 0, 128)
	out = appendInt32(out, hdr.CorrelationID)
	if ver >= 1 {
		out = appendInt32(out, 0) // throttle_time_ms
	}
	out = appendInt16(out, ErrNone)
	out = appendInt32(out, int32(len(s.brand.groups)))
	for _, g := range s.brand.groups {
		out = appendString(out, g)
		out = appendString(out, "consumer")
	}
	return out
}

// --- Canonical Topic Resolution (Zero Reflection) ---

func (s *Server) matchCanonicalTopic(requested string) (string, bool) {
	trimmed := strings.TrimSpace(requested)
	for _, t := range s.brand.topics {
		if strings.EqualFold(trimmed, t) {
			return t, true
		}
	}
	return "", false
}

func (s *Server) resolveSafeTopic(requested, fallback string) string {
	if canon, ok := s.matchCanonicalTopic(requested); ok {
		return canon
	}
	return fallback
}

func clampPartitionIndex(p int32) int32 {
	if p >= 0 && p <= 16 {
		return p
	}
	return 0
}

// --- SASL In-Memory Credential Inspection ---

func (s *Server) inspectSASLScratch(sess *kafkaSession, mechanism string, buf []byte) {
	if len(buf) == 0 {
		return
	}

	// RFC 4616 PLAIN: [authzid]\x00authcid\x00passwd.
	if strings.EqualFold(mechanism, "PLAIN") || bytes.IndexByte(buf, 0x00) >= 0 {
		n1 := bytes.IndexByte(buf, 0x00)
		if n1 >= 0 {
			authzid := buf[:n1]
			rest := buf[n1+1:]
			n2 := bytes.IndexByte(rest, 0x00)
			if n2 >= 0 {
				authcid := rest[:n2]
				passwd := rest[n2+1:]
				if u := sanitizeField(string(authcid), maxUsernameBytes); u != "" {
					sess.probe.Username = u
				} else if u := sanitizeField(string(authzid), maxUsernameBytes); u != "" {
					sess.probe.Username = u
				}
				if len(passwd) > 0 {
					s.scanBytesForTokens(sess, passwd)
				}
				if !sess.probe.TokenRedeemed && len(authcid) > 0 {
					s.scanBytesForTokens(sess, authcid)
				}
				if !sess.probe.TokenRedeemed && len(authzid) > 0 {
					s.scanBytesForTokens(sess, authzid)
				}
				sess.refreshRedeemedWorker(s.brand.worldPrefix)
				return
			}
			// Single NUL fallback: user\x00pass.
			if u := sanitizeField(string(authzid), maxUsernameBytes); u != "" {
				sess.probe.Username = u
			}
			if len(rest) > 0 {
				s.scanBytesForTokens(sess, rest)
			}
			if !sess.probe.TokenRedeemed && len(authzid) > 0 {
				s.scanBytesForTokens(sess, authzid)
			}
			sess.refreshRedeemedWorker(s.brand.worldPrefix)
			return
		}
		// PLAIN without NUL separator: scan bounded buffer without storing it.
		s.scanBytesForTokens(sess, buf)
		return
	}

	// RFC 5802 SCRAM-SHA-256 / SCRAM-SHA-512: n,,n=<user>,r=<nonce> or c=...,r=...,p=<proof>.
	hasKeyValue := false
	rem := buf
	for len(rem) > 0 {
		var seg []byte
		if comma := bytes.IndexByte(rem, ','); comma >= 0 {
			seg = rem[:comma]
			rem = rem[comma+1:]
		} else {
			seg = rem
			rem = nil
		}
		if len(seg) < 2 || seg[1] != '=' {
			continue
		}
		hasKeyValue = true
		k := seg[0]
		val := seg[2:]
		if k == 'n' {
			unesc := unescapeSCRAMUsername(val)
			if u := sanitizeField(string(unesc), maxUsernameBytes); u != "" {
				sess.probe.Username = u
			}
			if !sess.probe.TokenRedeemed && len(unesc) > 0 {
				s.scanBytesForTokens(sess, unesc)
			}
			clear(unesc)
			continue
		}
		if !sess.probe.TokenRedeemed && len(val) > 0 {
			s.scanBytesForTokens(sess, val)
		}
	}

	if !sess.probe.TokenRedeemed && !hasKeyValue {
		s.scanBytesForTokens(sess, buf)
	}
	sess.refreshRedeemedWorker(s.brand.worldPrefix)
}

func unescapeSCRAMUsername(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '=' && i+2 < len(raw) {
			if raw[i+1] == '2' && (raw[i+2] == 'C' || raw[i+2] == 'c') {
				out = append(out, ',')
				i += 2
				continue
			}
			if raw[i+1] == '3' && (raw[i+2] == 'D' || raw[i+2] == 'd') {
				out = append(out, '=')
				i += 2
				continue
			}
		}
		out = append(out, raw[i])
	}
	return out
}

// --- Cross-Channel HoneyToken Scanning & Idempotent Minting ---

func (s *Server) scanBytesForTokens(sess *kafkaSession, raw []byte) {
	if len(raw) == 0 || sess.probe.TokenRedeemed {
		return
	}
	if len(raw) > maxTokenScanBytes {
		raw = raw[:maxTokenScanBytes]
	}
	s.scanTextForTokens(sess, string(raw))
}

func (s *Server) scanTextForTokens(sess *kafkaSession, raw string) {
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

func (s *Server) verifyTokenCandidate(candidate string, sess *kafkaSession) (valid, looksForged bool) {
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
		probe.RedeemedWorker = "kafka-client/" + sess.clientTag(s.brand.worldPrefix)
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

func (s *Server) mintSessionToken(sess *kafkaSession, slot string) string {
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
	for attempt := 0; attempt < 16; attempt++ {
		tag := "kafka-placeholder|" + ip + "|" + campaignID + "|" + slot
		if attempt > 0 {
			tag += "|" + strconv.Itoa(attempt)
		}
		sum := s.deriveHash(tag)
		body := base64.RawURLEncoding.EncodeToString(sum[:24])
		if !containsOpSecBannedWord(body) {
			return s.brand.tokenPrefix + "_" + body
		}
	}
	sum := s.deriveHash("kafka-placeholder|" + ip + "|" + campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + hex.EncodeToString(sum[:16])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("kafka-cid|" + ip)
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

func containsOpSecBannedWord(s string) bool {
	lower := strings.ToLower(s)
	for _, w := range opsecBannedLower {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

func channelLabel(ch uint8) string {
	if name := scene.ChannelName(ch); name != "unknown" {
		return name
	}
	if ch == DefaultTokenChannel {
		return "kafka"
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

func sanitizeField(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		}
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

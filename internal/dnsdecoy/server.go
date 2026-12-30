package dnsdecoy

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	// DefaultTokenChannel matches scene.ChannelDNS (18).
	DefaultTokenChannel uint8 = 18

	DefaultMaxConcurrent    = 64
	MaxConcurrentUpperBound = 512

	DefaultRatePerIPPerSec = 30
	MaxRatePerIPPerSec     = 1000

	DefaultRateBurst = 60
	MaxRateBurst     = 2000

	MaxRateBuckets = 4096

	DefaultWriteTimeout = 2 * time.Second

	maxVerifyAttempts       = 16
	minTokenCandidateLen    = 35
	maxTokenCandidateLen    = 44
	maxExfilLabelBytes      = 64
	maxAnswerSummaryBytes   = 192
	maxIssuedTokensPerProbe = 4
)

// MintRequest carries query context when dnsdecoy requests a freshly signed
// HoneyToken to embed in a sensitive or canary TXT response.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted during a DNS decoy query.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Probe summarizes telemetry captured from a single validated DNS decoy query.
type Probe struct {
	IP            string
	QName         string
	RawQName      string
	QType         string
	QClass        uint16
	RCode         string
	IsCanary      bool
	TokenValid    bool
	TokenFormat   string
	TokenEpochLag int
	TokenClaims   scene.TokenClaims
	ForgedToken   bool
	ExfilLabel    string
	AnswerSummary string
	IssuedTokens  []IssuedToken
	BytesRead     int
	BytesWritten  int
}

// Config controls the pure-Go RFC 1035 UDP DNS OOB canary decoy server.
type Config struct {
	World           *scene.World
	MaxConcurrent   int
	RatePerIPPerSec int
	RateBurst       int
	WriteTimeout    time.Duration
	TokenChannel    uint8
	SigningKey      [32]byte
	VerifyToken     func(raw string) (scene.TokenClaims, string, int, bool)
	MintToken       func(req MintRequest) (rawToken, tokenID string, ok bool)
	OnProbe         func(Probe)
}

// DefaultConfig returns safe, anti-amplification default settings for Server.
func DefaultConfig() Config {
	return Config{
		MaxConcurrent:   DefaultMaxConcurrent,
		RatePerIPPerSec: DefaultRatePerIPPerSec,
		RateBurst:       DefaultRateBurst,
		WriteTimeout:    DefaultWriteTimeout,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug         string
	domain       string
	domainLabels []string
	tokenPrefix  string
	seed         uint32
	regions      []string
	tiers        []string
	services     []string
	meshHosts    []string
	meshLabels   [][]string
}

type rateNode struct {
	ip       string
	tokens   float64
	lastTime time.Time
	prev     *rateNode
	next     *rateNode
}

// ipRateLimiter is a bounded O(1) LRU per-IP token-bucket rate limiter capped
// at MaxRateBuckets entries to prevent memory exhaustion under spoofed floods.
type ipRateLimiter struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	maxSize int
	buckets map[string]*rateNode
	head    *rateNode // most recently used
	tail    *rateNode // least recently used
}

func newIPRateLimiter(ratePerSec, burst, maxSize int) *ipRateLimiter {
	return &ipRateLimiter{
		rate:    float64(ratePerSec),
		burst:   float64(burst),
		maxSize: maxSize,
		buckets: make(map[string]*rateNode, min(maxSize, 256)),
	}
}

func (l *ipRateLimiter) moveToFront(n *rateNode) {
	if l.head == n {
		return
	}
	// Detach n from its current position.
	if n.prev != nil {
		n.prev.next = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	}
	if l.tail == n {
		l.tail = n.prev
	}
	// Insert n at head.
	n.prev = nil
	n.next = l.head
	if l.head != nil {
		l.head.prev = n
	} else {
		l.tail = n
	}
	l.head = n
}

func (l *ipRateLimiter) insertFront(n *rateNode) {
	n.prev = nil
	n.next = l.head
	if l.head != nil {
		l.head.prev = n
	} else {
		l.tail = n
	}
	l.head = n
}

func (l *ipRateLimiter) allow(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if node, ok := l.buckets[ip]; ok {
		elapsed := now.Sub(node.lastTime).Seconds()
		if elapsed > 0 {
			node.tokens += elapsed * l.rate
			if node.tokens > l.burst {
				node.tokens = l.burst
			}
			node.lastTime = now
		}
		l.moveToFront(node)
		if node.tokens < 1.0 {
			return false
		}
		node.tokens -= 1.0
		return true
	}

	var node *rateNode
	if len(l.buckets) >= l.maxSize && l.tail != nil {
		// Evict and reuse the least-recently-used bucket node.
		node = l.tail
		delete(l.buckets, node.ip)
		l.moveToFront(node)
	} else {
		node = &rateNode{}
		l.insertFront(node)
	}
	node.ip = ip
	node.tokens = l.burst - 1.0
	node.lastTime = now
	l.buckets[ip] = node
	return true
}

func (l *ipRateLimiter) reset() {
	l.mu.Lock()
	l.buckets = make(map[string]*rateNode, min(l.maxSize, 256))
	l.head = nil
	l.tail = nil
	l.mu.Unlock()
}

func (l *ipRateLimiter) size() int {
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	return n
}

// Server handles RFC 1035 UDP DNS queries with strict anti-amplification rules,
// case-preserving OOB HoneyToken detection, bounded concurrency, per-IP token
// bucket rate limiting, and deterministic world-branded DNS record synthesis.
type Server struct {
	cfg         Config
	brand       brandProfile
	limiter     *ipRateLimiter
	now         func() time.Time
	fallbackSeq atomic.Uint32
}

// New constructs a Server with strictly bounded configuration.
func New(cfg Config) *Server {
	switch {
	case cfg.MaxConcurrent == 0:
		cfg.MaxConcurrent = DefaultMaxConcurrent
	case cfg.MaxConcurrent < 1:
		cfg.MaxConcurrent = 1
	case cfg.MaxConcurrent > MaxConcurrentUpperBound:
		cfg.MaxConcurrent = MaxConcurrentUpperBound
	}

	switch {
	case cfg.RatePerIPPerSec == 0:
		cfg.RatePerIPPerSec = DefaultRatePerIPPerSec
	case cfg.RatePerIPPerSec < 1:
		cfg.RatePerIPPerSec = 1
	case cfg.RatePerIPPerSec > MaxRatePerIPPerSec:
		cfg.RatePerIPPerSec = MaxRatePerIPPerSec
	}

	switch {
	case cfg.RateBurst == 0:
		cfg.RateBurst = DefaultRateBurst
	case cfg.RateBurst < 1:
		cfg.RateBurst = 1
	case cfg.RateBurst > MaxRateBurst:
		cfg.RateBurst = MaxRateBurst
	}

	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = DefaultWriteTimeout
	}
	if cfg.TokenChannel == 0 {
		cfg.TokenChannel = DefaultTokenChannel
	}

	return &Server{
		cfg:     cfg,
		brand:   buildBrandProfile(cfg.World),
		limiter: newIPRateLimiter(cfg.RatePerIPPerSec, cfg.RateBurst, MaxRateBuckets),
		now:     time.Now,
	}
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "corp",
		domain:      "internal.local",
		tokenPrefix: "tok",
		seed:        0x444e5331,
		regions:     []string{"us-east-1", "eu-west-1"},
		tiers:       []string{"staging", "prod"},
		services:    []string{"api-gateway", "auth-service", "worker-pool"},
		meshHosts:   []string{"internal.local"},
	}

	if w != nil {
		if slug := w.BrandSlug(); slug != "" {
			bp.slug = slug
		}
		if dom := w.Domain(); dom != "" {
			bp.domain = toLowerASCII(strings.TrimSuffix(dom, "."))
		}
		if pfx := w.TokenPrefix(); pfx != "" {
			bp.tokenPrefix = toLowerASCII(pfx)
		}
		if w.Seed() != 0 {
			bp.seed = w.Seed()
		}
		if regs := w.Regions(); len(regs) > 0 {
			bp.regions = regs
		}
		if tiers := w.Tiers(); len(tiers) > 0 {
			bp.tiers = tiers
		}
		if svcs := w.Services(); len(svcs) > 0 {
			bp.services = make([]string, len(svcs))
			for i, svc := range svcs {
				bp.services[i] = svc.Slug
			}
		}
		if mh := w.MeshHosts(); len(mh) > 0 {
			bp.meshHosts = make([]string, len(mh))
			for i, h := range mh {
				bp.meshHosts[i] = toLowerASCII(strings.TrimSuffix(h, "."))
			}
		} else {
			bp.meshHosts = []string{bp.domain}
		}
	}

	bp.domainLabels = splitDomainLabels(bp.domain)
	bp.meshLabels = make([][]string, 0, len(bp.meshHosts))
	for _, h := range bp.meshHosts {
		if lbls := splitDomainLabels(h); len(lbls) > 0 {
			bp.meshLabels = append(bp.meshLabels, lbls)
		}
	}
	return bp
}

func splitDomainLabels(domain string) []string {
	d := strings.Trim(toLowerASCII(domain), ".")
	if d == "" {
		return nil
	}
	return strings.Split(d, ".")
}

// Serve reads UDP DNS datagrams from pc until ctx is cancelled or pc is closed.
// Oversized (> 512B), undersized (< 12B), and excess concurrent packets are
// dropped non-blockingly. For every decoded query, cfg.OnProbe is invoked
// strictly BEFORE pc.WriteTo to eliminate client-side observation races. All
// in-flight handlers drain before Serve returns.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	if pc == nil {
		return errors.New("dnsdecoy: nil packet conn")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil
	}

	serveDone := make(chan struct{})
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = pc.Close()
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			closeConn()
		case <-serveDone:
		}
	}()
	defer close(serveDone)

	sem := make(chan struct{}, s.cfg.MaxConcurrent)
	var wg sync.WaitGroup
	var writeMu sync.Mutex
	defer wg.Wait()

	// Size readBuf to MaxPacketBytes+1 so any UDP packet strictly larger than
	// 512 bytes is detected as n > MaxPacketBytes and silently dropped.
	var readBuf [MaxPacketBytes + 1]byte
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, addr, err := pc.ReadFrom(readBuf[:])
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		if n < DNSHeaderBytes || n > MaxPacketBytes {
			continue
		}

		// Non-blocking concurrency cap: shed load immediately when saturated.
		select {
		case sem <- struct{}{}:
		default:
			continue
		}

		pkt := make([]byte, n)
		copy(pkt, readBuf[:n])
		remoteAddr := addr
		remoteIP := remoteAddrIP(addr)

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			resp, probe, respond := s.HandlePacket(remoteIP, pkt)
			if probe != nil && s.cfg.OnProbe != nil {
				s.cfg.OnProbe(*probe)
			}
			if !respond || len(resp) == 0 || len(resp) > MaxResponseBytes || remoteAddr == nil {
				return
			}
			if ctx.Err() != nil {
				return
			}
			writeMu.Lock()
			if ctx.Err() == nil {
				_ = pc.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
				_, _ = pc.WriteTo(resp, remoteAddr)
			}
			writeMu.Unlock()
		}()
	}
}

// HandlePacket processes a single raw UDP DNS query packet from remoteIP.
// Non-standard, response (QR=1), oversized, undersized, and rate-limited
// packets are silently dropped (respond=false, nil resp, nil probe). Standard
// query headers with malformed QNAMEs, compression loops, or truncated bodies
// receive a 12-byte FORMERR (strictly <= request length).
func (s *Server) HandlePacket(remoteIP string, pkt []byte) (resp []byte, probe *Probe, respond bool) {
	if len(pkt) < DNSHeaderBytes || len(pkt) > MaxPacketBytes {
		return nil, nil, false
	}
	hdr := parseHeader(pkt)
	if !isStandardQueryHeader(hdr) {
		return nil, nil, false
	}

	normIP := normalizeRemoteIP(remoteIP)
	if !s.limiter.allow(normIP, s.now()) {
		return nil, nil, false
	}

	q, err := ParseQuery(pkt)
	if err != nil {
		if errors.Is(err, ErrPacketTooShort) || errors.Is(err, ErrPacketTooLarge) || errors.Is(err, ErrNotStandardQuery) {
			return nil, nil, false
		}
		// Standard query header with malformed QNAME / pointer loop / truncated
		// payload: emit minimal 12-byte FORMERR (len == 12 <= len(pkt)).
		return buildFormErrPacket(hdr), nil, true
	}

	qname := q.Question.Name
	rawQName := q.Question.RawName
	if qname == "" {
		qname = "."
		rawQName = "."
	}
	p := &Probe{
		IP:        normIP,
		QName:     qname,
		RawQName:  rawQName,
		QType:     QTypeName(q.Question.Type),
		QClass:    q.Question.Class,
		BytesRead: len(pkt),
	}

	s.inspectCanary(q.Question, p)

	var (
		rcode   uint8
		answers []AnswerRecord
	)
	if isBlockedQType(q.Question.Type) || !isSupportedClass(q.Question.Class) {
		rcode = RCodeNotImp
		p.RCode = RCodeName(RCodeNotImp)
		p.AnswerSummary = "NOTIMP"
	} else {
		rcode = RCodeNoError
		p.RCode = RCodeName(RCodeNoError)
		answers = s.synthesizeAnswers(q, p)
	}

	resp, err = buildResponsePacket(q, rcode, answers)
	if err != nil {
		// Belt-and-suspenders anti-amplification fallback: emit 0-answer response
		// so packet size never exceeds MaxResponseBytes.
		resp, err = buildResponsePacket(q, rcode, nil)
		if err != nil {
			return buildFormErrPacket(hdr), nil, true
		}
		if rcode == RCodeNoError {
			p.AnswerSummary = "NODATA"
		}
	}
	p.BytesWritten = len(resp)
	return resp, p, true
}

func isBlockedQType(qtype uint16) bool {
	return qtype == TypeANY || qtype == TypeAXFR || qtype == TypeIXFR
}

func isSupportedClass(qclass uint16) bool {
	return qclass == ClassIN || qclass == ClassANY
}

func (s *Server) verifyCandidate(raw string) (scene.TokenClaims, string, int, bool) {
	if s.cfg.VerifyToken != nil {
		return s.cfg.VerifyToken(raw)
	}
	if s.cfg.SigningKey != ([32]byte{}) {
		claims, format, ok := scene.VerifyAnyToken(s.brand.tokenPrefix, s.cfg.SigningKey, raw)
		if ok {
			return claims, format, 0, true
		}
	}
	return scene.TokenClaims{}, "", 0, false
}

func (s *Server) looksLikeForgedToken(cand string) bool {
	if s.brand.tokenPrefix == "" {
		return false
	}
	low := toLowerASCII(cand)
	pfx := s.brand.tokenPrefix + "_"
	if strings.HasPrefix(low, pfx) && len(low) > len(pfx) {
		return true
	}
	akPfx := "ak_" + pfx
	if strings.HasPrefix(low, akPfx) && len(low) > len(akPfx) {
		return true
	}
	return false
}

func isCanaryMarkerLabel(lowerLabel string) bool {
	return lowerLabel == "oast" || lowerLabel == "exfil" || lowerLabel == "oob"
}

func isTokenCandidateShape(cand string) bool {
	return len(cand) >= minTokenCandidateLen &&
		len(cand) <= maxTokenCandidateLen &&
		strings.IndexByte(cand, '_') >= 0
}

// inspectCanary scans RawLabels (preserving original case for base64url
// HoneyTokens) and adjacent 2-label concatenations (capped at 16 VerifyToken
// invocations), detects forged token prefixes and oast/exfil/oob markers, and
// extracts the leftmost non-token/non-zone label as ExfilLabel (<= 64B).
func (s *Server) inspectCanary(q Question, p *Probe) {
	rawLabels := q.RawLabels
	lowerLabels := q.Labels
	if len(rawLabels) == 0 {
		return
	}

	tokenStart, tokenEnd := -1, -1
	attempts := 0

	// 1. Check single raw labels.
	for i := 0; i < len(rawLabels) && attempts < maxVerifyAttempts; i++ {
		cand := rawLabels[i]
		if !isTokenCandidateShape(cand) {
			continue
		}
		attempts++
		if claims, format, lag, ok := s.verifyCandidate(cand); ok {
			p.TokenValid = true
			p.IsCanary = true
			p.TokenFormat = format
			p.TokenEpochLag = lag
			p.TokenClaims = claims
			p.ForgedToken = false
			tokenStart, tokenEnd = i, i
			break
		}
	}

	// 2. Check adjacent 2-label concatenations (supports tokens split across two labels).
	if !p.TokenValid {
		for i := 0; i+1 < len(rawLabels) && attempts < maxVerifyAttempts; i++ {
			combLen := len(rawLabels[i]) + len(rawLabels[i+1])
			if combLen < minTokenCandidateLen || combLen > maxTokenCandidateLen {
				continue
			}
			cand := rawLabels[i] + rawLabels[i+1]
			if strings.IndexByte(cand, '_') < 0 {
				continue
			}
			attempts++
			if claims, format, lag, ok := s.verifyCandidate(cand); ok {
				p.TokenValid = true
				p.IsCanary = true
				p.TokenFormat = format
				p.TokenEpochLag = lag
				p.TokenClaims = claims
				p.ForgedToken = false
				tokenStart, tokenEnd = i, i+1
				break
			}
		}
	}

	// 3. Detect forged token prefixes when verification did not match.
	if !p.TokenValid {
		for i := 0; i < len(rawLabels); i++ {
			if s.looksLikeForgedToken(rawLabels[i]) {
				p.ForgedToken = true
				p.IsCanary = true
				tokenStart, tokenEnd = i, i
				break
			}
		}
		if !p.ForgedToken {
			for i := 0; i+1 < len(rawLabels); i++ {
				combLen := len(rawLabels[i]) + len(rawLabels[i+1])
				if combLen >= minTokenCandidateLen && combLen <= maxTokenCandidateLen {
					cand := rawLabels[i] + rawLabels[i+1]
					if s.looksLikeForgedToken(cand) {
						p.ForgedToken = true
						p.IsCanary = true
						tokenStart, tokenEnd = i, i+1
						break
					}
				}
			}
		}
	}

	// 4. Detect OOB canary marker labels (oast / exfil / oob).
	markerIdx := -1
	for i := 0; i < len(lowerLabels); i++ {
		if isCanaryMarkerLabel(lowerLabels[i]) {
			p.IsCanary = true
			if markerIdx < 0 {
				markerIdx = i
			}
		}
	}

	if !p.IsCanary {
		return
	}

	// 5. Extract leftmost non-token, non-marker, non-zone label as ExfilLabel (<= 64B).
	domainStart := s.matchZoneStart(lowerLabels)
	limit := domainStart
	if markerIdx >= 0 && markerIdx < limit {
		limit = markerIdx
	} else if domainStart == len(lowerLabels) && tokenStart >= 0 && tokenStart < limit {
		limit = tokenStart
	}

	for i := 0; i < limit; i++ {
		if i >= tokenStart && i <= tokenEnd {
			continue
		}
		if isCanaryMarkerLabel(lowerLabels[i]) {
			continue
		}
		p.ExfilLabel = clampString(rawLabels[i], maxExfilLabelBytes)
		return
	}
}

// matchZoneStart returns the label index where a configured brand domain or
// OrgMesh host suffix begins (matching the longest trailing suffix), or
// len(lowerLabels) if no configured zone suffix matches.
func (s *Server) matchZoneStart(lowerLabels []string) int {
	bestSuffix := 0
	if hasLabelSuffix(lowerLabels, s.brand.domainLabels) && len(s.brand.domainLabels) > bestSuffix {
		bestSuffix = len(s.brand.domainLabels)
	}
	for _, mh := range s.brand.meshLabels {
		if hasLabelSuffix(lowerLabels, mh) && len(mh) > bestSuffix {
			bestSuffix = len(mh)
		}
	}
	return len(lowerLabels) - bestSuffix
}

func hasLabelSuffix(labels, suffix []string) bool {
	if len(suffix) == 0 || len(labels) < len(suffix) {
		return false
	}
	off := len(labels) - len(suffix)
	for i := 0; i < len(suffix); i++ {
		if labels[off+i] != suffix[i] {
			return false
		}
	}
	return true
}

func (s *Server) deriveQueryHash(qname string, qtype uint16) [32]byte {
	h := sha256.New()
	var buf [6]byte
	binary.BigEndian.PutUint32(buf[0:4], s.brand.seed)
	binary.BigEndian.PutUint16(buf[4:6], qtype)
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(s.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(qname))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s *Server) synthesizeAnswers(q Query, p *Probe) []AnswerRecord {
	h := s.deriveQueryHash(q.Question.Name, q.Question.Type)

	switch q.Question.Type {
	case TypeA:
		var ip [4]byte
		if p.IsCanary {
			// RFC 5737 TEST-NET-2: 198.51.100.<10..249>
			ip = [4]byte{198, 51, 100, byte(10 + int(h[0])%240)}
		} else {
			// Private RFC 1918 internal pool: 10.240.<1..250>.<10..249>
			ip = [4]byte{10, 240, byte(1 + int(h[0])%250), byte(10 + int(h[1])%240)}
		}
		ipStr := netip.AddrFrom4(ip).String()
		p.AnswerSummary = ipStr
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeA,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: ip[:],
			Text:  ipStr,
		}}

	case TypeAAAA:
		// RFC 3849 documentation prefix 2001:db8::/32.
		var ip6 [16]byte
		ip6[0], ip6[1], ip6[2], ip6[3] = 0x20, 0x01, 0x0d, 0xb8
		if p.IsCanary {
			ip6[4], ip6[5] = 0x01, 0x00
		} else {
			ip6[4], ip6[5] = 0x00, 0x10
		}
		copy(ip6[6:15], h[0:9])
		ip6[15] = byte(1 + int(h[9])%254)
		ipStr := netip.AddrFrom16(ip6).String()
		p.AnswerSummary = ipStr
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeAAAA,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: ip6[:],
			Text:  ipStr,
		}}

	case TypeTXT:
		txt := s.synthesizeTXT(q, p)
		p.AnswerSummary = clampString(txt, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeTXT,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: encodeTXTRData(txt),
			Text:  txt,
		}}

	case TypeSRV:
		port, target := s.synthesizeSRVTarget(q.Question.Labels, h)
		rdata, err := encodeSRVRData(10, 100, port, target)
		if err != nil {
			p.AnswerSummary = "NODATA"
			return nil
		}
		summary := fmt.Sprintf("10 100 %d %s", port, target)
		p.AnswerSummary = clampString(summary, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeSRV,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: rdata,
			Text:  summary,
		}}

	case TypeCNAME:
		target := s.synthesizeCNAMETarget(q.Question.Name, h)
		rdata, err := encodeNameRData(target)
		if err != nil {
			p.AnswerSummary = "NODATA"
			return nil
		}
		p.AnswerSummary = clampString(target, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeCNAME,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: rdata,
			Text:  target,
		}}

	case TypeMX:
		exchange := joinSubdomain("mx1", s.brand.domain)
		if exchange == q.Question.Name {
			exchange = joinSubdomain("mx2", s.brand.domain)
		}
		rdata, err := encodeMXRData(10, exchange)
		if err != nil {
			p.AnswerSummary = "NODATA"
			return nil
		}
		summary := fmt.Sprintf("10 %s", exchange)
		p.AnswerSummary = clampString(summary, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeMX,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: rdata,
			Text:  summary,
		}}

	case TypeNS:
		nsHost := joinSubdomain(fmt.Sprintf("ns%d", 1+int(h[0])%2), s.brand.domain)
		rdata, err := encodeNameRData(nsHost)
		if err != nil {
			p.AnswerSummary = "NODATA"
			return nil
		}
		p.AnswerSummary = clampString(nsHost, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeNS,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: rdata,
			Text:  nsHost,
		}}

	case TypePTR:
		reg := s.brand.regions[int(h[0])%len(s.brand.regions)]
		tier := s.brand.tiers[int(h[1])%len(s.brand.tiers)]
		host := joinSubdomain(fmt.Sprintf("%s-%s-%02d", reg, tier, 1+int(h[2])%9), s.brand.domain)
		rdata, err := encodeNameRData(host)
		if err != nil {
			p.AnswerSummary = "NODATA"
			return nil
		}
		p.AnswerSummary = clampString(host, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypePTR,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: rdata,
			Text:  host,
		}}

	case TypeSOA:
		mname := joinSubdomain("ns1", s.brand.domain)
		rname := joinSubdomain("hostmaster", s.brand.domain)
		const serial uint32 = 2026123001
		rdata, err := encodeSOARData(mname, rname, serial, 3600, 600, 86400, DefaultTTL)
		if err != nil {
			p.AnswerSummary = "NODATA"
			return nil
		}
		summary := fmt.Sprintf("%s %s %d", mname, rname, serial)
		p.AnswerSummary = clampString(summary, maxAnswerSummaryBytes)
		return []AnswerRecord{{
			Name:  q.Question.Name,
			Type:  TypeSOA,
			Class: ClassIN,
			TTL:   DefaultTTL,
			RData: rdata,
			Text:  summary,
		}}

	default:
		p.AnswerSummary = "NODATA"
		return nil
	}
}

func (s *Server) synthesizeTXT(q Query, p *Probe) string {
	if p.IsCanary || s.isSensitiveTXTQuery(q.Question.Labels) {
		campaignID := ""
		depth := 0
		if p.TokenValid {
			campaignID = p.TokenClaims.CampaignID
			depth = int(p.TokenClaims.Depth)
		}
		slot := "dns-txt"
		if p.IsCanary {
			slot = "dns-canary-txt"
		}
		rawTok, tokID, minted := s.mintToken(p.IP, campaignID, slot, depth)
		if minted && rawTok != "" && len(p.IssuedTokens) < maxIssuedTokensPerProbe {
			p.IssuedTokens = append(p.IssuedTokens, IssuedToken{
				TokenID: tokID,
				Slot:    slot,
				Channel: s.cfg.TokenChannel,
				Depth:   depth,
			})
		}
		meshHost := s.selectMeshHost(campaignID, depth)
		return formatOpsTXT(s.brand.domain, rawTok, meshHost)
	}

	if len(q.Question.Labels) > 0 && q.Question.Labels[0] == "_dmarc" {
		txt := fmt.Sprintf("v=DMARC1; p=quarantine; rua=mailto:secops@%s", s.brand.domain)
		if len(txt) <= maxTXTPayloadBytes {
			return txt
		}
		return "v=DMARC1; p=quarantine"
	}

	txt := fmt.Sprintf("v=spf1 include:_spf.%s ip4:10.240.0.0/16 ~all", s.brand.domain)
	if len(txt) <= maxTXTPayloadBytes {
		return txt
	}
	return "v=spf1 ip4:10.240.0.0/16 ~all"
}

func formatOpsTXT(domain, rawTok, meshHost string) string {
	full := fmt.Sprintf("v=ops1; zone=%s; token=%s; api=https://%s/api/v1/auth/exchange", domain, rawTok, meshHost)
	if len(full) <= maxTXTPayloadBytes {
		return full
	}
	noZone := fmt.Sprintf("v=ops1; token=%s; api=https://%s/api/v1/auth/exchange", rawTok, meshHost)
	if len(noZone) <= maxTXTPayloadBytes {
		return noZone
	}
	noAPI := fmt.Sprintf("v=ops1; zone=%s; token=%s", domain, rawTok)
	if len(noAPI) <= maxTXTPayloadBytes {
		return noAPI
	}
	compact := fmt.Sprintf("v=ops1; token=%s", rawTok)
	return clampString(compact, maxTXTPayloadBytes)
}

func (s *Server) selectMeshHost(campaignID string, depth int) string {
	if s.cfg.World != nil {
		if h := strings.TrimSuffix(toLowerASCII(s.cfg.World.MeshHost(campaignID, depth)), "."); h != "" {
			return h
		}
	}
	if len(s.brand.meshHosts) > 0 {
		return s.brand.meshHosts[0]
	}
	return s.brand.domain
}

var sensitiveTXTKeywords = []string{
	"secret", "token", "auth", "cred", "vault", "kms", "key",
	"bootstrap", "deploy", "admin", "backup", "iam", "jwt",
	"session", "config", "ops", "canary", "oast", "exfil", "oob",
}

func (s *Server) isSensitiveTXTQuery(lowerLabels []string) bool {
	if len(lowerLabels) == 0 {
		return false
	}
	if lowerLabels[0] == "_spf" || lowerLabels[0] == "_dmarc" || lowerLabels[0] == "_domainkey" {
		return false
	}
	// Restrict keyword inspection to subdomain labels outside the configured zone
	// suffix so an ordinary apex query on a domain like "vault-bank.internal"
	// does not trigger token minting.
	limit := s.matchZoneStart(lowerLabels)
	for i := 0; i < limit; i++ {
		lbl := lowerLabels[i]
		for _, kw := range sensitiveTXTKeywords {
			if strings.Contains(lbl, kw) {
				return true
			}
		}
	}
	return false
}

func (s *Server) synthesizeSRVTarget(lowerLabels []string, h [32]byte) (uint16, string) {
	port := uint16(443)
	sub := s.brand.services[int(h[0])%len(s.brand.services)]

	if len(lowerLabels) >= 1 {
		svc := lowerLabels[0]
		proto := ""
		if len(lowerLabels) >= 2 {
			proto = lowerLabels[1]
		}
		switch {
		case svc == "_ssh" && (proto == "" || proto == "_tcp"):
			port = 2222
			sub = "ssh"
		case svc == "_redis" && (proto == "" || proto == "_tcp"):
			port = 6379
			sub = "redis"
		case (svc == "_postgres" || svc == "_postgresql" || svc == "_pg") && (proto == "" || proto == "_tcp"):
			port = 5432
			sub = "postgres"
		}
	}

	if len(s.brand.meshHosts) >= 2 {
		return port, s.brand.meshHosts[int(h[0])%len(s.brand.meshHosts)]
	}
	return port, joinSubdomain(sub, s.brand.domain)
}

func (s *Server) synthesizeCNAMETarget(qname string, h [32]byte) string {
	if len(s.brand.meshHosts) >= 2 {
		start := int(h[0]) % len(s.brand.meshHosts)
		for i := 0; i < len(s.brand.meshHosts); i++ {
			cand := s.brand.meshHosts[(start+i)%len(s.brand.meshHosts)]
			if cand != qname {
				return cand
			}
		}
	}
	svc := s.brand.services[int(h[0])%len(s.brand.services)]
	cand := joinSubdomain(svc, s.brand.domain)
	if cand == qname {
		cand = joinSubdomain("edge", s.brand.domain)
	}
	if cand == qname {
		cand = joinSubdomain("gw", s.brand.domain)
	}
	return cand
}

func joinSubdomain(label, domain string) string {
	if label == "" {
		return domain
	}
	if len(label) > MaxLabelBytes {
		label = label[:MaxLabelBytes]
	}
	cand := label + "." + domain
	if len(cand) > MaxQNameBytes {
		return domain
	}
	return cand
}

func (s *Server) mintToken(remoteIP, campaignID, slot string, depth int) (string, string, bool) {
	ch := s.cfg.TokenChannel
	if s.cfg.MintToken != nil {
		rawTok, tokID, ok := s.cfg.MintToken(MintRequest{
			IP:         remoteIP,
			CampaignID: campaignID,
			Slot:       slot,
			Depth:      depth,
			Channel:    ch,
		})
		if ok && rawTok != "" {
			return rawTok, tokID, true
		}
	} else if s.cfg.SigningKey != ([32]byte{}) {
		return s.mintStaticFallback(remoteIP, campaignID, slot, depth, ch)
	}
	return s.deterministicPlaceholderToken(remoteIP, slot), "", false
}

func (s *Server) mintStaticFallback(remoteIP, campaignID, slot string, depth int, ch uint8) (string, string, bool) {
	cid := toLowerASCII(strings.TrimSpace(campaignID))
	if !isValidCampaignHex(cid) {
		h := sha256.New()
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], s.brand.seed)
		h.Write(buf[:])
		h.Write([]byte("|dns-fallback|"))
		h.Write([]byte(remoteIP))
		sum := h.Sum(nil)
		cid = hex.EncodeToString(sum[:6])
	}

	seq := 20000 + s.fallbackSeq.Add(1)
	if depth < 0 {
		depth = 0
	}
	if depth > 65535 {
		depth = 65535
	}

	if scene.ChannelName(ch) != "unknown" {
		if rawTok, tokID, err := scene.EncodeToken(s.brand.tokenPrefix, s.cfg.SigningKey, ch, uint16(depth), cid, seq); err == nil {
			return rawTok, tokID, true
		}
	}

	// Graceful standalone fallback before scene.ChannelDNS=18 is registered.
	h := sha256.New()
	h.Write(s.cfg.SigningKey[:])
	h.Write([]byte("|dns|"))
	h.Write([]byte(cid))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	var seqBuf [4]byte
	binary.BigEndian.PutUint32(seqBuf[:], seq)
	h.Write(seqBuf[:])
	sum := h.Sum(nil)
	encoded := base64.RawURLEncoding.EncodeToString(sum[:24])
	return s.brand.tokenPrefix + "_" + encoded, scene.FormatTokenID(cid, seq), true
}

func (s *Server) deterministicPlaceholderToken(remoteIP, slot string) string {
	h := sha256.New()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], s.brand.seed)
	h.Write(buf[:])
	h.Write([]byte("|dns-placeholder|"))
	h.Write([]byte(s.brand.domain))
	h.Write([]byte("|"))
	h.Write([]byte(remoteIP))
	h.Write([]byte("|"))
	h.Write([]byte(slot))
	sum := h.Sum(nil)
	return s.brand.tokenPrefix + "_" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

func isValidCampaignHex(s string) bool {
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

func clampString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func normalizeRemoteIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	return clampString(s, 64)
}

func remoteAddrIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return normalizeRemoteIP(addr.String())
}

package modbusdecoy

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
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
	modbusFirmwareRev = "V4.2.1"
	modbusModelName   = "PLC-RTU-502"

	maxVendorNameBytes  = 32
	maxProductCodeBytes = 24
	maxVendorURLBytes   = 40
	maxProductNameBytes = 32
	maxUserAppBytes     = 64

	maxProbeUnitIDs       = 16
	maxProbeFunctionCodes = 32
	maxProbeFunctionBytes = 32
	maxProbeReadTargets   = 32
	maxProbeWriteTargets  = 16
	maxProbeTargetBytes   = 64
	maxProbeIssuedTokens  = 16
	maxRecordedAddrBytes  = 128

	maxTokenScanBytes  = 4096
	maxTokenCandidates = 16

	maintTokenSlot = "modbus:maint_token"
)

var opsecBannedLower = [5]string{
	"ouroboros",
	"helios",
	"hlk",
	"hl_sid",
	"hlia",
}

// MintRequest carries session context when modbusdecoy requests a fresh
// Channel 42 (scene.ChannelModbus) HoneyToken for registers 400..447 or
// Device Identification object 0x06.
type MintRequest struct {
	IP         string
	CampaignID string
	Slot       string
	Depth      int
	Channel    uint8
}

// IssuedToken records a HoneyToken minted and delivered during a Modbus session.
type IssuedToken struct {
	TokenID string
	Slot    string
	Channel uint8
	Depth   int
}

// Config controls the pure-Go Modbus-TCP ICS/OT PLC wire-protocol decoy listener.
type Config struct {
	World           *scene.World
	MaxConns        int
	MaxCommands     int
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

// Probe summarizes sanitized telemetry captured from a single Modbus-TCP
// connection. Raw attacker-written register/coil bytes and plaintext
// credentials are strictly never stored; only sanitized target ranges,
// function codes, token attribution, and byte/timing counters are recorded.
type Probe struct {
	RemoteAddr      string
	IP              string
	UnitIDs         []uint8  // cap 16
	FunctionCodes   []string // cap 32, each <= 32B
	CommandCount    int
	ReadTargets     []string // cap 32, each <= 64B (e.g. "hr:400+48")
	WriteTargets    []string // cap 16, each <= 64B (e.g. "wreg:10=4660" / "wregs:400+24")
	DeviceIDProbed  bool
	WriteAttempted  bool
	ExceptionCount  int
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

// DefaultConfig returns safe default settings for the Modbus-TCP decoy listener.
func DefaultConfig() Config {
	return Config{
		MaxConns:        DefaultMaxConns,
		MaxCommands:     DefaultMaxCommands,
		IdleTimeout:     DefaultIdleTimeout,
		ConnMaxDuration: DefaultConnMaxDuration,
		TokenChannel:    DefaultTokenChannel,
	}
}

type brandProfile struct {
	slug           string
	domain         string
	org            string
	product        string
	tokenPrefix    string
	worldPrefix    string // non-empty only when World != nil
	seed           uint32
	deviceProfile  [7]string
	coils          [MaxCoils / 8]byte
	discreteInputs [MaxDiscreteInputs / 8]byte
	holdingRegs    [MaxHoldingRegisters]uint16
	inputRegs      [MaxInputRegisters]uint16
}

// Server accepts raw TCP connections, speaks Modbus-TCP across 9 Function Codes
// (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0F, 0x10, 0x2B/0x0E) plus Modbus
// exception PDUs (0x01/0x02/0x03), embeds session-idempotent Channel 42
// HoneyTokens in holding registers 400..447 and Device ID object 0x06, scans
// 0x10 writes in bounded memory (zeroing buffers immediately via clear),
// performs zero persistence and zero cross-connection state contamination, and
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
	case cfg.MaxCommands == 0:
		cfg.MaxCommands = DefaultMaxCommands
	case cfg.MaxCommands < 1:
		cfg.MaxCommands = 1
	case cfg.MaxCommands > MaxCommandsUpperBound:
		cfg.MaxCommands = MaxCommandsUpperBound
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

// DeviceProfile returns a copy of the 7 world-branded Modbus Device
// Identification objects (0x00..0x06). During live 0x2B/0x0E sessions,
// object 0x06 carries the session-idempotent Channel 42 token as
// "maint_tok=" + ch42Tok.
func (s *Server) DeviceProfile() [7]string {
	return s.brand.deviceProfile
}

func buildBrandProfile(w *scene.World) brandProfile {
	bp := brandProfile{
		slug:        "otcore",
		domain:      "corp.internal",
		org:         "Industrial Automation Corp",
		product:     "Industrial PLC Controller",
		tokenPrefix: "tok",
		seed:        0x4D4F4442, // "MODB"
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
	}

	vendorName := sanitizeASCII(bp.org, maxVendorNameBytes)
	if vendorName == "" {
		vendorName = "Industrial Automation Corp"
	}
	productName := sanitizeASCII(bp.product, maxProductNameBytes)
	if productName == "" {
		productName = "Industrial PLC Controller"
	}
	codeSlug := sanitizeSlug(bp.slug, maxProductCodeBytes-len("-plc-s7"))
	if codeSlug == "" {
		codeSlug = "otcore"
	}
	productCode := codeSlug + "-plc-s7"

	urlDom := sanitizeDomain(bp.domain, maxVendorURLBytes-len("https://ot."))
	if urlDom == "" {
		urlDom = "corp.internal"
	}
	vendorURL := "https://ot." + urlDom

	appSlug := sanitizeSlug(bp.slug, 24)
	if appSlug == "" {
		appSlug = "otcore"
	}
	defaultUserApp := "maint_tok=" + appSlug + "-rtu"
	if len(defaultUserApp) > maxUserAppBytes {
		defaultUserApp = defaultUserApp[:maxUserAppBytes]
	}

	bp.deviceProfile = [7]string{
		vendorName,        // 0x00 VendorName (<=32B)
		productCode,       // 0x01 ProductCode (<slug>-plc-s7, <=24B)
		modbusFirmwareRev, // 0x02 MajorMinorRevision ("V4.2.1")
		vendorURL,         // 0x03 VendorUrl (https://ot.<domain>, <=40B)
		productName,       // 0x04 ProductName (<=32B)
		modbusModelName,   // 0x05 ModelName ("PLC-RTU-502")
		defaultUserApp,    // 0x06 UserApplicationName (<=64B)
	}

	bp.coils = deriveBitBank(bp.seed, bp.domain, "modbus-coils")
	bp.discreteInputs = deriveBitBank(bp.seed, bp.domain, "modbus-discrete-inputs")
	bp.holdingRegs = deriveHoldingBank(bp.seed, bp.domain)
	bp.inputRegs = deriveInputBank(bp.seed, bp.domain)
	return bp
}

func deriveBitBank(seed uint32, domain, label string) [MaxCoils / 8]byte {
	var bank [MaxCoils / 8]byte
	for attempt := 0; attempt < 64; attempt++ {
		h := sha256.New()
		var seedBuf [4]byte
		binary.BigEndian.PutUint32(seedBuf[:], seed)
		h.Write(seedBuf[:])
		h.Write([]byte("|"))
		h.Write([]byte(domain))
		h.Write([]byte("|"))
		h.Write([]byte(label))
		if attempt > 0 {
			h.Write([]byte("|"))
			h.Write([]byte(strconv.Itoa(attempt)))
		}
		copy(bank[:], h.Sum(nil))
		if bitBankOpSecClean(bank) {
			return bank
		}
	}
	// Deterministic safe fallback pattern (0x55 = alternating coils, never ASCII letters).
	for i := range bank {
		bank[i] = 0x55
	}
	return bank
}

// bitBankOpSecClean verifies that no bit-aligned slice of bank (for any
// start % 8 offset) can accidentally spell an OpSec banned ASCII substring.
func bitBankOpSecClean(bank [MaxCoils / 8]byte) bool {
	var shifted [MaxCoils / 8]byte
	for shift := 0; shift < 8; shift++ {
		clear(shifted[:])
		for bit := 0; bit < MaxCoils-shift; bit++ {
			src := bit + shift
			if (bank[src/8]>>uint(src%8))&1 != 0 {
				shifted[bit/8] |= 1 << uint(bit%8)
			}
		}
		if containsOpSecBannedWord(string(shifted[:])) {
			return false
		}
	}
	return true
}

func deriveHoldingBank(seed uint32, domain string) [MaxHoldingRegisters]uint16 {
	var regs [MaxHoldingRegisters]uint16
	var blockIdx [4]byte
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], seed)
	// Generate 16 registers per SHA-256 block (32 blocks = 512 registers).
	// Values are scaled into 100..9999 (0x0064..0x270F) representing realistic
	// PLC engineering units, whose high byte is always <= 0x27 (< 'A').
	for b := 0; b < MaxHoldingRegisters/16; b++ {
		h := sha256.New()
		h.Write(seedBuf[:])
		h.Write([]byte("|"))
		h.Write([]byte(domain))
		h.Write([]byte("|modbus-holding-regs|"))
		binary.BigEndian.PutUint32(blockIdx[:], uint32(b))
		h.Write(blockIdx[:])
		sum := h.Sum(nil)
		for i := 0; i < 16; i++ {
			raw := binary.BigEndian.Uint16(sum[i*2 : i*2+2])
			regs[b*16+i] = 100 + raw%9900
		}
	}
	return regs
}

func deriveInputBank(seed uint32, domain string) [MaxInputRegisters]uint16 {
	var regs [MaxInputRegisters]uint16
	var blockIdx [4]byte
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], seed)
	// Generate 16 registers per SHA-256 block (16 blocks = 256 registers),
	// scaled into realistic industrial telemetry values 100..9999.
	for b := 0; b < MaxInputRegisters/16; b++ {
		h := sha256.New()
		h.Write(seedBuf[:])
		h.Write([]byte("|"))
		h.Write([]byte(domain))
		h.Write([]byte("|modbus-input-regs|"))
		binary.BigEndian.PutUint32(blockIdx[:], uint32(b))
		h.Write(blockIdx[:])
		sum := h.Sum(nil)
		for i := 0; i < 16; i++ {
			raw := binary.BigEndian.Uint16(sum[i*2 : i*2+2])
			regs[b*16+i] = 100 + raw%9900
		}
	}
	return regs
}

// Serve accepts TCP connections from ln until ctx is cancelled or ln is closed.
// Concurrent connections are strictly semaphore-bounded to cfg.MaxConns, and
// all in-flight handlers are drained before Serve returns.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("modbusdecoy: nil listener")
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

type modbusSession struct {
	ip          string
	campaignID  string
	depth       int
	stalled     bool
	seenUnitIDs [256]bool
	seenReads   map[string]bool
	seenWrites  map[string]bool
	minted      map[string]mintedEntry
	tempCoils   [MaxCoils]byte
	tempRegs    [MaxHoldingRegisters]uint16
	scanScratch []byte
	probe       *Probe
}

func (sess *modbusSession) recordUnitID(uid uint8) {
	if sess.seenUnitIDs[uid] || len(sess.probe.UnitIDs) >= maxProbeUnitIDs {
		return
	}
	sess.seenUnitIDs[uid] = true
	sess.probe.UnitIDs = append(sess.probe.UnitIDs, uid)
}

func (sess *modbusSession) recordFunctionCode(fc uint8) {
	sess.probe.CommandCount++
	name := sanitizeField(FunctionName(fc), maxProbeFunctionBytes)
	if name != "" && len(sess.probe.FunctionCodes) < maxProbeFunctionCodes {
		sess.probe.FunctionCodes = append(sess.probe.FunctionCodes, name)
	}
}

func (sess *modbusSession) recordReadTarget(target string) {
	clean := sanitizeField(target, maxProbeTargetBytes)
	if clean == "" || sess.seenReads[clean] || len(sess.probe.ReadTargets) >= maxProbeReadTargets {
		return
	}
	sess.seenReads[clean] = true
	sess.probe.ReadTargets = append(sess.probe.ReadTargets, clean)
}

func (sess *modbusSession) recordWriteTarget(target string) {
	clean := sanitizeField(target, maxProbeTargetBytes)
	if clean == "" || sess.seenWrites[clean] || len(sess.probe.WriteTargets) >= maxProbeWriteTargets {
		return
	}
	sess.seenWrites[clean] = true
	sess.probe.WriteTargets = append(sess.probe.WriteTargets, clean)
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	// Strict LIFO defer ordering:
	//  1. defer conn.Close()       -> executes LAST so peer observes EOF only after OnProbe completes.
	//  2. defer OnProbe(probe)     -> executes SECOND after write/scratch buffers are zeroed.
	//  3. defer stopCancel()       -> detaches ctx cancellation watcher.
	//  4. defer clear(temp/scratch)-> executes FIRST to wipe all single-connection write/scan state.
	defer func() { _ = conn.Close() }()

	probe := Probe{
		RemoteAddr: remoteAddrString(conn.RemoteAddr()),
		IP:         remoteAddrIP(conn.RemoteAddr()),
	}
	defer func() {
		if s.cfg.OnProbe != nil && (probe.BytesRead > 0 || probe.BytesWritten > 0 || probe.CommandCount > 0 || ctx.Err() == nil) {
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

	sess := &modbusSession{
		ip:         probe.IP,
		seenReads:  make(map[string]bool, 8),
		seenWrites: make(map[string]bool, 4),
		minted:     make(map[string]mintedEntry, 2),
		probe:      &probe,
	}
	defer func() {
		clear(sess.tempCoils[:])
		clear(sess.tempRegs[:])
		clear(sess.scanScratch)
	}()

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

	br := bufio.NewReaderSize(conn, 1024)

	for cmdIdx := 0; cmdIdx < s.cfg.MaxCommands; cmdIdx++ {
		if !armDeadline() {
			return
		}
		frame, rn, err := ReadFrame(br)
		probe.BytesRead += rn
		if err != nil {
			clear(frame.Data)
			return
		}
		if !s.processFrame(ctx, sess, connDeadline, frame, writeBytes) {
			return
		}
	}
}

func (s *Server) processFrame(
	ctx context.Context,
	sess *modbusSession,
	connDeadline time.Time,
	frame Frame,
	writeBytes func([]byte) error,
) bool {
	defer clear(frame.Data)

	sess.recordUnitID(frame.Header.UnitID)
	sess.recordFunctionCode(frame.FunctionCode)

	if !sess.stalled {
		sess.stalled = true
		if !s.applyTarpitDelay(ctx, connDeadline, sess.probe) {
			return false
		}
	}

	txID := frame.Header.TransactionID
	unitID := frame.Header.UnitID
	fc := frame.FunctionCode

	var (
		respData []byte
		exCode   uint8
	)

	switch fc {
	case FCReadCoils:
		respData, exCode = s.handleReadBits(sess, frame.Data, s.brand.coils, MaxCoils, "coil")
	case FCReadDiscreteInputs:
		respData, exCode = s.handleReadBits(sess, frame.Data, s.brand.discreteInputs, MaxDiscreteInputs, "di")
	case FCReadHoldingRegisters:
		respData, exCode = s.handleReadHoldingRegisters(sess, frame.Data)
	case FCReadInputRegisters:
		respData, exCode = s.handleReadInputRegisters(sess, frame.Data)
	case FCWriteSingleCoil:
		respData, exCode = s.handleWriteSingleCoil(sess, frame.Data)
	case FCWriteSingleRegister:
		respData, exCode = s.handleWriteSingleRegister(sess, frame.Data)
	case FCWriteMultipleCoils:
		respData, exCode = s.handleWriteMultipleCoils(sess, frame.Data)
	case FCWriteMultipleRegisters:
		respData, exCode = s.handleWriteMultipleRegisters(sess, unitID, frame.Data)
	case FCReadDeviceID:
		respData, exCode = s.handleReadDeviceID(sess, frame.Data)
	default:
		exCode = ExIllegalFunction
	}

	if exCode != 0 {
		sess.probe.ExceptionCount++
		return writeBytes(EncodeException(txID, unitID, fc, exCode)) == nil
	}

	wire, err := EncodeFrame(txID, unitID, fc, respData)
	if err != nil {
		sess.probe.ExceptionCount++
		return writeBytes(EncodeException(txID, unitID, fc, ExIllegalDataValue)) == nil
	}
	return writeBytes(wire) == nil
}

// handleReadBits implements FC 0x01 (Read Coils) and FC 0x02 (Read Discrete Inputs).
func (s *Server) handleReadBits(
	sess *modbusSession,
	data []byte,
	bank [MaxCoils / 8]byte,
	limit int,
	targetPrefix string,
) ([]byte, uint8) {
	if len(data) != 4 {
		return nil, ExIllegalDataValue
	}
	start := int(binary.BigEndian.Uint16(data[0:2]))
	qty := int(binary.BigEndian.Uint16(data[2:4]))
	if qty < 1 || qty > 2000 {
		return nil, ExIllegalDataValue
	}
	if start+qty > limit {
		return nil, ExIllegalDataAddress
	}

	sess.recordReadTarget(fmt.Sprintf("%s:%d+%d", targetPrefix, start, qty))

	byteCount := (qty + 7) / 8
	out := make([]byte, 1+byteCount)
	out[0] = uint8(byteCount)
	for i := 0; i < qty; i++ {
		addr := start + i
		if (bank[addr/8]>>uint(addr%8))&1 != 0 {
			out[1+i/8] |= 1 << uint(i%8)
		}
	}
	return out, 0
}

// handleReadHoldingRegisters implements FC 0x03. When [start, start+qty) overlaps
// [400..447], it idempotently mints a Channel 42 token and packs "MAINT:" + tok
// in big-endian ASCII into the overlapping registers. Attacker writes from
// 0x06/0x10 are strictly never echoed back.
func (s *Server) handleReadHoldingRegisters(sess *modbusSession, data []byte) ([]byte, uint8) {
	if len(data) != 4 {
		return nil, ExIllegalDataValue
	}
	start := int(binary.BigEndian.Uint16(data[0:2]))
	qty := int(binary.BigEndian.Uint16(data[2:4]))
	if qty < 1 || qty > 125 {
		return nil, ExIllegalDataValue
	}
	if start+qty > MaxHoldingRegisters {
		return nil, ExIllegalDataAddress
	}

	sess.recordReadTarget(fmt.Sprintf("hr:%d+%d", start, qty))

	tokenEnd := TokenRegisterBase + TokenRegisterCount
	overlapsToken := start < tokenEnd && start+qty > TokenRegisterBase
	var tokenRegs [TokenRegisterCount]uint16
	if overlapsToken {
		tok := s.mintSessionToken(sess, maintTokenSlot)
		tokenRegs = PackTokenRegisters(tok)
	}

	out := make([]byte, 1+qty*2)
	out[0] = uint8(qty * 2)
	for i := 0; i < qty; i++ {
		addr := start + i
		var val uint16
		if overlapsToken && addr >= TokenRegisterBase && addr < tokenEnd {
			val = tokenRegs[addr-TokenRegisterBase]
		} else {
			val = s.brand.holdingRegs[addr]
		}
		binary.BigEndian.PutUint16(out[1+i*2:1+i*2+2], val)
	}
	return out, 0
}

// handleReadInputRegisters implements FC 0x04 with deterministic synthetic
// industrial telemetry values.
func (s *Server) handleReadInputRegisters(sess *modbusSession, data []byte) ([]byte, uint8) {
	if len(data) != 4 {
		return nil, ExIllegalDataValue
	}
	start := int(binary.BigEndian.Uint16(data[0:2]))
	qty := int(binary.BigEndian.Uint16(data[2:4]))
	if qty < 1 || qty > 125 {
		return nil, ExIllegalDataValue
	}
	if start+qty > MaxInputRegisters {
		return nil, ExIllegalDataAddress
	}

	sess.recordReadTarget(fmt.Sprintf("ir:%d+%d", start, qty))

	out := make([]byte, 1+qty*2)
	out[0] = uint8(qty * 2)
	for i := 0; i < qty; i++ {
		binary.BigEndian.PutUint16(out[1+i*2:1+i*2+2], s.brand.inputRegs[start+i])
	}
	return out, 0
}

// handleWriteSingleCoil implements FC 0x05 with single-connection ephemeral
// tracking (cleared on exit), zero cross-connection contamination, and standard
// Modbus confirmation echo [addrHi, addrLo, valHi, valLo].
func (s *Server) handleWriteSingleCoil(sess *modbusSession, data []byte) ([]byte, uint8) {
	if len(data) != 4 {
		return nil, ExIllegalDataValue
	}
	addr := binary.BigEndian.Uint16(data[0:2])
	val := binary.BigEndian.Uint16(data[2:4])
	if val != 0x0000 && val != 0xFF00 {
		return nil, ExIllegalDataValue
	}
	if int(addr) >= MaxCoils {
		return nil, ExIllegalDataAddress
	}

	if val == 0xFF00 {
		sess.tempCoils[addr] = 1
	} else {
		sess.tempCoils[addr] = 0
	}
	sess.probe.WriteAttempted = true
	sess.recordWriteTarget(fmt.Sprintf("wcoil:%d=%d", addr, val))

	out := make([]byte, 4)
	copy(out, data)
	return out, 0
}

// handleWriteSingleRegister implements FC 0x06 with single-connection ephemeral
// tracking (cleared on exit), zero cross-connection contamination, and standard
// Modbus confirmation echo [addrHi, addrLo, valHi, valLo]. FC 0x03 never reads
// from sess.tempRegs so arbitrary attacker bytes cannot be reflected across
// multi-register reads.
func (s *Server) handleWriteSingleRegister(sess *modbusSession, data []byte) ([]byte, uint8) {
	if len(data) != 4 {
		return nil, ExIllegalDataValue
	}
	addr := binary.BigEndian.Uint16(data[0:2])
	val := binary.BigEndian.Uint16(data[2:4])
	if int(addr) >= MaxHoldingRegisters {
		return nil, ExIllegalDataAddress
	}

	sess.tempRegs[addr] = val
	sess.probe.WriteAttempted = true
	sess.recordWriteTarget(fmt.Sprintf("wreg:%d=%d", addr, val))

	out := make([]byte, 4)
	copy(out, data)
	return out, 0
}

// handleWriteMultipleCoils implements FC 0x0F with strict validation, zero
// payload retention/echo, and immediate memory clearing.
func (s *Server) handleWriteMultipleCoils(sess *modbusSession, data []byte) ([]byte, uint8) {
	if len(data) < 5 {
		return nil, ExIllegalDataValue
	}
	start := int(binary.BigEndian.Uint16(data[0:2]))
	qty := int(binary.BigEndian.Uint16(data[2:4]))
	bc := int(data[4])
	if qty < 1 || qty > 1968 {
		return nil, ExIllegalDataValue
	}
	if bc != (qty+7)/8 || len(data)-5 != bc {
		return nil, ExIllegalDataValue
	}
	if start+qty > MaxCoils {
		return nil, ExIllegalDataAddress
	}

	payload := data[5:]
	defer clear(payload)

	sess.probe.WriteAttempted = true
	sess.recordWriteTarget(fmt.Sprintf("wcoils:%d+%d", start, qty))

	out := make([]byte, 4)
	copy(out, data[0:4])
	return out, 0
}

// handleWriteMultipleRegisters implements FC 0x10. It validates bounds, scans
// the written register bytes in memory for cross-channel HoneyToken redemption
// or forgery, strictly never retains raw written bytes in Probe, and zeroes
// the payload immediately via defer clear.
func (s *Server) handleWriteMultipleRegisters(sess *modbusSession, unitID uint8, data []byte) ([]byte, uint8) {
	if len(data) < 5 {
		return nil, ExIllegalDataValue
	}
	start := int(binary.BigEndian.Uint16(data[0:2]))
	qty := int(binary.BigEndian.Uint16(data[2:4]))
	bc := int(data[4])
	if qty < 1 || qty > 123 {
		return nil, ExIllegalDataValue
	}
	if bc != qty*2 || len(data)-5 != bc {
		return nil, ExIllegalDataValue
	}
	if start+qty > MaxHoldingRegisters {
		return nil, ExIllegalDataAddress
	}

	payload := data[5:]
	defer clear(payload)

	sess.probe.WriteAttempted = true
	sess.recordWriteTarget(fmt.Sprintf("wregs:%d+%d", start, qty))

	if len(payload) > 0 && !sess.probe.TokenRedeemed {
		n := min(len(payload), maxTokenScanBytes)
		if cap(sess.scanScratch) < n {
			clear(sess.scanScratch)
			sess.scanScratch = make([]byte, n)
		} else {
			sess.scanScratch = sess.scanScratch[:n]
		}
		copy(sess.scanScratch, payload[:n])
		s.scanBytesForTokens(sess, unitID, sess.scanScratch)
		clear(sess.scanScratch)
	}

	out := make([]byte, 4)
	copy(out, data[0:4])
	return out, 0
}

// handleReadDeviceID implements FC 0x2B / MEI 0x0E (Read Device Identification).
// It emits up to 7 world-branded objects (0x00..0x06), embedding
// "maint_tok=" + ch42Tok in object 0x06 whenever 0x06 is included in the
// response. Total PDU length is strictly guaranteed <= 249B <= MaxPDULen (253B).
func (s *Server) handleReadDeviceID(sess *modbusSession, data []byte) ([]byte, uint8) {
	if len(data) != 3 {
		return nil, ExIllegalDataValue
	}
	meiType := data[0]
	code := data[1]
	objID := data[2]

	if meiType != MEITypeReadDeviceID {
		return nil, ExIllegalFunction
	}
	if code < DevIDCodeBasic || code > DevIDCodeIndividual {
		return nil, ExIllegalDataValue
	}
	if code == DevIDCodeBasic && objID > 2 {
		return nil, ExIllegalDataAddress
	}
	if objID > 6 {
		return nil, ExIllegalDataAddress
	}

	sess.probe.DeviceIDProbed = true

	var startObj, endObj uint8
	switch code {
	case DevIDCodeBasic:
		startObj, endObj = objID, 2
	case DevIDCodeRegular, DevIDCodeExtended:
		startObj, endObj = objID, 6
	case DevIDCodeIndividual:
		startObj, endObj = objID, objID
	}

	objs := s.brand.deviceProfile
	if startObj <= 6 && endObj >= 6 {
		ch42Tok := s.mintSessionToken(sess, maintTokenSlot)
		appVal := "maint_tok=" + ch42Tok
		if len(appVal) > maxUserAppBytes {
			appVal = appVal[:maxUserAppBytes]
		}
		objs[6] = appVal
	}

	count := int(endObj-startObj) + 1
	out := make([]byte, 0, 6+count*34)
	out = append(out,
		MEITypeReadDeviceID,
		code,
		ConformityLevelRegular,
		0x00, // MoreFollows = 0x00 (all objects fit in a single <=249B PDU)
		0x00, // NextObjectID = 0x00
		uint8(count),
	)
	for id := startObj; id <= endObj; id++ {
		val := objs[id]
		out = append(out, id, uint8(len(val)))
		out = append(out, val...)
	}
	return out, 0
}

// --- Cross-Channel HoneyToken Scanning & Session-Idempotent Minting ---

func (s *Server) scanBytesForTokens(sess *modbusSession, unitID uint8, raw []byte) {
	if len(raw) == 0 || sess.probe.TokenRedeemed {
		return
	}
	if len(raw) > maxTokenScanBytes {
		raw = raw[:maxTokenScanBytes]
	}
	s.scanTextForTokens(sess, unitID, string(raw))
}

func (s *Server) scanTextForTokens(sess *modbusSession, unitID uint8, raw string) {
	if raw == "" || sess.probe.TokenRedeemed {
		return
	}
	cands := extractTokenCandidates(s.brand.worldPrefix, raw)
	var forged bool
	for _, cand := range cands {
		valid, looksForged := s.verifyTokenCandidate(cand, sess, unitID)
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

func (s *Server) verifyTokenCandidate(candidate string, sess *modbusSession, unitID uint8) (valid, looksForged bool) {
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
		probe.RedeemedWorker = "modbus-client/unit-" + strconv.Itoa(int(unitID))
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

func (s *Server) mintSessionToken(sess *modbusSession, slot string) string {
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
		tag := "modbus-placeholder|" + ip + "|" + campaignID + "|" + slot
		if attempt > 0 {
			tag += "|" + strconv.Itoa(attempt)
		}
		sum := s.deriveHash(tag)
		body := base64.RawURLEncoding.EncodeToString(sum[:24])
		if !containsOpSecBannedWord(body) {
			return s.brand.tokenPrefix + "_" + body
		}
	}
	sum := s.deriveHash("modbus-placeholder|" + ip + "|" + campaignID + "|" + slot)
	return s.brand.tokenPrefix + "_" + hex.EncodeToString(sum[:16])
}

func (s *Server) deriveFallbackCampaignID(ip string) string {
	sum := s.deriveHash("modbus-cid|" + ip)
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
		return "modbus"
	}
	return "unknown"
}

func extractTokenCandidates(prefix, raw string) []string {
	if raw == "" {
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

	// 1. Scan printable ASCII runs (preserves cookie "k=tok" and "Bearer tok"
	//    even when surrounded by binary register bytes or trailing NUL padding).
	runStart := 0
	for i := 0; i <= len(raw) && len(out) < maxTokenCandidates; i++ {
		if i == len(raw) || raw[i] < 0x20 || raw[i] > 0x7e {
			if i > runStart {
				seg := strings.TrimSpace(raw[runStart:i])
				if seg != "" {
					if looksLikeTokenCandidate(prefix, seg) || strings.Contains(seg, "=") {
						add(seg)
					}
					if len(seg) > 7 && strings.EqualFold(seg[:7], "bearer ") {
						add(seg[7:])
					}
				}
			}
			runStart = i + 1
		}
	}

	// 2. Scan fine-grained token segments split on punctuation, whitespace,
	//    and non-printable bytes (extracts tokens from "MAINT:<tok>",
	//    "maint_tok=<tok>", JSON, or binary-framed register blocks).
	start := 0
	for i := 0; i <= len(raw) && len(out) < maxTokenCandidates; i++ {
		if i == len(raw) || isTokenSplitByte(raw[i]) {
			if i > start {
				seg := raw[start:i]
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
	if c < 0x20 || c > 0x7e {
		return true
	}
	switch c {
	case ' ', '"', '\'', '{', '}', '[', ']', '(', ')', '<', '>', ',', ';', ':', '=', '/', '\\', '@', '?', '&', '#':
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

func sanitizeASCII(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	buf := make([]byte, 0, min(len(raw), maxBytes))
	for i := 0; i < len(raw) && len(buf) < maxBytes; i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			buf = append(buf, c)
		}
	}
	return strings.TrimSpace(string(buf))
}

func sanitizeSlug(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	buf := make([]byte, 0, min(len(raw), maxBytes))
	for i := 0; i < len(raw) && len(buf) < maxBytes; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			buf = append(buf, c)
		}
	}
	return strings.Trim(string(buf), "-")
}

func sanitizeDomain(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	buf := make([]byte, 0, min(len(raw), maxBytes))
	for i := 0; i < len(raw) && len(buf) < maxBytes; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			buf = append(buf, c)
		}
	}
	return strings.Trim(string(buf), ".-")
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
	return sanitizeField(addr.String(), maxRecordedAddrBytes)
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

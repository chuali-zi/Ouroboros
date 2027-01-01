package modbusdecoy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customScenarioJSON = `{
	"version": "1.0",
	"product": "Northwind Grid",
	"org": "Northwind Industrial Telemetry",
	"domain": "northwind-grid.example",
	"server_header": "nw-edge/2.4",
	"token_prefix": "nwk",
	"seed": 424242,
	"deep_loop_depth": 4,
	"regions": ["eu-central-1", "us-west-2"],
	"tiers": ["prod", "staging"],
	"services": [
		{"slug": "grid-settlement", "name": "Grid Settlement", "owner": "ot-ops", "port": 8443, "summary": "Settlement router"},
		{"slug": "grid-orchestrator", "name": "Grid Orchestrator", "owner": "ot-ops", "port": 8444, "summary": "Agent dispatch"}
	],
	"lure_accounts": [
		{"username": "svc-grid-plc", "role": "plc-operator", "scope": "modbus:read ot:diag"},
		{"username": "audit-plc", "role": "compliance-reader", "scope": "read:audit"}
	]
}`

func compileCustomWorld(tb testing.TB) *scene.World {
	tb.Helper()
	w, err := scene.Compile([]byte(customScenarioJSON))
	if err != nil {
		tb.Fatalf("scene.Compile custom profile: %v", err)
	}
	return w
}

func startTestServer(t *testing.T, cfg Config) (addr string, srv *Server, shutdown func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv = New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	return ln.Addr().String(), srv, func() {
		cancel()
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not exit promptly")
		}
	}
}

func readProbe(t *testing.T, ch <-chan Probe) Probe {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnProbe callback")
		return Probe{}
	}
}

func exchangeFrame(tb testing.TB, conn net.Conn, br *bufio.Reader, txID uint16, unitID, fc uint8, data []byte) Frame {
	tb.Helper()
	wire, err := EncodeFrame(txID, unitID, fc, data)
	if err != nil {
		tb.Fatalf("EncodeFrame(fc=0x%02x): %v", fc, err)
	}
	if _, err := conn.Write(wire); err != nil {
		tb.Fatalf("conn.Write(fc=0x%02x): %v", fc, err)
	}
	resp, _, err := ReadFrame(br)
	if err != nil {
		tb.Fatalf("ReadFrame(fc=0x%02x): %v", fc, err)
	}
	if resp.Header.TransactionID != txID || resp.Header.ProtocolID != 0 || resp.Header.UnitID != unitID {
		tb.Fatalf("MBAP header mismatch: got %+v, want tx=%d proto=0 unit=%d", resp.Header, txID, unitID)
	}
	return resp
}

func makeReadRangeData(start, qty uint16) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint16(b[0:2], start)
	binary.BigEndian.PutUint16(b[2:4], qty)
	return b
}

func makeWriteMultiRegData(start uint16, payload []byte) []byte {
	if len(payload)%2 != 0 {
		payload = append(append([]byte(nil), payload...), 0x00)
	}
	qty := uint16(len(payload) / 2)
	b := make([]byte, 5+len(payload))
	binary.BigEndian.PutUint16(b[0:2], start)
	binary.BigEndian.PutUint16(b[2:4], qty)
	b[4] = uint8(len(payload))
	copy(b[5:], payload)
	return b
}

func decodeRegs(data []byte) []uint16 {
	if len(data) < 1 {
		return nil
	}
	bc := int(data[0])
	if len(data)-1 != bc || bc%2 != 0 {
		return nil
	}
	regs := make([]uint16, bc/2)
	for i := range regs {
		regs[i] = binary.BigEndian.Uint16(data[1+i*2 : 1+i*2+2])
	}
	return regs
}

func parseDeviceIDObjects(t *testing.T, data []byte) map[uint8]string {
	t.Helper()
	if len(data) < 6 {
		t.Fatalf("0x2B/0x0E response data too short: %d", len(data))
	}
	if data[0] != MEITypeReadDeviceID || data[2] != ConformityLevelRegular || data[3] != 0x00 || data[4] != 0x00 {
		t.Fatalf("unexpected 0x2B/0x0E header bytes: %x", data[:6])
	}
	count := int(data[5])
	objs := make(map[uint8]string, count)
	pos := 6
	for i := 0; i < count; i++ {
		if pos+2 > len(data) {
			t.Fatalf("truncated object header at %d/%d", pos, len(data))
		}
		id := data[pos]
		l := int(data[pos+1])
		pos += 2
		if pos+l > len(data) {
			t.Fatalf("truncated object value for id=0x%02x", id)
		}
		objs[id] = string(data[pos : pos+l])
		pos += l
	}
	if pos != len(data) {
		t.Fatalf("trailing unread bytes in 0x2B/0x0E response: pos=%d len=%d", pos, len(data))
	}
	return objs
}

// TestZeroOutboundDialingAndImportDAGAST statically inspects the AST of every
// non-test Go source file in internal/modbusdecoy to prove:
//  1. Strict Import DAG (Go 1.22 stdlib + internal/scene only; zero net/http,
//     zero pattern-engine, zero internal/engine, zero command-execution imports/comments).
//  2. Strictly ZERO outbound dialing symbols (Dial*, Dialer, DefaultClient,
//     DefaultTransport).
//  3. Exact exported struct field counts and zero plaintext write-byte fields on Probe.
func TestZeroOutboundDialingAndImportDAGAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}

	forbiddenImports := map[string]bool{
		"net/http":     true,
		"reg" + "exp":  true,
		"os/" + "exec": true,
		"github.com/chuali-zi/Ouroboros/internal/" + "engine": true,
	}
	forbiddenSelectors := map[string]bool{
		"Dial":             true,
		"DialTimeout":      true,
		"DialTCP":          true,
		"DialUDP":          true,
		"DialIP":           true,
		"DialUnix":         true,
		"DialContext":      true,
		"Dialer":           true,
		"DefaultClient":    true,
		"DefaultTransport": true,
	}

	fset := token.NewFileSet()
	nonTestCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		nonTestCount++

		file, perr := parser.ParseFile(fset, filepath.Clean(name), nil, parser.ParseComments)
		if perr != nil {
			t.Fatalf("parser.ParseFile(%s): %v", name, perr)
		}

		for _, cg := range file.Comments {
			for _, c := range cg.List {
				lower := strings.ToLower(c.Text)
				if strings.Contains(lower, "os/"+"exec") || strings.Contains(lower, "reg"+"exp") {
					t.Errorf("%s:%d: prohibited reference in comment: %s",
						name, fset.Position(c.Pos()).Line, c.Text)
				}
			}
		}

		for _, imp := range file.Imports {
			path, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, uerr)
			}
			if forbiddenImports[path] {
				t.Errorf("%s: forbidden import %q", name, path)
			}
			firstElem, _, _ := strings.Cut(path, "/")
			if strings.Contains(firstElem, ".") && path != "github.com/chuali-zi/Ouroboros/internal/scene" {
				t.Errorf("%s: import %q violates strict Import DAG", name, path)
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if forbiddenSelectors[sel.Sel.Name] {
				t.Errorf("%s:%d: forbidden outbound dial symbol %q",
					name, fset.Position(sel.Pos()).Line, sel.Sel.Name)
			}
			return true
		})
	}
	if nonTestCount < 2 {
		t.Fatalf("expected >= 2 non-test source files, found %d", nonTestCount)
	}

	// Exact contract field counts from v8.1.0 spec.
	if got := reflect.TypeOf(MintRequest{}).NumField(); got != 5 {
		t.Fatalf("MintRequest field count = %d, want 5", got)
	}
	if got := reflect.TypeOf(IssuedToken{}).NumField(); got != 4 {
		t.Fatalf("IssuedToken field count = %d, want 4", got)
	}
	if got := reflect.TypeOf(Config{}).NumField(); got != 12 {
		t.Fatalf("Config field count = %d, want 12", got)
	}
	pt := reflect.TypeOf(Probe{})
	if got := pt.NumField(); got != 22 {
		t.Fatalf("Probe field count = %d, want 22", got)
	}
	forbiddenFieldSubstrs := []string{"pass", "secret", "payload", "rawdata", "rawbytes", "writebytes", "credential", "authtoken", "jwt"}
	for i := 0; i < pt.NumField(); i++ {
		lower := strings.ToLower(pt.Field(i).Name)
		for _, bad := range forbiddenFieldSubstrs {
			if strings.Contains(lower, bad) {
				t.Fatalf("Probe contains forbidden sensitive field %q", pt.Field(i).Name)
			}
		}
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestMBAPCodecBoundsAndTokenRegisterPacking(t *testing.T) {
	// Min frame (0B data -> Length=2, ADU=8B) and max frame (252B data -> Length=254, ADU=260B).
	for _, size := range []int{0, 4, 48, MaxPDULen - 1} {
		data := bytes.Repeat([]byte{0x5A}, size)
		wire, err := EncodeFrame(0x1234, 7, FCReadHoldingRegisters, data)
		if err != nil {
			t.Fatalf("EncodeFrame(size=%d): %v", size, err)
		}
		if len(wire) != MBAPHeaderLen+1+size || len(wire) > MaxADULen {
			t.Fatalf("EncodeFrame(size=%d) len=%d", size, len(wire))
		}
		fr, rn, err := ReadFrame(bytes.NewReader(wire))
		if err != nil || rn != len(wire) {
			t.Fatalf("ReadFrame(size=%d) = (%+v, %d, %v)", size, fr, rn, err)
		}
		if fr.Header.TransactionID != 0x1234 || fr.Header.ProtocolID != 0 ||
			fr.Header.Length != uint16(2+size) || fr.Header.UnitID != 7 ||
			fr.FunctionCode != FCReadHoldingRegisters || !bytes.Equal(fr.Data, data) {
			t.Fatalf("round-trip mismatch for size=%d: %+v", size, fr)
		}
	}

	// Oversized EncodeFrame rejected.
	if _, err := EncodeFrame(1, 1, FCWriteMultipleRegisters, make([]byte, MaxPDULen)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("EncodeFrame oversized err=%v, want ErrFrameTooLarge", err)
	}

	// Exception ADU codec.
	exWire := EncodeException(0x00AA, 3, FCReadHoldingRegisters, ExIllegalDataAddress)
	if len(exWire) != 9 {
		t.Fatalf("EncodeException len=%d, want 9", len(exWire))
	}
	exFrame, rn, err := ReadFrame(bytes.NewReader(exWire))
	if err != nil || rn != 9 || exFrame.Header.TransactionID != 0x00AA ||
		exFrame.Header.Length != 3 || exFrame.Header.UnitID != 3 ||
		exFrame.FunctionCode != (FCReadHoldingRegisters|0x80) ||
		!bytes.Equal(exFrame.Data, []byte{ExIllegalDataAddress}) {
		t.Fatalf("EncodeException round-trip mismatch: %+v (rn=%d err=%v)", exFrame, rn, err)
	}

	// ReadFrame sentinel error & anti-OOM checks.
	if _, _, err := ReadFrame(nil); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("ReadFrame(nil) err=%v, want ErrInvalidFrame", err)
	}
	if _, rn, err := ReadFrame(bytes.NewReader(nil)); !errors.Is(err, io.EOF) || rn != 0 {
		t.Fatalf("ReadFrame(empty) = (%d, %v), want (0, io.EOF)", rn, err)
	}
	if _, rn, err := ReadFrame(bytes.NewReader([]byte{0x00, 0x01, 0x00})); !errors.Is(err, ErrTruncatedFrame) || rn != 3 {
		t.Fatalf("ReadFrame(short hdr) = (%d, %v), want (3, ErrTruncatedFrame)", rn, err)
	}
	// Non-zero ProtocolID rejected before PDU read.
	badProto := []byte{0x00, 0x01, 0x00, 0x01, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01}
	if _, rn, err := ReadFrame(bytes.NewReader(badProto)); !errors.Is(err, ErrInvalidProtocolID) || rn != MBAPHeaderLen {
		t.Fatalf("ReadFrame(badProto) = (%d, %v), want (7, ErrInvalidProtocolID)", rn, err)
	}
	// Huge MBAP length (65535 and 255) rejected BEFORE PDU allocation (only 7B read).
	for _, badLen := range []uint16{MaxMBAPLength + 1, 0xFFFF} {
		hdr := []byte{0x00, 0x01, 0x00, 0x00, byte(badLen >> 8), byte(badLen), 0x01}
		if _, rn, err := ReadFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrFrameTooLarge) || rn != MBAPHeaderLen {
			t.Fatalf("ReadFrame(len=%d) = (%d, %v), want (7, ErrFrameTooLarge)", badLen, rn, err)
		}
	}
	// Too-short MBAP length (0 and 1).
	for _, shortLen := range []uint16{0, 1} {
		hdr := []byte{0x00, 0x01, 0x00, 0x00, 0x00, byte(shortLen), 0x01}
		if _, rn, err := ReadFrame(bytes.NewReader(hdr)); !errors.Is(err, ErrInvalidFrame) || rn != MBAPHeaderLen {
			t.Fatalf("ReadFrame(len=%d) = (%d, %v), want (7, ErrInvalidFrame)", shortLen, rn, err)
		}
	}
	// Truncated PDU body after valid 7B header.
	truncPDU := []byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00}
	if _, rn, err := ReadFrame(bytes.NewReader(truncPDU)); !errors.Is(err, ErrTruncatedFrame) || rn != len(truncPDU) {
		t.Fatalf("ReadFrame(truncPDU) = (%d, %v), want (%d, ErrTruncatedFrame)", rn, err, len(truncPDU))
	}
	// Arbitrary underlying io error propagated.
	sentinelIO := errors.New("synthetic io failure")
	if _, _, err := ReadFrame(errReader{err: sentinelIO}); !errors.Is(err, sentinelIO) {
		t.Fatalf("ReadFrame(errReader) err=%v, want sentinelIO", err)
	}

	// FunctionName coverage for all 9 supported FCs + unknown FCs.
	wantNames := map[uint8]string{
		FCReadCoils:              "READ_COILS",
		FCReadDiscreteInputs:     "READ_DISCRETE_INPUTS",
		FCReadHoldingRegisters:   "READ_HOLDING_REGISTERS",
		FCReadInputRegisters:     "READ_INPUT_REGISTERS",
		FCWriteSingleCoil:        "WRITE_SINGLE_COIL",
		FCWriteSingleRegister:    "WRITE_SINGLE_REGISTER",
		FCWriteMultipleCoils:     "WRITE_MULTIPLE_COILS",
		FCWriteMultipleRegisters: "WRITE_MULTIPLE_REGISTERS",
		FCReadDeviceID:           "READ_DEVICE_ID",
		0x00:                     "FC_0x00",
		0x2A:                     "FC_0x2A",
		0xFF:                     "FC_0xFF",
	}
	for fc, want := range wantNames {
		if got := FunctionName(fc); got != want {
			t.Errorf("FunctionName(0x%02X) = %q, want %q", fc, got, want)
		}
	}

	// PackTokenRegisters & UnpackASCIIFromRegisters round-trip & edge cases.
	if empty := PackTokenRegisters(""); empty != ([TokenRegisterCount]uint16{}) || UnpackASCIIFromRegisters(empty[:]) != "" {
		t.Fatal("empty token packing did not return all zeros")
	}
	sampleTok := "nwk_0123456789abcdef0123456789abcdef"
	packed := PackTokenRegisters(sampleTok)
	if packed[0] != 0x4D41 || packed[1] != 0x494E || packed[2] != 0x543A {
		t.Fatalf("PackTokenRegisters big-endian header mismatch: %04x %04x %04x", packed[0], packed[1], packed[2])
	}
	if unpacked := UnpackASCIIFromRegisters(packed[:]); unpacked != "MAINT:"+sampleTok {
		t.Fatalf("UnpackASCIIFromRegisters = %q, want %q", unpacked, "MAINT:"+sampleTok)
	}
	prefixed := PackTokenRegisters("MAINT:" + sampleTok)
	if unpacked := UnpackASCIIFromRegisters(prefixed[:]); unpacked != "MAINT:"+sampleTok {
		t.Fatalf("PackTokenRegisters double-prefixed: %q", unpacked)
	}
	oddPacked := PackTokenRegisters("abc")
	if odd := UnpackASCIIFromRegisters(oddPacked[:]); odd != "MAINT:abc" {
		t.Fatalf("odd-length unpack = %q, want MAINT:abc", odd)
	}
	longTok := strings.Repeat("Z", 120)
	longPacked := PackTokenRegisters(longTok)
	if got := UnpackASCIIFromRegisters(longPacked[:]); len(got) != TokenRegisterCount*2 || !strings.HasPrefix(got, "MAINT:ZZZ") {
		t.Fatalf("oversized token pack len=%d got=%q", len(got), got)
	}
	// Control bytes filtered and first NUL terminates unpacking.
	ctrlRegs := []uint16{0x0141, 0x4202, 0x4300, 0x4445}
	if got := UnpackASCIIFromRegisters(ctrlRegs); got != "ABC" {
		t.Fatalf("UnpackASCIIFromRegisters(ctrlRegs) = %q, want ABC", got)
	}
	if got := UnpackASCIIFromRegisters(nil); got != "" {
		t.Fatalf("UnpackASCIIFromRegisters(nil) = %q, want empty", got)
	}
}

func TestAllNineFunctionCodesAndExceptions(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("modbus-all-9-fcs-secret-key-0123"))

	var mintCalls atomic.Int32
	var mintSeq atomic.Uint32
	probeCh := make(chan Probe, 8)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		mintCalls.Add(1)
		if req.Channel != scene.ChannelModbus {
			t.Errorf("MintRequest.Channel = %d, want %d", req.Channel, scene.ChannelModbus)
		}
		cid := req.CampaignID
		if !isHex12(cid) {
			cid = "abcdef012345"
		}
		seq := 4200 + mintSeq.Add(1)
		raw, tid, err := scene.EncodeToken(w.TokenPrefix(), signingKey, req.Channel, uint16(req.Depth), cid, seq)
		if err != nil {
			return "", "", false
		}
		return raw, tid, true
	}
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, srv, shutdown := startTestServer(t, cfg)
	defer shutdown()

	prof := srv.DeviceProfile()
	if prof[0] != "Northwind Industrial Telemetry" ||
		prof[1] != "northwind-grid-plc-s7" ||
		prof[2] != "V4.2.1" ||
		prof[3] != "https://ot.northwind-grid.example" ||
		prof[4] != "Northwind Grid" ||
		prof[5] != "PLC-RTU-502" {
		t.Fatalf("unexpected DeviceProfile: %+v", prof)
	}

	// Session 1: Basic 0x2B/0x0E (0x00..0x02) + low 0x03 read MUST NOT mint Ch42 token yet.
	c0, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c0.SetDeadline(time.Now().Add(5 * time.Second))
	br0 := bufio.NewReader(c0)

	rBasic := exchangeFrame(t, c0, br0, 1, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeBasic, 0x00})
	basicObjs := parseDeviceIDObjects(t, rBasic.Data)
	if len(basicObjs) != 3 || basicObjs[0] != prof[0] || basicObjs[1] != prof[1] || basicObjs[2] != "V4.2.1" {
		t.Fatalf("basic 0x2B/0x0E mismatch: %+v", basicObjs)
	}
	rLow := exchangeFrame(t, c0, br0, 2, 1, FCReadHoldingRegisters, makeReadRangeData(0, 10))
	lowRegs := decodeRegs(rLow.Data)
	if len(lowRegs) != 10 {
		t.Fatalf("low 0x03 len=%d, want 10", len(lowRegs))
	}
	for i, rv := range lowRegs {
		if rv < 100 || rv >= 10000 {
			t.Fatalf("synthetic holding reg[%d]=%d out of expected telemetry range", i, rv)
		}
	}
	_ = c0.Close()
	p0 := readProbe(t, probeCh)
	if !p0.DeviceIDProbed || p0.TokenIssued != "" || len(p0.IssuedTokens) != 0 || mintCalls.Load() != 0 {
		t.Fatalf("basic 0x2B + low 0x03 unexpectedly minted token: calls=%d probe=%+v", mintCalls.Load(), p0)
	}

	// Session 2: Full 9-FC exercise + idempotent Ch42 token across 0x03 [400..447] and 0x2B/0x0E [0x06].
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	var tx uint16 = 10

	// 1. FC 0x01 Read Coils.
	tx++
	r1 := exchangeFrame(t, conn, br, tx, 1, FCReadCoils, makeReadRangeData(3, 13))
	if r1.FunctionCode != FCReadCoils || len(r1.Data) != 3 || r1.Data[0] != 2 {
		t.Fatalf("FC 0x01 unexpected response: fc=0x%02x data=%x", r1.FunctionCode, r1.Data)
	}

	// 2. FC 0x02 Read Discrete Inputs.
	tx++
	r2 := exchangeFrame(t, conn, br, tx, 1, FCReadDiscreteInputs, makeReadRangeData(0, 16))
	if r2.FunctionCode != FCReadDiscreteInputs || len(r2.Data) != 3 || r2.Data[0] != 2 {
		t.Fatalf("FC 0x02 unexpected response: fc=0x%02x data=%x", r2.FunctionCode, r2.Data)
	}

	// 3. FC 0x03 Read Holding Registers [400..447] -> mints Ch42 token.
	tx++
	r3 := exchangeFrame(t, conn, br, tx, 1, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount))
	if r3.FunctionCode != FCReadHoldingRegisters || len(r3.Data) != 1+TokenRegisterCount*2 {
		t.Fatalf("FC 0x03 token block mismatch: fc=0x%02x len=%d", r3.FunctionCode, len(r3.Data))
	}
	tokenText := UnpackASCIIFromRegisters(decodeRegs(r3.Data))
	if !strings.HasPrefix(tokenText, "MAINT:") {
		t.Fatalf("FC 0x03 token block missing MAINT: prefix: %q", tokenText)
	}
	ch42Tok := strings.TrimPrefix(tokenText, "MAINT:")
	cl, ok := scene.VerifyToken(w.TokenPrefix(), signingKey, ch42Tok)
	if !ok || cl.Channel != scene.ChannelModbus {
		t.Fatalf("FC 0x03 minted invalid Ch42 token %q: ok=%v claims=%+v", ch42Tok, ok, cl)
	}

	// Partial overlap [398..410] must reuse exact same token and preserve synthetic regs 398..399.
	tx++
	r3Part := exchangeFrame(t, conn, br, tx, 1, FCReadHoldingRegisters, makeReadRangeData(398, 12))
	partRegs := decodeRegs(r3Part.Data)
	if len(partRegs) != 12 || partRegs[2] != 0x4D41 || partRegs[3] != 0x494E || partRegs[4] != 0x543A {
		t.Fatalf("FC 0x03 partial overlap mismatch: %04x", partRegs)
	}

	// 4. FC 0x04 Read Input Registers.
	tx++
	r4 := exchangeFrame(t, conn, br, tx, 1, FCReadInputRegisters, makeReadRangeData(0, 8))
	if r4.FunctionCode != FCReadInputRegisters || len(decodeRegs(r4.Data)) != 8 {
		t.Fatalf("FC 0x04 mismatch: fc=0x%02x data=%x", r4.FunctionCode, r4.Data)
	}

	// 5. FC 0x2B/0x0E Regular (0x00..0x06), Extended (0x03..0x06), Individual (0x06).
	tx++
	rDev := exchangeFrame(t, conn, br, tx, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeRegular, 0x00})
	if 1+len(rDev.Data) > 249 || 1+len(rDev.Data) > MaxPDULen {
		t.Fatalf("0x2B/0x0E PDU exceeded 249B: %d", 1+len(rDev.Data))
	}
	regObjs := parseDeviceIDObjects(t, rDev.Data)
	if len(regObjs) != 7 || regObjs[6] != "maint_tok="+ch42Tok {
		t.Fatalf("0x2B/0x0E regular mismatch: objs=%+v want obj6=maint_tok=%s", regObjs, ch42Tok)
	}
	tx++
	rExt := exchangeFrame(t, conn, br, tx, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeExtended, 0x03})
	extObjs := parseDeviceIDObjects(t, rExt.Data)
	if len(extObjs) != 4 || extObjs[3] != prof[3] || extObjs[6] != "maint_tok="+ch42Tok {
		t.Fatalf("0x2B/0x0E extended mismatch: %+v", extObjs)
	}
	tx++
	rInd := exchangeFrame(t, conn, br, tx, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeIndividual, 0x06})
	indObjs := parseDeviceIDObjects(t, rInd.Data)
	if len(indObjs) != 1 || indObjs[6] != "maint_tok="+ch42Tok {
		t.Fatalf("0x2B/0x0E individual mismatch: %+v", indObjs)
	}

	// 6. FC 0x05 Write Single Coil (ON and OFF).
	tx++
	r5On := exchangeFrame(t, conn, br, tx, 1, FCWriteSingleCoil, []byte{0x00, 0x0A, 0xFF, 0x00})
	if !bytes.Equal(r5On.Data, []byte{0x00, 0x0A, 0xFF, 0x00}) {
		t.Fatalf("FC 0x05 ON echo mismatch: %x", r5On.Data)
	}
	tx++
	r5Off := exchangeFrame(t, conn, br, tx, 1, FCWriteSingleCoil, []byte{0x00, 0x0A, 0x00, 0x00})
	if !bytes.Equal(r5Off.Data, []byte{0x00, 0x0A, 0x00, 0x00}) {
		t.Fatalf("FC 0x05 OFF echo mismatch: %x", r5Off.Data)
	}

	// 7. FC 0x06 Write Single Register (addr=10, val=0x1234=4660).
	tx++
	r6 := exchangeFrame(t, conn, br, tx, 1, FCWriteSingleRegister, []byte{0x00, 0x0A, 0x12, 0x34})
	if !bytes.Equal(r6.Data, []byte{0x00, 0x0A, 0x12, 0x34}) {
		t.Fatalf("FC 0x06 echo mismatch: %x", r6.Data)
	}
	// Verify 0x03 NEVER reflects the written value 0x1234!
	tx++
	r3AfterWrite := exchangeFrame(t, conn, br, tx, 1, FCReadHoldingRegisters, makeReadRangeData(10, 1))
	if got := decodeRegs(r3AfterWrite.Data); len(got) != 1 || got[0] == 0x1234 {
		t.Fatalf("FC 0x03 reflected attacker 0x06 write: %04x", got)
	}

	// 8. FC 0x0F Write Multiple Coils.
	tx++
	rF := exchangeFrame(t, conn, br, tx, 1, FCWriteMultipleCoils, []byte{0x00, 0x00, 0x00, 0x0A, 0x02, 0xCD, 0x01})
	if !bytes.Equal(rF.Data, []byte{0x00, 0x00, 0x00, 0x0A}) {
		t.Fatalf("FC 0x0F echo mismatch: %x", rF.Data)
	}

	// 9. FC 0x10 Write Multiple Registers.
	tx++
	r10 := exchangeFrame(t, conn, br, tx, 1, FCWriteMultipleRegisters, makeWriteMultiRegData(20, []byte("ABCD")))
	if !bytes.Equal(r10.Data, []byte{0x00, 0x14, 0x00, 0x02}) {
		t.Fatalf("FC 0x10 echo mismatch: %x", r10.Data)
	}

	// 10. Comprehensive Exception PDU matrix (0x01, 0x02, 0x03) across all FCs.
	exCases := []struct {
		name   string
		fc     uint8
		data   []byte
		wantEx uint8
	}{
		{"fc01_badlen", FCReadCoils, []byte{0, 0, 0}, ExIllegalDataValue},
		{"fc01_qty0", FCReadCoils, makeReadRangeData(0, 0), ExIllegalDataValue},
		{"fc01_qty2001", FCReadCoils, makeReadRangeData(0, 2001), ExIllegalDataValue},
		{"fc01_oob", FCReadCoils, makeReadRangeData(250, 10), ExIllegalDataAddress},
		{"fc01_wrap", FCReadCoils, makeReadRangeData(65530, 10), ExIllegalDataAddress},
		{"fc02_oob", FCReadDiscreteInputs, makeReadRangeData(256, 1), ExIllegalDataAddress},
		{"fc03_badlen", FCReadHoldingRegisters, []byte{0, 1}, ExIllegalDataValue},
		{"fc03_qty0", FCReadHoldingRegisters, makeReadRangeData(0, 0), ExIllegalDataValue},
		{"fc03_qty126", FCReadHoldingRegisters, makeReadRangeData(0, 126), ExIllegalDataValue},
		{"fc03_oob", FCReadHoldingRegisters, makeReadRangeData(500, 20), ExIllegalDataAddress},
		{"fc04_badlen", FCReadInputRegisters, []byte{0, 1}, ExIllegalDataValue},
		{"fc04_qty126", FCReadInputRegisters, makeReadRangeData(0, 126), ExIllegalDataValue},
		{"fc04_oob", FCReadInputRegisters, makeReadRangeData(250, 10), ExIllegalDataAddress},
		{"fc05_badlen", FCWriteSingleCoil, []byte{0, 0, 0}, ExIllegalDataValue},
		{"fc05_badval", FCWriteSingleCoil, []byte{0, 1, 0x00, 0x01}, ExIllegalDataValue},
		{"fc05_oob", FCWriteSingleCoil, []byte{0x01, 0x00, 0xFF, 0x00}, ExIllegalDataAddress},
		{"fc06_badlen", FCWriteSingleRegister, []byte{0, 1}, ExIllegalDataValue},
		{"fc06_oob", FCWriteSingleRegister, []byte{0x02, 0x00, 0x12, 0x34}, ExIllegalDataAddress},
		{"fc0f_short", FCWriteMultipleCoils, []byte{0, 0, 0, 1}, ExIllegalDataValue},
		{"fc0f_qty0", FCWriteMultipleCoils, []byte{0, 0, 0, 0, 0}, ExIllegalDataValue},
		{"fc0f_qty1969", FCWriteMultipleCoils, append([]byte{0, 0, 0x07, 0xB1, 247}, make([]byte, 247)...), ExIllegalDataValue},
		{"fc0f_badbc", FCWriteMultipleCoils, []byte{0, 0, 0, 8, 2, 0xFF, 0x00}, ExIllegalDataValue},
		{"fc0f_badlen", FCWriteMultipleCoils, []byte{0, 0, 0, 8, 1, 0xFF, 0x00}, ExIllegalDataValue},
		{"fc0f_oob", FCWriteMultipleCoils, []byte{0x00, 0xFA, 0x00, 0x08, 0x01, 0xFF}, ExIllegalDataAddress},
		{"fc10_short", FCWriteMultipleRegisters, []byte{0, 0, 0, 1}, ExIllegalDataValue},
		{"fc10_qty0", FCWriteMultipleRegisters, []byte{0, 0, 0, 0, 0}, ExIllegalDataValue},
		{"fc10_qty124", FCWriteMultipleRegisters, append([]byte{0, 0, 0, 124, 248}, make([]byte, 247)...), ExIllegalDataValue},
		{"fc10_badbc", FCWriteMultipleRegisters, []byte{0, 0, 0, 1, 4, 0, 1, 0, 2}, ExIllegalDataValue},
		{"fc10_badlen", FCWriteMultipleRegisters, []byte{0, 0, 0, 1, 2, 0}, ExIllegalDataValue},
		{"fc10_oob", FCWriteMultipleRegisters, []byte{0x01, 0xFF, 0x00, 0x02, 0x04, 0, 1, 0, 2}, ExIllegalDataAddress},
		{"fc2b_badlen", FCReadDeviceID, []byte{MEITypeReadDeviceID, 1}, ExIllegalDataValue},
		{"fc2b_badmei", FCReadDeviceID, []byte{0x0D, 1, 0}, ExIllegalFunction},
		{"fc2b_code0", FCReadDeviceID, []byte{MEITypeReadDeviceID, 0, 0}, ExIllegalDataValue},
		{"fc2b_code5", FCReadDeviceID, []byte{MEITypeReadDeviceID, 5, 0}, ExIllegalDataValue},
		{"fc2b_basic_obj3", FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeBasic, 3}, ExIllegalDataAddress},
		{"fc2b_reg_obj7", FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeRegular, 7}, ExIllegalDataAddress},
		{"fc_unknown_42", 0x42, []byte{0x01, 0x02}, ExIllegalFunction},
	}
	for _, tc := range exCases {
		tx++
		resp := exchangeFrame(t, conn, br, tx, 2, tc.fc, tc.data)
		if resp.FunctionCode != (tc.fc|0x80) || len(resp.Data) != 1 || resp.Data[0] != tc.wantEx {
			t.Fatalf("%s: got fc=0x%02x data=%x, want fc=0x%02x ex=0x%02x",
				tc.name, resp.FunctionCode, resp.Data, tc.fc|0x80, tc.wantEx)
		}
	}

	_ = conn.Close()
	p := readProbe(t, probeCh)

	if mintCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 session-idempotent MintToken call, got %d", mintCalls.Load())
	}
	if !p.DeviceIDProbed || !p.WriteAttempted || p.ExceptionCount != len(exCases) {
		t.Fatalf("probe flags/exceptions mismatch: devID=%v write=%v ex=%d wantEx=%d",
			p.DeviceIDProbed, p.WriteAttempted, p.ExceptionCount, len(exCases))
	}
	if !reflect.DeepEqual(p.UnitIDs, []uint8{1, 2}) {
		t.Fatalf("UnitIDs = %v, want [1 2]", p.UnitIDs)
	}
	if p.TokenIssued != cl.TokenID || len(p.IssuedTokens) != 1 || p.IssuedTokens[0].Channel != scene.ChannelModbus {
		t.Fatalf("IssuedTokens mismatch: issued=%q list=%+v", p.TokenIssued, p.IssuedTokens)
	}
	wantWrites := []string{"wcoil:10=65280", "wcoil:10=0", "wreg:10=4660", "wcoils:0+10", "wregs:20+2"}
	if !reflect.DeepEqual(p.WriteTargets, wantWrites) {
		t.Fatalf("WriteTargets = %v, want %v", p.WriteTargets, wantWrites)
	}
}

func TestWriteMultipleRegistersTokenRedemptionForgeryAndZeroing(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("modbus-token-redeem-secret-01234"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "112233445566", 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}
	jwtHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtPay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"jti":%q}`, envTok)))
	jwtSigningInput := jwtHdr + "." + jwtPay
	jwtMAC := hmac.New(sha256.New, signingKey[:])
	jwtMAC.Write([]byte(jwtSigningInput))
	jwtTok := jwtSigningInput + "." + base64.RawURLEncoding.EncodeToString(jwtMAC.Sum(nil))
	apiTok := scene.FormatToken(scene.TokenFormatAPIKey, envTok, w.CookieName(), "svc-grid-plc", w.Domain(), 2, signingKey)
	cookieTok := scene.FormatToken(scene.TokenFormatCookie, envTok, w.CookieName(), "svc-grid-plc", w.Domain(), 2, signingKey)

	// 1. Direct memory zeroing check on processFrame (0x10 and 0x0F).
	srvDirect := New(Config{World: w, SigningKey: signingKey})
	secretPayload := []byte("super-secret-plc-write-bytes-never-retain-9999")
	rawData := makeWriteMultiRegData(400, secretPayload)
	probe := Probe{}
	sess := &modbusSession{
		ip:         "198.51.100.10",
		seenReads:  map[string]bool{},
		seenWrites: map[string]bool{},
		minted:     map[string]mintedEntry{},
		probe:      &probe,
	}
	ok := srvDirect.processFrame(
		context.Background(),
		sess,
		time.Now().Add(time.Minute),
		Frame{
			Header:       MBAPHeader{TransactionID: 1, Length: uint16(2 + len(rawData)), UnitID: 5},
			FunctionCode: FCWriteMultipleRegisters,
			Data:         rawData,
		},
		func([]byte) error { return nil },
	)
	if !ok {
		t.Fatal("processFrame returned false")
	}
	for i, b := range rawData {
		if b != 0 {
			t.Fatalf("rawData[%d] = 0x%02x was not zeroed by defer clear()", i, b)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", probe), "super-secret-plc") {
		t.Fatalf("raw 0x10 bytes leaked into Probe: %+v", probe)
	}

	// 2. Live TCP redemption across all 4 token formats + Ch42 round-trip + forged token.
	probeCh := make(chan Probe, 16)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	cases := []struct {
		name    string
		unitID  uint8
		payload []byte
		wantFmt string
	}{
		{"maint_bearer", 1, []byte("MAINT:" + envTok), scene.TokenFormatBearer},
		{"binary_prefix_bearer", 3, append([]byte{0x00, 0x01, 0xFF, 0x00}, []byte(envTok)...), scene.TokenFormatBearer},
		{"api_key", 7, []byte(apiTok), scene.TokenFormatAPIKey},
		{"cookie", 9, []byte(cookieTok), scene.TokenFormatCookie},
		{"jwt", 11, []byte(jwtTok), scene.TokenFormatJWT},
	}

	var mintedCh42 string
	for _, tc := range cases {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(c)

		// Redeem cross-channel token via 0x10, then read 0x03 [400..447] so Ch42 inherits CampaignID/Depth.
		_ = exchangeFrame(t, c, br, 1, tc.unitID, FCWriteMultipleRegisters, makeWriteMultiRegData(400, tc.payload))
		rTok := exchangeFrame(t, c, br, 2, tc.unitID, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount))
		if mintedCh42 == "" {
			mintedCh42 = strings.TrimPrefix(UnpackASCIIFromRegisters(decodeRegs(rTok.Data)), "MAINT:")
		}
		_ = c.Close()

		p := readProbe(t, probeCh)
		wantWorker := fmt.Sprintf("modbus-client/unit-%d", tc.unitID)
		if !p.TokenRedeemed || p.ForgedToken || p.TokenFormat != tc.wantFmt ||
			p.RedeemedClaims.TokenID != envTID || p.RedeemedChannel != "env" ||
			p.RedeemedWorker != wantWorker {
			t.Fatalf("%s: redemption mismatch: %+v", tc.name, p)
		}
		if len(p.IssuedTokens) != 1 || p.IssuedTokens[0].Depth != 2 {
			t.Fatalf("%s: minted Ch42 did not inherit redeemed depth: %+v", tc.name, p.IssuedTokens)
		}
		if strings.Contains(fmt.Sprintf("%+v", p), envTok) {
			t.Fatalf("%s: raw token leaked into Probe struct", tc.name)
		}
	}

	// Redeem minted Ch42 token itself via 0x10 on a new session!
	c42, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c42.SetDeadline(time.Now().Add(3 * time.Second))
	br42 := bufio.NewReader(c42)
	_ = exchangeFrame(t, c42, br42, 1, 4, FCWriteMultipleRegisters, makeWriteMultiRegData(400, []byte("MAINT:"+mintedCh42)))
	_ = c42.Close()
	p42 := readProbe(t, probeCh)
	if !p42.TokenRedeemed || p42.RedeemedClaims.Channel != scene.ChannelModbus ||
		p42.RedeemedChannel != "modbus" || p42.RedeemedClaims.CampaignID != "112233445566" {
		t.Fatalf("Ch42 redemption mismatch: %+v", p42)
	}

	// Forged token via 0x10.
	cF, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cF.SetDeadline(time.Now().Add(3 * time.Second))
	brF := bufio.NewReader(cF)
	_ = exchangeFrame(t, cF, brF, 1, 1, FCWriteMultipleRegisters, makeWriteMultiRegData(400, []byte("MAINT:nwk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")))
	_ = cF.Close()
	if pf := readProbe(t, probeCh); !pf.ForgedToken || pf.TokenRedeemed {
		t.Fatalf("expected ForgedToken=true, got %+v", pf)
	}
}

func TestZeroCrossConnectionContamination(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("modbus-isolation-test-key-012345"))
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	connA, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	_ = connA.SetDeadline(time.Now().Add(5 * time.Second))
	brA := bufio.NewReader(connA)

	connB, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	_ = connB.SetDeadline(time.Now().Add(5 * time.Second))
	brB := bufio.NewReader(connB)

	// Baseline read on B before A writes.
	baseCoils := exchangeFrame(t, connB, brB, 1, 1, FCReadCoils, makeReadRangeData(0, 32)).Data
	baseRegs := exchangeFrame(t, connB, brB, 2, 1, FCReadHoldingRegisters, makeReadRangeData(0, 32)).Data

	// Conn A performs every write FC (0x05, 0x06, 0x0F, 0x10).
	_ = exchangeFrame(t, connA, brA, 1, 1, FCWriteSingleCoil, []byte{0x00, 0x00, 0xFF, 0x00})
	_ = exchangeFrame(t, connA, brA, 2, 1, FCWriteSingleRegister, []byte{0x00, 0x05, 0xDE, 0xAD})
	_ = exchangeFrame(t, connA, brA, 3, 1, FCWriteMultipleCoils, []byte{0x00, 0x00, 0x00, 0x20, 0x04, 0xFF, 0xFF, 0xFF, 0xFF})
	_ = exchangeFrame(t, connA, brA, 4, 1, FCWriteMultipleRegisters, makeWriteMultiRegData(0, bytes.Repeat([]byte("POISON!!"), 4)))
	_ = exchangeFrame(t, connA, brA, 5, 1, FCWriteMultipleRegisters, makeWriteMultiRegData(TokenRegisterBase, []byte("OVERWRITE_TOKEN_BLOCK_ATTEMPT___")))

	// Conn B reads again -> byte-for-byte identical baseline, zero contamination.
	afterCoils := exchangeFrame(t, connB, brB, 3, 1, FCReadCoils, makeReadRangeData(0, 32)).Data
	afterRegs := exchangeFrame(t, connB, brB, 4, 1, FCReadHoldingRegisters, makeReadRangeData(0, 32)).Data
	if !bytes.Equal(baseCoils, afterCoils) || !bytes.Equal(baseRegs, afterRegs) {
		t.Fatal("cross-connection write contamination detected on Conn B")
	}

	// Conn A itself also sees zero reflection on 0x03.
	aRegs := exchangeFrame(t, connA, brA, 6, 1, FCReadHoldingRegisters, makeReadRangeData(0, 32)).Data
	if !bytes.Equal(baseRegs, aRegs) {
		t.Fatal("same-connection 0x03 reflected attacker write")
	}
	bTok := UnpackASCIIFromRegisters(decodeRegs(exchangeFrame(t, connB, brB, 5, 1, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount)).Data))
	if !strings.HasPrefix(bTok, "MAINT:"+w.TokenPrefix()+"_") {
		t.Fatalf("Conn B token block corrupted: %q", bTok)
	}
}

func TestLIFODeferOnProbeBeforeEOF(t *testing.T) {
	var probeDone atomic.Bool
	cfg := DefaultConfig()
	cfg.OnProbe = func(p Probe) {
		time.Sleep(40 * time.Millisecond)
		probeDone.Store(true)
	}
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	// Send invalid MBAP ProtocolID (0x1234) to trigger deterministic server-initiated close.
	_, _ = conn.Write([]byte{0x00, 0x01, 0x12, 0x34, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01})
	var eof [1]byte
	if _, err := conn.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if !probeDone.Load() {
		t.Fatal("LIFO defer violated: peer observed TCP EOF before OnProbe completed")
	}
}

func TestConcurrencyCap64RaceAndZeroGoroutineLeak(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("modbus-concurrency-key-012345678"))

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	var (
		mu       sync.Mutex
		byWorker = make(map[string]Probe)
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxConns = MaxConnsUpperBound // 64
	cfg.IdleTimeout = 5 * time.Second
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		cid := req.CampaignID
		if len(cid) < 8 {
			cid = "00000000"
		}
		return fmt.Sprintf("%s_race%s00000000000000000000", w.TokenPrefix(), cid[:8]),
			"ht-" + cid[:8] + "-4201", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		key := p.RedeemedWorker
		if key == "" && len(p.UnitIDs) > 0 {
			key = fmt.Sprintf("extra-unit-%d", p.UnitIDs[0])
		}
		byWorker[key] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)

	const maxCap = MaxConnsUpperBound
	conns := make([]net.Conn, maxCap)

	var connectWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		connectWG.Add(1)
		go func(idx int) {
			defer connectWG.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Errorf("worker %d dial: %v", idx, err)
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(c)
			uid := uint8(idx + 1)
			_ = exchangeFrame(t, c, br, 1, uid, FCWriteMultipleRegisters, makeWriteMultiRegData(400, []byte("MAINT:"+tok)))
			_ = exchangeFrame(t, c, br, 2, uid, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeRegular, 0x00})
			conns[idx] = c
		}(i)
	}
	connectWG.Wait()

	// 65th connection must be gated by the 64-slot semaphore until a slot frees.
	extraDone := make(chan struct{})
	go func() {
		defer close(extraDone)
		c65, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Errorf("worker 65 dial: %v", err)
			return
		}
		defer c65.Close()
		_ = c65.SetDeadline(time.Now().Add(5 * time.Second))
		br65 := bufio.NewReader(c65)
		_ = exchangeFrame(t, c65, br65, 1, 200, FCReadInputRegisters, makeReadRangeData(0, 4))
	}()

	select {
	case <-extraDone:
		t.Fatal("65th connection completed while all 64 semaphore slots were occupied")
	case <-time.After(60 * time.Millisecond):
	}

	for i := 0; i < maxCap; i++ {
		if conns[i] != nil {
			_ = conns[i].Close()
		}
	}

	select {
	case <-extraDone:
	case <-time.After(3 * time.Second):
		t.Fatal("65th connection did not complete after slots were released")
	}

	shutdown()

	mu.Lock()
	if len(byWorker) != maxCap+1 {
		t.Errorf("expected %d distinct client probes, got %d", maxCap+1, len(byWorker))
	}
	for i := 0; i < maxCap; i++ {
		worker := fmt.Sprintf("modbus-client/unit-%d", i+1)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byWorker[worker]
		if !ok {
			t.Errorf("missing probe for %s", worker)
			continue
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || !p.DeviceIDProbed {
			t.Errorf("worker %s attribution mismatch: %+v", worker, p)
		}
	}
	mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("goroutine leak suspected: base=%d final=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestOpSecZeroLeakageAndZeroInputReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-write-registers-sentinel-9999",
		"ouroboros-helios-hlk-hl_sid-hlia",
	}

	longProfileJSON := `{
		"version": "1.0",
		"product": "Ultra Long Industrial Power Distribution Supervisory Platform",
		"org": "Global Superconducting Grid Manufacturing Operations Consortium",
		"domain": "very-long-substation-telemetry-domain-name.grid-ops.example",
		"server_header": "grid-edge/3.1",
		"token_prefix": "gridtok8",
		"seed": 998877,
		"deep_loop_depth": 4,
		"regions": ["eu-west-1"],
		"tiers": ["prod", "staging"],
		"services": [
			{"slug": "rtu-gw", "name": "RTU Gateway", "owner": "ot", "port": 8443, "summary": "RTU"},
			{"slug": "plc-bus", "name": "PLC Bus", "owner": "ot", "port": 8444, "summary": "PLC"}
		],
		"lure_accounts": [{"username": "svc-rtu", "role": "op", "scope": "ot:read"}]
	}`
	longWorld, err := scene.Compile([]byte(longProfileJSON))
	if err != nil {
		t.Fatalf("compile long world: %v", err)
	}

	for _, tc := range []struct {
		name  string
		world *scene.World
	}{
		{name: "custom_profile", world: compileCustomWorld(t)},
		{name: "long_profile", world: longWorld},
		{name: "nil_world", world: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = tc.world
			addr, srv, shutdown := startTestServer(t, cfg)
			defer shutdown()

			// Verify static DeviceProfile length ceilings.
			prof := srv.DeviceProfile()
			maxLens := [7]int{32, 24, 16, 40, 32, 16, 64}
			for i, v := range prof {
				if v == "" || len(v) > maxLens[i] {
					t.Errorf("DeviceProfile[%d]=%q len=%d out of (0..%d]", i, v, len(v), maxLens[i])
				}
			}

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var wireTranscript bytes.Buffer
			tr := bufio.NewReader(io.TeeReader(conn, &wireTranscript))

			rDev := exchangeFrame(t, conn, tr, 1, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeRegular, 0x00})
			if 1+len(rDev.Data) > 249 || 1+len(rDev.Data) > MaxPDULen {
				t.Fatalf("0x2B/0x0E PDU len=%d exceeds 249B", 1+len(rDev.Data))
			}
			_ = exchangeFrame(t, conn, tr, 2, 1, FCReadCoils, makeReadRangeData(0, 64))
			_ = exchangeFrame(t, conn, tr, 3, 1, FCReadDiscreteInputs, makeReadRangeData(0, 64))
			_ = exchangeFrame(t, conn, tr, 4, 1, FCReadHoldingRegisters, makeReadRangeData(0, 64))
			_ = exchangeFrame(t, conn, tr, 5, 1, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount))
			_ = exchangeFrame(t, conn, tr, 6, 1, FCReadInputRegisters, makeReadRangeData(0, 64))
			_ = exchangeFrame(t, conn, tr, 7, 1, FCWriteSingleCoil, []byte{0x00, 0x05, 0xFF, 0x00})
			_ = exchangeFrame(t, conn, tr, 8, 1, FCWriteSingleRegister, []byte{0x00, 0x05, 0x12, 0x34})
			_ = exchangeFrame(t, conn, tr, 9, 1, FCWriteMultipleCoils, []byte{0x00, 0x00, 0x00, 0x10, 0x02, 0xAA, 0x55})
			for idx, evil := range evilInputs {
				_ = exchangeFrame(t, conn, tr, uint16(10+idx), 1, FCWriteMultipleRegisters, makeWriteMultiRegData(100, []byte(evil)))
			}
			// Read back registers 100..130 to prove zero reflection.
			_ = exchangeFrame(t, conn, tr, 20, 1, FCReadHoldingRegisters, makeReadRangeData(100, 30))
			_ = exchangeFrame(t, conn, tr, 21, 1, 0x42, []byte{0x01})

			lowerWire := strings.ToLower(wireTranscript.String())
			for _, word := range banned {
				if strings.Contains(lowerWire, word) {
					t.Errorf("OpSec leak: server wire transcript contains banned substring %q", word)
				}
			}
			for _, evil := range evilInputs {
				if strings.Contains(lowerWire, strings.ToLower(evil)) {
					t.Errorf("input reflection leak: server wire transcript echoed %q", evil)
				}
			}
		})
	}
}

func TestConfigNormalizationFallbacksCapsAndTarpit(t *testing.T) {
	srvHigh := New(Config{
		MaxConns:    9999,
		MaxCommands: 9999,
		DelayMin:    -5 * time.Millisecond,
		DelayMax:    -1 * time.Millisecond,
	})
	if srvHigh.cfg.MaxConns != MaxConnsUpperBound ||
		srvHigh.cfg.MaxCommands != MaxCommandsUpperBound ||
		srvHigh.cfg.TokenChannel != DefaultTokenChannel ||
		srvHigh.cfg.DelayMin != 0 || srvHigh.cfg.DelayMax != 0 {
		t.Fatalf("high config normalization failed: %+v", srvHigh.cfg)
	}

	srvLow := New(Config{MaxConns: -3, MaxCommands: -3})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxCommands != 1 {
		t.Fatalf("low config normalization failed: %+v", srvLow.cfg)
	}
	if err := srvLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Verify SigningKey fallback mint without MintToken callback, tarpit delay,
	// telemetry caps (UnitIDs=16, FunctionCodes=32, ReadTargets=32, WriteTargets=16),
	// and MaxCommands cap.
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("modbus-fallback-edge-key-0123456"))
	probeCh := make(chan Probe, 4)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.MaxCommands = 60
	cfg.DelayMin = 2 * time.Millisecond
	cfg.DelayMax = 5 * time.Millisecond
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)

	// 1 read on token block + 35 distinct reads + 20 distinct writes + 4 extra reads = 60 commands.
	_ = exchangeFrame(t, c, br, 1, 1, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount))
	for i := 0; i < 35; i++ {
		_ = exchangeFrame(t, c, br, uint16(2+i), uint8(i%20), FCReadInputRegisters, makeReadRangeData(uint16(i), 1))
	}
	for i := 0; i < 20; i++ {
		_ = exchangeFrame(t, c, br, uint16(40+i), uint8(i%20), FCWriteSingleRegister, []byte{0x00, byte(i), 0x00, 0x01})
	}
	for i := 0; i < 4; i++ {
		_ = exchangeFrame(t, c, br, uint16(60+i), 1, FCReadCoils, makeReadRangeData(uint16(i), 1))
	}

	// After 60 commands, server closes cleanly.
	var eof [1]byte
	if _, err := br.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after MaxCommands=60, got %v", err)
	}
	p := readProbe(t, probeCh)
	if p.CommandCount != 60 ||
		len(p.UnitIDs) != maxProbeUnitIDs ||
		len(p.FunctionCodes) != maxProbeFunctionCodes ||
		len(p.ReadTargets) != maxProbeReadTargets ||
		len(p.WriteTargets) != maxProbeWriteTargets {
		t.Fatalf("caps mismatch: count=%d uids=%d fcs=%d reads=%d writes=%d",
			p.CommandCount, len(p.UnitIDs), len(p.FunctionCodes), len(p.ReadTargets), len(p.WriteTargets))
	}
	if p.TokenIssued == "" || len(p.IssuedTokens) != 1 || p.IssuedTokens[0].Channel != scene.ChannelModbus {
		t.Fatalf("SigningKey fallback mint failed: %+v", p)
	}
	if p.StallMS < 1 {
		t.Fatalf("expected positive StallMS from tarpit delay, got %d", p.StallMS)
	}

	// Verify context cancellation aborts tarpit delay immediately.
	dcfg := DefaultConfig()
	dcfg.DelayMin = 5 * time.Second
	dcfg.DelayMax = 5 * time.Second
	srvDelay := New(dcfg)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvDelay.handleConn(ctx, serverConn)
	}()
	req, _ := EncodeFrame(1, 1, FCReadCoils, makeReadRangeData(0, 8))
	_, _ = clientConn.Write(req)
	time.AfterFunc(30*time.Millisecond, cancel)
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not respect context cancellation")
	}

	// Direct helper edge coverage.
	if remoteAddrString(nil) != "" || remoteAddrIP(nil) != "" {
		t.Fatal("nil addr helpers should return empty string")
	}
	if channelLabel(DefaultTokenChannel) != "modbus" || channelLabel(250) != "unknown" {
		t.Fatal("unexpected channelLabel results")
	}
	if stripNUL("abc\x00def") != "abc" || isHex12("short") || isHex12("zzzzzzzzzzzz") {
		t.Fatal("helper edge check failed")
	}
	if sanitizeASCII("ok\x01\x7f!", 2) != "ok" || sanitizeSlug("--AbC_123--", 16) != "abc123" || sanitizeDomain(".Bad_Dom.COM-", 16) != "baddom.com" {
		t.Fatal("sanitize helpers mismatch")
	}
}

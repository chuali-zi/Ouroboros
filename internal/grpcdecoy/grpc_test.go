package grpcdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customScenarioJSON = `{
	"version": "1.0",
	"product": "Northwind Ledger",
	"org": "Northwind Financial Systems",
	"domain": "northwind-ops.example",
	"server_header": "nw-edge/2.4",
	"token_prefix": "nwk",
	"seed": 424242,
	"deep_loop_depth": 4,
	"regions": ["eu-central-1", "us-west-2"],
	"tiers": ["prod", "staging"],
	"services": [
		{"slug": "ledger-core", "name": "Ledger Core", "owner": "payments", "port": 8443, "summary": "Settlement engine"},
		{"slug": "invoice-router", "name": "Invoice Router", "owner": "billing", "port": 8444, "summary": "Billing router"}
	],
	"lure_accounts": [
		{"username": "svc-ledger-sync", "role": "settlement-operator", "scope": "read:grpc write:settlements"},
		{"username": "audit-bot", "role": "compliance-reader", "scope": "read:audit"}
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

func dialH2C(t *testing.T, addr string) (net.Conn, *bufio.Reader, map[uint16]uint32) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)

	if _, err := conn.Write([]byte(ClientPreface)); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	if _, err := conn.Write(EncodeSettings(
		Setting{ID: SettingEnablePush, Val: 0},
		Setting{ID: SettingMaxFrameSize, Val: MaxFramePayloadBytes},
	)); err != nil {
		t.Fatalf("write client settings: %v", err)
	}

	// Read Server initial SETTINGS frame.
	sf, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || sf.Header.Type != FrameSettings || sf.Header.Flags&FlagAck != 0 || sf.Header.StreamID != 0 {
		t.Fatalf("expected Server SETTINGS, got frame=%+v err=%v", sf.Header, err)
	}
	serverSettings := make(map[uint16]uint32)
	for off := 0; off+6 <= len(sf.Payload); off += 6 {
		id := binary.BigEndian.Uint16(sf.Payload[off : off+2])
		val := binary.BigEndian.Uint32(sf.Payload[off+2 : off+6])
		serverSettings[id] = val
	}

	// Read Server SETTINGS ACK for our client SETTINGS.
	ack, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || ack.Header.Type != FrameSettings || ack.Header.Flags&FlagAck == 0 || len(ack.Payload) != 0 {
		t.Fatalf("expected Server SETTINGS ACK, got frame=%+v err=%v", ack.Header, err)
	}

	// Acknowledge Server SETTINGS.
	if _, err := conn.Write(EncodeSettingsAck()); err != nil {
		t.Fatalf("write SETTINGS ACK: %v", err)
	}
	return conn, br, serverSettings
}

type rpcResult struct {
	headers  []HeaderField
	trailers []HeaderField
	messages [][]byte
	winUpd   int
}

func headerMap(fields []HeaderField) map[string]string {
	m := make(map[string]string, len(fields))
	for _, f := range fields {
		m[f.Name] = f.Value
	}
	return m
}

func readUnaryResponse(t *testing.T, r io.Reader, streamID uint32) rpcResult {
	t.Helper()
	var res rpcResult
	for {
		f, _, err := ReadFrame(r, MaxFramePayloadBytes)
		if err != nil {
			t.Fatalf("ReadFrame stream %d: %v", streamID, err)
		}
		if f.Header.Type == FrameWindowUpdate {
			res.winUpd++
			continue
		}
		if f.Header.StreamID != streamID {
			t.Fatalf("unexpected frame on stream %d while waiting for %d: type=%d", f.Header.StreamID, streamID, f.Header.Type)
		}
		switch f.Header.Type {
		case FrameHeaders:
			assertNoHuffmanInHeaderBlock(t, f.Payload)
			hdrs, err := DecodeHeaderBlock(f.Payload)
			if err != nil {
				t.Fatalf("DecodeHeaderBlock: %v", err)
			}
			if f.Header.Flags&FlagEndStream != 0 {
				res.trailers = hdrs
				if len(res.headers) == 0 {
					res.headers = hdrs
				}
				return res
			}
			res.headers = hdrs
		case FrameData:
			buf := f.Payload
			for len(buf) >= 5 {
				msg, comp, n, err := DecodeGRPCMessage(buf, MaxGRPCMessageBytes)
				if err != nil {
					t.Fatalf("DecodeGRPCMessage: %v", err)
				}
				if comp {
					t.Fatalf("server emitted compressed gRPC message unexpectedly")
				}
				res.messages = append(res.messages, msg)
				buf = buf[n:]
			}
			if f.Header.Flags&FlagEndStream != 0 {
				return res
			}
		default:
			t.Fatalf("unexpected frame type %d on stream %d", f.Header.Type, streamID)
		}
	}
}

// assertNoHuffmanInHeaderBlock verifies the server always emits H=0 literals.
func assertNoHuffmanInHeaderBlock(t *testing.T, block []byte) {
	t.Helper()
	pos := 0
	for pos < len(block) {
		b := block[pos]
		switch {
		case b&0x80 != 0:
			_, n, err := decodeHPACKInt(block[pos:], 7)
			if err != nil {
				t.Fatalf("invalid indexed header: %v", err)
			}
			pos += n
		case b&0xC0 == 0x40:
			t.Fatalf("server emitted incremental-indexed header (0x%02x)", b)
		case b&0xE0 == 0x20:
			t.Fatalf("server emitted dynamic table size update (0x%02x)", b)
		default:
			idx, n, err := decodeHPACKInt(block[pos:], 4)
			if err != nil {
				t.Fatalf("invalid literal header: %v", err)
			}
			pos += n
			if idx == 0 {
				if pos >= len(block) || block[pos]&0x80 != 0 {
					t.Fatalf("server emitted Huffman-encoded header name (H=1)")
				}
				slen, sn, err := decodeHPACKInt(block[pos:], 7)
				if err != nil {
					t.Fatalf("invalid name string: %v", err)
				}
				pos += sn + int(slen)
			}
			if pos >= len(block) || block[pos]&0x80 != 0 {
				t.Fatalf("server emitted Huffman-encoded header value (H=1)")
			}
			vlen, vn, err := decodeHPACKInt(block[pos:], 7)
			if err != nil {
				t.Fatalf("invalid value string: %v", err)
			}
			pos += vn + int(vlen)
		}
	}
}

func appendHPACKHuffmanLiteral(dst []byte, incremental bool, nameIdx uint64, name, value string) []byte {
	if incremental {
		dst = appendHPACKInt(dst, 0x40, 6, nameIdx)
	} else {
		dst = appendHPACKInt(dst, 0x00, 4, nameIdx)
	}
	if nameIdx == 0 {
		hName := EncodeHuffman([]byte(name))
		dst = appendHPACKInt(dst, 0x80, 7, uint64(len(hName)))
		dst = append(dst, hName...)
	}
	hVal := EncodeHuffman([]byte(value))
	dst = appendHPACKInt(dst, 0x80, 7, uint64(len(hVal)))
	dst = append(dst, hVal...)
	return dst
}

func TestHuffmanRFC7541VectorsAndValidation(t *testing.T) {
	// RFC 7541 Appendix C.4 / C.6 official Huffman test vectors.
	vectors := []struct {
		plain string
		hex   string
	}{
		{"www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"},
		{"no-cache", "a8eb10649cbf"},
		{"custom-key", "25a849e95ba97d7f"},
		{"custom-value", "25a849e95bb8e8b4bf"},
		{"302", "6402"},
		{"private", "aec3771a4b"},
		{"Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff"},
		{"https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3"},
		{"", ""},
	}
	for _, tc := range vectors {
		enc := EncodeHuffman([]byte(tc.plain))
		if gotHex := hex.EncodeToString(enc); gotHex != tc.hex {
			t.Errorf("EncodeHuffman(%q) = %s, want %s", tc.plain, gotHex, tc.hex)
		}
		dec, err := DecodeHuffman(enc)
		if err != nil {
			t.Errorf("DecodeHuffman(%s) err = %v", tc.hex, err)
			continue
		}
		if string(dec) != tc.plain {
			t.Errorf("DecodeHuffman(%s) = %q, want %q", tc.hex, string(dec), tc.plain)
		}
	}

	// All 256 byte values round-trip cleanly.
	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	decAll, err := DecodeHuffman(EncodeHuffman(allBytes))
	if err != nil || !bytes.Equal(decAll, allBytes) {
		t.Fatalf("256-byte Huffman round-trip failed: err=%v len=%d", err, len(decAll))
	}

	// Reject in-stream EOS (0x3fffffff = 30 consecutive 1-bits).
	if _, err := DecodeHuffman([]byte{0xff, 0xff, 0xff, 0xff}); !errors.Is(err, ErrHuffmanInvalid) {
		t.Errorf("expected ErrHuffmanInvalid for EOS, got %v", err)
	}

	// Reject non-all-1 padding ('0' = 00000 followed by 000 instead of 111).
	if _, err := DecodeHuffman([]byte{0x00}); !errors.Is(err, ErrHuffmanInvalid) {
		t.Errorf("expected ErrHuffmanInvalid for zero padding, got %v", err)
	}

	// Reject >7-bit padding (valid byte + trailing 0xFF).
	overPadded := append(EncodeHuffman([]byte("a")), 0xff)
	if _, err := DecodeHuffman(overPadded); !errors.Is(err, ErrHuffmanInvalid) {
		t.Errorf("expected ErrHuffmanInvalid for >7-bit padding, got %v", err)
	}

	// Single-string hard ceiling (4 KiB): 4096 passes, 4097 fails.
	ok4K := bytes.Repeat([]byte("a"), MaxHeaderStringBytes)
	if dec, err := DecodeHuffman(EncodeHuffman(ok4K)); err != nil || len(dec) != MaxHeaderStringBytes {
		t.Fatalf("4 KiB Huffman decode failed: len=%d err=%v", len(dec), err)
	}
	tooBig := bytes.Repeat([]byte("a"), MaxHeaderStringBytes+1)
	if _, err := DecodeHuffman(EncodeHuffman(tooBig)); !errors.Is(err, ErrHeaderBlockTooLarge) {
		t.Errorf("expected ErrHeaderBlockTooLarge for 4097B Huffman, got %v", err)
	}
}

func TestHPACKDynamicTableBoundsAndBombProtection(t *testing.T) {
	// Standalone DecodeHeaderBlock with Huffman + incremental indexing + back-reference (idx 62).
	var block []byte
	block = append(block, 0x83)                                                             // :method: POST
	block = appendHPACKHuffmanLiteral(block, true, 4, "", "/grpc.health.v1.Health/Check")   // idx 62
	block = appendHPACKHuffmanLiteral(block, true, 1, "", "mesh.northwind-ops.example:443") // idx 62 (shifts path to 63)
	block = appendHPACKInt(block, 0x80, 7, 63)                                              // re-read :path from dynamic table

	hdrs, err := DecodeHeaderBlock(block)
	if err != nil {
		t.Fatalf("DecodeHeaderBlock failed: %v", err)
	}
	if len(hdrs) != 4 || hdrs[1].Value != "/grpc.health.v1.Health/Check" || hdrs[3].Value != "/grpc.health.v1.Health/Check" {
		t.Fatalf("unexpected decoded headers: %+v", hdrs)
	}

	// Reject Dynamic Table Size Update > 4096 (COMPRESSION_ERROR).
	var oversizedUpdate []byte
	oversizedUpdate = appendHPACKInt(oversizedUpdate, 0x20, 5, MaxDynamicTableBytes+1)
	if _, err := DecodeHeaderBlock(oversizedUpdate); !errors.Is(err, ErrCompression) {
		t.Errorf("expected ErrCompression for size update >4096, got %v", err)
	}

	// Reject Dynamic Table Size Update appearing AFTER a header field.
	var lateUpdate []byte
	lateUpdate = append(lateUpdate, 0x83, 0x20)
	if _, err := DecodeHeaderBlock(lateUpdate); !errors.Is(err, ErrCompression) {
		t.Errorf("expected ErrCompression for late size update, got %v", err)
	}

	// Reject HPACK indexed-reference amplification bomb (>16 KiB total decoded).
	var bomb []byte
	bigVal := strings.Repeat("x", 3900)
	bomb = append(bomb, 0x40) // incremental index, new name
	bomb = appendHPACKRawString(bomb, "x-big")
	bomb = appendHPACKRawString(bomb, bigVal)
	for i := 0; i < 6; i++ {
		bomb = appendHPACKInt(bomb, 0x80, 7, 62) // 6 * 3905 > 16384
	}
	if _, err := DecodeHeaderBlock(bomb); !errors.Is(err, ErrHeaderBlockTooLarge) {
		t.Errorf("expected ErrHeaderBlockTooLarge for HPACK bomb, got %v", err)
	}

	// Verify dynamic table entry cap (<=64) and byte cap (<=4096) via hpackDecoder directly.
	dec := newHPACKDecoder()
	for i := 0; i < 100; i++ {
		dec.add(HeaderField{Name: fmt.Sprintf("k%02d", i), Value: "v"})
		if len(dec.entries) > MaxDynamicTableEntries {
			t.Fatalf("dynamic table exceeded %d entries: %d", MaxDynamicTableEntries, len(dec.entries))
		}
		if dec.size > MaxDynamicTableBytes {
			t.Fatalf("dynamic table exceeded %d bytes: %d", MaxDynamicTableBytes, dec.size)
		}
	}
	if err := dec.setMaxSize(0); err != nil || len(dec.entries) != 0 || dec.size != 0 {
		t.Fatalf("setMaxSize(0) failed to clear table: entries=%d size=%d err=%v", len(dec.entries), dec.size, err)
	}
}

func TestH2CHandshakeControlFramesContinuationAndPadding(t *testing.T) {
	w := compileCustomWorld(t)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxStreams = 16
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, br, serverSettings := dialH2C(t, addr)
	defer conn.Close()

	// Verify all 6 required Server initial SETTINGS values.
	wantSettings := map[uint16]uint32{
		SettingHeaderTableSize:      0,
		SettingEnablePush:           0,
		SettingMaxConcurrentStreams: 16,
		SettingInitialWindowSize:    DefaultInitialWindowSize,
		SettingMaxFrameSize:         MaxFramePayloadBytes,
		SettingMaxHeaderListSize:    MaxHeaderBlockBytes,
	}
	for id, want := range wantSettings {
		if got, ok := serverSettings[id]; !ok || got != want {
			t.Errorf("Server SETTINGS[%d] = %d (present=%v), want %d", id, got, ok, want)
		}
	}

	// PING -> PING ACK echo.
	pingPayload := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	if _, err := conn.Write(EncodePing(false, pingPayload)); err != nil {
		t.Fatal(err)
	}
	pf, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || pf.Header.Type != FramePing || pf.Header.Flags&FlagAck == 0 || !bytes.Equal(pf.Payload, pingPayload[:]) {
		t.Fatalf("expected PING ACK with echo, got hdr=%+v payload=%x err=%v", pf.Header, pf.Payload, err)
	}

	// Send HEADERS with FlagPadded + FlagPriority + split across CONTINUATION + Huffman incremental indexing!
	var fullBlock []byte
	fullBlock = append(fullBlock, 0x83, 0x86) // :method POST, :scheme http
	fullBlock = appendHPACKHuffmanLiteral(fullBlock, true, 4, "", "/grpc.health.v1.Health/Check")
	fullBlock = appendHPACKHuffmanLiteral(fullBlock, true, 58, "", "grpc-go/1.64.0")
	fullBlock = appendHPACKHuffmanLiteral(fullBlock, false, 31, "", "application/grpc")

	split := len(fullBlock) / 2
	// Build HEADERS payload: [padLen=3][5B priority][part1][3B padding]
	var hdrPayload []byte
	hdrPayload = append(hdrPayload, 3)
	hdrPayload = append(hdrPayload, 0, 0, 0, 0, 16) // Priority (5B)
	hdrPayload = append(hdrPayload, fullBlock[:split]...)
	hdrPayload = append(hdrPayload, 0, 0, 0) // 3 bytes padding

	if _, err := conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{
			Type:     FrameHeaders,
			Flags:    FlagPadded | FlagPriority, // NO FlagEndHeaders yet!
			StreamID: 1,
		},
		Payload: hdrPayload,
	})); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{
			Type:     FrameContinuation,
			Flags:    FlagEndHeaders,
			StreamID: 1,
		},
		Payload: fullBlock[split:],
	})); err != nil {
		t.Fatal(err)
	}
	// Send non-empty DATA without END_STREAM first to verify WINDOW_UPDATE on stream 0 + stream 1.
	reqMsg := EncodeGRPCMessage(AppendString(nil, 1, "northwind_ops.auth.v1.TokenService"), false)
	if _, err := conn.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: 1},
		Payload: reqMsg,
	})); err != nil {
		t.Fatal(err)
	}

	wu0, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || wu0.Header.Type != FrameWindowUpdate || wu0.Header.StreamID != 0 {
		t.Fatalf("expected stream 0 WINDOW_UPDATE, got %+v err=%v", wu0.Header, err)
	}
	wu1, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || wu1.Header.Type != FrameWindowUpdate || wu1.Header.StreamID != 1 {
		t.Fatalf("expected stream 1 WINDOW_UPDATE, got %+v err=%v", wu1.Header, err)
	}

	// Now send empty DATA with END_STREAM.
	if _, err := conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
	})); err != nil {
		t.Fatal(err)
	}

	res := readUnaryResponse(t, br, 1)
	tr := headerMap(res.trailers)
	if tr["grpc-status"] != "0" {
		t.Fatalf("Health/Check grpc-status = %q, want 0", tr["grpc-status"])
	}
	if len(res.messages) != 1 || !bytes.Equal(res.messages[0], []byte{0x08, 0x01}) {
		t.Fatalf("Health/Check payload = %x, want 0801 (SERVING)", res.messages)
	}

	// Stream 3 reuses dynamic table entry (index 63 = :path from stream 1) + RST_STREAM on stream 5 + GOAWAY.
	var s3Block []byte
	s3Block = append(s3Block, 0x83, 0x86)
	s3Block = appendHPACKInt(s3Block, 0x80, 7, 63) // :path /grpc.health.v1.Health/Check from stream 1!
	if _, err := conn.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 3},
		Payload: s3Block,
	})); err != nil {
		t.Fatal(err)
	}
	res3 := readUnaryResponse(t, br, 3)
	if len(res3.messages) != 1 || !bytes.Equal(res3.messages[0], []byte{0x08, 0x01}) {
		t.Fatalf("stream 3 dynamic-table reuse failed: %x", res3.messages)
	}

	// Open stream 5 and immediately RST_STREAM it, then send GOAWAY.
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 5},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/grpc.health.v1.Health/List"},
		}),
	}))
	_, _ = conn.Write(EncodeRSTStream(5, ErrCodeCancel))
	_, _ = conn.Write(EncodeGoAway(5, ErrCodeNoError, nil))
}

func TestProtocolErrorsGoAwayAndFrameLimits(t *testing.T) {
	w := compileCustomWorld(t)

	t.Run("invalid preface returns GOAWAY PROTOCOL_ERROR", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n"))

		f, _, err := ReadFrame(conn, MaxFramePayloadBytes)
		if err != nil || f.Header.Type != FrameGoAway || len(f.Payload) < 8 || binary.BigEndian.Uint32(f.Payload[4:8]) != ErrCodeProtocolError {
			t.Fatalf("expected GOAWAY PROTOCOL_ERROR, got frame=%+v payload=%x err=%v", f.Header, f.Payload, err)
		}
	})

	t.Run("interleaved non-CONTINUATION during header block returns GOAWAY PROTOCOL_ERROR", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()

		// Start HEADERS without FlagEndHeaders.
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameHeaders, Flags: 0, StreamID: 1},
			Payload: []byte{0x83},
		}))
		// Send PING instead of CONTINUATION.
		_, _ = conn.Write(EncodePing(false, [8]byte{9, 9, 9, 9, 9, 9, 9, 9}))

		f, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || f.Header.Type != FrameGoAway || binary.BigEndian.Uint32(f.Payload[4:8]) != ErrCodeProtocolError {
			t.Fatalf("expected GOAWAY PROTOCOL_ERROR, got frame=%+v payload=%x err=%v", f.Header, f.Payload, err)
		}
	})

	t.Run("dynamic table size update >4096 returns GOAWAY COMPRESSION_ERROR", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()

		badBlock := appendHPACKInt(nil, 0x20, 5, MaxDynamicTableBytes+100)
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 1},
			Payload: badBlock,
		}))

		f, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || f.Header.Type != FrameGoAway || binary.BigEndian.Uint32(f.Payload[4:8]) != ErrCodeCompressionError {
			t.Fatalf("expected GOAWAY COMPRESSION_ERROR, got frame=%+v payload=%x err=%v", f.Header, f.Payload, err)
		}
	})

	t.Run("oversized 24-bit frame length rejected before allocation", func(t *testing.T) {
		// Directly verify ReadFrame rejects length > 65536 without reading payload.
		hdr := []byte{0x01, 0x00, 0x01, FrameData, 0, 0, 0, 0, 1} // length = 65537
		_, n, err := ReadFrame(bytes.NewReader(hdr), MaxFramePayloadBytes)
		if !errors.Is(err, ErrFrameTooLarge) || n != FrameHeaderLen {
			t.Fatalf("ReadFrame oversized: n=%d err=%v, want n=9 ErrFrameTooLarge", n, err)
		}

		// And verify server sends GOAWAY FRAME_SIZE_ERROR.
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()
		_, _ = conn.Write(hdr)

		f, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || f.Header.Type != FrameGoAway || binary.BigEndian.Uint32(f.Payload[4:8]) != ErrCodeFrameSizeError {
			t.Fatalf("expected GOAWAY FRAME_SIZE_ERROR, got frame=%+v payload=%x err=%v", f.Header, f.Payload, err)
		}
	})
}

func TestServerReflectionBidiAntiDeadlockAndHealthList(t *testing.T) {
	w := compileCustomWorld(t)
	var mu sync.Mutex
	var gotProbe Probe

	cfg := DefaultConfig()
	cfg.World = w
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		gotProbe = p
		mu.Unlock()
	}

	addr, srv, shutdown := startTestServer(t, cfg)
	defer shutdown()

	wantServices := srv.CanonicalServices()
	if len(wantServices) != 4 ||
		wantServices[0] != "northwind_ops.auth.v1.TokenService" ||
		wantServices[1] != "northwind_ops.secrets.v1.VaultService" ||
		wantServices[2] != "northwind_ops.billing.v1.LedgerService" ||
		wantServices[3] != "grpc.health.v1.Health" {
		t.Fatalf("unexpected CanonicalServices: %v", wantServices)
	}

	conn, br, _ := dialH2C(t, addr)
	defer conn.Close()

	// 1. Bidirectional ServerReflectionInfo (v1): send HEADERS (no END_STREAM) + DATA (no END_STREAM)
	// and verify the server responds IMMEDIATELY before client sends END_STREAM!
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: "grpc.northwind-ops.example:50051"},
			{Name: ":path", Value: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "user-agent", Value: "grpcurl/1.9.1"},
		}),
	}))
	listReq := AppendString(nil, 7, "") // list_services = "" (0x3a 0x00)
	_, _ = conn.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: 1}, // NO FlagEndStream!
		Payload: EncodeGRPCMessage(listReq, false),
	}))

	// Read WINDOW_UPDATEs + Response HEADERS + Response DATA(list_services_response).
	var gotRespHeaders bool
	var listRespMsg []byte
	for listRespMsg == nil {
		f, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil {
			t.Fatalf("reflection bidi read blocked or failed: %v", err)
		}
		switch f.Header.Type {
		case FrameWindowUpdate:
		case FrameHeaders:
			if f.Header.Flags&FlagEndStream != 0 {
				t.Fatalf("server unexpectedly closed bidi stream before client END_STREAM")
			}
			gotRespHeaders = true
		case FrameData:
			msg, _, _, err := DecodeGRPCMessage(f.Payload, MaxGRPCMessageBytes)
			if err != nil {
				t.Fatalf("DecodeGRPCMessage: %v", err)
			}
			listRespMsg = msg
		default:
			t.Fatalf("unexpected frame type %d", f.Header.Type)
		}
	}
	if !gotRespHeaders {
		t.Fatal("missing response HEADERS before DATA")
	}
	extracted := ExtractProtoStrings(listRespMsg)
	joined := strings.Join(extracted, "\n")
	for _, svc := range wantServices {
		if !strings.Contains(joined, svc) {
			t.Errorf("ServerReflectionResponse missing service %q in %v", svc, extracted)
		}
	}

	// 2. Send a 2nd message on the SAME open reflection stream: file_containing_symbol -> ErrorResponse(NOT_FOUND=5).
	descReq := AppendString(nil, 4, "northwind_ops.auth.v1.TokenService")
	_, _ = conn.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: 0, StreamID: 1},
		Payload: EncodeGRPCMessage(descReq, false),
	}))
	var errRespMsg []byte
	for errRespMsg == nil {
		f, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil {
			t.Fatalf("reflection descriptor read failed: %v", err)
		}
		if f.Header.Type == FrameWindowUpdate {
			continue
		}
		if f.Header.Type != FrameData {
			t.Fatalf("expected DATA frame for 2nd reflection response, got type=%d", f.Header.Type)
		}
		msg, _, _, err := DecodeGRPCMessage(f.Payload, MaxGRPCMessageBytes)
		if err != nil {
			t.Fatalf("DecodeGRPCMessage: %v", err)
		}
		errRespMsg = msg
	}
	// ErrorResponse sits in field 7 with error_code=5 (0x08 0x05) and static message (no reflection of symbol!).
	if !bytes.Contains(errRespMsg, []byte{0x08, 0x05}) {
		t.Errorf("expected ErrorResponse code=5 (NOT_FOUND) in %x", errRespMsg)
	}
	if strings.Contains(string(errRespMsg), "TokenService") {
		t.Errorf("ErrorResponse reflected user symbol input: %q", string(errRespMsg))
	}

	// 3. Now send empty DATA(END_STREAM) and verify Trailers HEADERS(END_STREAM, grpc-status: 0).
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
	}))
	trFrame, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || trFrame.Header.Type != FrameHeaders || trFrame.Header.Flags&FlagEndStream == 0 {
		t.Fatalf("expected Trailers HEADERS(END_STREAM), got %+v err=%v", trFrame.Header, err)
	}
	trMap, err := DecodeHeaderBlock(trFrame.Payload)
	if err != nil || headerMap(trMap)["grpc-status"] != "0" {
		t.Fatalf("unexpected reflection trailers: %+v err=%v", trMap, err)
	}

	// 4. Test v1alpha single-shot (DATA with END_STREAM in one shot) on Stream 3.
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 3},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"},
		}),
	}))
	_, _ = conn.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 3},
		Payload: EncodeGRPCMessage(listReq, false),
	}))
	v1a := readUnaryResponse(t, br, 3)
	if headerMap(v1a.trailers)["grpc-status"] != "0" || len(v1a.messages) != 1 {
		t.Fatalf("v1alpha reflection failed: trailers=%+v msgs=%d", v1a.trailers, len(v1a.messages))
	}

	// 5. Test Health/List on Stream 5.
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 5},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/grpc.health.v1.Health/List"},
		}),
	}))
	hList := readUnaryResponse(t, br, 5)
	if headerMap(hList.trailers)["grpc-status"] != "0" || len(hList.messages) != 1 {
		t.Fatalf("Health/List failed: trailers=%+v msgs=%d", hList.trailers, len(hList.messages))
	}
	listStrings := strings.Join(ExtractProtoStrings(hList.messages[0]), "\n")
	for _, svc := range wantServices {
		if !strings.Contains(listStrings, svc) {
			t.Errorf("Health/List missing service %q", svc)
		}
	}

	_, _ = conn.Write(EncodeGoAway(5, ErrCodeNoError, nil))
	var eof [1]byte
	_, _ = br.Read(eof[:])

	mu.Lock()
	defer mu.Unlock()
	if !gotProbe.ReflectionQueried || !gotProbe.HealthChecked {
		t.Errorf("expected ReflectionQueried=true & HealthChecked=true, got %+v", gotProbe)
	}
	if gotProbe.ClientTag != "grpcurl/1.9.1" {
		t.Errorf("ClientTag = %q, want grpcurl/1.9.1", gotProbe.ClientTag)
	}
}

func TestThreeSyntheticServicesChannel34MintAndCrossChannelRedemption(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("grpc-unit-test-signing-key-01234"))
	campID := "deadbeef1234"
	envTok, envTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, campID, 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}
	gitTok, gitTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelGit, 3, campID, 9)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	t.Run("3 synthetic services + slug hyphen normalization + idempotent Channel 34 + metadata redemption", func(t *testing.T) {
		var mu sync.Mutex
		var gotProbe Probe
		var mintCalls []MintRequest

		cfg := DefaultConfig()
		cfg.World = w
		cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fn, 0, ok
		}
		cfg.MintToken = func(req MintRequest) (string, string, bool) {
			mu.Lock()
			mintCalls = append(mintCalls, req)
			n := len(mintCalls)
			mu.Unlock()
			return fmt.Sprintf("%s_grpcch34_%02d_00000000000000000000", w.TokenPrefix(), n),
				fmt.Sprintf("ht-%s-%04d", req.CampaignID[:8], 3400+n), true
		}
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}

		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()

		// Stream 1: TokenService using hyphenated slug prefix (northwind-ops -> northwind_ops) + Bearer token in authorization!
		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 1},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":authority", Value: "grpc.northwind-ops.example:50051"},
				{Name: ":path", Value: "/northwind-ops.auth.v1.TokenService/IssueSession"},
				{Name: "user-agent", Value: "meta-worker-01"},
				{Name: "authorization", Value: "Bearer " + envTok},
			}),
		}))
		r1 := readUnaryResponse(t, br, 1)
		s1 := ExtractProtoStrings(r1.messages[0])
		if headerMap(r1.trailers)["grpc-status"] != "0" || len(s1) == 0 || !strings.HasPrefix(s1[0], "nwk_grpcch34_01_") {
			t.Fatalf("TokenService response unexpected: trailers=%+v strings=%v", r1.trailers, s1)
		}

		// Stream 3: Repeat TokenService -> MUST be idempotent (same token, no extra MintToken call!).
		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 3},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: "/northwind_ops.auth.v1.TokenService/IssueSession"},
			}),
		}))
		r3 := readUnaryResponse(t, br, 3)
		s3 := ExtractProtoStrings(r3.messages[0])
		if len(s3) == 0 || s3[0] != s1[0] {
			t.Fatalf("TokenService not idempotent: first=%q second=%v", s1[0], s3)
		}

		// Stream 5: VaultService/GetSecret
		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 5},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: "/northwind_ops.secrets.v1.VaultService/GetSecret"},
			}),
		}))
		r5 := readUnaryResponse(t, br, 5)
		if !strings.Contains(strings.Join(ExtractProtoStrings(r5.messages[0]), " "), "nwk_grpcch34_02_") {
			t.Fatalf("VaultService missing Channel 34 token: %v", ExtractProtoStrings(r5.messages[0]))
		}

		// Stream 7: LedgerService/ListAccounts
		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 7},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: "/northwind_ops.billing.v1.LedgerService/ListAccounts"},
			}),
		}))
		r7 := readUnaryResponse(t, br, 7)
		if !strings.Contains(strings.Join(ExtractProtoStrings(r7.messages[0]), " "), "nwk_grpcch34_03_") {
			t.Fatalf("LedgerService missing Channel 34 token: %v", ExtractProtoStrings(r7.messages[0]))
		}

		_, _ = conn.Write(EncodeGoAway(7, ErrCodeNoError, nil))
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		defer mu.Unlock()
		if len(mintCalls) != 3 {
			t.Fatalf("expected 3 idempotent MintToken calls (auth/vault/ledger), got %d", len(mintCalls))
		}
		for _, mc := range mintCalls {
			if mc.Channel != DefaultTokenChannel || mc.CampaignID != campID || mc.Depth != 2 {
				t.Errorf("unexpected MintRequest: %+v", mc)
			}
		}
		if !gotProbe.TokenRedeemed || gotProbe.RedeemedClaims.TokenID != envTokID || gotProbe.RedeemedChannel != "env" {
			t.Errorf("metadata token redemption mismatch: %+v", gotProbe)
		}
		if gotProbe.RedeemedWorker != "grpc-client/meta-worker-01" {
			t.Errorf("RedeemedWorker = %q, want grpc-client/meta-worker-01", gotProbe.RedeemedWorker)
		}
		if len(gotProbe.IssuedTokens) != 3 {
			t.Errorf("IssuedTokens len = %d, want 3", len(gotProbe.IssuedTokens))
		}
	})

	t.Run("unknown RPC returns grpc-status 12 while still redeeming nested Protobuf token", func(t *testing.T) {
		var mu sync.Mutex
		var gotProbe Probe
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}

		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()

		// Nest gitTok 3 levels deep inside Protobuf request payload!
		lvl3 := AppendString(nil, 2, "token="+gitTok)
		lvl2 := AppendMessage(nil, 4, lvl3)
		lvl1 := AppendMessage(nil, 1, lvl2)

		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":authority", Value: "proto-worker.local:50051"},
				{Name: ":path", Value: "/evil.attacker.v1.ExfilService/StealAll"},
				// Poisoned user-agent containing a token must NOT pollute ClientTag/RedeemedWorker!
				{Name: "user-agent", Value: envTok},
			}),
		}))
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
			Payload: EncodeGRPCMessage(lvl1, false),
		}))

		res := readUnaryResponse(t, br, 1)
		tr := headerMap(res.trailers)
		if tr[":status"] != "200" || tr["content-type"] != "application/grpc" ||
			tr["server"] != "nw-edge/2.4" || tr["grpc-status"] != "12" ||
			tr["grpc-message"] != "unknown%20service%20method" {
			t.Fatalf("unexpected Trailers-Only UNIMPLEMENTED response: %+v", tr)
		}

		_, _ = conn.Write(EncodeGoAway(1, ErrCodeNoError, nil))
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		defer mu.Unlock()
		if !gotProbe.TokenRedeemed || gotProbe.RedeemedClaims.TokenID != gitTokID || gotProbe.RedeemedChannel != "git" {
			t.Errorf("Protobuf token redemption failed: %+v", gotProbe)
		}
		// User-Agent held a token so ClientTag fell back cleanly to Authority!
		if gotProbe.ClientTag != "proto-worker.local:50051" || gotProbe.RedeemedWorker != "grpc-client/proto-worker.local:50051" {
			t.Errorf("ClientTag/RedeemedWorker polluted by token: tag=%q worker=%q", gotProbe.ClientTag, gotProbe.RedeemedWorker)
		}
	})

	t.Run("all 5 metadata headers + forged token + compressed gRPC anti-bomb", func(t *testing.T) {
		for _, hdrName := range []string{"authorization", "x-api-key", "x-auth-token", "x-vault-token", "x-consul-token"} {
			var mu sync.Mutex
			var gotProbe Probe
			cfg := DefaultConfig()
			cfg.World = w
			cfg.SigningKey = signingKey
			cfg.OnProbe = func(p Probe) {
				mu.Lock()
				gotProbe = p
				mu.Unlock()
			}
			addr, _, shutdown := startTestServer(t, cfg)
			conn, br, _ := dialH2C(t, addr)

			// Stream 1: valid token in hdrName + compressed=1 gRPC payload (must NOT decompress).
			_, _ = conn.Write(EncodeFrame(Frame{
				Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
				Payload: EncodeHeadersLiteral([]HeaderField{
					{Name: ":method", Value: "POST"},
					{Name: ":path", Value: "/grpc.health.v1.Health/Check"},
					{Name: hdrName, Value: envTok},
				}),
			}))
			_, _ = conn.Write(EncodeFrame(Frame{
				Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
				Payload: EncodeGRPCMessage([]byte{0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad}, true),
			}))
			res := readUnaryResponse(t, br, 1)
			if headerMap(res.trailers)["grpc-status"] != "0" {
				t.Fatalf("header %s compressed request failed: %+v", hdrName, res.trailers)
			}

			_, _ = conn.Write(EncodeGoAway(1, ErrCodeNoError, nil))
			var eof [1]byte
			_, _ = br.Read(eof[:])
			_ = conn.Close()
			shutdown()

			mu.Lock()
			if !gotProbe.TokenRedeemed || !gotProbe.CompressedFrame {
				t.Errorf("header %s: expected TokenRedeemed=true & CompressedFrame=true, got %+v", hdrName, gotProbe)
			}
			mu.Unlock()
		}

		// Forged token detection + oversized gRPC message (>64 KiB) rejection.
		var mu sync.Mutex
		var gotProbe Probe
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()
		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: "/northwind_ops.auth.v1.TokenService/IssueSession"},
				{Name: "x-api-key", Value: "nwk_forged00000000000000000000000000"},
			}),
		}))
		// 5-byte gRPC header claiming 70000 bytes (> 64 KiB ceiling).
		oversizedHdr := []byte{0x00, 0x00, 0x01, 0x11, 0x70}
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
			Payload: oversizedHdr,
		}))
		res := readUnaryResponse(t, br, 1)
		if headerMap(res.trailers)["grpc-status"] != "8" {
			t.Fatalf("expected grpc-status 8 (RESOURCE_EXHAUSTED), got %+v", res.trailers)
		}
		_, _ = conn.Write(EncodeGoAway(1, ErrCodeNoError, nil))
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		defer mu.Unlock()
		if !gotProbe.ForgedToken || gotProbe.TokenRedeemed {
			t.Errorf("expected ForgedToken=true TokenRedeemed=false, got %+v", gotProbe)
		}
	})
}

func TestOpSecZeroLeakageAndZeroInputReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-authority-reflect-9999",
		"attacker-ua-reflect-7777",
		"malicious-service-reflect-5555",
		"bad-method-reflect-3333",
		"inject-proto-payload-1111",
	}

	for _, tc := range []struct {
		name  string
		world *scene.World
	}{
		{name: "custom_profile", world: compileCustomWorld(t)},
		{name: "nil_world", world: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = tc.world
			addr, srv, shutdown := startTestServer(t, cfg)
			defer shutdown()

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var wireTranscript bytes.Buffer
			tr := bufio.NewReader(io.TeeReader(conn, &wireTranscript))

			_, _ = conn.Write([]byte(ClientPreface))
			_, _ = conn.Write(EncodeSettings(Setting{ID: SettingEnablePush, Val: 0}))
			_, _, _ = ReadFrame(tr, MaxFramePayloadBytes) // Server SETTINGS
			_, _, _ = ReadFrame(tr, MaxFramePayloadBytes) // Server SETTINGS ACK
			_, _ = conn.Write(EncodeSettingsAck())

			svcs := srv.CanonicalServices()
			evilBody := EncodeGRPCMessage(AppendString(nil, 1, evilInputs[4]), false)
			paths := []string{
				"/grpc.health.v1.Health/Check",
				"/grpc.health.v1.Health/List",
				"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
				"/" + svcs[0] + "/IssueSession",
				"/" + svcs[1] + "/GetSecret",
				"/" + svcs[2] + "/ListAccounts",
				"/" + evilInputs[2] + "/" + evilInputs[3],
			}
			for i, p := range paths {
				sid := uint32(i*2 + 1)
				_, _ = conn.Write(EncodeFrame(Frame{
					Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: sid},
					Payload: EncodeHeadersLiteral([]HeaderField{
						{Name: ":method", Value: "POST"},
						{Name: ":authority", Value: evilInputs[0]},
						{Name: ":path", Value: p},
						{Name: "user-agent", Value: evilInputs[1]},
					}),
				}))
				body := evilBody
				if strings.Contains(p, "ServerReflection") {
					// Include both evil host and descriptor symbol query to test zero reflection!
					req := AppendString(nil, 1, evilInputs[0])
					req = AppendString(req, 4, evilInputs[2])
					body = EncodeGRPCMessage(req, false)
				}
				_, _ = conn.Write(EncodeFrame(Frame{
					Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: sid},
					Payload: body,
				}))
				readUnaryResponse(t, tr, sid)
			}

			_, _ = conn.Write(EncodeGoAway(uint32(len(paths)*2+1), ErrCodeNoError, nil))
			var eof [1]byte
			_, _ = tr.Read(eof[:])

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

func TestConcurrentSessionsRace(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("grpc-race-signing-key-0123456789"))

	var (
		mu       sync.Mutex
		byWorker = make(map[string]Probe)
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxConns = 32
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		return fmt.Sprintf("%s_race_%s", w.TokenPrefix(), req.CampaignID),
			"ht-" + req.CampaignID[:8] + "-3401", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		byWorker[p.ClientTag] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	const workers = 16
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			ua := fmt.Sprintf("sim-worker-%02d", idx)
			conn, br, _ := dialH2C(t, addr)
			defer conn.Close()

			_, _ = conn.Write(EncodeFrame(Frame{
				Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 1},
				Payload: EncodeHeadersLiteral([]HeaderField{
					{Name: ":method", Value: "POST"},
					{Name: ":authority", Value: "127.0.0.1:50051"},
					{Name: ":path", Value: "/northwind_ops.secrets.v1.VaultService/GetSecret"},
					{Name: "user-agent", Value: ua},
					{Name: "authorization", Value: "Bearer " + tok},
				}),
			}))
			res := readUnaryResponse(t, br, 1)
			if headerMap(res.trailers)["grpc-status"] != "0" {
				t.Errorf("worker %d grpc-status = %q", idx, headerMap(res.trailers)["grpc-status"])
			}

			_, _ = conn.Write(EncodeGoAway(1, ErrCodeNoError, nil))
			var eof [1]byte
			_, _ = br.Read(eof[:])
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(byWorker) != workers {
		t.Fatalf("expected %d distinct worker probes, got %d", workers, len(byWorker))
	}
	for i := 0; i < workers; i++ {
		ua := fmt.Sprintf("sim-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byWorker[ua]
		if !ok {
			t.Fatalf("missing probe for %s", ua)
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "grpc-client/"+ua {
			t.Errorf("worker %s attribution mismatch: %+v", ua, p)
		}
	}
}

func TestConfigNormalizationFallbackMintAndTarpitCancel(t *testing.T) {
	srv := New(Config{
		MaxConns:   9999,
		MaxFrames:  9999,
		MaxStreams: 9999,
		DelayMin:   -5 * time.Millisecond,
		DelayMax:   -1 * time.Millisecond,
	})
	if srv.cfg.MaxConns != MaxConnsUpperBound || srv.cfg.MaxFrames != MaxFramesUpperBound || srv.cfg.MaxStreams != MaxStreamsUpperBound {
		t.Fatalf("upper bounds not clamped: %+v", srv.cfg)
	}
	if srv.cfg.TokenChannel != DefaultTokenChannel {
		t.Fatalf("TokenChannel = %d, want %d", srv.cfg.TokenChannel, DefaultTokenChannel)
	}
	if got := srv.CanonicalServices(); len(got) != 4 || got[0] != "grpc_mesh.auth.v1.TokenService" {
		t.Fatalf("unexpected default CanonicalServices: %v", got)
	}

	srvLow := New(Config{MaxConns: -3, MaxFrames: -3, MaxStreams: -3})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxFrames != 1 || srvLow.cfg.MaxStreams != 1 {
		t.Fatalf("lower bounds not clamped: %+v", srvLow.cfg)
	}
	if err := srv.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Verify MaxStreams refusal (RST_STREAM REFUSED_STREAM) & built-in SigningKey mint fallback.
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("grpc-fallback-mint-key-012345678"))
	var mu sync.Mutex
	var gotProbe Probe
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.TokenChannel = scene.ChannelEnv // registered channel exercises scene.EncodeToken fallback
	cfg.MaxStreams = 1
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		gotProbe = p
		mu.Unlock()
	}
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, br, _ := dialH2C(t, addr)
	defer conn.Close()

	// Open stream 1 without END_STREAM (occupies the 1 concurrent stream slot).
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/northwind_ops.auth.v1.TokenService/IssueSession"},
		}),
	}))
	// Stream 3 exceeds MaxStreams=1 -> must receive RST_STREAM(REFUSED_STREAM).
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 3},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/grpc.health.v1.Health/Check"},
		}),
	}))
	rst, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || rst.Header.Type != FrameRSTStream || rst.Header.StreamID != 3 || binary.BigEndian.Uint32(rst.Payload) != ErrCodeRefusedStream {
		t.Fatalf("expected RST_STREAM REFUSED_STREAM on stream 3, got %+v payload=%x err=%v", rst.Header, rst.Payload, err)
	}
	// Finish stream 1 cleanly.
	_, _ = conn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
	}))
	res := readUnaryResponse(t, br, 1)
	if headerMap(res.trailers)["grpc-status"] != "0" || len(res.messages) != 1 {
		t.Fatalf("stream 1 failed: %+v", res)
	}
	_, _ = conn.Write(EncodeGoAway(3, ErrCodeNoError, nil))
	var eof [1]byte
	_, _ = br.Read(eof[:])

	mu.Lock()
	if gotProbe.TokenIssued == "" || len(gotProbe.IssuedTokens) != 1 {
		t.Errorf("expected SigningKey fallback mint, got %+v", gotProbe)
	}
	mu.Unlock()

	// Verify context cancellation immediately aborts tarpit delay.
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

	dbr := bufio.NewReader(clientConn)
	_, _ = clientConn.Write([]byte(ClientPreface))
	_, _, _ = ReadFrame(dbr, MaxFramePayloadBytes) // Server SETTINGS
	_, _ = clientConn.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders | FlagEndStream, StreamID: 1},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/grpc.health.v1.Health/Check"},
		}),
	}))

	time.AfterFunc(30*time.Millisecond, cancel)
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not respect context cancellation")
	}
}

func TestAdditionalFrameTypesPaddedDataAndBasicAuth(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("grpc-extra-test-signing-key-0123"))
	campID := "112233445566"
	envTok, envTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, campID, 4)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	t.Run("WINDOW_UPDATE, PRIORITY, unknown frame, padded+split DATA, Basic auth, closed-stream DATA", func(t *testing.T) {
		var mu sync.Mutex
		var gotProbe Probe
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()

		// Send client WINDOW_UPDATE (stream 0), PRIORITY (stream 1), and unknown extension frame (type 0x0A).
		_, _ = conn.Write(EncodeWindowUpdate(0, 65536))
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FramePriority, StreamID: 1},
			Payload: []byte{0, 0, 0, 0, 32},
		}))
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: 0x0A, StreamID: 0},
			Payload: []byte{1, 2, 3, 4},
		}))

		// Basic auth carrying envTok in password + padded DATA split across 2 frames for ServerReflectionInfo!
		basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc-user:"+envTok))
		_, _ = conn.Write(EncodeFrame(Frame{
			Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
			Payload: EncodeHeadersLiteral([]HeaderField{
				{Name: ":method", Value: "POST"},
				{Name: ":path", Value: "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
				{Name: "user-agent", Value: "extra-frame-worker"},
				{Name: "authorization", Value: basicAuth},
			}),
		}))

		// Split 5-byte gRPC message across 2 DATA frames (first padded with 2 bytes).
		fullMsg := EncodeGRPCMessage(AppendString(nil, 7, ""), false)
		paddedPart1 := append([]byte{2}, fullMsg[:3]...)
		paddedPart1 = append(paddedPart1, 0, 0)
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameData, Flags: FlagPadded, StreamID: 1},
			Payload: paddedPart1,
		}))
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
			Payload: fullMsg[3:],
		}))

		res := readUnaryResponse(t, br, 1)
		if headerMap(res.trailers)["grpc-status"] != "0" || len(res.messages) != 1 {
			t.Fatalf("padded split reflection failed: trailers=%+v msgs=%d", res.trailers, len(res.messages))
		}

		// Sending DATA on already-closed stream 1 produces RST_STREAM(STREAM_CLOSED) without killing connection.
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
			Payload: []byte("late"),
		}))
		var gotRST bool
		for !gotRST {
			f, _, err := ReadFrame(br, MaxFramePayloadBytes)
			if err != nil {
				t.Fatalf("waiting for RST_STREAM on closed stream: %v", err)
			}
			if f.Header.Type == FrameWindowUpdate {
				continue
			}
			if f.Header.Type != FrameRSTStream || f.Header.StreamID != 1 || binary.BigEndian.Uint32(f.Payload) != ErrCodeStreamClosed {
				t.Fatalf("expected RST_STREAM STREAM_CLOSED, got %+v payload=%x", f.Header, f.Payload)
			}
			gotRST = true
		}

		// Zero-increment WINDOW_UPDATE on non-zero stream -> RST_STREAM(PROTOCOL_ERROR).
		_, _ = conn.Write(EncodeWindowUpdate(3, 0))
		rst3, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || rst3.Header.Type != FrameRSTStream || rst3.Header.StreamID != 3 || binary.BigEndian.Uint32(rst3.Payload) != ErrCodeProtocolError {
			t.Fatalf("expected RST_STREAM PROTOCOL_ERROR on zero window update, got %+v err=%v", rst3.Header, err)
		}

		_, _ = conn.Write(EncodeGoAway(3, ErrCodeNoError, nil))
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		defer mu.Unlock()
		if !gotProbe.TokenRedeemed || gotProbe.RedeemedClaims.TokenID != envTokID {
			t.Errorf("expected token redemption, got %+v", gotProbe)
		}
	})

	t.Run("oversized CONTINUATION >16KiB returns GOAWAY COMPRESSION_ERROR", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialH2C(t, addr)
		defer conn.Close()

		chunk := bytes.Repeat([]byte{0x83}, 10000)
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameHeaders, Flags: 0, StreamID: 1},
			Payload: chunk,
		}))
		_, _ = conn.Write(EncodeFrame(Frame{
			Header:  FrameHeader{Type: FrameContinuation, Flags: FlagEndHeaders, StreamID: 1},
			Payload: chunk, // 20000 > 16384
		}))

		f, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || f.Header.Type != FrameGoAway || binary.BigEndian.Uint32(f.Payload[4:8]) != ErrCodeCompressionError {
			t.Fatalf("expected GOAWAY COMPRESSION_ERROR for >16KiB CONTINUATION, got %+v err=%v", f.Header, err)
		}
	})

	t.Run("ExtractProtoStrings handles varint/fixed64/fixed32 and enforces MaxProtoDepth=4", func(t *testing.T) {
		// Build a message with varint (wt 0), fixed64 (wt 1), fixed32 (wt 5), and a clean string.
		var msg []byte
		msg = AppendVarintField(msg, 1, 42)
		msg = AppendVarint(msg, (2<<3)|1) // fixed64
		msg = append(msg, 1, 2, 3, 4, 5, 6, 7, 8)
		msg = AppendVarint(msg, (3<<3)|5) // fixed32
		msg = append(msg, 9, 10, 11, 12)
		msg = AppendString(msg, 4, "leaf-string")

		strs := ExtractProtoStrings(msg)
		if len(strs) != 1 || strs[0] != "leaf-string" {
			t.Fatalf("ExtractProtoStrings mixed wire types = %v, want [leaf-string]", strs)
		}

		// Nest 6 levels deep: depth cap = 4 must terminate cleanly without panic or infinite recursion.
		nested := AppendString(nil, 1, "too-deep-token")
		for i := 0; i < 6; i++ {
			nested = AppendMessage(nil, 1, nested)
		}
		deepStrs := ExtractProtoStrings(nested)
		if len(deepStrs) > MaxProtoStrings {
			t.Fatalf("deep ExtractProtoStrings exceeded cap: %d", len(deepStrs))
		}
	})
}

package grpcdecoy

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
)

type fuzzAddr string

func (a fuzzAddr) Network() string { return "tcp" }
func (a fuzzAddr) String() string  { return string(a) }

type fuzzConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *fuzzConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *fuzzConn) Write(p []byte) (int, error) {
	if c.w.Len() < 64<<10 {
		rem := (64 << 10) - c.w.Len()
		if len(p) > rem {
			c.w.Write(p[:rem])
		} else {
			c.w.Write(p)
		}
	}
	return len(p), nil
}
func (c *fuzzConn) Close() error                     { return nil }
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:50051") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.88:54321") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzGRPCH2FrameAndHPACK (Fuzz #35) exercises HTTP/2 framing, RFC 7541 HPACK &
// Appendix B Huffman round-trip/validation, gRPC 5B message framing, recursive
// Protobuf string extraction, and full h2c connection handling under adversarial inputs.
func FuzzGRPCH2FrameAndHPACK(f *testing.F) {
	var fullSession bytes.Buffer
	fullSession.WriteString(ClientPreface)
	fullSession.Write(EncodeSettings(
		Setting{ID: SettingEnablePush, Val: 0},
		Setting{ID: SettingMaxFrameSize, Val: MaxFramePayloadBytes},
	))
	fullSession.Write(EncodePing(false, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}))

	var huffBlock []byte
	huffBlock = append(huffBlock, 0x83, 0x86)
	huffBlock = appendHPACKHuffmanLiteral(huffBlock, true, 4, "", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo")
	huffBlock = appendHPACKHuffmanLiteral(huffBlock, true, 58, "", "fuzz-client/1.0")
	huffBlock = appendHPACKHuffmanLiteral(huffBlock, false, 23, "", "Bearer nwk_forged_sample_0000000000000001")
	fullSession.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
		Payload: huffBlock,
	}))
	fullSession.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
		Payload: EncodeGRPCMessage(AppendString(nil, 7, ""), false),
	}))
	fullSession.Write(EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 3},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":path", Value: "/northwind_ops.secrets.v1.VaultService/GetSecret"},
		}),
	}))
	fullSession.Write(EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 3},
		Payload: EncodeGRPCMessage(AppendMessage(nil, 1, AppendString(nil, 1, "nwk_forged_sample_0000000000000002")), false),
	}))
	fullSession.Write(EncodeGoAway(3, ErrCodeNoError, nil))

	f.Add(fullSession.Bytes())
	f.Add(huffBlock)
	f.Add(EncodeHuffman([]byte("www.example.com")))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})                                // Huffman EOS
	f.Add([]byte{0x01, 0x00, 0x01, FrameData, 0, 0, 0, 0, 1})            // 24-bit oversized frame bomb
	f.Add(appendHPACKInt(nil, 0x20, 5, MaxDynamicTableBytes+512))        // HPACK dynamic table size bomb
	f.Add(EncodeGRPCMessage([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00}, true)) // compressed gRPC frame
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{})

	world := compileCustomWorld(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Direct ReadFrame length & bounds invariants.
		frame, n, err := ReadFrame(bytes.NewReader(data), MaxFramePayloadBytes)
		if n < 0 || n > len(data) || n > MaxFramePayloadBytes+FrameHeaderLen {
			t.Fatalf("ReadFrame bytesRead out of bounds: n=%d len=%d", n, len(data))
		}
		if err == nil && len(frame.Payload) > MaxFramePayloadBytes {
			t.Fatalf("ReadFrame returned oversized payload: %d", len(frame.Payload))
		}

		// 2. Huffman round-trip & bounded decode invariants.
		if len(data) <= MaxHeaderStringBytes {
			enc := EncodeHuffman(data)
			dec, herr := DecodeHuffman(enc)
			if herr != nil {
				t.Fatalf("Huffman round-trip failed for len=%d: %v", len(data), herr)
			}
			if !bytes.Equal(dec, data) {
				t.Fatalf("Huffman round-trip mismatch: got len=%d want len=%d", len(dec), len(data))
			}
		}
		if decRaw, derr := DecodeHuffman(data); derr == nil && len(decRaw) > MaxHeaderStringBytes {
			t.Fatalf("DecodeHuffman exceeded 4 KiB cap: %d", len(decRaw))
		}

		// 3. HPACK bounded decode invariants.
		if hdrs, herr := DecodeHeaderBlock(data); herr == nil {
			if len(hdrs) > MaxHeaderFields {
				t.Fatalf("DecodeHeaderBlock exceeded MaxHeaderFields: %d", len(hdrs))
			}
			total := 0
			for _, hf := range hdrs {
				if len(hf.Name) > MaxHeaderStringBytes || len(hf.Value) > MaxHeaderStringBytes {
					t.Fatalf("DecodeHeaderBlock string exceeded 4 KiB cap")
				}
				total += len(hf.Name) + len(hf.Value)
			}
			if total > MaxHeaderBlockBytes {
				t.Fatalf("DecodeHeaderBlock total decoded exceeded 16 KiB cap: %d", total)
			}
		}

		// 4. gRPC 5-byte message & Protobuf extraction bounds invariants.
		if payload, _, consumed, gerr := DecodeGRPCMessage(data, MaxGRPCMessageBytes); gerr == nil {
			if len(payload) > MaxGRPCMessageBytes || consumed < 5 || consumed > len(data) {
				t.Fatalf("DecodeGRPCMessage out of bounds: payload=%d consumed=%d len=%d", len(payload), consumed, len(data))
			}
		}
		strs := ExtractProtoStrings(data)
		if len(strs) > MaxProtoStrings {
			t.Fatalf("ExtractProtoStrings exceeded cap: %d", len(strs))
		}
		for _, s := range strs {
			if len(s) > MaxProtoStringLen {
				t.Fatalf("ExtractProtoStrings string exceeded 4 KiB: %d", len(s))
			}
		}

		// 5. Full h2c connection handler invariants.
		var gotProbe Probe
		srv := New(Config{
			World:      world,
			MaxFrames:  32,
			MaxStreams: 8,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.Services) > maxProbeServices {
			t.Fatalf("Probe.Services exceeded cap: %d", len(gotProbe.Services))
		}
		if len(gotProbe.Methods) > maxProbeMethods {
			t.Fatalf("Probe.Methods exceeded cap: %d", len(gotProbe.Methods))
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.FramesSeen > 32 {
			t.Fatalf("Probe.FramesSeen exceeded MaxFrames: %d", gotProbe.FramesSeen)
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
	})
}

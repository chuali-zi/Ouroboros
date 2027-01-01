package modbusdecoy

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:502") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:51234") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzModbusWireAndMBAP (Fuzz #49) bombards the pure-Go Modbus-TCP MBAP frame
// parser, register ASCII packer/unpacker, and full handleConn 9-FC state
// machine without sockets while enforcing anti-OOM bounds, PDU <= 253B,
// telemetry caps, and OpSec zero-leak invariants.
func FuzzModbusWireAndMBAP(f *testing.F) {
	mustFrame := func(tx uint16, uid, fc uint8, data []byte) []byte {
		b, err := EncodeFrame(tx, uid, fc, data)
		if err != nil {
			f.Fatalf("seed EncodeFrame: %v", err)
		}
		return b
	}

	// Seed 1: Full 9-FC Modbus-TCP session + illegal FC.
	var fullSession bytes.Buffer
	fullSession.Write(mustFrame(1, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeRegular, 0x00}))
	fullSession.Write(mustFrame(2, 1, FCReadCoils, makeReadRangeData(0, 16)))
	fullSession.Write(mustFrame(3, 1, FCReadDiscreteInputs, makeReadRangeData(0, 16)))
	fullSession.Write(mustFrame(4, 1, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount)))
	fullSession.Write(mustFrame(5, 1, FCReadInputRegisters, makeReadRangeData(0, 8)))
	fullSession.Write(mustFrame(6, 1, FCWriteSingleCoil, []byte{0x00, 0x02, 0xFF, 0x00}))
	fullSession.Write(mustFrame(7, 1, FCWriteSingleRegister, []byte{0x00, 0x0A, 0x12, 0x34}))
	fullSession.Write(mustFrame(8, 1, FCWriteMultipleCoils, []byte{0x00, 0x00, 0x00, 0x08, 0x01, 0xAA}))
	fullSession.Write(mustFrame(9, 1, FCWriteMultipleRegisters, makeWriteMultiRegData(400, []byte("MAINT:nwk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))))
	fullSession.Write(mustFrame(10, 1, 0x42, []byte{0x01, 0x02}))
	f.Add(fullSession.Bytes(), "nwk_0123456789abcdef0123456789abcdef")

	// Seed 2: Anti-OOM huge MBAP length (65535), non-zero ProtocolID, truncated frames, empty.
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0xFF, 0xFF, 0x01, 0x03}, "MAINT:test")
	f.Add([]byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01}, "")
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01}, "odd")
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00}, strings.Repeat("A", 128))
	f.Add([]byte{}, "")

	world := compileCustomWorld(f)
	bannedAll := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	bannedLong := []string{"ouroboros", "helios", "hl_sid", "hlia"}

	f.Fuzz(func(t *testing.T, wire []byte, tokenText string) {
		// 1. Register packing/unpacking invariants (zero panics, bounded output).
		packed := PackTokenRegisters(tokenText)
		unpacked := UnpackASCIIFromRegisters(packed[:])
		if len(unpacked) > TokenRegisterCount*2 {
			t.Fatalf("UnpackASCIIFromRegisters exceeded 96B: %d", len(unpacked))
		}
		if strings.IndexByte(unpacked, 0) >= 0 {
			t.Fatalf("UnpackASCIIFromRegisters contained NUL byte: %q", unpacked)
		}

		// 2. Bounded ReadFrame anti-OOM & byte-accounting invariants.
		fr, rn, ferr := ReadFrame(bytes.NewReader(wire))
		clear(fr.Data)
		if rn < 0 || rn > len(wire) || rn > MaxADULen {
			t.Fatalf("ReadFrame bytesRead out of bounds: rn=%d len=%d", rn, len(wire))
		}
		if ferr == nil {
			if fr.Header.ProtocolID != 0 || fr.Header.Length < MinMBAPLength || fr.Header.Length > MaxMBAPLength {
				t.Fatalf("ReadFrame returned invalid header without error: %+v", fr.Header)
			}
			if len(fr.Data) != int(fr.Header.Length)-2 {
				t.Fatalf("ReadFrame data len=%d != Length-2 (%d)", len(fr.Data), int(fr.Header.Length)-2)
			}
		}

		// 3. Full handleConn execution without sockets.
		var gotProbe Probe
		srv := New(Config{
			World:       world,
			MaxCommands: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(wire)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.UnitIDs) > maxProbeUnitIDs {
			t.Fatalf("Probe.UnitIDs exceeded cap: %d", len(gotProbe.UnitIDs))
		}
		if len(gotProbe.FunctionCodes) > maxProbeFunctionCodes {
			t.Fatalf("Probe.FunctionCodes exceeded cap: %d", len(gotProbe.FunctionCodes))
		}
		for _, fn := range gotProbe.FunctionCodes {
			if len(fn) > maxProbeFunctionBytes {
				t.Fatalf("Probe.FunctionCodes item exceeded %dB: %d", maxProbeFunctionBytes, len(fn))
			}
		}
		if len(gotProbe.ReadTargets) > maxProbeReadTargets {
			t.Fatalf("Probe.ReadTargets exceeded cap: %d", len(gotProbe.ReadTargets))
		}
		for _, rt := range gotProbe.ReadTargets {
			if len(rt) > maxProbeTargetBytes {
				t.Fatalf("Probe.ReadTargets item exceeded %dB: %d", maxProbeTargetBytes, len(rt))
			}
		}
		if len(gotProbe.WriteTargets) > maxProbeWriteTargets {
			t.Fatalf("Probe.WriteTargets exceeded cap: %d", len(gotProbe.WriteTargets))
		}
		for _, wt := range gotProbe.WriteTargets {
			if len(wt) > maxProbeTargetBytes {
				t.Fatalf("Probe.WriteTargets item exceeded %dB: %d", maxProbeTargetBytes, len(wt))
			}
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 || gotProbe.CommandCount < 0 || gotProbe.ExceptionCount < 0 {
			t.Fatalf("negative probe counters: %+v", gotProbe)
		}

		// 4. Every emitted response frame must be a valid <=MaxADULen MBAP ADU
		//    and satisfy strict PDU length and OpSec zero-leak invariants.
		respReader := bytes.NewReader(fc.w.Bytes())
		for {
			resp, _, rerr := ReadFrame(respReader)
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				t.Fatalf("server emitted malformed Modbus response ADU: %v", rerr)
			}
			pduLen := 1 + len(resp.Data)
			if pduLen > MaxPDULen {
				t.Fatalf("server response PDU exceeded %dB: %d", MaxPDULen, pduLen)
			}
			if resp.FunctionCode == FCReadDeviceID && pduLen > 249 {
				t.Fatalf("0x2B/0x0E response PDU exceeded 249B: %d", pduLen)
			}
			lowerData := strings.ToLower(string(resp.Data))
			if resp.FunctionCode == FCWriteSingleRegister {
				// Standard 0x06 echoes exact 4B [addrHi(0..1), addrLo, valHi, valLo].
				if len(resp.Data) != 4 {
					t.Fatalf("0x06 echo len=%d, want 4", len(resp.Data))
				}
				for _, word := range bannedLong {
					if strings.Contains(lowerData, word) {
						t.Fatalf("0x06 response OpSec leak %q", word)
					}
				}
			} else {
				for _, word := range bannedAll {
					if strings.Contains(lowerData, word) {
						t.Fatalf("response fc=0x%02x OpSec leak %q", resp.FunctionCode, word)
					}
				}
			}
		}
	})
}

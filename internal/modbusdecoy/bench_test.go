package modbusdecoy

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkModbusWireSession (Bench #80) measures an end-to-end pure-Go
// Modbus-TCP PLC wire session (0x2B/0x0E Read Device ID -> 0x03 Holding
// Registers [400..447] minting a session-idempotent Channel 42 token ->
// 0x01 Read Coils -> 0x04 Read Input Registers -> 0x06 Write Single Register ->
// 0x10 Write Multiple Registers redeeming a cross-channel HoneyToken) over
// net.Pipe with zero outbound dialing.
func BenchmarkModbusWireSession(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("modbusdecoy-bench-secret-key-012"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "abcdef012345", 1)
	if err != nil {
		b.Fatal(err)
	}

	srv := New(Config{
		World:      w,
		SigningKey: signingKey,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fn, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			return w.TokenPrefix() + "_benchmintedmodbus00000000000001", "ht-abcdef01-4201", true
		},
	})

	reqDevID, _ := EncodeFrame(1, 1, FCReadDeviceID, []byte{MEITypeReadDeviceID, DevIDCodeRegular, 0x00})
	reqHR, _ := EncodeFrame(2, 1, FCReadHoldingRegisters, makeReadRangeData(TokenRegisterBase, TokenRegisterCount))
	reqCoils, _ := EncodeFrame(3, 1, FCReadCoils, makeReadRangeData(0, 16))
	reqIR, _ := EncodeFrame(4, 1, FCReadInputRegisters, makeReadRangeData(0, 8))
	reqWReg, _ := EncodeFrame(5, 1, FCWriteSingleRegister, []byte{0x00, 0x0A, 0x12, 0x34})
	reqWRegs, _ := EncodeFrame(6, 1, FCWriteMultipleRegisters, makeWriteMultiRegData(400, []byte("MAINT:"+authTok)))
	reqs := [][]byte{reqDevID, reqHR, reqCoils, reqIR, reqWReg, reqWRegs}

	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleConn(ctx, serverConn)
		}()

		br := bufio.NewReaderSize(clientConn, 1024)
		for _, req := range reqs {
			if _, err := clientConn.Write(req); err != nil {
				b.Fatal(err)
			}
			if _, _, err := ReadFrame(br); err != nil {
				b.Fatal(err)
			}
		}

		_ = clientConn.Close()
		<-done
	}
}

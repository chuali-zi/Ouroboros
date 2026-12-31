package grpcdecoy

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkGRPCWireRPC (Bench #66) measures an end-to-end pure-Go h2c handshake
// (ClientPreface, SETTINGS/ACK, Health/Check + TokenService/IssueSession with
// cross-channel HoneyToken redemption and Channel 34 minting, plus GOAWAY) over net.Pipe.
func BenchmarkGRPCWireRPC(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("grpcdecoy-bench-secret-key-01234"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "abcdef012345", 1)
	if err != nil {
		b.Fatal(err)
	}

	srv := New(Config{
		World:     w,
		MaxFrames: MaxFramesUpperBound,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fn, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			return w.TokenPrefix() + "_benchmintedgrpc0000000000000001", "ht-abcdef01-3401", true
		},
	})

	prefaceBytes := []byte(ClientPreface)
	clientSettings := EncodeSettings(
		Setting{ID: SettingEnablePush, Val: 0},
		Setting{ID: SettingMaxFrameSize, Val: MaxFramePayloadBytes},
	)
	settingsAck := EncodeSettingsAck()
	rpcHeaders := EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameHeaders, Flags: FlagEndHeaders, StreamID: 1},
		Payload: EncodeHeadersLiteral([]HeaderField{
			{Name: ":method", Value: "POST"},
			{Name: ":scheme", Value: "http"},
			{Name: ":authority", Value: "grpc.northwind-ops.example:50051"},
			{Name: ":path", Value: "/northwind_ops.auth.v1.TokenService/IssueSession"},
			{Name: "content-type", Value: "application/grpc"},
			{Name: "user-agent", Value: "bench-worker"},
			{Name: "authorization", Value: "Bearer " + authTok},
		}),
	})
	rpcData := EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameData, Flags: FlagEndStream, StreamID: 1},
		Payload: EncodeGRPCMessage(AppendString(nil, 1, "svc-ledger-sync"), false),
	})
	goAway := EncodeGoAway(1, ErrCodeNoError, nil)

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

		br := bufio.NewReaderSize(clientConn, 4096)

		if _, err := clientConn.Write(prefaceBytes); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Header.Type != FrameSettings {
			b.Fatalf("Server SETTINGS read failed: hdr=%+v err=%v", f.Header, err)
		}

		if _, err := clientConn.Write(clientSettings); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Header.Type != FrameSettings || f.Header.Flags&FlagAck == 0 {
			b.Fatalf("Server SETTINGS ACK read failed: hdr=%+v err=%v", f.Header, err)
		}
		if _, err := clientConn.Write(settingsAck); err != nil {
			b.Fatal(err)
		}

		if _, err := clientConn.Write(rpcHeaders); err != nil {
			b.Fatal(err)
		}
		if _, err := clientConn.Write(rpcData); err != nil {
			b.Fatal(err)
		}

		// Expect WINDOW_UPDATE (stream 0) + Response HEADERS + DATA + Trailers HEADERS(END_STREAM).
		for {
			f, _, err := ReadFrame(br, MaxFramePayloadBytes)
			if err != nil {
				b.Fatalf("RPC response read failed: %v", err)
			}
			if f.Header.Type == FrameHeaders && f.Header.Flags&FlagEndStream != 0 {
				break
			}
		}

		if _, err := clientConn.Write(goAway); err != nil {
			b.Fatal(err)
		}
		_ = clientConn.Close()
		<-done
	}
}

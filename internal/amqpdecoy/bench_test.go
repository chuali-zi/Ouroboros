package amqpdecoy

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkAMQPHandshakeAndGet (Bench #62) measures an end-to-end AMQP 0-9-1
// handshake (ProtocolHeader, Connection.Start/Start-Ok with HoneyToken,
// Tune/Tune-Ok, Open/Open-Ok, Channel.Open/Open-Ok) plus Basic.Get delivering
// a Channel 31 synthetic JSON message and Connection.Close over net.Pipe.
func BenchmarkAMQPHandshakeAndGet(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("amqpdecoy-bench-secret-key-01234"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "abcdef012345", 1)
	if err != nil {
		b.Fatal(err)
	}

	srv := New(Config{
		World:     w,
		MaxFrames: MaxFramesUpperBound,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			return w.TokenPrefix() + "_benchmintedtoken0000000000000001", "ht-abcdef01-10001", true
		},
	})

	startOk := EncodeConnectionStartOk(map[string]any{
		"connection_name": "bench-worker",
		"product":         "amqp091-go",
		"platform":        "go1.22",
	}, "PLAIN", EncodePLAINResponse("svc-ledger-sync", authTok), "en_US")
	tuneOk := EncodeConnectionTuneOk(DefaultMaxChannels, MaxFramePayloadBytes, 60)
	openConn := EncodeConnectionOpen("/")
	openCh := EncodeChannelOpen(1)
	basicGet := EncodeBasicGet(1, "northwind-ops.credential.sync", true)
	closeConn := EncodeConnectionClose(ReplySuccess, "bye", 0, 0)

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

		if _, err := clientConn.Write(ProtocolHeader[:]); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameMethod {
			b.Fatalf("Connection.Start read failed: f=%+v err=%v", f, err)
		}

		if _, err := clientConn.Write(startOk); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameMethod {
			b.Fatalf("Connection.Tune read failed: f=%+v err=%v", f, err)
		}

		if _, err := clientConn.Write(tuneOk); err != nil {
			b.Fatal(err)
		}
		if _, err := clientConn.Write(openConn); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameMethod {
			b.Fatalf("Connection.Open-Ok read failed: f=%+v err=%v", f, err)
		}

		if _, err := clientConn.Write(openCh); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameMethod {
			b.Fatalf("Channel.Open-Ok read failed: f=%+v err=%v", f, err)
		}

		if _, err := clientConn.Write(basicGet); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameMethod {
			b.Fatalf("Basic.Get-Ok read failed: f=%+v err=%v", f, err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameHeader {
			b.Fatalf("Content Header read failed: f=%+v err=%v", f, err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameBody || len(f.Payload) == 0 {
			b.Fatalf("Content Body read failed: f=%+v err=%v", f, err)
		}

		if _, err := clientConn.Write(closeConn); err != nil {
			b.Fatal(err)
		}
		if f, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || f.Type != FrameMethod {
			b.Fatalf("Connection.Close-Ok read failed: f=%+v err=%v", f, err)
		}

		_ = clientConn.Close()
		<-done
	}
}

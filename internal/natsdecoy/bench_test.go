package natsdecoy

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkNATSWireSession (Bench #78) measures an end-to-end pure-Go
// NATS/JetStream wire session (INFO -> CONNECT redeeming a cross-channel
// HoneyToken -> PING/PONG -> SUB > delivering all 5 world-branded synthetic
// subjects carrying Channel 40 api_key/service_token/jwt_token -> PUB ->
// UNSUB) over net.Pipe with zero outbound dialing.
func BenchmarkNATSWireSession(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("natsdecoy-bench-secret-key-01234"))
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
			return w.TokenPrefix() + "_benchmintednats0000000000000001", "ht-abcdef01-4001", true
		},
	})

	connectBytes := []byte(fmt.Sprintf(
		"CONNECT {\"verbose\":true,\"lang\":\"go\",\"version\":\"1.37.0\",\"name\":\"bench-nats\",\"user\":\"svc-grid-nats\",\"pass\":%q}\r\n",
		authTok,
	))
	pingBytes := []byte("PING\r\n")
	subBytes := []byte("SUB > s1\r\n")
	pubBytes := []byte("PUB orders.northwind-grid.settlement 16\r\n{\"bench\":\"ping\"}\r\n")
	unsubBytes := []byte("UNSUB s1\r\n")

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
		_ = readCRLFLine(b, br) // INFO

		if _, err := clientConn.Write(connectBytes); err != nil {
			b.Fatal(err)
		}
		_ = readCRLFLine(b, br) // +OK

		if _, err := clientConn.Write(pingBytes); err != nil {
			b.Fatal(err)
		}
		_ = readCRLFLine(b, br) // PONG

		if _, err := clientConn.Write(subBytes); err != nil {
			b.Fatal(err)
		}
		_ = readCRLFLine(b, br) // +OK
		for m := 0; m < 5; m++ {
			_ = readWireMSG(b, br)
		}

		if _, err := clientConn.Write(pubBytes); err != nil {
			b.Fatal(err)
		}
		_ = readCRLFLine(b, br) // +OK

		if _, err := clientConn.Write(unsubBytes); err != nil {
			b.Fatal(err)
		}
		_ = readCRLFLine(b, br) // +OK

		_ = clientConn.Close()
		<-done
	}
}

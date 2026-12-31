package socksdecoy

import (
	"context"
	"io"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkSOCKS5PivotSession (Bench #72) measures an end-to-end pure-Go SOCKS5
// RFC 1928/1929 lateral-movement session (Greeting -> UserPass Auth redeeming a
// cross-channel HoneyToken -> CONNECT 169.254.169.254:80 IMDS -> synthetic HTTP
// 200 OK cloud credentials response embedding a Channel 37 HoneyToken and HS256
// JWT) over net.Pipe with zero outbound network dialing.
func BenchmarkSOCKS5PivotSession(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("socksdecoy-bench-secret-key-0123"))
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
			return w.TokenPrefix() + "_benchmintedsocks000000000000001", "ht-abcdef01-3701", true
		},
	})

	greetingBytes := encodeGreeting(MethodNoAuth, MethodUserPass)
	authBytes := encodeUserPass("svc-grid-egress", authTok)
	connectBytes := encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80)
	httpReqBytes := []byte("GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")

	ctx := context.Background()
	var sel [2]byte
	var authResp [2]byte
	var rep [10]byte

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleConn(ctx, serverConn)
		}()

		if _, err := clientConn.Write(greetingBytes); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(clientConn, sel[:]); err != nil || sel[1] != MethodUserPass {
			b.Fatalf("greeting reply failed: %x %v", sel, err)
		}

		if _, err := clientConn.Write(authBytes); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(clientConn, authResp[:]); err != nil || authResp[1] != AuthStatusOK {
			b.Fatalf("auth reply failed: %x %v", authResp, err)
		}

		if _, err := clientConn.Write(connectBytes); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(clientConn, rep[:]); err != nil || rep[1] != RepSucceeded {
			b.Fatalf("connect reply failed: %x %v", rep, err)
		}

		if _, err := clientConn.Write(httpReqBytes); err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, clientConn); err != nil {
			b.Fatal(err)
		}
		_ = clientConn.Close()
		<-done
	}
}

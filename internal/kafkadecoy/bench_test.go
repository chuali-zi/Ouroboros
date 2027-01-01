package kafkadecoy

import (
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkKafkaWireSession (Bench #76) measures an end-to-end pure-Go Apache
// Kafka binary wire protocol session (ApiVersions v3 -> SaslHandshake PLAIN ->
// SaslAuthenticate v2 redeeming a cross-channel HoneyToken -> Metadata v8 ->
// Fetch v11 returning a CRC32-C RecordBatch v2 carrying Channel 39 api_key,
// service_token, and HS256 JWT tokens) over net.Pipe with zero outbound dialing.
func BenchmarkKafkaWireSession(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("kafkadecoy-bench-secret-key-0123"))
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
			return w.TokenPrefix() + "_benchmintedkafka000000000000001", "ht-abcdef01-3901", true
		},
	})

	apiVerBytes := EncodeRequest(APIKeyApiVersions, 3, 1, "bench-kafka", true, buildApiVersionsV3Body("franz-go", "1.17.1"))
	handshakeBytes := EncodeRequest(APIKeySaslHandshake, 1, 2, "bench-kafka", false, buildSaslHandshakeBody("PLAIN"))
	authBytes := EncodeRequest(APIKeySaslAuthenticate, 2, 3, "bench-kafka", true, buildSaslAuthBody(2, append([]byte("\x00svc-grid-stream\x00"), []byte(authTok)...)))
	metadataBytes := EncodeRequest(APIKeyMetadata, 8, 4, "bench-kafka", false, buildMetadataBody(8, nil))
	fetchBytes := EncodeRequest(APIKeyFetch, 11, 5, "bench-kafka", false, buildFetchBody(11, "northwind-grid.auth.sessions", 0, 0))

	frames := [][]byte{apiVerBytes, handshakeBytes, authBytes, metadataBytes, fetchBytes}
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

		for _, frame := range frames {
			if _, err := clientConn.Write(frame); err != nil {
				b.Fatal(err)
			}
			_ = readResponsePayload(b, clientConn)
		}

		_ = clientConn.Close()
		<-done
	}
}

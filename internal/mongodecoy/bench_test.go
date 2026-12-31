package mongodecoy

import (
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkMongoWireSession (Bench #74) measures an end-to-end pure-Go MongoDB
// Wire Protocol OP_MSG session (hello -> saslStart PLAIN redeeming a
// cross-channel HoneyToken -> listDatabases -> find embedding Channel 38
// api_key, service_token, and HS256 JWT tokens) over net.Pipe with zero
// outbound network dialing.
func BenchmarkMongoWireSession(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mongodecoy-bench-secret-key-0123"))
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
			return w.TokenPrefix() + "_benchmintedmongo000000000000001", "ht-abcdef01-3801", true
		},
	})

	helloBytes := mustEncodeOpMsg(b, 1, BSONDoc{
		{Key: "hello", Type: BSONTypeInt32, Int32: 1},
		{Key: "client", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "application", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: "mongosh"}}},
			{Key: "driver", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: "nodejs"}}},
		}},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	authBytes := mustEncodeOpMsg(b, 2, BSONDoc{
		{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: BSONTypeBinary, BinSubtype: BSONBinaryGeneric, Binary: append([]byte("\x00svc-grid-db\x00"), []byte(authTok)...)},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	listDBBytes := mustEncodeOpMsg(b, 3, BSONDoc{
		{Key: "listDatabases", Type: BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	findBytes := mustEncodeOpMsg(b, 4, BSONDoc{
		{Key: "find", Type: BSONTypeString, Str: "service_tokens"},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
	})

	frames := [][]byte{helloBytes, authBytes, listDBBytes, findBytes}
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
			if _, _, err := ReadMessage(clientConn); err != nil {
				b.Fatal(err)
			}
		}

		_ = clientConn.Close()
		<-done
	}
}

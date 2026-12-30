package mysqldecoy

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func BenchmarkMySQLReadPacket(b *testing.B) {
	raw := buildHandshakeResponse41(
		DefaultServerCapabilities,
		"svc-ledger-sync",
		[]byte("nwk_benchmarktokenvalue0000000000001\x00"),
		"northwind_ops_prod",
		DefaultAuthPlugin,
		map[string]string{
			"_client_name":  "libmysql",
			"_program_name": "sim-mysql-c0000",
			"_os":           "Linux",
		},
	)
	var rdr bytes.Reader

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(raw)
		seq, payload, n, err := ReadPacket(&rdr, MaxPacketBytes)
		if err != nil || seq != 1 || len(payload) == 0 {
			b.Fatalf("ReadPacket failed: seq=%d len=%d err=%v", seq, len(payload), err)
		}
		sink = n
	}
	_ = sink
}

func BenchmarkMySQLRoundTrip(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mysqldecoy-bench-secret-key-0123"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "abcdef012345", 1)
	if err != nil {
		b.Fatal(err)
	}

	srv := New(Config{
		World:      w,
		MaxQueries: MaxQueriesUpperBound,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			return w.TokenPrefix() + "_benchmintedtoken0000000000000001", "ht-abcdef01-10001", true
		},
	})

	hsResp := buildHandshakeResponse41(
		DefaultServerCapabilities,
		"svc-ledger-sync",
		append([]byte(authTok), 0),
		"northwind_ops_prod",
		DefaultAuthPlugin,
		map[string]string{"_program_name": "bench-mysql"},
	)
	queryPkt := buildQueryPacket("SELECT * FROM api_keys;")
	quitPkt := buildQuitPacket()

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

		br := bufio.NewReaderSize(clientConn, 2048)

		if seq, _, _, err := ReadPacket(br, MaxPacketBytes); err != nil || seq != 0 {
			b.Fatalf("initial handshake read failed: seq=%d err=%v", seq, err)
		}
		if _, err := clientConn.Write(hsResp); err != nil {
			b.Fatal(err)
		}
		if r := readCommandResponse(b, br); !r.isOK {
			b.Fatalf("handshake auth failed: %+v", r)
		}
		if _, err := clientConn.Write(queryPkt); err != nil {
			b.Fatal(err)
		}
		if r := readCommandResponse(b, br); len(r.rows) == 0 {
			b.Fatalf("query returned 0 rows: %+v", r)
		}
		_, _ = clientConn.Write(quitPkt)
		_ = clientConn.Close()
		<-done
	}
}

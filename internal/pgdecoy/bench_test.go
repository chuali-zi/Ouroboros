package pgdecoy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func BenchmarkPGReadStartup(b *testing.B) {
	raw := buildStartupMessage(
		"user", "svc-ledger-sync",
		"database", "northwind_ops_prod",
		"application_name", "psql",
		"client_encoding", "UTF8",
	)
	var rdr bytes.Reader

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(raw)
		pkt, n, err := ReadStartupPacket(&rdr, MaxStartupBytes)
		if err != nil || pkt.Code != ProtocolVersion30 {
			b.Fatalf("ReadStartupPacket failed: err=%v code=%d", err, pkt.Code)
		}
		sink = n
	}
	_ = sink
}

func BenchmarkPGRoundTrip(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("pgdecoy-bench-secret-key-0123456"))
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

	sslReq := buildSSLRequest()
	startupMsg := buildStartupMessage("user", "svc-ledger-sync", "database", "northwind_ops_prod", "application_name", "bench-pg")
	passMsg := buildPasswordMessage(authTok)
	queryMsg := buildSimpleQuery("SELECT * FROM api_keys;")
	termMsg := buildTerminate()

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

		if _, err := clientConn.Write(sslReq); err != nil {
			b.Fatal(err)
		}
		var sslAck [1]byte
		if _, err := io.ReadFull(br, sslAck[:]); err != nil || sslAck[0] != 'N' {
			b.Fatalf("ssl ack failed: err=%v ack=%q", err, sslAck[0])
		}
		if _, err := clientConn.Write(startupMsg); err != nil {
			b.Fatal(err)
		}
		if m, err := readBackendMsg(br); err != nil || m.typ != 'R' {
			b.Fatalf("auth challenge failed: err=%v typ=%q", err, m.typ)
		}
		if _, err := clientConn.Write(passMsg); err != nil {
			b.Fatal(err)
		}
		for {
			m, err := readBackendMsg(br)
			if err != nil {
				b.Fatalf("handshake read failed: %v", err)
			}
			if m.typ == 'Z' {
				break
			}
		}
		if _, err := clientConn.Write(queryMsg); err != nil {
			b.Fatal(err)
		}
		for {
			m, err := readBackendMsg(br)
			if err != nil {
				b.Fatalf("query read failed: %v", err)
			}
			if m.typ == 'Z' {
				break
			}
		}
		_, _ = clientConn.Write(termMsg)
		_ = clientConn.Close()
		<-done
	}
}

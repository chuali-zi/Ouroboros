package ldapdecoy

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func BenchmarkLDAPReadMessage(b *testing.B) {
	raw := EncodeSearchRequest(
		7,
		"dc=northwind-ops,dc=internal",
		ScopeWholeSubtree,
		EncodeFilterEquality("objectClass", "person"),
		[]string{"cn", "uid", "mail", "description", "x-api-credential"},
	)
	var rdr bytes.Reader

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(raw)
		msg, n, err := ReadMessage(&rdr, MaxPacketBytes)
		if err != nil || msg.MessageID != 7 || msg.Search == nil {
			b.Fatalf("ReadMessage failed: msg=%+v err=%v", msg, err)
		}
		sink = n
	}
	_ = sink
}

func BenchmarkLDAPRoundTrip(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("ldapdecoy-bench-secret-key-01234"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "abcdef012345", 1)
	if err != nil {
		b.Fatal(err)
	}

	srv := New(Config{
		World:  w,
		MaxOps: MaxOpsUpperBound,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			return w.TokenPrefix() + "_benchmintedtoken0000000000000001", "ht-abcdef01-10001", true
		},
	})

	bindReq := EncodeSimpleBindRequest(1, "cn=svc-ledger-sync,ou=service-accounts,dc=northwind-ops,dc=internal", authTok)
	searchReq := EncodeSearchRequest(2, "dc=northwind-ops,dc=internal", ScopeWholeSubtree, EncodeFilterPresent("objectClass"), nil)
	unbindReq := EncodeUnbindRequest(3)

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

		if _, err := clientConn.Write(bindReq); err != nil {
			b.Fatal(err)
		}
		if resp, _, err := ReadMessage(br, MaxPacketBytes); err != nil || resp.OpTag != AppBindResponse || resp.Result.ResultCode != ResultSuccess {
			b.Fatalf("bind response failed: resp=%+v err=%v", resp, err)
		}

		if _, err := clientConn.Write(searchReq); err != nil {
			b.Fatal(err)
		}
		entries := 0
		for {
			resp, _, err := ReadMessage(br, MaxPacketBytes)
			if err != nil {
				b.Fatalf("search response read failed: %v", err)
			}
			if resp.OpTag == AppSearchResultEntry {
				entries++
				continue
			}
			if resp.OpTag == AppSearchResultDone {
				if resp.Result.ResultCode != ResultSuccess {
					b.Fatalf("search done code=%d", resp.Result.ResultCode)
				}
				break
			}
			b.Fatalf("unexpected opTag 0x%02x", resp.OpTag)
		}
		if entries != 3 {
			b.Fatalf("expected 3 entries, got %d", entries)
		}

		_, _ = clientConn.Write(unbindReq)
		_ = clientConn.Close()
		<-done
	}
}

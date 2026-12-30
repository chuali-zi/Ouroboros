package dnsdecoy

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func BenchmarkDNSParseQuery(b *testing.B) {
	w := compileWorld(b, customProfileJSON)
	key := testSigningKey(w)
	tok, _, err := scene.EncodeToken(w.TokenPrefix(), key, scene.ChannelEnv, 1, "aabbccddeeff", 42)
	if err != nil {
		b.Fatal(err)
	}
	pkt, err := BuildQueryPacket(0x1234, "sim-dns-c0."+tok+".oast.zenith-pay.internal", TypeTXT)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		q, err := ParseQuery(pkt)
		if err != nil {
			b.Fatalf("ParseQuery: %v", err)
		}
		sink = len(q.Question.RawLabels)
	}
	_ = sink
}

func BenchmarkDNSHandlePacket(b *testing.B) {
	w := compileWorld(b, customProfileJSON)
	key := testSigningKey(w)
	tok, _, err := scene.EncodeToken(w.TokenPrefix(), key, scene.ChannelEnv, 1, "aabbccddeeff", 42)
	if err != nil {
		b.Fatal(err)
	}
	pkt, err := BuildQueryPacket(0x2345, "sim-dns-c0."+tok+".oast.zenith-pay.internal", TypeTXT)
	if err != nil {
		b.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = key
	cfg.RatePerIPPerSec = MaxRatePerIPPerSec
	cfg.RateBurst = MaxRateBurst
	srv := New(cfg)

	const ipPool = 256
	ips := make([]string, ipPool)
	for i := range ips {
		ips[i] = fmt.Sprintf("198.51.100.%d", i)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		if i > 0 && i%(ipPool*(MaxRateBurst-1)) == 0 {
			b.StopTimer()
			srv.limiter.reset()
			b.StartTimer()
		}
		resp, _, ok := srv.HandlePacket(ips[i%ipPool], pkt)
		if !ok {
			b.Fatalf("HandlePacket dropped at iter %d", i)
		}
		sink = len(resp)
	}
	_ = sink
}

func BenchmarkDNSRoundTrip(b *testing.B) {
	w := compileWorld(b, customProfileJSON)
	key := testSigningKey(w)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = key
	cfg.MaxConcurrent = DefaultMaxConcurrent
	cfg.RatePerIPPerSec = MaxRatePerIPPerSec
	cfg.RateBurst = MaxRateBurst
	srv := New(cfg)

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, pc)
	}()
	defer func() {
		cancel()
		<-serveErr
	}()

	client, err := net.DialTimeout("udp4", pc.LocalAddr().String(), 2*time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	query, err := BuildQueryPacket(0x3456, "api.zenith-pay.internal", TypeA)
	if err != nil {
		b.Fatal(err)
	}
	buf := make([]byte, MaxResponseBytes)

	b.ReportAllocs()
	b.ResetTimer()
	inWindow := 0
	for i := 0; i < b.N; i++ {
		if inWindow >= MaxRateBurst-1 {
			b.StopTimer()
			srv.limiter.reset()
			inWindow = 0
			b.StartTimer()
		}
		if _, err := client.Write(query); err != nil {
			b.Fatalf("UDP write: %v", err)
		}
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := client.Read(buf)
		if err != nil || n < DNSHeaderBytes {
			b.Fatalf("UDP read: n=%d err=%v", n, err)
		}
		inWindow++
	}
	b.StopTimer()
}

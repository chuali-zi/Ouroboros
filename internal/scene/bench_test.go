package scene

import (
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
)

func BenchmarkSceneCompile(b *testing.B) {
	b.ReportAllocs()
	var sink *World
	for i := 0; i < b.N; i++ {
		w, err := Compile(config.Default)
		if err != nil {
			b.Fatal(err)
		}
		sink = w
	}
	_ = sink
}

func BenchmarkWorldShard(b *testing.B) {
	w, err := Compile(config.Default)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	var sink Shard
	for i := 0; i < b.N; i++ {
		sink = w.Shard("a1b2c3d4e5f6", i%64, 64)
	}
	_ = sink
}

func BenchmarkTokenEncodeVerify(b *testing.B) {
	w, err := Compile(config.Default)
	if err != nil {
		b.Fatal(err)
	}
	key := DeriveSigningKey(w.Seed(), []byte("bench-scene-secret-0123456789abc"))
	prefix := w.TokenPrefix()

	b.ReportAllocs()
	b.ResetTimer()
	var sinkClaims TokenClaims
	for i := 0; i < b.N; i++ {
		raw, _, err := EncodeToken(prefix, key, ChannelEnv, uint16(i%64), "a1b2c3d4e5f6", uint32(i+1))
		if err != nil {
			b.Fatal(err)
		}
		cl, _, ok := VerifyAnyToken(prefix, key, raw)
		if !ok {
			b.Fatal("VerifyAnyToken returned false")
		}
		sinkClaims = cl
	}
	_ = sinkClaims
}

func BenchmarkEpochWindowVerify(b *testing.B) {
	w, err := Compile(config.Default)
	if err != nil {
		b.Fatal(err)
	}
	key := DeriveSigningKey(w.Seed(), []byte("bench-epoch-secret-0123456789abc"))
	at := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	ew := DeriveEpochWindow(w.TokenPrefix(), key, at, 5*time.Minute, 2)
	// Mint a grace-slot token (lag 1) to exercise multi-slot verification.
	graceSlot := ew.Grace[0]
	raw, _, err := EncodeToken(graceSlot.Prefix, graceSlot.SigningKey, ChannelRotate, 3, "a1b2c3d4e5f6", 7)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	var sinkLag int
	for i := 0; i < b.N; i++ {
		_, _, lag, ok := VerifyAnyTokenWindow(ew, raw)
		if !ok || lag != 1 {
			b.Fatalf("VerifyAnyTokenWindow: ok=%v lag=%d", ok, lag)
		}
		sinkLag = lag
	}
	_ = sinkLag
}

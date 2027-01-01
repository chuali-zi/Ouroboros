package forensics

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func buildBenchCorpus(campaigns int) []byte {
	var buf bytes.Buffer
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	seq := 0
	for c := 0; c < campaigns; c++ {
		cid := fmt.Sprintf("camp-%04d", c)
		ipA := fmt.Sprintf("198.51.100.%d", 1+(c%250))
		ipB := fmt.Sprintf("203.0.113.%d", 1+(c%250))
		tok := fmt.Sprintf("ht-%04d", c)

		seq++
		fmt.Fprintf(&buf, `{"record_type":"event","event":{"seq":%d,"at":"%s","campaign_id":"%s","worker_id":"w-a","ip":"%s","user_agent":"curl/8.7.1","method":"GET","path":"/.env","honeytoken_id":"%s","token_action":"issued","route_kind":"recon_env","depth":0,"status":200,"latency_ms":10,"bytes":512,"signals":["recon_lure_hit"]}}`+"\n",
			seq, t0.Add(time.Duration(seq)*time.Second).Format(time.RFC3339), cid, ipA, tok)

		seq++
		fmt.Fprintf(&buf, `{"record_type":"event","event":{"seq":%d,"at":"%s","campaign_id":"%s","worker_id":"w-a","ip":"%s","method":"POST","path":"/v1/chat/completions","route_kind":"ai_gateway_chat","depth":1,"status":200,"latency_ms":25,"bytes":1024}}`+"\n",
			seq, t0.Add(time.Duration(seq)*time.Second).Format(time.RFC3339), cid, ipA)

		seq++
		fmt.Fprintf(&buf, `{"record_type":"event","event":{"seq":%d,"at":"%s","campaign_id":"%s","worker_id":"w-b","ip":"%s","method":"SSH","path":"/ssh/kexinit","route_kind":"ssh_decoy","resource_id":"ec7378c1a92f5a8dde428b7f72c361a7","payload_sample":"hassh=ec7378c1a92f5a8dde428b7f72c361a7","depth":2,"status":200,"latency_ms":18,"bytes":256}}`+"\n",
			seq, t0.Add(time.Duration(seq)*time.Second).Format(time.RFC3339), cid, ipB)

		seq++
		ts := t0.Add(time.Duration(seq) * time.Second).UnixMilli()
		fmt.Fprintf(&buf, `{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":5,"time":%d,"message":"Cross-worker correlation","finding_info":{"uid":"sig-%s-%d","title":"multi_worker_correlation","types":["multi_worker_correlation"],"created_time":%d},"src_endpoint":{"ip":"%s"},"unmapped":{"record_type":"signal","campaign_id":"%s","worker_id":"w-b","rule":"multi_worker_correlation","severity":"critical","path":"/dns/canary","depth":3,"honeytoken_id":"%s"}}`+"\n",
			ts, cid, seq, ts, ipB, cid, tok)
	}
	return buf.Bytes()
}

func BenchmarkForensicsAnalyze(b *testing.B) {
	corpus := buildBenchCorpus(32)
	b.ReportAllocs()
	b.SetBytes(int64(len(corpus)))
	b.ResetTimer()

	var sink *Report
	for i := 0; i < b.N; i++ {
		rep, err := Analyze(bytes.NewReader(corpus))
		if err != nil {
			b.Fatal(err)
		}
		sink = rep
	}
	_ = sink
}

func BenchmarkEvidenceBundleExportAndVerify(b *testing.B) {
	corpus := buildBenchCorpus(8)
	rep, err := Analyze(bytes.NewReader(corpus))
	if err != nil {
		b.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	key := bytes.Repeat([]byte("e"), EvidenceMinKeyBytes)
	genAt := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	warmupArchive, _, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{
		Key:         key,
		GeneratedAt: genAt,
	})
	if err != nil {
		b.Fatalf("warmup BuildOfflineEvidenceBundle: %v", err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(warmupArchive)))
	b.ResetTimer()

	var sink EvidenceVerifyResult
	for i := 0; i < b.N; i++ {
		archive, manifest, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{
			Key:         key,
			GeneratedAt: genAt,
		})
		if err != nil {
			b.Fatal(err)
		}
		res, err := VerifyEvidenceBundle(archive, EvidenceVerifyOptions{
			Key:           key,
			RequireSigned: true,
		})
		if err != nil {
			b.Fatal(err)
		}
		if !res.Valid || !res.SignatureVerified || res.BundleID != manifest.BundleID {
			b.Fatalf("unexpected verify result: %+v", res)
		}
		sink = res
	}
	_ = sink
}

func BenchmarkForensicsRenderSARIF(b *testing.B) {
	corpus := buildBenchCorpus(16)
	rep, err := Analyze(bytes.NewReader(corpus))
	if err != nil {
		b.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	warmup, err := RenderSARIF(*rep, tl)
	if err != nil {
		b.Fatalf("warmup RenderSARIF: %v", err)
	}
	if err := ValidateSARIF(warmup); err != nil {
		b.Fatalf("warmup ValidateSARIF: %v", err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(warmup)))
	b.ResetTimer()

	var sink []byte
	for i := 0; i < b.N; i++ {
		raw, err := RenderSARIF(*rep, tl)
		if err != nil {
			b.Fatal(err)
		}
		sink = raw
	}
	_ = sink
}

func BenchmarkForensicsRenderAttackNavigator(b *testing.B) {
	corpus := buildBenchCorpus(16)
	rep, err := Analyze(bytes.NewReader(corpus))
	if err != nil {
		b.Fatalf("Analyze: %v", err)
	}
	warmup, err := RenderAttackNavigator(rep, "")
	if err != nil {
		b.Fatalf("warmup RenderAttackNavigator: %v", err)
	}
	if err := ValidateAttackNavigator(warmup); err != nil {
		b.Fatalf("warmup ValidateAttackNavigator: %v", err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(warmup)))
	b.ResetTimer()

	var sink []byte
	for i := 0; i < b.N; i++ {
		raw, err := RenderAttackNavigator(rep, "")
		if err != nil {
			b.Fatal(err)
		}
		sink = raw
	}
	_ = sink
}

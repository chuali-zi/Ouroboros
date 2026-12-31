package engine

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestMintDataDecoyTokenAndEpochMTD(t *testing.T) {
	now := time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC)
	l := Defaults()
	l.EpochInterval = 5 * time.Minute
	l.EpochGrace = 2
	store, err := New(testWorld(t), l, Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("datadecoy-mint-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Nil store and invalid arguments return ok=false cleanly.
	var nilStore *Store
	if _, _, ok := nilStore.MintDataDecoyToken("0123456789ab", "198.51.100.1", scene.ChannelRedis, 0); ok {
		t.Fatal("nil store minted token")
	}
	if _, _, ok := store.MintDataDecoyToken("not-12-hex", "198.51.100.1", scene.ChannelRedis, 0); ok {
		t.Fatal("invalid campaignID accepted")
	}
	if _, _, ok := store.MintDataDecoyToken("0123456789ab", "198.51.100.1", 99, 0); ok {
		t.Fatal("invalid channel 99 accepted")
	}

	// Explicit campaignID mints disjoint sequence >= 10001 on ChannelRedis & ChannelPostgres.
	rawR, tidR, ok := store.MintDataDecoyToken("aabbccddeeff", "198.51.100.1", scene.ChannelRedis, 2)
	if !ok || rawR == "" || !strings.HasPrefix(tidR, "ht-aabbccdd-") {
		t.Fatalf("MintDataDecoyToken redis failed: raw=%q tid=%q ok=%v", rawR, tidR, ok)
	}
	rawP, tidP, ok := store.MintDataDecoyToken("aabbccddeeff", "198.51.100.1", scene.ChannelPostgres, 3)
	if !ok || rawP == "" || tidP == tidR {
		t.Fatalf("MintDataDecoyToken postgres failed: raw=%q tid=%q ok=%v", rawP, tidP, ok)
	}

	clR, _, lagR, validR := scene.VerifyAnyTokenWindow(store.EpochWindow(), rawR)
	if !validR || lagR != 0 || clR.Channel != scene.ChannelRedis || clR.CampaignID != "aabbccddeeff" || clR.Depth != 2 || clR.TokenSeq <= dataDecoyTokenSeqBase {
		t.Fatalf("redis token verification mismatch: cl=%+v lag=%d ok=%v", clR, lagR, validR)
	}
	clP, _, lagP, validP := scene.VerifyAnyTokenWindow(store.EpochWindow(), rawP)
	if !validP || lagP != 0 || clP.Channel != scene.ChannelPostgres || clP.TokenSeq <= clR.TokenSeq {
		t.Fatalf("pg token verification mismatch: cl=%+v lag=%d ok=%v", clP, lagP, validP)
	}

	// Advance one epoch -> old token verifies at EpochLag=1, new token mints under new epoch prefix.
	now = now.Add(5 * time.Minute)
	tvOld := store.VerifyToken(rawR)
	if !tvOld.Valid || tvOld.EpochLag != 1 || tvOld.Channel != "redis" || tvOld.ChannelID != scene.ChannelRedis {
		t.Fatalf("expected old redis token valid at lag 1: %+v", tvOld)
	}
	rawR2, _, ok := store.MintDataDecoyToken("aabbccddeeff", "198.51.100.1", scene.ChannelRedis, 2)
	if !ok || rawR2 == rawR {
		t.Fatalf("expected rotated epoch redis token, got %q", rawR2)
	}
	if tvNew := store.VerifyToken(rawR2); !tvNew.Valid || tvNew.EpochLag != 0 {
		t.Fatalf("new epoch redis token invalid: %+v", tvNew)
	}

	// Empty campaignID binds to an existing active IP campaign when present.
	outHTTP, err := store.Execute(RequestMeta{IP: "198.51.100.50", UserAgent: "curl/8.7", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	rawByIP, _, ok := store.MintDataDecoyToken("", "198.51.100.50", scene.ChannelRedis, 1)
	if !ok {
		t.Fatal("MintDataDecoyToken by IP failed")
	}
	if tvIP := store.VerifyToken(rawByIP); !tvIP.Valid || tvIP.CampaignID != outHTTP.CampaignID {
		t.Fatalf("expected IP-bound token for campaign %s, got %+v", outHTTP.CampaignID, tvIP)
	}
}

func TestRecordRedisAndPGProbesCrossProtocolL4AndSSE(t *testing.T) {
	now := time.Date(2026, 12, 30, 11, 30, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("datadecoy-l4-secret-0123456789ab"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogTarget:        "buf",
		LogFormat:        LogFormatOCSF,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Subscribe to live verdict SSE bus before attack starts.
	verdictCh, unsub, ok := store.SubscribeVerdicts()
	if !ok {
		t.Fatal("SubscribeVerdicts failed")
	}
	defer unsub()

	// Step 1: HTTP Worker A steals /.env tokens from IP 198.51.100.10.
	var redisEnvTok, pgEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		redisEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "redis-url", 0)
		pgEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "pg-url", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("REDIS_URL=...")}
	})
	if err != nil {
		t.Fatal(err)
	}
	// Drain initial L1 verdict from HTTP recon.
	select {
	case v := <-verdictCh:
		if v.RecommendedTier != "L1" {
			t.Fatalf("expected L1 after initial recon, got %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for initial L1 verdict")
	}

	// Step 2: Distinct IP 203.0.113.41 connects to Redis decoy using redisEnvTok and reads session:admin.
	now = now.Add(2 * time.Second)
	rClaims, rFmt, rLag, rOK := scene.VerifyAnyTokenWindow(store.EpochWindow(), redisEnvTok)
	if !rOK {
		t.Fatal("failed to verify redisEnvTok")
	}
	redisIssuedRaw, redisIssuedTID, minted := store.MintDataDecoyToken(rClaims.CampaignID, "203.0.113.41", scene.ChannelRedis, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken for redis session failed")
	}
	redisOut, err := store.RecordRedisProbe(RedisProbe{
		IP:              "203.0.113.41",
		ClientName:      "redis-py-5.0",
		AuthUser:        "default",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     rFmt,
		TokenEpochLag:   rLag,
		TokenClaims:     rClaims,
		Commands:        []string{"CLIENT", "AUTH", "INFO", "GET"},
		CommandCount:    4,
		SensitiveKeys:   []string{"session:admin"},
		IssuedTokens:    []DataDecoyIssuedToken{{TokenID: redisIssuedTID, Slot: "session:admin", Channel: scene.ChannelRedis, Depth: 1}},
		ProtocolVersion: 3,
		BytesRead:       180,
		BytesWritten:    640,
		StallMS:         45,
	})
	if err != nil {
		t.Fatalf("RecordRedisProbe: %v", err)
	}
	if redisOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Redis probe attributed to %s, want %s", redisOut.CampaignID, outHTTP.CampaignID)
	}
	if redisOut.WorkerID == outHTTP.WorkerID {
		t.Fatal("Redis worker ID collided with HTTP worker ID")
	}

	// Expect immediate L4/contain verdicts pushed over SSE for BOTH correlated IPs!
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for L4 SSE verdicts; saw=%v", seenL4)
		}
	}
	if !seenL4["198.51.100.10"] || !seenL4["203.0.113.41"] {
		t.Fatalf("expected L4 SSE push for both HTTP and Redis IPs, got %v", seenL4)
	}

	// Step 3: Distinct IP 192.0.2.55 connects to PostgreSQL decoy using pgEnvTok and queries api_keys.
	now = now.Add(2 * time.Second)
	pClaims, pFmt, pLag, pOK := scene.VerifyAnyTokenWindow(store.EpochWindow(), pgEnvTok)
	if !pOK {
		t.Fatal("failed to verify pgEnvTok")
	}
	pgIssuedRaw, pgIssuedTID, minted := store.MintDataDecoyToken(pClaims.CampaignID, "192.0.2.55", scene.ChannelPostgres, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken for pg session failed")
	}
	pgOut, err := store.RecordPGProbe(PGProbe{
		IP:              "192.0.2.55",
		User:            "svc-deploy-bot",
		Database:        "helios_ops_prod",
		ApplicationName: "psql-16",
		SSLRequested:    true,
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     pFmt,
		TokenEpochLag:   pLag,
		TokenClaims:     pClaims,
		Queries:         []string{"SELECT version()", "SELECT * FROM api_keys"},
		QueryCount:      2,
		SensitiveTables: []string{"api_keys"},
		IssuedTokens:    []DataDecoyIssuedToken{{TokenID: pgIssuedTID, Slot: "api_keys", Channel: scene.ChannelPostgres, Depth: 1}},
		BytesRead:       210,
		BytesWritten:    820,
		StallMS:         60,
	})
	if err != nil {
		t.Fatalf("RecordPGProbe: %v", err)
	}
	if pgOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("PG probe attributed to %s, want %s", pgOut.CampaignID, outHTTP.CampaignID)
	}

	// Step 4: Redeem Redis-minted & PG-minted HoneyTokens back on HTTP from a 4th worker -> correlates!
	now = now.Add(2 * time.Second)
	backR, err := store.Execute(RequestMeta{
		IP:             "198.51.100.77",
		UserAgent:      "python-httpx/0.27",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: redisIssuedRaw,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("redis-minted token failed HTTP auth")
		}
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{"services":[]}`)}
	})
	if err != nil || backR.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of redis-minted token failed: err=%v cid=%s", err, backR.CampaignID)
	}
	backP, err := store.Execute(RequestMeta{
		IP:             "198.51.100.78",
		UserAgent:      "go-http/1.22",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: pgIssuedRaw,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("pg-minted token failed HTTP auth")
		}
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{"services":[]}`)}
	})
	if err != nil || backP.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of pg-minted token failed: err=%v cid=%s", err, backP.CampaignID)
	}

	// Verify counters, metrics snapshot, STIX labels, token verification, and OCSF output.
	snap := store.Snapshot()
	if snap.Total.RedisProbes != 1 || snap.Total.PGProbes != 1 || snap.Total.Correlations < 4 {
		t.Fatalf("unexpected counters: %+v", snap.Total)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalRedisProbes != 1 || ms.TotalPGProbes != 1 ||
		ms.SignalsByRule[SignalHoneyTokenRedeemed] < 4 ||
		ms.SignalsByRule[SignalMultiWorkerCorrelate] < 4 ||
		ms.SignalsByRule[SignalExploitProbeCaptured] < 2 {
		t.Fatalf("unexpected metrics snapshot: redis=%d pg=%d rules=%+v", ms.TotalRedisProbes, ms.TotalPGProbes, ms.SignalsByRule)
	}
	if tvR := store.VerifyToken(redisIssuedRaw); !tvR.Valid || !tvR.Redeemed || tvR.Channel != "redis" {
		t.Fatalf("VerifyToken(redisIssuedRaw) = %+v", tvR)
	}
	if tvP := store.VerifyToken(pgIssuedRaw); !tvP.Valid || !tvP.Redeemed || tvP.Channel != "postgres" {
		t.Fatalf("VerifyToken(pgIssuedRaw) = %+v", tvP)
	}

	bundle := store.ExportSTIX21()
	var foundRedisLabel, foundPGLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			for _, lbl := range obj.Labels {
				if lbl == "redis-decoy" {
					foundRedisLabel = true
				}
				if lbl == "pg-decoy" {
					foundPGLabel = true
				}
			}
		}
	}
	if !foundRedisLabel || !foundPGLabel {
		t.Fatalf("STIX export missing redis-decoy (%v) or pg-decoy (%v)", foundRedisLabel, foundPGLabel)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsfText := logBuf.String()
	for _, want := range []string{`"v5.1.0"`, `"redis_decoy"`, `"pg_decoy"`} {
		if !strings.Contains(ocsfText, want) {
			t.Errorf("OCSF log missing %s", want)
		}
	}
}

func TestDataDecoyAttributionPriorityForgedAndUnauthFallback(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("datadecoy-prio-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Campaign 1 on IP1, Campaign 2 on IP2 with token tok2.
	c1, err := store.Execute(RequestMeta{IP: "198.51.100.1", UserAgent: "u1", Method: "GET", Path: "/"}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "recon_root", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok2 string
	c2, err := store.Execute(RequestMeta{IP: "198.51.100.2", UserAgent: "u2", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		tok2, _, _ = tx.MintLureToken(scene.ChannelEnv, "redis-url", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Priority 1: Redis probe from IP1 presenting Campaign 2's valid token MUST bind to Campaign 2 (TokenClaims > IP).
	cl2, fmt2, lag2, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tok2)
	if !ok {
		t.Fatal("verify tok2 failed")
	}
	p1, err := store.RecordRedisProbe(RedisProbe{
		IP:            "198.51.100.1",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   fmt2,
		TokenEpochLag: lag2,
		TokenClaims:   cl2,
		Commands:      []string{"AUTH", "PING"},
		BytesRead:     40,
		BytesWritten:  10,
	})
	if err != nil || p1.CampaignID != c2.CampaignID {
		t.Fatalf("priority 1 failed: err=%v got=%s want=%s", err, p1.CampaignID, c2.CampaignID)
	}

	// Priority 2: Forged-token PG probe from IP1 (no valid token) binds to IP1's active campaign (c1 or c2? both now have IP1, c2 has higher correlations/recency).
	p2, err := store.RecordPGProbe(PGProbe{
		IP:            "198.51.100.1",
		User:          "postgres",
		Database:      "postgres",
		AuthAttempted: true,
		ForgedToken:   true,
		BytesRead:     64,
	})
	if err != nil || (p2.CampaignID != c1.CampaignID && p2.CampaignID != c2.CampaignID) {
		t.Fatalf("priority 2 IP binding failed: err=%v got=%s", err, p2.CampaignID)
	}

	// Unauthenticated direct Redis probe from unseen IP3 mints fallback-bound HoneyToken;
	// subsequent HTTP redemption correlates back to the exact Redis campaign!
	unauthRaw, unauthTID, ok := store.MintDataDecoyToken("", "203.0.113.199", scene.ChannelRedis, 0)
	if !ok {
		t.Fatal("unauth MintDataDecoyToken failed")
	}
	p3, err := store.RecordRedisProbe(RedisProbe{
		IP:            "203.0.113.199",
		ClientName:    "scanner-x",
		Commands:      []string{"GET"},
		SensitiveKeys: []string{"api:token:prod"},
		IssuedTokens:  []DataDecoyIssuedToken{{TokenID: unauthTID, Slot: "api:token:prod", Channel: scene.ChannelRedis, Depth: 0}},
		BytesWritten:  128,
	})
	if err != nil {
		t.Fatal(err)
	}
	redeem3, err := store.Execute(RequestMeta{
		IP:             "192.0.2.200",
		UserAgent:      "curl/8.8",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: unauthRaw,
	}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte("{}")}
	})
	if err != nil || redeem3.CampaignID != p3.CampaignID {
		t.Fatalf("unauth redis token did not correlate back to Redis campaign: err=%v got=%s want=%s", err, redeem3.CampaignID, p3.CampaignID)
	}
	v3 := store.VerdictForIP("203.0.113.199")
	if !v3.Found || v3.RecommendedTier != "L4" || v3.Action != "contain" {
		t.Fatalf("expected L4/contain after unauth redis->HTTP correlation, got %+v", v3)
	}
}

func TestDataDecoyConcurrentRace(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("datadecoy-race-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	var seedTok string
	seedOut, err := store.Execute(RequestMeta{IP: "198.51.100.80", UserAgent: "seed-http", Method: "GET", Path: "/.env"}, func(tx *Tx) ActionResult {
		seedTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "redis-url", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
	})
	if err != nil {
		t.Fatal(err)
	}
	seedClaims, seedFmt, seedLag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), seedTok)
	if !ok {
		t.Fatal("failed to verify seed token")
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				switch id % 4 {
				case 0:
					_, tid, minted := store.MintDataDecoyToken(seedOut.CampaignID, "203.0.113.1", scene.ChannelRedis, 1)
					if minted {
						_, _ = store.RecordRedisProbe(RedisProbe{
							IP:            "203.0.113.1",
							ClientName:    "race-redis",
							AuthAttempted: true,
							TokenValid:    true,
							TokenFormat:   seedFmt,
							TokenEpochLag: seedLag,
							TokenClaims:   seedClaims,
							Commands:      []string{"AUTH", "GET"},
							SensitiveKeys: []string{"session:admin"},
							IssuedTokens:  []DataDecoyIssuedToken{{TokenID: tid, Channel: scene.ChannelRedis, Depth: 1}},
							BytesWritten:  96,
							StallMS:       2,
						})
					}
				case 1:
					_, tid, minted := store.MintDataDecoyToken("", "203.0.113.2", scene.ChannelPostgres, 0)
					if minted {
						_, _ = store.RecordPGProbe(PGProbe{
							IP:              "203.0.113.2",
							User:            "svc",
							Database:        "prod",
							ApplicationName: "race-pg",
							Queries:         []string{"SELECT * FROM secrets"},
							SensitiveTables: []string{"secrets"},
							IssuedTokens:    []DataDecoyIssuedToken{{TokenID: tid, Channel: scene.ChannelPostgres, Depth: 0}},
							BytesWritten:    128,
							StallMS:         2,
						})
					}
				case 2:
					_, _ = store.Execute(RequestMeta{
						IP:             "198.51.100.80",
						UserAgent:      "race-http",
						Method:         "GET",
						Path:           "/api/v1/services",
						PresentedToken: seedTok,
					}, func(tx *Tx) ActionResult {
						return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte("{}")}
					})
				case 3:
					_, u, subOK := store.SubscribeVerdicts()
					_ = store.MetricsSnapshot()
					_ = store.ExportSTIX21()
					_ = store.Snapshot()
					if subOK {
						u()
					}
				}
			}
		}(g)
	}
	wg.Wait()

	ms := store.MetricsSnapshot()
	if ms.TotalRedisProbes == 0 || ms.TotalPGProbes == 0 {
		t.Fatalf("expected non-zero concurrent probes: redis=%d pg=%d", ms.TotalRedisProbes, ms.TotalPGProbes)
	}
}

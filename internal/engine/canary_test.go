package engine

import (
	"bytes"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestCanaryOfflineRedemptionHTTPAndDataDecoyFullPipeline(t *testing.T) {
	w := testWorld(t)
	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer

	// Deliberately leave InstanceSecret & CanarySecret empty to verify default
	// cross-process scenario-derived canary interoperability with ephemeral
	// runtime InstanceSecret.
	store, err := New(w, Defaults(), Options{
		Clock:     func() time.Time { return now },
		LogWriter: &logBuf,
		LogFormat: LogFormatOCSF,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an offline forge process deriving the scenario canary key.
	offlineKey := w.DeriveCanarySigningKey(nil)
	httpCID := "ca0a12345678"
	dataCID := "ca0b87654321"

	httpCanaryRaw, httpCanaryTID, err := scene.EncodeToken(w.TokenPrefix(), offlineKey, scene.ChannelCanary, 0, httpCID, 1)
	if err != nil {
		t.Fatal(err)
	}
	httpCanaryJWT := scene.FormatToken(scene.TokenFormatJWT, httpCanaryRaw, w.CookieName(), "svc-canary", w.Domain(), 0, offlineKey)

	dataCanaryRaw, dataCanaryTID, err := scene.EncodeToken(w.TokenPrefix(), offlineKey, scene.ChannelCanary, 1, dataCID, 2)
	if err != nil {
		t.Fatal(err)
	}

	// Before redemption: VerifyToken recognizes the offline canary token as valid, unredeemed.
	if tv := store.VerifyToken(httpCanaryRaw); !tv.Valid || tv.Redeemed || tv.RedeemedCount != 0 ||
		tv.ChannelID != scene.ChannelCanary || tv.Channel != "canary" || tv.CampaignID != httpCID ||
		tv.TokenID != httpCanaryTID || tv.CampaignState != "none" || tv.EpochLag != 0 {
		t.Fatalf("pre-redemption VerifyToken(httpCanaryRaw) = %+v", tv)
	}

	// Step 1: First HTTP redemption of offline canary token (as JWT carrier).
	out1, err := store.Execute(RequestMeta{
		IP:             "198.51.100.41",
		UserAgent:      "curl/8.8.0",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: httpCanaryJWT,
	}, func(tx *Tx) ActionResult {
		cl, ok := tx.TokenClaims()
		if !ok || cl.Channel != scene.ChannelCanary || cl.TokenID != httpCanaryTID {
			t.Errorf("unexpected HTTP canary claims: ok=%v cl=%+v", ok, cl)
		}
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{"services":[]}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	if out1.CampaignID != httpCID {
		t.Fatalf("HTTP canary campaign=%q, want %q", out1.CampaignID, httpCID)
	}

	// VerifyToken must now report Redeemed=true, RedeemedCount=1, ChannelID=33, Channel="canary".
	if tv := store.VerifyToken(httpCanaryRaw); !tv.Valid || !tv.Redeemed || tv.RedeemedCount != 1 ||
		tv.ChannelID != scene.ChannelCanary || tv.Channel != "canary" || tv.CampaignState != "active" || tv.EpochLag != 0 {
		t.Fatalf("post-first-redemption VerifyToken(httpCanaryRaw) = %+v", tv)
	}

	// Repeat redemption by the SAME worker increments RedeemedCount to 2 without self-correlation.
	_, err = store.Execute(RequestMeta{
		IP:             "198.51.100.41",
		UserAgent:      "curl/8.8.0",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: httpCanaryRaw,
	}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{"services":[]}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	if tv := store.VerifyToken(httpCanaryRaw); !tv.Valid || !tv.Redeemed || tv.RedeemedCount != 2 {
		t.Fatalf("post-second-same-worker VerifyToken = %+v", tv)
	}

	// Redemption by a SECOND HTTP worker correlates workers and bumps RedeemedCount to 3.
	out2, err := store.Execute(RequestMeta{
		IP:             "198.51.100.42",
		UserAgent:      "python-requests/2.32",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: "ak_" + httpCanaryRaw,
	}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
	if out2.CampaignID != httpCID {
		t.Fatalf("second worker campaign=%q, want %q", out2.CampaignID, httpCID)
	}
	if tv := store.VerifyToken(httpCanaryRaw); !tv.Valid || !tv.Redeemed || tv.RedeemedCount != 3 {
		t.Fatalf("post-second-worker VerifyToken = %+v", tv)
	}

	// Step 2: First data-plane decoy redemption (Redis) of a separate offline canary campaign.
	rClaims, rFmt, rLag, rOK := scene.VerifyAnyTokenWindow(store.EpochWindow(), dataCanaryRaw)
	if !rOK || rClaims.Channel != scene.ChannelCanary || rLag != 0 {
		t.Fatalf("VerifyAnyTokenWindow(dataCanaryRaw) = (%+v, %q, lag=%d, ok=%v)", rClaims, rFmt, rLag, rOK)
	}
	redisOut, err := store.RecordRedisProbe(RedisProbe{
		IP:            "203.0.113.51",
		ClientName:    "redis-cli",
		AuthUser:      "default",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   rFmt,
		TokenEpochLag: rLag,
		TokenClaims:   rClaims,
		Commands:      []string{"AUTH", "INFO"},
		CommandCount:  2,
		BytesRead:     96,
		BytesWritten:  128,
	})
	if err != nil {
		t.Fatal(err)
	}
	if redisOut.CampaignID != dataCID {
		t.Fatalf("Redis canary campaign=%q, want %q", redisOut.CampaignID, dataCID)
	}
	if tv := store.VerifyToken(dataCanaryRaw); !tv.Valid || !tv.Redeemed || tv.RedeemedCount != 1 ||
		tv.ChannelID != scene.ChannelCanary || tv.Channel != "canary" || tv.CampaignState != "active" {
		t.Fatalf("post-Redis VerifyToken(dataCanaryRaw) = %+v", tv)
	}

	// Cross-protocol pivot into PostgreSQL with the same data-plane canary token.
	pgOut, err := store.RecordPGProbe(PGProbe{
		IP:              "203.0.113.52",
		User:            "ops_readonly",
		Database:        "prod",
		ApplicationName: "psql",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     rFmt,
		TokenEpochLag:   rLag,
		TokenClaims:     rClaims,
		Queries:         []string{"SELECT version()"},
		QueryCount:      1,
		BytesRead:       120,
		BytesWritten:    240,
	})
	if err != nil {
		t.Fatal(err)
	}
	if pgOut.CampaignID != dataCID {
		t.Fatalf("PG canary campaign=%q, want %q", pgOut.CampaignID, dataCID)
	}
	if tv := store.VerifyToken(dataCanaryRaw); !tv.Valid || !tv.Redeemed || tv.RedeemedCount != 2 {
		t.Fatalf("post-PG VerifyToken(dataCanaryRaw) = %+v", tv)
	}

	// Step 3: Add a normal non-canary HTTP campaign to ensure no false canary-decoy labeling.
	normalOut, err := store.Execute(RequestMeta{
		IP:        "192.0.2.90",
		UserAgent: "Mozilla/5.0",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("APP=1")}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify CampaignSummary.Tokens closure on both canary campaigns.
	snap := store.Snapshot()
	campByID := map[string]CampaignSummary{}
	for _, c := range snap.Active {
		campByID[c.ID] = c
	}
	httpCamp := campByID[httpCID]
	if httpCamp.TokensIssued != 0 || httpCamp.TokensRedeemed != 2 || httpCamp.Correlations != 1 || len(httpCamp.Tokens) != 1 {
		t.Fatalf("unexpected httpCamp summary: issued=%d redeemed=%d corr=%d tokens=%+v",
			httpCamp.TokensIssued, httpCamp.TokensRedeemed, httpCamp.Correlations, httpCamp.Tokens)
	}
	if tok := httpCamp.Tokens[0]; tok.TokenID != httpCanaryTID || tok.Channel != "canary" ||
		tok.OriginWorkerID != "" || tok.RedeemedCount != 3 || tok.LastRedeemer != out2.WorkerID {
		t.Fatalf("unexpected httpCamp token summary: %+v", tok)
	}
	dataCamp := campByID[dataCID]
	if dataCamp.TokensIssued != 0 || dataCamp.TokensRedeemed != 2 || dataCamp.Correlations < 2 || len(dataCamp.Tokens) != 1 {
		t.Fatalf("unexpected dataCamp summary: issued=%d redeemed=%d corr=%d tokens=%+v",
			dataCamp.TokensIssued, dataCamp.TokensRedeemed, dataCamp.Correlations, dataCamp.Tokens)
	}
	if tok := dataCamp.Tokens[0]; tok.TokenID != dataCanaryTID || tok.Channel != "canary" ||
		tok.OriginWorkerID != "" || tok.RedeemedCount != 2 || tok.LastRedeemer != pgOut.WorkerID {
		t.Fatalf("unexpected dataCamp token summary: %+v", tok)
	}

	// Verify STIX 2.1 labels: canary-decoy present on both canary campaigns, absent on normal campaign.
	stixBundle := store.ExportSTIX21()
	indByCamp := map[string]STIXObject{}
	for _, obj := range stixBundle.Objects {
		if obj.Type != "indicator" {
			continue
		}
		for _, lbl := range obj.Labels {
			if strings.HasPrefix(lbl, "campaign:") {
				indByCamp[strings.TrimPrefix(lbl, "campaign:")] = obj
			}
		}
	}
	if !slices.Contains(indByCamp[httpCID].Labels, "canary-decoy") {
		t.Fatalf("STIX httpCID indicator missing canary-decoy: %v", indByCamp[httpCID].Labels)
	}
	if !slices.Contains(indByCamp[dataCID].Labels, "canary-decoy") || !slices.Contains(indByCamp[dataCID].Labels, "redis-decoy") || !slices.Contains(indByCamp[dataCID].Labels, "pg-decoy") {
		t.Fatalf("STIX dataCID indicator missing expected labels: %v", indByCamp[dataCID].Labels)
	}
	if slices.Contains(indByCamp[normalOut.CampaignID].Labels, "canary-decoy") {
		t.Fatalf("STIX non-canary campaign falsely labeled canary-decoy: %v", indByCamp[normalOut.CampaignID].Labels)
	}

	// Verify Sigma YAML and IOC JSON/CSV export closure.
	sigma := string(store.ExportSigmaYAML())
	for _, want := range []string{`"hlk_"`, `"ak_hlk_"`, `".oast.helios-ops.internal"`, `"198.51.100.41"`, `"203.0.113.51"`} {
		if !strings.Contains(sigma, want) {
			t.Errorf("Sigma YAML missing %s", want)
		}
	}
	if got := protocolFromChannel("canary"); got != "canary" {
		t.Fatalf("protocolFromChannel(canary) = %q, want canary", got)
	}
	iocs := store.ExportIOCs()
	var sawHTTPCanaryIOC, sawDataCanaryIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "honeytoken_id" && rec.Value == httpCanaryTID {
			if slices.Contains(rec.Protocols, "canary") && slices.Contains(rec.Labels, "channel:canary") && slices.Contains(rec.Labels, "redeemed") {
				sawHTTPCanaryIOC = true
			}
		}
		if rec.Type == "honeytoken_id" && rec.Value == dataCanaryTID {
			if slices.Contains(rec.Protocols, "canary") && slices.Contains(rec.Labels, "channel:canary") && slices.Contains(rec.Labels, "redeemed") {
				sawDataCanaryIOC = true
			}
		}
	}
	if !sawHTTPCanaryIOC || !sawDataCanaryIOC {
		t.Fatalf("IOC export missing canary honeytoken_id records: http=%v data=%v items=%+v", sawHTTPCanaryIOC, sawDataCanaryIOC, iocs.Items)
	}

	// Verify OCSF v8.1.0 output.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logBuf.String(), `"v8.1.0"`) {
		t.Fatalf("OCSF output missing v8.1.0: %s", logBuf.String())
	}
}

func TestCanaryExplicitSecretZeroPlaintextMTDAndForgeryRejection(t *testing.T) {
	w := testWorld(t)
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	lim := Defaults()
	lim.EpochInterval = 5 * time.Minute
	lim.EpochGrace = 2

	origCanarySecret := []byte("0123456789abcdef0123456789abcdef-canary-hmac-key")
	passedSecret := append([]byte(nil), origCanarySecret...)

	store, err := New(w, lim, Options{
		Clock:          clock,
		InstanceSecret: []byte("mtd-runtime-instance-secret-32by"),
		CanarySecret:   passedSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// New must not modify caller's CanarySecret, and zeroing caller's slice afterwards
	// must NOT affect store's derived canaryKey (zero plaintext retention).
	if !bytes.Equal(passedSecret, origCanarySecret) {
		t.Fatal("engine.New mutated caller CanarySecret slice")
	}
	clear(passedSecret)

	explicitKey := w.DeriveCanarySigningKey(origCanarySecret)
	defaultKey := w.DeriveCanarySigningKey(nil)
	cid := "deadc0de1234"

	explicitTok, explicitTID, err := scene.EncodeToken(w.TokenPrefix(), explicitKey, scene.ChannelCanary, 0, cid, 5)
	if err != nil {
		t.Fatal(err)
	}
	defaultTok, _, err := scene.EncodeToken(w.TokenPrefix(), defaultKey, scene.ChannelCanary, 0, cid, 5)
	if err != nil {
		t.Fatal(err)
	}

	// Default-derived canary token must be rejected when explicit CanarySecret is configured.
	if tv := store.VerifyToken(defaultTok); tv.Valid {
		t.Fatalf("accepted default-derived canary token under explicit CanarySecret: %+v", tv)
	}

	// Advance clock across 10 MTD epochs (far beyond grace=2) and verify static canary token still works!
	clockMu.Lock()
	now = now.Add(10 * lim.EpochInterval)
	clockMu.Unlock()

	ew := store.EpochWindow()
	if !ew.Enabled || !ew.CanaryActive || ew.Current.Prefix == w.TokenPrefix() {
		t.Fatalf("expected rotated MTD EpochWindow with CanaryActive=true, got %+v", ew)
	}
	if ext := scene.ExtractRawTokenWindow(ew, "app_sid="+explicitTok); ext != explicitTok {
		t.Fatalf("ExtractRawTokenWindow failed under rotated MTD: got %q want %q", ext, explicitTok)
	}
	if tv := store.VerifyToken(explicitTok); !tv.Valid || tv.ChannelID != scene.ChannelCanary || tv.Channel != "canary" || tv.EpochLag != 0 {
		t.Fatalf("VerifyToken failed under rotated MTD: %+v", tv)
	}

	out, err := store.Execute(RequestMeta{
		IP:             "198.51.100.77",
		UserAgent:      "curl/8.9.0",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: explicitTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() || tx.EpochLag() != 0 {
			t.Errorf("expected authenticated canary tx with lag=0, auth=%v lag=%d", tx.Authenticated(), tx.EpochLag())
		}
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{}`)}
	})
	if err != nil || out.CampaignID != cid {
		t.Fatalf("Execute explicit canary under MTD failed: err=%v cid=%q", err, out.CampaignID)
	}
	if tv := store.VerifyToken(explicitTok); !tv.Valid || !tv.Redeemed || tv.RedeemedCount != 1 || tv.TokenID != explicitTID {
		t.Fatalf("VerifyToken after MTD redemption = %+v", tv)
	}

	// Anti-forgery check: Channels 1..32 signed with explicitKey must NEVER verify or authenticate.
	for ch := uint8(1); ch <= 32; ch++ {
		forged, _, err := scene.EncodeToken(w.TokenPrefix(), explicitKey, ch, 1, cid, 100+uint32(ch))
		if err != nil {
			t.Fatal(err)
		}
		if tv := store.VerifyToken(forged); tv.Valid {
			t.Fatalf("store.VerifyToken accepted forged channel %d token signed with canaryKey: %+v", ch, tv)
		}
	}
	forgedEnv, _, err := scene.EncodeToken(w.TokenPrefix(), explicitKey, scene.ChannelEnv, 1, cid, 999)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Execute(RequestMeta{
		IP:             "198.51.100.88",
		UserAgent:      "attacker/1.0",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: forgedEnv,
	}, func(tx *Tx) ActionResult {
		if tx.Authenticated() || !tx.ForgedToken() {
			t.Errorf("expected forged ChannelEnv token to fail auth: auth=%v forged=%v", tx.Authenticated(), tx.ForgedToken())
		}
		return ActionResult{Status: 401, RouteKind: "api_unauth", Body: []byte(`{"error":"unauthorized"}`)}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCanaryConcurrentRedemptionAndEpochRotationRace(t *testing.T) {
	w := testWorld(t)
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	lim := Defaults()
	lim.IdleSeconds = 3600
	lim.LifetimeSeconds = 7200
	lim.EpochInterval = 2 * time.Minute
	lim.EpochGrace = 2

	canarySecret := []byte("concurrent-canary-hmac-secret-32b")
	store, err := New(w, lim, Options{
		Clock:        clock,
		CanarySecret: canarySecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	canaryKey := w.DeriveCanarySigningKey(canarySecret)
	const workers = 8
	tokens := make([]string, workers)
	for i := 0; i < workers; i++ {
		raw, _, err := scene.EncodeToken(w.TokenPrefix(), canaryKey, scene.ChannelCanary, 0, "facefeed0001", uint32(i+1))
		if err != nil {
			t.Fatal(err)
		}
		tokens[i] = raw
	}

	var wg sync.WaitGroup
	// Concurrent clock advancement across MTD epochs.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			clockMu.Lock()
			curTime = curTime.Add(lim.EpochInterval)
			clockMu.Unlock()
			_ = store.EpochWindow()
		}
	}()

	// Concurrent HTTP redemptions, Redis redemptions, VerifyToken, and STIX/IOC/Sigma exports.
	for i := 0; i < workers; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok := tokens[idx]
			for j := 0; j < 5; j++ {
				if idx%2 == 0 {
					_, err := store.Execute(RequestMeta{
						IP:             "198.51.100.10",
						UserAgent:      "canary-http-worker",
						Method:         "GET",
						Path:           "/api/v1/services",
						PresentedToken: tok,
					}, func(tx *Tx) ActionResult {
						return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{}`)}
					})
					if err != nil {
						t.Errorf("Execute error: %v", err)
					}
				} else {
					cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tok)
					if !ok || cl.Channel != scene.ChannelCanary {
						t.Errorf("VerifyAnyTokenWindow failed during MTD rotation: ok=%v cl=%+v", ok, cl)
						return
					}
					_, err := store.RecordRedisProbe(RedisProbe{
						IP:            "203.0.113.10",
						ClientName:    "canary-redis-worker",
						AuthAttempted: true,
						TokenValid:    true,
						TokenFormat:   fmtName,
						TokenEpochLag: lag,
						TokenClaims:   cl,
						Commands:      []string{"AUTH"},
						CommandCount:  1,
					})
					if err != nil {
						t.Errorf("RecordRedisProbe error: %v", err)
					}
				}
				tv := store.VerifyToken(tok)
				if !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelCanary {
					t.Errorf("VerifyToken unexpected state: %+v", tv)
				}
				_ = store.ExportSTIX21()
				_ = store.ExportIOCs()
				_ = store.ExportSigmaYAML()
			}
		}()
	}
	wg.Wait()
}

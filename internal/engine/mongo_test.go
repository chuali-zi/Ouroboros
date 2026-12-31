package engine

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestMongoProbeNoPlaintextPasswordField(t *testing.T) {
	rt := reflect.TypeOf(MongoProbe{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		lower := strings.ToLower(f.Name)
		for _, forbidden := range []string{"pass", "pwd", "secret", "proof", "credential"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("MongoProbe contains forbidden sensitive field %q (type %s); only AuthPayloadLen is permitted", f.Name, f.Type)
			}
		}
	}
}

func TestRecordMongoProbeCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	var localVerdictsMu sync.Mutex
	var localVerdicts []Verdict

	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("mongo-wire-l4-secret-0123456789a"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogTarget:        "buf",
		LogFormat:        LogFormatOCSF,
		OnLocalVerdict: func(v Verdict) {
			localVerdictsMu.Lock()
			localVerdicts = append(localVerdicts, v)
			localVerdictsMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	verdictCh, unsub, ok := store.SubscribeVerdicts()
	if !ok {
		t.Fatal("SubscribeVerdicts failed")
	}
	defer unsub()

	// Step 1: HTTP worker fetches /.env and obtains mongodb-uri HoneyToken.
	var mongoEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.81",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		mongoEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "mongodb-uri", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("MONGODB_URI=mongodb://svc-deploy-bot:" + mongoEnvTok + "@mongo.helios-ops.internal:27017/helios_prod?authSource=admin\n"),
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-verdictCh:
		if v.RecommendedTier != "L1" {
			t.Fatalf("expected L1 after /.env recon, got %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for initial L1 verdict")
	}

	// Step 2: Distinct IP connects to MongoDB wire decoy with mongoEnvTok,
	// runs hello/saslStart/find on api_credentials, records AuthPayloadLen
	// (never plaintext credential), and mints ChannelMongo=38 token.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), mongoEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for mongoEnvTok")
	}
	mongoRawTok, mongoTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.181", scene.ChannelMongo, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelMongo failed")
	}
	mongoOut, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:        "203.0.113.181:52717",
		WireOp:          "OP_MSG",
		ClientApp:       "mongosh 2.3.1",
		DriverName:      "nodejs",
		AuthMechanism:   "SCRAM-SHA-256",
		Username:        "svc-deploy-bot",
		AuthAttempted:   true,
		AuthPayloadLen:  len(mongoEnvTok),
		Commands:        []string{"hello", "saslStart", "listDatabases", "find"},
		CommandCount:    4,
		Databases:       []string{"helios_prod", "admin"},
		Collections:     []string{"api_credentials", "service_tokens"},
		TokenIssued:     mongoRawTok,
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		RedeemedChannel: scene.ChannelName(claims.Channel),
		RedeemedWorker:  outHTTP.WorkerID,
		BytesRead:       512,
		BytesWritten:    1840,
		StallMS:         25,
	})
	if err != nil {
		t.Fatalf("RecordMongoProbe: %v", err)
	}
	if mongoOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("MongoDB probe attributed to %s, want %s", mongoOut.CampaignID, outHTTP.CampaignID)
	}
	if mongoOut.WorkerID != WorkerID("203.0.113.181", "mongo-client/svc-deploy-bot") {
		t.Fatalf("unexpected MongoDB WorkerID: got %s, want %s", mongoOut.WorkerID, WorkerID("203.0.113.181", "mongo-client/svc-deploy-bot"))
	}
	if mongoOut.Action.RouteKind != "mongo_decoy" || mongoOut.Action.ResourceID != "helios_prod.api_credentials" {
		t.Fatalf("unexpected MongoDB outcome action: %+v", mongoOut.Action)
	}

	// Both HTTP IP and MongoDB IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+MongoDB IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.81"] || !seenL4["203.0.113.181"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP redeems ChannelMongo=38 token on HTTP API, advances
	// causal depth, and exercises Tx.MarkMongoProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "192.0.2.181",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: mongoRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelMongo token failed HTTP auth")
		}
		newDepth, _ := tx.AdvanceDepth("mongo_collection_pivot", mongoTID)
		if newDepth < 1 {
			t.Errorf("expected depth >= 1 after AdvanceDepth, got %d", newDepth)
		}
		tx.MarkMongoProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID || httpRedeem.Depth < 1 {
		t.Fatalf("HTTP redemption of ChannelMongo token failed: err=%v out=%+v", err, httpRedeem)
	}

	// Step 4: Anti-spoofing check — an HTTP request forging "mongo-client/spoof" UA
	// MUST stay mapped to "http" and NEVER receive "mongodb" protocol in IOCs.
	now = now.Add(2 * time.Second)
	if _, err := store.Execute(RequestMeta{
		IP:        "198.51.100.222",
		UserAgent: "mongo-client/spoof-http-agent",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("OK=1\n")}
	}); err != nil {
		t.Fatalf("spoofed UA HTTP probe failed: %v", err)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v7.2.0 output.
	snap := store.Snapshot()
	if snap.Total.MongoProbes != 2 || snap.Total.Correlations < 2 || snap.Total.Pivots < 1 {
		t.Fatalf("unexpected totals: mongo=%d corr=%d pivots=%d",
			snap.Total.MongoProbes, snap.Total.Correlations, snap.Total.Pivots)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalMongoProbes != 2 {
		t.Fatalf("unexpected MetricsSnapshot.TotalMongoProbes=%d, want 2", ms.TotalMongoProbes)
	}
	if ms.Total.MongoProbes != ms.TotalMongoProbes {
		t.Fatalf("MetricsSnapshot.Total.MongoProbes=%d != TotalMongoProbes=%d", ms.Total.MongoProbes, ms.TotalMongoProbes)
	}
	if tv := store.VerifyToken(mongoRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelMongo || tv.Channel != "mongodb" {
		t.Fatalf("VerifyToken(mongoRawTok) = %+v", tv)
	}

	// Verify MongoDB event payload sample contains sanitized metadata and never leaks raw secret token.
	var sawMongoEvent bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "mongo_decoy" {
			sawMongoEvent = true
			if ev.Path != "/mongodb/find" || ev.Method != "MONGODB" {
				t.Fatalf("unexpected MongoDB event: %+v", ev)
			}
			for _, want := range []string{
				"op=OP_MSG",
				"app=mongosh 2.3.1",
				"driver=nodejs",
				"mech=SCRAM-SHA-256",
				"user=svc-deploy-bot",
				fmt.Sprintf("auth_len=%d", len(mongoEnvTok)),
				"auth=token_valid",
				"redeemed_ch=env",
				"cmds=4[hello,saslStart,listDatabases,find]",
				"dbs=helios_prod,admin",
				"colls=api_credentials,service_tokens",
			} {
				if !strings.Contains(ev.PayloadSample, want) {
					t.Errorf("MongoDB PayloadSample missing %q: %s", want, ev.PayloadSample)
				}
			}
			if strings.Contains(ev.PayloadSample, mongoEnvTok) {
				t.Fatalf("MongoDB PayloadSample leaked raw credential token: %s", ev.PayloadSample)
			}
		}
	}
	if !sawMongoEvent {
		t.Fatal("missing mongo_decoy event in snapshot")
	}

	// Verify OnLocalVerdict fired outside locks with L4 verdicts.
	localVerdictsMu.Lock()
	localCount := len(localVerdicts)
	localVerdictsMu.Unlock()
	if localCount == 0 {
		t.Fatal("expected OnLocalVerdict callbacks for L4 campaign promotion")
	}

	bundle := store.ExportSTIX21()
	var foundMongoLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "mongodb-decoy") {
			foundMongoLabel = true
		}
	}
	if !foundMongoLabel {
		t.Fatal("STIX export missing mongodb-decoy label")
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"mongo_decoy"`,
		"attack.t1213",
		"MongoDB",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawMongoWorkerIOC, sawMongoTokenIOC, sawSpoofHTTPOnly bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.181" && slices.Contains(rec.Protocols, "mongodb") {
			sawMongoWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == mongoTID && slices.Contains(rec.Protocols, "mongodb") {
			sawMongoTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "198.51.100.222" {
			if slices.Contains(rec.Protocols, "mongodb") {
				t.Fatalf("spoofed mongo-client UA on HTTP /.env hijacked IOC protocols: %+v", rec)
			}
			if slices.Contains(rec.Protocols, "http") {
				sawSpoofHTTPOnly = true
			}
		}
	}
	if !sawMongoWorkerIOC || !sawMongoTokenIOC || !sawSpoofHTTPOnly {
		t.Fatalf("IOC export mapping check failed: worker=%v tok=%v spoofHTTPOnly=%v items=%+v",
			sawMongoWorkerIOC, sawMongoTokenIOC, sawSpoofHTTPOnly, iocs.Items)
	}

	// Direct IOC helper coverage for MongoDB variants.
	if got := protocolFromRouteKind("mongo_decoy", ""); got != "mongodb" {
		t.Fatalf("protocolFromRouteKind(mongo_decoy)=%q, want mongodb", got)
	}
	if got := protocolFromRouteKind("", "MONGODB"); got != "mongodb" {
		t.Fatalf("protocolFromRouteKind('', MONGODB)=%q, want mongodb", got)
	}
	for _, ua := range []string{"mongo-client/unknown", "mongo-client/svc-deploy-bot", "Mongo-Client/mongosh"} {
		if got := protocolFromUA(ua); got != "mongodb" {
			t.Fatalf("protocolFromUA(%q)=%q, want mongodb", ua, got)
		}
	}
	if got := protocolFromChannel("mongodb"); got != "mongodb" {
		t.Fatalf("protocolFromChannel(mongodb)=%q, want mongodb", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v7.2.0"`, `"mongo_decoy"`, `"/mongodb/find"`, `"MONGODB"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordMongoWorkerIsolationPriorityPathsStageAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("mongo-isolation-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. Verify exact UA clientTag fallback priority: Username > ClientApp > DriverName > "unknown"
	//    and path priority: /mongodb/write > /mongodb/find > /mongodb/auth > /mongodb.
	pWrite, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:       "192.0.2.241",
		WireOp:         "OP_MSG",
		Username:       "svc-writer-01",
		ClientApp:      "mongosh",
		DriverName:     "PyMongo",
		AuthAttempted:  true,
		AuthPayloadLen: 48,
		WriteAttempted: true,
		Commands:       []string{"hello", "saslStart", "find", "insert"},
		CommandCount:   4,
		Databases:      []string{"helios_prod"},
		Collections:    []string{"users"},
		BytesRead:      128,
		BytesWritten:   256,
	})
	if err != nil || pWrite.WorkerID != WorkerID("192.0.2.241", "mongo-client/svc-writer-01") {
		t.Fatalf("Username priority failed: out=%+v err=%v", pWrite, err)
	}
	// Single unauthenticated MongoDB probe immediately promotes to L2/tarpit stage.
	if v := store.VerdictForIP("192.0.2.241"); !v.Found || v.RecommendedTier != "L2" || v.Action != "tarpit" {
		t.Fatalf("expected L2/tarpit after standalone MongoDB probe, got %+v", v)
	}

	// Empty Username falls back to ClientApp; aggregate/getMore/listCollections/listDatabases -> /mongodb/find overriding auth.
	pFind, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:      "192.0.2.242",
		WireOp:        "OP_MSG",
		ClientApp:     "compass-gui",
		DriverName:    "nodejs",
		AuthAttempted: true,
		Commands:      []string{"hello", "listCollections", "aggregate"},
		Databases:     []string{"helios_auth"},
		BytesRead:     96,
	})
	if err != nil || pFind.WorkerID != WorkerID("192.0.2.242", "mongo-client/compass-gui") {
		t.Fatalf("ClientApp fallback failed: out=%+v err=%v", pFind, err)
	}

	// Empty Username & ClientApp falls back to DriverName; auth-only -> /mongodb/auth.
	pAuth, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:       "192.0.2.243",
		WireOp:         "OP_MSG",
		DriverName:     "mongo-go-driver",
		AuthMechanism:  "PLAIN",
		AuthAttempted:  true,
		AuthPayloadLen: 32,
		Commands:       []string{"hello", "saslStart"},
		BytesRead:      80,
	})
	if err != nil || pAuth.WorkerID != WorkerID("192.0.2.243", "mongo-client/mongo-go-driver") {
		t.Fatalf("DriverName fallback failed: out=%+v err=%v", pAuth, err)
	}

	// Empty Username/ClientApp/DriverName falls back to "unknown" and base path /mongodb; IPv6 host stripped cleanly.
	pBase, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:  "[2001:db8::2701]:27017",
		WireOp:    "OP_QUERY",
		Commands:  []string{"isMaster", "ping"},
		BytesRead: 64,
	})
	if err != nil || pBase.WorkerID != WorkerID("2001:db8::2701", "mongo-client/unknown") {
		t.Fatalf("unknown fallback / IPv6 strip failed: out=%+v err=%v", pBase, err)
	}

	// Forged token + explicit MongoIssuedToken deduplication with TokenIssued.
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.245", scene.ChannelMongo, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken fallback failed")
	}
	if _, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:       "192.0.2.245",
		WireOp:         "OP_MSG",
		Username:       "bad-mongo-user",
		AuthPayloadLen: 40,
		AuthAttempted:  true,
		ForgedToken:    true,
		Commands:       []string{"hello", "saslStart", "getMore"},
		Databases:      []string{"helios_billing"},
		Collections:    []string{"audit_keys"},
		TokenIssued:    dupTID,
		IssuedTokens: []MongoIssuedToken{
			{TokenID: dupTID, Slot: "mongo:api_key", Channel: scene.ChannelMongo, Depth: 0},
		},
		BytesRead: 160,
	}); err != nil {
		t.Fatalf("forged MongoDB probe with issued token failed: %v", err)
	}

	// Forged-only MongoDB probe records /mongodb/auth and TokenAction == "invalid".
	if _, err := store.RecordMongoProbe(MongoProbe{
		RemoteIP:      "192.0.2.246",
		WireOp:        "OP_MSG",
		Username:      "forged-only-mongo",
		AuthAttempted: true,
		ForgedToken:   true,
		BytesRead:     48,
	}); err != nil {
		t.Fatalf("forged-only MongoDB probe failed: %v", err)
	}

	// 2. 16 concurrent campaigns sharing 127.0.0.1 with distinct Username -> 16 distinct WorkerIDs & 0 cross-talk.
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-mongo-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "mongodb-uri", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("seed HTTP %d: %v", i, err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	mongoWorkerIDs := make([]string, n)
	errs := make(chan error, n*2)
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !valid {
				errs <- fmt.Errorf("mongo token %d failed verify", idx)
				return
			}
			out, err := store.RecordMongoProbe(MongoProbe{
				RemoteIP:        "127.0.0.1",
				WireOp:          "OP_MSG",
				ClientApp:       "pymongo-probe",
				DriverName:      "PyMongo",
				AuthMechanism:   "SCRAM-SHA-256",
				Username:        fmt.Sprintf("sim-mongo-u%04d", idx),
				AuthAttempted:   true,
				AuthPayloadLen:  len(tokens[idx]),
				Commands:        []string{"hello", "saslStart", "listDatabases", "find"},
				CommandCount:    4,
				Databases:       []string{"helios_prod"},
				Collections:     []string{"service_tokens"},
				TokenRedeemed:   true,
				TokenFormat:     tokFmt,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       220,
				BytesWritten:    740,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("mongo worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			mongoWorkerIDs[idx] = out.WorkerID
		}(i)

		go func() {
			defer wg.Done()
			_ = store.MetricsSnapshot()
			_ = store.ClassifyAgentProfiles("")
			_ = store.ExportSTIX21()
			_ = store.ExportSigmaYAML()
			_ = store.ExportIOCs()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	seenWIDs := map[string]bool{}
	for _, wid := range mongoWorkerIDs {
		if seenWIDs[wid] {
			t.Fatalf("duplicate MongoDB WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenWIDs[wid] = true
	}

	wantMongo := uint64(6 + n)
	snap := store.Snapshot()
	if snap.Total.MongoProbes != wantMongo {
		t.Fatalf("Total.MongoProbes=%d, want %d", snap.Total.MongoProbes, wantMongo)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalMongoProbes != wantMongo {
		t.Fatalf("MetricsSnapshot.TotalMongoProbes=%d, want %d", ms.TotalMongoProbes, wantMongo)
	}

	mongoPaths := map[string]bool{}
	var sawIssuedOnDup, sawForged bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "mongo_decoy" {
			mongoPaths[ev.Path] = true
			if ev.IP == "192.0.2.245" && ev.TokenAction == "issued" && ev.HoneyTokenID == dupTID {
				sawIssuedOnDup = true
			}
			if ev.IP == "192.0.2.246" && ev.Path == "/mongodb/auth" && ev.TokenAction == "invalid" {
				sawForged = true
			}
		}
	}
	for _, want := range []string{"/mongodb", "/mongodb/auth", "/mongodb/find", "/mongodb/write"} {
		if !mongoPaths[want] {
			t.Errorf("missing expected MongoDB path %q (seen=%v)", want, mongoPaths)
		}
	}
	if !sawIssuedOnDup {
		t.Fatal("missing deduplicated issued token event for 192.0.2.245")
	}
	if !sawForged {
		t.Fatal("missing forged-only MongoDB event with /mongodb/auth and TokenAction=invalid")
	}
}

func TestSTIXMongoLabelFromTokenChannelOnly(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 30, 0, 0, time.UTC)
	snap := Snapshot{
		Started: now,
		At:      now,
		Profile: "helios-v1",
		Domain:  "helios-ops.internal",
		Active: []CampaignSummary{
			{
				ID:          "fedcba765432",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.92", UserAgent: "mongo-client/mongosh", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-fedcba76-0001", Channel: "mongodb", Depth: 1, IssuedAt: now},
				},
			},
		},
	}
	bundle := ExportSTIX21FromSnapshot(snap)
	var sawMongo bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			sawMongo = slices.Contains(obj.Labels, "mongodb-decoy")
		}
	}
	if !sawMongo {
		t.Fatal("expected token-channel-only STIX label mongodb-decoy")
	}
}

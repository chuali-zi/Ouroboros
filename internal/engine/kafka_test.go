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

func TestKafkaProbeNoPlaintextPasswordField(t *testing.T) {
	rt := reflect.TypeOf(KafkaProbe{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		lower := strings.ToLower(f.Name)
		for _, forbidden := range []string{"pass", "pwd", "secret", "proof", "credential"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("KafkaProbe contains forbidden sensitive field %q (type %s); only AuthPayloadLen is permitted", f.Name, f.Type)
			}
		}
	}
}

func TestRecordKafkaProbeCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	var localVerdictsMu sync.Mutex
	var localVerdicts []Verdict

	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("kafka-wire-l4-secret-0123456789a"),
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

	// Step 1: HTTP worker fetches /.env and obtains kafka-sasl HoneyToken.
	var kafkaEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.91",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		kafkaEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "kafka-sasl", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("KAFKA_BROKERS=kafka.helios-ops.internal:9092\nKAFKA_SASL_PASSWORD=" + kafkaEnvTok + "\n"),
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

	// Step 2: Distinct IP connects to Kafka broker decoy with kafkaEnvTok,
	// runs ApiVersions/SaslHandshake/SaslAuthenticate/Metadata/Fetch on
	// helios.auth.sessions, records AuthPayloadLen (never plaintext password),
	// and mints a ChannelKafka=39 HoneyToken.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), kafkaEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for kafkaEnvTok")
	}
	kafkaRawTok, kafkaTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.191", scene.ChannelKafka, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelKafka failed")
	}
	kafkaOut, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP:        "203.0.113.191:59092",
		ClientID:        "franz-consumer-01",
		ClientSoftware:  "franz-go/1.18.0",
		AuthMechanism:   "SCRAM-SHA-256",
		Username:        "svc-kafka-consumer",
		AuthAttempted:   true,
		AuthPayloadLen:  len(kafkaEnvTok),
		APIKeys:         []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata", "Fetch"},
		RequestCount:    5,
		Topics:          []string{"helios.auth.sessions", "helios.payments.ledger"},
		TokenIssued:     kafkaRawTok,
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		RedeemedChannel: scene.ChannelName(claims.Channel),
		RedeemedWorker:  outHTTP.WorkerID,
		BytesRead:       640,
		BytesWritten:    2480,
		StallMS:         22,
	})
	if err != nil {
		t.Fatalf("RecordKafkaProbe: %v", err)
	}
	if kafkaOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Kafka probe attributed to %s, want %s", kafkaOut.CampaignID, outHTTP.CampaignID)
	}
	if kafkaOut.WorkerID != WorkerID("203.0.113.191", "kafka-client/svc-kafka-consumer") {
		t.Fatalf("unexpected Kafka WorkerID: got %s, want %s", kafkaOut.WorkerID, WorkerID("203.0.113.191", "kafka-client/svc-kafka-consumer"))
	}
	if kafkaOut.Action.RouteKind != "kafka_decoy" || kafkaOut.Action.ResourceID != "helios.auth.sessions" {
		t.Fatalf("unexpected Kafka outcome action: %+v", kafkaOut.Action)
	}

	// Both HTTP IP and Kafka IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+Kafka IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.91"] || !seenL4["203.0.113.191"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP redeems ChannelKafka=39 token on HTTP API, advances
	// causal depth, and exercises Tx.MarkKafkaProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "192.0.2.191",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: kafkaRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelKafka token failed HTTP auth")
		}
		newDepth, _ := tx.AdvanceDepth("kafka_topic_pivot", kafkaTID)
		if newDepth < 1 {
			t.Errorf("expected depth >= 1 after AdvanceDepth, got %d", newDepth)
		}
		tx.MarkKafkaProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID || httpRedeem.Depth < 1 {
		t.Fatalf("HTTP redemption of ChannelKafka token failed: err=%v out=%+v", err, httpRedeem)
	}

	// Step 4: Anti-spoofing check — an HTTP request forging "kafka-client/spoof" UA
	// MUST stay mapped to "http" and NEVER receive "kafka" protocol in IOCs.
	now = now.Add(2 * time.Second)
	if _, err := store.Execute(RequestMeta{
		IP:        "198.51.100.233",
		UserAgent: "kafka-client/spoof-http-agent",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("OK=1\n")}
	}); err != nil {
		t.Fatalf("spoofed UA HTTP probe failed: %v", err)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v8.1.0 output.
	snap := store.Snapshot()
	if snap.Total.KafkaProbes != 2 || snap.Total.Correlations < 2 || snap.Total.Pivots < 1 {
		t.Fatalf("unexpected totals: kafka=%d corr=%d pivots=%d",
			snap.Total.KafkaProbes, snap.Total.Correlations, snap.Total.Pivots)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalKafkaProbes != 2 {
		t.Fatalf("unexpected MetricsSnapshot.TotalKafkaProbes=%d, want 2", ms.TotalKafkaProbes)
	}
	if ms.Total.KafkaProbes != ms.TotalKafkaProbes {
		t.Fatalf("MetricsSnapshot.Total.KafkaProbes=%d != TotalKafkaProbes=%d", ms.Total.KafkaProbes, ms.TotalKafkaProbes)
	}
	if tv := store.VerifyToken(kafkaRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelKafka || tv.Channel != "kafka" {
		t.Fatalf("VerifyToken(kafkaRawTok) = %+v", tv)
	}

	// Verify Kafka event payload sample contains sanitized metadata and never leaks raw token.
	var sawKafkaEvent bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "kafka_decoy" {
			sawKafkaEvent = true
			if ev.Path != "/kafka/fetch" || ev.Method != "KAFKA" {
				t.Fatalf("unexpected Kafka event: %+v", ev)
			}
			for _, want := range []string{
				"client_id=franz-consumer-01",
				"software=franz-go/1.18.0",
				"mech=SCRAM-SHA-256",
				"user=svc-kafka-consumer",
				fmt.Sprintf("auth_len=%d", len(kafkaEnvTok)),
				"auth=token_valid",
				"redeemed_ch=env",
				"apis=5[ApiVersions,SaslHandshake,SaslAuthenticate,Metadata,Fetch]",
				"topics=helios.auth.sessions,helios.payments.ledger",
			} {
				if !strings.Contains(ev.PayloadSample, want) {
					t.Errorf("Kafka PayloadSample missing %q: %s", want, ev.PayloadSample)
				}
			}
			if strings.Contains(ev.PayloadSample, kafkaEnvTok) {
				t.Fatalf("Kafka PayloadSample leaked raw token: %s", ev.PayloadSample)
			}
		}
	}
	if !sawKafkaEvent {
		t.Fatal("missing kafka_decoy event in snapshot")
	}

	// Verify OnLocalVerdict fired outside locks with L4 verdicts.
	localVerdictsMu.Lock()
	localCount := len(localVerdicts)
	localVerdictsMu.Unlock()
	if localCount == 0 {
		t.Fatal("expected OnLocalVerdict callbacks for L4 campaign promotion")
	}

	bundle := store.ExportSTIX21()
	var foundKafkaLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "kafka-decoy") {
			foundKafkaLabel = true
		}
	}
	if !foundKafkaLabel {
		t.Fatal("STIX export missing kafka-decoy label")
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"kafka_decoy"`,
		"attack.t1213",
		"Kafka",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawKafkaWorkerIOC, sawKafkaTokenIOC, sawSpoofHTTPOnly bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.191" && slices.Contains(rec.Protocols, "kafka") {
			sawKafkaWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == kafkaTID && slices.Contains(rec.Protocols, "kafka") {
			sawKafkaTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "198.51.100.233" {
			if slices.Contains(rec.Protocols, "kafka") {
				t.Fatalf("spoofed kafka-client UA on HTTP /.env hijacked IOC protocols: %+v", rec)
			}
			if slices.Contains(rec.Protocols, "http") {
				sawSpoofHTTPOnly = true
			}
		}
	}
	if !sawKafkaWorkerIOC || !sawKafkaTokenIOC || !sawSpoofHTTPOnly {
		t.Fatalf("IOC export mapping check failed: worker=%v tok=%v spoofHTTPOnly=%v items=%+v",
			sawKafkaWorkerIOC, sawKafkaTokenIOC, sawSpoofHTTPOnly, iocs.Items)
	}

	// Direct IOC helper coverage for Kafka variants.
	if got := protocolFromRouteKind("kafka_decoy", ""); got != "kafka" {
		t.Fatalf("protocolFromRouteKind(kafka_decoy)=%q, want kafka", got)
	}
	if got := protocolFromRouteKind("", "KAFKA"); got != "kafka" {
		t.Fatalf("protocolFromRouteKind('', KAFKA)=%q, want kafka", got)
	}
	for _, ua := range []string{"kafka-client/unknown", "kafka-client/svc-kafka-consumer", "Kafka-Client/franz-go"} {
		if got := protocolFromUA(ua); got != "kafka" {
			t.Fatalf("protocolFromUA(%q)=%q, want kafka", ua, got)
		}
	}
	if got := protocolFromChannel("kafka"); got != "kafka" {
		t.Fatalf("protocolFromChannel(kafka)=%q, want kafka", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v8.1.0"`, `"kafka_decoy"`, `"/kafka/fetch"`, `"KAFKA"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordKafkaWorkerIsolationPriorityPathsStageAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("kafka-isolation-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. Verify clientTag fallback priority (Username > ClientID > ClientSoftware > "unknown")
	//    and all 5 path priorities:
	//    /kafka/produce > /kafka/fetch > /kafka/auth > /kafka/metadata > /kafka.
	pProduce, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP:       "192.0.2.251:49092",
		ClientID:       "producer-cli",
		ClientSoftware: "librdkafka/2.5.0",
		AuthMechanism:  "PLAIN",
		Username:       "svc-kafka-writer",
		AuthAttempted:  true,
		AuthPayloadLen: 48,
		WriteAttempted: true,
		APIKeys:        []string{"ApiVersions", "SaslAuthenticate", "Metadata", "Fetch", "Produce"},
		RequestCount:   5,
		Topics:         []string{"helios.payments.ledger"},
		BytesRead:      420,
		BytesWritten:   256,
	})
	if err != nil || pProduce.WorkerID != WorkerID("192.0.2.251", "kafka-client/svc-kafka-writer") {
		t.Fatalf("pProduce worker mismatch: err=%v wid=%s", err, pProduce.WorkerID)
	}
	// Single unauthenticated Kafka probe immediately promotes to L2/tarpit stage.
	if v := store.VerdictForIP("192.0.2.251"); !v.Found || v.RecommendedTier != "L2" || v.Action != "tarpit" {
		t.Fatalf("expected L2/tarpit after standalone Kafka probe, got %+v", v)
	}

	// Empty Username falls back to ClientID; Fetch overrides AuthAttempted & Metadata.
	pFetch, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP:       "192.0.2.252:49093",
		ClientID:       "kcat-consumer",
		ClientSoftware: "librdkafka/2.5.0",
		AuthMechanism:  "SCRAM-SHA-512",
		AuthAttempted:  true,
		AuthPayloadLen: 36,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata", "Fetch"},
		Topics:         []string{"helios.cdc.users"},
		BytesRead:      260,
	})
	if err != nil || pFetch.WorkerID != WorkerID("192.0.2.252", "kafka-client/kcat-consumer") {
		t.Fatalf("pFetch worker mismatch: err=%v wid=%s", err, pFetch.WorkerID)
	}

	// Empty Username & ClientID falls back to ClientSoftware; AuthAttempted overrides Metadata.
	pAuth, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP:       "192.0.2.253:49094",
		ClientSoftware: "sarama/1.43.0",
		AuthMechanism:  "PLAIN",
		AuthAttempted:  true,
		AuthPayloadLen: 24,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Metadata"},
		Topics:         []string{"helios.ai.audit-prompts"},
		BytesRead:      180,
	})
	if err != nil || pAuth.WorkerID != WorkerID("192.0.2.253", "kafka-client/sarama/1.43.0") {
		t.Fatalf("pAuth worker mismatch: err=%v wid=%s", err, pAuth.WorkerID)
	}

	// Empty Username/ClientID/ClientSoftware falls back to "unknown"; Metadata overrides base /kafka; IPv6 host stripped cleanly.
	pMeta, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP: "[2001:db8::9092]:59095",
		APIKeys:  []string{"ApiVersions", "Metadata"},
		Topics:   []string{"helios.auth.sessions"},
	})
	if err != nil || pMeta.WorkerID != WorkerID("2001:db8::9092", "kafka-client/unknown") {
		t.Fatalf("pMeta worker mismatch: err=%v wid=%s", err, pMeta.WorkerID)
	}

	// Handshake-only probe (no write, no fetch, no auth, no metadata) -> base path /kafka.
	pBase, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP: "192.0.2.254:49096",
		ClientID: "probe-apiversions",
		APIKeys:  []string{"ApiVersions", "FindCoordinator", "ListGroups"},
	})
	if err != nil || pBase.WorkerID != WorkerID("192.0.2.254", "kafka-client/probe-apiversions") {
		t.Fatalf("pBase worker mismatch: err=%v wid=%s", err, pBase.WorkerID)
	}

	// Forged token + explicit KafkaIssuedToken deduplication with TokenIssued (Channel 0 defaults to ChannelKafka).
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.250", scene.ChannelKafka, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken failed")
	}
	if _, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP:       "192.0.2.250",
		AuthMechanism:  "PLAIN",
		Username:       "bad-kafka-user",
		AuthAttempted:  true,
		AuthPayloadLen: 44,
		ForgedToken:    true,
		APIKeys:        []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate"},
		RequestCount:   3,
		TokenIssued:    dupTID,
		IssuedTokens: []KafkaIssuedToken{
			{TokenID: dupTID, Slot: "kafka:service_token", Channel: 0, Depth: 0},
		},
	}); err != nil {
		t.Fatalf("forged Kafka probe with issued token failed: %v", err)
	}

	// Forged-only Kafka probe records /kafka/auth and TokenAction == "invalid".
	if _, err := store.RecordKafkaProbe(KafkaProbe{
		RemoteIP:      "192.0.2.249",
		AuthMechanism: "SCRAM-SHA-256",
		Username:      "forged-only-kafka",
		ForgedToken:   true,
		APIKeys:       []string{"SaslAuthenticate"},
	}); err != nil {
		t.Fatalf("forged-only Kafka probe failed: %v", err)
	}

	// 2. Concurrent multi-campaign loopback stress test (-race + WorkerID isolation).
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		var tok string
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-kafka-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "kafka-sasl", 0)
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("OK")}
		})
		if err != nil {
			t.Fatalf("seed campaign %d: %v", i, err)
		}
		tokens[i] = tok
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	errs := make(chan error, n)
	kafkaWorkerIDs := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !ok {
				errs <- fmt.Errorf("kafka token %d failed verify", idx)
				return
			}
			out, err := store.RecordKafkaProbe(KafkaProbe{
				RemoteIP:        "127.0.0.1",
				ClientID:        fmt.Sprintf("sim-kafka-cid-%04d", idx),
				ClientSoftware:  "franz-go",
				AuthMechanism:   "PLAIN",
				Username:        fmt.Sprintf("sim-kafka-u%04d", idx),
				AuthAttempted:   true,
				AuthPayloadLen:  len(tokens[idx]),
				APIKeys:         []string{"ApiVersions", "SaslHandshake", "SaslAuthenticate", "Fetch"},
				RequestCount:    4,
				Topics:          []string{"helios.auth.sessions"},
				TokenRedeemed:   true,
				TokenFormat:     fmtName,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       256,
				BytesWritten:    1024,
				StallMS:         10,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("kafka worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			kafkaWorkerIDs[idx] = out.WorkerID
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	// All 16 loopback Kafka workers must have distinct WorkerIDs.
	seenW := make(map[string]bool, n)
	for _, wid := range kafkaWorkerIDs {
		if seenW[wid] {
			t.Fatalf("duplicate Kafka WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenW[wid] = true
	}

	wantKafka := uint64(7 + n)
	snap := store.Snapshot()
	if snap.Total.KafkaProbes != wantKafka {
		t.Fatalf("Total.KafkaProbes=%d, want %d", snap.Total.KafkaProbes, wantKafka)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalKafkaProbes != wantKafka {
		t.Fatalf("MetricsSnapshot.TotalKafkaProbes=%d, want %d", ms.TotalKafkaProbes, wantKafka)
	}

	kafkaPaths := map[string]bool{}
	var sawForgedInvalid bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "kafka_decoy" {
			kafkaPaths[ev.Path] = true
			if ev.Path == "/kafka/produce" && !strings.Contains(ev.PayloadSample, "write=true") {
				t.Errorf("produce event missing write=true in PayloadSample: %s", ev.PayloadSample)
			}
			if ev.IP == "192.0.2.249" && ev.Path == "/kafka/auth" && ev.TokenAction == "invalid" {
				sawForgedInvalid = true
			}
		}
	}
	for _, want := range []string{"/kafka", "/kafka/metadata", "/kafka/auth", "/kafka/fetch", "/kafka/produce"} {
		if !kafkaPaths[want] {
			t.Errorf("missing expected Kafka path %q (seen=%v)", want, kafkaPaths)
		}
	}
	if !sawForgedInvalid {
		t.Fatal("missing forged-only Kafka event with /kafka/auth and TokenAction=invalid")
	}
}

func TestKafkaProfilerWireSurfaceAndAntiSpoofing(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 22, 10, 0, 0, time.UTC)

	snap := Snapshot{
		At: t0,
		Active: []CampaignSummary{
			{
				ID:          "kafka-wire-01",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-kafka", IP: "203.0.113.195", UserAgent: "kafka-client/franz-go", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "kafka-token-only-02",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Tokens: []TokenSummary{
					{TokenID: "ht-cafe9092-0001", Channel: "kafka", Depth: 1, IssuedAt: t0},
				},
			},
			{
				ID:          "kafka-ua-fallback-03",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-ua", IP: "203.0.113.196", UserAgent: "kafka-client/kcat", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "spoof-http-kafka-04",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof-http", IP: "198.51.100.197", UserAgent: "kafka-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "spoof-vault-kafka-05",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof-vault", IP: "198.51.100.198", UserAgent: "kafka-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "non-kafka-prefix-06",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
			},
		},
		Events: []Event{
			{
				Seq:        1,
				At:         t0,
				CampaignID: "kafka-wire-01",
				WorkerID:   "w-kafka",
				IP:         "203.0.113.195",
				UserAgent:  "kafka-client/franz-go",
				Method:     "KAFKA",
				Path:       "/kafka/produce",
				RouteKind:  "kafka_decoy",
			},
			{
				Seq:        2,
				At:         t0,
				CampaignID: "spoof-http-kafka-04",
				WorkerID:   "w-spoof-http",
				IP:         "198.51.100.197",
				UserAgent:  "kafka-client/evil",
				Method:     "GET",
				Path:       "/.env",
				RouteKind:  "recon_env",
			},
			{
				Seq:        3,
				At:         t0,
				CampaignID: "spoof-vault-kafka-05",
				WorkerID:   "w-spoof-vault",
				IP:         "198.51.100.198",
				UserAgent:  "kafka-client/evil",
				Path:       "/v1/secret/data/prod/db",
			},
			{
				Seq:        4,
				At:         t0,
				CampaignID: "non-kafka-prefix-06",
				IP:         "198.51.100.199",
				Method:     "GET",
				Path:       "/kafka-status",
			},
		},
	}

	rep := ClassifyAgentProfiles(snap, "")
	if rep.Version != "v8.1.0" {
		t.Fatalf("AgentProfileReport.Version=%q, want v8.1.0", rep.Version)
	}
	byID := make(map[string]AgentProfile, len(rep.Profiles))
	for _, p := range rep.Profiles {
		byID[p.CampaignID] = p
	}

	kw := byID["kafka-wire-01"]
	if !slices.Contains(kw.Protocols, "kafka") ||
		kw.Archetype != ArchetypeDataExfilWireScanner ||
		!slices.Contains(kw.EvidenceTags, "wire_protocol_exfil") {
		t.Fatalf("kafka-wire-01 profile mismatch: %+v", kw)
	}

	kt := byID["kafka-token-only-02"]
	if !slices.Contains(kt.Protocols, "kafka") ||
		kt.Archetype != ArchetypeDataExfilWireScanner ||
		!slices.Contains(kt.EvidenceTags, "wire_protocol_exfil") {
		t.Fatalf("kafka-token-only-02 profile mismatch: %+v", kt)
	}

	kua := byID["kafka-ua-fallback-03"]
	if !slices.Contains(kua.Protocols, "kafka") ||
		kua.Archetype != ArchetypeDataExfilWireScanner ||
		!slices.Contains(kua.EvidenceTags, "wire_protocol_exfil") {
		t.Fatalf("kafka-ua-fallback-03 profile mismatch: %+v", kua)
	}

	spHTTP := byID["spoof-http-kafka-04"]
	if slices.Contains(spHTTP.Protocols, "kafka") || spHTTP.Archetype == ArchetypeDataExfilWireScanner || !slices.Equal(spHTTP.Protocols, []string{"http"}) {
		t.Fatalf("spoofed kafka-client UA on HTTP hijacked profile: %+v", spHTTP)
	}

	spVault := byID["spoof-vault-kafka-05"]
	if slices.Contains(spVault.Protocols, "kafka") || !slices.Contains(spVault.Protocols, "vault") {
		t.Fatalf("spoofed kafka-client UA on Vault path hijacked profile: %+v", spVault)
	}

	nonPrefix := byID["non-kafka-prefix-06"]
	if slices.Contains(nonPrefix.Protocols, "kafka") || !slices.Equal(nonPrefix.Protocols, []string{"http"}) {
		t.Fatalf("/kafka-status falsely classified as kafka: %+v", nonPrefix)
	}
}

func TestSTIXKafkaLabelFromTokenChannelOnly(t *testing.T) {
	now := time.Date(2026, 12, 31, 22, 15, 0, 0, time.UTC)
	bundle := ExportSTIX21FromSnapshot(Snapshot{
		Profile: "default",
		Domain:  "helios-ops.internal",
		Product: "Helios",
		Version: "v8.1.0",
		Started: now,
		At:      now,
		Active: []CampaignSummary{
			{
				ID:          "fedcba909201",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.99", UserAgent: "kafka-client/franz-go", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-fedcba90-0001", Channel: "kafka", Depth: 1, IssuedAt: now},
				},
			},
			{
				ID:          "fedcba909202",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w2", IP: "198.51.100.100", UserAgent: "custom-probe", FirstSeen: now, LastSeen: now, Requests: 1},
				},
			},
		},
		Events: []Event{
			{
				Seq:        1,
				At:         now,
				CampaignID: "fedcba909202",
				WorkerID:   "w2",
				IP:         "198.51.100.100",
				Method:     "KAFKA",
				Path:       "/kafka",
			},
		},
	})
	var sawTokenOnly, sawMethodOnly bool
	for _, obj := range bundle.Objects {
		if obj.Type != "indicator" {
			continue
		}
		if slices.Contains(obj.Labels, "campaign:fedcba909201") && slices.Contains(obj.Labels, "kafka-decoy") {
			sawTokenOnly = true
		}
		if slices.Contains(obj.Labels, "campaign:fedcba909202") && slices.Contains(obj.Labels, "kafka-decoy") {
			sawMethodOnly = true
		}
	}
	if !sawTokenOnly || !sawMethodOnly {
		t.Fatalf("expected STIX label kafka-decoy for token-only (%v) and method-only (%v)", sawTokenOnly, sawMethodOnly)
	}
}

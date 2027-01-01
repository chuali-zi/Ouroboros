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

func TestNATSProbeNoPlaintextPasswordField(t *testing.T) {
	if reflect.TypeOf(NATSIssuedToken{}) != reflect.TypeOf(DataDecoyIssuedToken{}) {
		t.Fatalf("NATSIssuedToken must alias DataDecoyIssuedToken")
	}
	rt := reflect.TypeOf(NATSProbe{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		lower := strings.ToLower(f.Name)
		for _, forbidden := range []string{"pass", "pwd", "secret", "proof", "credential", "jwt", "nkey", "sig", "authtoken", "auth_token"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("NATSProbe contains forbidden sensitive field %q (type %s); only AuthPayloadLen is permitted", f.Name, f.Type)
			}
		}
	}
}

func TestRecordNATSProbeAndRegistryCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 30, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	var localVerdictsMu sync.Mutex
	var localVerdicts []Verdict

	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("nats-registry-l4-secret-01234567"),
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

	// Step 1: HTTP worker fetches /.env and obtains nats-url HoneyToken.
	var natsEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.40",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		natsEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "nats-url", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("NATS_URL=nats://svc-nats:" + natsEnvTok + "@nats.helios-ops.internal:4222\n"),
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

	// Step 2: Distinct IP connects to NATS decoy with natsEnvTok, subscribes to
	// world-branded subjects, records AuthPayloadLen (never plaintext secret),
	// and mints a ChannelNATS=40 HoneyToken.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), natsEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for natsEnvTok")
	}
	natsRawTok, natsTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.140", scene.ChannelNATS, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelNATS failed")
	}
	natsOut, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP:        "203.0.113.140:54222",
		ClientName:      "nats-cli-prod",
		ClientLang:      "go",
		Username:        "svc-nats-worker",
		AuthAttempted:   true,
		AuthPayloadLen:  len(natsEnvTok),
		Commands:        []string{"CONNECT", "PING", "SUB"},
		CommandCount:    3,
		Subscriptions:   []string{"kv.helios.secrets.prod", "orders.helios.settlement"},
		TokenIssued:     natsRawTok,
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		RedeemedChannel: scene.ChannelName(claims.Channel),
		RedeemedWorker:  outHTTP.WorkerID,
		BytesRead:       320,
		BytesWritten:    1640,
		StallMS:         18,
	})
	if err != nil {
		t.Fatalf("RecordNATSProbe: %v", err)
	}
	if natsOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("NATS probe attributed to %s, want %s", natsOut.CampaignID, outHTTP.CampaignID)
	}
	if natsOut.WorkerID != WorkerID("203.0.113.140", "nats-client/svc-nats-worker") {
		t.Fatalf("unexpected NATS WorkerID: got %s, want %s", natsOut.WorkerID, WorkerID("203.0.113.140", "nats-client/svc-nats-worker"))
	}
	if natsOut.Action.RouteKind != "nats_decoy" || natsOut.Action.ResourceID != "kv.helios.secrets.prod" {
		t.Fatalf("unexpected NATS outcome action: %+v", natsOut.Action)
	}

	// Both HTTP IP and NATS IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+NATS IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.40"] || !seenL4["203.0.113.140"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP pivots to OCI Registry v2 decoy using the ChannelNATS=40
	// token, invokes Tx.MarkRegistryProbe(), and mints a ChannelRegistry=41 token.
	now = now.Add(2 * time.Second)
	sampleDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	var regRawTok, regTID string
	regOut, err := store.Execute(RequestMeta{
		IP:             "192.0.2.141",
		UserAgent:      "docker/26.1.4",
		Method:         "GET",
		Path:           "/v2/helios/auth-service/blobs/" + sampleDigest,
		PresentedToken: natsRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelNATS token failed HTTP auth")
		}
		tx.MarkRegistryProbe()
		tx.AdvanceDepth("registry_blob_pull", "helios/auth-service")
		regRawTok, regTID, _ = tx.MintLureToken(scene.ChannelRegistry, "layer:helios/auth-service", tx.Depth())
		return ActionResult{
			Status:     200,
			RouteKind:  "registry_blob_layer",
			ResourceID: sampleDigest,
			Body:       []byte("synthetic-oci-layer-bytes"),
		}
	})
	if err != nil || regOut.CampaignID != outHTTP.CampaignID || regOut.Depth < 1 {
		t.Fatalf("OCI Registry v2 redemption of ChannelNATS token failed: err=%v out=%+v", err, regOut)
	}

	// Step 4: Fourth IP redeems ChannelRegistry=41 token on HTTP auth exchange
	// and exercises both Tx.MarkNATSProbe() and Tx.MarkRegistryProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "192.0.2.142",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: regRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelRegistry token failed HTTP auth")
		}
		tx.MarkNATSProbe()
		tx.MarkRegistryProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of ChannelRegistry token failed: err=%v out=%+v", err, httpRedeem)
	}

	// Step 5: Anti-spoofing checks — HTTP requests forging "nats-client/spoof"
	// or "skopeo/1.15.0" UA on /.env MUST stay mapped strictly to "http" in IOCs.
	now = now.Add(2 * time.Second)
	for _, tc := range []struct {
		ip string
		ua string
	}{
		{ip: "198.51.100.240", ua: "nats-client/spoof-http-agent"},
		{ip: "198.51.100.241", ua: "skopeo/1.15.0"},
	} {
		if _, err := store.Execute(RequestMeta{
			IP:        tc.ip,
			UserAgent: tc.ua,
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("OK=1\n")}
		}); err != nil {
			t.Fatalf("spoofed UA HTTP probe %s failed: %v", tc.ip, err)
		}
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v8.0.0 output.
	snap := store.Snapshot()
	if snap.Total.NATSProbes != 2 || snap.Total.RegistryProbes != 2 || snap.Total.Correlations < 3 || snap.Total.Pivots < 1 {
		t.Fatalf("unexpected totals: nats=%d registry=%d corr=%d pivots=%d",
			snap.Total.NATSProbes, snap.Total.RegistryProbes, snap.Total.Correlations, snap.Total.Pivots)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalNATSProbes != 2 || ms.TotalRegistryProbes != 2 {
		t.Fatalf("unexpected MetricsSnapshot totals: nats=%d registry=%d", ms.TotalNATSProbes, ms.TotalRegistryProbes)
	}
	if ms.Total.NATSProbes != ms.TotalNATSProbes || ms.Total.RegistryProbes != ms.TotalRegistryProbes {
		t.Fatalf("MetricsSnapshot.Total mismatch: total=(%d,%d) snap=(%d,%d)",
			ms.Total.NATSProbes, ms.Total.RegistryProbes, ms.TotalNATSProbes, ms.TotalRegistryProbes)
	}
	if tv := store.VerifyToken(natsRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelNATS || tv.Channel != "nats" {
		t.Fatalf("VerifyToken(natsRawTok) = %+v", tv)
	}
	if tv := store.VerifyToken(regRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelRegistry || tv.Channel != "registry" {
		t.Fatalf("VerifyToken(regRawTok) = %+v", tv)
	}

	// Verify NATS event payload sample contains sanitized metadata and never leaks raw token.
	var sawNATSEvent bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "nats_decoy" {
			sawNATSEvent = true
			if ev.Path != "/nats/sub" || ev.Method != "NATS" {
				t.Fatalf("unexpected NATS event: %+v", ev)
			}
			for _, want := range []string{
				"client=nats-cli-prod",
				"lang=go",
				"user=svc-nats-worker",
				fmt.Sprintf("auth_len=%d", len(natsEnvTok)),
				"auth=token_valid",
				"redeemed_ch=env",
				"cmds=3[CONNECT,PING,SUB]",
				"subs=kv.helios.secrets.prod,orders.helios.settlement",
			} {
				if !strings.Contains(ev.PayloadSample, want) {
					t.Errorf("NATS PayloadSample missing %q: %s", want, ev.PayloadSample)
				}
			}
			if strings.Contains(ev.PayloadSample, natsEnvTok) {
				t.Fatalf("NATS PayloadSample leaked raw token: %s", ev.PayloadSample)
			}
		}
	}
	if !sawNATSEvent {
		t.Fatal("missing nats_decoy event in snapshot")
	}

	// Verify OnLocalVerdict fired outside locks with L4 verdicts.
	localVerdictsMu.Lock()
	localCount := len(localVerdicts)
	localVerdictsMu.Unlock()
	if localCount == 0 {
		t.Fatal("expected OnLocalVerdict callbacks for L4 campaign promotion")
	}

	// STIX 2.1 must carry both nats-decoy and registry-decoy labels.
	bundle := store.ExportSTIX21()
	var foundNATSLabel, foundRegLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			if slices.Contains(obj.Labels, "nats-decoy") {
				foundNATSLabel = true
			}
			if slices.Contains(obj.Labels, "registry-decoy") {
				foundRegLabel = true
			}
		}
	}
	if !foundNATSLabel || !foundRegLabel {
		t.Fatalf("STIX export missing labels: nats=%v registry=%v", foundNATSLabel, foundRegLabel)
	}

	// Sigma YAML must include /v2/_catalog, observed registry path, nats_decoy, and selection_registry.
	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"/v2/_catalog"`,
		`"/v2/helios/auth-service/blobs/` + sampleDigest + `"`,
		`"nats_decoy"`,
		"selection_registry:",
		`"registry_"`,
		"attack.t1213",
		"attack.t1530",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	// IOC export must map nats and registry cleanly while blocking spoofed HTTP UAs.
	iocs := store.ExportIOCs()
	var sawNATSWorkerIOC, sawNATSTokenIOC, sawRegWorkerIOC, sawRegTokenIOC, sawSpoofNATSHTTP, sawSpoofRegHTTP bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.140" && slices.Contains(rec.Protocols, "nats") {
			sawNATSWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == natsTID && slices.Contains(rec.Protocols, "nats") {
			sawNATSTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "192.0.2.141" && slices.Contains(rec.Protocols, "registry") {
			sawRegWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == regTID && slices.Contains(rec.Protocols, "registry") {
			sawRegTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "198.51.100.240" {
			if slices.Contains(rec.Protocols, "nats") {
				t.Fatalf("spoofed nats-client UA on HTTP /.env hijacked IOC protocols: %+v", rec)
			}
			if slices.Contains(rec.Protocols, "http") {
				sawSpoofNATSHTTP = true
			}
		}
		if rec.Type == "ipv4" && rec.Value == "198.51.100.241" {
			if slices.Contains(rec.Protocols, "registry") {
				t.Fatalf("spoofed skopeo UA on HTTP /.env hijacked IOC protocols: %+v", rec)
			}
			if slices.Contains(rec.Protocols, "http") {
				sawSpoofRegHTTP = true
			}
		}
	}
	if !sawNATSWorkerIOC || !sawNATSTokenIOC || !sawRegWorkerIOC || !sawRegTokenIOC || !sawSpoofNATSHTTP || !sawSpoofRegHTTP {
		t.Fatalf("IOC export mapping check failed: natsW=%v natsT=%v regW=%v regT=%v spoofN=%v spoofR=%v",
			sawNATSWorkerIOC, sawNATSTokenIOC, sawRegWorkerIOC, sawRegTokenIOC, sawSpoofNATSHTTP, sawSpoofRegHTTP)
	}

	// Direct IOC helper coverage for NATS, OCI Registry v2, and legacy container_api_* compatibility.
	if got := protocolFromRouteKind("nats_decoy", ""); got != "nats" {
		t.Fatalf("protocolFromRouteKind(nats_decoy)=%q, want nats", got)
	}
	if got := protocolFromRouteKind("", "NATS"); got != "nats" {
		t.Fatalf("protocolFromRouteKind('', NATS)=%q, want nats", got)
	}
	for _, rk := range []string{"registry_base", "registry_catalog", "registry_tags", "registry_manifest", "registry_blob_config", "registry_blob_layer"} {
		if got := protocolFromRouteKind(rk, "GET"); got != "registry" {
			t.Fatalf("protocolFromRouteKind(%q)=%q, want registry", rk, got)
		}
	}
	if got := protocolFromRouteKind("container_api_registry_catalog", "GET"); got != "container_api" {
		t.Fatalf("legacy container_api_registry_catalog mapped to %q, want container_api", got)
	}
	if got := protocolFromRouteKind("container_api_create", "POST"); got != "container_api" {
		t.Fatalf("protocolFromRouteKind(container_api_create)=%q, want container_api", got)
	}
	for _, ua := range []string{"nats-client/unknown", "nats-client/svc-nats-worker", "NATS-Client/nats.go"} {
		if got := protocolFromUA(ua); got != "nats" {
			t.Fatalf("protocolFromUA(%q)=%q, want nats", ua, got)
		}
	}
	for _, ua := range []string{"registry-client/v2", "skopeo/1.15.0", "crane/0.20.2", "oras/1.2.0", "go-containerregistry/0.20"} {
		if got := protocolFromUA(ua); got != "registry" {
			t.Fatalf("protocolFromUA(%q)=%q, want registry", ua, got)
		}
	}
	if got := protocolFromUA("docker/26.1.4"); got != "http" {
		t.Fatalf("protocolFromUA(docker/26.1.4)=%q, want http (must not hijack container_api)", got)
	}
	if got := protocolFromChannel("nats"); got != "nats" {
		t.Fatalf("protocolFromChannel(nats)=%q, want nats", got)
	}
	if got := protocolFromChannel("registry"); got != "registry" {
		t.Fatalf("protocolFromChannel(registry)=%q, want registry", got)
	}
	if got := protocolFromChannel("container_api"); got != "container_api" {
		t.Fatalf("protocolFromChannel(container_api)=%q, want container_api", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v8.0.0"`, `"nats_decoy"`, `"/nats/sub"`, `"NATS"`, `"registry_blob_layer"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordNATSWorkerIsolationPriorityPathsStageAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("nats-isolation-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. Verify clientTag fallback priority (Username > ClientName > ClientLang > "unknown")
	//    and all 4 path priorities: /nats/pub > /nats/sub > /nats/auth > /nats.
	pPub, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP:          "192.0.2.211:44222",
		ClientName:        "nats-pub-cli",
		ClientLang:        "go",
		Username:          "svc-nats-writer",
		AuthAttempted:     true,
		AuthPayloadLen:    42,
		WriteAttempted:    true,
		Commands:          []string{"CONNECT", "SUB", "PUB"},
		CommandCount:      3,
		Subscriptions:     []string{"orders.helios.>"},
		PublishedSubjects: []string{"orders.helios.settlement"},
		BytesRead:         360,
		BytesWritten:      240,
	})
	if err != nil || pPub.WorkerID != WorkerID("192.0.2.211", "nats-client/svc-nats-writer") {
		t.Fatalf("pPub worker mismatch: err=%v wid=%s", err, pPub.WorkerID)
	}
	// Single unauthenticated NATS probe immediately promotes to L2/tarpit stage.
	if v := store.VerdictForIP("192.0.2.211"); !v.Found || v.RecommendedTier != "L2" || v.Action != "tarpit" {
		t.Fatalf("expected L2/tarpit after standalone NATS probe, got %+v", v)
	}

	// Empty Username falls back to ClientName; Subscriptions overrides AuthAttempted.
	pSub, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP:       "192.0.2.212:44223",
		ClientName:     "nats-sub-agent",
		ClientLang:     "python",
		AuthAttempted:  true,
		AuthPayloadLen: 30,
		Commands:       []string{"CONNECT", "SUB"},
		Subscriptions:  []string{"kv.helios.secrets.prod"},
		BytesRead:      180,
	})
	if err != nil || pSub.WorkerID != WorkerID("192.0.2.212", "nats-client/nats-sub-agent") {
		t.Fatalf("pSub worker mismatch: err=%v wid=%s", err, pSub.WorkerID)
	}

	// Empty Username & ClientName falls back to ClientLang; AuthAttempted yields /nats/auth.
	pAuth, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP:       "192.0.2.213:44224",
		ClientLang:     "rust",
		AuthAttempted:  true,
		AuthPayloadLen: 24,
		Commands:       []string{"CONNECT", "PING"},
		BytesRead:      140,
	})
	if err != nil || pAuth.WorkerID != WorkerID("192.0.2.213", "nats-client/rust") {
		t.Fatalf("pAuth worker mismatch: err=%v wid=%s", err, pAuth.WorkerID)
	}

	// Empty Username/ClientName/ClientLang falls back to "unknown"; handshake-only -> /nats; IPv6 host:port stripped cleanly.
	pBase, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP: "[2001:db8::4222]:54225",
		Commands: []string{"PING", "PONG"},
	})
	if err != nil || pBase.WorkerID != WorkerID("2001:db8::4222", "nats-client/unknown") {
		t.Fatalf("pBase worker mismatch: err=%v wid=%s", err, pBase.WorkerID)
	}

	// Forged token + explicit NATSIssuedToken deduplication with TokenIssued (Channel 0 defaults to ChannelNATS).
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.214", scene.ChannelNATS, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken failed")
	}
	if _, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP:       "192.0.2.214",
		Username:       "bad-nats-user",
		AuthAttempted:  true,
		AuthPayloadLen: 44,
		ForgedToken:    true,
		Commands:       []string{"CONNECT"},
		CommandCount:   1,
		TokenIssued:    dupTID,
		IssuedTokens: []NATSIssuedToken{
			{TokenID: dupTID, Slot: "nats:kv.helios.secrets.prod", Channel: 0, Depth: 0},
		},
	}); err != nil {
		t.Fatalf("forged NATS probe with issued token failed: %v", err)
	}

	// Forged-only NATS probe records /nats/auth and TokenAction == "invalid".
	if _, err := store.RecordNATSProbe(NATSProbe{
		RemoteIP:    "192.0.2.215",
		Username:    "forged-only-nats",
		ForgedToken: true,
		Commands:    []string{"CONNECT"},
	}); err != nil {
		t.Fatalf("forged-only NATS probe failed: %v", err)
	}

	// 2. Concurrent multi-campaign loopback stress test (-race + WorkerID isolation).
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		var tok string
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-nats-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "nats-url", 0)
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
	natsWorkerIDs := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !ok {
				errs <- fmt.Errorf("nats token %d failed verify", idx)
				return
			}
			out, err := store.RecordNATSProbe(NATSProbe{
				RemoteIP:        "127.0.0.1",
				ClientName:      fmt.Sprintf("sim-nats-cli-%04d", idx),
				ClientLang:      "go",
				Username:        fmt.Sprintf("sim-nats-u%04d", idx),
				AuthAttempted:   true,
				AuthPayloadLen:  len(tokens[idx]),
				Commands:        []string{"CONNECT", "SUB", "PING"},
				CommandCount:    3,
				Subscriptions:   []string{"agent.helios.orchestrator.tasks"},
				TokenRedeemed:   true,
				TokenFormat:     fmtName,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       220,
				BytesWritten:    880,
				StallMS:         10,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("nats worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			natsWorkerIDs[idx] = out.WorkerID
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	// All 16 loopback NATS workers must have distinct WorkerIDs.
	seenW := make(map[string]bool, n)
	for _, wid := range natsWorkerIDs {
		if seenW[wid] {
			t.Fatalf("duplicate NATS WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenW[wid] = true
	}

	wantNATS := uint64(6 + n)
	snap := store.Snapshot()
	if snap.Total.NATSProbes != wantNATS {
		t.Fatalf("Total.NATSProbes=%d, want %d", snap.Total.NATSProbes, wantNATS)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalNATSProbes != wantNATS {
		t.Fatalf("MetricsSnapshot.TotalNATSProbes=%d, want %d", ms.TotalNATSProbes, wantNATS)
	}

	natsPaths := map[string]bool{}
	var sawForgedInvalid bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "nats_decoy" {
			natsPaths[ev.Path] = true
			if ev.Path == "/nats/pub" && (!strings.Contains(ev.PayloadSample, "write=true") || !strings.Contains(ev.PayloadSample, "pubs=orders.helios.settlement")) {
				t.Errorf("pub event missing write=true/pubs in PayloadSample: %s", ev.PayloadSample)
			}
			if ev.IP == "192.0.2.215" && ev.Path == "/nats/auth" && ev.TokenAction == "invalid" {
				sawForgedInvalid = true
			}
		}
	}
	for _, want := range []string{"/nats", "/nats/auth", "/nats/sub", "/nats/pub"} {
		if !natsPaths[want] {
			t.Errorf("missing expected NATS path %q (seen=%v)", want, natsPaths)
		}
	}
	if !sawForgedInvalid {
		t.Fatal("missing forged-only NATS event with /nats/auth and TokenAction=invalid")
	}
}

func TestNATSAndRegistryProfilerSurfacesAntiSpoofingAndLegacyCompat(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 35, 0, 0, time.UTC)
	sampleDigest := "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

	snap := Snapshot{
		At: t0,
		Active: []CampaignSummary{
			{
				ID:          "nats-wire-01",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-nats", IP: "203.0.113.201", UserAgent: "nats-client/nats.go", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "nats-token-only-02",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Tokens: []TokenSummary{
					{TokenID: "ht-cafe4222-0001", Channel: "nats", Depth: 1, IssuedAt: t0},
				},
			},
			{
				ID:          "nats-ua-fallback-03",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-nats-ua", IP: "203.0.113.202", UserAgent: "nats-client/nats-cli", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "spoof-http-nats-04",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof-http", IP: "198.51.100.203", UserAgent: "nats-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "spoof-vault-nats-05",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof-vault", IP: "198.51.100.204", UserAgent: "nats-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "non-nats-prefix-06",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
			},
			{
				ID:          "registry-cloud-07",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
			},
			{
				ID:          "registry-token-only-08",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
				Tokens: []TokenSummary{
					{TokenID: "ht-cafe5000-0001", Channel: "registry", Depth: 1, IssuedAt: t0},
				},
			},
			{
				ID:          "registry-path-only-09",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
			},
			{
				ID:          "legacy-container-reg-10",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
			},
			{
				ID:          "custom-lure-reg-11",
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
				CampaignID: "nats-wire-01",
				WorkerID:   "w-nats",
				IP:         "203.0.113.201",
				UserAgent:  "nats-client/nats.go",
				Method:     "NATS",
				Path:       "/nats/pub",
				RouteKind:  "nats_decoy",
			},
			{
				Seq:        2,
				At:         t0,
				CampaignID: "spoof-http-nats-04",
				WorkerID:   "w-spoof-http",
				IP:         "198.51.100.203",
				UserAgent:  "nats-client/evil",
				Method:     "GET",
				Path:       "/.env",
				RouteKind:  "recon_env",
			},
			{
				Seq:        3,
				At:         t0,
				CampaignID: "spoof-vault-nats-05",
				WorkerID:   "w-spoof-vault",
				IP:         "198.51.100.204",
				UserAgent:  "nats-client/evil",
				Path:       "/v1/secret/data/prod/db",
			},
			{
				Seq:        4,
				At:         t0,
				CampaignID: "non-nats-prefix-06",
				IP:         "198.51.100.205",
				Method:     "GET",
				Path:       "/nats-status",
			},
			{
				Seq:        5,
				At:         t0,
				CampaignID: "registry-cloud-07",
				IP:         "198.51.100.206",
				Method:     "GET",
				Path:       "/v2/helios/auth-service/blobs/" + sampleDigest,
				RouteKind:  "registry_blob_layer",
			},
			{
				Seq:        6,
				At:         t0,
				CampaignID: "registry-path-only-09",
				IP:         "198.51.100.207",
				Method:     "GET",
				Path:       "/v2/helios/auth-service/manifests/latest",
			},
			{
				Seq:        7,
				At:         t0,
				CampaignID: "legacy-container-reg-10",
				IP:         "198.51.100.208",
				Method:     "GET",
				Path:       "/v2/_catalog",
				RouteKind:  "container_api_registry_catalog",
			},
			{
				Seq:        8,
				At:         t0,
				CampaignID: "custom-lure-reg-11",
				IP:         "198.51.100.209",
				Method:     "GET",
				Path:       "/registry/v2/_catalog",
				RouteKind:  "custom_lure",
			},
		},
	}

	rep := ClassifyAgentProfiles(snap, "")
	if rep.Version != "v8.0.0" {
		t.Fatalf("AgentProfileReport.Version=%q, want v8.0.0", rep.Version)
	}
	byID := make(map[string]AgentProfile, len(rep.Profiles))
	for _, p := range rep.Profiles {
		byID[p.CampaignID] = p
	}

	nw := byID["nats-wire-01"]
	if !slices.Contains(nw.Protocols, "nats") ||
		nw.Archetype != ArchetypeDataExfilWireScanner ||
		!slices.Contains(nw.EvidenceTags, "wire_protocol_exfil") ||
		slices.Contains(nw.EvidenceTags, "cloud_control_plane") {
		t.Fatalf("nats-wire-01 profile mismatch: %+v", nw)
	}

	nt := byID["nats-token-only-02"]
	if !slices.Contains(nt.Protocols, "nats") ||
		nt.Archetype != ArchetypeDataExfilWireScanner ||
		!slices.Contains(nt.EvidenceTags, "wire_protocol_exfil") {
		t.Fatalf("nats-token-only-02 profile mismatch: %+v", nt)
	}

	nua := byID["nats-ua-fallback-03"]
	if !slices.Contains(nua.Protocols, "nats") ||
		nua.Archetype != ArchetypeDataExfilWireScanner ||
		!slices.Contains(nua.EvidenceTags, "wire_protocol_exfil") {
		t.Fatalf("nats-ua-fallback-03 profile mismatch: %+v", nua)
	}

	spHTTP := byID["spoof-http-nats-04"]
	if slices.Contains(spHTTP.Protocols, "nats") || spHTTP.Archetype == ArchetypeDataExfilWireScanner || !slices.Equal(spHTTP.Protocols, []string{"http"}) {
		t.Fatalf("spoofed nats-client UA on HTTP hijacked profile: %+v", spHTTP)
	}

	spVault := byID["spoof-vault-nats-05"]
	if slices.Contains(spVault.Protocols, "nats") || !slices.Contains(spVault.Protocols, "vault") {
		t.Fatalf("spoofed nats-client UA on Vault path hijacked profile: %+v", spVault)
	}

	nonPrefix := byID["non-nats-prefix-06"]
	if slices.Contains(nonPrefix.Protocols, "nats") || !slices.Equal(nonPrefix.Protocols, []string{"http"}) {
		t.Fatalf("/nats-status falsely classified as nats: %+v", nonPrefix)
	}

	regCloud := byID["registry-cloud-07"]
	if !slices.Contains(regCloud.Protocols, "registry") ||
		regCloud.Archetype != ArchetypeCloudLateralMover ||
		!slices.Contains(regCloud.EvidenceTags, "cloud_control_plane") ||
		slices.Contains(regCloud.EvidenceTags, "wire_protocol_exfil") {
		t.Fatalf("registry-cloud-07 profile mismatch: %+v", regCloud)
	}

	regTok := byID["registry-token-only-08"]
	if !slices.Contains(regTok.Protocols, "registry") ||
		regTok.Archetype != ArchetypeCloudLateralMover ||
		!slices.Contains(regTok.EvidenceTags, "cloud_control_plane") {
		t.Fatalf("registry-token-only-08 profile mismatch: %+v", regTok)
	}

	regPath := byID["registry-path-only-09"]
	if !slices.Contains(regPath.Protocols, "registry") ||
		regPath.Archetype != ArchetypeCloudLateralMover ||
		!slices.Contains(regPath.EvidenceTags, "cloud_control_plane") {
		t.Fatalf("registry-path-only-09 profile mismatch: %+v", regPath)
	}

	legacyReg := byID["legacy-container-reg-10"]
	if !slices.Contains(legacyReg.Protocols, "container_api") || slices.Contains(legacyReg.Protocols, "registry") {
		t.Fatalf("legacy container_api_registry_catalog hijacked by registry: %+v", legacyReg)
	}

	customLure := byID["custom-lure-reg-11"]
	if slices.Contains(customLure.Protocols, "registry") || !slices.Equal(customLure.Protocols, []string{"http"}) {
		t.Fatalf("custom_lure /registry/v2/_catalog falsely classified as registry: %+v", customLure)
	}

	// Direct isCloudEvent & isRegistryProfilePath edge-case checks.
	if !isCloudEvent(Event{RouteKind: "registry_catalog", Path: "/v2/_catalog"}) {
		t.Fatal("isCloudEvent must return true for registry_* route kinds")
	}
	if !isCloudEvent(Event{Path: "/v2/"}) || !isCloudEvent(Event{Path: "/v2/helios/app/tags/list"}) {
		t.Fatal("isCloudEvent must return true for OCI Registry v2 paths")
	}
	if isCloudEvent(Event{RouteKind: "nats_decoy", Method: "NATS", Path: "/nats/sub"}) {
		t.Fatal("isCloudEvent must return false for nats_decoy")
	}
	if isRegistryProfilePath("/v2/_search") || isRegistryProfilePath("/registry/v2/_catalog") || isRegistryProfilePath("/v2/bad..repo/tags/list") {
		t.Fatal("isRegistryProfilePath falsely matched non-OCI-registry path")
	}
	if got := inferProfileProtocol(Event{Path: "/v2/unknown-endpoint"}); got != "container_api" {
		t.Fatalf("unmatched /v2/* path=%q, want container_api", got)
	}
}

func TestSTIXNATSAndRegistryLabelsFromTokenChannelAndMethodOnly(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 40, 0, 0, time.UTC)
	bundle := ExportSTIX21FromSnapshot(Snapshot{
		Profile: "default",
		Domain:  "helios-ops.internal",
		Product: "Helios",
		Version: "v8.0.0",
		Started: now,
		At:      now,
		Active: []CampaignSummary{
			{
				ID:          "fedcba904001",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.141", UserAgent: "nats-client/nats.go", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-fedcba90-0001", Channel: "nats", Depth: 1, IssuedAt: now},
				},
			},
			{
				ID:          "fedcba904002",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w2", IP: "198.51.100.142", UserAgent: "custom-probe", FirstSeen: now, LastSeen: now, Requests: 1},
				},
			},
			{
				ID:          "fedcba904101",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w3", IP: "198.51.100.143", UserAgent: "docker/26.1.4", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-fedcba90-0002", Channel: "registry", Depth: 1, IssuedAt: now},
				},
			},
			{
				ID:          "fedcba904102",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w4", IP: "198.51.100.144", UserAgent: "skopeo/1.15.0", FirstSeen: now, LastSeen: now, Requests: 1},
				},
			},
		},
		Events: []Event{
			{
				Seq:        1,
				At:         now,
				CampaignID: "fedcba904002",
				WorkerID:   "w2",
				IP:         "198.51.100.142",
				Method:     "NATS",
				Path:       "/nats",
			},
			{
				Seq:        2,
				At:         now,
				CampaignID: "fedcba904102",
				WorkerID:   "w4",
				IP:         "198.51.100.144",
				Method:     "GET",
				Path:       "/v2/helios/auth-service/manifests/latest",
				RouteKind:  "registry_manifest",
			},
		},
	})
	var sawNATSTok, sawNATSMethod, sawRegTok, sawRegRoute bool
	for _, obj := range bundle.Objects {
		if obj.Type != "indicator" {
			continue
		}
		if slices.Contains(obj.Labels, "campaign:fedcba904001") && slices.Contains(obj.Labels, "nats-decoy") {
			sawNATSTok = true
		}
		if slices.Contains(obj.Labels, "campaign:fedcba904002") && slices.Contains(obj.Labels, "nats-decoy") {
			sawNATSMethod = true
		}
		if slices.Contains(obj.Labels, "campaign:fedcba904101") && slices.Contains(obj.Labels, "registry-decoy") {
			sawRegTok = true
		}
		if slices.Contains(obj.Labels, "campaign:fedcba904102") {
			if slices.Contains(obj.Labels, "container-api-decoy") {
				t.Fatalf("registry_manifest campaign falsely received container-api-decoy label: %v", obj.Labels)
			}
			if slices.Contains(obj.Labels, "registry-decoy") {
				sawRegRoute = true
			}
		}
	}
	if !sawNATSTok || !sawNATSMethod || !sawRegTok || !sawRegRoute {
		t.Fatalf("missing STIX labels: natsTok=%v natsMethod=%v regTok=%v regRoute=%v",
			sawNATSTok, sawNATSMethod, sawRegTok, sawRegRoute)
	}
}

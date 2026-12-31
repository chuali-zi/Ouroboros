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

func TestSOCKSProbeNoPlaintextPasswordField(t *testing.T) {
	rt := reflect.TypeOf(SOCKSProbe{})
	for i := 0; i < rt.NumField(); i++ {
		f := rt.Field(i)
		lower := strings.ToLower(f.Name)
		if strings.Contains(lower, "pass") && f.Name != "PasswordLen" {
			t.Fatalf("SOCKSProbe contains forbidden password field %q (type %s); only PasswordLen is permitted", f.Name, f.Type)
		}
	}
}

func TestRecordSOCKSProbeCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	var localVerdictsMu sync.Mutex
	var localVerdicts []Verdict

	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("socks5-pivot-l4-secret-012345678"),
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

	// Step 1: HTTP worker fetches /.env and obtains socks5-proxy HoneyToken.
	var socksEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.71",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		socksEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "socks5-proxy", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("SOCKS5_PROXY=socks5://svc-deploy-bot:" + socksEnvTok + "@egress.helios-ops.internal:1080\n"),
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

	// Step 2: Distinct IP connects to SOCKS5 proxy decoy with socksEnvTok,
	// pivots toward AWS IMDS (169.254.169.254:80), records PasswordLen (never
	// plaintext password), and mints ChannelSOCKS=37 token.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), socksEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for socksEnvTok")
	}
	socksRawTok, socksTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.171", scene.ChannelSOCKS, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelSOCKS failed")
	}
	socksOut, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "203.0.113.171:51080",
		ProtocolVersion: 5,
		AuthMethods:     []uint8{0x00, 0x02},
		SelectedMethod:  0x02,
		AuthAttempted:   true,
		Username:        "svc-deploy-bot",
		PasswordLen:     len(socksEnvTok),
		Command:         0x01,
		CommandName:     "CONNECT",
		AddressType:     0x01,
		TargetHost:      "169.254.169.254",
		TargetPort:      80,
		TargetClass:     "imds",
		TunnelProtocol:  "http",
		TunnelMethod:    "GET",
		TunnelPath:      "/latest/meta-data/iam/security-credentials/",
		TunnelSnippet:   "GET /latest/meta-data/iam/security-credentials/ HTTP/1.1",
		TokenIssued:     socksRawTok,
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		RedeemedChannel: scene.ChannelName(claims.Channel),
		RedeemedWorker:  outHTTP.WorkerID,
		BytesRead:       256,
		BytesWritten:    1120,
		StallMS:         30,
	})
	if err != nil {
		t.Fatalf("RecordSOCKSProbe: %v", err)
	}
	if socksOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("SOCKS5 probe attributed to %s, want %s", socksOut.CampaignID, outHTTP.CampaignID)
	}
	if socksOut.WorkerID != WorkerID("203.0.113.171", "socks5-client/svc-deploy-bot") {
		t.Fatalf("unexpected SOCKS5 WorkerID: got %s, want %s", socksOut.WorkerID, WorkerID("203.0.113.171", "socks5-client/svc-deploy-bot"))
	}
	if socksOut.Action.RouteKind != "socks_decoy" || socksOut.Action.ResourceID != "169.254.169.254:80" {
		t.Fatalf("unexpected SOCKS5 outcome action: %+v", socksOut.Action)
	}

	// Both HTTP IP and SOCKS5 IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+SOCKS5 IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.71"] || !seenL4["203.0.113.171"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP redeems ChannelSOCKS=37 token on HTTP API, advances
	// causal depth (Stage progression), and exercises Tx.MarkSOCKSProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "192.0.2.171",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: socksRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelSOCKS token failed HTTP auth")
		}
		newDepth, _ := tx.AdvanceDepth("socks5_imds_pivot", socksTID)
		if newDepth < 1 {
			t.Errorf("expected depth >= 1 after AdvanceDepth, got %d", newDepth)
		}
		tx.MarkSOCKSProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID || httpRedeem.Depth < 1 {
		t.Fatalf("HTTP redemption of ChannelSOCKS token failed: err=%v out=%+v", err, httpRedeem)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v7.2.0 output.
	snap := store.Snapshot()
	if snap.Total.SOCKSProbes != 2 || snap.Total.Correlations < 2 || snap.Total.Pivots < 1 {
		t.Fatalf("unexpected totals: socks=%d corr=%d pivots=%d",
			snap.Total.SOCKSProbes, snap.Total.Correlations, snap.Total.Pivots)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalSOCKSProbes != 2 {
		t.Fatalf("unexpected MetricsSnapshot.TotalSOCKSProbes=%d, want 2", ms.TotalSOCKSProbes)
	}
	if ms.Total.SOCKSProbes != ms.TotalSOCKSProbes {
		t.Fatalf("MetricsSnapshot.Total.SOCKSProbes=%d != TotalSOCKSProbes=%d", ms.Total.SOCKSProbes, ms.TotalSOCKSProbes)
	}
	if tv := store.VerifyToken(socksRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelSOCKS || tv.Channel != "socks5" {
		t.Fatalf("VerifyToken(socksRawTok) = %+v", tv)
	}

	// Verify SOCKS5 event payload sample contains sanitized metadata and never leaks raw secret token.
	var sawSOCKSEvent bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "socks_decoy" {
			sawSOCKSEvent = true
			if ev.Path != "/socks5/imds" || ev.Method != "SOCKS5" {
				t.Fatalf("unexpected SOCKS5 event: %+v", ev)
			}
			for _, want := range []string{
				"ver=5",
				"methods=0x00,0x02",
				"sel=0x02",
				"user=svc-deploy-bot",
				fmt.Sprintf("pass_len=%d", len(socksEnvTok)),
				"auth=token_valid",
				"redeemed_ch=env",
				"cmd=CONNECT",
				"atyp=0x01",
				"target=169.254.169.254:80",
				"class=imds",
				"tunnel=http",
				"tmethod=GET",
				"tpath=/latest/meta-data/iam/security-credentials/",
			} {
				if !strings.Contains(ev.PayloadSample, want) {
					t.Errorf("SOCKS5 PayloadSample missing %q: %s", want, ev.PayloadSample)
				}
			}
			if strings.Contains(ev.PayloadSample, socksEnvTok) {
				t.Fatalf("SOCKS5 PayloadSample leaked raw credential token: %s", ev.PayloadSample)
			}
		}
	}
	if !sawSOCKSEvent {
		t.Fatal("missing socks_decoy event in snapshot")
	}

	// Verify OnLocalVerdict fired outside locks with L4 verdicts.
	localVerdictsMu.Lock()
	localCount := len(localVerdicts)
	localVerdictsMu.Unlock()
	if localCount == 0 {
		t.Fatal("expected OnLocalVerdict callbacks for L4 campaign promotion")
	}

	bundle := store.ExportSTIX21()
	var foundSOCKSLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "socks5-decoy") {
			foundSOCKSLabel = true
		}
	}
	if !foundSOCKSLabel {
		t.Fatal("STIX export missing socks5-decoy label")
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"socks_decoy"`,
		"attack.t1090",
		"SOCKS5",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawSOCKSWorkerIOC, sawSOCKSTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.171" && slices.Contains(rec.Protocols, "socks5") {
			sawSOCKSWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == socksTID && slices.Contains(rec.Protocols, "socks5") {
			sawSOCKSTokenIOC = true
		}
	}
	if !sawSOCKSWorkerIOC || !sawSOCKSTokenIOC {
		t.Fatalf("IOC export missing socks5 protocol mapping: worker=%v tok=%v items=%+v",
			sawSOCKSWorkerIOC, sawSOCKSTokenIOC, iocs.Items)
	}

	// Direct IOC helper coverage for SOCKS5 variants.
	if got := protocolFromRouteKind("socks_decoy", ""); got != "socks5" {
		t.Fatalf("protocolFromRouteKind(socks_decoy)=%q, want socks5", got)
	}
	if got := protocolFromRouteKind("", "SOCKS5"); got != "socks5" {
		t.Fatalf("protocolFromRouteKind('', SOCKS5)=%q, want socks5", got)
	}
	for _, ua := range []string{"socks5-client/unknown", "socks5-client/svc-deploy-bot", "SOCKS5-Client/imds"} {
		if got := protocolFromUA(ua); got != "socks5" {
			t.Fatalf("protocolFromUA(%q)=%q, want socks5", ua, got)
		}
	}
	if got := protocolFromChannel("socks5"); got != "socks5" {
		t.Fatalf("protocolFromChannel(socks5)=%q, want socks5", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v7.2.0"`, `"socks_decoy"`, `"/socks5/imds"`, `"SOCKS5"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordSOCKSWorkerIsolationPriorityPathsStageAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("socks5-isolation-secret-01234567"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. Verify exact UA clientTag fallback priority: Username > TargetClass > "unknown"
	//    and path priority: /socks5/imds > /socks5/connect > /socks5/bind > /socks5/udp > /socks5.
	pConnect, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "192.0.2.231",
		ProtocolVersion: 5,
		AuthMethods:     []uint8{0x02},
		SelectedMethod:  0x02,
		Username:        "svc-egress-01",
		Command:         0x01,
		AddressType:     0x03,
		TargetHost:      "vault.helios-ops.internal",
		TargetPort:      8200,
		TargetClass:     "internal_domain",
		TunnelProtocol:  "raw",
		BytesRead:       64,
		BytesWritten:    256,
	})
	if err != nil || pConnect.WorkerID != WorkerID("192.0.2.231", "socks5-client/svc-egress-01") {
		t.Fatalf("Username priority failed: out=%+v err=%v", pConnect, err)
	}
	// Single unauthenticated SOCKS5 probe immediately promotes to L2/tarpit stage.
	if v := store.VerdictForIP("192.0.2.231"); !v.Found || v.RecommendedTier != "L2" || v.Action != "tarpit" {
		t.Fatalf("expected L2/tarpit after standalone SOCKS5 probe, got %+v", v)
	}

	// Empty Username falls back to TargetClass; IMDS overrides BIND command.
	pIMDSBind, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "192.0.2.232",
		ProtocolVersion: 5,
		Command:         0x02,
		CommandName:     "BIND",
		AddressType:     0x04,
		TargetHost:      "fd00:ec2::254",
		TargetPort:      80,
		TargetClass:     "imds",
		BytesRead:       48,
	})
	if err != nil || pIMDSBind.WorkerID != WorkerID("192.0.2.232", "socks5-client/imds") {
		t.Fatalf("TargetClass fallback failed: out=%+v err=%v", pIMDSBind, err)
	}
	if pIMDSBind.Action.ResourceID != "[fd00:ec2::254]:80" {
		t.Fatalf("expected bracketed IPv6 target resourceID, got %q", pIMDSBind.Action.ResourceID)
	}

	// BIND path.
	if _, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "192.0.2.233",
		ProtocolVersion: 5,
		Command:         0x02,
		TargetHost:      "10.240.0.20",
		TargetPort:      4444,
		TargetClass:     "internal_rfc1918",
		BytesRead:       32,
	}); err != nil {
		t.Fatalf("BIND probe failed: %v", err)
	}

	// UDP ASSOCIATE path.
	if _, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "192.0.2.234",
		ProtocolVersion: 5,
		Command:         0x03,
		TargetHost:      "10.240.0.53",
		TargetPort:      53,
		TargetClass:     "internal_rfc1918",
		BytesRead:       32,
	}); err != nil {
		t.Fatalf("UDP probe failed: %v", err)
	}

	// Empty Username and TargetClass falls back to "unknown" and base path /socks5; IPv6 host stripped cleanly.
	pUnk, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "[2001:db8::1080]:1080",
		ProtocolVersion: 5,
		AuthMethods:     []uint8{0x00},
		SelectedMethod:  0xFF,
		BytesRead:       12,
	})
	if err != nil || pUnk.WorkerID != WorkerID("2001:db8::1080", "socks5-client/unknown") {
		t.Fatalf("unknown fallback / IPv6 strip failed: out=%+v err=%v", pUnk, err)
	}

	// Forged token + explicit SOCKSIssuedToken deduplication with TokenIssued.
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.235", scene.ChannelSOCKS, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken fallback failed")
	}
	if _, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "192.0.2.235",
		ProtocolVersion: 5,
		Username:        "bad-pivot",
		PasswordLen:     36,
		AuthAttempted:   true,
		ForgedToken:     true,
		Command:         0x01,
		TargetHost:      "127.0.0.1",
		TargetPort:      8080,
		TargetClass:     "loopback",
		TokenIssued:     dupTID,
		IssuedTokens: []SOCKSIssuedToken{
			{TokenID: dupTID, Slot: "socks5:loopback", Channel: scene.ChannelSOCKS, Depth: 0},
		},
		BytesRead: 128,
	}); err != nil {
		t.Fatalf("forged SOCKS5 probe with issued token failed: %v", err)
	}

	// Forged-only SOCKS5 probe records TokenAction == "invalid".
	if _, err := store.RecordSOCKSProbe(SOCKSProbe{
		RemoteIP:        "192.0.2.236",
		ProtocolVersion: 5,
		Username:        "forged-only-01",
		AuthAttempted:   true,
		ForgedToken:     true,
		BytesRead:       32,
	}); err != nil {
		t.Fatalf("forged-only SOCKS5 probe failed: %v", err)
	}

	// 2. 16 concurrent campaigns sharing 127.0.0.1 with distinct Username -> 16 distinct WorkerIDs & 0 cross-talk.
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-socks-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "socks5-proxy", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("seed HTTP %d: %v", i, err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	socksWorkerIDs := make([]string, n)
	errs := make(chan error, n*2)
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !valid {
				errs <- fmt.Errorf("socks5 token %d failed verify", idx)
				return
			}
			out, err := store.RecordSOCKSProbe(SOCKSProbe{
				RemoteIP:        "127.0.0.1",
				ProtocolVersion: 5,
				AuthMethods:     []uint8{0x02},
				SelectedMethod:  0x02,
				AuthAttempted:   true,
				Username:        fmt.Sprintf("sim-socks-u%04d", idx),
				PasswordLen:     len(tokens[idx]),
				Command:         0x01,
				CommandName:     "CONNECT",
				AddressType:     0x01,
				TargetHost:      "169.254.169.254",
				TargetPort:      80,
				TargetClass:     "imds",
				TunnelProtocol:  "http",
				TunnelMethod:    "GET",
				TunnelPath:      "/latest/meta-data/iam/security-credentials/",
				TokenRedeemed:   true,
				TokenFormat:     tokFmt,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       180,
				BytesWritten:    640,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("socks5 worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			socksWorkerIDs[idx] = out.WorkerID
		}(i)

		go func() {
			defer wg.Done()
			_ = store.MetricsSnapshot()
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
	for _, wid := range socksWorkerIDs {
		if seenWIDs[wid] {
			t.Fatalf("duplicate SOCKS5 WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenWIDs[wid] = true
	}

	wantSOCKS := uint64(7 + n)
	snap := store.Snapshot()
	if snap.Total.SOCKSProbes != wantSOCKS {
		t.Fatalf("Total.SOCKSProbes=%d, want %d", snap.Total.SOCKSProbes, wantSOCKS)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalSOCKSProbes != wantSOCKS {
		t.Fatalf("MetricsSnapshot.TotalSOCKSProbes=%d, want %d", ms.TotalSOCKSProbes, wantSOCKS)
	}

	socksPaths := map[string]bool{}
	var sawIssuedOnDup, sawForged bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "socks_decoy" {
			socksPaths[ev.Path] = true
			if ev.IP == "192.0.2.235" && ev.TokenAction == "issued" && ev.HoneyTokenID == dupTID {
				sawIssuedOnDup = true
			}
			if ev.IP == "192.0.2.236" && ev.Path == "/socks5" && ev.TokenAction == "invalid" {
				sawForged = true
			}
		}
	}
	for _, want := range []string{"/socks5", "/socks5/imds", "/socks5/connect", "/socks5/bind", "/socks5/udp"} {
		if !socksPaths[want] {
			t.Errorf("missing expected SOCKS5 path %q (seen=%v)", want, socksPaths)
		}
	}
	if !sawIssuedOnDup {
		t.Fatal("missing deduplicated issued token event for 192.0.2.235")
	}
	if !sawForged {
		t.Fatal("missing forged-only SOCKS5 event with TokenAction=invalid")
	}
}

func TestSTIXSOCKSLabelFromTokenChannelOnly(t *testing.T) {
	now := time.Date(2026, 12, 31, 18, 30, 0, 0, time.UTC)
	snap := Snapshot{
		Started: now,
		At:      now,
		Profile: "helios-v1",
		Domain:  "helios-ops.internal",
		Active: []CampaignSummary{
			{
				ID:          "fedcba654321",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.91", UserAgent: "socks5-client/imds", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-fedcba65-0001", Channel: "socks5", Depth: 1, IssuedAt: now},
				},
			},
		},
	}
	bundle := ExportSTIX21FromSnapshot(snap)
	var sawSOCKS bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			sawSOCKS = slices.Contains(obj.Labels, "socks5-decoy")
		}
	}
	if !sawSOCKS {
		t.Fatal("expected token-channel-only STIX label socks5-decoy")
	}
}

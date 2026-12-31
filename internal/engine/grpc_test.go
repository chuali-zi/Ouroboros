package engine

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestRecordGRPCProbeCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 13, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("grpc-l4-test-secret-0123456789ab"),
		DeterministicIDs: true,
		LogWriter:        &logBuf,
		LogTarget:        "buf",
		LogFormat:        LogFormatOCSF,
	})
	if err != nil {
		t.Fatal(err)
	}

	verdictCh, unsub, ok := store.SubscribeVerdicts()
	if !ok {
		t.Fatal("SubscribeVerdicts failed")
	}
	defer unsub()

	// Step 1: HTTP worker fetches /.env and obtains grpc-endpoint HoneyToken.
	var grpcEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.51",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		grpcEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "grpc-endpoint", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("GRPC_ENDPOINT=grpc.helios-ops.internal:50051\nGRPC_AUTH_TOKEN=" + grpcEnvTok + "\n"),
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

	// Step 2: Distinct IP connects to gRPC h2c decoy with grpcEnvTok, queries
	// health + reflection, invokes VaultService/GetSecret, and mints ChannelGRPC=34.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), grpcEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for grpcEnvTok")
	}
	grpcRawTok, grpcTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.151", scene.ChannelGRPC, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelGRPC failed")
	}
	clientTag := "worker-grpc-01"
	grpcOut, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:          "203.0.113.151:50051",
		Authority:         "grpc.helios-ops.internal:50051",
		UserAgent:         "grpc-go/1.64.0",
		ClientTag:         clientTag,
		Methods:           []string{"/grpc.health.v1.Health/Check", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", "/helios_ops.secrets.v1.VaultService/GetSecret"},
		Services:          []string{"grpc.health.v1.Health", "helios_ops.secrets.v1.VaultService"},
		ReflectionQueried: true,
		HealthChecked:     true,
		CompressedFrame:   true,
		FramesSeen:        11,
		StreamsSeen:       3,
		TokenIssued:       grpcRawTok,
		TokenRedeemed:     true,
		TokenFormat:       tokFmt,
		TokenEpochLag:     lag,
		RedeemedClaims:    claims,
		RedeemedChannel:   scene.ChannelName(claims.Channel),
		RedeemedWorker:    outHTTP.WorkerID,
		BytesRead:         512,
		BytesWritten:      1280,
		StallMS:           20,
	})
	if err != nil {
		t.Fatalf("RecordGRPCProbe: %v", err)
	}
	if grpcOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("gRPC probe attributed to %s, want %s", grpcOut.CampaignID, outHTTP.CampaignID)
	}
	if grpcOut.WorkerID != WorkerID("203.0.113.151", "grpc-client/"+clientTag) {
		t.Fatalf("unexpected gRPC WorkerID: got %s, want %s", grpcOut.WorkerID, WorkerID("203.0.113.151", "grpc-client/"+clientTag))
	}
	if grpcOut.Action.RouteKind != "grpc_decoy" || grpcOut.Action.ResourceID != "/helios_ops.secrets.v1.VaultService/GetSecret" {
		t.Fatalf("unexpected gRPC outcome action: %+v", grpcOut.Action)
	}

	// Both HTTP IP and gRPC IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+gRPC IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.51"] || !seenL4["203.0.113.151"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP redeems ChannelGRPC=34 token over HTTP API and exercises Tx.MarkGRPCProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "192.0.2.171",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: grpcRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelGRPC token failed HTTP auth")
		}
		tx.MarkGRPCProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of ChannelGRPC token failed: err=%v cid=%s", err, httpRedeem.CampaignID)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v7.2.0 output.
	snap := store.Snapshot()
	if snap.Total.GRPCProbes != 2 || snap.Total.Correlations < 2 {
		t.Fatalf("unexpected totals: grpc=%d corr=%d", snap.Total.GRPCProbes, snap.Total.Correlations)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalGRPCProbes != 2 {
		t.Fatalf("unexpected MetricsSnapshot.TotalGRPCProbes=%d, want 2", ms.TotalGRPCProbes)
	}
	if ms.Total.GRPCProbes != ms.TotalGRPCProbes {
		t.Fatalf("MetricsSnapshot.Total.GRPCProbes=%d != TotalGRPCProbes=%d", ms.Total.GRPCProbes, ms.TotalGRPCProbes)
	}
	if tv := store.VerifyToken(grpcRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelGRPC || tv.Channel != "grpc" {
		t.Fatalf("VerifyToken(grpcRawTok) = %+v", tv)
	}

	var sawCompressed bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "grpc_decoy" {
			if ev.Path != "/grpc/rpc" || ev.Method != "GRPC" {
				t.Fatalf("unexpected gRPC event: %+v", ev)
			}
			if strings.Contains(ev.PayloadSample, "compressed=true") &&
				strings.Contains(ev.PayloadSample, "reflection=true") &&
				strings.Contains(ev.PayloadSample, "health=true") {
				sawCompressed = true
			}
		}
	}
	if !sawCompressed {
		t.Fatal("gRPC event PayloadSample missing compressed/reflection/health markers")
	}

	bundle := store.ExportSTIX21()
	var foundGRPCLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "grpc-decoy") {
			foundGRPCLabel = true
		}
	}
	if !foundGRPCLabel {
		t.Fatal("STIX export missing grpc-decoy label")
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"grpc_decoy"`,
		"attack.t1213",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawGRPCWorkerIOC, sawGRPCTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.151" && slices.Contains(rec.Protocols, "grpc") {
			sawGRPCWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == grpcTID && slices.Contains(rec.Protocols, "grpc") {
			sawGRPCTokenIOC = true
		}
	}
	if !sawGRPCWorkerIOC || !sawGRPCTokenIOC {
		t.Fatalf("IOC export missing grpc protocol mapping: worker=%v tok=%v items=%+v",
			sawGRPCWorkerIOC, sawGRPCTokenIOC, iocs.Items)
	}

	// Direct IOC helper coverage for gRPC variants.
	if got := protocolFromRouteKind("grpc_decoy", ""); got != "grpc" {
		t.Fatalf("protocolFromRouteKind(grpc_decoy)=%q, want grpc", got)
	}
	if got := protocolFromRouteKind("", "GRPC"); got != "grpc" {
		t.Fatalf("protocolFromRouteKind('', GRPC)=%q, want grpc", got)
	}
	for _, ua := range []string{"grpc-client/unknown", "grpc-client/worker-01", "grpc-go/1.64.0", "grpc-python/1.64.0", "grpcurl/1.9.1"} {
		if got := protocolFromUA(ua); got != "grpc" {
			t.Fatalf("protocolFromUA(%q)=%q, want grpc", ua, got)
		}
	}
	if got := protocolFromChannel("grpc"); got != "grpc" {
		t.Fatalf("protocolFromChannel(grpc)=%q, want grpc", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v7.2.0"`, `"grpc_decoy"`, `"/grpc/rpc"`, `"GRPC"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordGRPCWorkerIsolationPriorityPathsAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("grpc-isolation-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Verify exact UA clientTag fallback priority: ClientTag > UserAgent > Authority > "unknown".
	pTag, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:   "192.0.2.211",
		ClientTag:  "tag-priority",
		UserAgent:  "grpcurl/1.9.1",
		Authority:  "grpc.helios-ops.internal:50051",
		FramesSeen: 2,
	})
	if err != nil || pTag.WorkerID != WorkerID("192.0.2.211", "grpc-client/tag-priority") {
		t.Fatalf("ClientTag priority failed: out=%+v err=%v", pTag, err)
	}

	pUA, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:      "192.0.2.212",
		UserAgent:     "grpcurl/1.9.1",
		Authority:     "grpc.helios-ops.internal:50051",
		HealthChecked: true,
		Methods:       []string{"/grpc.health.v1.Health/Check"},
		Services:      []string{"grpc.health.v1.Health"},
		FramesSeen:    4,
		StreamsSeen:   1,
	})
	if err != nil || pUA.WorkerID != WorkerID("192.0.2.212", "grpc-client/grpcurl/1.9.1") {
		t.Fatalf("UserAgent priority failed: out=%+v err=%v", pUA, err)
	}

	pAuth, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:          "192.0.2.213",
		Authority:         "grpc.helios-ops.internal:50051",
		ReflectionQueried: true,
		HealthChecked:     true,
		Methods:           []string{"/grpc.health.v1.Health/Check", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
		Services:          []string{"grpc.health.v1.Health", "grpc.reflection.v1.ServerReflection"},
		FramesSeen:        6,
		StreamsSeen:       2,
	})
	if err != nil || pAuth.WorkerID != WorkerID("192.0.2.213", "grpc-client/grpc.helios-ops.internal:50051") {
		t.Fatalf("Authority priority failed: out=%+v err=%v", pAuth, err)
	}

	pUnk, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:   "[2001:db8::99]:50051",
		FramesSeen: 1,
		BytesRead:  24,
	})
	if err != nil || pUnk.WorkerID != WorkerID("2001:db8::99", "grpc-client/unknown") {
		t.Fatalf("unknown fallback / IPv6 strip failed: out=%+v err=%v", pUnk, err)
	}

	// Forged token + explicit IssuedTokens deduplication with TokenIssued.
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.214", scene.ChannelGRPC, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken fallback failed")
	}
	if _, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:    "192.0.2.214",
		Authority:   "grpc.helios-ops.internal:50051",
		ForgedToken: true,
		Methods:     []string{"/helios_ops.auth.v1.TokenService/IssueSession"},
		Services:    []string{"helios_ops.auth.v1.TokenService"},
		TokenIssued: dupTID,
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: dupTID, Slot: "grpc:/helios_ops.auth.v1.TokenService/IssueSession", Channel: scene.ChannelGRPC, Depth: 0},
		},
		FramesSeen:  5,
		StreamsSeen: 1,
		BytesRead:   128,
	}); err != nil {
		t.Fatalf("forged gRPC probe with issued token failed: %v", err)
	}

	// Forged-only gRPC probe records TokenAction == "invalid".
	if _, err := store.RecordGRPCProbe(GRPCProbe{
		RemoteIP:    "192.0.2.215",
		Authority:   "grpc.helios-ops.internal:50051",
		ForgedToken: true,
		FramesSeen:  2,
	}); err != nil {
		t.Fatalf("forged-only gRPC probe failed: %v", err)
	}

	// 16 concurrent campaigns sharing 127.0.0.1 with distinct ClientTag -> 16 distinct WorkerIDs & 0 cross-talk.
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-grpc-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "grpc-endpoint", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("seed HTTP %d: %v", i, err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	grpcWorkerIDs := make([]string, n)
	errs := make(chan error, n*3)
	for i := 0; i < n; i++ {
		wg.Add(3)
		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !valid {
				errs <- fmt.Errorf("grpc token %d failed verify", idx)
				return
			}
			out, err := store.RecordGRPCProbe(GRPCProbe{
				RemoteIP:        "127.0.0.1",
				Authority:       "grpc.helios-ops.internal:50051",
				UserAgent:       "ouroboros-sim/grpc",
				ClientTag:       fmt.Sprintf("sim-grpc-c%04d", idx),
				Methods:         []string{"/helios_ops.billing.v1.LedgerService/ListAccounts"},
				Services:        []string{"helios_ops.billing.v1.LedgerService"},
				FramesSeen:      6,
				StreamsSeen:     1,
				TokenRedeemed:   true,
				TokenFormat:     tokFmt,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       180,
				BytesWritten:    320,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("grpc worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			grpcWorkerIDs[idx] = out.WorkerID
		}(i)

		go func(idx int) {
			defer wg.Done()
			_, err := store.Execute(RequestMeta{
				IP:             "127.0.0.1",
				UserAgent:      fmt.Sprintf("sim-grpc-mark-%02d", idx),
				Method:         "POST",
				Path:           "/api/v1/auth/verify",
				PresentedToken: tokens[idx],
			}, func(tx *Tx) ActionResult {
				tx.MarkGRPCProbe()
				return ActionResult{Status: 200, RouteKind: "auth_verify", Body: []byte(`{"ok":true}`)}
			})
			if err != nil {
				errs <- err
			}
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
	for _, wid := range grpcWorkerIDs {
		if seenWIDs[wid] {
			t.Fatalf("duplicate gRPC WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenWIDs[wid] = true
	}

	wantGRPC := uint64(6 + 2*n)
	snap := store.Snapshot()
	if snap.Total.GRPCProbes != wantGRPC {
		t.Fatalf("totals mismatch: grpc=%d (want %d)", snap.Total.GRPCProbes, wantGRPC)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalGRPCProbes != wantGRPC {
		t.Fatalf("MetricsSnapshot mismatch: grpc=%d (want %d)", ms.TotalGRPCProbes, wantGRPC)
	}

	grpcPaths := map[string]bool{}
	var sawIssuedOnDup, sawForged bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "grpc_decoy" {
			grpcPaths[ev.Path] = true
			if ev.IP == "192.0.2.214" && ev.TokenAction == "issued" && ev.HoneyTokenID == dupTID {
				sawIssuedOnDup = true
			}
			if ev.IP == "192.0.2.215" && ev.Path == "/grpc" && ev.TokenAction == "invalid" {
				sawForged = true
			}
		}
	}
	for _, want := range []string{"/grpc", "/grpc/health", "/grpc/reflection", "/grpc/rpc"} {
		if !grpcPaths[want] {
			t.Errorf("missing expected gRPC path %q (seen=%v)", want, grpcPaths)
		}
	}
	if !sawIssuedOnDup {
		t.Fatal("missing deduplicated issued token event for 192.0.2.214")
	}
	if !sawForged {
		t.Fatal("missing forged-only gRPC event with TokenAction=invalid")
	}
}

func TestSTIXGRPCLabelFromTokenChannelOnly(t *testing.T) {
	now := time.Date(2026, 12, 31, 13, 30, 0, 0, time.UTC)
	snap := Snapshot{
		Started: now,
		At:      now,
		Profile: "helios-v1",
		Domain:  "helios-ops.internal",
		Active: []CampaignSummary{
			{
				ID:          "abcdef123456",
				Start:       now,
				Last:        now,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.89", UserAgent: "grpc-client/probe", FirstSeen: now, LastSeen: now, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-abcdef12-0001", Channel: "grpc", Depth: 1, IssuedAt: now},
				},
			},
		},
	}
	bundle := ExportSTIX21FromSnapshot(snap)
	var sawGRPC bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			sawGRPC = slices.Contains(obj.Labels, "grpc-decoy")
		}
	}
	if !sawGRPC {
		t.Fatal("expected token-channel-only STIX label grpc-decoy")
	}
}

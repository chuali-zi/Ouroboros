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

func TestRecordAMQPAndSearchProbesCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("amqp-search-l4-secret-0123456789"),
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

	// Step 1: HTTP worker fetches /.env and obtains amqp-url HoneyToken.
	var amqpEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.41",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		amqpEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "amqp-url", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("AMQP_URL=amqp://svc-mq:" + amqpEnvTok + "@mq.helios-ops.internal:5672/helios-ops\n"),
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

	// Step 2: Distinct IP connects to AMQP 0-9-1 decoy with amqpEnvTok, publishes
	// a message, accesses a queue, and mints a ChannelAMQP=31 HoneyToken.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), amqpEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for amqpEnvTok")
	}
	amqpRawTok, amqpTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.131", scene.ChannelAMQP, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelAMQP failed")
	}
	connName := "worker-amqp-01"
	amqpOut, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:        "203.0.113.131:54321",
		ClientProduct:   "pika/1.3.2",
		ClientPlatform:  "Python 3.12",
		ConnectionName:  connName,
		Mechanism:       "PLAIN",
		Username:        "svc-mq",
		VHost:           "/helios-ops",
		AuthAttempted:   true,
		Operations:      []string{"connection.start-ok", "channel.open", "queue.declare", "basic.get", "basic.publish"},
		QueuesAccessed:  []string{"helios-ops.settlement.jobs", "helios-ops.audit.events"},
		FramesSeen:      9,
		WriteAttempted:  true,
		TokenIssued:     amqpRawTok,
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		RedeemedChannel: scene.ChannelName(claims.Channel),
		RedeemedWorker:  outHTTP.WorkerID,
		BytesRead:       412,
		BytesWritten:    1024,
		StallMS:         15,
	})
	if err != nil {
		t.Fatalf("RecordAMQPProbe: %v", err)
	}
	if amqpOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("AMQP probe attributed to %s, want %s", amqpOut.CampaignID, outHTTP.CampaignID)
	}
	if amqpOut.WorkerID != WorkerID("203.0.113.131", "amqp-client/"+connName) {
		t.Fatalf("unexpected AMQP WorkerID: got %s, want %s", amqpOut.WorkerID, WorkerID("203.0.113.131", "amqp-client/"+connName))
	}
	if amqpOut.Action.RouteKind != "amqp_decoy" || amqpOut.Action.ResourceID != "helios-ops.settlement.jobs" {
		t.Fatalf("unexpected AMQP outcome action: %+v", amqpOut.Action)
	}

	// Both HTTP IP and AMQP IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+AMQP IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.41"] || !seenL4["203.0.113.131"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP redeems ChannelAMQP=31 token on synthetic Search cluster decoy
	// (/audit-2026/_search), marks search probe, and receives ChannelSearch=32 HoneyToken.
	now = now.Add(3 * time.Second)
	var searchRawTok, searchTID string
	searchOut, err := store.Execute(RequestMeta{
		IP:             "192.0.2.160",
		UserAgent:      "elasticsearch-py/8.15.0",
		Method:         "POST",
		Path:           "/audit-2026/_search",
		PresentedToken: amqpRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelAMQP token failed HTTP/Search auth")
		}
		tx.MarkSearchProbe()
		tx.MarkReconLure("/audit-2026/_search")
		searchRawTok, searchTID, _ = tx.MintLureToken(scene.ChannelSearch, "search-hits", 1)
		return ActionResult{
			Status:    200,
			RouteKind: "search_query",
			Body:      []byte(`{"hits":{"total":{"value":1},"hits":[{"_id":"1"}]}}`),
		}
	})
	if err != nil || searchOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Search decoy redemption of ChannelAMQP token failed: err=%v cid=%s", err, searchOut.CampaignID)
	}

	// Step 4: Fourth IP redeems ChannelSearch=32 token on HTTP API and exercises Tx.MarkAMQPProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "198.51.100.161",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: searchRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelSearch token failed HTTP auth")
		}
		tx.MarkAMQPProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of ChannelSearch token failed: err=%v cid=%s", err, httpRedeem.CampaignID)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v7.1.0 output.
	snap := store.Snapshot()
	if snap.Total.AMQPProbes != 2 || snap.Total.SearchProbes != 1 || snap.Total.Correlations < 3 {
		t.Fatalf("unexpected totals: amqp=%d search=%d corr=%d", snap.Total.AMQPProbes, snap.Total.SearchProbes, snap.Total.Correlations)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalAMQPProbes != 2 || ms.TotalSearchProbes != 1 {
		t.Fatalf("unexpected MetricsSnapshot: amqp=%d search=%d", ms.TotalAMQPProbes, ms.TotalSearchProbes)
	}
	if ms.Total.AMQPProbes != ms.TotalAMQPProbes || ms.Total.SearchProbes != ms.TotalSearchProbes {
		t.Fatalf("MetricsSnapshot.Total mismatch: total=%+v flat=(%d,%d)", ms.Total, ms.TotalAMQPProbes, ms.TotalSearchProbes)
	}
	if tv := store.VerifyToken(amqpRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelAMQP || tv.Channel != "amqp" {
		t.Fatalf("VerifyToken(amqpRawTok) = %+v", tv)
	}
	if tv := store.VerifyToken(searchRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelSearch || tv.Channel != "search" {
		t.Fatalf("VerifyToken(searchRawTok) = %+v", tv)
	}

	bundle := store.ExportSTIX21()
	var foundAMQPLabel, foundSearchLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			if slices.Contains(obj.Labels, "amqp-decoy") {
				foundAMQPLabel = true
			}
			if slices.Contains(obj.Labels, "search-decoy") {
				foundSearchLabel = true
			}
		}
	}
	if !foundAMQPLabel || !foundSearchLabel {
		t.Fatalf("STIX export missing labels: amqp=%v search=%v", foundAMQPLabel, foundSearchLabel)
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"/_cluster/health"`,
		`"/_cat/indices"`,
		`"/_cat/nodes"`,
		`"/_mapping"`,
		`"/_search"`,
		`"/audit-2026/_search"`,
		`"amqp_decoy"`,
		"selection_search_decoy:",
		`"search_"`,
		"attack.collection",
		"attack.t1213",
		"attack.t1530",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawAMQPWorkerIOC, sawAMQPTokenIOC, sawSearchWorkerIOC, sawSearchTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.131" && slices.Contains(rec.Protocols, "amqp") {
			sawAMQPWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == amqpTID && slices.Contains(rec.Protocols, "amqp") {
			sawAMQPTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "192.0.2.160" && slices.Contains(rec.Protocols, "search") {
			sawSearchWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == searchTID && slices.Contains(rec.Protocols, "search") {
			sawSearchTokenIOC = true
		}
	}
	if !sawAMQPWorkerIOC || !sawAMQPTokenIOC || !sawSearchWorkerIOC || !sawSearchTokenIOC {
		t.Fatalf("IOC export missing amqp/search protocol mapping: amqpWorker=%v amqpTok=%v searchWorker=%v searchTok=%v items=%+v",
			sawAMQPWorkerIOC, sawAMQPTokenIOC, sawSearchWorkerIOC, sawSearchTokenIOC, iocs.Items)
	}

	// Direct IOC helper coverage for AMQP and Search variants.
	if got := protocolFromRouteKind("amqp_decoy", ""); got != "amqp" {
		t.Fatalf("protocolFromRouteKind(amqp_decoy)=%q, want amqp", got)
	}
	if got := protocolFromRouteKind("", "AMQP"); got != "amqp" {
		t.Fatalf("protocolFromRouteKind('', AMQP)=%q, want amqp", got)
	}
	for _, rk := range []string{"search_cluster_health", "search_cat_indices", "search_cat_nodes", "search_mapping", "search_query"} {
		if got := protocolFromRouteKind(rk, "GET"); got != "search" {
			t.Fatalf("protocolFromRouteKind(%q)=%q, want search", rk, got)
		}
	}
	if got := protocolFromUA("amqp-client/unknown"); got != "amqp" {
		t.Fatalf("protocolFromUA(amqp-client/unknown)=%q, want amqp", got)
	}
	for _, ua := range []string{"search-client/1.0", "elasticsearch-py/8.15.0", "opensearch-py/2.7.0", "elastic-transport/8.0"} {
		if got := protocolFromUA(ua); got != "search" {
			t.Fatalf("protocolFromUA(%q)=%q, want search", ua, got)
		}
	}
	if got := protocolFromChannel("amqp"); got != "amqp" {
		t.Fatalf("protocolFromChannel(amqp)=%q, want amqp", got)
	}
	if got := protocolFromChannel("search"); got != "search" {
		t.Fatalf("protocolFromChannel(search)=%q, want search", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v7.1.0"`, `"amqp_decoy"`, `"/amqp/publish"`, `"AMQP"`, `"search_query"`, `"/audit-2026/_search"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordAMQPWorkerIsolationPriorityPathsAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("amqp-isolation-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Verify exact UA clientTag fallback priority: ConnectionName > ClientProduct > Username > "unknown".
	pConn, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:       "192.0.2.201",
		ConnectionName: "conn-priority",
		ClientProduct:  "pika",
		Username:       "guest",
		FramesSeen:     2,
	})
	if err != nil || pConn.WorkerID != WorkerID("192.0.2.201", "amqp-client/conn-priority") {
		t.Fatalf("ConnectionName priority failed: out=%+v err=%v", pConn, err)
	}

	pProd, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:      "192.0.2.202",
		ClientProduct: "amqplib/0.10",
		Username:      "guest",
		Mechanism:     "AMQPLAIN",
		AuthAttempted: true,
		FramesSeen:    3,
	})
	if err != nil || pProd.WorkerID != WorkerID("192.0.2.202", "amqp-client/amqplib/0.10") {
		t.Fatalf("ClientProduct priority failed: out=%+v err=%v", pProd, err)
	}

	pUser, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:   "192.0.2.203",
		Username:   "svc-broker",
		Operations: []string{"basic.consume"},
		FramesSeen: 4,
	})
	if err != nil || pUser.WorkerID != WorkerID("192.0.2.203", "amqp-client/svc-broker") {
		t.Fatalf("Username priority failed: out=%+v err=%v", pUser, err)
	}

	pUnk, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:   "[2001:db8::99]:5672",
		FramesSeen: 1,
		BytesRead:  8,
	})
	if err != nil || pUnk.WorkerID != WorkerID("2001:db8::99", "amqp-client/unknown") {
		t.Fatalf("unknown fallback / IPv6 strip failed: out=%+v err=%v", pUnk, err)
	}

	// Forged token + explicit IssuedTokens deduplication with TokenIssued.
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.204", scene.ChannelAMQP, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken fallback failed")
	}
	if _, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:       "192.0.2.204",
		Username:       "bad-actor",
		Mechanism:      "PLAIN",
		AuthAttempted:  true,
		ForgedToken:    true,
		VHost:          "/",
		QueuesAccessed: []string{"helios-ops.credential.sync"},
		TokenIssued:    dupTID,
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: dupTID, Slot: "amqp:helios-ops.credential.sync", Channel: scene.ChannelAMQP, Depth: 0},
		},
		FramesSeen: 5,
		BytesRead:  128,
	}); err != nil {
		t.Fatalf("forged AMQP probe failed: %v", err)
	}

	// 16 concurrent campaigns sharing 127.0.0.1 with distinct ConnectionName -> 16 distinct WorkerIDs & 0 cross-talk.
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-amqp-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "amqp-url", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("seed HTTP %d: %v", i, err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	amqpWorkerIDs := make([]string, n)
	errs := make(chan error, n*3)
	for i := 0; i < n; i++ {
		wg.Add(3)
		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !valid {
				errs <- fmt.Errorf("amqp token %d failed verify", idx)
				return
			}
			out, err := store.RecordAMQPProbe(AMQPProbe{
				RemoteIP:        "127.0.0.1",
				ConnectionName:  fmt.Sprintf("sim-amqp-c%04d", idx),
				ClientProduct:   "ouroboros-sim",
				Mechanism:       "PLAIN",
				Username:        "svc-mq",
				VHost:           "/helios-ops",
				AuthAttempted:   true,
				QueuesAccessed:  []string{"helios-ops.settlement.jobs"},
				FramesSeen:      6,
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
				errs <- fmt.Errorf("amqp worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			amqpWorkerIDs[idx] = out.WorkerID
		}(i)

		go func(idx int) {
			defer wg.Done()
			_, err := store.Execute(RequestMeta{
				IP:             "127.0.0.1",
				UserAgent:      fmt.Sprintf("sim-search-%02d", idx),
				Method:         "GET",
				Path:           "/_cluster/health",
				PresentedToken: tokens[idx],
			}, func(tx *Tx) ActionResult {
				tx.MarkSearchProbe()
				return ActionResult{Status: 200, RouteKind: "search_cluster_health", Body: []byte(`{"status":"green"}`)}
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
	for _, wid := range amqpWorkerIDs {
		if seenWIDs[wid] {
			t.Fatalf("duplicate AMQP WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenWIDs[wid] = true
	}

	snap := store.Snapshot()
	if snap.Total.AMQPProbes != n+5 || snap.Total.SearchProbes != n {
		t.Fatalf("totals mismatch: amqp=%d (want %d), search=%d (want %d)", snap.Total.AMQPProbes, n+5, snap.Total.SearchProbes, n)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalAMQPProbes != n+5 || ms.TotalSearchProbes != n {
		t.Fatalf("MetricsSnapshot mismatch: amqp=%d (want %d), search=%d (want %d)", ms.TotalAMQPProbes, n+5, ms.TotalSearchProbes, n)
	}

	amqpPaths := map[string]bool{}
	var sawIssuedOnDup, sawForged bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "amqp_decoy" {
			amqpPaths[ev.Path] = true
			if ev.IP == "192.0.2.204" && ev.TokenAction == "issued" && ev.HoneyTokenID == dupTID {
				sawIssuedOnDup = true
			}
		}
	}
	if !sawIssuedOnDup {
		t.Fatal("missing deduplicated issued token event for 192.0.2.204")
	}
	// Verify forged-only AMQP event records TokenAction == "invalid".
	if _, err := store.RecordAMQPProbe(AMQPProbe{
		RemoteIP:      "192.0.2.205",
		Username:      "forged-only",
		Mechanism:     "PLAIN",
		AuthAttempted: true,
		ForgedToken:   true,
		FramesSeen:    2,
	}); err != nil {
		t.Fatalf("forged-only AMQP probe failed: %v", err)
	}
	snap2 := store.Snapshot()
	for _, ev := range snap2.Events {
		if ev.RouteKind == "amqp_decoy" {
			amqpPaths[ev.Path] = true
			if ev.IP == "192.0.2.205" && ev.Path == "/amqp/auth" && ev.TokenAction == "invalid" {
				sawForged = true
			}
		}
	}
	for _, want := range []string{"/amqp", "/amqp/auth", "/amqp/get", "/amqp/consume"} {
		if !amqpPaths[want] {
			t.Errorf("missing expected AMQP path %q (seen=%v)", want, amqpPaths)
		}
	}
	if !sawForged {
		t.Fatal("missing forged-only AMQP event with TokenAction=invalid")
	}
}

func TestSTIXAMQPAndSearchLabelsFromTokenChannelOnly(t *testing.T) {
	now := time.Date(2026, 12, 31, 9, 30, 0, 0, time.UTC)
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
				Steps:       2,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w1", IP: "198.51.100.88", UserAgent: "amqp-client/probe", FirstSeen: now, LastSeen: now, Requests: 2},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-abcdef12-0001", Channel: "amqp", Depth: 1, IssuedAt: now},
					{TokenID: "ht-abcdef12-0002", Channel: "search", Depth: 1, IssuedAt: now},
				},
			},
		},
	}
	bundle := ExportSTIX21FromSnapshot(snap)
	var sawAMQP, sawSearch bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			sawAMQP = slices.Contains(obj.Labels, "amqp-decoy")
			sawSearch = slices.Contains(obj.Labels, "search-decoy")
		}
	}
	if !sawAMQP || !sawSearch {
		t.Fatalf("expected token-channel-only STIX labels amqp-decoy & search-decoy: amqp=%v search=%v", sawAMQP, sawSearch)
	}
}

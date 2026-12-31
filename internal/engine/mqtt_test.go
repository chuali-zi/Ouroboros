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

func TestRecordMQTTAndAgentTrapProbesCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	var localVerdictsMu sync.Mutex
	var localVerdicts []Verdict

	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("mqtt-agent-trap-l4-secret-012345"),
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

	// Step 1: HTTP worker fetches /.env and obtains mqtt-url HoneyToken.
	var mqttEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.61",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		mqttEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "mqtt-url", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("MQTT_URL=mqtt://svc-iot:" + mqttEnvTok + "@mqtt.helios-ops.internal:1883\n"),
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

	// Step 2: Distinct IP connects to MQTT 3.1.1 decoy with mqttEnvTok, subscribes
	// to telemetry wildcard, publishes to PLC config topic, records PasswordLen
	// (never plaintext password), and mints ChannelMQTT=35 token.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), mqttEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for mqttEnvTok")
	}
	mqttRawTok, mqttTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.161", scene.ChannelMQTT, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelMQTT failed")
	}
	clientID := "helios-ops-telemetry-gw-01"
	mqttOut, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:          "203.0.113.161:1883",
		ProtocolName:      "MQTT",
		ProtocolLevel:     4,
		ClientID:          clientID,
		Username:          "svc-iot",
		PasswordLen:       len(mqttEnvTok),
		CleanSession:      true,
		KeepAlive:         60,
		WillTopic:         "iot/helios-ops/lwt/gw-01",
		AuthAttempted:     true,
		Subscriptions:     []string{"iot/helios-ops/telemetry/#", "$SYS/broker/version"},
		PublishedTopics:   []string{"ot/helios-ops/plc/substation-01/config"},
		PublishedSnippets: []string{`{"valve_override":true}`},
		Operations:        []string{"CONNECT", "SUBSCRIBE", "PUBLISH", "DISCONNECT"},
		PacketsSeen:       4,
		RetainedPushed:    3,
		WriteAttempted:    true,
		CleanDisconnect:   true,
		TokenIssued:       mqttRawTok,
		TokenRedeemed:     true,
		TokenFormat:       tokFmt,
		TokenEpochLag:     lag,
		RedeemedClaims:    claims,
		RedeemedChannel:   scene.ChannelName(claims.Channel),
		RedeemedWorker:    outHTTP.WorkerID,
		BytesRead:         384,
		BytesWritten:      1420,
		StallMS:           25,
	})
	if err != nil {
		t.Fatalf("RecordMQTTProbe: %v", err)
	}
	if mqttOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("MQTT probe attributed to %s, want %s", mqttOut.CampaignID, outHTTP.CampaignID)
	}
	if mqttOut.WorkerID != WorkerID("203.0.113.161", "mqtt-client/"+clientID) {
		t.Fatalf("unexpected MQTT WorkerID: got %s, want %s", mqttOut.WorkerID, WorkerID("203.0.113.161", "mqtt-client/"+clientID))
	}
	if mqttOut.Action.RouteKind != "mqtt_decoy" || mqttOut.Action.ResourceID != "ot/helios-ops/plc/substation-01/config" {
		t.Fatalf("unexpected MQTT outcome action: %+v", mqttOut.Action)
	}

	// Both HTTP IP and MQTT IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+MQTT IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.61"] || !seenL4["203.0.113.161"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP hits AI Agent Trap (/.well-known/agent.json) redeeming
	// ChannelMQTT=35 token, invokes Tx.MarkAgentTrapProbe(), and mints ChannelAgentTrap=36.
	now = now.Add(2 * time.Second)
	var agentRawTok, agentTID string
	agentOut, err := store.Execute(RequestMeta{
		IP:             "192.0.2.180",
		UserAgent:      "autonomous-agent/2.1",
		Method:         "GET",
		Path:           "/.well-known/agent.json",
		PresentedToken: mqttRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelMQTT token failed HTTP/AgentTrap auth")
		}
		tx.MarkAgentTrapProbe()
		tx.MarkReconLure("/.well-known/agent.json")
		agentRawTok, agentTID, _ = tx.MintLureToken(scene.ChannelAgentTrap, "a2a-agent-card", 1)
		return ActionResult{
			Status:    200,
			RouteKind: "agent_trap_card",
			Body:      []byte(`{"name":"Helios Mesh Agent","url":"https://helios-ops.internal"}`),
		}
	})
	if err != nil || agentOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Agent Trap redemption of ChannelMQTT token failed: err=%v cid=%s", err, agentOut.CampaignID)
	}

	// Step 4: Fourth IP redeems ChannelAgentTrap=36 token on HTTP API, advances
	// causal depth (Stage progression), and exercises Tx.MarkMQTTProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "198.51.100.181",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: agentRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelAgentTrap token failed HTTP auth")
		}
		newDepth, _ := tx.AdvanceDepth("agent_trap_pivot", agentTID)
		if newDepth < 1 {
			t.Errorf("expected depth >= 1 after AdvanceDepth, got %d", newDepth)
		}
		tx.MarkMQTTProbe()
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID || httpRedeem.Depth < 1 {
		t.Fatalf("HTTP redemption of ChannelAgentTrap token failed: err=%v out=%+v", err, httpRedeem)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v7.0.0 output.
	snap := store.Snapshot()
	if snap.Total.MQTTProbes != 2 || snap.Total.AgentTrapProbes != 1 || snap.Total.Correlations < 3 || snap.Total.Pivots < 1 {
		t.Fatalf("unexpected totals: mqtt=%d agent_trap=%d corr=%d pivots=%d",
			snap.Total.MQTTProbes, snap.Total.AgentTrapProbes, snap.Total.Correlations, snap.Total.Pivots)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalMQTTProbes != 2 || ms.TotalAgentTrapProbes != 1 {
		t.Fatalf("unexpected MetricsSnapshot: mqtt=%d agent_trap=%d", ms.TotalMQTTProbes, ms.TotalAgentTrapProbes)
	}
	if ms.Total.MQTTProbes != ms.TotalMQTTProbes || ms.Total.AgentTrapProbes != ms.TotalAgentTrapProbes {
		t.Fatalf("MetricsSnapshot.Total mismatch: total=(%d,%d) flat=(%d,%d)",
			ms.Total.MQTTProbes, ms.Total.AgentTrapProbes, ms.TotalMQTTProbes, ms.TotalAgentTrapProbes)
	}
	if tv := store.VerifyToken(mqttRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelMQTT || tv.Channel != "mqtt" {
		t.Fatalf("VerifyToken(mqttRawTok) = %+v", tv)
	}
	if tv := store.VerifyToken(agentRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelAgentTrap || tv.Channel != "agent_trap" {
		t.Fatalf("VerifyToken(agentRawTok) = %+v", tv)
	}

	// Verify MQTT event payload sample contains sanitized metadata and never raw secret token/password.
	var sawMQTTEvent bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "mqtt_decoy" {
			sawMQTTEvent = true
			if ev.Path != "/mqtt/publish" || ev.Method != "MQTT" {
				t.Fatalf("unexpected MQTT event: %+v", ev)
			}
			for _, want := range []string{
				"proto=MQTT/4",
				"client_id=" + clientID,
				"user=svc-iot",
				fmt.Sprintf("pass_len=%d", len(mqttEnvTok)),
				"auth=token_valid",
				"write=true",
				"retained=3",
				"subs=iot/helios-ops/telemetry/#,$SYS/broker/version",
				"pubs=ot/helios-ops/plc/substation-01/config",
				"ops=CONNECT,SUBSCRIBE,PUBLISH,DISCONNECT",
			} {
				if !strings.Contains(ev.PayloadSample, want) {
					t.Errorf("MQTT PayloadSample missing %q: %s", want, ev.PayloadSample)
				}
			}
			if strings.Contains(ev.PayloadSample, mqttEnvTok) {
				t.Fatalf("MQTT PayloadSample leaked raw credential token: %s", ev.PayloadSample)
			}
		}
	}
	if !sawMQTTEvent {
		t.Fatal("missing mqtt_decoy event in snapshot")
	}

	// Verify OnLocalVerdict fired outside locks with L4 verdicts.
	localVerdictsMu.Lock()
	localCount := len(localVerdicts)
	localVerdictsMu.Unlock()
	if localCount == 0 {
		t.Fatal("expected OnLocalVerdict callbacks for L4 campaign promotion")
	}

	bundle := store.ExportSTIX21()
	var foundMQTTLabel, foundAgentTrapLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			if slices.Contains(obj.Labels, "mqtt-decoy") {
				foundMQTTLabel = true
			}
			if slices.Contains(obj.Labels, "agent-trap-decoy") {
				foundAgentTrapLabel = true
			}
		}
	}
	if !foundMQTTLabel || !foundAgentTrapLabel {
		t.Fatalf("STIX export missing labels: mqtt=%v agent_trap=%v", foundMQTTLabel, foundAgentTrapLabel)
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"/.well-known/agent.json"`,
		`"/.well-known/agent-card.json"`,
		`"/llms.txt"`,
		`"/llms-full.txt"`,
		`"/.well-known/ai-plugin.json"`,
		`"/ai-plugin.json"`,
		`"/openapi-internal.json"`,
		`"mqtt_decoy"`,
		"selection_agent_trap:",
		`"agent_trap_"`,
		"attack.t1213",
		"attack.t1592",
		"attack.t1595",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawMQTTWorkerIOC, sawMQTTTokenIOC, sawAgentWorkerIOC, sawAgentTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.161" && slices.Contains(rec.Protocols, "mqtt") {
			sawMQTTWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == mqttTID && slices.Contains(rec.Protocols, "mqtt") {
			sawMQTTTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "192.0.2.180" && slices.Contains(rec.Protocols, "agent_trap") {
			sawAgentWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == agentTID && slices.Contains(rec.Protocols, "agent_trap") {
			sawAgentTokenIOC = true
		}
	}
	if !sawMQTTWorkerIOC || !sawMQTTTokenIOC || !sawAgentWorkerIOC || !sawAgentTokenIOC {
		t.Fatalf("IOC export missing mqtt/agent_trap protocol mapping: mqttWorker=%v mqttTok=%v agentWorker=%v agentTok=%v items=%+v",
			sawMQTTWorkerIOC, sawMQTTTokenIOC, sawAgentWorkerIOC, sawAgentTokenIOC, iocs.Items)
	}

	// Direct IOC helper coverage for MQTT and Agent Trap variants.
	if got := protocolFromRouteKind("mqtt_decoy", ""); got != "mqtt" {
		t.Fatalf("protocolFromRouteKind(mqtt_decoy)=%q, want mqtt", got)
	}
	if got := protocolFromRouteKind("", "MQTT"); got != "mqtt" {
		t.Fatalf("protocolFromRouteKind('', MQTT)=%q, want mqtt", got)
	}
	for _, rk := range []string{"agent_trap_card", "agent_trap_llms_index", "agent_trap_llms_full", "agent_trap_plugin", "agent_trap_openapi"} {
		if got := protocolFromRouteKind(rk, "GET"); got != "agent_trap" {
			t.Fatalf("protocolFromRouteKind(%q)=%q, want agent_trap", rk, got)
		}
	}
	for _, ua := range []string{"mqtt-client/unknown", "mqtt-client/iot-gw-01", "MQTT-Client/edge"} {
		if got := protocolFromUA(ua); got != "mqtt" {
			t.Fatalf("protocolFromUA(%q)=%q, want mqtt", ua, got)
		}
	}
	if got := protocolFromChannel("mqtt"); got != "mqtt" {
		t.Fatalf("protocolFromChannel(mqtt)=%q, want mqtt", got)
	}
	if got := protocolFromChannel("agent_trap"); got != "agent_trap" {
		t.Fatalf("protocolFromChannel(agent_trap)=%q, want agent_trap", got)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v7.0.0"`, `"mqtt_decoy"`, `"/mqtt/publish"`, `"MQTT"`, `"agent_trap_card"`, `"/.well-known/agent.json"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordMQTTWorkerIsolationPriorityPathsStageAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("mqtt-isolation-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. Verify exact UA clientTag fallback priority: ClientID > Username > "unknown"
	//    and path priority: /mqtt/publish > /mqtt/subscribe > /mqtt/connect > /mqtt.
	pClientID, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:      "192.0.2.221",
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		ClientID:      "plc-gw-01",
		Username:      "svc-mqtt",
		Operations:    []string{"CONNECT"},
		PacketsSeen:   1,
	})
	if err != nil || pClientID.WorkerID != WorkerID("192.0.2.221", "mqtt-client/plc-gw-01") {
		t.Fatalf("ClientID priority failed: out=%+v err=%v", pClientID, err)
	}
	// Single unauthenticated MQTT probe immediately promotes to L2/tarpit stage.
	if v := store.VerdictForIP("192.0.2.221"); !v.Found || v.RecommendedTier != "L2" || v.Action != "tarpit" {
		t.Fatalf("expected L2/tarpit after standalone MQTT probe, got %+v", v)
	}

	pUser, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:      "192.0.2.222",
		ProtocolName:  "MQIsdp",
		ProtocolLevel: 3,
		Username:      "svc-telemetry",
		Subscriptions: []string{"fleet/helios-ops/credentials/#"},
		Operations:    []string{"CONNECT", "SUBSCRIBE"},
		PacketsSeen:   2,
	})
	if err != nil || pUser.WorkerID != WorkerID("192.0.2.222", "mqtt-client/svc-telemetry") {
		t.Fatalf("Username priority failed: out=%+v err=%v", pUser, err)
	}

	pUnk, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:    "[2001:db8::1883]:1883",
		PacketsSeen: 1,
		BytesRead:   16,
	})
	if err != nil || pUnk.WorkerID != WorkerID("2001:db8::1883", "mqtt-client/unknown") {
		t.Fatalf("unknown fallback / IPv6 strip failed: out=%+v err=%v", pUnk, err)
	}

	// Publish wins over subscribe and connect.
	if _, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:        "192.0.2.223",
		ProtocolName:    "MQTT",
		ProtocolLevel:   4,
		ClientID:        "pub-wins-01",
		Subscriptions:   []string{"iot/#"},
		PublishedTopics: []string{"iot/helios-ops/telemetry/gateway-01"},
		WriteAttempted:  true,
		Operations:      []string{"CONNECT", "SUBSCRIBE", "PUBLISH"},
		PacketsSeen:     3,
	}); err != nil {
		t.Fatalf("publish priority probe failed: %v", err)
	}

	// Forged token + explicit MQTTIssuedToken deduplication with TokenIssued.
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.224", scene.ChannelMQTT, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken fallback failed")
	}
	if _, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:      "192.0.2.224",
		ClientID:      "dup-issued-01",
		Username:      "bad-actor",
		PasswordLen:   40,
		AuthAttempted: true,
		ForgedToken:   true,
		Subscriptions: []string{"fleet/helios-ops/credentials/bootstrap"},
		TokenIssued:   dupTID,
		IssuedTokens: []MQTTIssuedToken{
			{TokenID: dupTID, Slot: "mqtt:fleet/helios-ops/credentials/bootstrap", Channel: scene.ChannelMQTT, Depth: 0},
		},
		PacketsSeen: 3,
		BytesRead:   144,
	}); err != nil {
		t.Fatalf("forged MQTT probe with issued token failed: %v", err)
	}

	// Forged-only MQTT probe records TokenAction == "invalid".
	if _, err := store.RecordMQTTProbe(MQTTProbe{
		RemoteIP:      "192.0.2.225",
		ClientID:      "forged-only-01",
		AuthAttempted: true,
		ForgedToken:   true,
		PacketsSeen:   1,
	}); err != nil {
		t.Fatalf("forged-only MQTT probe failed: %v", err)
	}

	// 2. 16 concurrent campaigns sharing 127.0.0.1 with distinct ClientID -> 16 distinct WorkerIDs & 0 cross-talk.
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-mqtt-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "mqtt-url", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("seed HTTP %d: %v", i, err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	mqttWorkerIDs := make([]string, n)
	errs := make(chan error, n*3)
	for i := 0; i < n; i++ {
		wg.Add(3)
		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !valid {
				errs <- fmt.Errorf("mqtt token %d failed verify", idx)
				return
			}
			out, err := store.RecordMQTTProbe(MQTTProbe{
				RemoteIP:        "127.0.0.1",
				ProtocolName:    "MQTT",
				ProtocolLevel:   4,
				ClientID:        fmt.Sprintf("sim-mqtt-c%04d", idx),
				Username:        "svc-iot",
				PasswordLen:     len(tokens[idx]),
				AuthAttempted:   true,
				Subscriptions:   []string{"iot/helios-ops/telemetry/#"},
				Operations:      []string{"CONNECT", "SUBSCRIBE"},
				PacketsSeen:     2,
				RetainedPushed:  2,
				TokenRedeemed:   true,
				TokenFormat:     tokFmt,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       160,
				BytesWritten:    420,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("mqtt worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			mqttWorkerIDs[idx] = out.WorkerID
		}(i)

		go func(idx int) {
			defer wg.Done()
			_, err := store.Execute(RequestMeta{
				IP:             "127.0.0.1",
				UserAgent:      fmt.Sprintf("sim-agent-trap-%02d", idx),
				Method:         "GET",
				Path:           "/llms.txt",
				PresentedToken: tokens[idx],
			}, func(tx *Tx) ActionResult {
				tx.MarkAgentTrapProbe()
				return ActionResult{Status: 200, RouteKind: "agent_trap_llms_index", Body: []byte("# llms")}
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
	for _, wid := range mqttWorkerIDs {
		if seenWIDs[wid] {
			t.Fatalf("duplicate MQTT WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenWIDs[wid] = true
	}

	wantMQTT := uint64(6 + n)
	wantAgentTrap := uint64(n)
	snap := store.Snapshot()
	if snap.Total.MQTTProbes != wantMQTT || snap.Total.AgentTrapProbes != wantAgentTrap {
		t.Fatalf("totals mismatch: mqtt=%d (want %d), agent_trap=%d (want %d)",
			snap.Total.MQTTProbes, wantMQTT, snap.Total.AgentTrapProbes, wantAgentTrap)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalMQTTProbes != wantMQTT || ms.TotalAgentTrapProbes != wantAgentTrap {
		t.Fatalf("MetricsSnapshot mismatch: mqtt=%d (want %d), agent_trap=%d (want %d)",
			ms.TotalMQTTProbes, wantMQTT, ms.TotalAgentTrapProbes, wantAgentTrap)
	}

	mqttPaths := map[string]bool{}
	var sawIssuedOnDup, sawForged bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "mqtt_decoy" {
			mqttPaths[ev.Path] = true
			if ev.IP == "192.0.2.224" && ev.TokenAction == "issued" && ev.HoneyTokenID == dupTID {
				sawIssuedOnDup = true
			}
			if ev.IP == "192.0.2.225" && ev.Path == "/mqtt/connect" && ev.TokenAction == "invalid" {
				sawForged = true
			}
		}
	}
	for _, want := range []string{"/mqtt", "/mqtt/connect", "/mqtt/subscribe", "/mqtt/publish"} {
		if !mqttPaths[want] {
			t.Errorf("missing expected MQTT path %q (seen=%v)", want, mqttPaths)
		}
	}
	if !sawIssuedOnDup {
		t.Fatal("missing deduplicated issued token event for 192.0.2.224")
	}
	if !sawForged {
		t.Fatal("missing forged-only MQTT event with TokenAction=invalid")
	}
}

func TestSTIXMQTTAndAgentTrapLabelsFromTokenChannelOnly(t *testing.T) {
	now := time.Date(2026, 12, 31, 14, 30, 0, 0, time.UTC)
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
					{ID: "w1", IP: "198.51.100.90", UserAgent: "mqtt-client/probe", FirstSeen: now, LastSeen: now, Requests: 2},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-abcdef12-0001", Channel: "mqtt", Depth: 1, IssuedAt: now},
					{TokenID: "ht-abcdef12-0002", Channel: "agent_trap", Depth: 1, IssuedAt: now},
				},
			},
		},
	}
	bundle := ExportSTIX21FromSnapshot(snap)
	var sawMQTT, sawAgentTrap bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			sawMQTT = slices.Contains(obj.Labels, "mqtt-decoy")
			sawAgentTrap = slices.Contains(obj.Labels, "agent-trap-decoy")
		}
	}
	if !sawMQTT || !sawAgentTrap {
		t.Fatalf("expected token-channel-only STIX labels mqtt-decoy & agent-trap-decoy: mqtt=%v agent_trap=%v", sawMQTT, sawAgentTrap)
	}
}

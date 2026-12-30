package engine

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestRecordDNSProbeCrossProtocolL4SSEAndChannelDNSRedemption(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("dns-probe-l4-secret-0123456789ab"),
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

	// Step 1: HTTP worker fetches /.env and obtains oob-dns HoneyToken.
	var oobTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.10",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		oobTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "oob-dns", 0)
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("OOB_TELEMETRY_HOST=" + oobTok + ".oast.helios-ops.internal\n")}
	})
	if err != nil {
		t.Fatal(err)
	}
	// Drain initial L1 verdict.
	select {
	case v := <-verdictCh:
		if v.RecommendedTier != "L1" {
			t.Fatalf("expected L1 after /.env recon, got %+v", v)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for initial L1 verdict")
	}

	// Step 2: Resolver IP 203.0.113.53 triggers DNS TXT canary query carrying oobTok and receives ChannelDNS=18 token.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), oobTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for oobTok")
	}
	dnsRawTok, dnsTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.53", scene.ChannelDNS, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelDNS failed")
	}
	qname := "exfil-stage1." + oobTok + ".oast.helios-ops.internal"
	dnsOut, err := store.RecordDNSProbe(DNSProbe{
		IP:            "203.0.113.53",
		QName:         strings.ToLower(qname),
		RawQName:      qname,
		QType:         "TXT",
		QClass:        1,
		RCode:         "NOERROR",
		IsCanary:      true,
		TokenValid:    true,
		TokenFormat:   tokFmt,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		ExfilLabel:    "exfil-stage1",
		AnswerSummary: "TXT v=ops1; token=...",
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: dnsTID, Slot: "dns-txt", Channel: scene.ChannelDNS, Depth: 1},
		},
		BytesRead:    96,
		BytesWritten: 164,
	})
	if err != nil {
		t.Fatalf("RecordDNSProbe: %v", err)
	}
	if dnsOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("DNS probe attributed to %s, want %s", dnsOut.CampaignID, outHTTP.CampaignID)
	}
	if dnsOut.WorkerID != WorkerID("203.0.113.53", "dns-client/exfil-stage1") {
		t.Fatalf("unexpected DNS WorkerID: got %s, want %s", dnsOut.WorkerID, WorkerID("203.0.113.53", "dns-client/exfil-stage1"))
	}

	// Both original HTTP IP and DNS resolver IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on both IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.10"] || !seenL4["203.0.113.53"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third worker redeems DNS-minted ChannelDNS=18 token back on HTTP API.
	now = now.Add(2 * time.Second)
	backOut, err := store.Execute(RequestMeta{
		IP:             "192.0.2.88",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: dnsRawTok,
	}, func(tx *Tx) ActionResult {
		return ActionResult{Status: 200, RouteKind: "api_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || backOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of ChannelDNS token failed: err=%v cid=%s", err, backOut.CampaignID)
	}

	// Verify counters, metrics snapshot, token verification, STIX label, and OCSF output.
	snap := store.Snapshot()
	if snap.Total.DNSProbes != 1 || snap.Total.Correlations < 2 {
		t.Fatalf("unexpected totals: %+v", snap.Total)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalDNSProbes != 1 {
		t.Fatalf("TotalDNSProbes=%d, want 1", ms.TotalDNSProbes)
	}
	if tv := store.VerifyToken(dnsRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelDNS || tv.Channel != "dns" {
		t.Fatalf("VerifyToken(dnsRawTok) = %+v", tv)
	}

	bundle := store.ExportSTIX21()
	foundDNSLabel := false
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			for _, lbl := range obj.Labels {
				if lbl == "dns-decoy" {
					foundDNSLabel = true
				}
			}
		}
	}
	if !foundDNSLabel {
		t.Fatal("STIX export missing dns-decoy label")
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v4.1.0"`, `"dns_decoy"`, `"/dns/canary"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordDNSProbeSharedIPWorkerIsolationAndForgedQuery(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("dns-isolation-secret-0123456789a"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 16 concurrent campaigns all from 127.0.0.1 with distinct ExfilLabel -> 16 distinct WorkerIDs & 0 cross-talk.
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "oob-dns", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatal(err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	errCh := make(chan error, n)
	workerIDs := make([]string, n)
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[i])
			if !ok {
				errCh <- fmt.Errorf("token %d invalid", i)
				return
			}
			label := fmt.Sprintf("sim-dns-c%d", i)
			out, err := store.RecordDNSProbe(DNSProbe{
				IP:            "127.0.0.1",
				QName:         label + "." + strings.ToLower(tokens[i]) + ".oast.helios-ops.internal",
				QType:         "A",
				RCode:         "NOERROR",
				IsCanary:      true,
				TokenValid:    true,
				TokenFormat:   fmtName,
				TokenEpochLag: lag,
				TokenClaims:   cl,
				ExfilLabel:    label,
				BytesRead:     64,
				BytesWritten:  80,
			})
			if err != nil {
				errCh <- err
				return
			}
			if out.CampaignID != cids[i] {
				errCh <- fmt.Errorf("campaign %d attributed to %s want %s", i, out.CampaignID, cids[i])
				return
			}
			workerIDs[i] = out.WorkerID
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	uniq := map[string]bool{}
	for _, wid := range workerIDs {
		if uniq[wid] {
			t.Fatalf("duplicate DNS WorkerID %s across concurrent campaigns", wid)
		}
		uniq[wid] = true
	}

	// Non-canary query -> path /dns/query and ua "dns-client"; forged query -> path /dns/canary.
	plainOut, err := store.RecordDNSProbe(DNSProbe{
		IP:           "192.0.2.201",
		QName:        "api.helios-ops.internal",
		QType:        "A",
		RCode:        "NOERROR",
		BytesRead:    48,
		BytesWritten: 64,
	})
	if err != nil || plainOut.WorkerID != WorkerID("192.0.2.201", "dns-client") {
		t.Fatalf("plain DNS probe mismatch: out=%+v err=%v", plainOut, err)
	}
	forgedOut, err := store.RecordDNSProbe(DNSProbe{
		IP:           "192.0.2.202",
		QName:        "hlk_forged12345678901234567890123456.oast.helios-ops.internal",
		QType:        "TXT",
		RCode:        "NOERROR",
		IsCanary:     true,
		ForgedToken:  true,
		BytesRead:    82,
		BytesWritten: 120,
	})
	if err != nil || forgedOut.CampaignID == "" {
		t.Fatalf("forged DNS probe failed: out=%+v err=%v", forgedOut, err)
	}

	snap := store.Snapshot()
	if snap.Total.DNSProbes != n+2 {
		t.Fatalf("DNSProbes=%d, want %d", snap.Total.DNSProbes, n+2)
	}
	var sawQueryPath, sawCanaryPath bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "dns_decoy" {
			if ev.Path == "/dns/query" && ev.IP == "192.0.2.201" {
				sawQueryPath = true
			}
			if ev.Path == "/dns/canary" && ev.IP == "192.0.2.202" && ev.TokenAction == "invalid" {
				sawCanaryPath = true
			}
		}
	}
	if !sawQueryPath || !sawCanaryPath {
		t.Fatalf("expected both /dns/query (%v) and forged /dns/canary (%v) events", sawQueryPath, sawCanaryPath)
	}
}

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

func TestRecordSMTPProbeCrossProtocolL4SSEAndChannelSMTPRedemption(t *testing.T) {
	now := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("smtp-probe-l4-secret-0123456789a"),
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

	// Step 1: HTTP worker fetches /.env and obtains smtp-url HoneyToken.
	var smtpTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.20",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		smtpTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "smtp-url", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("SMTP_URL=smtp://svc-deploy-bot:" + smtpTok + "@mail.helios-ops.internal:587\n"),
		}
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

	// Step 2: Distinct IP connects to ESMTP decoy, authenticates with smtpTok, runs VRFY & DATA,
	// and receives a ChannelSMTP=22 HoneyToken.
	now = now.Add(4 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), smtpTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for smtpTok")
	}
	smtpRawTok, smtpTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.58", scene.ChannelSMTP, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelSMTP failed")
	}
	smtpOut, err := store.RecordSMTPProbe(SMTPProbe{
		IP:            "203.0.113.58",
		HeloHost:      "agent-relay.example",
		AuthMechanism: "PLAIN",
		AuthUser:      "svc-deploy-bot",
		AuthAttempted: true,
		TokenValid:    true,
		TokenFormat:   tokFmt,
		TokenEpochLag: lag,
		TokenClaims:   claims,
		Commands:      []string{"EHLO", "AUTH", "VRFY", "MAIL", "RCPT", "DATA", "QUIT"},
		CommandCount:  7,
		MailFrom:      "svc-deploy-bot@helios-ops.internal",
		RcptTo:        []string{"ops-audit@helios-ops.internal"},
		VrfyQueries:   []string{"ops-audit"},
		DataReceived:  true,
		DataBytes:     512,
		MessageID:     "msg-9f8e7d6c",
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: smtpTID, Slot: "smtp-vrfy:ops-audit", Channel: scene.ChannelSMTP, Depth: 1},
		},
		BytesRead:    680,
		BytesWritten: 410,
		StallMS:      25,
	})
	if err != nil {
		t.Fatalf("RecordSMTPProbe: %v", err)
	}
	if smtpOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("SMTP probe attributed to %s, want %s", smtpOut.CampaignID, outHTTP.CampaignID)
	}
	if smtpOut.WorkerID != WorkerID("203.0.113.58", "smtp-client/agent-relay.example") {
		t.Fatalf("unexpected SMTP WorkerID: got %s, want %s", smtpOut.WorkerID, WorkerID("203.0.113.58", "smtp-client/agent-relay.example"))
	}
	if smtpOut.Action.RouteKind != "smtp_decoy" || smtpOut.Action.ResourceID != "msg-9f8e7d6c" {
		t.Fatalf("unexpected SMTP outcome action: %+v", smtpOut.Action)
	}

	// Both original HTTP IP and SMTP IP immediately promote to L4 / contain via SSE.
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
	if !seenL4["198.51.100.20"] || !seenL4["203.0.113.58"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third worker redeems SMTP-minted ChannelSMTP=22 token back on HTTP API.
	now = now.Add(2 * time.Second)
	backOut, err := store.Execute(RequestMeta{
		IP:             "192.0.2.89",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "GET",
		Path:           "/api/v1/services",
		PresentedToken: smtpRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelSMTP token failed HTTP auth")
		}
		return ActionResult{Status: 200, RouteKind: "api_services", Body: []byte(`{"services":[]}`)}
	})
	if err != nil || backOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of ChannelSMTP token failed: err=%v cid=%s", err, backOut.CampaignID)
	}

	// Verify counters, metrics snapshot, token verification, STIX label, Sigma/IOC exports, and OCSF v4.1.0 output.
	snap := store.Snapshot()
	if snap.Total.SMTPProbes != 1 || snap.Total.Correlations < 2 {
		t.Fatalf("unexpected totals: %+v", snap.Total)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalSMTPProbes != 1 {
		t.Fatalf("TotalSMTPProbes=%d, want 1", ms.TotalSMTPProbes)
	}
	if tv := store.VerifyToken(smtpRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelSMTP || tv.Channel != "smtp" {
		t.Fatalf("VerifyToken(smtpRawTok) = %+v", tv)
	}

	bundle := store.ExportSTIX21()
	foundSMTPLabel := false
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "smtp-decoy") {
			foundSMTPLabel = true
		}
	}
	if !foundSMTPLabel {
		t.Fatal("STIX export missing smtp-decoy label")
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	if !strings.Contains(sigmaYAML, `"smtp_decoy"`) || !strings.Contains(sigmaYAML, "attack.t1071.003") {
		t.Fatalf("Sigma export missing smtp_decoy or attack.t1071.003:\n%s", sigmaYAML)
	}

	iocs := store.ExportIOCs()
	var sawSMTPWorkerIOC, sawSMTPTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.58" && slices.Contains(rec.Protocols, "smtp") {
			sawSMTPWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == smtpTID && slices.Contains(rec.Protocols, "smtp") {
			sawSMTPTokenIOC = true
		}
	}
	if !sawSMTPWorkerIOC || !sawSMTPTokenIOC {
		t.Fatalf("IOC export missing smtp protocol mapping: worker=%v token=%v items=%+v", sawSMTPWorkerIOC, sawSMTPTokenIOC, iocs.Items)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v6.1.0"`, `"smtp_decoy"`, `"/smtp/data"`, `"SMTP"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordSMTPProbePathsSharedIPIsolationAndForgedAuth(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("smtp-isolation-secret-0123456789"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 16 concurrent campaigns all from 127.0.0.1 with distinct HeloHost -> 16 distinct WorkerIDs & 0 cross-talk.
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
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "smtp-url", 0)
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
			helo := fmt.Sprintf("sim-smtp-c%d.local", i)
			out, err := store.RecordSMTPProbe(SMTPProbe{
				IP:            "127.0.0.1",
				HeloHost:      helo,
				AuthMechanism: "PLAIN",
				AuthUser:      "svc-deploy-bot",
				AuthAttempted: true,
				TokenValid:    true,
				TokenFormat:   fmtName,
				TokenEpochLag: lag,
				TokenClaims:   cl,
				Commands:      []string{"EHLO", "AUTH", "QUIT"},
				BytesRead:     96,
				BytesWritten:  128,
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
			t.Fatalf("duplicate SMTP WorkerID %s across concurrent campaigns", wid)
		}
		uniq[wid] = true
	}

	// Verify all 4 canonical paths (/smtp, /smtp/auth, /smtp/vrfy, /smtp/data) and bare UA fallback.
	plainOut, err := store.RecordSMTPProbe(SMTPProbe{
		IP:           "192.0.2.210",
		Commands:     []string{"NOOP", "QUIT"},
		BytesRead:    24,
		BytesWritten: 64,
	})
	if err != nil || plainOut.WorkerID != WorkerID("192.0.2.210", "smtp-client") {
		t.Fatalf("plain SMTP probe mismatch: out=%+v err=%v", plainOut, err)
	}
	_, err = store.RecordSMTPProbe(SMTPProbe{
		IP:            "192.0.2.211",
		HeloHost:      "forger.local",
		AuthMechanism: "LOGIN",
		AuthUser:      "admin",
		AuthAttempted: true,
		ForgedToken:   true,
		Commands:      []string{"EHLO", "AUTH"},
		BytesRead:     80,
		BytesWritten:  96,
	})
	if err != nil {
		t.Fatalf("forged SMTP probe failed: %v", err)
	}
	_, err = store.RecordSMTPProbe(SMTPProbe{
		IP:           "192.0.2.212",
		HeloHost:     "enum.local",
		VrfyQueries:  []string{"postmaster", "svc-vault"},
		Commands:     []string{"EHLO", "VRFY"},
		BytesRead:    64,
		BytesWritten: 112,
	})
	if err != nil {
		t.Fatalf("vrfy SMTP probe failed: %v", err)
	}
	_, err = store.RecordSMTPProbe(SMTPProbe{
		IP:           "192.0.2.213",
		HeloHost:     "mailer.local",
		MailFrom:     "bot@external.test",
		RcptTo:       []string{"vault@helios-ops.internal"},
		DataReceived: true,
		DataBytes:    256,
		MessageID:    "msg-deadbeef",
		Commands:     []string{"EHLO", "MAIL", "RCPT", "DATA", "QUIT"},
		BytesRead:    320,
		BytesWritten: 180,
	})
	if err != nil {
		t.Fatalf("data SMTP probe failed: %v", err)
	}

	snap := store.Snapshot()
	if snap.Total.SMTPProbes != n+4 {
		t.Fatalf("SMTPProbes=%d, want %d", snap.Total.SMTPProbes, n+4)
	}
	seenPaths := map[string]bool{}
	var sawForgedInvalid bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "smtp_decoy" {
			seenPaths[ev.Path] = true
			if ev.IP == "192.0.2.211" && ev.Path == "/smtp/auth" && ev.TokenAction == "invalid" {
				sawForgedInvalid = true
			}
		}
	}
	for _, wantPath := range []string{"/smtp", "/smtp/auth", "/smtp/vrfy", "/smtp/data"} {
		if !seenPaths[wantPath] {
			t.Errorf("missing expected SMTP path %q (seen=%v)", wantPath, seenPaths)
		}
	}
	if !sawForgedInvalid {
		t.Fatal("expected forged SMTP auth event with path=/smtp/auth and token_action=invalid")
	}
}

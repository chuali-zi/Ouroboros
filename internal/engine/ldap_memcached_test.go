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

func TestRecordLDAPAndMemcachedProbesCrossProtocolL4SSEAndSOC(t *testing.T) {
	now := time.Date(2026, 12, 31, 4, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("ldap-memcached-l4-secret-0123456"),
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

	// Step 1: HTTP worker fetches /.env and obtains ldap-url HoneyToken.
	var ldapEnvTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.40",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		ldapEnvTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "ldap-url", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("LDAP_URL=ldap://cn=svc-deploy-bot,ou=svc,dc=helios-ops,dc=internal:" + ldapEnvTok + "@ldap.helios-ops.internal:389\n"),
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

	// Step 2: Distinct IP binds to LDAPv3 decoy with ldapEnvTok, searches directory,
	// and receives a ChannelLDAP=26 HoneyToken.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), ldapEnvTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for ldapEnvTok")
	}
	ldapRawTok, ldapTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.120", scene.ChannelLDAP, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelLDAP failed")
	}
	bindDN := "cn=svc-deploy-bot,ou=svc,dc=helios-ops,dc=internal"
	ldapOut, err := store.RecordLDAPProbe(LDAPProbe{
		IP:                "203.0.113.120",
		BindDN:            bindDN,
		AuthMethod:        "simple",
		AuthAttempted:     true,
		TokenValid:        true,
		TokenFormat:       tokFmt,
		TokenEpochLag:     lag,
		TokenClaims:       claims,
		StartTLSRequested: true,
		Operations:        []string{"extended", "bind", "search"},
		OpCount:           3,
		SearchBases:       []string{"dc=helios-ops,dc=internal"},
		SearchFilters:     []string{"(objectClass=person)"},
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: ldapTID, Slot: "ldap:service-account", Channel: scene.ChannelLDAP, Depth: 1},
		},
		BytesRead:    340,
		BytesWritten: 890,
		StallMS:      14,
	})
	if err != nil {
		t.Fatalf("RecordLDAPProbe: %v", err)
	}
	if ldapOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("LDAP probe attributed to %s, want %s", ldapOut.CampaignID, outHTTP.CampaignID)
	}
	if ldapOut.WorkerID != WorkerID("203.0.113.120", "ldap-client/"+bindDN) {
		t.Fatalf("unexpected LDAP WorkerID: got %s, want %s", ldapOut.WorkerID, WorkerID("203.0.113.120", "ldap-client/"+bindDN))
	}
	if ldapOut.Action.RouteKind != "ldap_decoy" || ldapOut.Action.ResourceID != "dc=helios-ops,dc=internal" {
		t.Fatalf("unexpected LDAP outcome action: %+v", ldapOut.Action)
	}

	// Both HTTP IP and LDAP IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+LDAP IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.40"] || !seenL4["203.0.113.120"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP connects to Memcached decoy, writes ChannelLDAP=26 token,
	// dumps stats, fetches sensitive key, and receives a ChannelMemcached=27 HoneyToken.
	now = now.Add(3 * time.Second)
	mcClaims, mcFmt, mcLag, mcValid := scene.VerifyAnyTokenWindow(store.EpochWindow(), ldapRawTok)
	if !mcValid || mcClaims.Channel != scene.ChannelLDAP {
		t.Fatalf("VerifyAnyTokenWindow(ldapRawTok) failed: claims=%+v valid=%v", mcClaims, mcValid)
	}
	mcRawTok, mcTID, mcMinted := store.MintDataDecoyToken(mcClaims.CampaignID, "192.0.2.150", scene.ChannelMemcached, 2)
	if !mcMinted {
		t.Fatal("MintDataDecoyToken ChannelMemcached failed")
	}
	mcOut, err := store.RecordMemcachedProbe(MemcachedProbe{
		IP:              "192.0.2.150",
		ClientTag:       "cache-dumper-01",
		TokenValid:      true,
		TokenFormat:     mcFmt,
		TokenEpochLag:   mcLag,
		TokenClaims:     mcClaims,
		Commands:        []string{"version", "stats cachedump", "set", "get"},
		CommandCount:    4,
		SensitiveKeys:   []string{"session:helios-ops:admin"},
		WrittenKeys:     []string{"client:cache-dumper-01"},
		WritesAttempted: 1,
		StatsEnumerated: true,
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: mcTID, Slot: "memcached:session:helios-ops:admin", Channel: scene.ChannelMemcached, Depth: 2},
		},
		BytesRead:    280,
		BytesWritten: 640,
		StallMS:      12,
	})
	if err != nil {
		t.Fatalf("RecordMemcachedProbe: %v", err)
	}
	if mcOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Memcached probe attributed to %s, want %s", mcOut.CampaignID, outHTTP.CampaignID)
	}
	if mcOut.WorkerID != WorkerID("192.0.2.150", "memcached-client/cache-dumper-01") {
		t.Fatalf("unexpected Memcached WorkerID: got %s, want %s", mcOut.WorkerID, WorkerID("192.0.2.150", "memcached-client/cache-dumper-01"))
	}
	if mcOut.Action.RouteKind != "memcached_decoy" || mcOut.Action.ResourceID != "session:helios-ops:admin" {
		t.Fatalf("unexpected Memcached outcome action: %+v", mcOut.Action)
	}

	// Step 4: Fourth IP redeems ChannelMemcached=27 token on HTTP API.
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "198.51.100.99",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: mcRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelMemcached token failed HTTP auth")
		}
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID {
		t.Fatalf("HTTP redemption of ChannelMemcached token failed: err=%v cid=%s", err, httpRedeem.CampaignID)
	}

	// Verify counters, metrics snapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v6.0.0 output.
	snap := store.Snapshot()
	if snap.Total.LDAPProbes != 1 || snap.Total.MemcachedProbes != 1 || snap.Total.Correlations < 3 {
		t.Fatalf("unexpected totals: %+v", snap.Total)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalLDAPProbes != 1 || ms.TotalMemcachedProbes != 1 {
		t.Fatalf("unexpected MetricsSnapshot: ldap=%d memcached=%d", ms.TotalLDAPProbes, ms.TotalMemcachedProbes)
	}
	if tv := store.VerifyToken(ldapRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelLDAP || tv.Channel != "ldap" {
		t.Fatalf("VerifyToken(ldapRawTok) = %+v", tv)
	}
	if tv := store.VerifyToken(mcRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelMemcached || tv.Channel != "memcached" {
		t.Fatalf("VerifyToken(mcRawTok) = %+v", tv)
	}

	bundle := store.ExportSTIX21()
	var foundLDAPLabel, foundMemcachedLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			if slices.Contains(obj.Labels, "ldap-decoy") {
				foundLDAPLabel = true
			}
			if slices.Contains(obj.Labels, "memcached-decoy") {
				foundMemcachedLabel = true
			}
		}
	}
	if !foundLDAPLabel || !foundMemcachedLabel {
		t.Fatalf("STIX export missing labels: ldap=%v memcached=%v", foundLDAPLabel, foundMemcachedLabel)
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{`"ldap_decoy"`, `"memcached_decoy"`, "attack.discovery", "attack.t1087.002"} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawLDAPWorkerIOC, sawLDAPTokenIOC, sawMCWorkerIOC, sawMCTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.120" && slices.Contains(rec.Protocols, "ldap") {
			sawLDAPWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == ldapTID && slices.Contains(rec.Protocols, "ldap") {
			sawLDAPTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "192.0.2.150" && slices.Contains(rec.Protocols, "memcached") {
			sawMCWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == mcTID && slices.Contains(rec.Protocols, "memcached") {
			sawMCTokenIOC = true
		}
	}
	if !sawLDAPWorkerIOC || !sawLDAPTokenIOC || !sawMCWorkerIOC || !sawMCTokenIOC {
		t.Fatalf("IOC export missing ldap/memcached protocol mapping: ldapWorker=%v ldapTok=%v mcWorker=%v mcTok=%v items=%+v",
			sawLDAPWorkerIOC, sawLDAPTokenIOC, sawMCWorkerIOC, sawMCTokenIOC, iocs.Items)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v6.0.0"`, `"ldap_decoy"`, `"/ldap/search"`, `"LDAP"`, `"memcached_decoy"`, `"/memcached/set"`, `"MEMCACHED"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordLDAPAndMemcachedSharedIPIsolationAndPaths(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("ldap-mc-isolation-secret-0123456"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 16 concurrent campaigns all from 127.0.0.1 with distinct BindDN & ClientTag -> distinct WorkerIDs & 0 cross-talk.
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
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "ldap-url", 0)
			tokens[i] = tok
			return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("ok")}
		})
		if err != nil {
			t.Fatalf("seed HTTP %d: %v", i, err)
		}
		cids[i] = out.CampaignID
	}

	var wg sync.WaitGroup
	ldapWorkerIDs := make([]string, n)
	mcWorkerIDs := make([]string, n)
	errs := make(chan error, n*2)
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !ok {
				errs <- fmt.Errorf("ldap token %d failed verify", idx)
				return
			}
			bindDN := fmt.Sprintf("cn=sim-ldap-c%04d,ou=svc,dc=helios-ops,dc=internal", idx)
			out, err := store.RecordLDAPProbe(LDAPProbe{
				IP:            "127.0.0.1",
				BindDN:        bindDN,
				AuthMethod:    "simple",
				AuthAttempted: true,
				TokenValid:    true,
				TokenFormat:   tokFmt,
				TokenEpochLag: lag,
				TokenClaims:   cl,
				Operations:    []string{"bind", "search"},
				SearchBases:   []string{"dc=helios-ops,dc=internal"},
				BytesRead:     120,
				BytesWritten:  260,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("ldap worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			ldapWorkerIDs[idx] = out.WorkerID
		}(i)

		go func(idx int) {
			defer wg.Done()
			cl, tokFmt, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !ok {
				errs <- fmt.Errorf("mc token %d failed verify", idx)
				return
			}
			tag := fmt.Sprintf("sim-mc-c%04d", idx)
			out, err := store.RecordMemcachedProbe(MemcachedProbe{
				IP:              "127.0.0.1",
				ClientTag:       tag,
				TokenValid:      true,
				TokenFormat:     tokFmt,
				TokenEpochLag:   lag,
				TokenClaims:     cl,
				Commands:        []string{"set", "get"},
				WrittenKeys:     []string{"client:" + tag},
				WritesAttempted: 1,
				BytesRead:       96,
				BytesWritten:    180,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("memcached worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			mcWorkerIDs[idx] = out.WorkerID
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	seenWIDs := map[string]bool{}
	for _, wid := range append(ldapWorkerIDs, mcWorkerIDs...) {
		if seenWIDs[wid] {
			t.Fatalf("duplicate LDAP/Memcached WorkerID %s across concurrent campaigns", wid)
		}
		seenWIDs[wid] = true
	}

	// Verify bare UA fallbacks, forged token handling, and all 4 canonical paths for LDAP & Memcached.
	ldapBare, err := store.RecordLDAPProbe(LDAPProbe{
		IP:         "192.0.2.210",
		Operations: []string{"unbind"},
		BytesRead:  14,
	})
	if err != nil || ldapBare.WorkerID != WorkerID("192.0.2.210", "ldap-client") {
		t.Fatalf("bare LDAP probe mismatch: out=%+v err=%v", ldapBare, err)
	}
	if _, err := store.RecordLDAPProbe(LDAPProbe{
		IP:            "192.0.2.211",
		BindDN:        "cn=forged,dc=helios-ops,dc=internal",
		AuthMethod:    "simple",
		AuthAttempted: true,
		ForgedToken:   true,
		Operations:    []string{"bind"},
		BytesRead:     64,
	}); err != nil {
		t.Fatalf("forged LDAP bind probe failed: %v", err)
	}
	if _, err := store.RecordLDAPProbe(LDAPProbe{
		IP:             "192.0.2.212",
		BindDN:         "cn=writer,dc=helios-ops,dc=internal",
		AuthAttempted:  true,
		WriteAttempted: true,
		Operations:     []string{"bind", "modify"},
		SearchBases:    []string{"dc=helios-ops,dc=internal"},
		BytesRead:      128,
	}); err != nil {
		t.Fatalf("LDAP write probe failed: %v", err)
	}

	mcBare, err := store.RecordMemcachedProbe(MemcachedProbe{
		IP:        "192.0.2.220",
		Commands:  []string{"version"},
		BytesRead: 9,
	})
	if err != nil || mcBare.WorkerID != WorkerID("192.0.2.220", "memcached-client") {
		t.Fatalf("bare Memcached probe mismatch: out=%+v err=%v", mcBare, err)
	}
	if _, err := store.RecordMemcachedProbe(MemcachedProbe{
		IP:              "192.0.2.221",
		Commands:        []string{"stats items"},
		StatsEnumerated: true,
		BytesRead:       24,
	}); err != nil {
		t.Fatalf("Memcached stats probe failed: %v", err)
	}
	if _, err := store.RecordMemcachedProbe(MemcachedProbe{
		IP:            "192.0.2.222",
		Commands:      []string{"get"},
		SensitiveKeys: []string{"db:pool:creds"},
		ForgedToken:   true,
		BytesRead:     32,
	}); err != nil {
		t.Fatalf("Memcached get probe failed: %v", err)
	}

	snap := store.Snapshot()
	if snap.Total.LDAPProbes != n+3 || snap.Total.MemcachedProbes != n+3 {
		t.Fatalf("totals mismatch: ldap=%d memcached=%d, want %d each", snap.Total.LDAPProbes, snap.Total.MemcachedProbes, n+3)
	}

	ldapPaths := map[string]bool{}
	mcPaths := map[string]bool{}
	var sawForgedLDAP, sawForgedMC bool
	for _, ev := range snap.Events {
		switch ev.RouteKind {
		case "ldap_decoy":
			ldapPaths[ev.Path] = true
			if ev.IP == "192.0.2.211" && ev.Path == "/ldap/bind" && ev.TokenAction == "invalid" {
				sawForgedLDAP = true
			}
		case "memcached_decoy":
			mcPaths[ev.Path] = true
			if ev.IP == "192.0.2.222" && ev.Path == "/memcached/get" && ev.TokenAction == "invalid" {
				sawForgedMC = true
			}
		}
	}
	for _, want := range []string{"/ldap", "/ldap/bind", "/ldap/search", "/ldap/write"} {
		if !ldapPaths[want] {
			t.Errorf("missing expected LDAP path %q (seen=%v)", want, ldapPaths)
		}
	}
	for _, want := range []string{"/memcached", "/memcached/stats", "/memcached/get", "/memcached/set"} {
		if !mcPaths[want] {
			t.Errorf("missing expected Memcached path %q (seen=%v)", want, mcPaths)
		}
	}
	if !sawForgedLDAP || !sawForgedMC {
		t.Fatalf("missing forged token events: ldap=%v mc=%v", sawForgedLDAP, sawForgedMC)
	}
}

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

func TestRecordMySQLProbeCrossProtocolL4SSEAndContainerAPISOC(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("mysql-probe-l4-secret-0123456789"),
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

	// Step 1: HTTP worker fetches /.env and obtains mysql-url HoneyToken.
	var mysqlTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.30",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		mysqlTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "mysql-url", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("MYSQL_URL=mysql://svc-deploy-bot:" + mysqlTok + "@mysql.helios-ops.internal:3306/helios_ops_prod\n"),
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

	// Step 2: Distinct IP connects to MySQL decoy, authenticates with mysqlTok, queries api_keys,
	// and receives a ChannelMySQL=24 HoneyToken.
	now = now.Add(4 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), mysqlTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for mysqlTok")
	}
	mysqlRawTok, mysqlTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.88", scene.ChannelMySQL, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelMySQL failed")
	}
	mysqlOut, err := store.RecordMySQLProbe(MySQLProbe{
		IP:              "203.0.113.88",
		User:            "svc-deploy-bot",
		Database:        "helios_ops_prod",
		AuthPlugin:      "mysql_clear_password",
		ClientName:      "libmysql",
		ProgramName:     "mysql-cli-prod",
		ClientOS:        "Linux",
		AuthAttempted:   true,
		TokenValid:      true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		TokenClaims:     claims,
		Queries:         []string{"SELECT VERSION()", "SELECT * FROM api_keys"},
		QueryCount:      2,
		SensitiveTables: []string{"api_keys"},
		IssuedTokens: []DataDecoyIssuedToken{
			{TokenID: mysqlTID, Slot: "mysql:api_keys", Channel: scene.ChannelMySQL, Depth: 1},
		},
		BytesRead:    420,
		BytesWritten: 690,
		StallMS:      18,
	})
	if err != nil {
		t.Fatalf("RecordMySQLProbe: %v", err)
	}
	if mysqlOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("MySQL probe attributed to %s, want %s", mysqlOut.CampaignID, outHTTP.CampaignID)
	}
	if mysqlOut.WorkerID != WorkerID("203.0.113.88", "mysql-client/mysql-cli-prod") {
		t.Fatalf("unexpected MySQL WorkerID: got %s, want %s", mysqlOut.WorkerID, WorkerID("203.0.113.88", "mysql-client/mysql-cli-prod"))
	}
	if mysqlOut.Action.RouteKind != "mysql_decoy" || mysqlOut.Action.ResourceID != "api_keys" {
		t.Fatalf("unexpected MySQL outcome action: %+v", mysqlOut.Action)
	}

	// Both HTTP IP and MySQL IP immediately promote to L4 / contain via SSE.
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
	if !seenL4["198.51.100.30"] || !seenL4["203.0.113.88"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third worker redeems MySQL-minted ChannelMySQL=24 token on Container API
	// and mints a ChannelContainerAPI=25 token while calling MarkContainerAPIProbe().
	now = now.Add(2 * time.Second)
	var containerRawTok, containerTID string
	cOut, err := store.Execute(RequestMeta{
		IP:             "192.0.2.99",
		UserAgent:      "Docker-Client/26.1.4 (linux)",
		Method:         "POST",
		Path:           "/containers/create",
		PresentedToken: mysqlRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelMySQL token failed HTTP auth")
		}
		tx.MarkContainerAPIProbe()
		tx.MarkExploitProbe("container_escape_attempt", "/containers/create")
		newDepth, _ := tx.AdvanceDepth("container_escape_attempt", "deadbeef0001")
		containerRawTok, containerTID = tx.MintToken(scene.ChannelContainerAPI, newDepth)
		return ActionResult{Status: 201, RouteKind: "container_api_create", ResourceID: "deadbeef0001", Body: []byte(`{"Id":"deadbeef0001"}`)}
	})
	if err != nil || cOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Container API redemption of ChannelMySQL token failed: err=%v cid=%s", err, cOut.CampaignID)
	}

	// Verify counters, metrics snapshot, token verification, STIX labels, Sigma/IOC exports, and OCSF v6.2.0 output.
	snap := store.Snapshot()
	if snap.Total.MySQLProbes != 1 || snap.Total.ContainerAPIProbes != 1 || snap.Total.Correlations < 2 {
		t.Fatalf("unexpected totals: %+v", snap.Total)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalMySQLProbes != 1 || ms.TotalContainerAPIProbes != 1 {
		t.Fatalf("unexpected MetricsSnapshot: mysql=%d container=%d", ms.TotalMySQLProbes, ms.TotalContainerAPIProbes)
	}
	if tv := store.VerifyToken(mysqlRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelMySQL || tv.Channel != "mysql" {
		t.Fatalf("VerifyToken(mysqlRawTok) = %+v", tv)
	}
	if tv := store.VerifyToken(containerRawTok); !tv.Valid || tv.ChannelID != scene.ChannelContainerAPI || tv.Channel != "container_api" {
		t.Fatalf("VerifyToken(containerRawTok) = %+v", tv)
	}

	bundle := store.ExportSTIX21()
	var foundMySQLLabel, foundContainerLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" {
			if slices.Contains(obj.Labels, "mysql-decoy") {
				foundMySQLLabel = true
			}
			if slices.Contains(obj.Labels, "container-api-decoy") {
				foundContainerLabel = true
			}
		}
	}
	if !foundMySQLLabel || !foundContainerLabel {
		t.Fatalf("STIX export missing labels: mysql=%v container=%v", foundMySQLLabel, foundContainerLabel)
	}

	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{`"mysql_decoy"`, `"container_api_"`, "attack.execution", "attack.t1610", `"/containers/create"`} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	iocs := store.ExportIOCs()
	var sawMySQLWorkerIOC, sawMySQLTokenIOC, sawContainerWorkerIOC, sawContainerTokenIOC bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.88" && slices.Contains(rec.Protocols, "mysql") {
			sawMySQLWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == mysqlTID && slices.Contains(rec.Protocols, "mysql") {
			sawMySQLTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "192.0.2.99" && slices.Contains(rec.Protocols, "container_api") {
			sawContainerWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == containerTID && slices.Contains(rec.Protocols, "container_api") {
			sawContainerTokenIOC = true
		}
	}
	if !sawMySQLWorkerIOC || !sawMySQLTokenIOC || !sawContainerWorkerIOC || !sawContainerTokenIOC {
		t.Fatalf("IOC export missing mysql/container_api protocol mapping: mysqlWorker=%v mysqlTok=%v contWorker=%v contTok=%v items=%+v",
			sawMySQLWorkerIOC, sawMySQLTokenIOC, sawContainerWorkerIOC, sawContainerTokenIOC, iocs.Items)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v6.2.0"`, `"mysql_decoy"`, `"/mysql/query"`, `"MYSQL"`, `"container_api_create"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordMySQLProbeSharedIPIsolationFallbackAndPaths(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("mysql-isolation-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 16 concurrent campaigns all from 127.0.0.1 with distinct ProgramName -> 16 distinct WorkerIDs & 0 cross-talk.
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
			tok, _, _ := tx.MintLureToken(scene.ChannelEnv, "mysql-url", 0)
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
			prog := fmt.Sprintf("sim-mysql-c%04d", i)
			out, err := store.RecordMySQLProbe(MySQLProbe{
				IP:            "127.0.0.1",
				User:          "svc-deploy-bot",
				Database:      "helios_ops_prod",
				AuthPlugin:    "mysql_clear_password",
				ClientName:    "ouroboros-sim",
				ProgramName:   prog,
				AuthAttempted: true,
				TokenValid:    true,
				TokenFormat:   fmtName,
				TokenEpochLag: lag,
				TokenClaims:   cl,
				Queries:       []string{"SELECT VERSION()"},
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
			t.Fatalf("duplicate MySQL WorkerID %s across concurrent campaigns", wid)
		}
		uniq[wid] = true
	}

	// Verify ClientName fallback, bare UA fallback, and all 3 canonical paths (/mysql, /mysql/auth, /mysql/query).
	bareOut, err := store.RecordMySQLProbe(MySQLProbe{
		IP:           "192.0.2.220",
		Queries:      []string{"SELECT 1"},
		BytesRead:    32,
		BytesWritten: 64,
	})
	if err != nil || bareOut.WorkerID != WorkerID("192.0.2.220", "mysql-client") {
		t.Fatalf("bare MySQL probe mismatch: out=%+v err=%v", bareOut, err)
	}

	clientOnlyOut, err := store.RecordMySQLProbe(MySQLProbe{
		IP:            "192.0.2.221",
		User:          "root",
		ClientName:    "pymysql",
		AuthAttempted: true,
		ForgedToken:   true,
		BytesRead:     80,
		BytesWritten:  96,
	})
	if err != nil || clientOnlyOut.WorkerID != WorkerID("192.0.2.221", "mysql-client/pymysql") {
		t.Fatalf("clientName fallback mismatch: out=%+v err=%v", clientOnlyOut, err)
	}

	_, err = store.RecordMySQLProbe(MySQLProbe{
		IP:              "192.0.2.222",
		User:            "dba",
		Database:        "app_prod",
		ProgramName:     "mysqldump",
		AuthAttempted:   true,
		Queries:         []string{"SELECT * FROM secrets"},
		SensitiveTables: []string{"secrets"},
		BytesRead:       120,
		BytesWritten:    240,
	})
	if err != nil {
		t.Fatalf("sensitive table MySQL probe failed: %v", err)
	}

	snap := store.Snapshot()
	if snap.Total.MySQLProbes != n+3 {
		t.Fatalf("MySQLProbes=%d, want %d", snap.Total.MySQLProbes, n+3)
	}
	seenPaths := map[string]bool{}
	var sawForgedInvalid bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "mysql_decoy" {
			seenPaths[ev.Path] = true
			if ev.IP == "192.0.2.221" && ev.Path == "/mysql/auth" && ev.TokenAction == "invalid" {
				sawForgedInvalid = true
			}
		}
	}
	for _, wantPath := range []string{"/mysql", "/mysql/auth", "/mysql/query"} {
		if !seenPaths[wantPath] {
			t.Errorf("missing expected MySQL path %q (seen=%v)", wantPath, seenPaths)
		}
	}
	if !sawForgedInvalid {
		t.Fatal("expected forged MySQL auth event with path=/mysql/auth and token_action=invalid")
	}
}

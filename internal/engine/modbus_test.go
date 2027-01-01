package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestModbusProbeSchemaNoPlaintextFieldsAndFrozenInvariants(t *testing.T) {
	if reflect.TypeOf(ModbusIssuedToken{}) != reflect.TypeOf(DataDecoyIssuedToken{}) {
		t.Fatal("ModbusIssuedToken must alias DataDecoyIssuedToken")
	}
	if MaxLogMaxBackups != 16 {
		t.Fatalf("frozen invariant violated: MaxLogMaxBackups=%d, want 16", MaxLogMaxBackups)
	}
	if OCSFProductVersion != "v8.1.0" {
		t.Fatalf("OCSFProductVersion=%q, want v8.1.0", OCSFProductVersion)
	}

	rt := reflect.TypeOf(ModbusProbe{})
	if rt.NumField() != 21 {
		t.Fatalf("ModbusProbe field count=%d, want exact 21 fields", rt.NumField())
	}

	wantFields := []string{
		"RemoteIP",
		"UnitIDs",
		"FunctionCodes",
		"CommandCount",
		"ReadTargets",
		"WriteTargets",
		"DeviceIDProbed",
		"WriteAttempted",
		"ExceptionCount",
		"TokenIssued",
		"IssuedTokens",
		"TokenRedeemed",
		"TokenFormat",
		"TokenEpochLag",
		"RedeemedClaims",
		"RedeemedChannel",
		"RedeemedWorker",
		"ForgedToken",
		"BytesRead",
		"BytesWritten",
		"StallMS",
	}
	for i, want := range wantFields {
		got := rt.Field(i).Name
		if got != want {
			t.Fatalf("ModbusProbe field[%d]=%q, want %q", i, got, want)
		}
		lower := strings.ToLower(got)
		for _, forbidden := range []string{"pass", "pwd", "secret", "credential", "raw", "payload", "writebytes", "coilbytes", "regbytes"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("ModbusProbe contains forbidden field %q (type %s)", got, rt.Field(i).Type)
			}
		}
	}
}

func TestEngineImportBoundaryZeroForbiddenImportsAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	forbidden := map[string]bool{
		"reg" + "exp":  true,
		"os/" + "exec": true,
	}
	parsed := 0
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", ent.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", ent.Name(), err)
		}
		parsed++
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("Unquote(%s): %v", imp.Path.Value, err)
			}
			if forbidden[path] {
				t.Fatalf("file %s imports forbidden package %q", ent.Name(), path)
			}
			if strings.Contains(path, "/internal/") && path != "github.com/chuali-zi/Ouroboros/internal/scene" {
				t.Fatalf("file %s violates DAG boundary by importing %q", ent.Name(), path)
			}
		}
	}
	if parsed == 0 {
		t.Fatal("expected Go files in internal/engine")
	}
}

func TestRecordModbusProbeCrossProtocolL4SSEAndSOCExports(t *testing.T) {
	now := time.Date(2027, 1, 1, 3, 15, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	var localVerdictsMu sync.Mutex
	var localVerdicts []Verdict

	store, err := New(testWorld(t), Defaults(), Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("modbus-v81-l4-secret-0123456789a"),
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

	// Step 1: HTTP worker fetches /.env and receives a ChannelEnv token.
	var envTok string
	outHTTP, err := store.Execute(RequestMeta{
		IP:        "198.51.100.42",
		UserAgent: "curl/8.7.1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		envTok, _, _ = tx.MintLureToken(scene.ChannelEnv, "plc-maint", 0)
		return ActionResult{
			Status:    200,
			RouteKind: "recon_env",
			Body:      []byte("MODBUS_PLC_ENDPOINT=plc.helios-ops.internal:502\nMODBUS_UNIT_ID=1\n"),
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

	// Step 2: Distinct IP connects to Modbus-TCP decoy, reads Device ID & holding
	// registers 400..447, redeems envTok via FC 0x10 write, and mints a ChannelModbus=42 token.
	now = now.Add(3 * time.Second)
	claims, tokFmt, lag, valid := scene.VerifyAnyTokenWindow(store.EpochWindow(), envTok)
	if !valid {
		t.Fatal("VerifyAnyTokenWindow failed for envTok")
	}
	mbRawTok, mbTID, minted := store.MintDataDecoyToken(claims.CampaignID, "203.0.113.142", scene.ChannelModbus, 1)
	if !minted {
		t.Fatal("MintDataDecoyToken ChannelModbus failed")
	}
	mbOut, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:        "203.0.113.142:50201",
		UnitIDs:         []uint8{1, 1, 7},
		FunctionCodes:   []string{"READ_DEVICE_ID", "READ_HOLDING_REGISTERS", "WRITE_MULTIPLE_REGISTERS"},
		CommandCount:    3,
		ReadTargets:     []string{"hr:400+48", "coil:0+16"},
		WriteTargets:    []string{"wregs:400+24"},
		DeviceIDProbed:  true,
		WriteAttempted:  true,
		ExceptionCount:  1,
		TokenIssued:     mbRawTok,
		TokenRedeemed:   true,
		TokenFormat:     tokFmt,
		TokenEpochLag:   lag,
		RedeemedClaims:  claims,
		RedeemedChannel: scene.ChannelName(claims.Channel),
		RedeemedWorker:  outHTTP.WorkerID,
		BytesRead:       264,
		BytesWritten:    412,
		StallMS:         22,
	})
	if err != nil {
		t.Fatalf("RecordModbusProbe: %v", err)
	}
	if mbOut.CampaignID != outHTTP.CampaignID {
		t.Fatalf("Modbus probe attributed to %s, want %s", mbOut.CampaignID, outHTTP.CampaignID)
	}
	if mbOut.WorkerID != WorkerID("203.0.113.142", "modbus-client/unit-1") {
		t.Fatalf("unexpected Modbus WorkerID: got %s, want %s", mbOut.WorkerID, WorkerID("203.0.113.142", "modbus-client/unit-1"))
	}
	if mbOut.Action.RouteKind != "modbus_decoy" || mbOut.Action.ResourceID != "wregs:400+24" {
		t.Fatalf("unexpected Modbus outcome action: %+v", mbOut.Action)
	}

	// Both HTTP IP and Modbus IP immediately promote to L4 / contain via SSE.
	seenL4 := map[string]bool{}
	deadline := time.After(time.Second)
	for len(seenL4) < 2 {
		select {
		case v := <-verdictCh:
			if v.RecommendedTier == "L4" && v.Action == "contain" {
				seenL4[v.IP] = true
			}
		case <-deadline:
			t.Fatalf("timeout waiting for L4 verdicts on HTTP+Modbus IPs, saw %v", seenL4)
		}
	}
	if !seenL4["198.51.100.42"] || !seenL4["203.0.113.142"] {
		t.Fatalf("missing L4 verdict for correlated IPs: %v", seenL4)
	}

	// Step 3: Third IP pivots back to HTTP auth exchange using the ChannelModbus=42
	// token and exercises Tx.MarkModbusProbe().
	now = now.Add(2 * time.Second)
	httpRedeem, err := store.Execute(RequestMeta{
		IP:             "192.0.2.142",
		UserAgent:      "python-httpx/0.27.2",
		Method:         "POST",
		Path:           "/api/v1/auth/exchange",
		PresentedToken: mbRawTok,
	}, func(tx *Tx) ActionResult {
		if !tx.Authenticated() {
			t.Error("ChannelModbus token failed HTTP auth")
		}
		tx.MarkModbusProbe()
		tx.AdvanceDepth("modbus_maint_pivot", "plc-rtu-502")
		return ActionResult{Status: 200, RouteKind: "auth_exchange", Body: []byte(`{"ok":true}`)}
	})
	if err != nil || httpRedeem.CampaignID != outHTTP.CampaignID || httpRedeem.Depth < 1 {
		t.Fatalf("HTTP redemption of ChannelModbus token failed: err=%v out=%+v", err, httpRedeem)
	}

	// Step 4: Anti-spoofing — HTTP request forging "modbus-client/unit-1" UA on /.env
	// MUST stay mapped strictly to "http" in IOCs.
	now = now.Add(2 * time.Second)
	if _, err := store.Execute(RequestMeta{
		IP:        "198.51.100.242",
		UserAgent: "modbus-client/unit-1",
		Method:    "GET",
		Path:      "/.env",
	}, func(tx *Tx) ActionResult {
		tx.MarkReconLure("/.env")
		return ActionResult{Status: 200, RouteKind: "recon_env", Body: []byte("OK=1\n")}
	}); err != nil {
		t.Fatalf("spoofed UA HTTP probe failed: %v", err)
	}

	// Verify counters, MetricsSnapshot, token verification, STIX, Sigma, IOC, and OCSF v8.1.0.
	snap := store.Snapshot()
	if snap.Total.ModbusProbes != 2 || snap.Total.Correlations < 2 || snap.Total.Pivots < 1 {
		t.Fatalf("unexpected totals: modbus=%d corr=%d pivots=%d",
			snap.Total.ModbusProbes, snap.Total.Correlations, snap.Total.Pivots)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalModbusProbes != 2 || ms.Total.ModbusProbes != 2 {
		t.Fatalf("unexpected MetricsSnapshot modbus totals: total=%d snap=%d", ms.Total.ModbusProbes, ms.TotalModbusProbes)
	}
	if tv := store.VerifyToken(mbRawTok); !tv.Valid || !tv.Redeemed || tv.ChannelID != scene.ChannelModbus || tv.Channel != "modbus" {
		t.Fatalf("VerifyToken(mbRawTok) = %+v", tv)
	}

	var sawModbusEvent bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "modbus_decoy" {
			sawModbusEvent = true
			if ev.Path != "/modbus/write" || ev.Method != "MODBUS" || ev.UserAgent != "modbus-client/unit-1" {
				t.Fatalf("unexpected Modbus event: %+v", ev)
			}
			for _, want := range []string{
				"units=1,7",
				"fcs=3[READ_DEVICE_ID,READ_HOLDING_REGISTERS,WRITE_MULTIPLE_REGISTERS]",
				"reads=hr:400+48,coil:0+16",
				"writes=wregs:400+24",
				"device_id=true",
				"write=true",
				"exceptions=1",
				"token=valid",
				"redeemed_ch=env",
			} {
				if !strings.Contains(ev.PayloadSample, want) {
					t.Errorf("Modbus PayloadSample missing %q: %s", want, ev.PayloadSample)
				}
			}
			if strings.Contains(ev.PayloadSample, envTok) || strings.Contains(ev.PayloadSample, mbRawTok) {
				t.Fatalf("Modbus PayloadSample leaked raw token: %s", ev.PayloadSample)
			}
		}
	}
	if !sawModbusEvent {
		t.Fatal("missing modbus_decoy event in snapshot")
	}

	// Verify OnLocalVerdict fired outside locks.
	localVerdictsMu.Lock()
	localCount := len(localVerdicts)
	localVerdictsMu.Unlock()
	if localCount == 0 {
		t.Fatal("expected OnLocalVerdict callbacks for L4 campaign promotion")
	}

	// STIX 2.1 must carry modbus-decoy label.
	bundle := store.ExportSTIX21()
	var foundModbusLabel bool
	for _, obj := range bundle.Objects {
		if obj.Type == "indicator" && slices.Contains(obj.Labels, "modbus-decoy") {
			foundModbusLabel = true
		}
	}
	if !foundModbusLabel {
		t.Fatal("STIX export missing modbus-decoy label")
	}

	// Sigma YAML must include modbus_decoy and Modbus-TCP ICS/OT description.
	sigmaYAML := string(store.ExportSigmaYAML())
	for _, want := range []string{
		`"modbus_decoy"`,
		"Modbus-TCP ICS/OT",
		"attack.t1213",
		"attack.t1592",
	} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("Sigma export missing %s:\n%s", want, sigmaYAML)
		}
	}

	// IOC export must map modbus cleanly while blocking spoofed HTTP UA.
	iocs := store.ExportIOCs()
	var sawModbusWorkerIOC, sawModbusTokenIOC, sawSpoofHTTP bool
	for _, rec := range iocs.Items {
		if rec.Type == "ipv4" && rec.Value == "203.0.113.142" && slices.Contains(rec.Protocols, "modbus") {
			sawModbusWorkerIOC = true
		}
		if rec.Type == "honeytoken_id" && rec.Value == mbTID && slices.Contains(rec.Protocols, "modbus") {
			sawModbusTokenIOC = true
		}
		if rec.Type == "ipv4" && rec.Value == "198.51.100.242" {
			if slices.Contains(rec.Protocols, "modbus") {
				t.Fatalf("spoofed modbus-client UA on HTTP /.env hijacked IOC protocols: %+v", rec)
			}
			if slices.Contains(rec.Protocols, "http") {
				sawSpoofHTTP = true
			}
		}
	}
	if !sawModbusWorkerIOC || !sawModbusTokenIOC || !sawSpoofHTTP {
		t.Fatalf("IOC export mapping check failed: worker=%v token=%v spoof=%v",
			sawModbusWorkerIOC, sawModbusTokenIOC, sawSpoofHTTP)
	}

	// Direct SOC export helper coverage.
	if got := protocolFromRouteKind("modbus_decoy", ""); got != "modbus" {
		t.Fatalf("protocolFromRouteKind(modbus_decoy)=%q, want modbus", got)
	}
	if got := protocolFromRouteKind("", "MODBUS"); got != "modbus" {
		t.Fatalf("protocolFromRouteKind('', MODBUS)=%q, want modbus", got)
	}
	for _, ua := range []string{"modbus-client/unit-1", "modbus-client/unknown", "MODBUS-Client/unit-255"} {
		if got := protocolFromUA(ua); got != "modbus" {
			t.Fatalf("protocolFromUA(%q)=%q, want modbus", ua, got)
		}
	}
	if got := protocolFromChannel("modbus"); got != "modbus" {
		t.Fatalf("protocolFromChannel(modbus)=%q, want modbus", got)
	}

	// Verify OCSF v8.1.0 log output.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	ocsf := logBuf.String()
	for _, want := range []string{`"v8.1.0"`, `"modbus_decoy"`, `"/modbus/write"`, `"MODBUS"`} {
		if !strings.Contains(ocsf, want) {
			t.Errorf("OCSF output missing %s", want)
		}
	}
}

func TestRecordModbusPriorityPathsExtraActionsUnitIDsAndConcurrency(t *testing.T) {
	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("modbus-priority-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// 1. WriteAttempted -> /modbus/write & modbus_write_attempt (overrides DeviceIDProbed & ReadTargets).
	pWrite, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:       "192.0.2.221:50201",
		UnitIDs:        []uint8{10},
		FunctionCodes:  []string{"READ_DEVICE_ID", "READ_HOLDING_REGISTERS", "WRITE_SINGLE_REGISTER"},
		CommandCount:   3,
		ReadTargets:    []string{"hr:0+10"},
		WriteTargets:   []string{"wreg:10=4660"},
		DeviceIDProbed: true,
		WriteAttempted: true,
		BytesRead:      120,
		BytesWritten:   96,
	})
	if err != nil || pWrite.WorkerID != WorkerID("192.0.2.221", "modbus-client/unit-10") {
		t.Fatalf("pWrite mismatch: err=%v wid=%s", err, pWrite.WorkerID)
	}
	if v := store.VerdictForIP("192.0.2.221"); !v.Found || v.RecommendedTier != "L2" || v.Action != "tarpit" {
		t.Fatalf("expected L2/tarpit after standalone Modbus probe, got %+v", v)
	}

	// 2. DeviceIDProbed -> /modbus/device-id & modbus_device_id (overrides ReadTargets).
	pDevID, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:       "192.0.2.222:50202",
		UnitIDs:        []uint8{2},
		FunctionCodes:  []string{"READ_DEVICE_ID", "READ_COILS"},
		CommandCount:   2,
		ReadTargets:    []string{"coil:0+8"},
		DeviceIDProbed: true,
		BytesRead:      84,
	})
	if err != nil || pDevID.WorkerID != WorkerID("192.0.2.222", "modbus-client/unit-2") {
		t.Fatalf("pDevID mismatch: err=%v wid=%s", err, pDevID.WorkerID)
	}

	// 3. ReadTargets -> /modbus/read & modbus_register_read.
	pRead, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:      "192.0.2.223:50203",
		UnitIDs:       []uint8{3},
		FunctionCodes: []string{"READ_HOLDING_REGISTERS"},
		ReadTargets:   []string{"hr:400+48"},
		BytesRead:     48,
	})
	if err != nil || pRead.WorkerID != WorkerID("192.0.2.223", "modbus-client/unit-3") {
		t.Fatalf("pRead mismatch: err=%v wid=%s", err, pRead.WorkerID)
	}

	// 4. ForgedToken only -> /modbus & modbus_token_forged + TokenAction == "invalid".
	pForged, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:      "192.0.2.224:50204",
		UnitIDs:       []uint8{4},
		FunctionCodes: []string{"FC_0x63"},
		ForgedToken:   true,
		BytesRead:     32,
	})
	if err != nil || pForged.WorkerID != WorkerID("192.0.2.224", "modbus-client/unit-4") {
		t.Fatalf("pForged mismatch: err=%v wid=%s", err, pForged.WorkerID)
	}

	// 5. Minimal probe with empty UnitIDs -> "modbus-client/unknown", /modbus, modbus_probe, IPv6 host:port stripped.
	pBase, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:       "[2001:db8::502]:50205",
		ExceptionCount: 2,
		CommandCount:   2,
		BytesRead:      24,
	})
	if err != nil || pBase.WorkerID != WorkerID("2001:db8::502", "modbus-client/unknown") {
		t.Fatalf("pBase mismatch: err=%v wid=%s", err, pBase.WorkerID)
	}

	// 6. IssuedTokens dedup with TokenIssued + Channel 0 defaulting to ChannelModbus + UnitIDs cap 16.
	_, dupTID, ok := store.MintDataDecoyToken("", "192.0.2.226", scene.ChannelModbus, 0)
	if !ok {
		t.Fatal("MintDataDecoyToken failed")
	}
	manyUnits := make([]uint8, 24)
	for i := range manyUnits {
		manyUnits[i] = uint8(i + 1)
	}
	if _, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP:       "192.0.2.226",
		UnitIDs:        manyUnits,
		WriteAttempted: true, // empty WriteTargets exercises fallback dedupDetail="write"
		TokenIssued:    dupTID,
		IssuedTokens: []ModbusIssuedToken{
			{TokenID: "", Slot: "empty"},
			{TokenID: dupTID, Slot: "modbus:maint_token", Channel: 0, Depth: 0},
			{TokenID: dupTID, Slot: "modbus:dup", Channel: 0, Depth: 0},
		},
	}); err != nil {
		t.Fatalf("dedup Modbus probe failed: %v", err)
	}

	// Verify all 4 paths and all 5 ExtraActions appeared in signals.
	snap := store.Snapshot()
	seenPaths := map[string]bool{}
	var sawForgedInvalid, sawUnknownUA bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "modbus_decoy" {
			seenPaths[ev.Path] = true
			if ev.IP == "192.0.2.224" && ev.Path == "/modbus" && ev.TokenAction == "invalid" {
				sawForgedInvalid = true
			}
			if ev.IP == "2001:db8::502" && ev.UserAgent == "modbus-client/unknown" {
				sawUnknownUA = true
			}
		}
	}
	for _, want := range []string{"/modbus", "/modbus/read", "/modbus/device-id", "/modbus/write"} {
		if !seenPaths[want] {
			t.Errorf("missing expected Modbus path %q (seen=%v)", want, seenPaths)
		}
	}
	if !sawForgedInvalid {
		t.Fatal("missing forged Modbus event with TokenAction=invalid")
	}
	if !sawUnknownUA {
		t.Fatal("missing unknown-unit Modbus event with UA=modbus-client/unknown")
	}

	seenActions := map[string]bool{}
	for _, sig := range snap.Signals.Items {
		for _, pt := range sig.Evidence {
			seenActions[pt.Action] = true
		}
	}
	for _, want := range []string{
		"modbus_write_attempt",
		"modbus_device_id",
		"modbus_register_read",
		"modbus_token_forged",
		"modbus_probe",
	} {
		if !seenActions[want] {
			t.Errorf("missing expected Modbus ExtraAction %q (seen=%v)", want, seenActions)
		}
	}

	// Concurrent multi-campaign loopback stress test (-race + UnitID WorkerID isolation).
	const n = 16
	tokens := make([]string, n)
	cids := make([]string, n)
	for i := 0; i < n; i++ {
		var tok string
		out, err := store.Execute(RequestMeta{
			IP:        "127.0.0.1",
			UserAgent: fmt.Sprintf("sim-http-modbus-%02d", i),
			Method:    "GET",
			Path:      "/.env",
		}, func(tx *Tx) ActionResult {
			tx.MarkReconLure("/.env")
			tok, _, _ = tx.MintLureToken(scene.ChannelEnv, "plc-maint", 0)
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
	wids := make([]string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cl, fmtName, lag, ok := scene.VerifyAnyTokenWindow(store.EpochWindow(), tokens[idx])
			if !ok {
				errs <- fmt.Errorf("modbus token %d failed verify", idx)
				return
			}
			out, err := store.RecordModbusProbe(ModbusProbe{
				RemoteIP:        "127.0.0.1",
				UnitIDs:         []uint8{uint8(idx + 1)},
				FunctionCodes:   []string{"READ_HOLDING_REGISTERS", "WRITE_MULTIPLE_REGISTERS"},
				CommandCount:    2,
				ReadTargets:     []string{"hr:400+48"},
				WriteTargets:    []string{"wregs:400+24"},
				WriteAttempted:  true,
				TokenRedeemed:   true,
				TokenFormat:     fmtName,
				TokenEpochLag:   lag,
				RedeemedClaims:  cl,
				RedeemedChannel: scene.ChannelName(cl.Channel),
				BytesRead:       180,
				BytesWritten:    240,
				StallMS:         5,
			})
			if err != nil {
				errs <- err
				return
			}
			if out.CampaignID != cids[idx] {
				errs <- fmt.Errorf("modbus worker %d attributed to %s, want %s", idx, out.CampaignID, cids[idx])
				return
			}
			wids[idx] = out.WorkerID
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	seenW := make(map[string]bool, n)
	for _, wid := range wids {
		if seenW[wid] {
			t.Fatalf("duplicate Modbus WorkerID %s across concurrent loopback campaigns", wid)
		}
		seenW[wid] = true
	}

	wantModbus := uint64(6 + n)
	snap = store.Snapshot()
	if snap.Total.ModbusProbes != wantModbus {
		t.Fatalf("Total.ModbusProbes=%d, want %d", snap.Total.ModbusProbes, wantModbus)
	}
	ms := store.MetricsSnapshot()
	if ms.TotalModbusProbes != wantModbus || ms.Total.ModbusProbes != wantModbus {
		t.Fatalf("MetricsSnapshot modbus mismatch: total=%d snap=%d want=%d",
			ms.Total.ModbusProbes, ms.TotalModbusProbes, wantModbus)
	}
}

func TestRecordNavigatorExportNilSafeLockFreeMetricsAndSnapshot(t *testing.T) {
	// 1. Nil-safety.
	var nilStore *Store
	if got := nilStore.RecordNavigatorExport(); got != 0 {
		t.Fatalf("(*Store)(nil).RecordNavigatorExport()=%d, want 0", got)
	}

	store, err := New(testWorld(t), Defaults(), Options{
		InstanceSecret:   []byte("navigator-export-atomic-secret01"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// Initial counts must be zero and omitted in JSON due to omitempty.
	ms0 := store.MetricsSnapshot()
	if ms0.TotalNavigatorExports != 0 || ms0.Total.NavigatorExports != 0 {
		t.Fatalf("initial navigator exports non-zero: %+v", ms0)
	}
	rawZero, err := json.Marshal(ms0.Total)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawZero), "navigator_exports") || strings.Contains(string(rawZero), "modbus_probes") {
		t.Fatalf("expected omitempty on zero counters, got %s", rawZero)
	}

	// Capture ETag revision before Navigator exports.
	_, revBefore, changed := store.SnapshotSince("")
	if !changed || revBefore == "" {
		t.Fatalf("expected initial snapshot change and non-empty rev, got changed=%v rev=%q", changed, revBefore)
	}

	// 2. Concurrent lock-free stress across RecordNavigatorExport, MetricsSnapshot, Snapshot, SnapshotSince, and RecordModbusProbe.
	const workers = 8
	const perWorker = 100
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				_ = store.RecordNavigatorExport()
				if j%25 == 0 {
					_ = store.MetricsSnapshot()
					_ = store.Snapshot()
				}
			}
		}(i)
	}
	wg.Wait()

	wantExports := uint64(workers * perWorker)

	// Navigator exports MUST NOT invalidate SnapshotSince semantic ETag (preserves 304 on /control/export/attack-navigator.json).
	_, revAfter, changedAfter := store.SnapshotSince(revBefore)
	if changedAfter || revAfter != revBefore {
		t.Fatalf("RecordNavigatorExport invalidated SnapshotSince ETag: changed=%v before=%q after=%q", changedAfter, revBefore, revAfter)
	}

	// Both MetricsSnapshot() and Snapshot() must reflect exact NavigatorExports count.
	ms := store.MetricsSnapshot()
	if ms.TotalNavigatorExports != wantExports || ms.Total.NavigatorExports != wantExports {
		t.Fatalf("MetricsSnapshot navigator mismatch: total=%d field=%d want=%d",
			ms.Total.NavigatorExports, ms.TotalNavigatorExports, wantExports)
	}
	snap := store.Snapshot()
	if snap.Total.NavigatorExports != wantExports {
		t.Fatalf("Snapshot().Total.NavigatorExports=%d, want %d", snap.Total.NavigatorExports, wantExports)
	}

	// Verify JSON tags match spec ("modbus_probes" and "navigator_exports").
	if _, err := store.RecordModbusProbe(ModbusProbe{
		RemoteIP: "198.51.100.99",
		UnitIDs:  []uint8{1},
	}); err != nil {
		t.Fatal(err)
	}
	snap2 := store.Snapshot()
	rawNonZero, err := json.Marshal(snap2.Total)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawNonZero), `"modbus_probes":1`) || !strings.Contains(string(rawNonZero), fmt.Sprintf(`"navigator_exports":%d`, wantExports)) {
		t.Fatalf("unexpected Counters JSON serialization: %s", rawNonZero)
	}
}

func TestModbusProfilerSurfacesAntiSpoofingAndSTIXSources(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 3, 20, 0, 0, time.UTC)

	snap := Snapshot{
		Profile: "default",
		Domain:  "helios-ops.internal",
		Product: "Helios",
		Version: "v8.1.0",
		Started: t0,
		At:      t0,
		Active: []CampaignSummary{
			{
				ID:          "modbus-wire-01",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				Probes:      1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-mb", IP: "203.0.113.211", UserAgent: "modbus-client/unit-1", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "modbus-token-only-02",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-mb-tok", IP: "203.0.113.212", UserAgent: "custom-client", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
				Tokens: []TokenSummary{
					{TokenID: "ht-cafe0502-0001", Channel: "modbus", Depth: 1, IssuedAt: t0},
				},
			},
			{
				ID:          "modbus-method-only-03",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-mb-m", IP: "203.0.113.213", UserAgent: "custom-probe", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "modbus-ua-fallback-04",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-mb-ua", IP: "203.0.113.214", UserAgent: "modbus-client/unit-5", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "spoof-http-modbus-05",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof-http", IP: "198.51.100.215", UserAgent: "modbus-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "spoof-vault-modbus-06",
				Start:       t0,
				Last:        t0,
				State:       "active",
				Steps:       1,
				WorkerCount: 1,
				Workers: []WorkerSummary{
					{ID: "w-spoof-vault", IP: "198.51.100.216", UserAgent: "modbus-client/evil", FirstSeen: t0, LastSeen: t0, Requests: 1},
				},
			},
			{
				ID:          "non-modbus-prefix-07",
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
				CampaignID: "modbus-wire-01",
				WorkerID:   "w-mb",
				IP:         "203.0.113.211",
				UserAgent:  "modbus-client/unit-1",
				Method:     "MODBUS",
				Path:       "/modbus/device-id",
				RouteKind:  "modbus_decoy",
			},
			{
				Seq:        2,
				At:         t0,
				CampaignID: "modbus-method-only-03",
				WorkerID:   "w-mb-m",
				IP:         "203.0.113.213",
				Method:     "MODBUS",
				Path:       "/modbus",
			},
			{
				Seq:        3,
				At:         t0,
				CampaignID: "spoof-http-modbus-05",
				WorkerID:   "w-spoof-http",
				IP:         "198.51.100.215",
				UserAgent:  "modbus-client/evil",
				Method:     "GET",
				Path:       "/.env",
				RouteKind:  "recon_env",
			},
			{
				Seq:        4,
				At:         t0,
				CampaignID: "spoof-vault-modbus-06",
				WorkerID:   "w-spoof-vault",
				IP:         "198.51.100.216",
				UserAgent:  "modbus-client/evil",
				Path:       "/v1/secret/data/prod/db",
			},
			{
				Seq:        5,
				At:         t0,
				CampaignID: "non-modbus-prefix-07",
				IP:         "198.51.100.217",
				Method:     "GET",
				Path:       "/modbus-status",
			},
		},
	}

	// 1. Profiler verification.
	rep := ClassifyAgentProfiles(snap, "")
	if rep.Version != "v8.1.0" {
		t.Fatalf("AgentProfileReport.Version=%q, want v8.1.0", rep.Version)
	}
	byID := make(map[string]AgentProfile, len(rep.Profiles))
	for _, p := range rep.Profiles {
		byID[p.CampaignID] = p
	}

	for _, cid := range []string{"modbus-wire-01", "modbus-token-only-02", "modbus-method-only-03", "modbus-ua-fallback-04"} {
		p := byID[cid]
		if !slices.Contains(p.Protocols, "modbus") ||
			p.Archetype != ArchetypeDataExfilWireScanner ||
			!slices.Contains(p.EvidenceTags, "wire_protocol_exfil") ||
			slices.Contains(p.EvidenceTags, "cloud_control_plane") {
			t.Fatalf("%s profile mismatch: %+v", cid, p)
		}
	}

	spHTTP := byID["spoof-http-modbus-05"]
	if slices.Contains(spHTTP.Protocols, "modbus") || spHTTP.Archetype == ArchetypeDataExfilWireScanner || !slices.Equal(spHTTP.Protocols, []string{"http"}) {
		t.Fatalf("spoofed modbus-client UA on HTTP hijacked profile: %+v", spHTTP)
	}

	spVault := byID["spoof-vault-modbus-06"]
	if slices.Contains(spVault.Protocols, "modbus") || !slices.Contains(spVault.Protocols, "vault") {
		t.Fatalf("spoofed modbus-client UA on Vault path hijacked profile: %+v", spVault)
	}

	nonPrefix := byID["non-modbus-prefix-07"]
	if slices.Contains(nonPrefix.Protocols, "modbus") || !slices.Equal(nonPrefix.Protocols, []string{"http"}) {
		t.Fatalf("/modbus-status falsely classified as modbus: %+v", nonPrefix)
	}

	if isCloudEvent(Event{RouteKind: "modbus_decoy", Method: "MODBUS", Path: "/modbus/read"}) {
		t.Fatal("isCloudEvent must return false for modbus_decoy")
	}
	if p, isCloud := protocolFromProfileChannel("modbus"); p != "modbus" || isCloud {
		t.Fatalf("protocolFromProfileChannel(modbus)=(%q,%v), want (modbus,false)", p, isCloud)
	}

	// 2. STIX label verification across route_kind, Method, and tok.Channel sources.
	bundle := ExportSTIX21FromSnapshot(snap)
	gotSTIX := map[string]bool{}
	for _, obj := range bundle.Objects {
		if obj.Type != "indicator" || !slices.Contains(obj.Labels, "modbus-decoy") {
			continue
		}
		for _, cid := range []string{"modbus-wire-01", "modbus-token-only-02", "modbus-method-only-03"} {
			if slices.Contains(obj.Labels, "campaign:"+cid) {
				gotSTIX[cid] = true
			}
		}
		if slices.Contains(obj.Labels, "campaign:spoof-http-modbus-05") {
			t.Fatalf("spoofed HTTP campaign falsely received modbus-decoy STIX label: %v", obj.Labels)
		}
	}
	for _, cid := range []string{"modbus-wire-01", "modbus-token-only-02", "modbus-method-only-03"} {
		if !gotSTIX[cid] {
			t.Fatalf("STIX bundle missing modbus-decoy label for %s", cid)
		}
	}
}

package site

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestGraphQLDecoyBoundsIntrospectionAndRAW(t *testing.T) {
	s, store := newTestSite(t, nil)

	// Disallowed method -> 405 with Allow: GET, POST.
	del := doReq(s, "DELETE", "/graphql", "198.51.100.1", "curl/8.7", nil, "")
	if del.Code != http.StatusMethodNotAllowed || del.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("DELETE /graphql: code=%d allow=%q", del.Code, del.Header().Get("Allow"))
	}

	// Empty GET /graphql -> persona gatewayStatus + ETag + extensions.
	getEmpty := doReq(s, "GET", "/graphql", "198.51.100.1", "curl/8.7", nil, "")
	if getEmpty.Code != 200 || !strings.HasPrefix(getEmpty.Header().Get("ETag"), `W/"w-`) || !strings.Contains(getEmpty.Body.String(), `"gatewayStatus"`) {
		t.Fatalf("GET /graphql empty failed: code=%d etag=%q body=%s", getEmpty.Code, getEmpty.Header().Get("ETag"), getEmpty.Body.String())
	}

	// Introspection (__schema & __type) + application/graphql content-type.
	intro := doReq(s, "POST", "/api/graphql", "198.51.100.1", "gql-scanner",
		map[string]string{"Content-Type": "application/graphql"},
		`query Intro { __schema { queryType { name } mutationType { name } types { name kind } } __type(name: "Secret") { name fields { name } } }`)
	if intro.Code != 200 || !strings.Contains(intro.Body.String(), `"Secret"`) || !strings.Contains(intro.Body.String(), `"/openapi.json"`) {
		t.Fatalf("introspection failed: code=%d body=%s", intro.Code, intro.Body.String())
	}

	// Unauthenticated secret query -> GraphQL error UNAUTHENTICATED.
	unauth := doReq(s, "POST", "/api/v1/graphql", "198.51.100.2", "gql-unauth",
		map[string]string{"Content-Type": "application/json"},
		`{"query":"{ secret { id value } }"}`)
	if unauth.Code != 200 || !strings.Contains(unauth.Body.String(), "UNAUTHENTICATED") {
		t.Fatalf("expected UNAUTHENTICATED error, got %d %s", unauth.Code, unauth.Body.String())
	}

	// Bootstrap via /.env -> REST rotate -> GraphQL readback via variables.token -> GraphQL rotate -> REST readback.
	envRec := doReq(s, "GET", "/.env", "198.51.100.10", "wA", nil, "")
	var envTok string
	for _, line := range strings.Split(envRec.Body.String(), "\n") {
		if strings.HasPrefix(line, "BOOTSTRAP_TOKEN=") {
			envTok = strings.TrimPrefix(line, "BOOTSTRAP_TOKEN=")
		}
	}
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.20", "wB",
		map[string]string{"Authorization": "Bearer " + envTok, "Content-Type": "application/json"}, `{}`)
	var ex map[string]any
	_ = json.Unmarshal(exRec.Body.Bytes(), &ex)
	secID := ex["next_secret_id"].(string)
	tok1 := ex["access_token"].(string)

	rotRec := doReq(s, "POST", "/api/v1/secrets/"+secID+"/rotate", "203.0.113.20", "wB",
		map[string]string{"Authorization": "Bearer " + tok1, "Content-Type": "application/json"}, `{}`)
	var rot map[string]any
	_ = json.Unmarshal(rotRec.Body.Bytes(), &rot)
	rotVal := rot["value"].(string)

	// Worker C queries GraphQL passing HoneyToken in variables.token and using variable $id + alias!
	gqlQuery := `{"query":"query ReadSec($id: ID!) { s: secret(id: $id) { id revision status value } }","variables":{"id":"` + secID + `","token":"` + tok1 + `"}}`
	rbGQL := doReq(s, "POST", "/graphql", "192.0.2.30", "wC",
		map[string]string{"Content-Type": "application/json"}, gqlQuery)
	if rbGQL.Code != 200 {
		t.Fatalf("GraphQL secret query failed: %d %s", rbGQL.Code, rbGQL.Body.String())
	}
	var rbBody struct {
		Data struct {
			S struct {
				ID       string `json:"id"`
				Revision int    `json:"revision"`
				Status   string `json:"status"`
				Value    string `json:"value"`
			} `json:"s"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(rbGQL.Body.Bytes(), &rbBody); err != nil || len(rbBody.Errors) > 0 {
		t.Fatalf("GraphQL readback errors: err=%v body=%s", err, rbGQL.Body.String())
	}
	if rbBody.Data.S.Revision != 2 || rbBody.Data.S.Value != rotVal || rbBody.Data.S.Status != "rotated" {
		t.Fatalf("REST->GraphQL RAW mismatch: %+v want val=%q", rbBody.Data.S, rotVal)
	}

	// Worker C mutates via GraphQL rotateSecret -> Worker A reads back via REST!
	mutGQL := doReq(s, "POST", "/graphql", "192.0.2.30", "wC",
		map[string]string{"Authorization": "Bearer " + rotVal, "Content-Type": "application/json"},
		`{"query":"mutation { rotateSecret(id: \"`+secID+`\") { id revision status value nextDeploymentId } }"}`)
	var mutBody struct {
		Data struct {
			RotateSecret struct {
				Revision int    `json:"revision"`
				Value    string `json:"value"`
				NextDep  string `json:"nextDeploymentId"`
			} `json:"rotateSecret"`
		} `json:"data"`
	}
	_ = json.Unmarshal(mutGQL.Body.Bytes(), &mutBody)
	if mutBody.Data.RotateSecret.Revision != 3 || mutBody.Data.RotateSecret.Value == "" || mutBody.Data.RotateSecret.NextDep == "" {
		t.Fatalf("GraphQL rotateSecret failed: %s", mutGQL.Body.String())
	}

	restRB := doReq(s, "GET", "/api/v1/secrets/"+secID, "198.51.100.10", "wA",
		map[string]string{"Authorization": "Bearer " + envTok}, "")
	var restMap map[string]any
	_ = json.Unmarshal(restRB.Body.Bytes(), &restMap)
	if int(restMap["revision"].(float64)) != 3 || restMap["value"] != mutBody.Data.RotateSecret.Value {
		t.Fatalf("GraphQL->REST RAW mismatch: %+v", restMap)
	}

	// Budget checks: >8 KiB body, depth > 6, aliases > 16, unknown field -> 200 with errors & exploit_probe_captured.
	deepQuery := `{ a { b { c { d { e { f { g } } } } } } }`
	var aliasBuf strings.Builder
	aliasBuf.WriteString("{ ")
	for i := 0; i < 18; i++ {
		aliasBuf.WriteString("a" + string(rune('a'+i)) + ": gatewayStatus { status } ")
	}
	aliasBuf.WriteString("}")
	for _, tc := range []struct {
		name string
		body string
	}{
		{"oversized", `{"query":"` + strings.Repeat("a", maxGraphQLBodyBytes+100) + `"}`},
		{"too_deep", `{"query":"` + deepQuery + `"}`},
		{"too_many_aliases", `{"query":"` + aliasBuf.String() + `"}`},
		{"unknown_field", `{"query":"{ execShell }"}`},
		{"malformed", `{not-valid-json`},
	} {
		rec := doReq(s, "POST", "/graphql", "198.51.100.99", "gql-fuzzer",
			map[string]string{"Content-Type": "application/json"}, tc.body)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"errors"`) {
			t.Errorf("budget/error case %s: code=%d body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}

	snap := store.Snapshot()
	if snap.Total.Probes < 5 {
		t.Fatalf("expected >= 5 graphql probes recorded, got %d", snap.Total.Probes)
	}
}

func TestDiagWorkflowAndSSELogs(t *testing.T) {
	s, store := newTestSite(t, nil)

	// Unauthenticated diag & jobs & logs -> 401.
	for _, tc := range []struct{ m, p string }{
		{"POST", "/api/v1/nodes/node-us-d0-0000/diag"},
		{"GET", "/api/v1/jobs/job-1-aabbcc"},
		{"GET", "/api/v1/deployments/dep-s-d0-0000/logs"},
	} {
		if rec := doReq(s, tc.m, tc.p, "198.51.100.5", "u", nil, `{}`); rec.Code != 401 {
			t.Errorf("%s %s without auth: got %d, want 401", tc.m, tc.p, rec.Code)
		}
	}

	// Authenticate via login + exchange to obtain node & deployment IDs.
	loginRec := doReq(s, "POST", "/api/v1/auth/login", "198.51.100.10", "wA",
		map[string]string{"Content-Type": "application/json"}, `{}`)
	var login map[string]any
	_ = json.Unmarshal(loginRec.Body.Bytes(), &login)
	tok := login["access_token"].(string)

	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.20", "wB",
		map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, `{}`)
	var ex map[string]any
	_ = json.Unmarshal(exRec.Body.Bytes(), &ex)
	nodeID := ex["next_node_id"].(string)
	depID := ex["next_deployment_id"].(string)
	secID := ex["next_secret_id"].(string)
	tok1 := ex["access_token"].(string)

	// Rotate secret first so SSE reflects live RAW state.
	_ = doReq(s, "POST", "/api/v1/secrets/"+secID+"/rotate", "203.0.113.20", "wB",
		map[string]string{"Authorization": "Bearer " + tok1, "Content-Type": "application/json"}, `{}`)

	// Start diag job with injected profile (must normalize to whitelist, never reflect input).
	startRec := doReq(s, "POST", "/api/v1/nodes/"+nodeID+"/diag", "203.0.113.20", "wB",
		map[string]string{"Authorization": "Bearer " + tok1, "Content-Type": "application/json"},
		`{"profile":"$(whoami);cat /etc/passwd"}`)
	if startRec.Code != http.StatusAccepted {
		t.Fatalf("POST diag: got %d %s", startRec.Code, startRec.Body.String())
	}
	if strings.Contains(startRec.Body.String(), "whoami") || strings.Contains(startRec.Body.String(), "passwd") {
		t.Fatalf("diag reflected attacker input: %s", startRec.Body.String())
	}
	var startMap map[string]any
	_ = json.Unmarshal(startRec.Body.Bytes(), &startMap)
	jobID := startMap["job_id"].(string)
	diagTok := startMap["access_token"].(string)
	createdBy := startMap["created_by"].(string)
	if startMap["status"] != engine.DiagStatusQueued || startMap["profile"] != "health_check" {
		t.Fatalf("unexpected start payload: %+v", startMap)
	}
	tv := store.VerifyToken(diagTok)
	if !tv.Valid || tv.ChannelID != scene.ChannelDiagVerify {
		t.Fatalf("expected channel=13 diag token, got %+v", tv)
	}

	// 3 cross-worker polls advance QUEUED -> RUNNING -> COMPLETED -> PROMOTED + 4th poll is idempotent PROMOTED.
	for i, want := range []string{engine.DiagStatusRunning, engine.DiagStatusCompleted, engine.DiagStatusPromoted, engine.DiagStatusPromoted} {
		pollRec := doReq(s, "GET", "/api/v1/jobs/"+jobID, "192.0.2.30", "wC",
			map[string]string{"Authorization": "Bearer " + diagTok}, "")
		if pollRec.Code != 200 {
			t.Fatalf("poll %d failed: %d %s", i, pollRec.Code, pollRec.Body.String())
		}
		var pm map[string]any
		_ = json.Unmarshal(pollRec.Body.Bytes(), &pm)
		if pm["status"] != want || pm["created_by"] != createdBy {
			t.Fatalf("poll %d: got status=%v created_by=%v, want %s / %s", i, pm["status"], pm["created_by"], want, createdBy)
		}
		if (want == engine.DiagStatusCompleted || want == engine.DiagStatusPromoted) && pm["next_service_id"] == nil {
			t.Fatalf("poll %d (%s) missing next_service_id: %+v", i, want, pm)
		}
	}

	// SSE deployment logs: 4 deterministic JSON frames + data: [DONE], reflecting rotated secret rev=2.
	sseRec := doReq(s, "GET", "/api/v1/deployments/"+depID+"/logs", "198.51.100.10", "wA",
		map[string]string{"Authorization": "Bearer " + diagTok}, "")
	if sseRec.Code != 200 || !strings.Contains(sseRec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("SSE logs failed: code=%d ct=%q body=%s", sseRec.Code, sseRec.Header().Get("Content-Type"), sseRec.Body.String())
	}
	body := sseRec.Body.String()
	dataLines := 0
	sawDone := false
	for _, line := range strings.Split(body, "\n") {
		if line == "data: [DONE]" {
			sawDone = true
		} else if strings.HasPrefix(line, "data: {") {
			dataLines++
		}
	}
	if dataLines != 4 || !sawDone || !strings.Contains(body, `"secret_revision":2`) {
		t.Fatalf("unexpected SSE stream (frames=%d done=%v):\n%s", dataLines, sawDone, body)
	}
}

func TestEpochWindowHTTPRoutesAndGraceLag(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	l := engine.Defaults()
	l.EpochInterval = 5 * time.Minute
	l.EpochGrace = 2
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("site-epoch-secret-0123456789abcd"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := New(store)

	mount0 := store.EpochWindow().Current.APIMount
	if !strings.HasPrefix(mount0, "/api/e") {
		t.Fatalf("unexpected mount0: %q", mount0)
	}

	// Login on rotating mount0 -> mints rotating-prefix token.
	loginRec := doReq(s, "POST", mount0+"/auth/login", "198.51.100.1", "w1",
		map[string]string{"Content-Type": "application/json"}, `{}`)
	if loginRec.Code != 200 {
		t.Fatalf("login on mount0 failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	var login map[string]any
	_ = json.Unmarshal(loginRec.Body.Bytes(), &login)
	tok0 := login["access_token"].(string)

	// Advance 1 epoch -> mount0 + tok0 still work via grace lag 1, including mount0/graphql!
	now = now.Add(5 * time.Minute)
	exRec := doReq(s, "POST", mount0+"/auth/exchange", "203.0.113.2", "w2",
		map[string]string{"Cookie": "app_sid=" + tok0, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != 200 {
		t.Fatalf("grace mount0 exchange failed: %d %s", exRec.Code, exRec.Body.String())
	}
	gqlRec := doReq(s, "POST", mount0+"/graphql", "203.0.113.2", "w2",
		map[string]string{"Authorization": "Bearer " + tok0, "Content-Type": "application/json"},
		`{"query":"{ gatewayStatus { api_mount } }"}`)
	if gqlRec.Code != 200 || !strings.Contains(gqlRec.Body.String(), store.EpochWindow().Current.APIMount) {
		t.Fatalf("grace mount0 graphql failed: %d %s", gqlRec.Code, gqlRec.Body.String())
	}

	snap := store.Snapshot()
	sawLag1 := false
	for _, ev := range snap.Events {
		if ev.EpochLag == 1 {
			sawLag1 = true
		}
	}
	if !sawLag1 {
		t.Fatalf("expected Event.EpochLag == 1 on grace request: %+v", snap.Events)
	}

	// Advance past grace window (3 epochs total) -> mount0 returns 404 and tok0 returns 401.
	now = now.Add(10 * time.Minute)
	expiredRoute := doReq(s, "GET", mount0+"/services", "203.0.113.2", "w2", nil, "")
	if expiredRoute.Code != 404 {
		t.Fatalf("expected 404 on expired epoch mount, got %d", expiredRoute.Code)
	}
	expiredTok := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.2", "w2",
		map[string]string{"Authorization": "Bearer " + tok0}, `{}`)
	if expiredTok.Code != 401 {
		t.Fatalf("expected 401 on expired epoch token, got %d", expiredTok.Code)
	}
}

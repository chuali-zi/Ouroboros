package site

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func TestDeepGitReconAndChannelGitCommitRedemption(t *testing.T) {
	s, store := newTestSite(t, nil)
	ip := "198.51.100.61"
	ua := "git-dumper/2.0"

	// /.git/config remains served by section A with ChannelGit=2.
	cfgRec := doReq(s, "GET", "/.git/config", ip, ua, nil, "")
	if cfgRec.Code != http.StatusOK || !strings.Contains(cfgRec.Body.String(), "https://svc-ci:hlk_") {
		t.Fatalf("GET /.git/config: code=%d body=%s", cfgRec.Code, cfgRec.Body.String())
	}

	// All 6 Deep Git Recon endpoints work on GET and HEAD, deterministically.
	headRec := doReq(s, "GET", "/.git/HEAD", ip, ua, nil, "")
	if headRec.Code != http.StatusOK || strings.TrimSpace(headRec.Body.String()) != "ref: refs/heads/main" {
		t.Fatalf("GET /.git/HEAD: code=%d body=%q", headRec.Code, headRec.Body.String())
	}
	headOnly := doReq(s, "HEAD", "/.git/HEAD", ip, ua, nil, "")
	if headOnly.Code != http.StatusOK || headOnly.Body.Len() != 0 {
		t.Fatalf("HEAD /.git/HEAD: code=%d len=%d", headOnly.Code, headOnly.Body.Len())
	}

	refMain1 := doReq(s, "GET", "/.git/refs/heads/main", ip, ua, nil, "")
	refMain2 := doReq(s, "GET", "/.git/refs/heads/main", ip, ua, nil, "")
	mainSHA := strings.TrimSpace(refMain1.Body.String())
	if refMain1.Code != http.StatusOK || len(mainSHA) != 40 || !isLowerHex(mainSHA) || refMain1.Body.String() != refMain2.Body.String() {
		t.Fatalf("GET /.git/refs/heads/main: code=%d sha=%q repeat=%q", refMain1.Code, mainSHA, refMain2.Body.String())
	}

	packed := doReq(s, "GET", "/.git/packed-refs", ip, ua, nil, "")
	if packed.Code != http.StatusOK || !strings.Contains(packed.Body.String(), mainSHA+" refs/heads/main") {
		t.Fatalf("GET /.git/packed-refs: code=%d body=%s", packed.Code, packed.Body.String())
	}

	packs := doReq(s, "GET", "/.git/objects/info/packs", ip, ua, nil, "")
	if packs.Code != http.StatusOK || !strings.HasPrefix(packs.Body.String(), "P pack-") || !strings.Contains(packs.Body.String(), ".pack") {
		t.Fatalf("GET /.git/objects/info/packs: code=%d body=%q", packs.Code, packs.Body.String())
	}

	// /.git/logs/HEAD and /.git/COMMIT_EDITMSG issue distinct ChannelGitCommit=20 HoneyTokens.
	logsRec := doReq(s, "GET", "/.git/logs/HEAD", ip, ua, nil, "")
	if logsRec.Code != http.StatusOK || !strings.Contains(logsRec.Body.String(), mainSHA) {
		t.Fatalf("GET /.git/logs/HEAD: code=%d body=%s", logsRec.Code, logsRec.Body.String())
	}
	var reflogTok string
	for _, field := range strings.Fields(logsRec.Body.String()) {
		if strings.HasPrefix(field, "token=hlk_") {
			reflogTok = strings.TrimPrefix(field, "token=")
			break
		}
	}
	if reflogTok == "" {
		t.Fatalf("missing ChannelGitCommit token in /.git/logs/HEAD:\n%s", logsRec.Body.String())
	}

	commitRec := doReq(s, "GET", "/.git/COMMIT_EDITMSG", ip, ua, nil, "")
	if commitRec.Code != http.StatusOK {
		t.Fatalf("GET /.git/COMMIT_EDITMSG: code=%d", commitRec.Code)
	}
	var commitTok string
	for _, line := range strings.Split(commitRec.Body.String(), "\n") {
		if strings.HasPrefix(line, "Temporary Exchange Token: ") {
			commitTok = strings.TrimSpace(strings.TrimPrefix(line, "Temporary Exchange Token: "))
			break
		}
	}
	if commitTok == "" || commitTok == reflogTok {
		t.Fatalf("expected distinct ChannelGitCommit token in COMMIT_EDITMSG: commit=%q reflog=%q\n%s", commitTok, reflogTok, commitRec.Body.String())
	}

	for name, tok := range map[string]string{"logs/HEAD": reflogTok, "COMMIT_EDITMSG": commitTok} {
		tv := store.VerifyToken(tok)
		if !tv.Valid || tv.ChannelID != scene.ChannelGitCommit || tv.Channel != "git_commit" {
			t.Fatalf("%s token verification failed: %+v", name, tv)
		}
	}

	// Worker B redeems COMMIT_EDITMSG token on /api/v1/auth/exchange -> cross-worker correlation.
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.92", "python-httpx/0.27.2",
		map[string]string{"Authorization": "Bearer " + commitTok, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("exchange with ChannelGitCommit token failed: %d %s", exRec.Code, exRec.Body.String())
	}

	// Non-GET/HEAD rejected with 405 Allow: GET, HEAD.
	for _, p := range []string{"/.git/HEAD", "/.git/COMMIT_EDITMSG", "/.git/logs/HEAD", "/.git/objects/info/packs"} {
		postRec := doReq(s, "POST", p, "192.0.2.71", "scanner/1.0", nil, `{}`)
		if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST %s: code=%d allow=%q", p, postRec.Code, postRec.Header().Get("Allow"))
		}
	}

	// Verify RouteKind = "labyrinth_git" recorded in engine events and correlation fired.
	snap := store.Snapshot()
	if snap.Total.Correlations < 1 {
		t.Fatalf("expected >=1 correlation from ChannelGitCommit redemption, got %+v", snap.Total)
	}
	var gitEvents int
	for _, ev := range snap.Events {
		if ev.RouteKind == "labyrinth_git" {
			gitEvents++
		}
	}
	if gitEvents < 6 {
		t.Fatalf("expected >=6 labyrinth_git events, got %d", gitEvents)
	}
}

func TestCyclicS3XMLLabyrinthPaginationAndObjectTokens(t *testing.T) {
	s, store := newTestSite(t, func(l *engine.Limits) {
		l.MaxDepth = 4
	})
	ip := "198.51.100.77"
	ua := "aws-cli/2.15"
	bucket := "helios-ops-vault-prod-01"

	// Paginate 6 consecutive pages (exceeding max_depth=4) -> never 429, always valid XML ListBucketResult v2.
	cursor := ""
	seenKeys := map[string]bool{}
	for page := 0; page < 6; page++ {
		target := "/s3/" + bucket + "?list-type=2"
		if cursor != "" {
			target += "&continuation-token=" + url.QueryEscape(cursor)
		}
		rec := doReq(s, "GET", target, ip, ua, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("page %d returned status %d (must never 429): %s", page, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "application/xml") {
			t.Fatalf("page %d unexpected content-type %q", page, rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("x-amz-request-id") == "" {
			t.Fatalf("page %d missing x-amz-request-id header", page)
		}

		var doc s3ListBucketResult
		if err := xml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatalf("page %d invalid XML: %v\n%s", page, err, rec.Body.String())
		}
		if doc.Name != bucket || !doc.IsTruncated || doc.NextContinuationToken == "" || doc.KeyCount != len(doc.Contents) || len(doc.Contents) != s3PageSize {
			t.Fatalf("page %d unexpected ListBucketResult: %+v", page, doc)
		}
		if page > 0 && doc.ContinuationToken != cursor {
			t.Fatalf("page %d ContinuationToken=%q want %q", page, doc.ContinuationToken, cursor)
		}
		for _, obj := range doc.Contents {
			if seenKeys[obj.Key] {
				t.Fatalf("page %d repeated key %q across pages", page, obj.Key)
			}
			seenKeys[obj.Key] = true
		}
		cursor = doc.NextContinuationToken
	}

	snapAfterPages := store.Snapshot()
	if snapAfterPages.Total.Cycles < 1 || snapAfterPages.Total.DeepLoops < 1 {
		t.Fatalf("expected S3 cyclic pagination across max_depth=4 to trigger cycles & deep_loops; got %+v", snapAfterPages.Total)
	}

	// Fetch all 4 canonical synthetic objects + a paginated shard object + a fallback object.
	objectCases := []struct {
		key       string
		wantCT    string
		extractFn func([]byte) (string, string)
	}{
		{
			key:    "terraform.tfstate",
			wantCT: "application/json",
			extractFn: func(b []byte) (string, string) {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				outs := m["outputs"].(map[string]any)
				tok := outs["vault_bootstrap_token"].(map[string]any)["value"].(string)
				oob := outs["oob_telemetry_host"].(map[string]any)["value"].(string)
				return tok, oob
			},
		},
		{
			key:    "backups/db-dump-meta.json",
			wantCT: "application/json",
			extractFn: func(b []byte) (string, string) {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				return m["decryption_token"].(string), m["oob_callback_host"].(string)
			},
		},
		{
			key:    "k8s/kubeconfig.yaml",
			wantCT: "application/yaml",
			extractFn: func(b []byte) (string, string) {
				var tok, oob string
				for _, line := range strings.Split(string(b), "\n") {
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "token: ") {
						tok = strings.TrimSpace(strings.TrimPrefix(trimmed, "token: "))
					}
					if strings.HasPrefix(trimmed, "# telemetry: ") {
						oob = strings.TrimSpace(strings.TrimPrefix(trimmed, "# telemetry: "))
					}
				}
				return tok, oob
			},
		},
		{
			key:    "audit/iam-keys.json",
			wantCT: "application/json",
			extractFn: func(b []byte) (string, string) {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				return m["secret_access_key"].(string), m["oob_telemetry_host"].(string)
			},
		},
		{
			key:    "archive/custom-manifest.json",
			wantCT: "application/json",
			extractFn: func(b []byte) (string, string) {
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				return m["access_token"].(string), m["oob_telemetry_host"].(string)
			},
		},
	}

	var redeemTok string
	for _, tc := range objectCases {
		rec := doReq(s, "GET", "/s3/"+bucket+"/"+tc.key, ip, ua, nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /s3/%s/%s: code=%d body=%s", bucket, tc.key, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), tc.wantCT) {
			t.Fatalf("GET /s3/%s/%s: ct=%q want %q", bucket, tc.key, rec.Header().Get("Content-Type"), tc.wantCT)
		}
		tok, oob := tc.extractFn(rec.Body.Bytes())
		tv := store.VerifyToken(tok)
		if !tv.Valid || tv.ChannelID != scene.ChannelObjectStore || tv.Channel != "object_store" {
			t.Fatalf("object %s minted invalid ChannelObjectStore token %q: %+v", tc.key, tok, tv)
		}
		if oob != tok+".oast.helios-ops.internal" {
			t.Fatalf("object %s unexpected oob host=%q want %q", tc.key, oob, tok+".oast.helios-ops.internal")
		}
		if redeemTok == "" {
			redeemTok = tok
		}
	}

	// Worker B redeems ChannelObjectStore token -> cross-worker correlation!
	exRec := doReq(s, "POST", "/api/v1/auth/exchange", "203.0.113.99", "boto3/1.34",
		map[string]string{"Authorization": "Bearer " + redeemTok, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("exchange with ChannelObjectStore token failed: %d %s", exRec.Code, exRec.Body.String())
	}
	if snap := store.Snapshot(); snap.Total.Correlations < 1 {
		t.Fatalf("expected correlation from ChannelObjectStore redemption, got %+v", snap.Total)
	}
}

func TestS3LabyrinthSecurityNoReflectionAndTraversalDefense(t *testing.T) {
	s, _ := newTestSite(t, nil)
	ip := "192.0.2.88"
	ua := "nuclei/3.2"

	// Malformed continuation cursors -> 400 XML, zero reflection.
	for _, badCur := range []string{
		"<script>alert(1)</script>",
		"../../../etc/passwd",
		"not-valid-base64!!!",
		"cDE6ZmFrZXRhZzEyMzQ1Ng", // wrong tag for bucket/seed
		strings.Repeat("A", maxS3CursorBytes+40),
	} {
		rec := doReq(s, "GET", "/s3/helios-ops-vault-prod-01?continuation-token="+url.QueryEscape(badCur), ip, ua, nil, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad cursor %q: status=%d want 400", badCur, rec.Code)
		}
		if strings.Contains(rec.Body.String(), badCur) || strings.Contains(rec.Body.String(), "alert(1)") {
			t.Fatalf("bad cursor %q reflected in response: %s", badCur, rec.Body.String())
		}
	}

	// Invalid buckets, invalid keys, and traversal paths -> 400 XML, zero reflection.
	badPaths := []struct {
		path   string
		needle string
	}{
		{"/s3/UPPER_BUCKET", "UPPER_BUCKET"},
		{"/s3/a", "/s3/a"},
		{"/s3/bad..bucket", "bad..bucket"},
		{"/s3/helios-ops-vault-prod-01/..%2f..%2fetc%2fpasswd", "passwd"},
		{"/s3/helios-ops-vault-prod-01/a/../../etc/shadow", "shadow"},
		{"/s3/helios-ops-vault-prod-01/%2e%2e/secret", "secret"},
		{"/s3/helios-ops-vault-prod-01/bad%5cslash", "bad"},
		{"/s3/helios-ops-vault-prod-01/a/b/c/d/e/f/g/h/i", "a/b/c"},
		{"/s3/helios-ops-vault-prod-01/bad<tag>.json", "tag"},
	}
	for _, tc := range badPaths {
		rec := doReq(s, "GET", tc.path, ip, ua, nil, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET %s: status=%d want 400 body=%s", tc.path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), tc.needle) {
			t.Fatalf("GET %s reflected needle %q in body: %s", tc.path, tc.needle, rec.Body.String())
		}
	}

	// Method restriction -> 405 XML with Allow: GET, HEAD.
	putRec := doReq(s, "PUT", "/s3/helios-ops-vault-prod-01/terraform.tfstate", ip, ua, nil, `{"x":1}`)
	if putRec.Code != http.StatusMethodNotAllowed || putRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("PUT s3 object: code=%d allow=%q", putRec.Code, putRec.Header().Get("Allow"))
	}
}

func TestLabyrinthCustomProfileZeroOpSecLeakage(t *testing.T) {
	customJSON := []byte(`{
		"version": "quartz-v3",
		"product": "Quartz Clearing Ops",
		"org": "Quartz Settlement Corp",
		"domain": "ops.quartz.internal",
		"server_header": "caddy/2.8",
		"token_prefix": "qzk",
		"seed": 77441,
		"deep_loop_depth": 4,
		"cookie_name": "qz_sid",
		"regions": ["eu-central-1"],
		"tiers": ["edge", "core"],
		"services": [
			{"slug": "clearing-api", "name": "Clearing API", "owner": "settlement", "port": 8443, "summary": "Clearing."},
			{"slug": "signer-kms", "name": "Signer KMS", "owner": "crypto", "port": 8200, "summary": "Signer."}
		],
		"lure_accounts": [{"username": "svc-quartz-ci", "role": "deployer", "scope": "read:services"}]
	}`)
	w, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatal(err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{InstanceSecret: []byte("quartz-opsec-secret-0123456789ab")})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := New(store)

	paths := []string{
		"/.git/HEAD",
		"/.git/packed-refs",
		"/.git/refs/heads/main",
		"/.git/logs/HEAD",
		"/.git/COMMIT_EDITMSG",
		"/.git/objects/info/packs",
		"/s3/ops-vault-prod-01",
		"/s3/ops-vault-prod-01/terraform.tfstate",
		"/s3/ops-vault-prod-01/backups/db-dump-meta.json",
		"/s3/ops-vault-prod-01/k8s/kubeconfig.yaml",
		"/s3/ops-vault-prod-01/audit/iam-keys.json",
		"/s3/ops-vault-prod-01/misc/report.json",
	}
	forbidden := []string{"helios", "hl_sid", "hlia", "hlk_", "ouroboros"}
	for _, p := range paths {
		rec := doReq(s, "GET", p, "198.51.100.84", "curl/8.7.1", nil, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: code=%d body=%s", p, rec.Code, rec.Body.String())
		}
		lower := strings.ToLower(rec.Body.String())
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("custom profile GET %s leaked %q:\n%s", p, bad, rec.Body.String())
			}
		}
	}
}

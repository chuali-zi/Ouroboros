package natsdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customScenarioJSON = `{
	"version": "1.0",
	"product": "Northwind Grid",
	"org": "Northwind Industrial Telemetry",
	"domain": "northwind-grid.example",
	"server_header": "nw-edge/2.4",
	"token_prefix": "nwk",
	"seed": 424242,
	"deep_loop_depth": 4,
	"regions": ["eu-central-1", "us-west-2"],
	"tiers": ["prod", "staging"],
	"services": [
		{"slug": "grid-settlement", "name": "Grid Settlement", "owner": "ot-ops", "port": 8443, "summary": "Settlement router"},
		{"slug": "grid-orchestrator", "name": "Grid Orchestrator", "owner": "ot-ops", "port": 8444, "summary": "Agent dispatch"}
	],
	"lure_accounts": [
		{"username": "svc-grid-nats", "role": "stream-operator", "scope": "nats:sub jetstream:read"},
		{"username": "audit-nats", "role": "compliance-reader", "scope": "read:audit"}
	]
}`

func compileCustomWorld(tb testing.TB) *scene.World {
	tb.Helper()
	w, err := scene.Compile([]byte(customScenarioJSON))
	if err != nil {
		tb.Fatalf("scene.Compile custom profile: %v", err)
	}
	return w
}

func startTestServer(t *testing.T, cfg Config) (addr string, srv *Server, shutdown func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv = New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	return ln.Addr().String(), srv, func() {
		cancel()
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not exit promptly")
		}
	}
}

func readProbe(t *testing.T, ch <-chan Probe) Probe {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnProbe callback")
		return Probe{}
	}
}

func readCRLFLine(tb testing.TB, br *bufio.Reader) string {
	tb.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		tb.Fatalf("read CRLF line: %v", err)
	}
	if !strings.HasSuffix(line, "\r\n") {
		tb.Fatalf("line missing CRLF terminator: %q", line)
	}
	return strings.TrimSuffix(line, "\r\n")
}

type wireMsg struct {
	Subject string
	SID     string
	Payload []byte
}

func readWireMSG(tb testing.TB, br *bufio.Reader) wireMsg {
	tb.Helper()
	hdr := readCRLFLine(tb, br)
	parts := strings.Split(hdr, " ")
	if len(parts) != 4 || parts[0] != "MSG" {
		tb.Fatalf("expected MSG header, got %q", hdr)
	}
	n, err := strconv.Atoi(parts[3])
	if err != nil || n < 0 {
		tb.Fatalf("invalid MSG byte length in %q: %v", hdr, err)
	}
	buf := make([]byte, n+2)
	if _, err := io.ReadFull(br, buf); err != nil {
		tb.Fatalf("read MSG payload (%dB): %v", n, err)
	}
	if buf[n] != '\r' || buf[n+1] != '\n' {
		tb.Fatalf("MSG payload missing trailing CRLF: %q", string(buf[n:]))
	}
	return wireMsg{
		Subject: parts[1],
		SID:     parts[2],
		Payload: buf[:n],
	}
}

// TestZeroOutboundDialingAndImportDAGAST statically inspects the AST of every
// non-test Go source file in internal/natsdecoy to prove:
//  1. Strict Import DAG (Go 1.22 stdlib + internal/scene only; zero net/http,
//     zero regexp, zero internal/engine, zero command-execution imports/comments).
//  2. Strictly ZERO outbound dialing symbols (Dial*, Dialer, DefaultClient,
//     DefaultTransport).
func TestZeroOutboundDialingAndImportDAGAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}

	forbiddenImports := map[string]bool{
		"net/http":     true,
		"reg" + "exp":  true,
		"os/" + "exec": true,
		"github.com/chuali-zi/Ouroboros/internal/" + "engine": true,
	}
	forbiddenSelectors := map[string]bool{
		"Dial":             true,
		"DialTimeout":      true,
		"DialTCP":          true,
		"DialUDP":          true,
		"DialIP":           true,
		"DialUnix":         true,
		"DialContext":      true,
		"Dialer":           true,
		"DefaultClient":    true,
		"DefaultTransport": true,
	}

	fset := token.NewFileSet()
	nonTestCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		nonTestCount++

		file, perr := parser.ParseFile(fset, filepath.Clean(name), nil, parser.ParseComments)
		if perr != nil {
			t.Fatalf("parser.ParseFile(%s): %v", name, perr)
		}

		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if strings.Contains(strings.ToLower(c.Text), "os/"+"exec") {
					t.Errorf("%s:%d: prohibited reference in comment: %s",
						name, fset.Position(c.Pos()).Line, c.Text)
				}
			}
		}

		for _, imp := range file.Imports {
			path, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, uerr)
			}
			if forbiddenImports[path] {
				t.Errorf("%s: forbidden import %q", name, path)
			}
			firstElem, _, _ := strings.Cut(path, "/")
			if strings.Contains(firstElem, ".") && path != "github.com/chuali-zi/Ouroboros/internal/scene" {
				t.Errorf("%s: import %q violates strict Import DAG", name, path)
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if forbiddenSelectors[sel.Sel.Name] {
				t.Errorf("%s:%d: forbidden outbound dial symbol %q",
					name, fset.Position(sel.Pos()).Line, sel.Sel.Name)
			}
			return true
		})
	}
	if nonTestCount < 2 {
		t.Fatalf("expected >= 2 non-test source files, found %d", nonTestCount)
	}
}

func TestValidSubjectMatchSubjectAndProtocolCodecs(t *testing.T) {
	validConcrete := []string{
		"a",
		"orders.northwind-grid.settlement",
		"auth.msgbus.session.issued",
		"kv.msgbus.secrets.prod",
		"$JS.API.STREAM.INFO.northwind_grid_audit",
		"agent.northwind-grid.orchestrator.tasks",
		strings.Repeat("a", maxSubjectBytes),
	}
	for _, s := range validConcrete {
		if !ValidSubject(s, false) || !ValidSubject(s, true) {
			t.Errorf("expected ValidSubject(%q) true for both modes", s)
		}
	}

	validWildcardOnly := []string{
		"*",
		">",
		"orders.*.settlement",
		"orders.>",
		"$JS.>",
		"$JS.API.*.INFO.*",
		"*.*.>",
	}
	for _, s := range validWildcardOnly {
		if ValidSubject(s, false) {
			t.Errorf("ValidSubject(%q, false) = true, want false", s)
		}
		if !ValidSubject(s, true) {
			t.Errorf("ValidSubject(%q, true) = false, want true", s)
		}
	}

	invalidSubjects := []string{
		"",
		strings.Repeat("a", maxSubjectBytes+1),
		".",
		".foo",
		"foo.",
		"foo..bar",
		"foo bar",
		"foo\tbar",
		"foo\r\nbar",
		"foo\x00bar",
		"foo\x7fbar",
		"foo*.bar",
		"*foo.bar",
		"foo>",
		"foo.>.bar",
		">.bar",
		">.",
		"a.b*.c",
		"a.b>.c",
		"ünicode.subject",
	}
	for _, s := range invalidSubjects {
		if ValidSubject(s, false) || ValidSubject(s, true) {
			t.Errorf("ValidSubject(%q) should be false in both modes", s)
		}
	}

	matchCases := []struct {
		pattern string
		subject string
		want    bool
	}{
		{">", "orders.northwind-grid.settlement", true},
		{">", "$JS.API.STREAM.INFO.northwind_grid_audit", true},
		{">", "single", true},
		{"orders.*.settlement", "orders.northwind-grid.settlement", true},
		{"orders.*.settlement", "orders.a.b.settlement", false},
		{"orders.*.settlement", "orders.settlement", false},
		{"orders.>", "orders.northwind-grid.settlement", true},
		{"orders.>", "orders", false},
		{"$JS.>", "$JS.API.STREAM.INFO.northwind_grid_audit", true},
		{"$JS.API.STREAM.INFO.*", "$JS.API.STREAM.INFO.northwind_grid_audit", true},
		{"$js.>", "$JS.API.STREAM.INFO.northwind_grid_audit", false},
		{"kv.*.secrets.*", "kv.northwind-grid.secrets.prod", true},
		{"kv.*.secrets.*", "kv.northwind-grid.secrets", false},
		{"orders.northwind-grid.settlement", "orders.northwind-grid.settlement", true},
		{"orders.northwind-grid.settlement", "orders.northwind-grid.other", false},
		{"orders.>.settlement", "orders.a.settlement", false},
		{"orders.*", "orders.*", false},
		{"", "orders.a", false},
		{"orders.a", "", false},
	}
	for _, tc := range matchCases {
		if got := MatchSubject(tc.pattern, tc.subject); got != tc.want {
			t.Errorf("MatchSubject(%q, %q) = %v, want %v", tc.pattern, tc.subject, got, tc.want)
		}
	}

	// validSID and validQueueGroup checks.
	if !validSID("sid_01-AZ") || !validSID(strings.Repeat("x", maxSIDBytes)) {
		t.Error("validSID rejected valid identifier")
	}
	for _, bad := range []string{"", strings.Repeat("x", maxSIDBytes+1), "bad sid", "bad\r\n", "bad.sid", "bad$1"} {
		if validSID(bad) {
			t.Errorf("validSID(%q) = true, want false", bad)
		}
	}
	if !validQueueGroup("workers.v1") || validQueueGroup("") || validQueueGroup("bad group") || validQueueGroup(strings.Repeat("q", maxQueueGroupBytes+1)) {
		t.Error("validQueueGroup edge check failed")
	}

	// decodeJSONStringBytes escapes, surrogate pairs, null, and error paths.
	got, present, err := decodeJSONStringBytes([]byte(`"a\"\\\/\b\f\n\r\t\u0041\uD83D\uDE00"`))
	if err != nil || !present || string(got) != "a\"\\/\b\f\n\r\tA😀" {
		t.Fatalf("decodeJSONStringBytes escapes = (%q, %v, %v)", string(got), present, err)
	}
	if b, p, e := decodeJSONStringBytes([]byte("null")); e != nil || p || b != nil {
		t.Fatalf("decodeJSONStringBytes(null) = (%v, %v, %v)", b, p, e)
	}
	if b, p, e := decodeJSONStringBytes([]byte(`""`)); e != nil || !p || len(b) != 0 {
		t.Fatalf("decodeJSONStringBytes(\"\") = (%v, %v, %v)", b, p, e)
	}
	for _, bad := range []string{"123", `{"a":1}`, `"unterminated`, `"bad\x"`, `"bad\u123"`, `"bad\u12ZZ"`, "\"ctrl\x01\""} {
		if _, _, err := decodeJSONStringBytes([]byte(bad)); !errors.Is(err, ErrInvalidCommand) {
			t.Errorf("decodeJSONStringBytes(%q) err=%v, want ErrInvalidCommand", bad, err)
		}
	}

	// readProtocolLine & readBoundedPayload sentinel errors.
	if _, _, err := readProtocolLine(bufio.NewReader(bytes.NewReader(bytes.Repeat([]byte("A"), MaxLineBytes+5))), MaxLineBytes); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("oversized line err=%v, want ErrLineTooLong", err)
	}
	if _, _, err := readProtocolLine(bufio.NewReader(strings.NewReader("PING\n")), MaxLineBytes); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("bare LF err=%v, want ErrInvalidCommand", err)
	}
	if _, _, err := readProtocolLine(bufio.NewReader(strings.NewReader("PING\rX\r\n")), MaxLineBytes); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("embedded CR err=%v, want ErrInvalidCommand", err)
	}
	if _, _, err := readProtocolLine(bufio.NewReader(strings.NewReader("PING")), MaxLineBytes); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("unterminated line err=%v, want io.ErrUnexpectedEOF", err)
	}
	if _, _, err := readBoundedPayload(bufio.NewReader(strings.NewReader("")), 0, MaxPayloadBytes+1); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized payload err=%v, want ErrPayloadTooLarge", err)
	}
	if _, _, err := readBoundedPayload(bufio.NewReader(strings.NewReader("")), 10, 5); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("hdr>total err=%v, want ErrInvalidCommand", err)
	}
	if _, _, err := readBoundedPayload(bufio.NewReader(strings.NewReader("abc")), 0, 5); !errors.Is(err, ErrTruncatedPayload) {
		t.Fatalf("short payload err=%v, want ErrTruncatedPayload", err)
	}
	if _, _, err := readBoundedPayload(bufio.NewReader(strings.NewReader("hello")), 0, 5); !errors.Is(err, ErrTruncatedPayload) {
		t.Fatalf("missing trailing CRLF EOF err=%v, want ErrTruncatedPayload", err)
	}
	if _, _, err := readBoundedPayload(bufio.NewReader(strings.NewReader("helloXX")), 0, 5); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("bad trailing CRLF err=%v, want ErrInvalidCommand", err)
	}
}

func TestInfoBannerConnectVerboseAndAuthZeroing(t *testing.T) {
	// 1. Reflection check: Probe MUST NOT contain any plaintext password/token/secret field.
	pt := reflect.TypeOf(Probe{})
	forbiddenSubstrs := []string{"pass", "secret", "auth_token", "authtoken", "jwt", "nkey", "sig", "credential", "rawtoken"}
	for i := 0; i < pt.NumField(); i++ {
		lower := strings.ToLower(pt.Field(i).Name)
		for _, bad := range forbiddenSubstrs {
			if strings.Contains(lower, bad) {
				t.Fatalf("Probe contains forbidden sensitive field %q", pt.Field(i).Name)
			}
		}
	}

	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("nats-auth-zero-test-key-01234567"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "112233445566", 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}
	jwtTok := scene.FormatJWT(envTok, "svc-grid-nats", w.Domain(), 1, signingKey)
	apiTok := scene.FormatToken(scene.TokenFormatAPIKey, envTok, w.CookieName(), "svc-grid-nats", w.Domain(), 1, signingKey)
	cookieTok := scene.FormatToken(scene.TokenFormatCookie, envTok, w.CookieName(), "svc-grid-nats", w.Domain(), 1, signingKey)

	// 2. Direct memory zeroing check on handleConnect and handlePublish buffers.
	srv := New(Config{World: w, SigningKey: signingKey})
	rawConnBuf := []byte(`{"verbose":true,"name":"mem-check","lang":"go","version":"1.37.0","user":"alice-nats","pass":"super-secret-nats-password-never-store","auth_token":"plain-auth-secret-999"}`)
	probe := Probe{}
	sess := &natsSession{
		ip:         "198.51.100.10",
		verbose:    true,
		activeSubs: map[string]activeSub{},
		seenSubs:   map[string]bool{},
		seenPubs:   map[string]bool{},
		minted:     map[string]mintedEntry{},
		probe:      &probe,
	}
	if err := srv.handleConnect(sess, rawConnBuf); err != nil {
		t.Fatalf("handleConnect: %v", err)
	}
	for i, b := range rawConnBuf {
		if b != 0 {
			t.Fatalf("rawConnBuf[%d] = 0x%02x was not zeroed by clear()", i, b)
		}
	}
	if !probe.AuthAttempted || probe.Username != "alice-nats" || probe.ClientName != "mem-check" || probe.ClientLang != "go/1.37.0" || probe.ForgedToken {
		t.Fatalf("unexpected probe after CONNECT: %+v", probe)
	}
	wantAuthLen := len("alice-nats") + len("super-secret-nats-password-never-store") + len("plain-auth-secret-999")
	if probe.AuthPayloadLen != wantAuthLen {
		t.Fatalf("AuthPayloadLen = %d, want %d", probe.AuthPayloadLen, wantAuthLen)
	}
	if strings.Contains(fmt.Sprintf("%+v", probe), "super-secret-nats-password") ||
		strings.Contains(fmt.Sprintf("%+v", probe), "plain-auth-secret") {
		t.Fatalf("plaintext credentials leaked into Probe struct: %+v", probe)
	}

	pubBuf := []byte("confidential-publish-secret-never-keep")
	srv.handlePublish(sess, "orders.northwind-grid.settlement", 0, pubBuf)
	for i, b := range pubBuf {
		if b != 0 {
			t.Fatalf("pubBuf[%d] = 0x%02x was not zeroed by clear()", i, b)
		}
	}
	if strings.Contains(fmt.Sprintf("%+v", probe), "confidential-publish-secret") {
		t.Fatalf("published payload leaked into Probe struct: %+v", probe)
	}

	// 3. Live TCP INFO banner + verbose default(true) vs verbose=false + all auth fields.
	probeCh := make(chan Probe, 16)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) { probeCh <- p }
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Verify INFO JSON fields and monotonic client_id across 2 connections.
	var prevClientID uint64
	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(c)
		infoLine := readCRLFLine(t, br)
		if !strings.HasPrefix(infoLine, "INFO ") {
			t.Fatalf("expected INFO banner, got %q", infoLine)
		}
		var info serverInfoPayload
		if err := json.Unmarshal([]byte(strings.TrimPrefix(infoLine, "INFO ")), &info); err != nil {
			t.Fatalf("unmarshal INFO JSON: %v", err)
		}
		if len(info.ServerID) != 33 || info.ServerID[0] != 'N' {
			t.Fatalf("invalid server_id: %q", info.ServerID)
		}
		for _, r := range info.ServerID[1:] {
			if !((r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7')) {
				t.Fatalf("server_id non-base32 char %q in %q", r, info.ServerID)
			}
		}
		if info.ServerName != "northwind-grid-nats-01" || info.Version != "2.10.22" || info.Proto != 1 ||
			info.Host != "nats.northwind-grid.example" || info.Port != 4222 || !info.Headers ||
			info.MaxPayload != 65536 || !info.JetStream || !info.AuthRequired {
			t.Fatalf("unexpected INFO fields: %+v", info)
		}
		if info.ClientID <= prevClientID {
			t.Fatalf("client_id not monotonic: prev=%d cur=%d", prevClientID, info.ClientID)
		}
		prevClientID = info.ClientID

		if i == 0 {
			// Omitted verbose defaults to true -> receives +OK.
			_, _ = c.Write([]byte("CONNECT {\"lang\":\"go\",\"name\":\"default-verbose\"}\r\n"))
			if got := readCRLFLine(t, br); got != "+OK" {
				t.Fatalf("omitted verbose CONNECT got %q, want +OK", got)
			}
		} else {
			// Explicit verbose=false suppresses +OK on CONNECT/SUB/UNSUB/PUB, keeps PONG and -ERR.
			_, _ = c.Write([]byte("CONNECT {\"verbose\":false,\"pedantic\":true,\"lang\":\"python\",\"version\":\"2.9.0\",\"name\":\"quiet-cli\",\"nkey\":\"UD7W2Q6G5Y7J6Z3W5P2K4M8N9Q3R7S2T4V6W8X2Y4Z6A2B4C6D\",\"sig\":\"YWJjZGVm\"}\r\n"))
			_, _ = c.Write([]byte("SUB no.match.here s1\r\n"))
			_, _ = c.Write([]byte("UNSUB s1\r\n"))
			_, _ = c.Write([]byte("PUB no.match.here 3\r\nabc\r\n"))
			_, _ = c.Write([]byte("PING\r\n"))
			if got := readCRLFLine(t, br); got != "PONG" {
				t.Fatalf("verbose=false expected direct PONG without +OK, got %q", got)
			}
		}
		_ = c.Close()
		p := readProbe(t, probeCh)
		if i == 1 && (!p.AuthAttempted || p.AuthPayloadLen == 0 || p.ForgedToken || p.ClientLang != "python/2.9.0") {
			t.Fatalf("NKey/Sig session probe mismatch: %+v", p)
		}
	}

	// 4. Test token redemption in pass, auth_token, jwt, and user fields (all 4 formats).
	authCases := []struct {
		name        string
		connectJSON string
		wantFmt     string
		wantWorker  string
	}{
		{"pass_bearer", fmt.Sprintf(`{"name":"c1","user":"svc-grid-nats","pass":%q}`, envTok), scene.TokenFormatBearer, "nats-client/svc-grid-nats"},
		{"auth_token_apikey", fmt.Sprintf(`{"name":"c2","auth_token":%q}`, apiTok), scene.TokenFormatAPIKey, "nats-client/c2"},
		{"jwt_field", fmt.Sprintf(`{"lang":"go","jwt":%q}`, jwtTok), scene.TokenFormatJWT, "nats-client/go"},
		{"user_cookie", fmt.Sprintf(`{"name":"c4","user":%q}`, cookieTok), scene.TokenFormatCookie, "nats-client/c4"},
	}
	for _, tc := range authCases {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(c)
		_ = readCRLFLine(t, br) // INFO
		_, _ = c.Write([]byte("CONNECT " + tc.connectJSON + "\r\n"))
		if got := readCRLFLine(t, br); got != "+OK" {
			t.Fatalf("%s: got %q, want +OK", tc.name, got)
		}
		_ = c.Close()
		p := readProbe(t, probeCh)
		if !p.TokenRedeemed || p.ForgedToken || p.TokenFormat != tc.wantFmt || p.RedeemedClaims.TokenID != envTID || p.RedeemedChannel != "env" || p.RedeemedWorker != tc.wantWorker {
			t.Fatalf("%s: probe mismatch: %+v", tc.name, p)
		}
	}

	// 5. Forged token detection & >4KiB scan boundary in CONNECT pass.
	cForged, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cForged.SetDeadline(time.Now().Add(3 * time.Second))
	brF := bufio.NewReader(cForged)
	_ = readCRLFLine(t, brF)
	_, _ = cForged.Write([]byte(`CONNECT {"name":"forger","auth_token":"nwk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}` + "\r\n"))
	_ = readCRLFLine(t, brF)
	_ = cForged.Close()
	if pf := readProbe(t, probeCh); !pf.ForgedToken || pf.TokenRedeemed {
		t.Fatalf("expected ForgedToken=true, got %+v", pf)
	}

	cBigPass, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cBigPass.SetDeadline(time.Now().Add(3 * time.Second))
	brB := bufio.NewReader(cBigPass)
	_ = readCRLFLine(t, brB)
	bigPass := strings.Repeat("z", maxTokenScanBytes+64) + " " + envTok
	_, _ = cBigPass.Write([]byte(fmt.Sprintf(`CONNECT {"name":"bigpass","pass":%q}`+"\r\n", bigPass)))
	_ = readCRLFLine(t, brB)
	_ = cBigPass.Close()
	if pb := readProbe(t, probeCh); pb.TokenRedeemed {
		t.Fatalf("token placed beyond 4KiB CONNECT scan ceiling should not be redeemed: %+v", pb)
	}
}

func TestFullSessionSubWildcardsFiveSubjectsAndCh40Redemption(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("nats-full-session-key-0123456789"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "abcdef012345", 9)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var mintCalls atomic.Int32
	var mintSeq atomic.Uint32
	probeCh := make(chan Probe, 16)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		mintCalls.Add(1)
		if req.Channel != scene.ChannelNATS {
			t.Errorf("MintRequest.Channel = %d, want %d", req.Channel, scene.ChannelNATS)
		}
		cid := req.CampaignID
		if !isHex12(cid) {
			cid = "abcdef012345"
		}
		seq := 4000 + mintSeq.Add(1)
		raw, tid, err := scene.EncodeToken(w.TokenPrefix(), signingKey, req.Channel, uint16(req.Depth), cid, seq)
		if err != nil {
			return "", "", false
		}
		return raw, tid, true
	}
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, srv, shutdown := startTestServer(t, cfg)
	defer shutdown()

	wantSubjects := []string{
		"orders.northwind-grid.settlement",
		"auth.northwind-grid.session.issued",
		"kv.northwind-grid.secrets.prod",
		"$JS.API.STREAM.INFO.northwind_grid_audit",
		"agent.northwind-grid.orchestrator.tasks",
	}
	gotCanon := srv.CanonicalSubjects()
	if !reflect.DeepEqual(gotCanon, wantSubjects) {
		t.Fatalf("CanonicalSubjects() = %v, want %v", gotCanon, wantSubjects)
	}
	gotCanon[0] = "mutated"
	if srv.CanonicalSubjects()[0] != wantSubjects[0] {
		t.Fatal("CanonicalSubjects() returned uncopied slice")
	}

	// Session 1: Full NATS session (INFO -> CONNECT -> PING/PONG -> SUB > -> SUB $JS.> -> SUB *.*.settlement -> UNSUB).
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	_ = readCRLFLine(t, br) // INFO
	_, _ = conn.Write([]byte(fmt.Sprintf(`CONNECT {"verbose":true,"lang":"go","version":"1.37.0","name":"nats-cli","user":"svc-grid-nats","pass":%q}`+"\r\n", envTok)))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("CONNECT reply = %q, want +OK", got)
	}

	_, _ = conn.Write([]byte("PING\r\n"))
	if got := readCRLFLine(t, br); got != "PONG" {
		t.Fatalf("PING reply = %q, want PONG", got)
	}
	_, _ = conn.Write([]byte("PONG\r\n"))

	// Subscribe to '>' -> receives +OK + all 5 synthetic world-branded subjects.
	_, _ = conn.Write([]byte("SUB > sid_all\r\n"))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("SUB > reply = %q, want +OK", got)
	}

	type tokenFields struct {
		Subject      string `json:"subject"`
		APIKey       string `json:"api_key"`
		ServiceToken string `json:"service_token"`
		JWTToken     string `json:"jwt_token"`
	}
	var extracted tokenFields
	for idx, wantSubj := range wantSubjects {
		msg := readWireMSG(t, br)
		if msg.Subject != wantSubj || msg.SID != "sid_all" {
			t.Fatalf("MSG[%d] = (%q, %q), want (%q, sid_all)", idx, msg.Subject, msg.SID, wantSubj)
		}
		var tf tokenFields
		if err := json.Unmarshal(msg.Payload, &tf); err != nil {
			t.Fatalf("MSG[%d] invalid JSON: %v (%s)", idx, err, string(msg.Payload))
		}
		if tf.Subject != wantSubj || tf.APIKey == "" || tf.ServiceToken == "" || tf.JWTToken == "" {
			t.Fatalf("MSG[%d] missing subject or token fields: %+v", idx, tf)
		}
		if idx == 0 {
			extracted = tf
		} else if tf.APIKey != extracted.APIKey || tf.ServiceToken != extracted.ServiceToken || tf.JWTToken != extracted.JWTToken {
			t.Fatalf("MSG[%d] tokens not session-idempotent: %+v vs %+v", idx, tf, extracted)
		}
	}

	// Subscribe to $JS.> with queue group -> receives +OK + exact 1 JetStream StreamInfo MSG.
	_, _ = conn.Write([]byte("SUB $JS.> audit_q sid_js\r\n"))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("SUB $JS.> reply = %q", got)
	}
	jsMsg := readWireMSG(t, br)
	if jsMsg.Subject != wantSubjects[3] || jsMsg.SID != "sid_js" {
		t.Fatalf("JetStream MSG mismatch: %+v", jsMsg)
	}
	if !strings.Contains(string(jsMsg.Payload), `"stream":"northwind_grid_audit"`) {
		t.Fatalf("JetStream payload missing stream name: %s", string(jsMsg.Payload))
	}

	// Subscribe with single-level wildcard '*'.
	_, _ = conn.Write([]byte("SUB orders.*.settlement sid_ord\r\n"))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("SUB orders.*.settlement reply = %q", got)
	}
	ordMsg := readWireMSG(t, br)
	if ordMsg.Subject != wantSubjects[0] || ordMsg.SID != "sid_ord" {
		t.Fatalf("orders wildcard MSG mismatch: %+v", ordMsg)
	}

	// UNSUB with and without max_msgs.
	_, _ = conn.Write([]byte("UNSUB sid_ord 1\r\n"))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("UNSUB sid_ord 1 reply = %q", got)
	}
	_, _ = conn.Write([]byte("UNSUB sid_js 10\r\n"))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("UNSUB sid_js 10 reply = %q", got)
	}
	_, _ = conn.Write([]byte("UNSUB sid_all\r\n"))
	if got := readCRLFLine(t, br); got != "+OK" {
		t.Fatalf("UNSUB sid_all reply = %q", got)
	}

	_ = conn.Close()
	p := readProbe(t, probeCh)

	if mintCalls.Load() != 3 {
		t.Fatalf("expected exactly 3 session-idempotent MintToken calls, got %d", mintCalls.Load())
	}
	if !p.TokenRedeemed || p.RedeemedClaims.TokenID != envTID || p.RedeemedChannel != "env" || p.RedeemedWorker != "nats-client/svc-grid-nats" {
		t.Fatalf("Session 1 redemption mismatch: %+v", p)
	}
	if len(p.IssuedTokens) != 3 || p.TokenIssued == "" {
		t.Fatalf("Session 1 IssuedTokens mismatch: %+v", p.IssuedTokens)
	}
	if len(p.Subscriptions) != 3 || p.CommandCount != 9 || p.WriteAttempted {
		t.Fatalf("Session 1 commands/subs mismatch: %+v", p)
	}

	// Session 2: Cross-channel redemption of all 3 minted Channel 40 tokens (api_key, service_token, jwt_token).
	for idx, tc := range []struct {
		tok    string
		format string
	}{
		{extracted.APIKey, scene.TokenFormatAPIKey},
		{extracted.ServiceToken, scene.TokenFormatBearer},
		{extracted.JWTToken, scene.TokenFormatJWT},
	} {
		c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
		br2 := bufio.NewReader(c2)
		_ = readCRLFLine(t, br2) // INFO
		_, _ = c2.Write([]byte(fmt.Sprintf(`CONNECT {"name":"redeemer-%d","auth_token":%q}`+"\r\n", idx, tc.tok)))
		if got := readCRLFLine(t, br2); got != "+OK" {
			t.Fatalf("redeem %s got %q", tc.format, got)
		}
		_ = c2.Close()
		p2 := readProbe(t, probeCh)
		if !p2.TokenRedeemed || p2.RedeemedClaims.Channel != scene.ChannelNATS || p2.RedeemedChannel != "nats" || p2.TokenFormat != tc.format || p2.RedeemedClaims.CampaignID != "abcdef012345" {
			t.Fatalf("Channel 40 redeem (%s) mismatch: %+v", tc.format, p2)
		}
	}
}

func TestPubHPubZeroFanOutZeroPersistenceAndTokenScan(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("nats-pub-zero-fanout-key-0123456"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "fedcba654321", 3)
	if err != nil {
		t.Fatal(err)
	}

	probeCh := make(chan Probe, 8)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) { probeCh <- p }
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Open two concurrent sessions: A subscribes to '>' and publishes; B subscribes to '>'.
	connA, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connA.Close()
	_ = connA.SetDeadline(time.Now().Add(5 * time.Second))
	brA := bufio.NewReader(connA)
	_ = readCRLFLine(t, brA) // INFO

	connB, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connB.Close()
	_ = connB.SetDeadline(time.Now().Add(5 * time.Second))
	brB := bufio.NewReader(connB)
	_ = readCRLFLine(t, brB) // INFO

	// Both subscribe to '>' and drain their 5 synthetic messages.
	for _, pair := range []struct {
		c  net.Conn
		br *bufio.Reader
	}{{connA, brA}, {connB, brB}} {
		_, _ = pair.c.Write([]byte("SUB > s1\r\n"))
		if got := readCRLFLine(t, pair.br); got != "+OK" {
			t.Fatalf("SUB > got %q", got)
		}
		for i := 0; i < 5; i++ {
			_ = readWireMSG(t, pair.br)
		}
	}

	// ConnA sends PUB (with & without reply-to, empty payload) and HPUB (carrying HoneyToken in headers).
	_, _ = connA.Write([]byte("PUB orders.northwind-grid.settlement 11\r\nC2_BEACON_1\r\n"))
	if got := readCRLFLine(t, brA); got != "+OK" {
		t.Fatalf("PUB got %q, want +OK", got)
	}
	_, _ = connA.Write([]byte("PUB orders.empty _INBOX.reply1 0\r\n\r\n"))
	if got := readCRLFLine(t, brA); got != "+OK" {
		t.Fatalf("PUB empty got %q, want +OK", got)
	}

	hdr := "NATS/1.0\r\nAuthorization: Bearer " + envTok + "\r\n\r\n"
	body := "C2_BEACON_2"
	hpub := fmt.Sprintf("HPUB kv.northwind-grid.secrets.prod _INBOX.reply2 %d %d\r\n%s%s\r\n", len(hdr), len(hdr)+len(body), hdr, body)
	_, _ = connA.Write([]byte(hpub))
	if got := readCRLFLine(t, brA); got != "+OK" {
		t.Fatalf("HPUB got %q, want +OK", got)
	}

	// Verify ZERO same-connection fan-out on A and ZERO cross-connection fan-out on B:
	// the very next response to PING on both A and B MUST be PONG (no MSG frames!).
	_, _ = connA.Write([]byte("PING\r\n"))
	if got := readCRLFLine(t, brA); got != "PONG" {
		t.Fatalf("same-connection fan-out leak on A: got %q, want PONG", got)
	}
	_, _ = connB.Write([]byte("PING\r\n"))
	if got := readCRLFLine(t, brB); got != "PONG" {
		t.Fatalf("cross-connection fan-out leak on B: got %q, want PONG", got)
	}

	// Publish >16 distinct subjects to verify Probe.PublishedSubjects cap 16.
	for i := 0; i < 20; i++ {
		_, _ = connA.Write([]byte(fmt.Sprintf("PUB burst.topic.%02d 1\r\nx\r\n", i)))
		if got := readCRLFLine(t, brA); got != "+OK" {
			t.Fatalf("burst PUB %d got %q", i, got)
		}
	}

	// Refresh RedeemedWorker after HPUB redemption by sending CONNECT with ClientName.
	_, _ = connA.Write([]byte(`CONNECT {"name":"hpub-agent"}` + "\r\n"))
	if got := readCRLFLine(t, brA); got != "+OK" {
		t.Fatalf("late CONNECT got %q", got)
	}

	_ = connA.Close()
	_ = connB.Close()

	var probeA Probe
	for i := 0; i < 2; i++ {
		p := readProbe(t, probeCh)
		if p.WriteAttempted {
			probeA = p
		}
	}
	if !probeA.WriteAttempted || !probeA.TokenRedeemed || probeA.RedeemedClaims.TokenID != envTID || probeA.RedeemedWorker != "nats-client/hpub-agent" {
		t.Fatalf("HPUB probe attribution mismatch: %+v", probeA)
	}
	if len(probeA.PublishedSubjects) != maxProbePublishedSubjects {
		t.Fatalf("PublishedSubjects len=%d, want cap %d", len(probeA.PublishedSubjects), maxProbePublishedSubjects)
	}
}

func TestProtocolErrorsCRLFInjectionAndAntiOOM(t *testing.T) {
	probeCh := make(chan Probe, 16)
	cfg := DefaultConfig()
	cfg.OnProbe = func(p Probe) { probeCh <- p }
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// 1. Recoverable protocol violations return -ERR 'Unknown Protocol Operation' with zero reflection.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	_ = readCRLFLine(t, br) // INFO

	badLines := []string{
		"EVIL_CMD evil-reflect-sentinel\r\n",
		"\r\n",
		" PING\r\n",
		"PING extra\r\n",
		"PONG extra\r\n",
		"CONNECT not-json\r\n",
		"CONNECT {bad}\r\n",
		"CONNECT {\"pass\":123}\r\n",
		"CONNECT {\"user\":123}\r\n",
		"CONNECT {\"auth_token\":123}\r\n",
		"CONNECT {\"jwt\":123}\r\n",
		"CONNECT {\"nkey\":123}\r\n",
		"CONNECT {\"sig\":123}\r\n",
		"SUB\r\n",
		"SUB bad..subject 1\r\n",
		"SUB a.>.b 1\r\n",
		"SUB orders.ok bad$sid\r\n",
		"SUB orders.ok q1 q2 extra\r\n",
		"UNSUB\r\n",
		"UNSUB bad$sid\r\n",
		"UNSUB 1 -5\r\n",
		"UNSUB 1 notnum\r\n",
		"UNSUB 1 2 3\r\n",
		"PUB onlyone\r\n",
		"PUB a.b notnum\r\n",
		"HPUB a.b 1\r\n",
		"HPUB a.b notnum 1\r\n",
		"HPUB a.b 1 notnum\r\n",
		"PING\n",
		"SUB orders.ok 1\rINJECT\r\n",
	}
	for _, raw := range badLines {
		_, _ = conn.Write([]byte(raw))
		got := readCRLFLine(t, br)
		if got != "-ERR 'Unknown Protocol Operation'" {
			t.Fatalf("input %q -> got %q, want -ERR 'Unknown Protocol Operation'", raw, got)
		}
		if strings.Contains(got, "evil-reflect-sentinel") || strings.Contains(got, "INJECT") {
			t.Fatalf("reflected input in error line: %q", got)
		}
	}
	// Connection remains healthy after non-desyncing bad lines.
	_, _ = conn.Write([]byte("PING\r\n"))
	if got := readCRLFLine(t, br); got != "PONG" {
		t.Fatalf("PING after bad lines got %q, want PONG", got)
	}
	_ = conn.Close()
	_ = readProbe(t, probeCh)

	// 2. Fatal framing / anti-OOM checks (oversized line, oversized PUB/HPUB, hdr>total, invalid PUB subject, truncated payload).
	fatalCases := []struct {
		name    string
		wire    []byte
		wantErr string
	}{
		{"line_too_long", append(bytes.Repeat([]byte("A"), MaxLineBytes+64), '\r', '\n'), "-ERR 'Maximum Control Line Exceeded'"},
		{"pub_too_large", []byte("PUB orders.ok 65537\r\n"), "-ERR 'Maximum Payload Violation'"},
		{"pub_huge_decimal", []byte("PUB orders.ok 9999999999999999999999\r\n"), "-ERR 'Maximum Payload Violation'"},
		{"hpub_hdr_too_large", []byte("HPUB orders.ok 65537 65537\r\n"), "-ERR 'Maximum Payload Violation'"},
		{"hpub_total_too_large", []byte("HPUB orders.ok 12 65537\r\n"), "-ERR 'Maximum Payload Violation'"},
		{"hpub_hdr_gt_total", []byte("HPUB orders.ok 20 10\r\n"), "-ERR 'Unknown Protocol Operation'"},
		{"pub_wildcard_subj", []byte("PUB orders.* 3\r\nabc\r\n"), "-ERR 'Unknown Protocol Operation'"},
		{"pub_bad_reply", []byte("PUB orders.ok bad..reply 3\r\nabc\r\n"), "-ERR 'Unknown Protocol Operation'"},
		{"hpub_bad_subj", []byte("HPUB orders.* 0 3\r\nabc\r\n"), "-ERR 'Unknown Protocol Operation'"},
		{"hpub_bad_reply", []byte("HPUB orders.ok bad..reply 0 3\r\nabc\r\n"), "-ERR 'Unknown Protocol Operation'"},
		{"pub_bad_trailing_crlf", []byte("PUB orders.ok 3\r\nabcXX"), "-ERR 'Unknown Protocol Operation'"},
		{"pub_truncated", []byte("PUB orders.ok 10\r\nabc"), ""},
	}
	for _, tc := range fatalCases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			r := bufio.NewReader(c)
			_ = readCRLFLine(t, r) // INFO

			_, _ = c.Write(tc.wire)
			if tc.wantErr == "" {
				if tcp, ok := c.(*net.TCPConn); ok {
					_ = tcp.CloseWrite()
				}
				var b [1]byte
				if _, err := r.Read(b[:]); !errors.Is(err, io.EOF) {
					t.Fatalf("expected EOF on truncated payload, got %v", err)
				}
			} else {
				got := readCRLFLine(t, r)
				if got != tc.wantErr {
					t.Fatalf("got %q, want %q", got, tc.wantErr)
				}
				var b [1]byte
				if _, err := r.Read(b[:]); !errors.Is(err, io.EOF) {
					t.Fatalf("expected server close after fatal error, got %v", err)
				}
			}
			_ = readProbe(t, probeCh)
		})
	}
}

func TestLIFODeferOnProbeBeforeEOF(t *testing.T) {
	var probeDone atomic.Bool
	cfg := DefaultConfig()
	cfg.OnProbe = func(p Probe) {
		time.Sleep(40 * time.Millisecond)
		probeDone.Store(true)
	}
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)

	_ = readCRLFLine(t, br) // INFO
	// Trigger deterministic server-initiated close via oversized payload error.
	_, _ = conn.Write([]byte("PUB orders.test 65537\r\n"))
	_ = readCRLFLine(t, br) // -ERR
	var eof [1]byte
	if _, err := br.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if !probeDone.Load() {
		t.Fatal("LIFO defer violated: peer observed TCP EOF before OnProbe completed")
	}
}

func TestConcurrencyCap64RaceAndZeroGoroutineLeak(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("nats-concurrency-key-01234567890"))

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	var (
		mu       sync.Mutex
		byClient = make(map[string]Probe)
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxConns = MaxConnsUpperBound // 64
	cfg.IdleTimeout = 5 * time.Second
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		cid := req.CampaignID
		if len(cid) < 8 {
			cid = "00000000"
		}
		return fmt.Sprintf("%s_race_%s_%s", w.TokenPrefix(), cid, req.Slot),
			"ht-" + cid[:8] + "-4001", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		byClient[p.ClientName] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)

	const maxCap = MaxConnsUpperBound
	conns := make([]net.Conn, maxCap)

	var connectWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		connectWG.Add(1)
		go func(idx int) {
			defer connectWG.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Errorf("worker %d dial: %v", idx, err)
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(c)
			_ = readCRLFLine(t, br) // INFO
			clientName := fmt.Sprintf("nats-worker-%02d", idx)
			_, _ = c.Write([]byte(fmt.Sprintf(`CONNECT {"name":%q,"auth_token":%q}`+"\r\n", clientName, tok)))
			if got := readCRLFLine(t, br); got != "+OK" {
				t.Errorf("worker %d CONNECT got %q", idx, got)
			}
			_, _ = c.Write([]byte("SUB orders.> s1\r\n"))
			if got := readCRLFLine(t, br); got != "+OK" {
				t.Errorf("worker %d SUB got %q", idx, got)
			}
			_ = readWireMSG(t, br)
			conns[idx] = c
		}(i)
	}
	connectWG.Wait()

	// Verify 65th connection is gated by the 64-slot semaphore until a slot frees.
	extraDone := make(chan struct{})
	go func() {
		defer close(extraDone)
		c65, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Errorf("worker 65 dial: %v", err)
			return
		}
		defer c65.Close()
		_ = c65.SetDeadline(time.Now().Add(5 * time.Second))
		br65 := bufio.NewReader(c65)
		_ = readCRLFLine(t, br65) // INFO (blocks until server accepts conn from semaphore)
		_, _ = c65.Write([]byte(`CONNECT {"name":"nats-worker-65"}` + "\r\n"))
		_ = readCRLFLine(t, br65)
	}()

	select {
	case <-extraDone:
		t.Fatal("65th connection completed while all 64 semaphore slots were occupied")
	case <-time.After(60 * time.Millisecond):
	}

	for i := 0; i < maxCap; i++ {
		if conns[i] != nil {
			_ = conns[i].Close()
		}
	}

	select {
	case <-extraDone:
	case <-time.After(3 * time.Second):
		t.Fatal("65th connection did not complete after slots were released")
	}

	shutdown()

	mu.Lock()
	if len(byClient) != maxCap+1 {
		t.Errorf("expected %d distinct client probes, got %d", maxCap+1, len(byClient))
	}
	for i := 0; i < maxCap; i++ {
		name := fmt.Sprintf("nats-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byClient[name]
		if !ok {
			t.Errorf("missing probe for %s", name)
			continue
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "nats-client/"+name {
			t.Errorf("worker %s attribution mismatch: %+v", name, p)
		}
	}
	mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("goroutine leak suspected: base=%d final=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestOpSecZeroLeakageAndZeroInputReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-clientname-reflect-9999",
		"evil-clientlang-reflect-8888",
		"evil-username-reflect-7777",
		"evil-password-reflect-6666",
		"evil-authtoken-reflect-5555",
		"evil-subfilter-reflect-4444",
		"evil-queuegroup-reflect-3333",
		"evil-pubsubject-reflect-2222",
		"evil-pubpayload-reflect-1111",
		"evil-unknowncmd-reflect-0000",
	}

	for _, tc := range []struct {
		name  string
		world *scene.World
	}{
		{name: "custom_profile", world: compileCustomWorld(t)},
		{name: "nil_world", world: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = tc.world
			addr, _, shutdown := startTestServer(t, cfg)
			defer shutdown()

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var wireTranscript bytes.Buffer
			tr := bufio.NewReader(io.TeeReader(conn, &wireTranscript))

			_ = readCRLFLine(t, tr) // INFO

			connectLine := fmt.Sprintf(
				`CONNECT {"verbose":true,"name":%q,"lang":%q,"user":%q,"pass":%q,"auth_token":%q}`+"\r\n",
				evilInputs[0], evilInputs[1], evilInputs[2], evilInputs[3], evilInputs[4],
			)
			_, _ = conn.Write([]byte(connectLine))
			_ = readCRLFLine(t, tr) // +OK

			_, _ = conn.Write([]byte("SUB > " + evilInputs[6] + " s1\r\n"))
			_ = readCRLFLine(t, tr) // +OK
			for i := 0; i < 5; i++ {
				_ = readWireMSG(t, tr)
			}

			_, _ = conn.Write([]byte("SUB " + evilInputs[5] + " s2\r\n"))
			_ = readCRLFLine(t, tr) // +OK

			_, _ = conn.Write([]byte(fmt.Sprintf("PUB %s %d\r\n%s\r\n", evilInputs[7], len(evilInputs[8]), evilInputs[8])))
			_ = readCRLFLine(t, tr) // +OK

			_, _ = conn.Write([]byte(evilInputs[9] + "\r\n"))
			_ = readCRLFLine(t, tr) // -ERR

			_, _ = conn.Write([]byte("PING\r\n"))
			_ = readCRLFLine(t, tr) // PONG

			lowerWire := strings.ToLower(wireTranscript.String())
			for _, word := range banned {
				if strings.Contains(lowerWire, word) {
					t.Errorf("OpSec leak: server wire transcript contains banned substring %q", word)
				}
			}
			for _, evil := range evilInputs {
				if strings.Contains(lowerWire, strings.ToLower(evil)) {
					t.Errorf("input reflection leak: server wire transcript echoed %q", evil)
				}
			}
		})
	}
}

func TestConfigNormalizationFallbacksCapsAndTarpit(t *testing.T) {
	srvHigh := New(Config{
		MaxConns:    9999,
		MaxCommands: 9999,
		DelayMin:    -5 * time.Millisecond,
		DelayMax:    -1 * time.Millisecond,
	})
	if srvHigh.cfg.MaxConns != MaxConnsUpperBound ||
		srvHigh.cfg.MaxCommands != MaxCommandsUpperBound ||
		srvHigh.cfg.TokenChannel != DefaultTokenChannel ||
		srvHigh.cfg.DelayMin != 0 || srvHigh.cfg.DelayMax != 0 {
		t.Fatalf("high config normalization failed: %+v", srvHigh.cfg)
	}

	srvLow := New(Config{MaxConns: -3, MaxCommands: -3})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxCommands != 1 {
		t.Fatalf("low config normalization failed: %+v", srvLow.cfg)
	}
	if err := srvLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Verify SigningKey fallback mint without MintToken callback, tarpit delay,
	// subscription cap 32, and MaxCommands cap.
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("nats-fallback-edge-key-012345678"))
	probeCh := make(chan Probe, 4)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.MaxCommands = 40
	cfg.DelayMin = 2 * time.Millisecond
	cfg.DelayMax = 5 * time.Millisecond
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	_ = readCRLFLine(t, br) // INFO

	_, _ = c.Write([]byte("SUB orders.> s0\r\n"))
	_ = readCRLFLine(t, br) // +OK
	_ = readWireMSG(t, br)

	// Send 39 more distinct SUBs (hitting MaxCommands=40 and Subscriptions cap 32).
	for i := 1; i < 40; i++ {
		_, _ = c.Write([]byte(fmt.Sprintf("SUB unmatch.topic.%02d s%d\r\n", i, i)))
		_ = readCRLFLine(t, br) // +OK
	}
	// After 40 commands, server closes cleanly.
	var eof [1]byte
	if _, err := br.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after MaxCommands=40, got %v", err)
	}
	p := readProbe(t, probeCh)
	if p.CommandCount != 40 || len(p.Commands) != maxProbeCommands || len(p.Subscriptions) != maxProbeSubscriptions {
		t.Fatalf("caps mismatch: count=%d cmds=%d subs=%d", p.CommandCount, len(p.Commands), len(p.Subscriptions))
	}
	if p.TokenIssued == "" || len(p.IssuedTokens) != 3 {
		t.Fatalf("SigningKey fallback mint failed: %+v", p)
	}
	if p.StallMS < 1 {
		t.Fatalf("expected positive StallMS from tarpit delay, got %d", p.StallMS)
	}

	// Verify context cancellation aborts tarpit delay immediately.
	dcfg := DefaultConfig()
	dcfg.DelayMin = 5 * time.Second
	dcfg.DelayMax = 5 * time.Second
	srvDelay := New(dcfg)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvDelay.handleConn(ctx, serverConn)
	}()
	brPipe := bufio.NewReader(clientConn)
	_ = readCRLFLine(t, brPipe) // INFO
	_, _ = clientConn.Write([]byte("PING\r\n"))
	time.AfterFunc(30*time.Millisecond, cancel)
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not respect context cancellation")
	}

	// Direct helper edge coverage.
	if remoteAddrString(nil) != "" || remoteAddrIP(nil) != "" {
		t.Fatal("nil addr helpers should return empty string")
	}
	if channelLabel(DefaultTokenChannel) != "nats" || channelLabel(250) != "unknown" {
		t.Fatalf("unexpected channelLabel results")
	}
	if stripNUL("abc\x00def") != "abc" || isHex12("short") || isHex12("zzzzzzzzzzzz") {
		t.Fatal("helper edge check failed")
	}
}

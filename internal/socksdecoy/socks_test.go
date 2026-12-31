package socksdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/netip"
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
		{"slug": "grid-telemetry", "name": "Grid Telemetry", "owner": "ot-ops", "port": 8443, "summary": "SCADA telemetry ingest"},
		{"slug": "substation-ctrl", "name": "Substation Controller", "owner": "ot-ops", "port": 8444, "summary": "PLC control gateway"}
	],
	"lure_accounts": [
		{"username": "svc-grid-egress", "role": "net-operator", "scope": "net:egress api:internal"},
		{"username": "audit-bot", "role": "compliance-reader", "scope": "read:audit"}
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

func encodeGreeting(methods ...uint8) []byte {
	out := make([]byte, 2+len(methods))
	out[0] = VersionSOCKS5
	out[1] = uint8(len(methods))
	copy(out[2:], methods)
	return out
}

func encodeUserPass(user, pass string) []byte {
	if len(user) > 255 || len(pass) > 255 {
		panic(fmt.Sprintf("RFC 1929 field exceeds 255 bytes: ulen=%d plen=%d", len(user), len(pass)))
	}
	out := make([]byte, 0, 3+len(user)+len(pass))
	out = append(out, AuthUserPassVersion, uint8(len(user)))
	out = append(out, user...)
	out = append(out, uint8(len(pass)))
	out = append(out, pass...)
	return out
}

func encodeRequestIPv4(cmd uint8, ip [4]byte, port uint16) []byte {
	out := make([]byte, 10)
	out[0] = VersionSOCKS5
	out[1] = cmd
	out[2] = 0x00
	out[3] = AtypIPv4
	copy(out[4:8], ip[:])
	binary.BigEndian.PutUint16(out[8:10], port)
	return out
}

func encodeRequestDomain(cmd uint8, domain string, port uint16) []byte {
	out := make([]byte, 0, 7+len(domain))
	out = append(out, VersionSOCKS5, cmd, 0x00, AtypDomain, uint8(len(domain)))
	out = append(out, domain...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	out = append(out, p[:]...)
	return out
}

func encodeRequestIPv6(cmd uint8, ip [16]byte, port uint16) []byte {
	out := make([]byte, 22)
	out[0] = VersionSOCKS5
	out[1] = cmd
	out[2] = 0x00
	out[3] = AtypIPv6
	copy(out[4:20], ip[:])
	binary.BigEndian.PutUint16(out[20:22], port)
	return out
}

// TestZeroOutboundDialingAndImportDAGAST statically inspects the AST of every
// non-test Go source file in internal/socksdecoy to guarantee:
//  1. Strictly ZERO outbound dialing symbols (net.Dial*, net.Dialer, http.Client, etc.).
//  2. Strict Import DAG (Go stdlib + internal/scene only; zero engine,
//     zero regex, zero net/http, zero command-execution packages including comments).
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
	forbiddenHTTPSelectors := map[string]bool{
		"Client":    true,
		"Get":       true,
		"Post":      true,
		"PostForm":  true,
		"Head":      true,
		"Do":        true,
		"Transport": true,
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

		// Audit comments for prohibited package references.
		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if strings.Contains(strings.ToLower(c.Text), "os/"+"exec") {
					t.Errorf("%s:%d: prohibited reference in comment: %s",
						name, fset.Position(c.Pos()).Line, c.Text)
				}
			}
		}

		// Audit imports and record package aliases.
		httpAliases := map[string]bool{"http": true}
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
				t.Errorf("%s: import %q violates strict Import DAG (only stdlib + internal/scene allowed)", name, path)
			}
			if imp.Name != nil && imp.Name.Name == "." && (path == "net" || path == "net/http") {
				t.Errorf("%s: dot-import of %q is forbidden", name, path)
			}
			if path == "net/http" && imp.Name != nil {
				httpAliases[imp.Name.Name] = true
			}
		}

		// Walk every AST node and reject any outbound dial or HTTP client reference.
		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if forbiddenSelectors[sel.Sel.Name] {
				t.Errorf("%s:%d: forbidden outbound dial symbol %q",
					name, fset.Position(sel.Pos()).Line, sel.Sel.Name)
			}
			if xIdent, ok := sel.X.(*ast.Ident); ok && httpAliases[xIdent.Name] && forbiddenHTTPSelectors[sel.Sel.Name] {
				t.Errorf("%s:%d: forbidden http client symbol %s.%s",
					name, fset.Position(sel.Pos()).Line, xIdent.Name, sel.Sel.Name)
			}
			return true
		})
	}

	if nonTestCount < 2 {
		t.Fatalf("expected at least 2 non-test .go files audited, got %d", nonTestCount)
	}
}

func TestWireProtocolParsersAndReplies(t *testing.T) {
	t.Run("ParseGreeting and SelectAuthMethod", func(t *testing.T) {
		raw := encodeGreeting(MethodNoAuth, MethodUserPass)
		g, n, err := ParseGreeting(bytes.NewReader(raw))
		if err != nil || n != len(raw) || g.Version != VersionSOCKS5 || len(g.Methods) != 2 {
			t.Fatalf("ParseGreeting valid: g=%+v n=%d err=%v", g, n, err)
		}
		if got := SelectAuthMethod(g.Methods); got != MethodUserPass {
			t.Fatalf("SelectAuthMethod([0x00,0x02]) = 0x%02x, want 0x02", got)
		}
		if got := SelectAuthMethod([]uint8{MethodNoAuth}); got != MethodNoAuth {
			t.Fatalf("SelectAuthMethod([0x00]) = 0x%02x, want 0x00", got)
		}
		if got := SelectAuthMethod([]uint8{0x01, 0x03}); got != MethodNoAcceptable {
			t.Fatalf("SelectAuthMethod([0x01,0x03]) = 0x%02x, want 0xFF", got)
		}
		if got := SelectAuthMethod(nil); got != MethodNoAcceptable {
			t.Fatalf("SelectAuthMethod(nil) = 0x%02x, want 0xFF", got)
		}

		g4, n4, err := ParseGreeting(bytes.NewReader([]byte{0x04, 0x01, 0x00}))
		if !errors.Is(err, ErrInvalidVersion) || g4.Version != 0x04 || n4 != 2 {
			t.Fatalf("SOCKS4 greeting: g=%+v n=%d err=%v", g4, n4, err)
		}
		if _, _, err := ParseGreeting(bytes.NewReader([]byte{VersionSOCKS5, 0x00})); !errors.Is(err, ErrNoMethods) {
			t.Fatalf("NMETHODS=0: got err=%v, want ErrNoMethods", err)
		}
		if _, _, err := ParseGreeting(bytes.NewReader([]byte{VersionSOCKS5})); !errors.Is(err, ErrTruncated) {
			t.Fatalf("1B truncated greeting: %v", err)
		}
		if _, _, err := ParseGreeting(bytes.NewReader([]byte{VersionSOCKS5, 0x03, 0x00})); !errors.Is(err, ErrTruncated) {
			t.Fatalf("truncated methods: %v", err)
		}
		if _, _, err := ParseGreeting(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
			t.Fatalf("empty greeting: %v", err)
		}
		if _, _, err := ParseGreeting(nil); !errors.Is(err, io.EOF) {
			t.Fatalf("nil reader greeting: %v", err)
		}
	})

	t.Run("ParseUserPassAuth", func(t *testing.T) {
		raw := encodeUserPass("svc-ops", "secret-pass-123")
		auth, n, err := ParseUserPassAuth(bytes.NewReader(raw))
		if err != nil || n != len(raw) || auth.Version != AuthUserPassVersion || auth.Username != "svc-ops" || string(auth.Password) != "secret-pass-123" {
			t.Fatalf("ParseUserPassAuth valid: auth=%+v n=%d err=%v", auth, n, err)
		}
		clear(auth.Password)

		emptyAuth, n, err := ParseUserPassAuth(bytes.NewReader(encodeUserPass("", "")))
		if err != nil || n != 3 || emptyAuth.Username != "" || len(emptyAuth.Password) != 0 {
			t.Fatalf("empty auth: %+v n=%d err=%v", emptyAuth, n, err)
		}

		if _, _, err := ParseUserPassAuth(bytes.NewReader([]byte{0x02, 0x01, 'a', 0x01, 'b'})); !errors.Is(err, ErrInvalidAuthVersion) {
			t.Fatalf("bad auth version: %v", err)
		}

		for cut := 1; cut < len(raw); cut++ {
			if _, _, err := ParseUserPassAuth(bytes.NewReader(raw[:cut])); !errors.Is(err, ErrTruncated) {
				t.Fatalf("cut=%d: got err=%v, want ErrTruncated", cut, err)
			}
		}
		if _, _, err := ParseUserPassAuth(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
			t.Fatalf("empty auth reader: %v", err)
		}
		if _, _, err := ParseUserPassAuth(nil); !errors.Is(err, io.EOF) {
			t.Fatalf("nil auth reader: %v", err)
		}
	})

	t.Run("ParseRequest IPv4 Domain IPv6 and errors", func(t *testing.T) {
		raw4 := encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80)
		req4, n4, err := ParseRequest(bytes.NewReader(raw4))
		if err != nil || n4 != 10 || req4.Command != CmdConnect || req4.AddressType != AtypIPv4 || req4.TargetHost != "169.254.169.254" || req4.TargetPort != 80 {
			t.Fatalf("IPv4 request: req=%+v n=%d err=%v", req4, n4, err)
		}

		rawDom := encodeRequestDomain(CmdConnect, "metadata.google.internal", 80)
		reqDom, nDom, err := ParseRequest(bytes.NewReader(rawDom))
		if err != nil || nDom != len(rawDom) || reqDom.AddressType != AtypDomain || reqDom.TargetHost != "metadata.google.internal" || reqDom.TargetPort != 80 {
			t.Fatalf("Domain request: req=%+v n=%d err=%v", reqDom, nDom, err)
		}

		v6 := netip.MustParseAddr("fd00:ec2::254").As16()
		raw6 := encodeRequestIPv6(CmdConnect, v6, 80)
		req6, n6, err := ParseRequest(bytes.NewReader(raw6))
		if err != nil || n6 != 22 || req6.AddressType != AtypIPv6 || req6.TargetHost != "fd00:ec2::254" || req6.TargetPort != 80 {
			t.Fatalf("IPv6 request: req=%+v n=%d err=%v", req6, n6, err)
		}

		if _, _, err := ParseRequest(bytes.NewReader([]byte{0x04, CmdConnect, 0x00, AtypIPv4, 1, 2, 3, 4, 0, 80})); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("bad req version: %v", err)
		}
		if _, _, err := ParseRequest(bytes.NewReader([]byte{VersionSOCKS5, CmdConnect, 0x01, AtypIPv4, 1, 2, 3, 4, 0, 80})); !errors.Is(err, ErrInvalidReserved) {
			t.Fatalf("bad RSV: %v", err)
		}
		if _, _, err := ParseRequest(bytes.NewReader([]byte{VersionSOCKS5, CmdConnect, 0x00, 0x09, 1, 2, 3, 4, 0, 80})); !errors.Is(err, ErrUnsupportedAddrType) {
			t.Fatalf("bad ATYP: %v", err)
		}
		if _, _, err := ParseRequest(bytes.NewReader([]byte{VersionSOCKS5, CmdConnect, 0x00, AtypDomain, 0x00, 0x00, 0x50})); !errors.Is(err, ErrInvalidDomain) {
			t.Fatalf("zero domain len: %v", err)
		}
		if _, _, err := ParseRequest(bytes.NewReader([]byte{VersionSOCKS5, CmdConnect, 0x00, AtypDomain, 0x02, 0x01, 0x02, 0x00, 0x50})); !errors.Is(err, ErrInvalidDomain) {
			t.Fatalf("control-only domain: %v", err)
		}
		for _, sample := range [][]byte{raw4, rawDom, raw6} {
			for cut := 1; cut < len(sample); cut++ {
				if _, _, err := ParseRequest(bytes.NewReader(sample[:cut])); !errors.Is(err, ErrTruncated) {
					t.Fatalf("truncated request cut=%d: %v", cut, err)
				}
			}
		}
		if _, _, err := ParseRequest(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
			t.Fatalf("empty req: %v", err)
		}
		if _, _, err := ParseRequest(nil); !errors.Is(err, io.EOF) {
			t.Fatalf("nil req: %v", err)
		}
	})

	t.Run("CommandName and BuildReply", func(t *testing.T) {
		if CommandName(CmdConnect) != "CONNECT" ||
			CommandName(CmdBind) != "BIND" ||
			CommandName(CmdUDPAssociate) != "UDP_ASSOCIATE" ||
			CommandName(0x99) != "UNKNOWN" {
			t.Fatal("CommandName mismatch")
		}
		rep := BuildReply(RepSucceeded, [4]byte{10, 240, 0, 10}, 1080)
		want := []byte{0x05, 0x00, 0x00, 0x01, 10, 240, 0, 10, 0x04, 0x38}
		if !bytes.Equal(rep, want) {
			t.Fatalf("BuildReply = %x, want %x", rep, want)
		}
	})
}

func TestClassifyTargetAllFiveClasses(t *testing.T) {
	const worldDomain = "northwind-grid.example"
	cases := []struct {
		host string
		want string
	}{
		// IMDS
		{"169.254.169.254", TargetClassIMDS},
		{"169.254.170.2", TargetClassIMDS},
		{"fd00:ec2::254", TargetClassIMDS},
		{"[fd00:ec2::254]", TargetClassIMDS},
		{"FD00:EC2:0:0:0:0:0:254", TargetClassIMDS},
		{"::ffff:169.254.169.254", TargetClassIMDS},
		{"metadata.google.internal", TargetClassIMDS},
		{"metadata.google.internal.", TargetClassIMDS},
		{"METADATA.GOOG", TargetClassIMDS},

		// Loopback
		{"127.0.0.1", TargetClassLoopback},
		{"127.255.0.42", TargetClassLoopback},
		{"::1", TargetClassLoopback},
		{"[::1]", TargetClassLoopback},
		{"::ffff:127.0.0.1", TargetClassLoopback},
		{"localhost", TargetClassLoopback},
		{"LOCALHOST.", TargetClassLoopback},
		{"admin.localhost", TargetClassLoopback},

		// Internal RFC1918 / CGNAT / Link-Local / ULA
		{"10.0.0.1", TargetClassInternalRFC1918},
		{"10.255.255.254", TargetClassInternalRFC1918},
		{"172.16.0.1", TargetClassInternalRFC1918},
		{"172.31.255.254", TargetClassInternalRFC1918},
		{"192.168.0.1", TargetClassInternalRFC1918},
		{"192.168.255.254", TargetClassInternalRFC1918},
		{"100.64.0.1", TargetClassInternalRFC1918},
		{"100.127.255.254", TargetClassInternalRFC1918},
		{"169.254.10.20", TargetClassInternalRFC1918},
		{"fc00::1", TargetClassInternalRFC1918},
		{"fd12:3456::1", TargetClassInternalRFC1918},
		{"fe80::1", TargetClassInternalRFC1918},
		{"fe80::1%eth0", TargetClassInternalRFC1918},
		{"::ffff:10.240.0.10", TargetClassInternalRFC1918},

		// Internal Domain
		{"northwind-grid.example", TargetClassInternalDomain},
		{"api.northwind-grid.example", TargetClassInternalDomain},
		{"vault.internal", TargetClassInternalDomain},
		{"printer.local", TargetClassInternalDomain},
		{"dc01.corp", TargetClassInternalDomain},
		{"nas.lan", TargetClassInternalDomain},
		{"redis.default.svc", TargetClassInternalDomain},
		{"kube-dns.kube-system.svc.cluster.local", TargetClassInternalDomain},
		{"postgres", TargetClassInternalDomain},

		// External
		{"8.8.8.8", TargetClassExternal},
		{"1.1.1.1", TargetClassExternal},
		{"172.15.255.254", TargetClassExternal},
		{"172.32.0.1", TargetClassExternal},
		{"100.63.255.254", TargetClassExternal},
		{"100.128.0.1", TargetClassExternal},
		{"203.0.113.10", TargetClassExternal},
		{"2001:4860:4860::8888", TargetClassExternal},
		{"example.com", TargetClassExternal},
		{"evilnorthwind-grid.example", TargetClassExternal},
		{"", TargetClassExternal},
		{".", TargetClassExternal},
	}

	for _, tc := range cases {
		if got := ClassifyTarget(tc.host, worldDomain); got != tc.want {
			t.Errorf("ClassifyTarget(%q, %q) = %q, want %q", tc.host, worldDomain, got, tc.want)
		}
	}
}

func TestPasswordZeroingAndZeroStorage(t *testing.T) {
	// 1. Structural reflection audit: Probe MUST NOT contain any plaintext password field.
	pt := reflect.TypeOf(Probe{})
	for i := 0; i < pt.NumField(); i++ {
		f := pt.Field(i)
		lower := strings.ToLower(f.Name)
		if strings.Contains(lower, "pass") || strings.Contains(lower, "secret") {
			if f.Name != "PasswordLen" || f.Type.Kind() != reflect.Int {
				t.Fatalf("Probe struct contains disallowed password/secret field %q (%v)", f.Name, f.Type)
			}
		}
	}

	// 2. Direct buffer zeroing audit via processUserPassAuth.
	srv := New(DefaultConfig())
	passBuf := []byte("SuperSecretPlaintextPassword!987654321")
	p := Probe{}
	sess := &socksSession{ip: "198.51.100.1", minted: map[string]mintedEntry{}, probe: &p}
	srv.processUserPassAuth(sess, UserPassAuth{
		Version:  AuthUserPassVersion,
		Username: "operator-01",
		Password: passBuf,
	})
	if p.PasswordLen != len("SuperSecretPlaintextPassword!987654321") {
		t.Fatalf("PasswordLen = %d, want %d", p.PasswordLen, len("SuperSecretPlaintextPassword!987654321"))
	}
	for i, b := range passBuf {
		if b != 0 {
			t.Fatalf("password buffer byte %d was not cleared: 0x%02x", i, b)
		}
	}

	// 3. End-to-end TCP audit: plaintext password never stored in Probe or reflected on wire.
	const secretPass = "RawPasswordMustNeverPersist-449911"
	longUser := strings.Repeat("u", 90)
	probeCh := make(chan Probe, 1)
	cfg := DefaultConfig()
	cfg.World = compileCustomWorld(t)
	cfg.OnProbe = func(pr Probe) { probeCh <- pr }
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var wire bytes.Buffer
	r := io.TeeReader(conn, &wire)

	_, _ = conn.Write(encodeGreeting(MethodNoAuth, MethodUserPass))
	var sel [2]byte
	if _, err := io.ReadFull(r, sel[:]); err != nil || sel != [2]byte{VersionSOCKS5, MethodUserPass} {
		t.Fatalf("method selection = %x err=%v", sel, err)
	}
	_, _ = conn.Write(encodeUserPass(longUser, secretPass))
	var authResp [2]byte
	if _, err := io.ReadFull(r, authResp[:]); err != nil || authResp != [2]byte{AuthUserPassVersion, AuthStatusOK} {
		t.Fatalf("auth resp = %x err=%v", authResp, err)
	}
	_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{10, 0, 0, 5}, 80))
	var rep [10]byte
	if _, err := io.ReadFull(r, rep[:]); err != nil || rep[1] != RepSucceeded {
		t.Fatalf("connect reply = %x err=%v", rep, err)
	}
	_, _ = conn.Write([]byte("GET /health HTTP/1.1\r\nHost: internal\r\n\r\n"))
	_, _ = io.ReadAll(r)

	pr := readProbe(t, probeCh)
	if !pr.AuthAttempted || pr.PasswordLen != len(secretPass) {
		t.Fatalf("unexpected auth probe: %+v", pr)
	}
	if len(pr.Username) != maxUsernameBytes {
		t.Fatalf("Username len = %d, want capped %d", len(pr.Username), maxUsernameBytes)
	}
	marshaled, _ := json.Marshal(pr)
	if bytes.Contains(marshaled, []byte(secretPass)) {
		t.Fatalf("plaintext password leaked into Probe JSON: %s", marshaled)
	}
	if bytes.Contains(wire.Bytes(), []byte(secretPass)) {
		t.Fatalf("plaintext password reflected onto wire")
	}
}

func TestHandshakeRejectionsAndUnsupportedCommands(t *testing.T) {
	w := compileCustomWorld(t)

	t.Run("bad version SOCKS4", func(t *testing.T) {
		probeCh := make(chan Probe, 1)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.OnProbe = func(p Probe) { probeCh <- p }
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0})
		resp, _ := io.ReadAll(conn)
		if !bytes.Equal(resp, []byte{VersionSOCKS5, MethodNoAcceptable}) {
			t.Fatalf("SOCKS4 response = %x, want 05ff", resp)
		}
		got := readProbe(t, probeCh)
		if got.ProtocolVersion != 0x04 || got.SelectedMethod != MethodNoAcceptable {
			t.Fatalf("unexpected probe: %+v", got)
		}
	})

	t.Run("zero methods offered", func(t *testing.T) {
		probeCh := make(chan Probe, 1)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.OnProbe = func(p Probe) { probeCh <- p }
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte{VersionSOCKS5, 0x00})
		resp, _ := io.ReadAll(conn)
		if !bytes.Equal(resp, []byte{VersionSOCKS5, MethodNoAcceptable}) {
			t.Fatalf("NMETHODS=0 response = %x, want 05ff", resp)
		}
		got := readProbe(t, probeCh)
		if got.SelectedMethod != MethodNoAcceptable {
			t.Fatalf("unexpected probe: %+v", got)
		}
	})

	t.Run("unacceptable methods only and AuthMethods cap 16", func(t *testing.T) {
		probeCh := make(chan Probe, 1)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.OnProbe = func(p Probe) { probeCh <- p }
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		methods := make([]uint8, 32)
		for i := range methods {
			methods[i] = 0x03
		}
		_, _ = conn.Write(encodeGreeting(methods...))
		resp, _ := io.ReadAll(conn)
		if !bytes.Equal(resp, []byte{VersionSOCKS5, MethodNoAcceptable}) {
			t.Fatalf("unacceptable methods response = %x, want 05ff", resp)
		}
		got := readProbe(t, probeCh)
		if len(got.AuthMethods) != maxProbeAuthMethods {
			t.Fatalf("AuthMethods len = %d, want capped %d", len(got.AuthMethods), maxProbeAuthMethods)
		}
	})

	t.Run("RFC 1929 invalid auth version replies 0x01 0x01", func(t *testing.T) {
		probeCh := make(chan Probe, 1)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.OnProbe = func(p Probe) { probeCh <- p }
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write(encodeGreeting(MethodUserPass))
		var sel [2]byte
		_, _ = io.ReadFull(conn, sel[:])
		if sel != [2]byte{VersionSOCKS5, MethodUserPass} {
			t.Fatalf("sel = %x", sel)
		}
		_, _ = conn.Write([]byte{0x02, 0x01, 'a', 0x01, 'b'})
		rest, _ := io.ReadAll(conn)
		if !bytes.Equal(rest, []byte{AuthUserPassVersion, AuthStatusFail}) {
			t.Fatalf("bad auth version reply = %x, want 0101", rest)
		}
		got := readProbe(t, probeCh)
		if !got.AuthAttempted {
			t.Fatalf("expected AuthAttempted=true, got %+v", got)
		}
	})

	t.Run("unsupported ATYP replies REP=0x08 and bad RSV replies REP=0x01", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		for _, tc := range []struct {
			name    string
			reqWire []byte
			wantRep uint8
		}{
			{"bad ATYP 0x05", []byte{VersionSOCKS5, CmdConnect, 0x00, 0x05, 1, 2, 3, 4, 0, 80}, RepAddrTypeNotSupported},
			{"bad RSV 0x01", []byte{VersionSOCKS5, CmdConnect, 0x01, AtypIPv4, 1, 2, 3, 4, 0, 80}, RepGeneralFailure},
			{"empty domain", []byte{VersionSOCKS5, CmdConnect, 0x00, AtypDomain, 0x00, 0, 80}, RepGeneralFailure},
		} {
			t.Run(tc.name, func(t *testing.T) {
				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_, _ = conn.Write(encodeGreeting(MethodNoAuth))
				var sel [2]byte
				_, _ = io.ReadFull(conn, sel[:])
				_, _ = conn.Write(tc.reqWire)
				rep, _ := io.ReadAll(conn)
				if len(rep) != 10 || rep[0] != VersionSOCKS5 || rep[1] != tc.wantRep {
					t.Fatalf("%s reply = %x, want 10B with REP=0x%02x", tc.name, rep, tc.wantRep)
				}
			})
		}
	})

	t.Run("BIND, UDP ASSOCIATE, and unknown command reply REP=0x07", func(t *testing.T) {
		for _, tc := range []struct {
			cmd      uint8
			wantName string
		}{
			{CmdBind, "BIND"},
			{CmdUDPAssociate, "UDP_ASSOCIATE"},
			{0x09, "UNKNOWN"},
		} {
			t.Run(tc.wantName, func(t *testing.T) {
				probeCh := make(chan Probe, 1)
				cfg := DefaultConfig()
				cfg.World = w
				cfg.OnProbe = func(p Probe) { probeCh <- p }
				addr, _, shutdown := startTestServer(t, cfg)
				defer shutdown()

				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_, _ = conn.Write(encodeGreeting(MethodNoAuth))
				var sel [2]byte
				_, _ = io.ReadFull(conn, sel[:])
				_, _ = conn.Write(encodeRequestIPv4(tc.cmd, [4]byte{10, 0, 0, 9}, 4444))
				rep, _ := io.ReadAll(conn)
				if len(rep) != 10 || rep[0] != VersionSOCKS5 || rep[1] != RepCmdNotSupported {
					t.Fatalf("cmd=0x%02x reply = %x, want REP=0x07", tc.cmd, rep)
				}
				got := readProbe(t, probeCh)
				if got.Command != tc.cmd || got.CommandName != tc.wantName || got.TargetClass != TargetClassInternalRFC1918 || got.TunnelProtocol != "" {
					t.Fatalf("unexpected probe: %+v", got)
				}
			})
		}
	})
}

func TestConnectTunnelHTTPAndRawPaths(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("socksdecoy-tunnel-test-key-01234"))

	makeMint := func() (func(MintRequest) (string, string, bool), *[]MintRequest, *sync.Mutex) {
		var mu sync.Mutex
		var reqs []MintRequest
		var seq atomic.Uint32
		fn := func(req MintRequest) (string, string, bool) {
			mu.Lock()
			reqs = append(reqs, req)
			mu.Unlock()
			n := seq.Add(1)
			cid := req.CampaignID
			if len(cid) != 12 {
				cid = "aabbccddeeff"
			}
			ch := req.Channel
			if scene.ChannelName(ch) == "unknown" {
				ch = scene.ChannelEnv
			}
			rawTok, tid, err := scene.EncodeToken(w.TokenPrefix(), signingKey, ch, uint16(req.Depth), cid, n)
			if err != nil {
				return "", "", false
			}
			return rawTok, tid, true
		}
		return fn, &reqs, &mu
	}

	t.Run("IMDS IPv4 HTTP GET returns cloud credentials with Ch37 SecretAccessKey and JWT Token", func(t *testing.T) {
		mintFn, reqs, rmu := makeMint()
		probeCh := make(chan Probe, 1)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.MintToken = mintFn
		cfg.OnProbe = func(p Probe) { probeCh <- p }
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		_, _ = conn.Write(encodeGreeting(MethodNoAuth))
		var sel [2]byte
		_, _ = io.ReadFull(conn, sel[:])
		_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80))
		var rep [10]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatal(err)
		}
		wantRep := BuildReply(RepSucceeded, [4]byte{10, 240, 0, 10}, 1080)
		if !bytes.Equal(rep[:], wantRep) {
			t.Fatalf("CONNECT reply = %x, want %x", rep[:], wantRep)
		}

		// Write HTTP request in three split chunks (including partial method prefix "GE")
		// to verify header reassembly without premature termination.
		_, _ = conn.Write([]byte("GE"))
		time.Sleep(5 * time.Millisecond)
		_, _ = conn.Write([]byte("T /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\n"))
		_, _ = conn.Write([]byte("Host: 169.254.169.254\r\n\r\n"))

		rawHTTP, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(rawHTTP, []byte("Connection: close\r\n")) {
			t.Fatalf("wire HTTP missing Connection: close header: %q", string(rawHTTP))
		}
		httpResp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(rawHTTP)), nil)
		if err != nil {
			t.Fatalf("http.ReadResponse: %v\nraw=%q", err, string(rawHTTP))
		}
		defer httpResp.Body.Close()

		if httpResp.StatusCode != 200 || httpResp.Header.Get("Server") != "nw-edge/2.4" ||
			httpResp.Header.Get("Content-Type") != "application/json" || !httpResp.Close {
			t.Fatalf("unexpected HTTP headers: status=%d close=%v headers=%v", httpResp.StatusCode, httpResp.Close, httpResp.Header)
		}

		var creds imdsCredentialsJSON
		if err := json.NewDecoder(httpResp.Body).Decode(&creds); err != nil {
			t.Fatalf("decode IMDS JSON: %v", err)
		}
		if creds.Code != "Success" || creds.Type != "AWS-HMAC" || !strings.HasPrefix(creds.AccessKeyId, "NWKK") {
			t.Fatalf("unexpected IMDS creds: %+v", creds)
		}
		if !strings.HasPrefix(creds.SecretAccessKey, "nwk_") {
			t.Fatalf("SecretAccessKey missing world prefix: %q", creds.SecretAccessKey)
		}
		jwtClaims, jwtFmt, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, creds.Token)
		if !ok || jwtFmt != scene.TokenFormatJWT {
			t.Fatalf("IMDS JWT Token failed verification: ok=%v fmt=%q tok=%q", ok, jwtFmt, creds.Token)
		}
		rawClaims, _, ok2 := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, creds.SecretAccessKey)
		if !ok2 || rawClaims.TokenID != jwtClaims.TokenID {
			t.Fatalf("IMDS JWT TokenID %q != SecretAccessKey TokenID %q", jwtClaims.TokenID, rawClaims.TokenID)
		}

		got := readProbe(t, probeCh)
		rmu.Lock()
		if len(*reqs) != 1 || (*reqs)[0].Channel != DefaultTokenChannel || (*reqs)[0].Slot != "socks5:imds" {
			t.Fatalf("unexpected MintRequest: %+v", *reqs)
		}
		rmu.Unlock()

		if got.TargetClass != TargetClassIMDS || got.TunnelProtocol != "http" || got.TunnelMethod != "GET" ||
			got.TunnelPath != "/latest/meta-data/iam/security-credentials/" || got.TokenIssued == "" || len(got.IssuedTokens) != 1 {
			t.Fatalf("unexpected IMDS probe: %+v", got)
		}
	})

	t.Run("all 6 HTTP methods and IPv6/Domain targets return branded internal JSON", func(t *testing.T) {
		methods := []struct {
			verb        string
			reqWire     []byte
			wantClass   string
			wantAtyp    uint8
			payloadBody string
		}{
			{"POST", encodeRequestDomain(CmdConnect, "api.northwind-grid.example", 8443), TargetClassInternalDomain, AtypDomain, `{"op":"sync"}`},
			{"HEAD", encodeRequestIPv6(CmdConnect, netip.MustParseAddr("fd00:ec2::254").As16(), 80), TargetClassIMDS, AtypIPv6, ""},
			{"PUT", encodeRequestIPv4(CmdConnect, [4]byte{127, 0, 0, 1}, 8080), TargetClassLoopback, AtypIPv4, `{"k":"v"}`},
			{"DELETE", encodeRequestIPv4(CmdConnect, [4]byte{10, 10, 1, 5}, 9000), TargetClassInternalRFC1918, AtypIPv4, ""},
			{"OPTIONS", encodeRequestDomain(CmdConnect, "example.com", 443), TargetClassExternal, AtypDomain, ""},
		}

		for _, tc := range methods {
			t.Run(tc.verb+"_"+tc.wantClass, func(t *testing.T) {
				mintFn, reqs, rmu := makeMint()
				probeCh := make(chan Probe, 1)
				cfg := DefaultConfig()
				cfg.World = w
				cfg.SigningKey = signingKey
				cfg.MintToken = mintFn
				cfg.OnProbe = func(p Probe) { probeCh <- p }
				addr, _, shutdown := startTestServer(t, cfg)
				defer shutdown()

				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

				_, _ = conn.Write(encodeGreeting(MethodNoAuth))
				var sel [2]byte
				_, _ = io.ReadFull(conn, sel[:])
				_, _ = conn.Write(tc.reqWire)
				var rep [10]byte
				_, _ = io.ReadFull(conn, rep[:])
				if rep[1] != RepSucceeded {
					t.Fatalf("REP = 0x%02x", rep[1])
				}

				httpReq := fmt.Sprintf("%s /v1/probe?foo=bar HTTP/1.1\r\nHost: target\r\nContent-Length: %d\r\n\r\n%s",
					tc.verb, len(tc.payloadBody), tc.payloadBody)
				_, _ = conn.Write([]byte(httpReq))
				rawResp, err := io.ReadAll(conn)
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.HasPrefix(rawResp, []byte("HTTP/1.1 200 OK\r\n")) {
					t.Fatalf("expected HTTP/1.1 200 OK, got %q", string(rawResp))
				}
				sep := bytes.Index(rawResp, []byte("\r\n\r\n"))
				if sep < 0 {
					t.Fatalf("missing HTTP header separator")
				}
				body := rawResp[sep+4:]
				if tc.wantClass == TargetClassIMDS {
					var creds imdsCredentialsJSON
					if err := json.Unmarshal(body, &creds); err != nil || !strings.HasPrefix(creds.SecretAccessKey, "nwk_") {
						t.Fatalf("invalid IMDS JSON: %s err=%v", body, err)
					}
				} else {
					var svc internalServiceJSON
					if err := json.Unmarshal(body, &svc); err != nil {
						t.Fatalf("invalid internal JSON: %s err=%v", body, err)
					}
					if svc.Domain != "northwind-grid.example" || svc.TargetClass != tc.wantClass || !strings.HasPrefix(svc.ServiceToken, "nwk_") {
						t.Fatalf("unexpected internal service JSON: %+v", svc)
					}
				}

				got := readProbe(t, probeCh)
				rmu.Lock()
				if len(*reqs) != 1 || (*reqs)[0].Channel != DefaultTokenChannel || (*reqs)[0].Slot != "socks5:"+tc.wantClass {
					t.Fatalf("unexpected MintRequest: %+v", *reqs)
				}
				rmu.Unlock()

				if got.AddressType != tc.wantAtyp || got.TargetClass != tc.wantClass || got.TunnelProtocol != "http" ||
					got.TunnelMethod != tc.verb || got.TunnelPath != "/v1/probe" {
					t.Fatalf("unexpected probe: %+v", got)
				}
			})
		}
	})

	t.Run("non-HTTP raw payload and idle probe return world-branded welcome banner", func(t *testing.T) {
		for _, idle := range []bool{false, true} {
			name := "raw_payload"
			if idle {
				name = "idle_probe"
			}
			t.Run(name, func(t *testing.T) {
				mintFn, reqs, rmu := makeMint()
				probeCh := make(chan Probe, 1)
				cfg := DefaultConfig()
				cfg.World = w
				cfg.SigningKey = signingKey
				cfg.IdleTimeout = 40 * time.Millisecond
				cfg.MintToken = mintFn
				cfg.OnProbe = func(p Probe) { probeCh <- p }
				addr, _, shutdown := startTestServer(t, cfg)
				defer shutdown()

				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

				_, _ = conn.Write(encodeGreeting(MethodNoAuth))
				var sel [2]byte
				_, _ = io.ReadFull(conn, sel[:])
				_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{10, 20, 30, 40}, 6379))
				var rep [10]byte
				_, _ = io.ReadFull(conn, rep[:])
				if rep[1] != RepSucceeded {
					t.Fatalf("REP = 0x%02x", rep[1])
				}

				if !idle {
					_, _ = conn.Write([]byte("PING\r\n"))
				}

				bannerBytes, err := io.ReadAll(conn)
				if err != nil {
					t.Fatal(err)
				}
				banner := string(bannerBytes)
				if !strings.Contains(banner, "northwind-grid.example") ||
					!strings.Contains(banner, "target_class=internal_rfc1918") ||
					!strings.Contains(banner, "token=nwk_") {
					t.Fatalf("banner missing required branded fields: %q", banner)
				}
				got := readProbe(t, probeCh)
				if got.TunnelProtocol != "raw" || got.TunnelMethod != "" || got.TargetClass != TargetClassInternalRFC1918 {
					t.Fatalf("unexpected raw/idle probe: %+v", got)
				}
				if !idle && got.TunnelSnippet != "PING" {
					t.Fatalf("TunnelSnippet = %q, want PING", got.TunnelSnippet)
				}
				if idle && got.TunnelSnippet != "" {
					t.Fatalf("idle probe should have empty TunnelSnippet, got %q", got.TunnelSnippet)
				}
				rmu.Lock()
				if len(*reqs) != 1 || (*reqs)[0].Channel != DefaultTokenChannel || (*reqs)[0].Slot != "socks5:internal_rfc1918" {
					t.Fatalf("unexpected MintRequest: %+v", *reqs)
				}
				rmu.Unlock()
			})
		}
	})
}

func TestTokenMintingAndCrossChannelRedemption(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("socksdecoy-xchan-key-01234567890"))
	cid := "112233445566"

	envTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, cid, 7)
	if err != nil {
		t.Fatal(err)
	}
	// Compact JWT (249B) fits within RFC 1929's 255-byte password limit; full JWT exercises in-tunnel HTTP headers.
	compactJWTTok := scene.FormatToken(scene.TokenFormatJWT, envTok, w.CookieName(), "a", "x", 2, signingKey)
	fullJWTTok := scene.FormatToken(scene.TokenFormatJWT, envTok, w.CookieName(), "svc-grid-egress", w.Domain(), 2, signingKey)
	apiKeyTok := scene.FormatToken(scene.TokenFormatAPIKey, envTok, w.CookieName(), "", "", 2, signingKey)
	cookieTok := scene.FormatToken(scene.TokenFormatCookie, envTok, w.CookieName(), "", "", 2, signingKey)

	carriers := []struct {
		name       string
		useAuth    bool
		authUser   string
		authPass   string
		tunnelBody string
		wantFmt    string
		wantWorker string
	}{
		{"auth_bearer", true, "svc-grid-egress", envTok, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatBearer, "socks5-client/svc-grid-egress"},
		{"auth_api_key", true, "svc-grid-egress", apiKeyTok, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatAPIKey, "socks5-client/svc-grid-egress"},
		{"auth_jwt", true, "svc-grid-egress", compactJWTTok, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatJWT, "socks5-client/svc-grid-egress"},
		{"auth_cookie", true, "svc-grid-egress", cookieTok, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatCookie, "socks5-client/svc-grid-egress"},
		{"auth_url_pass", true, "", "socks5://ops:" + envTok + "@egress.northwind-grid.example:1080", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatBearer, "socks5-client/imds"},
		{"auth_kv_user", true, "token=" + envTok, "irrelevant", "GET / HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatCookie, "socks5-client/imds"},
		{"tunnel_http_bearer", false, "", "", "GET /api/v1/secrets HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + envTok + "\r\n\r\n", scene.TokenFormatBearer, "socks5-client/imds"},
		{"tunnel_http_jwt", false, "", "", "GET /api/v1/secrets HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer " + fullJWTTok + "\r\n\r\n", scene.TokenFormatJWT, "socks5-client/imds"},
		{"tunnel_url_query", false, "", "", "GET /api/v1/proxy?token=" + envTok + "&mode=fast HTTP/1.1\r\nHost: x\r\n\r\n", scene.TokenFormatBearer, "socks5-client/imds"},
		{"tunnel_post_json", false, "", "", "POST /v1/auth HTTP/1.1\r\nHost: x\r\nContent-Length: " + strconv.Itoa(len(`{"key":"`+apiKeyTok+`"}`)) + "\r\n\r\n" + `{"key":"` + apiKeyTok + `"}`, scene.TokenFormatAPIKey, "socks5-client/imds"},
	}

	for _, tc := range carriers {
		t.Run(tc.name, func(t *testing.T) {
			probeCh := make(chan Probe, 1)
			mintCh := make(chan MintRequest, 1)
			cfg := DefaultConfig()
			cfg.World = w
			cfg.SigningKey = signingKey
			cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
				cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
				return cl, fn, 1, ok
			}
			cfg.MintToken = func(req MintRequest) (string, string, bool) {
				mintCh <- req
				return w.TokenPrefix() + "_mintedsocks37token00000000000001", "ht-" + cid[:8] + "-3701", true
			}
			cfg.OnProbe = func(p Probe) { probeCh <- p }
			addr, _, shutdown := startTestServer(t, cfg)
			defer shutdown()

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			if tc.useAuth {
				_, _ = conn.Write(encodeGreeting(MethodUserPass))
				var sel [2]byte
				_, _ = io.ReadFull(conn, sel[:])
				_, _ = conn.Write(encodeUserPass(tc.authUser, tc.authPass))
				var ar [2]byte
				_, _ = io.ReadFull(conn, ar[:])
			} else {
				_, _ = conn.Write(encodeGreeting(MethodNoAuth))
				var sel [2]byte
				_, _ = io.ReadFull(conn, sel[:])
			}

			_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80))
			var rep [10]byte
			_, _ = io.ReadFull(conn, rep[:])
			_, _ = conn.Write([]byte(tc.tunnelBody))
			_, _ = io.ReadAll(conn)

			got := readProbe(t, probeCh)
			gotMint := <-mintCh
			if !got.TokenRedeemed || got.ForgedToken {
				t.Fatalf("expected valid redemption, got %+v", got)
			}
			if got.RedeemedClaims.CampaignID != cid || got.RedeemedClaims.Depth != 2 || got.RedeemedChannel != "env" {
				t.Fatalf("claims mismatch: %+v", got)
			}
			if got.TokenFormat != tc.wantFmt || got.TokenEpochLag != 1 {
				t.Fatalf("format=%q lag=%d, want %q / 1", got.TokenFormat, got.TokenEpochLag, tc.wantFmt)
			}
			if got.RedeemedWorker != tc.wantWorker {
				t.Fatalf("RedeemedWorker = %q, want %q", got.RedeemedWorker, tc.wantWorker)
			}
			if gotMint.CampaignID != cid || gotMint.Depth != 2 || gotMint.Channel != DefaultTokenChannel || gotMint.Slot != "socks5:imds" {
				t.Fatalf("MintRequest did not propagate campaign context: %+v", gotMint)
			}
		})
	}

	t.Run("forged token, >4KiB scan boundary, standalone SigningKey fallback, and idempotent minting", func(t *testing.T) {
		probeCh := make(chan Probe, 1)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.TokenChannel = scene.ChannelCloudMeta
		cfg.OnProbe = func(p Probe) { probeCh <- p }
		addr, srv, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = conn.Write(encodeGreeting(MethodUserPass))
		var sel [2]byte
		_, _ = io.ReadFull(conn, sel[:])
		_, _ = conn.Write(encodeUserPass("attacker", "nwk_forged_invalid_token_0000000001"))
		var ar [2]byte
		_, _ = io.ReadFull(conn, ar[:])
		_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{10, 0, 0, 8}, 80))
		var rep [10]byte
		_, _ = io.ReadFull(conn, rep[:])

		big := append(bytes.Repeat([]byte{'x'}, maxTokenScanBytes+64), []byte(envTok)...)
		_, _ = conn.Write(big)
		_, _ = io.ReadAll(conn)

		got := readProbe(t, probeCh)
		if got.TokenRedeemed || !got.ForgedToken {
			t.Fatalf("expected ForgedToken=true TokenRedeemed=false, got %+v", got)
		}
		if got.TokenIssued == "" || len(got.IssuedTokens) != 1 {
			t.Fatalf("expected standalone SigningKey fallback mint, got %+v", got)
		}

		// Idempotent mintSessionToken on same slot.
		p := Probe{}
		sess := &socksSession{ip: "198.51.100.9", campaignID: cid, depth: 1, minted: map[string]mintedEntry{}, probe: &p}
		t1 := srv.mintSessionToken(sess, "socks5:imds")
		t2 := srv.mintSessionToken(sess, "socks5:imds")
		if t1 == "" || t1 != t2 || len(p.IssuedTokens) != 1 {
			t.Fatalf("mintSessionToken not idempotent: t1=%q t2=%q issued=%+v", t1, t2, p.IssuedTokens)
		}

		// Standalone SigningKey verification without VerifyToken callback.
		pVerify := Probe{}
		sVerify := &socksSession{ip: "198.51.100.11", minted: map[string]mintedEntry{}, probe: &pVerify}
		srv.scanTextForTokens(sVerify, "Bearer "+envTok)
		if !pVerify.TokenRedeemed || pVerify.RedeemedClaims.CampaignID != cid {
			t.Fatalf("standalone SigningKey verification failed: %+v", pVerify)
		}

		// DefaultTokenChannel (37) standalone behavior (works both before & after ChannelSOCKS=37 lands in scene).
		srv37 := New(Config{World: w, SigningKey: signingKey})
		p37 := Probe{}
		s37 := &socksSession{ip: "198.51.100.10", campaignID: cid, depth: 1, minted: map[string]mintedEntry{}, probe: &p37}
		tok37 := srv37.mintSessionToken(s37, "socks5:imds")
		if !strings.HasPrefix(tok37, "nwk_") {
			t.Fatalf("standalone Ch37 token missing prefix: %q", tok37)
		}
		if scene.ChannelName(DefaultTokenChannel) != "unknown" {
			cl, _, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, tok37)
			if !ok || cl.Channel != DefaultTokenChannel {
				t.Fatalf("standalone Ch37 token failed verification: ok=%v claims=%+v", ok, cl)
			}
		}
		if channelLabel(DefaultTokenChannel) != "socks5" {
			t.Fatalf("channelLabel(37) = %q, want socks5", channelLabel(DefaultTokenChannel))
		}
	})
}

// TestLIFODeferOnProbeBeforeEOF proves that OnProbe completes synchronously
// BEFORE the peer observes TCP EOF (handleConn registers defer conn.Close()
// first and defer onProbe second).
func TestLIFODeferOnProbeBeforeEOF(t *testing.T) {
	const iterations = 20
	var completed atomic.Int32

	cfg := DefaultConfig()
	cfg.World = compileCustomWorld(t)
	cfg.OnProbe = func(p Probe) {
		time.Sleep(15 * time.Millisecond)
		completed.Add(1)
	}
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	for i := 1; i <= iterations; i++ {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("iter %d dial: %v", i, err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write(encodeGreeting(MethodNoAuth))
		var sel [2]byte
		_, _ = io.ReadFull(conn, sel[:])
		_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80))
		var rep [10]byte
		_, _ = io.ReadFull(conn, rep[:])
		_, _ = conn.Write([]byte("GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"))
		_, _ = io.ReadAll(conn)
		_ = conn.Close()

		// Zero sleep: OnProbe MUST already have finished before TCP EOF arrived.
		if got := completed.Load(); got != int32(i) {
			t.Fatalf("iter %d: client observed TCP EOF before OnProbe finished (completed=%d, want=%d)", i, got, i)
		}
	}
}

func TestConcurrencyCap64AndZeroGoroutineLeak(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("socks-concurrency-key-0123456789"))

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	var (
		mu     sync.Mutex
		byUser = make(map[string]Probe)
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
			"ht-" + cid[:8] + "-3701", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		byUser[p.Username] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)

	const maxCap = MaxConnsUpperBound
	conns := make([]net.Conn, maxCap)
	var openWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		openWG.Add(1)
		go func(idx int) {
			defer openWG.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			user := fmt.Sprintf("pivot-worker-%02d", idx)
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Errorf("worker %d dial: %v", idx, err)
				return
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_, _ = c.Write(encodeGreeting(MethodUserPass))
			var sel [2]byte
			if _, err := io.ReadFull(c, sel[:]); err != nil || sel != [2]byte{VersionSOCKS5, MethodUserPass} {
				t.Errorf("worker %d greeting: %x %v", idx, sel, err)
				_ = c.Close()
				return
			}
			_, _ = c.Write(encodeUserPass(user, tok))
			var ar [2]byte
			if _, err := io.ReadFull(c, ar[:]); err != nil || ar != [2]byte{AuthUserPassVersion, AuthStatusOK} {
				t.Errorf("worker %d auth: %x %v", idx, ar, err)
				_ = c.Close()
				return
			}
			conns[idx] = c
		}(i)
	}
	openWG.Wait()

	extraDone := make(chan struct{})
	go func() {
		defer close(extraDone)
		c65, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Errorf("conn 65 dial: %v", err)
			return
		}
		defer c65.Close()
		_ = c65.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c65.Write(encodeGreeting(MethodUserPass))
		var sel [2]byte
		if _, err := io.ReadFull(c65, sel[:]); err != nil {
			t.Errorf("conn 65 greeting: %v", err)
			return
		}
		_, _ = c65.Write(encodeUserPass("pivot-worker-65", "pass65"))
		var ar [2]byte
		_, _ = io.ReadFull(c65, ar[:])
		_, _ = c65.Write(encodeRequestIPv4(CmdConnect, [4]byte{10, 0, 0, 1}, 80))
		var rep [10]byte
		_, _ = io.ReadFull(c65, rep[:])
		_, _ = c65.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		_, _ = io.ReadAll(c65)
	}()

	select {
	case <-extraDone:
		t.Fatal("65th connection completed while all 64 semaphore slots were occupied")
	case <-time.After(60 * time.Millisecond):
	}

	var closeWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		closeWG.Add(1)
		go func(idx int) {
			defer closeWG.Done()
			c := conns[idx]
			if c == nil {
				return
			}
			_, _ = c.Write(encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80))
			var rep [10]byte
			_, _ = io.ReadFull(c, rep[:])
			_, _ = c.Write([]byte("GET /latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"))
			_, _ = io.ReadAll(c)
			_ = c.Close()
		}(i)
	}
	closeWG.Wait()

	select {
	case <-extraDone:
	case <-time.After(3 * time.Second):
		t.Fatal("65th connection did not complete after semaphore slots opened")
	}

	shutdown()

	mu.Lock()
	if len(byUser) != maxCap+1 {
		t.Errorf("expected %d distinct worker probes, got %d", maxCap+1, len(byUser))
	}
	for i := 0; i < maxCap; i++ {
		user := fmt.Sprintf("pivot-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byUser[user]
		if !ok {
			t.Errorf("missing probe for %s", user)
			continue
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "socks5-client/"+user {
			t.Errorf("worker %s attribution mismatch: %+v", user, p)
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

func TestOpSecZeroBannedWordsAndZeroReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-user-reflect-9999",
		"evil-pass-reflect-8888",
		"evil-host-reflect-7777.internal",
		"/evil-path-reflect-6666",
		"evil-header-reflect-5555",
		"evil-raw-payload-reflect-4444",
	}

	for _, wtc := range []struct {
		name  string
		world *scene.World
	}{
		{"custom_profile", compileCustomWorld(t)},
		{"nil_world", nil},
	} {
		t.Run(wtc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = wtc.world
			addr, srv, shutdown := startTestServer(t, cfg)
			defer shutdown()

			for _, tc := range []string{
				TargetClassIMDS,
				TargetClassLoopback,
				TargetClassInternalRFC1918,
				TargetClassInternalDomain,
				TargetClassExternal,
				"evil-injected-class-1234",
			} {
				for _, payload := range [][]byte{
					[]byte("GET " + evilInputs[3] + " HTTP/1.1\r\nX-Evil: " + evilInputs[4] + "\r\n\r\n"),
					[]byte(evilInputs[5]),
					nil,
				} {
					_, _, _, resp := srv.BuildTunnelResponse(tc, 8080, payload, "")
					lower := strings.ToLower(string(resp))
					for _, word := range banned {
						if strings.Contains(lower, word) {
							t.Errorf("BuildTunnelResponse(%s) OpSec leak %q in %q", tc, word, string(resp))
						}
					}
					for _, evil := range evilInputs {
						if strings.Contains(lower, strings.ToLower(evil)) {
							t.Errorf("BuildTunnelResponse(%s) reflected input %q in %q", tc, evil, string(resp))
						}
					}
					if strings.Contains(lower, "evil-injected-class-1234") {
						t.Errorf("BuildTunnelResponse reflected arbitrary targetClass: %q", string(resp))
					}
				}
			}

			scenarios := []struct {
				reqWire []byte
				payload []byte
			}{
				{encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80), []byte("GET " + evilInputs[3] + " HTTP/1.1\r\nX-Evil: " + evilInputs[4] + "\r\n\r\n")},
				{encodeRequestDomain(CmdConnect, evilInputs[2], 8443), []byte("POST " + evilInputs[3] + " HTTP/1.1\r\nX-Evil: " + evilInputs[4] + "\r\n\r\n")},
				{encodeRequestDomain(CmdConnect, evilInputs[2], 6379), []byte(evilInputs[5])},
			}
			for idx, sc := range scenarios {
				conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				var transcript bytes.Buffer
				tr := io.TeeReader(conn, &transcript)

				_, _ = conn.Write(encodeGreeting(MethodUserPass))
				var sel [2]byte
				_, _ = io.ReadFull(tr, sel[:])
				_, _ = conn.Write(encodeUserPass(evilInputs[0], evilInputs[1]))
				var ar [2]byte
				_, _ = io.ReadFull(tr, ar[:])
				_, _ = conn.Write(sc.reqWire)
				var rep [10]byte
				_, _ = io.ReadFull(tr, rep[:])
				_, _ = conn.Write(sc.payload)
				_, _ = io.ReadAll(tr)
				_ = conn.Close()

				lower := strings.ToLower(transcript.String())
				for _, word := range banned {
					if strings.Contains(lower, word) {
						t.Errorf("scenario %d OpSec leak: found %q in wire output", idx, word)
					}
				}
				for _, evil := range evilInputs {
					if strings.Contains(lower, strings.ToLower(evil)) {
						t.Errorf("scenario %d reflection leak: echoed %q in wire output", idx, evil)
					}
				}
			}
		})
	}
}

func TestConfigNormalizationAndTarpitCancel(t *testing.T) {
	srvHigh := New(Config{
		MaxConns:           9999,
		MaxTunnelReadBytes: 999999,
		DelayMin:           -10 * time.Millisecond,
		DelayMax:           -1 * time.Millisecond,
		BindIPv4:           "not-an-ip",
	})
	if srvHigh.cfg.MaxConns != MaxConnsUpperBound ||
		srvHigh.cfg.MaxTunnelReadBytes != DefaultMaxTunnelReadBytes ||
		srvHigh.cfg.TokenChannel != DefaultTokenChannel ||
		srvHigh.cfg.BindIPv4 != DefaultBindIPv4 ||
		srvHigh.cfg.BindPort != DefaultBindPort ||
		srvHigh.cfg.DelayMin != 0 || srvHigh.cfg.DelayMax != 0 {
		t.Fatalf("high config normalization failed: %+v", srvHigh.cfg)
	}

	srvLow := New(Config{
		MaxConns: -5,
		BindIPv4: "2001:db8::1",
		BindPort: 1081,
	})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.BindIPv4 != DefaultBindIPv4 || srvLow.cfg.BindPort != 1081 {
		t.Fatalf("low config normalization failed: %+v", srvLow.cfg)
	}
	if err := srvLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Custom valid BindIPv4 + tarpit delay records positive StallMS.
	probeCh := make(chan Probe, 1)
	dcfg := DefaultConfig()
	dcfg.BindIPv4 = "10.10.20.30"
	dcfg.BindPort = 2080
	dcfg.DelayMin = 5 * time.Millisecond
	dcfg.DelayMax = 10 * time.Millisecond
	dcfg.OnProbe = func(p Probe) { probeCh <- p }
	addr, _, shutdown := startTestServer(t, dcfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(encodeGreeting(MethodNoAuth))
	var sel [2]byte
	_, _ = io.ReadFull(conn, sel[:])
	_, _ = conn.Write(encodeRequestIPv4(CmdConnect, [4]byte{10, 0, 0, 1}, 80))
	var rep [10]byte
	_, _ = io.ReadFull(conn, rep[:])
	wantRep := BuildReply(RepSucceeded, [4]byte{10, 10, 20, 30}, 2080)
	if !bytes.Equal(rep[:], wantRep) {
		t.Fatalf("custom bind reply = %x, want %x", rep[:], wantRep)
	}
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	_, _ = io.ReadAll(conn)
	_ = conn.Close()

	got := readProbe(t, probeCh)
	if got.StallMS < 4 {
		t.Fatalf("expected StallMS >= 4, got %d", got.StallMS)
	}

	// Context cancellation aborts long tarpit delay promptly.
	cancelCfg := DefaultConfig()
	cancelCfg.DelayMin = 5 * time.Second
	cancelCfg.DelayMax = 5 * time.Second
	srvCancel := New(cancelCfg)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvCancel.handleConn(ctx, serverConn)
	}()
	_, _ = clientConn.Write(encodeGreeting(MethodNoAuth))
	_, _ = io.ReadFull(clientConn, sel[:])
	_, _ = clientConn.Write(encodeRequestIPv4(CmdConnect, [4]byte{10, 0, 0, 1}, 80))
	_, _ = io.ReadFull(clientConn, rep[:])
	time.AfterFunc(30*time.Millisecond, cancel)

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not abort promptly on context cancellation")
	}
}

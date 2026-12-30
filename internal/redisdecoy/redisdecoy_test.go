package redisdecoy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customProfileJSON = `{
  "version": "zenith-v2",
  "product": "Zenith Clearing Mesh",
  "org": "Zenith Settlement Systems",
  "domain": "zenith-pay.internal",
  "server_header": "envoy/1.30.1",
  "token_prefix": "znk",
  "cookie_name": "zn_sid",
  "seed": 424242,
  "deep_loop_depth": 4,
  "regions": ["eu-west-1", "ap-southeast-1"],
  "tiers": ["edge-ingress", "clearing-core", "settlement-vault"],
  "services": [
    {
      "slug": "clearing-gw",
      "name": "Clearing Gateway",
      "owner": "clearing-eng",
      "port": 8443,
      "summary": "Routes interbank clearing frames."
    },
    {
      "slug": "hsm-broker",
      "name": "HSM Signing Broker",
      "owner": "sec-ops",
      "port": 8200,
      "summary": "Signs ledger checkpoints."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-clearing",
      "role": "deployer",
      "scope": "read:services write:cache"
    },
    {
      "username": "sec-reviewer",
      "role": "auditor",
      "scope": "read:backups"
    }
  ]
}`

func compileCustomWorld(t testing.TB) *scene.World {
	t.Helper()
	w, err := scene.Compile([]byte(customProfileJSON))
	if err != nil {
		t.Fatalf("scene.Compile custom profile: %v", err)
	}
	return w
}

// respVal represents a decoded RESP2/RESP3 frame for test assertions.
type respVal struct {
	kind  byte // '+', '-', ':', '$', '*', '%', '_'
	str   string
	num   int64
	null  bool
	items []respVal
	pairs [][2]respVal
}

func readRESP(t testing.TB, br *bufio.Reader) respVal {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("readRESP header: %v", err)
	}
	if !strings.HasSuffix(line, "\r\n") {
		t.Fatalf("readRESP line missing CRLF: %q", line)
	}
	body := line[:len(line)-2]
	if len(body) == 0 {
		t.Fatalf("readRESP empty header")
	}
	kind := body[0]
	rest := body[1:]
	switch kind {
	case '+', '-':
		return respVal{kind: kind, str: rest}
	case ':':
		n, err := strconv.ParseInt(rest, 10, 64)
		if err != nil {
			t.Fatalf("readRESP int %q: %v", rest, err)
		}
		return respVal{kind: ':', num: n}
	case '_':
		return respVal{kind: '_', null: true}
	case '$':
		n, err := strconv.Atoi(rest)
		if err != nil {
			t.Fatalf("readRESP bulk len %q: %v", rest, err)
		}
		if n == -1 {
			return respVal{kind: '$', null: true}
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatalf("readRESP bulk payload: %v", err)
		}
		if buf[n] != '\r' || buf[n+1] != '\n' {
			t.Fatalf("readRESP bulk missing CRLF")
		}
		return respVal{kind: '$', str: string(buf[:n])}
	case '*':
		n, err := strconv.Atoi(rest)
		if err != nil {
			t.Fatalf("readRESP array len %q: %v", rest, err)
		}
		if n == -1 {
			return respVal{kind: '*', null: true}
		}
		items := make([]respVal, n)
		for i := 0; i < n; i++ {
			items[i] = readRESP(t, br)
		}
		return respVal{kind: '*', items: items}
	case '%':
		n, err := strconv.Atoi(rest)
		if err != nil {
			t.Fatalf("readRESP map len %q: %v", rest, err)
		}
		pairs := make([][2]respVal, n)
		for i := 0; i < n; i++ {
			k := readRESP(t, br)
			v := readRESP(t, br)
			pairs[i] = [2]respVal{k, v}
		}
		return respVal{kind: '%', pairs: pairs}
	default:
		t.Fatalf("readRESP unsupported prefix %q in %q", kind, line)
		return respVal{}
	}
}

func respMapToStrings(t testing.TB, v respVal) map[string]string {
	t.Helper()
	out := make(map[string]string)
	switch v.kind {
	case '%':
		for _, p := range v.pairs {
			out[p[0].str] = p[1].str
		}
	case '*':
		if len(v.items)%2 != 0 {
			t.Fatalf("expected even flat array for map, got %d", len(v.items))
		}
		for i := 0; i < len(v.items); i += 2 {
			out[v.items[i].str] = v.items[i+1].str
		}
	default:
		t.Fatalf("expected map or array, got %q", v.kind)
	}
	return out
}

func writeCmd(t testing.TB, w io.Writer, args ...string) {
	t.Helper()
	if _, err := w.Write(EncodeBulkArray(args)); err != nil {
		t.Fatalf("writeCmd %v: %v", args, err)
	}
}

func startTestServer(t testing.TB, cfg Config) (addr string, cancel context.CancelFunc, serveErr <-chan error) {
	t.Helper()
	srv := New(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("Serve did not exit promptly in cleanup")
		}
	})
	return ln.Addr().String(), cancel, errCh
}

func TestReadCommandValidAndBounds(t *testing.T) {
	// 1. Valid RESP multibulk command.
	raw := EncodeBulkArray([]string{"AUTH", "default", "znk_secret123"})
	args, n, err := ReadCommand(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatalf("ReadCommand multibulk failed: %v", err)
	}
	if n != len(raw) || len(args) != 3 || args[0] != "AUTH" || args[1] != "default" || args[2] != "znk_secret123" {
		t.Fatalf("unexpected multibulk result: args=%v n=%d wantLen=%d", args, n, len(raw))
	}

	// 2. Valid inline command with double/single quotes, escapes, and leading empty lines (<=8).
	inline := strings.Repeat("\r\n", 8) + "ECHO \"hello \\\"world\\\"\\n\" 'single\\'quote' plain\r\n"
	args, n, err = ReadCommand(bufio.NewReader(strings.NewReader(inline)))
	if err != nil {
		t.Fatalf("ReadCommand inline failed: %v", err)
	}
	if n != len(inline) {
		t.Fatalf("inline bytesRead=%d, want %d", n, len(inline))
	}
	if len(args) != 4 || args[0] != "ECHO" || args[1] != "hello \"world\"\n" || args[2] != "single'quote" || args[3] != "plain" {
		t.Fatalf("unexpected inline args: %#v", args)
	}

	// 3. 9 consecutive empty lines must be rejected.
	nineEmpty := strings.Repeat("\r\n", 9) + "PING\r\n"
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader(nineEmpty))); !errors.Is(err, ErrProtocol) {
		t.Fatalf("9 empty lines: got err=%v, want ErrProtocol", err)
	}

	// 4. Clean EOF returns io.EOF.
	if _, n, err := ReadCommand(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("empty EOF: got n=%d err=%v, want 0 io.EOF", n, err)
	}

	// 5. Nil reader returns ErrProtocol.
	if _, _, err := ReadCommand(nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("nil reader: got %v, want ErrProtocol", err)
	}

	// 6. Reject binary garbage / NUL / TLS ClientHello.
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"nul_inline", []byte("PING\x00evil\r\n")},
		{"ctrl_byte", []byte("PING \x01\r\n")},
		{"tls_clienthello", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x0a}},
		{"invalid_utf8", []byte{0xff, 0xfe, 0xfd, '\r', '\n'}},
		{"unclosed_quote", []byte("ECHO \"unterminated\r\n")},
		{"bad_quote_suffix", []byte("ECHO \"abc\"def\r\n")},
		{"missing_array_crlf", []byte("*1\n$4\r\nPING\r\n")},
		{"zero_array", []byte("*0\r\n")},
		{"neg_array", []byte("*-1\r\n")},
		{"neg_bulk", []byte("*1\r\n$-1\r\n")},
		{"bad_bulk_prefix", []byte("*1\r\n+PING\r\n")},
		{"truncated_bulk", []byte("*1\r\n$10\r\nshort")},
		{"missing_bulk_crlf", []byte("*1\r\n$4\r\nPINGXX")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ReadCommand(bufio.NewReader(bytes.NewReader(tc.data))); !errors.Is(err, ErrProtocol) {
				t.Fatalf("%s: got err=%v, want ErrProtocol", tc.name, err)
			}
		})
	}

	// 7. Pre-allocation bounds: MaxArgs (RESP & inline).
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader("*65\r\n"))); !errors.Is(err, ErrTooManyArgs) {
		t.Fatalf("*65: got %v, want ErrTooManyArgs", err)
	}
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader("*9999999999999999999999999\r\n"))); !errors.Is(err, ErrTooManyArgs) {
		t.Fatalf("huge *N: got %v, want ErrTooManyArgs", err)
	}
	manyInline := strings.Repeat("a ", MaxArgs+1) + "\r\n"
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader(manyInline))); !errors.Is(err, ErrTooManyArgs) {
		t.Fatalf("inline >MaxArgs: got %v, want ErrTooManyArgs", err)
	}

	// 8. Pre-allocation bounds: MaxLineBytes.
	longLine := strings.Repeat("A", MaxLineBytes+10) + "\r\n"
	if _, n, err := ReadCommand(bufio.NewReader(strings.NewReader(longLine))); !errors.Is(err, ErrCommandTooLarge) || n > MaxLineBytes {
		t.Fatalf("long line: got n=%d err=%v, want n<=%d ErrCommandTooLarge", n, err, MaxLineBytes)
	}

	// 9. Pre-allocation bounds: MaxBulkBytes.
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader(fmt.Sprintf("*1\r\n$%d\r\n", MaxBulkBytes+1)))); !errors.Is(err, ErrCommandTooLarge) {
		t.Fatalf("bulk >MaxBulkBytes: got %v, want ErrCommandTooLarge", err)
	}
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader("*1\r\n$99999999999999999999999\r\n"))); !errors.Is(err, ErrCommandTooLarge) {
		t.Fatalf("huge bulk len: got %v, want ErrCommandTooLarge", err)
	}

	// 10. Pre-allocation bounds: MaxTotalCommandBytes (3 x 12KiB bulks > 32KiB).
	chunk := strings.Repeat("x", 12000)
	oversizedTotal := EncodeBulkArray([]string{chunk, chunk, chunk})
	if _, n, err := ReadCommand(bufio.NewReader(bytes.NewReader(oversizedTotal))); !errors.Is(err, ErrCommandTooLarge) || n > MaxTotalCommandBytes {
		t.Fatalf("oversized total: got n=%d err=%v, want n<=%d ErrCommandTooLarge", n, err, MaxTotalCommandBytes)
	}
}

func TestRESPEncodersAndGlob(t *testing.T) {
	if got := string(EncodeSimpleString("OK\r\nINJECT")); got != "+OK  INJECT\r\n" {
		t.Fatalf("EncodeSimpleString CRLF sanitize: %q", got)
	}
	if got := string(EncodeError("ERR bad\ncmd")); got != "-ERR bad cmd\r\n" {
		t.Fatalf("EncodeError CRLF sanitize: %q", got)
	}
	if got := string(EncodeNull(2)); got != "$-1\r\n" {
		t.Fatalf("EncodeNull(2) = %q", got)
	}
	if got := string(EncodeNull(3)); got != "_\r\n" {
		t.Fatalf("EncodeNull(3) = %q", got)
	}
	kv := []KV{{Key: "k1", Value: "v1"}}
	if got := string(EncodeKVMap(2, kv)); got != "*2\r\n$2\r\nk1\r\n$2\r\nv1\r\n" {
		t.Fatalf("EncodeKVMap(2) = %q", got)
	}
	if got := string(EncodeKVMap(3, kv)); got != "%1\r\n$2\r\nk1\r\n$2\r\nv1\r\n" {
		t.Fatalf("EncodeKVMap(3) = %q", got)
	}

	// Glob semantics and non-backtracking safety.
	globCases := []struct {
		pat, str string
		want     bool
	}{
		{"*", "anything", true},
		{"session:*", "session:active:svc-clearing", true},
		{"session:*", "api:token:gw", false},
		{"api:token:?", "api:token:a", true},
		{"api:token:?", "api:token:ab", false},
		{"k[a-c]y", "kby", true},
		{"k[^a-c]y", "kzy", true},
		{"k[^a-c]y", "kby", false},
		{`a\*b`, "a*b", true},
		{`a\*b`, "axxxb", false},
		{strings.Repeat("*", 60) + "z", strings.Repeat("a", 80), false},
	}
	for _, tc := range globCases {
		if got := matchGlob(tc.pat, tc.str); got != tc.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", tc.pat, tc.str, got, tc.want)
		}
	}
}

func TestConfigNormalization(t *testing.T) {
	def := DefaultConfig()
	if def.MaxConns != DefaultMaxConns || def.MaxCommands != DefaultMaxCommands ||
		def.IdleTimeout != DefaultIdleTimeout || def.ConnMaxDuration != DefaultConnMaxDuration ||
		def.TokenChannel != DefaultTokenChannel || def.RedisVersion != DefaultRedisVersion {
		t.Fatalf("unexpected DefaultConfig: %+v", def)
	}

	s1 := New(Config{
		RedisVersion: "7.4.1\r\nEvilHeader",
		MaxConns:     99999,
		MaxCommands:  99999,
		DelayMin:     -time.Second,
		DelayMax:     -time.Millisecond,
	})
	if s1.redisVersion != "7.4.1" {
		t.Fatalf("sanitized RedisVersion = %q, want 7.4.1", s1.redisVersion)
	}
	if s1.cfg.MaxConns != MaxConnsUpperBound || s1.cfg.MaxCommands != MaxCommandsUpperBound {
		t.Fatalf("upper clamps failed: MaxConns=%d MaxCommands=%d", s1.cfg.MaxConns, s1.cfg.MaxCommands)
	}
	if s1.cfg.DelayMin != 0 || s1.cfg.DelayMax != 0 {
		t.Fatalf("negative delays not clamped: %v..%v", s1.cfg.DelayMin, s1.cfg.DelayMax)
	}

	s2 := New(Config{
		MaxConns:    -5,
		MaxCommands: -2,
		DelayMin:    100 * time.Millisecond,
		DelayMax:    10 * time.Millisecond,
	})
	if s2.cfg.MaxConns != 1 || s2.cfg.MaxCommands != 1 {
		t.Fatalf("lower clamps failed: MaxConns=%d MaxCommands=%d", s2.cfg.MaxConns, s2.cfg.MaxCommands)
	}
	if s2.cfg.DelayMax != 100*time.Millisecond {
		t.Fatalf("DelayMax < DelayMin should clamp to DelayMin, got %v", s2.cfg.DelayMax)
	}

	if err := s2.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}
}

func TestServerCommandsRESP2RESP3AndAuthVerification(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("redisdecoy-test-secret-0123456789"))
	validTok, validTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "aabbccddeeff", 42)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var (
		mu       sync.Mutex
		probes   []Probe
		mintReqs []MintRequest
		mintSeq  atomic.Uint32
	)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fmtName, 1, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		mu.Lock()
		mintReqs = append(mintReqs, req)
		mu.Unlock()
		n := mintSeq.Add(1)
		tok := fmt.Sprintf("%s_minted_%04d_%s", w.TokenPrefix(), n, req.CampaignID)
		id := fmt.Sprintf("ht-%s-%04d", req.CampaignID[:min(8, len(req.CampaignID))], n)
		return tok, id, true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)

	// Session 1: Full RESP2 -> RESP3 command matrix, valid AUTH, sensitive key idempotency.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	// Inline PING
	if _, err := io.WriteString(conn, "PING\r\n"); err != nil {
		t.Fatal(err)
	}
	if r := readRESP(t, br); r.kind != '+' || r.str != "PONG" {
		t.Fatalf("PING = %+v", r)
	}

	// PING with arg & ECHO
	writeCmd(t, conn, "PING", "hello")
	if r := readRESP(t, br); r.kind != '$' || r.str != "hello" {
		t.Fatalf("PING hello = %+v", r)
	}
	writeCmd(t, conn, "ECHO", "payload-123")
	if r := readRESP(t, br); r.kind != '$' || r.str != "payload-123" {
		t.Fatalf("ECHO = %+v", r)
	}

	// CLIENT GETNAME before SETNAME in RESP2 -> $-1
	writeCmd(t, conn, "CLIENT", "GETNAME")
	if r := readRESP(t, br); r.kind != '$' || !r.null {
		t.Fatalf("RESP2 CLIENT GETNAME = %+v, want $-1", r)
	}

	// HELLO 4 -> -NOPROTO
	writeCmd(t, conn, "HELLO", "4")
	if r := readRESP(t, br); r.kind != '-' || !strings.HasPrefix(r.str, "NOPROTO") {
		t.Fatalf("HELLO 4 = %+v, want NOPROTO", r)
	}

	// HELLO 2 -> flat array (*14)
	writeCmd(t, conn, "HELLO", "2")
	h2 := readRESP(t, br)
	if h2.kind != '*' || len(h2.items) != 14 {
		t.Fatalf("HELLO 2 = %+v, want *14", h2)
	}

	// HELLO 3 AUTH default <validTok> SETNAME sim-worker-1 -> RESP3 map (%7)
	writeCmd(t, conn, "HELLO", "3", "AUTH", "svc-clearing", validTok, "SETNAME", "sim-worker-1")
	h3 := readRESP(t, br)
	if h3.kind != '%' || len(h3.pairs) != 7 {
		t.Fatalf("HELLO 3 = %+v, want %%7", h3)
	}

	// CLIENT GETNAME, SETINFO, ID, INFO, LIST
	writeCmd(t, conn, "CLIENT", "GETNAME")
	if r := readRESP(t, br); r.kind != '$' || r.str != "sim-worker-1" {
		t.Fatalf("CLIENT GETNAME = %+v", r)
	}
	writeCmd(t, conn, "CLIENT", "SETINFO", "LIB-NAME", "go-redis")
	if r := readRESP(t, br); r.kind != '+' || r.str != "OK" {
		t.Fatalf("CLIENT SETINFO LIB-NAME = %+v", r)
	}
	writeCmd(t, conn, "CLIENT", "SETINFO", "LIB-VER", "9.5.1")
	if r := readRESP(t, br); r.kind != '+' || r.str != "OK" {
		t.Fatalf("CLIENT SETINFO LIB-VER = %+v", r)
	}
	writeCmd(t, conn, "CLIENT", "ID")
	if r := readRESP(t, br); r.kind != ':' || r.num <= 0 {
		t.Fatalf("CLIENT ID = %+v", r)
	}
	writeCmd(t, conn, "CLIENT", "INFO")
	if r := readRESP(t, br); r.kind != '$' || !strings.Contains(r.str, "name=sim-worker-1") || !strings.Contains(r.str, "resp=3") {
		t.Fatalf("CLIENT INFO = %+v", r)
	}
	writeCmd(t, conn, "CLIENT", "LIST")
	if r := readRESP(t, br); r.kind != '$' || !strings.Contains(r.str, "clearing-gw-worker") {
		t.Fatalf("CLIENT LIST = %+v", r)
	}

	// INFO (full & section)
	writeCmd(t, conn, "INFO")
	infoResp := readRESP(t, br)
	if infoResp.kind != '$' || !strings.Contains(infoResp.str, "# Server") ||
		!strings.Contains(infoResp.str, "# Keyspace") || !strings.Contains(infoResp.str, "zenith-pay.conf") {
		t.Fatalf("INFO unexpected: %q", infoResp.str)
	}
	writeCmd(t, conn, "INFO", "keyspace")
	if r := readRESP(t, br); r.kind != '$' || !strings.Contains(r.str, "db0:keys=12") {
		t.Fatalf("INFO keyspace = %+v", r)
	}

	// SELECT 0..15 & out-of-range
	writeCmd(t, conn, "SELECT", "3")
	if r := readRESP(t, br); r.kind != '+' || r.str != "OK" {
		t.Fatalf("SELECT 3 = %+v", r)
	}
	writeCmd(t, conn, "SELECT", "16")
	if r := readRESP(t, br); r.kind != '-' {
		t.Fatalf("SELECT 16 = %+v, want error", r)
	}

	// DBSIZE & KEYS
	writeCmd(t, conn, "DBSIZE")
	if r := readRESP(t, br); r.kind != ':' || r.num != 12 {
		t.Fatalf("DBSIZE = %+v, want 12", r)
	}
	writeCmd(t, conn, "KEYS", "*")
	allKeys := readRESP(t, br)
	if allKeys.kind != '*' || len(allKeys.items) != 12 {
		t.Fatalf("KEYS * count = %d, want 12", len(allKeys.items))
	}
	writeCmd(t, conn, "KEYS", "api:token:*")
	tokKeys := readRESP(t, br)
	if tokKeys.kind != '*' || len(tokKeys.items) != 2 {
		t.Fatalf("KEYS api:token:* = %+v, want 2 keys", tokKeys)
	}

	// SCAN infinite cyclic cursor state machine: 0 -> 16 -> 32 -> 48 -> 64
	cursor := "0"
	expectedNext := []string{"16", "32", "48", "64"}
	for _, wantNext := range expectedNext {
		writeCmd(t, conn, "SCAN", cursor)
		sr := readRESP(t, br)
		if sr.kind != '*' || len(sr.items) != 2 {
			t.Fatalf("SCAN %s unexpected frame: %+v", cursor, sr)
		}
		gotNext := sr.items[0].str
		if gotNext != wantNext {
			t.Fatalf("SCAN %s next cursor = %q, want %q", cursor, gotNext, wantNext)
		}
		if sr.items[1].kind != '*' || len(sr.items[1].items) != 4 {
			t.Fatalf("SCAN %s page len = %d, want 4", cursor, len(sr.items[1].items))
		}
		cursor = gotNext
	}
	// SCAN with MATCH & huge COUNT must stay bounded (<=16).
	writeCmd(t, conn, "SCAN", "0", "MATCH", "api:token:*", "COUNT", "999999")
	scanBounded := readRESP(t, br)
	if scanBounded.kind != '*' || len(scanBounded.items) != 2 || len(scanBounded.items[1].items) > maxScanCount {
		t.Fatalf("SCAN huge COUNT unbounded: %+v", scanBounded)
	}

	// TYPE, TTL, PTTL
	writeCmd(t, conn, "TYPE", "api:token:clearing-gw")
	if r := readRESP(t, br); r.kind != '+' || r.str != "string" {
		t.Fatalf("TYPE string key = %+v", r)
	}
	writeCmd(t, conn, "TYPE", "config:zenith-pay:cluster")
	if r := readRESP(t, br); r.kind != '+' || r.str != "hash" {
		t.Fatalf("TYPE hash key = %+v", r)
	}
	writeCmd(t, conn, "TTL", "api:token:clearing-gw")
	if r := readRESP(t, br); r.kind != ':' || r.num != 86400 {
		t.Fatalf("TTL = %+v, want 86400", r)
	}
	writeCmd(t, conn, "PTTL", "api:token:clearing-gw")
	if r := readRESP(t, br); r.kind != ':' || r.num != 86400000 {
		t.Fatalf("PTTL = %+v, want 86400000", r)
	}
	writeCmd(t, conn, "TTL", "nonexistent:key")
	if r := readRESP(t, br); r.kind != ':' || r.num != -2 {
		t.Fatalf("TTL missing = %+v, want -2", r)
	}

	// GET missing key in RESP3 returns null '_'
	writeCmd(t, conn, "GET", "does:not:exist")
	if r := readRESP(t, br); r.kind != '_' || !r.null {
		t.Fatalf("RESP3 GET missing = %+v, want _", r)
	}

	// GET sensitive key twice -> idempotent fresh HoneyToken bound to campaignID/depth!
	writeCmd(t, conn, "GET", "api:token:clearing-gw")
	g1 := readRESP(t, br)
	writeCmd(t, conn, "GET", "api:token:clearing-gw")
	g2 := readRESP(t, br)
	if g1.kind != '$' || g1.str == "" || g1.str != g2.str {
		t.Fatalf("sensitive GET not idempotent: g1=%+v g2=%+v", g1, g2)
	}
	if !strings.Contains(g1.str, "aabbccddeeff") {
		t.Fatalf("minted token %q did not receive bound campaignID aabbccddeeff", g1.str)
	}

	// MGET mixes sensitive + non-sensitive + missing
	writeCmd(t, conn, "MGET", "api:token:clearing-gw", "rate:zenith-pay:ingress", "missing:key")
	mg := readRESP(t, br)
	if mg.kind != '*' || len(mg.items) != 3 || mg.items[0].str != g1.str || mg.items[1].str != "1248" || !mg.items[2].null {
		t.Fatalf("MGET unexpected: %+v", mg)
	}

	// HGETALL sensitive key in RESP3 -> map (%) containing minted token
	writeCmd(t, conn, "HGETALL", "session:profile:sec-reviewer")
	hg := readRESP(t, br)
	if hg.kind != '%' {
		t.Fatalf("RESP3 HGETALL kind = %q, want %%", hg.kind)
	}
	hgMap := respMapToStrings(t, hg)
	if !strings.HasPrefix(hgMap["token"], "znk_minted_") {
		t.Fatalf("HGETALL sensitive missing minted token: %+v", hgMap)
	}

	// CONFIG GET non-sensitive must NOT mint; CONFIG GET requirepass DOES mint (idempotent)
	writeCmd(t, conn, "CONFIG", "GET", "databases")
	cfgDB := respMapToStrings(t, readRESP(t, br))
	if cfgDB["databases"] != "16" {
		t.Fatalf("CONFIG GET databases = %+v", cfgDB)
	}
	writeCmd(t, conn, "CONFIG", "GET", "requirepass")
	cfgPass1 := respMapToStrings(t, readRESP(t, br))
	writeCmd(t, conn, "CONFIG", "GET", "requirepass")
	cfgPass2 := respMapToStrings(t, readRESP(t, br))
	if cfgPass1["requirepass"] == "" || cfgPass1["requirepass"] != cfgPass2["requirepass"] {
		t.Fatalf("CONFIG GET requirepass not idempotent: %v vs %v", cfgPass1, cfgPass2)
	}

	// COMMAND COUNT & DOCS
	writeCmd(t, conn, "COMMAND", "COUNT")
	if r := readRESP(t, br); r.kind != ':' || r.num <= 0 {
		t.Fatalf("COMMAND COUNT = %+v", r)
	}
	writeCmd(t, conn, "COMMAND", "DOCS")
	if r := readRESP(t, br); r.kind != '%' {
		t.Fatalf("RESP3 COMMAND DOCS = %+v, want %%", r)
	}

	// Unknown command returns sanitized -ERR unknown command '...'
	writeCmd(t, conn, "EVIL'CMD\r\nINJECT")
	if r := readRESP(t, br); r.kind != '-' || !strings.HasPrefix(r.str, "ERR unknown command '") || strings.ContainsAny(r.str, "\r\n") {
		t.Fatalf("unknown command reply unexpected: %+v", r)
	}

	// QUIT closes cleanly
	writeCmd(t, conn, "QUIT")
	if r := readRESP(t, br); r.kind != '+' || r.str != "OK" {
		t.Fatalf("QUIT = %+v", r)
	}
	extra, err := io.ReadAll(br)
	if err != nil || len(extra) != 0 {
		t.Fatalf("expected clean EOF after QUIT, got len=%d err=%v", len(extra), err)
	}
	_ = conn.Close()

	// Verify OnProbe completed BEFORE EOF with exact telemetry!
	mu.Lock()
	if len(probes) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p1 := probes[0]
	reqsCopy := append([]MintRequest(nil), mintReqs...)
	mu.Unlock()

	if p1.IP != "127.0.0.1" || p1.ClientName != "sim-worker-1" || p1.AuthUser != "svc-clearing" {
		t.Fatalf("unexpected probe identity: %+v", p1)
	}
	if !p1.AuthAttempted || !p1.TokenValid || p1.ForgedToken || p1.TokenClaims.TokenID != validTokID || p1.TokenEpochLag != 1 {
		t.Fatalf("unexpected probe token verification: %+v", p1)
	}
	if p1.ProtocolVersion != 3 {
		t.Fatalf("ProtocolVersion = %d, want 3", p1.ProtocolVersion)
	}
	if p1.BytesRead <= 0 || p1.BytesWritten <= 0 || p1.CommandCount < 25 {
		t.Fatalf("unexpected probe counters: %+v", p1)
	}
	// Exactly 3 distinct sensitive keys minted: api:token:clearing-gw, session:profile:sec-reviewer, requirepass.
	if len(reqsCopy) != 3 || len(p1.IssuedTokens) != 3 || len(p1.SensitiveKeys) != 3 {
		t.Fatalf("expected 3 idempotent mints, got reqs=%d issued=%d sensitive=%v", len(reqsCopy), len(p1.IssuedTokens), p1.SensitiveKeys)
	}
	for _, req := range reqsCopy {
		if req.CampaignID != "aabbccddeeff" || req.Depth != 2 || req.Channel != DefaultTokenChannel {
			t.Fatalf("unexpected MintRequest binding: %+v", req)
		}
	}

	// Session 2: Forged AUTH (single-arg and two-arg) STILL returns +OK and records ForgedToken=true.
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetDeadline(time.Now().Add(3 * time.Second))
	br2 := bufio.NewReader(conn2)

	writeCmd(t, conn2, "AUTH", "znk_forged_bad_signature_000000000000")
	if r := readRESP(t, br2); r.kind != '+' || r.str != "OK" {
		t.Fatalf("forged 1-arg AUTH reply = %+v, want +OK", r)
	}
	writeCmd(t, conn2, "AUTH", "ops-user", "wrong-password")
	if r := readRESP(t, br2); r.kind != '+' || r.str != "OK" {
		t.Fatalf("forged 2-arg AUTH reply = %+v, want +OK", r)
	}
	writeCmd(t, conn2, "QUIT")
	_ = readRESP(t, br2)
	_, _ = io.ReadAll(br2)
	_ = conn2.Close()

	mu.Lock()
	if len(probes) != 2 {
		mu.Unlock()
		t.Fatalf("expected 2 probes, got %d", len(probes))
	}
	p2 := probes[1]
	mu.Unlock()

	if !p2.AuthAttempted || p2.TokenValid || !p2.ForgedToken || p2.AuthUser != "ops-user" {
		t.Fatalf("expected forged token probe, got %+v", p2)
	}
}

func TestStaticSigningKeyFallbackAndGracefulDegradation(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("static-fallback-secret-0123456789"))
	validTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "112233445566", 7)
	if err != nil {
		t.Fatal(err)
	}
	jwtTok := scene.FormatToken(scene.TokenFormatJWT, validTok, w.CookieName(), "svc-clearing", w.Domain(), 1, signingKey)

	var (
		mu     sync.Mutex
		probes []Probe
	)

	// No VerifyToken / MintToken callbacks; rely strictly on SigningKey fallback with DefaultTokenChannel=16.
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)

	// Verify JWT carrier via static SigningKey fallback.
	writeCmd(t, conn, "AUTH", jwtTok)
	if r := readRESP(t, br); r.kind != '+' || r.str != "OK" {
		t.Fatalf("AUTH jwt = %+v", r)
	}

	// Mint via static SigningKey fallback (must NOT panic even if channel 16 is unknown pre-merge).
	writeCmd(t, conn, "GET", "jwt:signing:zenith-pay")
	got := readRESP(t, br)
	if got.kind != '$' || !strings.HasPrefix(got.str, "znk_") {
		t.Fatalf("static fallback minted token = %+v, want znk_*", got)
	}

	writeCmd(t, conn, "QUIT")
	_ = readRESP(t, br)
	_, _ = io.ReadAll(br)
	_ = conn.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p := probes[0]
	if !p.TokenValid || p.TokenFormat != scene.TokenFormatJWT || p.TokenClaims.CampaignID != "112233445566" {
		t.Fatalf("static VerifyToken fallback failed: %+v", p)
	}
	if len(p.IssuedTokens) != 1 || p.IssuedTokens[0].Channel != DefaultTokenChannel || !strings.HasPrefix(p.IssuedTokens[0].TokenID, "ht-11223344-") {
		t.Fatalf("static MintToken fallback unexpected: %+v", p.IssuedTokens)
	}
}

func TestOpSecZeroLeakCustomProfileAndNilWorld(t *testing.T) {
	forbidden := []string{"helios", "hl_sid", "hlia", "ouroboros"}
	assertClean := func(t *testing.T, label, payload string) {
		t.Helper()
		low := strings.ToLower(payload)
		for _, bad := range forbidden {
			if strings.Contains(low, bad) {
				t.Errorf("%s leaked forbidden OpSec token %q in: %q", label, bad, payload)
			}
		}
	}

	for _, tc := range []struct {
		name  string
		world *scene.World
	}{
		{"custom_profile", compileCustomWorld(t)},
		{"nil_world", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = tc.world
			if tc.world != nil {
				cfg.SigningKey = scene.DeriveSigningKey(tc.world.Seed(), []byte("opsec-test-key-0123456789abcdef"))
			}
			addr, _, _ := startTestServer(t, cfg)

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			br := bufio.NewReader(conn)

			checkRaw := func(label string, cmd ...string) respVal {
				writeCmd(t, conn, cmd...)
				v := readRESP(t, br)
				var flatten func(respVal)
				flatten = func(rv respVal) {
					assertClean(t, label, rv.str)
					for _, it := range rv.items {
						flatten(it)
					}
					for _, pair := range rv.pairs {
						flatten(pair[0])
						flatten(pair[1])
					}
				}
				flatten(v)
				return v
			}

			checkRaw("HELLO 2", "HELLO", "2")
			checkRaw("HELLO 3", "HELLO", "3")
			checkRaw("INFO", "INFO")
			checkRaw("CLIENT INFO", "CLIENT", "INFO")
			checkRaw("CLIENT LIST", "CLIENT", "LIST")
			checkRaw("CONFIG GET *", "CONFIG", "GET", "*")

			keysResp := checkRaw("KEYS *", "KEYS", "*")
			for _, k := range keysResp.items {
				checkRaw("TYPE "+k.str, "TYPE", k.str)
				checkRaw("GET "+k.str, "GET", k.str)
				checkRaw("HGETALL "+k.str, "HGETALL", k.str)
			}

			// Sweep several SCAN pages including synthesized pages >= 3.
			cursor := "0"
			for step := 0; step < 6; step++ {
				sr := checkRaw(fmt.Sprintf("SCAN %s", cursor), "SCAN", cursor)
				cursor = sr.items[0].str
				for _, k := range sr.items[1].items {
					checkRaw("GET synth "+k.str, "GET", k.str)
				}
			}

			checkRaw("QUIT", "QUIT")
		})
	}
}

func TestServerMaxConnsSemaphoreAndMaxCommands(t *testing.T) {
	cfg := DefaultConfig()
	cfg.World = compileCustomWorld(t)
	cfg.MaxConns = 2
	cfg.MaxCommands = 3
	cfg.IdleTimeout = 3 * time.Second

	addr, _, _ := startTestServer(t, cfg)

	dialAndPing := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(c)
		writeCmd(t, c, "PING")
		if r := readRESP(t, br); r.kind != '+' || r.str != "PONG" {
			_ = c.Close()
			t.Fatalf("expected PONG on held conn, got %+v", r)
		}
		return c, br
	}

	c1, _ := dialAndPing()
	defer c1.Close()
	c2, _ := dialAndPing()
	defer c2.Close()

	// 3rd connection must not receive a reply while 2/2 slots are occupied.
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	writeCmd(t, c3, "PING")
	_ = c3.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var buf [32]byte
	if n, rerr := c3.Read(buf[:]); rerr == nil || n > 0 {
		t.Fatalf("3rd connection got %d bytes while MaxConns=2 slots full (err=%v)", n, rerr)
	} else if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected read timeout on 3rd connection, got %v", rerr)
	}

	// Releasing c1 frees a slot so c3 immediately gets its PONG and then hits MaxCommands=3.
	_ = c1.Close()
	_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
	br3 := bufio.NewReader(c3)
	if r := readRESP(t, br3); r.kind != '+' || r.str != "PONG" {
		t.Fatalf("c3 did not get PONG after slot freed: %+v", r)
	}
	// Command 2 and 3 succeed; server closes right after command 3.
	writeCmd(t, c3, "PING")
	if r := readRESP(t, br3); r.kind != '+' || r.str != "PONG" {
		t.Fatalf("c3 cmd 2 = %+v", r)
	}
	writeCmd(t, c3, "PING")
	if r := readRESP(t, br3); r.kind != '+' || r.str != "PONG" {
		t.Fatalf("c3 cmd 3 = %+v", r)
	}
	extra, err := io.ReadAll(br3)
	if err != nil || len(extra) != 0 {
		t.Fatalf("expected EOF right after MaxCommands=3, got len=%d err=%v", len(extra), err)
	}
}

func TestServerMalformedOversizedFramesAndGracefulCancel(t *testing.T) {
	var (
		mu     sync.Mutex
		probes []Probe
	)

	cfg := DefaultConfig()
	cfg.World = compileCustomWorld(t)
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)

	// 1. Oversized *999999999 frame must respond with protocol error and close cleanly.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "*999999999\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	r := readRESP(t, br)
	if r.kind != '-' || !strings.Contains(r.str, "Protocol error") {
		t.Fatalf("expected Protocol error on *999999999, got %+v", r)
	}
	if _, err := io.ReadAll(br); err != nil {
		t.Fatalf("expected clean close after protocol error, got %v", err)
	}
	_ = conn.Close()

	// 2. Binary garbage TLS ClientHello closes cleanly and still emits Probe.
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn2.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x00, 0x01, '\n'}); err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(conn2)
	_ = conn2.Close()

	mu.Lock()
	gotProbes := len(probes)
	mu.Unlock()
	if gotProbes != 2 {
		t.Fatalf("expected 2 probes for malformed frames, got %d", gotProbes)
	}

	// 3. Context cancellation during progressive tarpit sleep exits promptly and emits Probe.
	var (
		tarpitMu    sync.Mutex
		tarpitProbe *Probe
	)
	tarpitCfg := DefaultConfig()
	tarpitCfg.World = compileCustomWorld(t)
	tarpitCfg.DelayMin = 5 * time.Second
	tarpitCfg.DelayMax = 6 * time.Second
	tarpitCfg.IdleTimeout = 2 * time.Second
	tarpitCfg.OnProbe = func(p Probe) {
		tarpitMu.Lock()
		cp := p
		tarpitProbe = &cp
		tarpitMu.Unlock()
	}

	srv := New(tarpitCfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.Serve(ctx, ln)
	}()

	tc, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer tc.Close()
	writeCmd(t, tc, "PING")

	// Allow handler to parse PING and enter 5s..6s tarpit sleep.
	time.Sleep(60 * time.Millisecond)

	cancelAt := time.Now()
	cancel()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve error on cancel during tarpit: %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Serve blocked on tarpit sleep instead of cancelling promptly")
	}
	if elapsed := time.Since(cancelAt); elapsed > 750*time.Millisecond {
		t.Fatalf("Serve took %v to cancel during tarpit sleep", elapsed)
	}

	tarpitMu.Lock()
	defer tarpitMu.Unlock()
	if tarpitProbe == nil || tarpitProbe.CommandCount != 1 || len(tarpitProbe.Commands) != 1 || tarpitProbe.Commands[0] != "PING" {
		t.Fatalf("expected PING probe recorded despite tarpit cancel, got %+v", tarpitProbe)
	}
}

func TestTelemetryCapsTarpitStallAndEdgeCommands(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("known-channel-secret-01234567890"))

	var (
		mu     sync.Mutex
		probes []Probe
	)

	// 1. Telemetry caps (Commands cap 32, SensitiveKeys cap 16, IssuedTokens cap 16)
	// + static known-channel HMAC minting (ChannelEnv) + edge commands.
	cfg := DefaultConfig()
	cfg.World = w
	cfg.TokenChannel = scene.ChannelEnv
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)

	// CLIENT SETNAME valid, invalid whitespace, then clear.
	writeCmd(t, conn, "CLIENT", "SETNAME", "probe-agent")
	if r := readRESP(t, br); r.kind != '+' || r.str != "OK" {
		t.Fatalf("CLIENT SETNAME valid = %+v", r)
	}
	writeCmd(t, conn, "CLIENT", "SETNAME", "bad name")
	if r := readRESP(t, br); r.kind != '-' {
		t.Fatalf("CLIENT SETNAME whitespace should error, got %+v", r)
	}

	// INFO sections & unknown section.
	for _, sec := range []string{"server", "clients", "memory", "replication", "unknownsec"} {
		writeCmd(t, conn, "INFO", sec)
		r := readRESP(t, br)
		if r.kind != '$' {
			t.Fatalf("INFO %s = %+v", sec, r)
		}
		if sec == "unknownsec" && r.str != "" {
			t.Fatalf("INFO unknownsec want empty bulk, got %q", r.str)
		}
	}

	// SCAN TYPE filter, invalid cursor, max uint64 wrap.
	writeCmd(t, conn, "SCAN", "0", "TYPE", "hash", "COUNT", "12")
	if r := readRESP(t, br); r.kind != '*' || len(r.items) != 2 || len(r.items[1].items) == 0 {
		t.Fatalf("SCAN TYPE hash = %+v", r)
	}
	writeCmd(t, conn, "SCAN", "notanumber")
	if r := readRESP(t, br); r.kind != '-' {
		t.Fatalf("SCAN invalid cursor want error, got %+v", r)
	}
	writeCmd(t, conn, "SCAN", "18446744073709551615")
	if r := readRESP(t, br); r.kind != '*' || len(r.items) != 2 || r.items[0].str != "16" {
		t.Fatalf("SCAN max uint64 wrap = %+v, want nextCursor=16", r)
	}

	// TYPE and TTL/PTTL on persistent, dynamic sensitive, and missing keys.
	writeCmd(t, conn, "TYPE", "dynamic:secret:hash")
	if r := readRESP(t, br); r.kind != '+' || r.str != "hash" {
		t.Fatalf("TYPE dynamic sensitive hash = %+v", r)
	}
	writeCmd(t, conn, "TYPE", "missing:key")
	if r := readRESP(t, br); r.kind != '+' || r.str != "none" {
		t.Fatalf("TYPE missing = %+v", r)
	}
	writeCmd(t, conn, "TTL", "zenith-pay:secret:kms")
	if r := readRESP(t, br); r.kind != ':' || r.num != -1 {
		t.Fatalf("TTL persistent = %+v, want -1", r)
	}
	writeCmd(t, conn, "PTTL", "dynamic:secret:key")
	if r := readRESP(t, br); r.kind != ':' || r.num != 3600000 {
		t.Fatalf("PTTL dynamic sensitive = %+v, want 3600000", r)
	}

	// Reject exploit commands cleanly.
	for _, cmd := range [][]string{{"FLUSHALL"}, {"SLAVEOF", "1.2.3.4", "6379"}, {"EVAL", "return 1", "0"}} {
		writeCmd(t, conn, cmd...)
		if r := readRESP(t, br); r.kind != '-' || !strings.HasPrefix(r.str, "ERR unknown command") {
			t.Fatalf("%v reply = %+v, want unknown command error", cmd, r)
		}
	}

	// Read 20 distinct sensitive keys -> verifies valid HMAC tokens + cap at 16 for SensitiveKeys & IssuedTokens
	// and total commands > 32 -> verifies Commands capped at 32.
	for i := 0; i < 20; i++ {
		writeCmd(t, conn, "GET", fmt.Sprintf("secret:slot:%02d", i))
		r := readRESP(t, br)
		if r.kind != '$' {
			t.Fatalf("GET secret:slot:%02d = %+v", i, r)
		}
		if cl, ok := scene.VerifyToken(w.TokenPrefix(), signingKey, r.str); !ok || cl.Channel != scene.ChannelEnv {
			t.Fatalf("static known-channel minted token %q failed VerifyToken: ok=%v cl=%+v", r.str, ok, cl)
		}
	}

	writeCmd(t, conn, "QUIT")
	_ = readRESP(t, br)
	_, _ = io.ReadAll(br)
	_ = conn.Close()

	mu.Lock()
	if len(probes) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p := probes[0]
	mu.Unlock()

	if p.ClientName != "probe-agent" {
		t.Fatalf("ClientName = %q, want probe-agent", p.ClientName)
	}
	if p.CommandCount <= 32 || len(p.Commands) != maxRecordedCommands {
		t.Fatalf("Commands cap check failed: CommandCount=%d len(Commands)=%d", p.CommandCount, len(p.Commands))
	}
	if len(p.SensitiveKeys) != maxRecordedSensitiveKeys || len(p.IssuedTokens) != maxRecordedIssuedTokens {
		t.Fatalf("Sensitive/Issued cap check failed: sensitive=%d issued=%d", len(p.SensitiveKeys), len(p.IssuedTokens))
	}

	// 2. Progressive tarpit completes and records StallMS > 0.
	var (
		stMu    sync.Mutex
		stProbe *Probe
	)
	stCfg := DefaultConfig()
	stCfg.World = w
	stCfg.DelayMin = 15 * time.Millisecond
	stCfg.DelayMax = 30 * time.Millisecond
	stCfg.OnProbe = func(p Probe) {
		stMu.Lock()
		cp := p
		stProbe = &cp
		stMu.Unlock()
	}

	stAddr, _, _ := startTestServer(t, stCfg)
	sc, err := net.DialTimeout("tcp", stAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = sc.SetDeadline(time.Now().Add(3 * time.Second))
	sbr := bufio.NewReader(sc)
	writeCmd(t, sc, "PING")
	_ = readRESP(t, sbr)
	writeCmd(t, sc, "GET", "api:token:clearing-gw")
	_ = readRESP(t, sbr)
	writeCmd(t, sc, "QUIT")
	_ = readRESP(t, sbr)
	_, _ = io.ReadAll(sbr)
	_ = sc.Close()

	stMu.Lock()
	defer stMu.Unlock()
	if stProbe == nil || stProbe.StallMS < 20 {
		t.Fatalf("expected StallMS >= 20ms across 2 tarpitted commands, got %+v", stProbe)
	}
}

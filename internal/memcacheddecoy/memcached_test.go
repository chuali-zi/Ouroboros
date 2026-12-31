package memcacheddecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

func compileCustomWorld(tb testing.TB) *scene.World {
	tb.Helper()
	raw := []byte(`{
		"version": "1.0",
		"product": "Northwind Clearing Fabric",
		"org": "Northwind Financial Holdings",
		"domain": "northwind-ops.internal",
		"server_header": "nw-edge/2.4",
		"token_prefix": "nwk",
		"seed": 31415926,
		"deep_loop_depth": 4,
		"regions": ["us-east-1", "eu-central-1"],
		"tiers": ["staging", "prod"],
		"services": [
			{"slug": "ledger-api", "name": "Ledger API", "owner": "payments", "port": 8443, "summary": "Clearing ledger"},
			{"slug": "settlement-core", "name": "Settlement Core", "owner": "clearing", "port": 8444, "summary": "Settlement engine"}
		],
		"lure_accounts": [
			{"username": "svc-ledger-sync", "role": "service-admin", "scope": "read:cache write:sessions"},
			{"username": "svc-audit-ro", "role": "auditor", "scope": "read:cache"}
		]
	}`)
	w, err := scene.Compile(raw)
	if err != nil {
		tb.Fatalf("compile custom world: %v", err)
	}
	return w
}

func startTestServer(t *testing.T, cfg Config) (*Server, string, func()) {
	t.Helper()
	srv := New(cfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	cleanup := func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve returned error: %v", err)
		}
	}
	return srv, ln.Addr().String(), cleanup
}

func dialMemcached(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	return conn, bufio.NewReaderSize(conn, 4096)
}

func readUntilEnd(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	var sb strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("readUntilEnd failed after %q: %v", sb.String(), err)
		}
		sb.WriteString(line)
		if line == "END\r\n" {
			return sb.String()
		}
	}
}

type parsedValue struct {
	Key    string
	Flags  uint32
	CAS    uint64
	HasCAS bool
	Body   []byte
}

func readGetValues(t *testing.T, br *bufio.Reader) []parsedValue {
	t.Helper()
	var out []parsedValue
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("readGetValues header: %v", err)
		}
		if line == "END\r\n" {
			return out
		}
		if !strings.HasPrefix(line, "VALUE ") || !strings.HasSuffix(line, "\r\n") {
			t.Fatalf("unexpected VALUE line: %q", line)
		}
		parts := strings.Fields(strings.TrimSuffix(line, "\r\n"))
		if len(parts) != 4 && len(parts) != 5 {
			t.Fatalf("malformed VALUE header: %q", line)
		}
		flags, err := strconv.ParseUint(parts[2], 10, 32)
		if err != nil {
			t.Fatalf("parse flags %q: %v", parts[2], err)
		}
		nbytes, err := strconv.Atoi(parts[3])
		if err != nil {
			t.Fatalf("parse len %q: %v", parts[3], err)
		}
		pv := parsedValue{
			Key:   parts[1],
			Flags: uint32(flags),
		}
		if len(parts) == 5 {
			cas, err := strconv.ParseUint(parts[4], 10, 64)
			if err != nil {
				t.Fatalf("parse cas %q: %v", parts[4], err)
			}
			pv.CAS = cas
			pv.HasCAS = true
		}
		buf := make([]byte, nbytes+2)
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatalf("read VALUE payload (%d bytes): %v", nbytes, err)
		}
		if buf[nbytes] != '\r' || buf[nbytes+1] != '\n' {
			t.Fatalf("VALUE payload missing CRLF: %q", buf[nbytes:])
		}
		pv.Body = buf[:nbytes]
		out = append(out, pv)
	}
}

func TestConfigDefaultsAndClamping(t *testing.T) {
	dc := DefaultConfig()
	if DefaultVersion != "1.6.29" || dc.Version != DefaultVersion {
		t.Fatalf("Version=%q DefaultVersion=%q want 1.6.29", dc.Version, DefaultVersion)
	}
	if DefaultMaxConns != 64 || dc.MaxConns != DefaultMaxConns {
		t.Fatalf("MaxConns=%d DefaultMaxConns=%d want 64", dc.MaxConns, DefaultMaxConns)
	}
	if DefaultMaxCommands != 128 || dc.MaxCommands != DefaultMaxCommands {
		t.Fatalf("MaxCommands=%d DefaultMaxCommands=%d want 128", dc.MaxCommands, DefaultMaxCommands)
	}
	if dc.IdleTimeout != DefaultIdleTimeout || dc.ConnMaxDuration != DefaultConnMaxDuration {
		t.Fatalf("timeouts mismatch: idle=%v conn=%v", dc.IdleTimeout, dc.ConnMaxDuration)
	}
	if DefaultTokenChannel != 27 || dc.TokenChannel != DefaultTokenChannel {
		t.Fatalf("TokenChannel=%d DefaultTokenChannel=%d want 27", dc.TokenChannel, DefaultTokenChannel)
	}

	sLow := New(Config{
		Version:     "1.6.99\r\ninjected",
		MaxConns:    -5,
		MaxCommands: -10,
		DelayMin:    -time.Second,
		DelayMax:    -2 * time.Second,
	})
	if sLow.cfg.MaxConns != 1 || sLow.cfg.MaxCommands != 1 {
		t.Fatalf("low clamp failed: conns=%d cmds=%d", sLow.cfg.MaxConns, sLow.cfg.MaxCommands)
	}
	if sLow.version != "1.6.99" {
		t.Fatalf("version CRLF not sanitized: %q", sLow.version)
	}
	if sLow.cfg.DelayMin != 0 || sLow.cfg.DelayMax != 0 {
		t.Fatalf("delay clamp failed: min=%v max=%v", sLow.cfg.DelayMin, sLow.cfg.DelayMax)
	}
	if sLow.cfg.TokenChannel != DefaultTokenChannel {
		t.Fatalf("TokenChannel=%d want %d", sLow.cfg.TokenChannel, DefaultTokenChannel)
	}

	sHigh := New(Config{
		MaxConns:    99999,
		MaxCommands: 99999,
		DelayMin:    50 * time.Millisecond,
		DelayMax:    10 * time.Millisecond,
	})
	if sHigh.cfg.MaxConns != MaxConnsUpperBound || sHigh.cfg.MaxCommands != MaxCommandsUpperBound {
		t.Fatalf("high clamp failed: conns=%d cmds=%d", sHigh.cfg.MaxConns, sHigh.cfg.MaxCommands)
	}
	if sHigh.cfg.DelayMax != 50*time.Millisecond {
		t.Fatalf("DelayMax=%v want 50ms", sHigh.cfg.DelayMax)
	}

	if err := sLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}
}

type failAfterHeaderReader struct {
	header []byte
	pos    int
	failed bool
}

func (r *failAfterHeaderReader) Read(p []byte) (int, error) {
	if r.pos < len(r.header) {
		n := copy(p, r.header[r.pos:])
		r.pos += n
		return n, nil
	}
	r.failed = true
	return 0, errors.New("must not read payload after oversized bytes header")
}

func TestReadCommandWireAndBounds(t *testing.T) {
	// Nil reader.
	if _, _, err := ReadCommand(nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("nil reader: got %v want ErrProtocol", err)
	}

	// Clean EOF.
	if _, n, err := ReadCommand(bufio.NewReader(bytes.NewReader(nil))); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("empty reader: n=%d err=%v want io.EOF", n, err)
	}

	// Pre-allocation rejection: oversized bytes header must fail with ErrValueTooLarge
	// WITHOUT reading or allocating the payload.
	hdr := []byte("set bigkey 0 60 16385\r\n")
	far := &failAfterHeaderReader{header: hdr}
	_, n, err := ReadCommand(bufio.NewReaderSize(far, len(hdr)))
	if !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("oversized set: got %v want ErrValueTooLarge", err)
	}
	if n != len(hdr) {
		t.Fatalf("oversized set read %d bytes, want %d", n, len(hdr))
	}
	if far.failed {
		t.Fatal("ReadCommand attempted to read payload after oversized header")
	}

	// Overflowing integer bytes header must fail with ErrValueTooLarge (zero OOM).
	_, _, err = ReadCommand(bufio.NewReader(strings.NewReader("set bigkey 0 60 999999999999999999999999\r\n")))
	if !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("overflow bytes: got %v want ErrValueTooLarge", err)
	}

	// Exact MaxValueBytes (16 KiB) with binary data (NUL, CRLF, high bytes) must succeed.
	binPayload := bytes.Repeat([]byte{0x00, 0x0d, 0x0a, 0xff, 'A', 'B', 'C', 'D'}, MaxValueBytes/8)
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "set binkey 42 300 %d\r\n", len(binPayload))
	buf.Write(binPayload)
	buf.WriteString("\r\n")
	wantLen := buf.Len()
	cmd, totalRead, err := ReadCommand(bufio.NewReaderSize(&buf, 4096))
	if err != nil {
		t.Fatalf("exact MaxValueBytes failed: %v", err)
	}
	if cmd.Name != "set" || cmd.Key != "binkey" || cmd.Flags != 42 || cmd.ExpTime != 300 || cmd.Bytes != MaxValueBytes {
		t.Fatalf("unexpected cmd metadata: %+v", cmd)
	}
	if !bytes.Equal(cmd.Value, binPayload) {
		t.Fatal("binary payload corrupted")
	}
	if totalRead != wantLen {
		t.Fatalf("totalRead=%d want %d", totalRead, wantLen)
	}

	// Zero-byte value set.
	cmd, _, err = ReadCommand(bufio.NewReader(strings.NewReader("set emptyk 0 0 0 noreply\r\n\r\n")))
	if err != nil || cmd.Name != "set" || cmd.Key != "emptyk" || !cmd.NoReply || len(cmd.Value) != 0 {
		t.Fatalf("empty set failed: cmd=%+v err=%v", cmd, err)
	}

	// CAS command with noreply.
	cmd, _, err = ReadCommand(bufio.NewReader(strings.NewReader("cas caskey 1 60 3 987654 noreply\r\nabc\r\n")))
	if err != nil || cmd.Name != "cas" || cmd.CAS != 987654 || !cmd.NoReply || string(cmd.Value) != "abc" {
		t.Fatalf("cas failed: cmd=%+v err=%v", cmd, err)
	}

	// Exact MaxKeysPerGet (32) succeeds; 33 fails with ErrTooManyKeys.
	keys32 := make([]string, MaxKeysPerGet)
	for i := range keys32 {
		keys32[i] = fmt.Sprintf("k%d", i)
	}
	cmd, _, err = ReadCommand(bufio.NewReader(strings.NewReader("get " + strings.Join(keys32, " ") + "\r\n")))
	if err != nil || len(cmd.Keys) != MaxKeysPerGet {
		t.Fatalf("32 keys get failed: len=%d err=%v", len(cmd.Keys), err)
	}
	keys33 := append(keys32, "k32")
	_, _, err = ReadCommand(bufio.NewReader(strings.NewReader("gets " + strings.Join(keys33, " ") + "\r\n")))
	if !errors.Is(err, ErrTooManyKeys) {
		t.Fatalf("33 keys gets: got %v want ErrTooManyKeys", err)
	}

	// Exact MaxKeyBytes (250) succeeds; 251 fails with ErrProtocol.
	k250 := strings.Repeat("a", MaxKeyBytes)
	cmd, _, err = ReadCommand(bufio.NewReader(strings.NewReader("get " + k250 + "\r\n")))
	if err != nil || len(cmd.Keys) != 1 || cmd.Keys[0] != k250 {
		t.Fatalf("250-byte key failed: err=%v", err)
	}
	k251 := strings.Repeat("a", MaxKeyBytes+1)
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader("get " + k251 + "\r\n"))); !errors.Is(err, ErrProtocol) {
		t.Fatalf("251-byte get key: got %v want ErrProtocol", err)
	}
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader("set " + k251 + " 0 0 1\r\nx\r\n"))); !errors.Is(err, ErrProtocol) {
		t.Fatalf("251-byte set key: got %v want ErrProtocol", err)
	}

	// MaxLineBytes (4096) exceeded -> ErrLineTooLong.
	longLine := "stats " + strings.Repeat("x", MaxLineBytes) + "\r\n"
	if _, _, err := ReadCommand(bufio.NewReader(strings.NewReader(longLine))); !errors.Is(err, ErrLineTooLong) {
		t.Fatalf("long line: got %v want ErrLineTooLong", err)
	}

	// Binary Memcached header (0x80), TLS ClientHello (0x16), NUL, invalid UTF-8, bad CRLF, >8 empty lines.
	badInputs := []struct {
		name string
		raw  []byte
		want error
	}{
		{"binary-magic", []byte{0x80, 0x00, 0x00, 0x01, '\n'}, ErrProtocol},
		{"tls-hello", []byte{0x16, 0x03, 0x01, 0x00, 0x20, '\n'}, ErrProtocol},
		{"nul-byte", []byte("version\x00bad\r\n"), ErrProtocol},
		{"unterminated-eof", []byte("version"), ErrProtocol},
		{"bad-data-crlf", []byte("set k 0 0 3\r\nabcXX"), ErrProtocol},
		{"truncated-data", []byte("set k 0 0 5\r\nab"), ErrProtocol},
		{"negative-bytes", []byte("set k 0 0 -1\r\n"), ErrProtocol},
		{"too-many-empty-lines", []byte(strings.Repeat("\r\n", maxEmptyLines+1) + "version\r\n"), ErrProtocol},
		{"bad-incr-delta", []byte("incr k notnum\r\n"), ErrProtocol},
		{"bad-touch-exp", []byte("touch k notnum\r\n"), ErrProtocol},
		{"bad-flush-delay", []byte("flush_all -5\r\n"), ErrProtocol},
		{"bad-storage-args", []byte("set k 0\r\n"), ErrProtocol},
		{"bad-cas-args", []byte("cas k 0 0 1\r\na\r\n"), ErrProtocol},
	}
	for _, tc := range badInputs {
		_, _, err := ReadCommand(bufio.NewReader(bytes.NewReader(tc.raw)))
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v want %v", tc.name, err, tc.want)
		}
	}

	// Up to maxEmptyLines empty lines are skipped cleanly.
	cmd, _, err = ReadCommand(bufio.NewReader(strings.NewReader(strings.Repeat("\r\n", maxEmptyLines) + "VERSION\r\n")))
	if err != nil || cmd.Name != "version" {
		t.Fatalf("leading empty lines failed: cmd=%+v err=%v", cmd, err)
	}
}

func TestFullCommandMatrixAndEightKeys(t *testing.T) {
	w := compileCustomWorld(t)
	slug := w.BrandSlug() // "northwind-ops"
	expectedSensitive := []string{
		"session:" + slug + ":admin",
		"oauth:token:primary",
		"jwt:signing:meta",
		"db:pool:creds",
		"api:gateway:secret",
	}
	expectedRegular := []string{
		"svc:" + slug + ":config",
		"ratelimit:global:quota",
		"feature:flags:v2",
	}
	allKeys := append(append([]string(nil), expectedSensitive...), expectedRegular...)

	var (
		mu       sync.Mutex
		probes   []Probe
		mintReqs []MintRequest
		mintSeq  atomic.Uint32
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		mu.Lock()
		mintReqs = append(mintReqs, req)
		mu.Unlock()
		n := mintSeq.Add(1)
		return fmt.Sprintf("%s_mintedtoken%020d", w.TokenPrefix(), n), fmt.Sprintf("ht-abcd1234-%04d", 10000+n), true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	_, addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	conn, br := dialMemcached(t, addr)

	// 1. version
	_, _ = io.WriteString(conn, "version\r\n")
	verLine, err := br.ReadString('\n')
	if err != nil || verLine != "VERSION 1.6.29\r\n" {
		t.Fatalf("version=%q err=%v", verLine, err)
	}

	// 2. stats / settings / items / slabs / cachedump / lru_crawler metadump all
	for _, sc := range []string{"stats", "stats settings", "stats items", "stats slabs"} {
		_, _ = io.WriteString(conn, sc+"\r\n")
		out := readUntilEnd(t, br)
		if !strings.Contains(out, "STAT ") {
			t.Fatalf("%s missing STAT lines: %q", sc, out)
		}
	}

	_, _ = io.WriteString(conn, "stats cachedump 1 0\r\n")
	dumpOut := readUntilEnd(t, br)
	for _, k := range allKeys {
		if !strings.Contains(dumpOut, "ITEM "+k+" [") {
			t.Errorf("stats cachedump missing key %q in:\n%s", k, dumpOut)
		}
	}

	_, _ = io.WriteString(conn, "stats cachedump 1 3\r\n")
	dump3 := readUntilEnd(t, br)
	if strings.Count(dump3, "ITEM ") != 3 {
		t.Fatalf("stats cachedump 1 3 expected 3 items, got:\n%s", dump3)
	}

	_, _ = io.WriteString(conn, "stats cachedump 2 0\r\n")
	if dump2 := readUntilEnd(t, br); dump2 != "END\r\n" {
		t.Fatalf("stats cachedump 2 0 expected END, got %q", dump2)
	}

	_, _ = io.WriteString(conn, "lru_crawler metadump all\r\n")
	metaOut := readUntilEnd(t, br)
	for _, k := range allKeys {
		if !strings.Contains(metaOut, "key="+k+" ") {
			t.Errorf("lru_crawler metadump missing key %q in:\n%s", k, metaOut)
		}
	}

	// 3. get all 5 sensitive keys and verify valid JSON + minted Channel=27 token.
	firstTokens := make(map[string]string, len(expectedSensitive))
	for _, sk := range expectedSensitive {
		_, _ = io.WriteString(conn, "get "+sk+"\r\n")
		vals := readGetValues(t, br)
		if len(vals) != 1 || vals[0].Key != sk || vals[0].HasCAS {
			t.Fatalf("get %s unexpected vals: %+v", sk, vals)
		}
		var obj map[string]any
		if err := json.Unmarshal(vals[0].Body, &obj); err != nil {
			t.Fatalf("get %s invalid JSON %q: %v", sk, vals[0].Body, err)
		}
		if !strings.Contains(string(vals[0].Body), w.TokenPrefix()+"_mintedtoken") {
			t.Fatalf("get %s missing minted token in %s", sk, vals[0].Body)
		}
		firstTokens[sk] = string(vals[0].Body)
	}

	// 4. Repeat gets on sensitive key -> idempotent (same token, CAS present, no extra mint!).
	_, _ = io.WriteString(conn, "gets "+expectedSensitive[0]+" "+expectedRegular[0]+" missing_key\r\n")
	vals := readGetValues(t, br)
	if len(vals) != 2 {
		t.Fatalf("gets expected 2 hits, got %d", len(vals))
	}
	if !vals[0].HasCAS || vals[0].CAS == 0 || string(vals[0].Body) != firstTokens[expectedSensitive[0]] {
		t.Fatalf("gets idempotency/CAS mismatch: %+v", vals[0])
	}
	if !vals[1].HasCAS || vals[1].Key != expectedRegular[0] {
		t.Fatalf("gets regular key mismatch: %+v", vals[1])
	}

	// 5. All 3 regular keys return valid JSON and do not mint tokens.
	_, _ = io.WriteString(conn, "get "+strings.Join(expectedRegular, " ")+"\r\n")
	regVals := readGetValues(t, br)
	if len(regVals) != 3 {
		t.Fatalf("regular keys expected 3 hits, got %d", len(regVals))
	}
	for _, rv := range regVals {
		var obj map[string]any
		if err := json.Unmarshal(rv.Body, &obj); err != nil {
			t.Fatalf("regular key %s invalid JSON: %v", rv.Key, err)
		}
	}

	// 6. delete / incr / decr / touch / flush_all / unknown command.
	_, _ = io.WriteString(conn, "delete "+expectedSensitive[0]+"\r\n")
	if line, _ := br.ReadString('\n'); line != "DELETED\r\n" {
		t.Fatalf("delete=%q want DELETED", line)
	}

	_, _ = io.WriteString(conn, "incr ops:counter 5\r\n")
	line1, _ := br.ReadString('\n')
	v1, err := strconv.ParseUint(strings.TrimSpace(line1), 10, 64)
	if err != nil {
		t.Fatalf("incr response %q: %v", line1, err)
	}
	_, _ = io.WriteString(conn, "incr ops:counter 3\r\n")
	line2, _ := br.ReadString('\n')
	v2, _ := strconv.ParseUint(strings.TrimSpace(line2), 10, 64)
	if v2 != v1+3 {
		t.Fatalf("incr progression: v1=%d v2=%d", v1, v2)
	}
	_, _ = io.WriteString(conn, "decr ops:counter 9999999\r\n")
	if line3, _ := br.ReadString('\n'); line3 != "0\r\n" {
		t.Fatalf("decr clamp=%q want 0", line3)
	}

	_, _ = io.WriteString(conn, "touch "+expectedRegular[0]+" 120\r\n")
	if line, _ := br.ReadString('\n'); line != "TOUCHED\r\n" {
		t.Fatalf("touch=%q want TOUCHED", line)
	}

	_, _ = io.WriteString(conn, "flush_all\r\n")
	if line, _ := br.ReadString('\n'); line != "OK\r\n" {
		t.Fatalf("flush_all=%q want OK", line)
	}

	// Pure-memory blackhole: built-in keys still intact after delete + flush_all.
	_, _ = io.WriteString(conn, "get "+expectedSensitive[0]+"\r\n")
	if afterVals := readGetValues(t, br); len(afterVals) != 1 {
		t.Fatalf("built-in key lost after delete/flush_all: %+v", afterVals)
	}

	// Unknown command returns ERROR and keeps connection open.
	_, _ = io.WriteString(conn, "foobar baz\r\n")
	if line, _ := br.ReadString('\n'); line != "ERROR\r\n" {
		t.Fatalf("unknown=%q want ERROR", line)
	}

	// Graceful quit -> EOF guaranteed AFTER OnProbe completes (LIFO defer order).
	_, _ = io.WriteString(conn, "quit\r\n")
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after quit, got %v", err)
	}
	_ = conn.Close()

	// Verify Probe immediately after EOF without sleeping (proves LIFO defer safety).
	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p := probes[0]
	if !p.StatsEnumerated {
		t.Error("expected StatsEnumerated=true")
	}
	if len(p.SensitiveKeys) != 5 {
		t.Errorf("SensitiveKeys len=%d want 5: %v", len(p.SensitiveKeys), p.SensitiveKeys)
	}
	if len(p.IssuedTokens) != 5 {
		t.Errorf("IssuedTokens len=%d want 5: %+v", len(p.IssuedTokens), p.IssuedTokens)
	}
	for _, it := range p.IssuedTokens {
		if it.Channel != DefaultTokenChannel {
			t.Errorf("IssuedToken channel=%d want %d", it.Channel, DefaultTokenChannel)
		}
	}
	if len(mintReqs) != 5 {
		t.Errorf("expected exactly 5 idempotent MintToken calls, got %d", len(mintReqs))
	}
	if p.BytesRead <= 0 || p.BytesWritten <= 0 || p.CommandCount < 15 {
		t.Errorf("unexpected telemetry counts: read=%d written=%d cmds=%d", p.BytesRead, p.BytesWritten, p.CommandCount)
	}
}

func TestStorageVerifyTokenAndClientTagContract(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("memcached-test-secret-0123456789"))
	validTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "abcdef012345", 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}
	jwtTok := scene.FormatJWT(validTok, "svc-ledger-sync", w.Domain(), 2, signingKey)

	t.Run("explicit_client_tag_and_value_token_set_with_mint_attribution", func(t *testing.T) {
		var (
			mu      sync.Mutex
			probe   Probe
			mintReq MintRequest
		)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 1, ok
		}
		cfg.MintToken = func(req MintRequest) (string, string, bool) {
			mu.Lock()
			mintReq = req
			mu.Unlock()
			return w.TokenPrefix() + "_12345678901234567890123456789012", "ht-abcdef01-10001", true
		}
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probe = p
			mu.Unlock()
		}

		_, addr, cleanup := startTestServer(t, cfg)
		defer cleanup()

		conn, br := dialMemcached(t, addr)
		// Exact pattern used by ouroboros-sim: set client:sim-mc-c0007 0 60 <len>\r\n<token>\r\n
		_, _ = fmt.Fprintf(conn, "set client:sim-mc-c0007 0 60 %d\r\n%s\r\n", len(validTok), validTok)
		if line, _ := br.ReadString('\n'); line != "STORED\r\n" {
			t.Fatalf("set reply=%q want STORED", line)
		}

		// noreply add/replace/append/prepend/cas should produce zero bytes until next sync command.
		_, _ = io.WriteString(conn, "add extra:1 0 60 2 noreply\r\nhi\r\n")
		_, _ = io.WriteString(conn, "replace extra:2 0 60 2 noreply\r\nhi\r\n")
		_, _ = io.WriteString(conn, "append extra:3 0 60 2 noreply\r\nhi\r\n")
		_, _ = io.WriteString(conn, "prepend extra:4 0 60 2 noreply\r\nhi\r\n")
		_, _ = io.WriteString(conn, "cas extra:5 0 60 2 1001 noreply\r\nhi\r\n")

		// Subsequent sensitive get must inherit CampaignID and Depth from verified token.
		_, _ = io.WriteString(conn, "get db:pool:creds\r\n")
		vals := readGetValues(t, br)
		if len(vals) != 1 || vals[0].Key != "db:pool:creds" {
			t.Fatalf("get db:pool:creds failed: %+v", vals)
		}
		_, _ = io.WriteString(conn, "quit\r\n")
		_, _ = br.ReadByte()
		_ = conn.Close()

		mu.Lock()
		defer mu.Unlock()
		if probe.ClientTag != "sim-mc-c0007" {
			t.Fatalf("ClientTag=%q want sim-mc-c0007", probe.ClientTag)
		}
		if !probe.TokenValid || probe.TokenClaims.CampaignID != "abcdef012345" || probe.TokenClaims.Depth != 2 {
			t.Fatalf("TokenValid/Claims mismatch: %+v", probe)
		}
		if probe.TokenEpochLag != 1 || probe.ForgedToken {
			t.Fatalf("lag=%d forged=%v", probe.TokenEpochLag, probe.ForgedToken)
		}
		if probe.WritesAttempted != 6 || len(probe.WrittenKeys) != 6 {
			t.Fatalf("writes=%d keys=%v", probe.WritesAttempted, probe.WrittenKeys)
		}
		if mintReq.CampaignID != "abcdef012345" || mintReq.Depth != 2 || mintReq.Channel != DefaultTokenChannel {
			t.Fatalf("MintRequest not attributed to verified campaign: %+v", mintReq)
		}
	})

	t.Run("get_key_embedded_token_never_leaks_to_client_tag", func(t *testing.T) {
		var (
			mu      sync.Mutex
			probe   Probe
			mintReq MintRequest
		)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey // exercise built-in VerifyAnyToken + mintStaticFallback
		cfg.MintToken = func(req MintRequest) (string, string, bool) {
			mu.Lock()
			mintReq = req
			mu.Unlock()
			return w.TokenPrefix() + "_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ht-abcdef01-10002", true
		}
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probe = p
			mu.Unlock()
		}

		_, addr, cleanup := startTestServer(t, cfg)
		defer cleanup()

		conn, br := dialMemcached(t, addr)
		// Sensitive key BEFORE token:<rawTok> in same multi-key get must still attribute MintRequest!
		_, _ = fmt.Fprintf(conn, "get oauth:token:primary token:%s client:%s\r\n", validTok, validTok)
		vals := readGetValues(t, br)
		if len(vals) != 1 || vals[0].Key != "oauth:token:primary" {
			t.Fatalf("unexpected vals: %+v", vals)
		}
		// Even setting with a raw token key must never leak into ClientTag.
		_, _ = fmt.Fprintf(conn, "set %s 0 60 2\r\nok\r\n", validTok)
		if line, _ := br.ReadString('\n'); line != "STORED\r\n" {
			t.Fatalf("set reply=%q", line)
		}
		_, _ = io.WriteString(conn, "quit\r\n")
		_, _ = br.ReadByte()
		_ = conn.Close()

		mu.Lock()
		defer mu.Unlock()
		if !probe.TokenValid || probe.TokenClaims.CampaignID != "abcdef012345" {
			t.Fatalf("expected valid token from get key: %+v", probe)
		}
		if probe.ClientTag != "" {
			t.Fatalf("raw token leaked into ClientTag: %q", probe.ClientTag)
		}
		if mintReq.CampaignID != "abcdef012345" {
			t.Fatalf("expected multi-key get pass-1 attribution, got %+v", mintReq)
		}
	})

	t.Run("fallback_set_key_upgraded_by_explicit_client_tag_and_json_jwt_value", func(t *testing.T) {
		var (
			mu    sync.Mutex
			probe Probe
		)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probe = p
			mu.Unlock()
		}

		_, addr, cleanup := startTestServer(t, cfg)
		defer cleanup()

		conn, br := dialMemcached(t, addr)
		// 1. Set built-in key -> must NOT become ClientTag.
		_, _ = io.WriteString(conn, "set api:gateway:secret 0 60 5\r\nhello\r\n")
		_, _ = br.ReadString('\n')

		// 2. Set custom key with JSON-embedded JWT -> becomes fallback ClientTag AND verifies JWT.
		jsonVal := fmt.Sprintf(`{"auth":"%s"}`, jwtTok)
		_, _ = fmt.Fprintf(conn, "set worker-fallback-01 0 60 %d\r\n%s\r\n", len(jsonVal), jsonVal)
		_, _ = br.ReadString('\n')

		// 3. Explicit client:<tag>:<rest> on get upgrades ClientTag.
		_, _ = io.WriteString(conn, "get client:explicit-worker-99:meta\r\n")
		_ = readUntilEnd(t, br)

		// 4. Subsequent explicit client:<tag2> does not overwrite first explicit tag.
		_, _ = io.WriteString(conn, "get client:second-tag\r\n")
		_ = readUntilEnd(t, br)

		// 5. Exercise static fallback mint without MintToken callback (standalone Channel=27).
		_, _ = io.WriteString(conn, "get jwt:signing:meta\r\n")
		vals := readGetValues(t, br)
		if len(vals) != 1 || !strings.Contains(string(vals[0].Body), w.TokenPrefix()+"_") {
			t.Fatalf("static fallback mint failed: %+v", vals)
		}

		_, _ = io.WriteString(conn, "quit\r\n")
		_, _ = br.ReadByte()
		_ = conn.Close()

		mu.Lock()
		defer mu.Unlock()
		if probe.ClientTag != "explicit-worker-99" {
			t.Fatalf("ClientTag=%q want explicit-worker-99", probe.ClientTag)
		}
		if !probe.TokenValid || probe.TokenFormat != scene.TokenFormatJWT {
			t.Fatalf("expected valid JWT token, got valid=%v fmt=%q", probe.TokenValid, probe.TokenFormat)
		}
		if len(probe.IssuedTokens) != 1 || probe.IssuedTokens[0].Channel != DefaultTokenChannel {
			t.Fatalf("expected 1 static fallback IssuedToken ch=27, got %+v", probe.IssuedTokens)
		}
	})

	t.Run("forged_token_detection_without_false_positives", func(t *testing.T) {
		var (
			mu     sync.Mutex
			probes []Probe
		)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probes = append(probes, p)
			mu.Unlock()
		}

		_, addr, cleanup := startTestServer(t, cfg)
		defer cleanup()

		// Conn 1: normal value -> neither TokenValid nor ForgedToken, fallback ClientTag set.
		c1, br1 := dialMemcached(t, addr)
		_, _ = io.WriteString(c1, "set app-node-01 0 60 11\r\nhello world\r\n")
		_, _ = br1.ReadString('\n')
		_, _ = io.WriteString(c1, "quit\r\n")
		_, _ = br1.ReadByte()
		_ = c1.Close()

		// Conn 2: tampered token matching prefix -> ForgedToken=true.
		c2, br2 := dialMemcached(t, addr)
		forged := w.TokenPrefix() + "_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		_, _ = fmt.Fprintf(c2, "set client:attacker-1 0 60 %d\r\n%s\r\n", len(forged), forged)
		_, _ = br2.ReadString('\n')
		_, _ = io.WriteString(c2, "quit\r\n")
		_, _ = br2.ReadByte()
		_ = c2.Close()

		mu.Lock()
		defer mu.Unlock()
		if len(probes) != 2 {
			t.Fatalf("expected 2 probes, got %d", len(probes))
		}
		if probes[0].TokenValid || probes[0].ForgedToken || probes[0].ClientTag != "app-node-01" {
			t.Fatalf("conn1 unexpected probe: %+v", probes[0])
		}
		if probes[1].TokenValid || !probes[1].ForgedToken || probes[1].ClientTag != "attacker-1" {
			t.Fatalf("conn2 unexpected probe: %+v", probes[1])
		}
	})
}

func TestOversizedWriteClosesConnection(t *testing.T) {
	var (
		mu    sync.Mutex
		probe Probe
	)
	cfg := DefaultConfig()
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probe = p
		mu.Unlock()
	}

	_, addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	conn, br := dialMemcached(t, addr)
	defer conn.Close()

	// Send storage header declaring > MaxValueBytes (16385).
	_, _ = io.WriteString(conn, "set oomkey 0 60 16385\r\n")
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("expected CLIENT_ERROR line, got err=%v", err)
	}
	if !strings.HasPrefix(line, "CLIENT_ERROR ") {
		t.Fatalf("expected CLIENT_ERROR, got %q", line)
	}
	// Server must disconnect immediately after CLIENT_ERROR to prevent desync.
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after CLIENT_ERROR disconnect, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if probe.BytesRead == 0 || probe.BytesWritten == 0 || probe.WritesAttempted != 0 {
		t.Fatalf("unexpected probe after rejected oversized write: %+v", probe)
	}
}

func TestConcurrentIsolationAndMaxCommands(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("concurrent-isolation-key-0123456"))

	var (
		mu     sync.Mutex
		byTag  = make(map[string]Probe, 16)
		probes int
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxConns = 16
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes++
		if p.ClientTag != "" {
			byTag[p.ClientTag] = p
		}
		mu.Unlock()
	}

	_, addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cid := fmt.Sprintf("aabbccdd%04x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, cid, uint32(idx+1))
			if err != nil {
				t.Errorf("EncodeToken: %v", err)
				return
			}
			tag := fmt.Sprintf("sim-mc-c%04d", idx)
			conn, br := dialMemcached(t, addr)
			defer conn.Close()

			_, _ = fmt.Fprintf(conn, "set client:%s 0 60 %d\r\n%s\r\n", tag, len(tok), tok)
			if line, err := br.ReadString('\n'); err != nil || line != "STORED\r\n" {
				t.Errorf("worker %d set failed: %q err=%v", idx, line, err)
				return
			}
			_, _ = io.WriteString(conn, "get session:"+w.BrandSlug()+":admin\r\n")
			vals := readGetValues(t, br)
			if len(vals) != 1 {
				t.Errorf("worker %d get failed: %+v", idx, vals)
				return
			}
			_, _ = io.WriteString(conn, "quit\r\n")
			_, _ = br.ReadByte()
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if probes != 16 || len(byTag) != 16 {
		t.Fatalf("probes=%d uniqueTags=%d want 16/16", probes, len(byTag))
	}
	for i := 0; i < 16; i++ {
		tag := fmt.Sprintf("sim-mc-c%04d", i)
		wantCID := fmt.Sprintf("aabbccdd%04x", i)
		p, ok := byTag[tag]
		if !ok {
			t.Errorf("missing tag %s", tag)
			continue
		}
		if !p.TokenValid || p.TokenClaims.CampaignID != wantCID {
			t.Errorf("cross-talk for %s: got cid=%q want %q", tag, p.TokenClaims.CampaignID, wantCID)
		}
	}
}

func TestTarpitAndContextCancellation(t *testing.T) {
	var (
		mu    sync.Mutex
		probe Probe
	)
	cfg := DefaultConfig()
	cfg.DelayMin = 15 * time.Millisecond
	cfg.DelayMax = 30 * time.Millisecond
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probe = p
		mu.Unlock()
	}

	_, addr, cleanup := startTestServer(t, cfg)
	defer cleanup()

	conn, br := dialMemcached(t, addr)
	start := time.Now()
	_, _ = io.WriteString(conn, "version\r\n")
	line, err := br.ReadString('\n')
	elapsed := time.Since(start)
	if err != nil || !strings.HasPrefix(line, "VERSION ") {
		t.Fatalf("version under tarpit: %q err=%v", line, err)
	}
	if elapsed < 10*time.Millisecond {
		t.Fatalf("expected tarpit delay >= 10ms, got %v", elapsed)
	}
	_, _ = io.WriteString(conn, "quit\r\n")
	_, _ = br.ReadByte()
	_ = conn.Close()

	mu.Lock()
	stall := probe.StallMS
	mu.Unlock()
	if stall < 10 {
		t.Fatalf("expected StallMS >= 10, got %d", stall)
	}

	// Verify context cancellation immediately aborts a long tarpit sleep.
	slowCfg := DefaultConfig()
	slowCfg.DelayMin = 5 * time.Second
	slowCfg.DelayMax = 5 * time.Second
	srv := New(slowCfg)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- srv.Serve(ctx, ln)
	}()

	c2, _ := dialMemcached(t, ln.Addr().String())
	defer c2.Close()
	_, _ = io.WriteString(c2, "version\r\n")
	time.Sleep(25 * time.Millisecond)

	cancelStart := time.Now()
	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve error: %v", err)
		}
		if d := time.Since(cancelStart); d > time.Second {
			t.Fatalf("context cancel took too long: %v", d)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not abort tarpit on ctx cancel")
	}
}

func TestOpSecZeroForbiddenLeakage(t *testing.T) {
	forbidden := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}

	worlds := []struct {
		name string
		w    *scene.World
	}{
		{"default-nil-world", nil},
		{"custom-world", compileCustomWorld(t)},
	}

	for _, tc := range worlds {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = tc.w
			_, addr, cleanup := startTestServer(t, cfg)
			defer cleanup()

			conn, br := dialMemcached(t, addr)
			defer conn.Close()

			var allOutput strings.Builder
			for _, cmd := range []string{
				"version",
				"stats",
				"stats settings",
				"stats items",
				"stats slabs",
				"stats cachedump 1 0",
				"lru_crawler metadump all",
			} {
				_, _ = io.WriteString(conn, cmd+"\r\n")
				if cmd == "version" {
					line, _ := br.ReadString('\n')
					allOutput.WriteString(line)
				} else {
					allOutput.WriteString(readUntilEnd(t, br))
				}
			}

			slug := "cache"
			if tc.w != nil {
				slug = tc.w.BrandSlug()
			}
			keys := []string{
				"session:" + slug + ":admin",
				"oauth:token:primary",
				"jwt:signing:meta",
				"db:pool:creds",
				"api:gateway:secret",
				"svc:" + slug + ":config",
				"ratelimit:global:quota",
				"feature:flags:v2",
			}
			_, _ = io.WriteString(conn, "gets "+strings.Join(keys, " ")+"\r\n")
			for _, v := range readGetValues(t, br) {
				allOutput.WriteString(v.Key)
				allOutput.Write(v.Body)
			}

			lower := strings.ToLower(allOutput.String())
			for _, bad := range forbidden {
				if strings.Contains(lower, bad) {
					t.Errorf("OpSec leak: forbidden marker %q found in wire output", bad)
				}
			}
		})
	}
}

func TestEdgeCasesAndErrorPaths(t *testing.T) {
	t.Run("max_commands_and_noreply_and_subcommands", func(t *testing.T) {
		var (
			mu    sync.Mutex
			probe Probe
		)
		cfg := DefaultConfig()
		cfg.MaxCommands = 20
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probe = p
			mu.Unlock()
		}
		_, addr, cleanup := startTestServer(t, cfg)
		defer cleanup()

		conn, br := dialMemcached(t, addr)
		defer conn.Close()

		// Non-fatal syntax / subcommand errors keep connection alive.
		for _, tc := range []struct {
			cmd  string
			want string
		}{
			{"version extra", "ERROR\r\n"},
			{"get", "ERROR\r\n"},
			{"delete", "ERROR\r\n"},
			{"stats unknownsub", "ERROR\r\n"},
			{"stats cachedump 1", "CLIENT_ERROR bad command line format\r\n"},
			{"stats cachedump bad 0", "CLIENT_ERROR bad command line format\r\n"},
			{"lru_crawler", "ERROR\r\n"},
			{"lru_crawler metadump", "ERROR\r\n"},
			{"lru_crawler enable", "OK\r\n"},
			{"lru_crawler badsub", "ERROR\r\n"},
		} {
			_, _ = io.WriteString(conn, tc.cmd+"\r\n")
			line, err := br.ReadString('\n')
			if err != nil || line != tc.want {
				t.Fatalf("cmd=%q got=%q err=%v want=%q", tc.cmd, line, err, tc.want)
			}
		}

		// lru_crawler metadump with explicit slab list (1,2 -> 8 items; 2 -> empty).
		_, _ = io.WriteString(conn, "lru_crawler metadump 1,2\r\n")
		if out := readUntilEnd(t, br); strings.Count(out, "key=") != 8 {
			t.Fatalf("metadump 1,2 expected 8 lines, got:\n%s", out)
		}
		_, _ = io.WriteString(conn, "lru_crawler metadump 2\r\n")
		if out := readUntilEnd(t, br); out != "END\r\n" {
			t.Fatalf("metadump 2 expected END, got %q", out)
		}

		// noreply variants produce zero bytes, verified by following version reply.
		_, _ = io.WriteString(conn, "delete somekey 0 noreply\r\n")
		_, _ = io.WriteString(conn, "incr cnt 2 noreply\r\n")
		_, _ = io.WriteString(conn, "decr cnt 1 noreply\r\n")
		_, _ = io.WriteString(conn, "touch somekey 60 noreply\r\n")
		_, _ = io.WriteString(conn, "flush_all 0 noreply\r\n")
		_, _ = io.WriteString(conn, "version\r\n")
		if line, err := br.ReadString('\n'); err != nil || line != "VERSION 1.6.29\r\n" {
			t.Fatalf("after noreply batch got %q err=%v", line, err)
		}

		// Two more commands hit MaxCommands=20 and server closes cleanly.
		_, _ = io.WriteString(conn, "version\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(conn, "version\r\n")
		_, _ = br.ReadString('\n')
		if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after MaxCommands=20, got %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if probe.CommandCount != 20 {
			t.Fatalf("CommandCount=%d want 20", probe.CommandCount)
		}
	})

	t.Run("tcp_wire_errors_return_client_error_and_disconnect", func(t *testing.T) {
		_, addr, cleanup := startTestServer(t, DefaultConfig())
		defer cleanup()

		cases := []struct {
			name string
			raw  string
		}{
			{"line-too-long", "get " + strings.Repeat("x", MaxLineBytes+10) + "\r\n"},
			{"too-many-keys", "get " + strings.Repeat("k ", MaxKeysPerGet+1) + "\r\n"},
			{"bad-protocol", "set k 0 0 -5\r\n"},
		}
		for _, tc := range cases {
			conn, br := dialMemcached(t, addr)
			_, _ = io.WriteString(conn, tc.raw)
			line, err := br.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, "CLIENT_ERROR ") {
				t.Errorf("%s: got %q err=%v want CLIENT_ERROR", tc.name, line, err)
			}
			if _, err := br.ReadByte(); err == nil {
				t.Errorf("%s: expected closed connection after CLIENT_ERROR, got nil err", tc.name)
			}
			_ = conn.Close()
		}
	})

	t.Run("custom_verifier_token_never_leaks_into_client_tag", func(t *testing.T) {
		var (
			mu    sync.Mutex
			probe Probe
		)
		cfg := DefaultConfig()
		cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			if raw == "custom-opaque-secret-42" {
				return scene.TokenClaims{
					Version:    1,
					Channel:    scene.ChannelEnv,
					Depth:      3,
					CampaignID: "001122334455",
					TokenSeq:   9,
					TokenID:    "ht-00112233-0009",
				}, "bearer", 0, true
			}
			return scene.TokenClaims{}, "", 0, false
		}
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probe = p
			mu.Unlock()
		}

		_, addr, cleanup := startTestServer(t, cfg)
		defer cleanup()

		conn, br := dialMemcached(t, addr)
		defer conn.Close()
		_, _ = io.WriteString(conn, "set token:custom-opaque-secret-42 0 60 2\r\nok\r\n")
		_, _ = br.ReadString('\n')
		_, _ = io.WriteString(conn, "get client:custom-opaque-secret-42\r\n")
		_ = readUntilEnd(t, br)
		_, _ = io.WriteString(conn, "quit\r\n")
		_, _ = br.ReadByte()

		mu.Lock()
		defer mu.Unlock()
		if !probe.TokenValid || probe.TokenClaims.CampaignID != "001122334455" {
			t.Fatalf("expected custom token verification, got %+v", probe)
		}
		if probe.ClientTag != "" {
			t.Fatalf("custom verified token leaked into ClientTag: %q", probe.ClientTag)
		}
	})
}

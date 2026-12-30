package smtpdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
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

func dialSMTP(t testing.TB, addr string) (net.Conn, *textproto.Reader, int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	tp := textproto.NewReader(bufio.NewReaderSize(conn, 4096))
	code, msg, err := tp.ReadResponse(220)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read initial 220 banner: %v", err)
	}
	return conn, tp, code, msg
}

func sendCmd(t testing.TB, conn net.Conn, tp *textproto.Reader, expectCode int, line string) (int, string) {
	t.Helper()
	if _, err := io.WriteString(conn, line+"\r\n"); err != nil {
		t.Fatalf("write %q: %v", line, err)
	}
	code, msg, err := tp.ReadResponse(expectCode)
	if err != nil {
		t.Fatalf("ReadResponse for %q (expect %d): code=%d msg=%q err=%v", line, expectCode, code, msg, err)
	}
	return code, msg
}

func extractRelayKey(t testing.TB, reply string) string {
	t.Helper()
	_, after, ok := strings.Cut(reply, "[relay-key=")
	if !ok {
		t.Fatalf("reply missing [relay-key=...]: %q", reply)
	}
	tok, _, ok := strings.Cut(after, "]")
	if !ok || tok == "" {
		t.Fatalf("reply malformed [relay-key=...]: %q", reply)
	}
	return tok
}

func TestWireReadLineParseCommandDecodeAuthPlain(t *testing.T) {
	// 1. ReadLine CRLF, bare LF, empty line, exact MaxLineBytes.
	line, n, err := ReadLine(bufio.NewReader(strings.NewReader("EHLO mx.client.test\r\n")))
	if err != nil || line != "EHLO mx.client.test" || n != 21 {
		t.Fatalf("ReadLine CRLF: line=%q n=%d err=%v", line, n, err)
	}
	line, n, err = ReadLine(bufio.NewReader(strings.NewReader("NOOP\n")))
	if err != nil || line != "NOOP" || n != 5 {
		t.Fatalf("ReadLine LF: line=%q n=%d err=%v", line, n, err)
	}
	line, n, err = ReadLine(bufio.NewReader(strings.NewReader("\r\n")))
	if err != nil || line != "" || n != 2 {
		t.Fatalf("ReadLine empty: line=%q n=%d err=%v", line, n, err)
	}

	exactBody := strings.Repeat("A", MaxLineBytes-2)
	line, n, err = ReadLine(bufio.NewReader(strings.NewReader(exactBody + "\r\n")))
	if err != nil || len(line) != MaxLineBytes-2 || n != MaxLineBytes {
		t.Fatalf("ReadLine exact MaxLineBytes: len=%d n=%d err=%v", len(line), n, err)
	}

	// 2. ReadLine bounds & error cases.
	overLong := strings.Repeat("B", MaxLineBytes+10) + "\r\n"
	if _, n, err := ReadLine(bufio.NewReader(strings.NewReader(overLong))); !errors.Is(err, ErrLineTooLong) || n != MaxLineBytes {
		t.Fatalf("ReadLine >MaxLineBytes: n=%d err=%v, want n=%d ErrLineTooLong", n, err, MaxLineBytes)
	}
	if _, n, err := ReadLine(bufio.NewReader(strings.NewReader(""))); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("ReadLine EOF: n=%d err=%v", n, err)
	}
	if _, _, err := ReadLine(nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("ReadLine nil: err=%v, want ErrProtocol", err)
	}

	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"unterminated_eof", []byte("EHLO incomplete")},
		{"nul_byte", []byte("EHLO bad\x00host\r\n")},
		{"bare_cr_smuggling", []byte("NOOP\r\r\n")},
		{"embedded_cr", []byte("NOOP\rQUIT\r\n")},
		{"ctrl_char", []byte("NOOP \x01\r\n")},
		{"del_char", []byte("NOOP \x7f\r\n")},
		{"tls_clienthello", []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, '\n'}},
		{"invalid_utf8", []byte{0xff, 0xfe, 0xfd, '\r', '\n'}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ReadLine(bufio.NewReader(bytes.NewReader(tc.raw))); !errors.Is(err, ErrProtocol) {
				t.Fatalf("%s: got %v, want ErrProtocol", tc.name, err)
			}
		})
	}

	// 3. ParseCommand cases.
	for _, tc := range []struct {
		in       string
		wantVerb string
		wantArg  string
	}{
		{"EHLO client.example", "EHLO", "client.example"},
		{"  ehlo\t  client.example  ", "EHLO", "client.example"},
		{"MAIL FROM:<alice@example.com> SIZE=128", "MAIL", "FROM:<alice@example.com> SIZE=128"},
		{"quit", "QUIT", ""},
		{"   \t  ", "", ""},
		{"", "", ""},
	} {
		v, a := ParseCommand(tc.in)
		if v != tc.wantVerb || a != tc.wantArg {
			t.Errorf("ParseCommand(%q) = (%q, %q), want (%q, %q)", tc.in, v, a, tc.wantVerb, tc.wantArg)
		}
	}

	// 4. DecodeAuthPlain cases.
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	if zid, cid, pwd, ok := DecodeAuthPlain(enc("\x00svc-clearing\x00secret123")); !ok || zid != "" || cid != "svc-clearing" || pwd != "secret123" {
		t.Fatalf("DecodeAuthPlain standard: zid=%q cid=%q pwd=%q ok=%v", zid, cid, pwd, ok)
	}
	if zid, cid, pwd, ok := DecodeAuthPlain(enc("admin\x00svc-clearing\x00secret123")); !ok || zid != "admin" || cid != "svc-clearing" || pwd != "secret123" {
		t.Fatalf("DecodeAuthPlain with authzid: zid=%q cid=%q pwd=%q ok=%v", zid, cid, pwd, ok)
	}
	if zid, cid, pwd, ok := DecodeAuthPlain(enc("\x00\x00token-only")); !ok || zid != "" || cid != "" || pwd != "token-only" {
		t.Fatalf("DecodeAuthPlain token-only: zid=%q cid=%q pwd=%q ok=%v", zid, cid, pwd, ok)
	}
	for _, bad := range []string{
		"",
		"=",
		"!!!not-base64!!!",
		enc("no-nuls-here"),
		enc("only\x00one"),
		enc("a\x00b\x00c\x00d"),
		enc("\x00\x00"),
		enc("\x00\xff\xfe\x00pass"),
		strings.Repeat("A", MaxLineBytes+4),
	} {
		if _, _, _, ok := DecodeAuthPlain(bad); ok {
			t.Errorf("DecodeAuthPlain(%q) unexpectedly succeeded", bad)
		}
	}

	// 5. readDataBlackhole exact boundary, dot-stuffing, bare LF, and overflow.
	if db, wb, err := readDataBlackhole(bufio.NewReader(strings.NewReader(".\r\n")), MaxDataBytes); err != nil || db != 0 || wb != 3 {
		t.Fatalf("empty DATA: db=%d wb=%d err=%v", db, wb, err)
	}
	stuffed := "Subject: test\r\n\r\n..dot-line\r\n.\rX\r\n.\r\n"
	if db, wb, err := readDataBlackhole(bufio.NewReader(strings.NewReader(stuffed)), MaxDataBytes); err != nil || db != len(stuffed)-3 || wb != len(stuffed) {
		t.Fatalf("dot-stuffed DATA: db=%d wb=%d err=%v", db, wb, err)
	}
	if db, wb, err := readDataBlackhole(bufio.NewReader(strings.NewReader("hi\n.\n")), MaxDataBytes); err != nil || db != 3 || wb != 5 {
		t.Fatalf("bare LF DATA: db=%d wb=%d err=%v", db, wb, err)
	}
	exactPayload := strings.Repeat("X", MaxDataBytes-2) + "\r\n"
	if db, wb, err := readDataBlackhole(bufio.NewReader(strings.NewReader(exactPayload+".\r\n")), MaxDataBytes); err != nil || db != MaxDataBytes || wb != MaxDataBytes+3 {
		t.Fatalf("exact 32KiB DATA: db=%d wb=%d err=%v", db, wb, err)
	}
	overPayload := strings.Repeat("Y", MaxDataBytes+100) + "\r\n.\r\n"
	if _, wb, err := readDataBlackhole(bufio.NewReader(strings.NewReader(overPayload)), MaxDataBytes); !errors.Is(err, ErrDataTooLarge) || wb > MaxDataBytes+2 {
		t.Fatalf("oversized DATA: wb=%d err=%v, want ErrDataTooLarge with wb<=%d", wb, err, MaxDataBytes+2)
	}
	if _, _, err := readDataBlackhole(bufio.NewReader(strings.NewReader("unterminated body")), MaxDataBytes); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unterminated DATA: got %v, want ErrProtocol", err)
	}
	if _, _, err := readDataBlackhole(nil, MaxDataBytes); !errors.Is(err, ErrProtocol) {
		t.Fatalf("nil DATA reader: got %v, want ErrProtocol", err)
	}
}

func TestConfigDefaultsNormalizationAndServeNil(t *testing.T) {
	dc := DefaultConfig()
	if dc.MaxConns != DefaultMaxConns || dc.MaxCommands != DefaultMaxCommands ||
		dc.IdleTimeout != DefaultIdleTimeout || dc.ConnMaxDuration != DefaultConnMaxDuration ||
		dc.TokenChannel != DefaultTokenChannel || DefaultTokenChannel != 22 {
		t.Fatalf("unexpected DefaultConfig: %+v", dc)
	}

	sLow := New(Config{MaxConns: -5, MaxCommands: -3, DelayMin: -1 * time.Second, DelayMax: -2 * time.Second})
	if sLow.cfg.MaxConns != 1 || sLow.cfg.MaxCommands != 1 || sLow.cfg.DelayMin != 0 || sLow.cfg.DelayMax != 0 || sLow.mailHost != DefaultMailHost {
		t.Fatalf("low clamp failed: cfg=%+v mailHost=%q", sLow.cfg, sLow.mailHost)
	}

	sHigh := New(Config{MaxConns: 9999, MaxCommands: 9999, MailHost: "mx01.custom.test\r\n220 evil"})
	if sHigh.cfg.MaxConns != MaxConnsUpperBound || sHigh.cfg.MaxCommands != MaxCommandsUpperBound || sHigh.mailHost != "mx01.custom.test" {
		t.Fatalf("high clamp / host sanitize failed: cfg=%+v mailHost=%q", sHigh.cfg, sHigh.mailHost)
	}

	w := compileCustomWorld(t)
	sWorld := New(Config{World: w})
	if sWorld.mailHost != "mail.zenith-pay.internal" {
		t.Fatalf("world MailHost = %q, want mail.zenith-pay.internal", sWorld.mailHost)
	}

	if err := sWorld.Serve(context.Background(), nil); err == nil {
		t.Fatal("Serve(nil listener) expected error, got nil")
	}
}

func TestSMTPFullSessionAndNetSMTPInterop(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("smtp-interop-secret-0123456789ab"))
	const campID = "aabbccddeeff"

	envTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, campID, 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var (
		mu       sync.Mutex
		probes   []Probe
		mintReqs []MintRequest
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
		return w.TokenPrefix() + "_smtp_callback_token_0123456789", scene.FormatTokenID(req.CampaignID, 10001), true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)

	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatalf("smtp.Dial: %v", err)
	}
	if err := c.Hello("scanner.attacker.local"); err != nil {
		t.Fatalf("EHLO: %v", err)
	}
	if ok, param := c.Extension("AUTH"); !ok || !strings.Contains(param, "PLAIN") || !strings.Contains(param, "LOGIN") {
		t.Fatalf("EHLO AUTH ext missing: ok=%v param=%q", ok, param)
	}
	if ok, param := c.Extension("SIZE"); !ok || param != "32768" {
		t.Fatalf("EHLO SIZE ext = ok=%v param=%q", ok, param)
	}
	for _, ext := range []string{"8BITMIME", "VRFY", "HELP"} {
		if ok, _ := c.Extension(ext); !ok {
			t.Fatalf("EHLO missing %s extension", ext)
		}
	}

	if err := c.Auth(smtp.PlainAuth("", "svc-clearing", envTok, "127.0.0.1")); err != nil {
		t.Fatalf("AUTH PLAIN: %v", err)
	}
	if err := c.Verify("postmaster"); err != nil {
		t.Fatalf("VRFY postmaster: %v", err)
	}
	if err := c.Mail("svc-clearing@zenith-pay.internal"); err != nil {
		t.Fatalf("MAIL FROM: %v", err)
	}
	if err := c.Rcpt("sec-reviewer@zenith-pay.internal"); err != nil {
		t.Fatalf("RCPT TO: %v", err)
	}
	wc, err := c.Data()
	if err != nil {
		t.Fatalf("DATA open: %v", err)
	}
	if _, err := io.WriteString(wc, "From: svc-clearing@zenith-pay.internal\r\nSubject: Audit\r\n\r\n.dot-stuffed line\r\nbody ok\r\n"); err != nil {
		t.Fatalf("DATA write: %v", err)
	}
	if err := wc.Close(); err != nil {
		t.Fatalf("DATA close: %v", err)
	}
	if err := c.Noop(); err != nil {
		t.Fatalf("NOOP: %v", err)
	}
	if err := c.Reset(); err != nil {
		t.Fatalf("RSET: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("QUIT: %v", err)
	}

	// Verify OnProbe ran cleanly (wait briefly only because net/smtp.Quit closes
	// right after receiving 221 without waiting for server EOF).
	deadline := time.Now().Add(1 * time.Second)
	for {
		mu.Lock()
		got := len(probes)
		mu.Unlock()
		if got >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 1 {
		t.Fatalf("expected 1 probe, got %d", len(probes))
	}
	p := probes[0]
	if p.IP != "127.0.0.1" || p.HeloHost != "scanner.attacker.local" {
		t.Fatalf("unexpected IP/HeloHost: %+v", p)
	}
	if !p.AuthAttempted || p.AuthMechanism != "PLAIN" || p.AuthUser != "svc-clearing" {
		t.Fatalf("unexpected auth telemetry: %+v", p)
	}
	if !p.TokenValid || p.TokenFormat != scene.TokenFormatBearer || p.TokenEpochLag != 1 || p.TokenClaims.CampaignID != campID || p.ForgedToken {
		t.Fatalf("unexpected token telemetry: %+v", p)
	}
	if p.MailFrom != "svc-clearing@zenith-pay.internal" || len(p.RcptTo) != 1 || p.RcptTo[0] != "sec-reviewer@zenith-pay.internal" {
		t.Fatalf("unexpected envelope telemetry: %+v", p)
	}
	if len(p.VrfyQueries) != 1 || p.VrfyQueries[0] != "postmaster" {
		t.Fatalf("unexpected VrfyQueries: %+v", p.VrfyQueries)
	}
	if !p.DataReceived || p.DataBytes == 0 || len(p.MessageID) != 12 {
		t.Fatalf("unexpected DATA telemetry: received=%v bytes=%d msgID=%q", p.DataReceived, p.DataBytes, p.MessageID)
	}
	if len(p.IssuedTokens) != 1 || p.IssuedTokens[0].Channel != DefaultTokenChannel || p.IssuedTokens[0].Slot != "vrfy:postmaster" || p.IssuedTokens[0].Depth != 2 {
		t.Fatalf("unexpected IssuedTokens: %+v", p.IssuedTokens)
	}
	if len(mintReqs) != 1 || mintReqs[0].Channel != DefaultTokenChannel || mintReqs[0].CampaignID != campID {
		t.Fatalf("unexpected MintRequest: %+v", mintReqs)
	}
	if p.BytesRead <= 0 || p.BytesWritten <= 0 || p.CommandCount < 8 {
		t.Fatalf("unexpected counters: read=%d written=%d cmds=%d", p.BytesRead, p.BytesWritten, p.CommandCount)
	}
}

func TestSMTPAuthFlowsTokenPriorityAndForgedDetection(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("smtp-auth-secret-0123456789abcde"))
	const campID = "112233445566"

	validTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 3, campID, 12)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var (
		mu     sync.Mutex
		probes []Probe
	)

	// Test static SigningKey fallback verification (VerifyToken == nil).
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	runAndWaitEOF := func(fn func(conn net.Conn, tp *textproto.Reader)) Probe {
		mu.Lock()
		before := len(probes)
		mu.Unlock()

		conn, tp, _, _ := dialSMTP(t, addr)
		fn(conn, tp)
		sendCmd(t, conn, tp, 221, "QUIT")
		// Reading to EOF guarantees server's deferred OnProbe already ran (LIFO defer order).
		_, _ = io.ReadAll(tp.R)
		_ = conn.Close()

		mu.Lock()
		defer mu.Unlock()
		if len(probes) != before+1 {
			t.Fatalf("OnProbe did not complete before EOF: before=%d after=%d", before, len(probes))
		}
		return probes[len(probes)-1]
	}

	// 1. Two-step AUTH PLAIN with valid token in USERNAME (password dummy -> username fallback).
	p1 := runAndWaitEOF(func(conn net.Conn, tp *textproto.Reader) {
		sendCmd(t, conn, tp, 250, "EHLO client1.local")
		sendCmd(t, conn, tp, 334, "AUTH PLAIN")
		sendCmd(t, conn, tp, 235, b64("\x00"+validTok+"\x00dummy-pass"))
	})
	if !p1.AuthAttempted || p1.AuthMechanism != "PLAIN" || !p1.TokenValid || p1.TokenClaims.CampaignID != campID || p1.ForgedToken {
		t.Fatalf("two-step AUTH PLAIN username token failed: %+v", p1)
	}

	// 2. Two-step AUTH PLAIN canceled with "*" returns 501, then AUTH LOGIN succeeds with valid token in password.
	p2 := runAndWaitEOF(func(conn net.Conn, tp *textproto.Reader) {
		sendCmd(t, conn, tp, 250, "EHLO client2.local")
		sendCmd(t, conn, tp, 334, "AUTH PLAIN")
		sendCmd(t, conn, tp, 501, "*")
		_, uPrompt := sendCmd(t, conn, tp, 334, "AUTH LOGIN")
		if uPrompt != "VXNlcm5hbWU6" {
			t.Fatalf("AUTH LOGIN username prompt = %q, want VXNlcm5hbWU6", uPrompt)
		}
		_, pPrompt := sendCmd(t, conn, tp, 334, b64("sec-reviewer"))
		if pPrompt != "UGFzc3dvcmQ6" {
			t.Fatalf("AUTH LOGIN password prompt = %q, want UGFzc3dvcmQ6", pPrompt)
		}
		sendCmd(t, conn, tp, 235, b64(validTok))
	})
	if !p2.AuthAttempted || p2.AuthMechanism != "LOGIN" || p2.AuthUser != "sec-reviewer" || !p2.TokenValid || p2.TokenClaims.Depth != 3 || p2.ForgedToken {
		t.Fatalf("AUTH LOGIN failed: %+v", p2)
	}

	// 3. AUTH LOGIN cancel with "*" at username and password prompts -> 501, unsupported mech -> 504.
	p3 := runAndWaitEOF(func(conn net.Conn, tp *textproto.Reader) {
		sendCmd(t, conn, tp, 504, "AUTH CRAM-MD5")
		sendCmd(t, conn, tp, 501, "AUTH")
		sendCmd(t, conn, tp, 501, "AUTH PLAIN *")
		sendCmd(t, conn, tp, 334, "AUTH LOGIN")
		sendCmd(t, conn, tp, 501, "*")
		sendCmd(t, conn, tp, 334, "AUTH LOGIN "+b64("svc-clearing"))
		sendCmd(t, conn, tp, 501, "*")
	})
	if p3.AuthAttempted || p3.TokenValid || p3.ForgedToken {
		t.Fatalf("canceled auth should not set AuthAttempted/TokenValid/ForgedToken: %+v", p3)
	}

	// 4. Forged HoneyToken in AUTH PLAIN -> still returns 235 to lure deeper, sets ForgedToken=true.
	p4 := runAndWaitEOF(func(conn net.Conn, tp *textproto.Reader) {
		sendCmd(t, conn, tp, 235, "AUTH PLAIN "+b64("\x00svc-clearing\x00znk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	})
	if !p4.AuthAttempted || p4.TokenValid || !p4.ForgedToken {
		t.Fatalf("forged token detection failed: %+v", p4)
	}

	// 5. Ordinary non-token password -> returns 235, AuthAttempted=true, TokenValid=false, ForgedToken=false.
	p5 := runAndWaitEOF(func(conn net.Conn, tp *textproto.Reader) {
		sendCmd(t, conn, tp, 235, "AUTH PLAIN "+b64("\x00admin\x00hunter2"))
	})
	if !p5.AuthAttempted || p5.AuthUser != "admin" || p5.TokenValid || p5.ForgedToken {
		t.Fatalf("normal creds unexpectedly flagged: %+v", p5)
	}
}

func TestSMTPVrfyExpnIdempotentMintingAndFallbacks(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("smtp-vrfy-secret-0123456789abcde"))

	// A. Callback path with DefaultTokenChannel = 22: verify slot idempotency across VRFY & EXPN.
	t.Run("callback_channel_22_idempotent", func(t *testing.T) {
		var (
			mintCalls atomic.Int32
			mu        sync.Mutex
			probes    []Probe
		)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.MintToken = func(req MintRequest) (string, string, bool) {
			n := mintCalls.Add(1)
			if req.Channel != DefaultTokenChannel {
				t.Errorf("MintRequest.Channel = %d, want %d", req.Channel, DefaultTokenChannel)
			}
			return fmt.Sprintf("%s_cb_slot_%02d_0123456789abcdef0123", w.TokenPrefix(), n), fmt.Sprintf("ht-00112233-%04d", 10000+n), true
		}
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probes = append(probes, p)
			mu.Unlock()
		}

		addr, _, _ := startTestServer(t, cfg)
		conn, tp, _, _ := dialSMTP(t, addr)
		defer conn.Close()

		_, r1 := sendCmd(t, conn, tp, 250, "VRFY postmaster")
		_, r2 := sendCmd(t, conn, tp, 250, "VRFY POSTMASTER")
		tok1 := extractRelayKey(t, r1)
		tok2 := extractRelayKey(t, r2)
		if tok1 != tok2 {
			t.Fatalf("VRFY not idempotent for same slot: %q vs %q", tok1, tok2)
		}
		if !strings.Contains(r1, "<postmaster@zenith-pay.internal>") {
			t.Fatalf("VRFY reply missing branded email: %q", r1)
		}

		_, e1 := sendCmd(t, conn, tp, 250, "EXPN ops-team")
		_, e2 := sendCmd(t, conn, tp, 250, "EXPN ops-team")
		etok1 := extractRelayKey(t, e1)
		etok2 := extractRelayKey(t, e2)
		if etok1 != etok2 {
			t.Fatalf("EXPN not idempotent for same slot: %q vs %q", etok1, etok2)
		}
		if etok1 == tok1 {
			t.Fatalf("VRFY and EXPN slots should mint distinct tokens: %q", etok1)
		}
		if !strings.Contains(e1, "svc-clearing@zenith-pay.internal") || !strings.Contains(e1, "sec-reviewer@zenith-pay.internal") {
			t.Fatalf("EXPN reply missing branded accounts: %q", e1)
		}

		// Empty VRFY / EXPN rejected with 501.
		sendCmd(t, conn, tp, 501, "VRFY")
		sendCmd(t, conn, tp, 501, "EXPN")

		sendCmd(t, conn, tp, 221, "QUIT")
		_, _ = io.ReadAll(tp.R)

		if mintCalls.Load() != 2 {
			t.Fatalf("MintToken calls = %d, want 2 (idempotent per slot)", mintCalls.Load())
		}
		mu.Lock()
		defer mu.Unlock()
		if len(probes) != 1 || len(probes[0].IssuedTokens) != 2 {
			t.Fatalf("unexpected IssuedTokens: %+v", probes)
		}
		if probes[0].IssuedTokens[0].Channel != 22 || probes[0].IssuedTokens[1].Channel != 22 {
			t.Fatalf("expected Channel=22 on both IssuedTokens: %+v", probes[0].IssuedTokens)
		}
	})

	// B. Static SigningKey fallback path using known scene.ChannelEnv.
	t.Run("static_signing_key_channel_env", func(t *testing.T) {
		var (
			mu     sync.Mutex
			probes []Probe
		)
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
		conn, tp, _, _ := dialSMTP(t, addr)
		defer conn.Close()

		_, reply := sendCmd(t, conn, tp, 250, "VRFY svc-clearing")
		tok := extractRelayKey(t, reply)
		cl, ok := scene.VerifyToken(w.TokenPrefix(), signingKey, tok)
		if !ok || cl.Channel != scene.ChannelEnv {
			t.Fatalf("static fallback token %q failed VerifyToken: ok=%v cl=%+v", tok, ok, cl)
		}

		sendCmd(t, conn, tp, 221, "QUIT")
		_, _ = io.ReadAll(tp.R)

		mu.Lock()
		defer mu.Unlock()
		if len(probes) != 1 || len(probes[0].IssuedTokens) != 1 || probes[0].IssuedTokens[0].Channel != scene.ChannelEnv {
			t.Fatalf("unexpected static fallback probe: %+v", probes)
		}
	})

	// C. Standalone SigningKey fallback with DefaultTokenChannel=22 degrades gracefully.
	t.Run("static_signing_key_channel_22_standalone", func(t *testing.T) {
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

		addr, _, _ := startTestServer(t, cfg)
		conn, tp, _, _ := dialSMTP(t, addr)
		defer conn.Close()

		_, reply := sendCmd(t, conn, tp, 250, "VRFY ops")
		tok := extractRelayKey(t, reply)
		if !strings.HasPrefix(tok, w.TokenPrefix()+"_") {
			t.Fatalf("standalone token %q missing prefix %q", tok, w.TokenPrefix()+"_")
		}

		sendCmd(t, conn, tp, 221, "QUIT")
		_, _ = io.ReadAll(tp.R)

		mu.Lock()
		defer mu.Unlock()
		if len(probes) != 1 || len(probes[0].IssuedTokens) != 1 || probes[0].IssuedTokens[0].Channel != DefaultTokenChannel ||
			!strings.HasPrefix(probes[0].IssuedTokens[0].TokenID, "ht-") {
			t.Fatalf("unexpected standalone fallback probe: %+v", probes)
		}
	})
}

func TestSMTPStateMachineDataBlackholeAndCommands(t *testing.T) {
	w := compileCustomWorld(t)

	var (
		mu     sync.Mutex
		probes []Probe
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)

	// 1. State machine enforcement (503 on missing predecessor), STARTTLS 454, HELP 214, unknown 502, exact 32 KiB DATA.
	conn, tp, _, banner := dialSMTP(t, addr)
	if !strings.Contains(banner, "mail.zenith-pay.internal ESMTP") {
		t.Fatalf("unexpected banner: %q", banner)
	}

	sendCmd(t, conn, tp, 503, "RCPT TO:<a@zenith-pay.internal>")
	sendCmd(t, conn, tp, 503, "DATA")
	sendCmd(t, conn, tp, 454, "STARTTLS")
	sendCmd(t, conn, tp, 250, "HELO relay.test")
	sendCmd(t, conn, tp, 214, "HELP")
	sendCmd(t, conn, tp, 502, "EXPLOIT_CMD foo")
	sendCmd(t, conn, tp, 500, "")
	sendCmd(t, conn, tp, 501, "MAIL bad-syntax")
	sendCmd(t, conn, tp, 552, "MAIL FROM:<a@test> SIZE=999999")
	sendCmd(t, conn, tp, 250, "MAIL FROM:<>")
	sendCmd(t, conn, tp, 503, "MAIL FROM:<nested@test>")
	sendCmd(t, conn, tp, 501, "RCPT TO:<>")
	sendCmd(t, conn, tp, 503, "DATA")
	sendCmd(t, conn, tp, 250, "RSET")
	sendCmd(t, conn, tp, 503, "RCPT TO:<after-rset@test>")

	// Exact 32 KiB DATA blackhole acceptance.
	sendCmd(t, conn, tp, 250, "MAIL FROM:<sender@test.local> SIZE=32768")
	sendCmd(t, conn, tp, 250, "RCPT TO:<ops@zenith-pay.internal>")
	sendCmd(t, conn, tp, 501, "DATA unexpected-arg")
	sendCmd(t, conn, tp, 354, "DATA")

	exactBody := strings.Repeat("M", MaxDataBytes-2) + "\r\n.\r\n"
	if _, err := io.WriteString(conn, exactBody); err != nil {
		t.Fatalf("write exact 32KiB DATA: %v", err)
	}
	_, queuedMsg, err := tp.ReadResponse(250)
	if err != nil || !strings.Contains(queuedMsg, "Ok: queued as ") {
		t.Fatalf("exact 32KiB DATA response: msg=%q err=%v", queuedMsg, err)
	}
	sendCmd(t, conn, tp, 221, "QUIT")
	_, _ = io.ReadAll(tp.R)
	_ = conn.Close()

	mu.Lock()
	if len(probes) != 1 || !probes[0].DataReceived || probes[0].DataBytes != MaxDataBytes || len(probes[0].MessageID) != 12 {
		mu.Unlock()
		t.Fatalf("exact 32KiB DATA probe mismatch: %+v", probes)
	}
	mu.Unlock()

	// 2. Oversized DATA (> 32 KiB) returns 552 5.3.4 and closes cleanly without OOM.
	conn2, tp2, _, _ := dialSMTP(t, addr)
	sendCmd(t, conn2, tp2, 250, "EHLO flood.local")
	sendCmd(t, conn2, tp2, 250, "MAIL FROM:<flood@local>")
	sendCmd(t, conn2, tp2, 250, "RCPT TO:<ops@zenith-pay.internal>")
	sendCmd(t, conn2, tp2, 354, "DATA")

	bigChunk := bytes.Repeat([]byte("A"), MaxDataBytes+4096)
	_, _ = conn2.Write(bigChunk)
	_, errMsg, err := tp2.ReadResponse(552)
	if err != nil || !strings.Contains(errMsg, "5.3.4") {
		t.Fatalf("oversized DATA expected 552 5.3.4, got msg=%q err=%v", errMsg, err)
	}
	_, _ = io.ReadAll(tp2.R)
	_ = conn2.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 2 || probes[1].DataReceived || probes[1].DataBytes != 0 || probes[1].MessageID != "" {
		t.Fatalf("oversized DATA probe unexpected: %+v", probes[1])
	}
}

func TestOpSecZeroLeakCustomProfileAndNilWorld(t *testing.T) {
	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros", "honeypot", "decoy"}
	assertClean := func(t *testing.T, label, payload string) {
		t.Helper()
		low := strings.ToLower(payload)
		for _, bad := range forbidden {
			if strings.Contains(low, bad) {
				t.Errorf("%s leaked forbidden OpSec token %q in: %q", label, bad, payload)
			}
		}
	}

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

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
				cfg.SigningKey = scene.DeriveSigningKey(tc.world.Seed(), []byte("opsec-smtp-key-0123456789abcdef"))
				cfg.TokenChannel = scene.ChannelEnv
			}
			addr, _, _ := startTestServer(t, cfg)

			conn, tp, _, banner := dialSMTP(t, addr)
			defer conn.Close()
			assertClean(t, "banner", banner)

			for _, step := range []struct {
				code int
				cmd  string
			}{
				{250, "EHLO probe.test"},
				{250, "HELO probe.test"},
				{235, "AUTH PLAIN " + b64("\x00svc-clearing\x00pass123")},
				{250, "VRFY postmaster"},
				{250, "VRFY svc-clearing"},
				{250, "EXPN ops-list"},
				{454, "STARTTLS"},
				{214, "HELP"},
				{250, "NOOP"},
				{250, "MAIL FROM:<a@probe.test>"},
				{250, "RCPT TO:<ops@probe.test>"},
				{250, "RSET"},
				{502, "BOGUSCMD"},
			} {
				_, msg := sendCmd(t, conn, tp, step.code, step.cmd)
				assertClean(t, step.cmd, msg)
			}

			// DATA + queued response.
			sendCmd(t, conn, tp, 250, "MAIL FROM:<a@probe.test>")
			sendCmd(t, conn, tp, 250, "RCPT TO:<ops@probe.test>")
			_, d354 := sendCmd(t, conn, tp, 354, "DATA")
			assertClean(t, "DATA 354", d354)
			if _, err := io.WriteString(conn, "Subject: check\r\n\r\nhello\r\n.\r\n"); err != nil {
				t.Fatal(err)
			}
			_, d250, err := tp.ReadResponse(250)
			if err != nil {
				t.Fatal(err)
			}
			assertClean(t, "DATA 250", d250)

			_, qMsg := sendCmd(t, conn, tp, 221, "QUIT")
			assertClean(t, "QUIT", qMsg)
		})
	}
}

func TestConcurrencySemaphoreMaxCommandsCapsAndTarpitCancel(t *testing.T) {
	w := compileCustomWorld(t)

	// 1. MaxConns=2 semaphore + MaxCommands=3 cap.
	t.Run("max_conns_and_max_commands", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		cfg.MaxConns = 2
		cfg.MaxCommands = 3
		cfg.IdleTimeout = 3 * time.Second

		addr, _, _ := startTestServer(t, cfg)
		c1, _, _, _ := dialSMTP(t, addr)
		defer c1.Close()
		c2, _, _, _ := dialSMTP(t, addr)
		defer c2.Close()

		// 3rd connection must not receive banner while 2/2 slots are occupied.
		c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c3.Close()
		_ = c3.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		var buf [64]byte
		if n, rerr := c3.Read(buf[:]); rerr == nil || n > 0 {
			t.Fatalf("3rd conn received %d bytes while MaxConns=2 full (err=%v)", n, rerr)
		} else if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
			t.Fatalf("expected timeout on 3rd conn, got %v", rerr)
		}

		// Freeing c1 allows c3 to receive banner and run exactly MaxCommands=3.
		_ = c1.Close()
		_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
		tp3 := textproto.NewReader(bufio.NewReader(c3))
		if _, _, err := tp3.ReadResponse(220); err != nil {
			t.Fatalf("c3 banner after slot freed: %v", err)
		}
		sendCmd(t, c3, tp3, 250, "NOOP")
		sendCmd(t, c3, tp3, 250, "NOOP")
		sendCmd(t, c3, tp3, 250, "NOOP")
		extra, err := io.ReadAll(tp3.R)
		if err != nil || len(extra) != 0 {
			t.Fatalf("expected EOF after MaxCommands=3, got len=%d err=%v", len(extra), err)
		}
	})

	// 2. Telemetry slice caps (Commands=32, RcptTo=16, VrfyQueries=16, IssuedTokens=16) + malformed lines.
	t.Run("telemetry_caps_and_malformed_lines", func(t *testing.T) {
		var (
			mu     sync.Mutex
			probes []Probe
		)
		cfg := DefaultConfig()
		cfg.World = w
		cfg.MaxCommands = 128
		cfg.SigningKey = scene.DeriveSigningKey(w.Seed(), []byte("caps-secret-0123456789abcdefghij"))
		cfg.TokenChannel = scene.ChannelEnv
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			probes = append(probes, p)
			mu.Unlock()
		}

		addr, _, _ := startTestServer(t, cfg)
		conn, tp, _, _ := dialSMTP(t, addr)
		sendCmd(t, conn, tp, 250, "EHLO cap.local")
		sendCmd(t, conn, tp, 250, "MAIL FROM:<cap@local>")
		for i := 0; i < 20; i++ {
			sendCmd(t, conn, tp, 250, fmt.Sprintf("RCPT TO:<rcpt%02d@zenith-pay.internal>", i))
		}
		for i := 0; i < 20; i++ {
			sendCmd(t, conn, tp, 250, fmt.Sprintf("VRFY user%02d", i))
		}
		sendCmd(t, conn, tp, 221, "QUIT")
		_, _ = io.ReadAll(tp.R)
		_ = conn.Close()

		// Oversized command line -> 500 + clean close + OnProbe emitted.
		conn2, tp2, _, _ := dialSMTP(t, addr)
		_, _ = io.WriteString(conn2, strings.Repeat("Z", MaxLineBytes+16)+"\r\n")
		_, msg, err := tp2.ReadResponse(500)
		if err != nil || !strings.Contains(msg, "line too long") {
			t.Fatalf("oversized line reply: msg=%q err=%v", msg, err)
		}
		_, _ = io.ReadAll(tp2.R)
		_ = conn2.Close()

		// Binary TLS ClientHello -> 500 + clean close + OnProbe emitted.
		conn3, tp3, _, _ := dialSMTP(t, addr)
		_, _ = conn3.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, '\n'})
		_, _, err = tp3.ReadResponse(500)
		if err != nil {
			t.Fatalf("binary garbage expected 500, got %v", err)
		}
		_, _ = io.ReadAll(tp3.R)
		_ = conn3.Close()

		mu.Lock()
		defer mu.Unlock()
		if len(probes) != 3 {
			t.Fatalf("expected 3 probes, got %d", len(probes))
		}
		p := probes[0]
		if p.CommandCount != 43 || len(p.Commands) != maxRecordedCommands {
			t.Fatalf("Commands cap mismatch: count=%d len=%d", p.CommandCount, len(p.Commands))
		}
		if len(p.RcptTo) != maxRecordedRcptTo || len(p.VrfyQueries) != maxRecordedVrfyQueries || len(p.IssuedTokens) != maxRecordedIssuedTokens {
			t.Fatalf("slice caps mismatch: rcpt=%d vrfy=%d issued=%d", len(p.RcptTo), len(p.VrfyQueries), len(p.IssuedTokens))
		}
	})

	// 3. Progressive tarpit completes and records StallMS > 0, and context cancel aborts immediately.
	t.Run("tarpit_stall_and_ctx_cancel", func(t *testing.T) {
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
		sc, stp, _, _ := dialSMTP(t, stAddr)
		sendCmd(t, sc, stp, 250, "EHLO stall.test")
		sendCmd(t, sc, stp, 250, "VRFY ops")
		sendCmd(t, sc, stp, 221, "QUIT")
		_, _ = io.ReadAll(stp.R)
		_ = sc.Close()

		stMu.Lock()
		if stProbe == nil || stProbe.StallMS < 20 {
			stMu.Unlock()
			t.Fatalf("expected StallMS >= 20ms, got %+v", stProbe)
		}
		stMu.Unlock()

		// Context cancellation during a 5s tarpit sleep exits promptly and still emits Probe.
		var (
			cancelMu    sync.Mutex
			cancelProbe *Probe
		)
		tarpitCfg := DefaultConfig()
		tarpitCfg.World = w
		tarpitCfg.DelayMin = 5 * time.Second
		tarpitCfg.DelayMax = 6 * time.Second
		tarpitCfg.IdleTimeout = 2 * time.Second
		tarpitCfg.OnProbe = func(p Probe) {
			cancelMu.Lock()
			cp := p
			cancelProbe = &cp
			cancelMu.Unlock()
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

		tc, _, _, _ := dialSMTP(t, ln.Addr().String())
		defer tc.Close()
		if _, err := io.WriteString(tc, "NOOP\r\n"); err != nil {
			cancel()
			t.Fatal(err)
		}

		time.Sleep(60 * time.Millisecond)
		cancelAt := time.Now()
		cancel()

		select {
		case err := <-serveErr:
			if err != nil {
				t.Fatalf("Serve error on cancel: %v", err)
			}
		case <-time.After(1 * time.Second):
			t.Fatal("Serve blocked on tarpit sleep instead of cancelling promptly")
		}
		if elapsed := time.Since(cancelAt); elapsed > 750*time.Millisecond {
			t.Fatalf("Serve took %v to cancel during tarpit sleep", elapsed)
		}

		cancelMu.Lock()
		defer cancelMu.Unlock()
		if cancelProbe == nil || cancelProbe.CommandCount != 1 || len(cancelProbe.Commands) != 1 || cancelProbe.Commands[0] != "NOOP" {
			t.Fatalf("expected NOOP probe recorded despite tarpit cancel, got %+v", cancelProbe)
		}
	})
}

func TestSMTPEdgeBranchesAndHelpers(t *testing.T) {
	// 1. decodeBase64Loose: padded, unpadded, raw fallback, empty/"=".
	if got := decodeBase64Loose(base64.StdEncoding.EncodeToString([]byte("alice"))); got != "alice" {
		t.Fatalf("decodeBase64Loose padded = %q", got)
	}
	if got := decodeBase64Loose(base64.RawStdEncoding.EncodeToString([]byte("alice"))); got != "alice" {
		t.Fatalf("decodeBase64Loose unpadded = %q", got)
	}
	if got := decodeBase64Loose("raw!not!base64"); got != "raw!not!base64" {
		t.Fatalf("decodeBase64Loose raw fallback = %q", got)
	}
	if got := decodeBase64Loose("="); got != "" {
		t.Fatalf("decodeBase64Loose '=' = %q", got)
	}

	// 2. looksLikeTokenCandidate & hasGenericNativeTokenShape across token envelopes.
	for _, cand := range []string{
		"znk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"abc_0123456789abcdef0123456789abcdef",
		"Bearer abc_0123456789abcdef0123456789abcdef",
		"ak_znk_0123456789abcdef0123456789abcdef",
		"ak_abc_0123456789abcdef0123456789abcdef",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.bad",
	} {
		if !looksLikeTokenCandidate("", cand) {
			t.Errorf("looksLikeTokenCandidate('', %q) = false, want true", cand)
		}
	}
	for _, benign := range []string{
		"",
		"hunter2",
		"a_0123456789abcdef0123456789abcdef", // prefix too short (<2)
		"ab_short",
		"AB_0123456789abcdef0123456789abcdef", // uppercase prefix
		"ab_0123456789abcdef0123456789abcde!", // invalid b64url char
	} {
		if looksLikeTokenCandidate("", benign) {
			t.Errorf("looksLikeTokenCandidate('', %q) = true, want false", benign)
		}
	}

	// 3. isValidCampaignHex & parseEnvelopePath bare/invalid cases.
	if !isValidCampaignHex("0123456789ab") || isValidCampaignHex("short") || isValidCampaignHex("0123456789AG") {
		t.Fatal("isValidCampaignHex unexpected result")
	}
	if ep, err := parseEnvelopePath("FROM:alice@test.local SIZE=100", "FROM", true); err != nil || ep.addr != "alice@test.local" || !ep.hasSize || ep.size != 100 {
		t.Fatalf("bare MAIL FROM: ep=%+v err=%v", ep, err)
	}
	if ep, err := parseEnvelopePath("TO:bob@test.local", "TO", false); err != nil || ep.addr != "bob@test.local" {
		t.Fatalf("bare RCPT TO: ep=%+v err=%v", ep, err)
	}
	for _, bad := range []string{"FROM:", "FROM:<unclosed", "FROM:<a@b> SIZE=nope", "FROM:<a@b> SIZE=-5"} {
		if _, err := parseEnvelopePath(bad, "FROM", true); err == nil {
			t.Errorf("parseEnvelopePath(%q) expected error", bad)
		}
	}

	// 4. Single-account world EXPN expansion, empty HELO/EHLO 501, VRFY display-name <addr>,
	//    malformed AUTH PLAIN token fallback, and fixed DelayMin==DelayMax tarpit.
	singleAccJSON := strings.Replace(customProfileJSON, `,
    {
      "username": "sec-reviewer",
      "role": "auditor",
      "scope": "read:backups"
    }`, "", 1)
	w1, err := scene.Compile([]byte(singleAccJSON))
	if err != nil {
		t.Fatalf("compile single-account world: %v", err)
	}
	signingKey := scene.DeriveSigningKey(w1.Seed(), []byte("edge-branch-secret-0123456789abc"))
	validTok, _, err := scene.EncodeToken(w1.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "fedcba987654", 42)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu    sync.Mutex
		probe Probe
	)
	cfg := DefaultConfig()
	cfg.World = w1
	cfg.SigningKey = signingKey
	cfg.TokenChannel = 250 // unknown channel exercises standalone graceful fallback in mintStaticFallback
	cfg.DelayMin = 5 * time.Millisecond
	cfg.DelayMax = 5 * time.Millisecond
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probe = p
		mu.Unlock()
	}

	addr, _, _ := startTestServer(t, cfg)
	conn, tp, _, _ := dialSMTP(t, addr)
	defer conn.Close()

	sendCmd(t, conn, tp, 501, "HELO")
	sendCmd(t, conn, tp, 501, "EHLO")
	sendCmd(t, conn, tp, 250, "EHLO edge.local extra-token")
	// Malformed AUTH PLAIN containing a raw HoneyToken (non-NUL fallback).
	sendCmd(t, conn, tp, 235, "AUTH PLAIN "+validTok)
	// VRFY with display name + angle-bracketed mailbox.
	_, vMsg := sendCmd(t, conn, tp, 250, `VRFY "Clearing Bot" <svc-clearing@zenith-pay.internal>`)
	if !strings.Contains(vMsg, "<svc-clearing@zenith-pay.internal>") || !strings.Contains(vMsg, "[relay-key="+w1.TokenPrefix()+"_") {
		t.Fatalf("VRFY angle-bracket reply unexpected: %q", vMsg)
	}
	// EXPN on single-account world must expand to svc-clearing + postmaster.
	_, eMsg := sendCmd(t, conn, tp, 250, "EXPN all-ops")
	if !strings.Contains(eMsg, "svc-clearing@zenith-pay.internal") || !strings.Contains(eMsg, "postmaster@zenith-pay.internal") {
		t.Fatalf("single-account EXPN missing postmaster fallback: %q", eMsg)
	}
	sendCmd(t, conn, tp, 221, "QUIT")
	_, _ = io.ReadAll(tp.R)

	mu.Lock()
	defer mu.Unlock()
	if !probe.TokenValid || probe.TokenClaims.CampaignID != "fedcba987654" {
		t.Fatalf("raw AUTH PLAIN fallback token not verified: %+v", probe)
	}
	if len(probe.IssuedTokens) != 2 || probe.IssuedTokens[0].Channel != 250 {
		t.Fatalf("expected 2 standalone fallback issued tokens: %+v", probe.IssuedTokens)
	}
	if probe.StallMS < 10 {
		t.Fatalf("expected StallMS >= 10ms with fixed 5ms delay, got %d", probe.StallMS)
	}
}

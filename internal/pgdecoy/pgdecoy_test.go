package pgdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customProfileJSON = `{
  "version": "northwind-v2",
  "product": "Northwind Data Platform",
  "org": "Northwind Logistics Group",
  "domain": "northwind-ops.internal",
  "server_header": "envoy/1.30.0",
  "token_prefix": "nwk",
  "cookie_name": "nw_sid",
  "seed": 424242,
  "deep_loop_depth": 4,
  "regions": ["eu-west-1", "us-west-2"],
  "tiers": ["edge-proxy", "ledger-core", "vault-quorum"],
  "services": [
    {
      "slug": "ledger-api",
      "name": "Settlement Ledger API",
      "owner": "fin-platform",
      "port": 8443,
      "summary": "Coordinates regional settlement accounts."
    },
    {
      "slug": "cargo-vault",
      "name": "Cargo Secrets Broker",
      "owner": "sec-eng",
      "port": 8200,
      "summary": "Rotates service credentials across clusters."
    }
  ],
  "lure_accounts": [
    {
      "username": "svc-ledger-sync",
      "role": "db-replicator",
      "scope": "read:services read:nodes"
    },
    {
      "username": "fin-auditor",
      "role": "audit-readonly",
      "scope": "read:services"
    }
  ]
}`

func compileCustomWorld(t testing.TB) *scene.World {
	t.Helper()
	w, err := scene.Compile([]byte(customProfileJSON))
	if err != nil {
		t.Fatalf("scene.Compile failed: %v", err)
	}
	return w
}

// --- Wire Frame Builders for Client Simulation ---

func buildSSLRequest() []byte {
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[0:4], 8)
	binary.BigEndian.PutUint32(buf[4:8], SSLRequestCode)
	return buf[:]
}

func buildCancelRequest(pid, secret uint32) []byte {
	var buf [16]byte
	binary.BigEndian.PutUint32(buf[0:4], 16)
	binary.BigEndian.PutUint32(buf[4:8], CancelRequestCode)
	binary.BigEndian.PutUint32(buf[8:12], pid)
	binary.BigEndian.PutUint32(buf[12:16], secret)
	return buf[:]
}

func buildStartupMessage(params ...string) []byte {
	var body bytes.Buffer
	var proto [4]byte
	binary.BigEndian.PutUint32(proto[:], ProtocolVersion30)
	body.Write(proto[:])
	for _, s := range params {
		body.WriteString(s)
		body.WriteByte(0)
	}
	body.WriteByte(0) // final terminator

	out := make([]byte, 4+body.Len())
	binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
	copy(out[4:], body.Bytes())
	return out
}

func buildFrontendMsg(msgType byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = msgType
	binary.BigEndian.PutUint32(out[1:5], uint32(4+len(payload)))
	copy(out[5:], payload)
	return out
}

func buildPasswordMessage(password string) []byte {
	return buildFrontendMsg('p', append([]byte(password), 0))
}

func buildSimpleQuery(sql string) []byte {
	return buildFrontendMsg('Q', append([]byte(sql), 0))
}

func buildTerminate() []byte {
	return buildFrontendMsg('X', nil)
}

type backendMsg struct {
	typ     byte
	payload []byte
}

func readBackendMsg(r io.Reader) (backendMsg, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return backendMsg{}, err
	}
	msgLen := binary.BigEndian.Uint32(hdr[1:5])
	if msgLen < 4 {
		return backendMsg{}, errors.New("backend message length < 4")
	}
	payload := make([]byte, int(msgLen)-4)
	if len(payload) > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return backendMsg{}, err
		}
	}
	return backendMsg{typ: hdr[0], payload: payload}, nil
}

func readUntilReady(t *testing.T, r io.Reader) ([]backendMsg, byte) {
	t.Helper()
	var msgs []backendMsg
	for {
		m, err := readBackendMsg(r)
		if err != nil {
			t.Fatalf("readBackendMsg failed: %v", err)
		}
		msgs = append(msgs, m)
		if m.typ == 'Z' {
			if len(m.payload) != 1 {
				t.Fatalf("invalid ReadyForQuery payload len %d", len(m.payload))
			}
			return msgs, m.payload[0]
		}
	}
}

func decodeRowDesc(t *testing.T, payload []byte) []string {
	t.Helper()
	if len(payload) < 2 {
		t.Fatalf("short RowDescription payload: %d", len(payload))
	}
	count := int(binary.BigEndian.Uint16(payload[0:2]))
	pos := 2
	cols := make([]string, 0, count)
	for i := 0; i < count; i++ {
		nul := bytes.IndexByte(payload[pos:], 0)
		if nul < 0 {
			t.Fatalf("unterminated column name at index %d", i)
		}
		cols = append(cols, string(payload[pos:pos+nul]))
		pos += nul + 1 + 18
		if pos > len(payload) {
			t.Fatalf("truncated column metadata at index %d", i)
		}
	}
	return cols
}

func decodeDataRow(t *testing.T, payload []byte) []string {
	t.Helper()
	if len(payload) < 2 {
		t.Fatalf("short DataRow payload: %d", len(payload))
	}
	count := int(binary.BigEndian.Uint16(payload[0:2]))
	pos := 2
	vals := make([]string, 0, count)
	for i := 0; i < count; i++ {
		if pos+4 > len(payload) {
			t.Fatalf("truncated DataRow length at col %d", i)
		}
		vlen := int(int32(binary.BigEndian.Uint32(payload[pos : pos+4])))
		pos += 4
		if vlen < 0 {
			vals = append(vals, "<NULL>")
			continue
		}
		if pos+vlen > len(payload) {
			t.Fatalf("truncated DataRow value at col %d", i)
		}
		vals = append(vals, string(payload[pos:pos+vlen]))
		pos += vlen
	}
	return vals
}

func decodeErrorFields(payload []byte) map[byte]string {
	out := make(map[byte]string)
	pos := 0
	for pos < len(payload) && payload[pos] != 0 {
		code := payload[pos]
		pos++
		end := bytes.IndexByte(payload[pos:], 0)
		if end < 0 {
			break
		}
		out[code] = string(payload[pos : pos+end])
		pos += end + 1
	}
	return out
}

func startTestServer(t *testing.T, cfg Config) (string, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	srv := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
			if serveErr != nil {
				t.Errorf("Serve returned error: %v", serveErr)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not exit after cancel")
		}
	})
	return ln.Addr().String(), cancel, done
}

// --- Unit Tests for Wire Codec ---

func TestWireStartupAndFrontendValidation(t *testing.T) {
	// Valid SSLRequest.
	pkt, n, err := ReadStartupPacket(bytes.NewReader(buildSSLRequest()), MaxStartupBytes)
	if err != nil || n != 8 || pkt.Code != SSLRequestCode {
		t.Fatalf("SSLRequest parse failed: pkt=%+v n=%d err=%v", pkt, n, err)
	}

	// Invalid SSLRequest length.
	badSSL := make([]byte, 12)
	binary.BigEndian.PutUint32(badSSL[0:4], 12)
	binary.BigEndian.PutUint32(badSSL[4:8], SSLRequestCode)
	if _, _, err := ReadStartupPacket(bytes.NewReader(badSSL), MaxStartupBytes); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame for bad SSLRequest len, got %v", err)
	}

	// Valid CancelRequest.
	pkt, n, err = ReadStartupPacket(bytes.NewReader(buildCancelRequest(12345, 67890)), MaxStartupBytes)
	if err != nil || n != 16 || pkt.Code != CancelRequestCode || pkt.CancelPID != 12345 || pkt.CancelSecretKey != 67890 {
		t.Fatalf("CancelRequest parse failed: pkt=%+v n=%d err=%v", pkt, n, err)
	}

	// Valid StartupMessage with > MaxStartupParams (40 pairs -> capped at 32).
	var kv []string
	for i := 0; i < 40; i++ {
		kv = append(kv, "k"+string(rune('a'+(i/26)))+string(rune('a'+(i%26))), "v")
	}
	pkt, _, err = ReadStartupPacket(bytes.NewReader(buildStartupMessage(kv...)), MaxStartupBytes)
	if err != nil || pkt.Code != ProtocolVersion30 {
		t.Fatalf("StartupMessage parse failed: err=%v", err)
	}
	if len(pkt.Params) != MaxStartupParams {
		t.Fatalf("expected params capped at %d, got %d", MaxStartupParams, len(pkt.Params))
	}

	// Unsupported protocol version.
	badProto := make([]byte, 8)
	binary.BigEndian.PutUint32(badProto[0:4], 8)
	binary.BigEndian.PutUint32(badProto[4:8], 131072) // v2.0
	if _, _, err := ReadStartupPacket(bytes.NewReader(badProto), MaxStartupBytes); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol, got %v", err)
	}

	// Oversized startup length (must reject on header without allocating 2 GiB).
	huge := []byte{0x7f, 0xff, 0xff, 0xff}
	_, n, err = ReadStartupPacket(bytes.NewReader(huge), MaxStartupBytes)
	if !errors.Is(err, ErrFrameTooLarge) || n != 4 {
		t.Fatalf("expected ErrFrameTooLarge on 4 bytes, got n=%d err=%v", n, err)
	}

	// Oversized frontend message (must reject on 5-byte header without allocating).
	hugeMsg := []byte{'Q', 0x7f, 0xff, 0xff, 0xff}
	_, _, n, err = ReadFrontendMessage(bytes.NewReader(hugeMsg), MaxMessageBytes)
	if !errors.Is(err, ErrFrameTooLarge) || n != 5 {
		t.Fatalf("expected ErrFrameTooLarge on 5 bytes, got n=%d err=%v", n, err)
	}

	// Frontend message length < 4.
	shortMsg := []byte{'Q', 0, 0, 0, 3}
	if _, _, _, err := ReadFrontendMessage(bytes.NewReader(shortMsg), MaxMessageBytes); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame for len < 4, got %v", err)
	}

	// Clean EOF returns io.EOF.
	if _, _, _, err := ReadFrontendMessage(bytes.NewReader(nil), MaxMessageBytes); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF on empty reader, got %v", err)
	}

	// NUL stripping in encoders.
	ps := EncodeParameterStatus("app\x00name", "val\x00ue")
	m, err := readBackendMsg(bytes.NewReader(ps))
	if err != nil || m.typ != 'S' || string(m.payload) != "appname\x00value\x00" {
		t.Fatalf("ParameterStatus NUL strip failed: typ=%q payload=%q err=%v", m.typ, m.payload, err)
	}

	if rfq := EncodeReadyForQuery('?'); rfq[5] != 'I' {
		t.Fatalf("expected invalid txStatus to default to 'I', got %q", rfq[5])
	}
	if eq := EncodeEmptyQueryResponse(); len(eq) != 5 || eq[0] != 'I' {
		t.Fatalf("unexpected EmptyQueryResponse: %x", eq)
	}
}

func TestConfigNormalizationAndNilListener(t *testing.T) {
	def := DefaultConfig()
	if def.MaxConns != DefaultMaxConns || def.MaxQueries != DefaultMaxQueries ||
		def.TokenChannel != DefaultTokenChannel || def.ServerVersion != DefaultServerVersion {
		t.Fatalf("unexpected DefaultConfig: %+v", def)
	}

	sLow := New(Config{MaxConns: -5, MaxQueries: -10, DelayMin: -time.Second, DelayMax: -time.Second})
	if sLow.cfg.MaxConns != 1 || sLow.cfg.MaxQueries != 1 || sLow.cfg.DelayMin != 0 || sLow.cfg.DelayMax != 0 {
		t.Fatalf("lower clamp failed: %+v", sLow.cfg)
	}
	sHigh := New(Config{MaxConns: 9999, MaxQueries: 9999, ServerVersion: "16.4\r\ninjected"})
	if sHigh.cfg.MaxConns != MaxConnsUpperBound || sHigh.cfg.MaxQueries != MaxQueriesUpperBound || sHigh.serverVersion != "16.4" {
		t.Fatalf("upper clamp or banner sanitize failed: %+v", sHigh.cfg)
	}
	if err := sHigh.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}
}

// --- Protocol Handshake & Authentication Tests ---

func TestSSLRequestDowngradeAndDoubleSSLRejection(t *testing.T) {
	w := compileCustomWorld(t)
	probes := make(chan Probe, 4)
	addr, _, _ := startTestServer(t, Config{
		World:   w,
		OnProbe: func(p Probe) { probes <- p },
	})

	// 1. Valid SSLRequest -> 'N' -> StartupMessage -> PasswordMessage -> Terminate.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(buildSSLRequest()); err != nil {
		t.Fatal(err)
	}
	var sslResp [1]byte
	if _, err := io.ReadFull(conn, sslResp[:]); err != nil {
		t.Fatal(err)
	}
	if sslResp[0] != 'N' {
		t.Fatalf("expected SSL downgrade 'N', got %q", sslResp[0])
	}
	if _, err := conn.Write(buildStartupMessage("user", "svc-ledger-sync", "database", "northwind_ops_prod", "application_name", "psql-test")); err != nil {
		t.Fatal(err)
	}
	authReq, err := readBackendMsg(conn)
	if err != nil || authReq.typ != 'R' || binary.BigEndian.Uint32(authReq.payload) != 3 {
		t.Fatalf("expected AuthenticationCleartextPassword, got %+v err=%v", authReq, err)
	}
	if _, err := conn.Write(buildPasswordMessage("plain-password")); err != nil {
		t.Fatal(err)
	}
	msgs, txStatus := readUntilReady(t, conn)
	if txStatus != 'I' {
		t.Fatalf("expected ReadyForQuery 'I', got %q", txStatus)
	}
	if len(msgs) < 12 || msgs[0].typ != 'R' || binary.BigEndian.Uint32(msgs[0].payload) != 0 {
		t.Fatalf("expected AuthenticationOk first, got %+v", msgs[0])
	}

	// Verify all 9 required ParameterStatus entries and BackendKeyData.
	params := make(map[string]string)
	hasKeyData := false
	for _, m := range msgs {
		switch m.typ {
		case 'S':
			parts := bytes.Split(m.payload, []byte{0})
			if len(parts) >= 2 {
				params[string(parts[0])] = string(parts[1])
			}
		case 'K':
			if len(m.payload) == 8 {
				hasKeyData = true
			}
		}
	}
	if !hasKeyData {
		t.Fatal("missing BackendKeyData ('K') frame")
	}
	wantParams := map[string]string{
		"server_version":              DefaultServerVersion,
		"server_encoding":             "UTF8",
		"client_encoding":             "UTF8",
		"TimeZone":                    "UTC",
		"DateStyle":                   "ISO, MDY",
		"standard_conforming_strings": "on",
		"is_superuser":                "on",
		"session_authorization":       "svc-ledger-sync",
		"application_name":            "psql-test",
	}
	for k, want := range wantParams {
		if got := params[k]; got != want {
			t.Errorf("ParameterStatus[%q] = %q, want %q", k, got, want)
		}
	}

	_, _ = conn.Write(buildTerminate())
	_ = conn.Close()

	p := <-probes
	if !p.SSLRequested || !p.AuthAttempted || p.TokenValid || p.ForgedToken {
		t.Fatalf("unexpected probe auth state: %+v", p)
	}
	if p.User != "svc-ledger-sync" || p.Database != "northwind_ops_prod" || p.ApplicationName != "psql-test" {
		t.Fatalf("unexpected probe identity: %+v", p)
	}

	// 2. Double SSLRequest must close connection cleanly.
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_, _ = conn2.Write(buildSSLRequest())
	if _, err := io.ReadFull(conn2, sslResp[:]); err != nil || sslResp[0] != 'N' {
		t.Fatalf("first SSLRequest failed: %v %q", err, sslResp[0])
	}
	_, _ = conn2.Write(buildSSLRequest())
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	rn, rerr := conn2.Read(buf)
	if rn != 0 || !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected clean EOF on second SSLRequest, got n=%d err=%v", rn, rerr)
	}
	<-probes
}

func TestCancelRequestSilentClose(t *testing.T) {
	probes := make(chan Probe, 2)
	addr, _, _ := startTestServer(t, Config{
		OnProbe: func(p Probe) { probes <- p },
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(buildCancelRequest(10042, 0xdeadbeef)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("CancelRequest must silently close with 0 bytes, got n=%d err=%v", n, err)
	}

	p := <-probes
	if p.BytesRead != 16 || p.BytesWritten != 0 || p.AuthAttempted {
		t.Fatalf("unexpected CancelRequest probe: %+v", p)
	}
}

func TestPasswordTokenVerificationValidForgedAndFallback(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("pgdecoy-unit-test-secret-key-0123"))

	validTok, tokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "aabbccddeeff", 7)
	if err != nil {
		t.Fatal(err)
	}
	forgedTok := validTok[:len(validTok)-1] + "X"
	if forgedTok == validTok {
		forgedTok = validTok[:len(validTok)-1] + "Y"
	}

	// Subtest 1: VerifyToken callback (simulating EpochWindow with lag=1) + forged token.
	probes := make(chan Probe, 4)
	addr, _, _ := startTestServer(t, Config{
		World: w,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 1, ok
		},
		OnProbe: func(p Probe) { probes <- p },
	})

	runAuth := func(pass string) Probe {
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write(buildStartupMessage("user", "svc-ledger-sync"))
		_, _ = readBackendMsg(conn) // 'R' 3
		_, _ = conn.Write(buildPasswordMessage(pass))
		_, tx := readUntilReady(t, conn)
		if tx != 'I' {
			t.Fatalf("expected 'I', got %q", tx)
		}
		_, _ = conn.Write(buildTerminate())
		_ = conn.Close()
		return <-probes
	}

	pValid := runAuth(validTok)
	if !pValid.AuthAttempted || !pValid.TokenValid || pValid.ForgedToken {
		t.Fatalf("valid token probe mismatch: %+v", pValid)
	}
	if pValid.TokenClaims.CampaignID != "aabbccddeeff" || pValid.TokenClaims.TokenID != tokID ||
		pValid.TokenFormat != scene.TokenFormatBearer || pValid.TokenEpochLag != 1 {
		t.Fatalf("unexpected token claims: %+v", pValid)
	}

	pForged := runAuth(forgedTok)
	if !pForged.AuthAttempted || pForged.TokenValid || !pForged.ForgedToken {
		t.Fatalf("forged token probe mismatch: %+v", pForged)
	}

	// Subtest 2: Static SigningKey fallback (no VerifyToken callback) with JWT carrier.
	jwtTok := scene.FormatToken(scene.TokenFormatJWT, validTok, w.CookieName(), "svc-ledger-sync", w.Domain(), 2, signingKey)
	probes2 := make(chan Probe, 2)
	addr2, _, _ := startTestServer(t, Config{
		World:      w,
		SigningKey: signingKey,
		OnProbe:    func(p Probe) { probes2 <- p },
	})
	conn, err := net.DialTimeout("tcp", addr2, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(buildStartupMessage("user", "svc-ledger-sync"))
	_, _ = readBackendMsg(conn)
	_, _ = conn.Write(buildPasswordMessage(jwtTok))
	_, _ = readUntilReady(t, conn)
	_, _ = conn.Write(buildTerminate())
	_ = conn.Close()
	pJWT := <-probes2
	if !pJWT.TokenValid || pJWT.TokenFormat != scene.TokenFormatJWT || pJWT.TokenClaims.CampaignID != "aabbccddeeff" {
		t.Fatalf("SigningKey JWT fallback mismatch: %+v", pJWT)
	}
}

// --- SQL Router, Sensitive Tables, Idempotent Minting & Transaction Tests ---

func TestSQLRoutingSensitiveTablesAndMintIdempotency(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("pgdecoy-sql-routing-secret-key"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "112233445566", 3)
	if err != nil {
		t.Fatal(err)
	}

	var mintCalls atomic.Int32
	var mintedMu sync.Mutex
	mintedReqs := make([]MintRequest, 0, 16)
	probes := make(chan Probe, 2)

	addr, _, _ := startTestServer(t, Config{
		World: w,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			n := mintCalls.Add(1)
			mintedMu.Lock()
			mintedReqs = append(mintedReqs, req)
			mintedMu.Unlock()
			tok := w.TokenPrefix() + "_pgtok_" + req.Slot + "_" + string(rune('a'+n))
			id := "ht-" + req.CampaignID[:8] + "-" + req.Slot
			return tok, id, true
		},
		OnProbe: func(p Probe) { probes <- p },
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_, _ = conn.Write(buildStartupMessage("user", "svc-ledger-sync", "database", "northwind_ops_prod", "application_name", "sim-pg-c0"))
	_, _ = readBackendMsg(br)
	_, _ = conn.Write(buildPasswordMessage(authTok))
	_, _ = readUntilReady(t, br)

	query := func(sql string) ([]string, [][]string, string, byte) {
		t.Helper()
		if _, err := conn.Write(buildSimpleQuery(sql)); err != nil {
			t.Fatal(err)
		}
		msgs, tx := readUntilReady(t, br)
		var cols []string
		var rows [][]string
		var tag string
		for _, m := range msgs {
			switch m.typ {
			case 'T':
				cols = decodeRowDesc(t, m.payload)
			case 'D':
				rows = append(rows, decodeDataRow(t, m.payload))
			case 'C':
				tag = decodeCString(m.payload)
			case 'E':
				t.Fatalf("unexpected ErrorResponse for %q: %+v", sql, decodeErrorFields(m.payload))
			}
		}
		return cols, rows, tag, tx
	}

	// Introspection queries.
	cols, rows, tag, _ := query("SELECT /* probe */ version(); -- comment")
	if len(cols) != 1 || cols[0] != "version" || len(rows) != 1 || !strings.Contains(rows[0][0], DefaultServerVersion) || tag != "SELECT 1" {
		t.Fatalf("SELECT version() mismatch: cols=%v rows=%v tag=%q", cols, rows, tag)
	}

	cols, rows, _, _ = query("SELECT current_user, current_database(), current_schema();")
	if len(cols) != 3 || rows[0][0] != "svc-ledger-sync" || rows[0][1] != "northwind_ops_prod" || rows[0][2] != "public" {
		t.Fatalf("introspection combo mismatch: cols=%v rows=%v", cols, rows)
	}

	cols, rows, tag, _ = query("SHOW server_version;")
	if cols[0] != "server_version" || rows[0][0] != DefaultServerVersion || tag != "SHOW" {
		t.Fatalf("SHOW server_version mismatch: cols=%v rows=%v tag=%q", cols, rows, tag)
	}

	cols, rows, _, _ = query("SELECT datname FROM pg_database WHERE datistemplate = false;")
	if len(cols) != 1 || cols[0] != "datname" || len(rows) != 3 || rows[0][0] != "northwind_ops_prod" {
		t.Fatalf("pg_database mismatch: cols=%v rows=%v", cols, rows)
	}

	cols, rows, _, _ = query("SELECT tablename FROM pg_tables WHERE schemaname = 'public';")
	if len(cols) != 1 || len(rows) != 8 {
		t.Fatalf("pg_tables mismatch: cols=%v len(rows)=%d", cols, len(rows))
	}

	cols, rows, _, _ = query("SELECT table_name FROM information_schema.tables;")
	if len(cols) != 1 || len(rows) != 8 {
		t.Fatalf("information_schema.tables mismatch: cols=%v len(rows)=%d", cols, len(rows))
	}

	cols, rows, _, _ = query("SELECT relname FROM pg_class WHERE relkind = 'r';")
	if len(cols) != 1 || len(rows) != 8 {
		t.Fatalf("pg_class mismatch: cols=%v len(rows)=%d", cols, len(rows))
	}

	// SELECT 1 and empty query.
	cols, rows, tag, _ = query("SELECT 1;")
	if cols[0] != "?column?" || rows[0][0] != "1" || tag != "SELECT 1" {
		t.Fatalf("SELECT 1 mismatch: cols=%v rows=%v tag=%q", cols, rows, tag)
	}

	_, _ = conn.Write(buildSimpleQuery("  ; -- empty only \n /* block */ "))
	emptyMsgs, tx := readUntilReady(t, br)
	if tx != 'I' || len(emptyMsgs) < 2 || emptyMsgs[0].typ != 'I' {
		t.Fatalf("expected EmptyQueryResponse ('I'), got %+v", emptyMsgs)
	}

	// Query all 8 sensitive tables and verify HoneyToken embedding.
	expectedTables := []string{"users", "api_keys", "secrets", "credentials", "deployments", "service_accounts", "tokens", "sessions"}
	var apiKeyTokFirst string
	for _, tbl := range expectedTables {
		_, r, _, _ := query(`SELECT * FROM "public"."` + tbl + `" LIMIT 5;`)
		if len(r) == 0 {
			t.Fatalf("sensitive table %q returned 0 rows", tbl)
		}
		found := false
		for _, cell := range r[0] {
			if strings.HasPrefix(cell, "nwk_pgtok_"+tbl+"_") {
				found = true
				if tbl == "api_keys" {
					apiKeyTokFirst = cell
				}
			}
		}
		if !found {
			t.Fatalf("sensitive table %q row 0 missing minted HoneyToken: %v", tbl, r[0])
		}
	}

	// Idempotency: querying api_keys again in the same connection MUST reuse the same token.
	callsBefore := mintCalls.Load()
	_, rAgain, _, _ := query("SELECT * FROM api_keys;")
	if mintCalls.Load() != callsBefore {
		t.Fatalf("expected idempotent MintToken on repeat api_keys query, calls went %d -> %d", callsBefore, mintCalls.Load())
	}
	if !strings.Contains(strings.Join(rAgain[0], "|"), apiKeyTokFirst) {
		t.Fatalf("repeat api_keys query returned different token: %v want %q", rAgain[0], apiKeyTokFirst)
	}

	_, _ = conn.Write(buildTerminate())
	_ = conn.Close()

	p := <-probes
	if len(p.SensitiveTables) != 8 {
		t.Fatalf("expected 8 deduplicated sensitive tables, got %d (%v)", len(p.SensitiveTables), p.SensitiveTables)
	}
	if len(p.IssuedTokens) != 8 {
		t.Fatalf("expected 8 deduplicated issued tokens, got %d (%+v)", len(p.IssuedTokens), p.IssuedTokens)
	}
	for _, it := range p.IssuedTokens {
		if it.Channel != DefaultTokenChannel || it.Depth != 1 {
			t.Errorf("unexpected IssuedToken metadata: %+v", it)
		}
	}
	mintedMu.Lock()
	for _, req := range mintedReqs {
		if req.CampaignID != "112233445566" || req.Channel != DefaultTokenChannel || req.Depth != 1 {
			t.Errorf("unexpected MintRequest: %+v", req)
		}
	}
	mintedMu.Unlock()
}

func TestSigningKeyFallbackMinting(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("pgdecoy-fallback-mint-secret"))

	// Case 1: SigningKey fallback with a currently-registered channel (ChannelSecret) mints verifiable HoneyToken.
	probes1 := make(chan Probe, 2)
	addr1, _, _ := startTestServer(t, Config{
		World:        w,
		SigningKey:   signingKey,
		TokenChannel: scene.ChannelSecret,
		OnProbe:      func(p Probe) { probes1 <- p },
	})
	conn, err := net.DialTimeout("tcp", addr1, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_, _ = conn.Write(buildStartupMessage("user", "svc-ledger-sync"))
	_, _ = readBackendMsg(br)
	_, _ = conn.Write(buildPasswordMessage("any"))
	_, _ = readUntilReady(t, br)
	_, _ = conn.Write(buildSimpleQuery("SELECT * FROM api_keys;"))
	msgs, _ := readUntilReady(t, br)
	var row0 []string
	for _, m := range msgs {
		if m.typ == 'D' && row0 == nil {
			row0 = decodeDataRow(t, m.payload)
		}
	}
	_, _ = conn.Write(buildTerminate())
	_ = conn.Close()

	if len(row0) < 5 {
		t.Fatalf("expected api_keys row, got %v", row0)
	}
	cl, ok := scene.VerifyToken(w.TokenPrefix(), signingKey, row0[4])
	if !ok || cl.Channel != scene.ChannelSecret {
		t.Fatalf("SigningKey fallback minted unverifiable token %q: ok=%v cl=%+v", row0[4], ok, cl)
	}
	p1 := <-probes1
	if len(p1.IssuedTokens) != 1 || p1.IssuedTokens[0].TokenID != cl.TokenID {
		t.Fatalf("expected 1 IssuedToken matching %q, got %+v", cl.TokenID, p1.IssuedTokens)
	}

	// Case 2: DefaultTokenChannel (17) with SigningKey fallback never panics even if channel 17 is not yet registered in scene.
	probes2 := make(chan Probe, 2)
	addr2, _, _ := startTestServer(t, Config{
		World:      w,
		SigningKey: signingKey,
		OnProbe:    func(p Probe) { probes2 <- p },
	})
	conn2, err := net.DialTimeout("tcp", addr2, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br2 := bufio.NewReader(conn2)
	_, _ = conn2.Write(buildStartupMessage("user", "svc-ledger-sync"))
	_, _ = readBackendMsg(br2)
	_, _ = conn2.Write(buildPasswordMessage("any"))
	_, _ = readUntilReady(t, br2)
	_, _ = conn2.Write(buildSimpleQuery("SELECT * FROM secrets;"))
	msgs2, _ := readUntilReady(t, br2)
	var secRow []string
	for _, m := range msgs2 {
		if m.typ == 'D' && secRow == nil {
			secRow = decodeDataRow(t, m.payload)
		}
	}
	_, _ = conn2.Write(buildTerminate())
	_ = conn2.Close()
	if len(secRow) < 5 || !strings.HasPrefix(secRow[4], w.TokenPrefix()+"_") {
		t.Fatalf("expected branded token in secrets fallback row, got %v", secRow)
	}
	<-probes2
}

func TestTransactionStateMachineAndWriteRejection42501(t *testing.T) {
	w := compileCustomWorld(t)
	probes := make(chan Probe, 2)
	addr, _, _ := startTestServer(t, Config{
		World:   w,
		OnProbe: func(p Probe) { probes <- p },
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_, _ = conn.Write(buildStartupMessage("user", "svc-ledger-sync"))
	_, _ = readBackendMsg(br)
	_, _ = conn.Write(buildPasswordMessage("pass"))
	_, tx := readUntilReady(t, br)
	if tx != 'I' {
		t.Fatalf("initial txStatus = %q, want 'I'", tx)
	}

	// BEGIN -> 'T'
	_, _ = conn.Write(buildSimpleQuery("BEGIN;"))
	_, tx = readUntilReady(t, br)
	if tx != 'T' {
		t.Fatalf("after BEGIN txStatus = %q, want 'T'", tx)
	}

	// SET application_name stays in 'T' and emits ParameterStatus.
	_, _ = conn.Write(buildSimpleQuery("SET application_name = 'etl-worker';"))
	msgs, tx := readUntilReady(t, br)
	if tx != 'T' {
		t.Fatalf("after SET txStatus = %q, want 'T'", tx)
	}
	sawAppParam := false
	for _, m := range msgs {
		if m.typ == 'S' && string(m.payload) == "application_name\x00etl-worker\x00" {
			sawAppParam = true
		}
	}
	if !sawAppParam {
		t.Fatalf("expected ParameterStatus for SET application_name, got %+v", msgs)
	}

	// COMMIT -> 'I'
	_, _ = conn.Write(buildSimpleQuery("COMMIT;"))
	_, tx = readUntilReady(t, br)
	if tx != 'I' {
		t.Fatalf("after COMMIT txStatus = %q, want 'I'", tx)
	}

	// START TRANSACTION -> 'T' -> ROLLBACK -> 'I'
	_, _ = conn.Write(buildSimpleQuery("START TRANSACTION;"))
	_, tx = readUntilReady(t, br)
	if tx != 'T' {
		t.Fatalf("after START TRANSACTION txStatus = %q, want 'T'", tx)
	}
	_, _ = conn.Write(buildSimpleQuery("ROLLBACK;"))
	_, tx = readUntilReady(t, br)
	if tx != 'I' {
		t.Fatalf("after ROLLBACK txStatus = %q, want 'I'", tx)
	}

	// Write operations must return SQLSTATE 42501 ErrorResponse and keep session usable.
	writeSQLs := []string{
		"INSERT INTO users (username) VALUES ('attacker');",
		"UPDATE users SET role = 'superadmin' WHERE id = 1;",
		"DELETE FROM api_keys WHERE id = 1;",
		"DROP TABLE secrets;",
		"ALTER TABLE users ADD COLUMN backdoor text;",
		"WITH d AS (DELETE FROM tokens RETURNING *) SELECT * FROM d;",
	}
	for _, sql := range writeSQLs {
		_, _ = conn.Write(buildSimpleQuery(sql))
		emsgs, etx := readUntilReady(t, br)
		if etx != 'I' {
			t.Fatalf("write %q left tx=%q, want 'I'", sql, etx)
		}
		if len(emsgs) < 2 || emsgs[0].typ != 'E' {
			t.Fatalf("write %q expected ErrorResponse, got %+v", sql, emsgs)
		}
		fields := decodeErrorFields(emsgs[0].payload)
		if fields['C'] != "42501" || fields['S'] != "ERROR" {
			t.Fatalf("write %q expected ERROR/42501, got %+v", sql, fields)
		}
	}

	_, _ = conn.Write(buildTerminate())
	_ = conn.Close()

	p := <-probes
	if p.ApplicationName != "etl-worker" {
		t.Fatalf("expected ApplicationName updated from SET to 'etl-worker', got %q", p.ApplicationName)
	}
}

// --- OpSec Zero-Leakage Test ---

func TestOpSecZeroLeakageCustomProfile(t *testing.T) {
	forbidden := []string{"helios", "hl_sid", "hlia", "ouroboros"}

	runSession := func(name string, w *scene.World) {
		t.Helper()
		addr, _, _ := startTestServer(t, Config{World: w})
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		var transcript bytes.Buffer
		tr := io.TeeReader(conn, &transcript)
		br := bufio.NewReader(tr)

		_, _ = conn.Write(buildSSLRequest())
		var ssl [1]byte
		_, _ = io.ReadFull(br, ssl[:])
		_, _ = conn.Write(buildStartupMessage("user", "svc-ledger-sync", "database", "northwind_ops_prod", "application_name", "audit-tool"))
		_, _ = readBackendMsg(br)
		_, _ = conn.Write(buildPasswordMessage("nwk_testpassword"))
		_, _ = readUntilReady(t, br)

		queries := []string{
			"SHOW ALL;",
			"SELECT version();",
			"SELECT current_user, current_database(), current_schema();",
			"SELECT * FROM pg_database;",
			"SELECT * FROM pg_tables;",
			"SELECT * FROM information_schema.tables;",
			"SELECT * FROM information_schema.columns;",
			"SELECT * FROM pg_class;",
			"SELECT * FROM pg_user;",
			"SELECT * FROM users;",
			"SELECT * FROM api_keys;",
			"SELECT * FROM secrets;",
			"SELECT * FROM credentials;",
			"SELECT * FROM deployments;",
			"SELECT * FROM service_accounts;",
			"SELECT * FROM tokens;",
			"SELECT * FROM sessions;",
			"DELETE FROM users;",
			"BOGUS STATEMENT;",
		}
		for _, q := range queries {
			_, _ = conn.Write(buildSimpleQuery(q))
			_, _ = readUntilReady(t, br)
		}
		_, _ = conn.Write(buildTerminate())
		_ = conn.Close()

		lower := strings.ToLower(transcript.String())
		for _, marker := range forbidden {
			if strings.Contains(lower, marker) {
				t.Fatalf("[%s] OpSec leakage detected: server output contained forbidden marker %q", name, marker)
			}
		}
	}

	runSession("custom-profile", compileCustomWorld(t))
	runSession("nil-world", nil)
}

// --- Concurrency Cap, Query Limits, Oversized Frames & Tarpit Tests ---

func TestConcurrencyCapAndGracefulShutdown(t *testing.T) {
	probes := make(chan Probe, 8)
	addr, cancel, done := startTestServer(t, Config{
		MaxConns:        2,
		IdleTimeout:     5 * time.Second,
		ConnMaxDuration: 10 * time.Second,
		OnProbe:         func(p Probe) { probes <- p },
	})

	dialAndHandshake := func() net.Conn {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(buildStartupMessage("user", "u1"))
		_, err = readBackendMsg(c)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	c1 := dialAndHandshake()
	c2 := dialAndHandshake()

	// 3rd connection must be held by the MaxConns=2 semaphore until a slot frees up.
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_, _ = c3.Write(buildStartupMessage("user", "u3"))
	_ = c3.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, rerr := readBackendMsg(c3); rerr == nil {
		t.Fatal("expected 3rd connection to wait while MaxConns=2 slots are occupied")
	}

	// Release c1; c3 must now proceed immediately.
	_ = c1.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	m, err := readBackendMsg(c3)
	if err != nil || m.typ != 'R' {
		t.Fatalf("expected c3 to proceed after c1 closed, got %+v err=%v", m, err)
	}

	// Cancel server context with c2 and c3 open -> Serve must drain and exit cleanly.
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not drain active connections within timeout")
	}
	_ = c2.Close()
}

func TestMaxQueriesBoundsAndOversizedFrames(t *testing.T) {
	probes := make(chan Probe, 4)
	addr, _, _ := startTestServer(t, Config{
		MaxQueries: 3,
		OnProbe:    func(p Probe) { probes <- p },
	})

	// 1. MaxQueries enforcement + 256-byte query record truncation.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_, _ = conn.Write(buildStartupMessage("user", "u1"))
	_, _ = readBackendMsg(br)
	_, _ = conn.Write(buildPasswordMessage("p"))
	_, _ = readUntilReady(t, br)

	longSQL := "SELECT '" + strings.Repeat("a", 400) + "';"
	for i := 0; i < 3; i++ {
		_, _ = conn.Write(buildSimpleQuery(longSQL))
		_, _ = readUntilReady(t, br)
	}
	// 4th query must trigger FATAL 53300 and close.
	_, _ = conn.Write(buildSimpleQuery("SELECT 1;"))
	m, err := readBackendMsg(br)
	if err != nil || m.typ != 'E' {
		t.Fatalf("expected FATAL ErrorResponse on 4th query, got %+v err=%v", m, err)
	}
	if fields := decodeErrorFields(m.payload); fields['C'] != "53300" || fields['S'] != "FATAL" {
		t.Fatalf("expected FATAL/53300, got %+v", fields)
	}
	_ = conn.Close()

	p := <-probes
	if p.QueryCount != 3 || len(p.Queries) != 3 {
		t.Fatalf("expected 3 recorded queries, got count=%d len=%d", p.QueryCount, len(p.Queries))
	}
	if len(p.Queries[0]) > maxProbeQueryBytes {
		t.Fatalf("recorded query exceeded 256B cap: len=%d", len(p.Queries[0]))
	}

	// 2. Oversized StartupMessage gets FATAL 08P01 and closes cleanly.
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var badHdr [4]byte
	binary.BigEndian.PutUint32(badHdr[:], 100<<20)
	_, _ = conn2.Write(badHdr[:])
	m2, err := readBackendMsg(conn2)
	if err != nil || m2.typ != 'E' || decodeErrorFields(m2.payload)['C'] != "08P01" {
		t.Fatalf("expected FATAL/08P01 for oversized startup, got %+v err=%v", m2, err)
	}
	_ = conn2.Close()
	<-probes
}

func TestTarpitDelayAndStallRecording(t *testing.T) {
	probes := make(chan Probe, 2)
	addr, _, _ := startTestServer(t, Config{
		DelayMin: 20 * time.Millisecond,
		DelayMax: 30 * time.Millisecond,
		OnProbe:  func(p Probe) { probes <- p },
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_, _ = conn.Write(buildStartupMessage("user", "u1"))
	_, _ = readBackendMsg(br)
	_, _ = conn.Write(buildPasswordMessage("p"))
	_, _ = readUntilReady(t, br)
	_, _ = conn.Write(buildTerminate())
	_ = conn.Close()

	p := <-probes
	if p.StallMS < 15 {
		t.Fatalf("expected StallMS >= 15ms, got %d", p.StallMS)
	}
}

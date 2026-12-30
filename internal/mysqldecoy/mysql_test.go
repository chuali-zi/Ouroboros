package mysqldecoy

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

// --- Wire Client Helpers for Tests, Fuzzing & Benchmarks ---

type parsedHandshakeV10 struct {
	proto        uint8
	version      string
	connID       uint32
	salt         [20]byte
	capabilities uint32
	charset      uint8
	statusFlags  uint16
	authDataLen  uint8
	authPlugin   string
}

func parseInitialHandshakeV10(t testing.TB, payload []byte) parsedHandshakeV10 {
	t.Helper()
	if len(payload) < 40 {
		t.Fatalf("handshake v10 payload too short: %d", len(payload))
	}
	var out parsedHandshakeV10
	out.proto = payload[0]
	pos := 1
	nul := bytes.IndexByte(payload[pos:], 0)
	if nul < 0 {
		t.Fatal("unterminated server version in handshake v10")
	}
	out.version = string(payload[pos : pos+nul])
	pos += nul + 1

	if pos+4+8+1+2+1+2+2+1+10+13 > len(payload) {
		t.Fatalf("truncated handshake v10 fixed body at pos=%d len=%d", pos, len(payload))
	}
	out.connID = binary.LittleEndian.Uint32(payload[pos : pos+4])
	pos += 4
	copy(out.salt[:8], payload[pos:pos+8])
	pos += 8
	if payload[pos] != 0 {
		t.Fatalf("expected filler 0x00, got 0x%02x", payload[pos])
	}
	pos++
	capLow := binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	out.charset = payload[pos]
	pos++
	out.statusFlags = binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	capHigh := binary.LittleEndian.Uint16(payload[pos : pos+2])
	pos += 2
	out.capabilities = uint32(capLow) | uint32(capHigh)<<16
	out.authDataLen = payload[pos]
	pos++
	pos += 10 // reserved
	copy(out.salt[8:20], payload[pos:pos+12])
	pos += 12
	if payload[pos] != 0 {
		t.Fatalf("expected auth_plugin_data_part_2 NUL terminator, got 0x%02x", payload[pos])
	}
	pos++
	if pos < len(payload) {
		end := bytes.IndexByte(payload[pos:], 0)
		if end >= 0 {
			out.authPlugin = string(payload[pos : pos+end])
		} else {
			out.authPlugin = string(payload[pos:])
		}
	}
	return out
}

func buildHandshakeResponse41(flags uint32, user string, authResp []byte, db, plugin string, attrs map[string]string) []byte {
	var body bytes.Buffer
	var hdr [32]byte
	binary.LittleEndian.PutUint32(hdr[0:4], flags)
	binary.LittleEndian.PutUint32(hdr[4:8], 16<<20)
	hdr[8] = CharsetUTF8MB4
	body.Write(hdr[:])

	body.WriteString(user)
	body.WriteByte(0)

	switch {
	case flags&CapPluginAuthLenencClientData != 0:
		body.Write(appendLenEncInt(nil, uint64(len(authResp))))
		body.Write(authResp)
	case flags&CapSecureConnection != 0:
		body.WriteByte(byte(len(authResp)))
		body.Write(authResp)
	default:
		body.Write(authResp)
		body.WriteByte(0)
	}

	if flags&CapConnectWithDB != 0 {
		body.WriteString(db)
		body.WriteByte(0)
	}
	if flags&CapPluginAuth != 0 {
		body.WriteString(plugin)
		body.WriteByte(0)
	}
	if flags&CapConnectAttrs != 0 {
		var kv bytes.Buffer
		for k, v := range attrs {
			kv.Write(appendLenEncString(nil, k))
			kv.Write(appendLenEncString(nil, v))
		}
		body.Write(appendLenEncInt(nil, uint64(kv.Len())))
		body.Write(kv.Bytes())
	}
	return EncodePacket(1, body.Bytes())
}

func buildCommandPacket(cmd byte, arg []byte) []byte {
	payload := make([]byte, 1+len(arg))
	payload[0] = cmd
	copy(payload[1:], arg)
	return EncodePacket(0, payload)
}

func buildQueryPacket(sql string) []byte {
	return buildCommandPacket(ComQuery, []byte(sql))
}

func buildQuitPacket() []byte {
	return buildCommandPacket(ComQuit, nil)
}

type decodedResultSet struct {
	columns     []string
	rows        [][]string
	statusFlags uint16
	errCode     uint16
	sqlState    string
	errMsg      string
	isOK        bool
	isERR       bool
}

func readCommandResponse(t testing.TB, r io.Reader) decodedResultSet {
	t.Helper()
	seq, payload, _, err := ReadPacket(r, MaxPacketBytes)
	if err != nil {
		t.Fatalf("ReadPacket failed: %v", err)
	}
	if len(payload) == 0 {
		t.Fatal("empty response packet")
	}

	switch payload[0] {
	case 0x00:
		// OK packet: 0x00, affected(lenenc), lastID(lenenc), status(2), warnings(2)
		pos := 1
		_, c1, ok := readLenEncInt(payload[pos:])
		if !ok {
			t.Fatal("bad OK affected_rows")
		}
		pos += c1
		_, c2, ok := readLenEncInt(payload[pos:])
		if !ok {
			t.Fatal("bad OK last_insert_id")
		}
		pos += c2
		var status uint16
		if pos+2 <= len(payload) {
			status = binary.LittleEndian.Uint16(payload[pos : pos+2])
		}
		return decodedResultSet{isOK: true, statusFlags: status}

	case 0xff:
		if len(payload) < 9 || payload[3] != '#' {
			t.Fatalf("malformed ERR packet: %x", payload)
		}
		return decodedResultSet{
			isERR:    true,
			errCode:  binary.LittleEndian.Uint16(payload[1:3]),
			sqlState: string(payload[4:9]),
			errMsg:   string(payload[9:]),
		}
	}

	// Text ResultSet: ColumnCount -> ColumnDefinition41*N -> EOF -> Row*M -> EOF.
	colCount, _, ok := readLenEncInt(payload)
	if !ok || colCount == 0 {
		t.Fatalf("invalid column count packet: %x", payload)
	}
	expectedSeq := seq + 1

	cols := make([]string, 0, colCount)
	for i := uint64(0); i < colCount; i++ {
		cseq, cp, _, err := ReadPacket(r, MaxPacketBytes)
		if err != nil {
			t.Fatalf("reading ColumnDefinition41[%d]: %v", i, err)
		}
		if cseq != expectedSeq {
			t.Fatalf("ColumnDefinition41[%d] seq=%d want %d", i, cseq, expectedSeq)
		}
		expectedSeq++
		cols = append(cols, parseColumnName(t, cp))
	}

	// Intermediate EOF.
	eseq, ep, _, err := ReadPacket(r, MaxPacketBytes)
	if err != nil {
		t.Fatalf("reading column EOF: %v", err)
	}
	if eseq != expectedSeq || len(ep) < 5 || ep[0] != 0xfe {
		t.Fatalf("expected intermediate EOF (0xfe) seq=%d, got seq=%d payload=%x", expectedSeq, eseq, ep)
	}
	expectedSeq++

	var rows [][]string
	var finalStatus uint16
	for {
		rseq, rp, _, err := ReadPacket(r, MaxPacketBytes)
		if err != nil {
			t.Fatalf("reading row/EOF packet: %v", err)
		}
		if rseq != expectedSeq {
			t.Fatalf("row/EOF seq=%d want %d", rseq, expectedSeq)
		}
		expectedSeq++
		if len(rp) < 9 && len(rp) >= 5 && rp[0] == 0xfe {
			finalStatus = binary.LittleEndian.Uint16(rp[3:5])
			break
		}
		rows = append(rows, parseTextRow(t, rp, int(colCount)))
	}

	return decodedResultSet{
		columns:     cols,
		rows:        rows,
		statusFlags: finalStatus,
	}
}

func parseColumnName(t testing.TB, payload []byte) string {
	t.Helper()
	pos := 0
	var name string
	// catalog, schema, table, org_table, name, org_name (6 lenenc strings).
	for field := 0; field < 6; field++ {
		slen, c, ok := readLenEncInt(payload[pos:])
		if !ok {
			t.Fatalf("bad ColumnDefinition41 field %d length", field)
		}
		pos += c
		if pos+int(slen) > len(payload) {
			t.Fatalf("truncated ColumnDefinition41 field %d", field)
		}
		if field == 4 {
			name = string(payload[pos : pos+int(slen)])
		}
		pos += int(slen)
	}
	if pos >= len(payload) || payload[pos] != 0x0c || pos+1+12 > len(payload) {
		t.Fatalf("malformed ColumnDefinition41 fixed section: pos=%d len=%d", pos, len(payload))
	}
	return name
}

func parseTextRow(t testing.TB, payload []byte, colCount int) []string {
	t.Helper()
	pos := 0
	row := make([]string, 0, colCount)
	for i := 0; i < colCount; i++ {
		if pos >= len(payload) {
			t.Fatalf("truncated row at col %d", i)
		}
		if payload[pos] == 0xfb {
			row = append(row, "<NULL>")
			pos++
			continue
		}
		slen, c, ok := readLenEncInt(payload[pos:])
		if !ok {
			t.Fatalf("bad row lenenc at col %d", i)
		}
		pos += c
		if pos+int(slen) > len(payload) {
			t.Fatalf("truncated row value at col %d", i)
		}
		row = append(row, string(payload[pos:pos+int(slen)]))
		pos += int(slen)
	}
	return row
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

func TestWirePacketAndHandshakeCodecs(t *testing.T) {
	// 1. ReadPacket normal, zero-length, boundary, oversized, 0xFFFFFF sentinel, EOF, truncated, nil.
	pkt := EncodePacket(7, []byte("hello"))
	seq, pl, n, err := ReadPacket(bytes.NewReader(pkt), MaxPacketBytes)
	if err != nil || seq != 7 || string(pl) != "hello" || n != 9 {
		t.Fatalf("ReadPacket valid failed: seq=%d pl=%q n=%d err=%v", seq, pl, n, err)
	}

	emptyPkt := EncodePacket(3, nil)
	seq, pl, n, err = ReadPacket(bytes.NewReader(emptyPkt), MaxPacketBytes)
	if err != nil || seq != 3 || pl != nil || n != 4 {
		t.Fatalf("ReadPacket empty payload failed: seq=%d pl=%v n=%d err=%v", seq, pl, n, err)
	}

	// Exact MaxPacketBytes allowed; MaxPacketBytes+1 rejected on 4-byte header with zero body allocation.
	exactPayload := bytes.Repeat([]byte{'A'}, MaxPacketBytes)
	seq, pl, n, err = ReadPacket(bytes.NewReader(EncodePacket(1, exactPayload)), MaxPacketBytes)
	if err != nil || seq != 1 || len(pl) != MaxPacketBytes || n != MaxPacketBytes+4 {
		t.Fatalf("ReadPacket exact boundary failed: len=%d n=%d err=%v", len(pl), n, err)
	}

	tooBigLen := MaxPacketBytes + 1
	tooBigHdr := []byte{byte(tooBigLen), byte(tooBigLen >> 8), byte(tooBigLen >> 16), 2}
	_, _, n, err = ReadPacket(bytes.NewReader(tooBigHdr), MaxPacketBytes)
	if !errors.Is(err, ErrPacketTooLarge) || n != 4 {
		t.Fatalf("expected ErrPacketTooLarge on 4 bytes, got n=%d err=%v", n, err)
	}

	// Multi-packet sentinel 0xFFFFFF MUST be rejected even if maxBytes > 0xFFFFFF.
	sentinelHdr := []byte{0xff, 0xff, 0xff, 0}
	_, _, n, err = ReadPacket(bytes.NewReader(sentinelHdr), 0x2000000)
	if !errors.Is(err, ErrPacketTooLarge) || n != 4 {
		t.Fatalf("expected ErrPacketTooLarge for 0xFFFFFF sentinel, got n=%d err=%v", n, err)
	}

	if _, _, _, err := ReadPacket(nil, MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for nil reader, got %v", err)
	}
	if _, _, _, err := ReadPacket(bytes.NewReader(nil), MaxPacketBytes); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF for empty reader, got %v", err)
	}
	if _, _, _, err := ReadPacket(bytes.NewReader([]byte{1, 2}), MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for truncated header, got %v", err)
	}
	if _, _, _, err := ReadPacket(bytes.NewReader([]byte{10, 0, 0, 0, 'a', 'b'}), MaxPacketBytes); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for truncated body, got %v", err)
	}

	// 2. EncodeInitialHandshake v10 invariants: non-NUL 20B salt, no CLIENT_SSL, no CLIENT_DEPRECATE_EOF.
	var zeroSalt [20]byte
	rawHS := EncodeInitialHandshake(42, "8.0.39\x00bad", zeroSalt, DefaultServerCapabilities|CapSSL|CapDeprecateEOF, "")
	hsSeq, hsPayload, _, err := ReadPacket(bytes.NewReader(rawHS), MaxPacketBytes)
	if err != nil || hsSeq != 0 {
		t.Fatalf("ReadPacket on handshake failed: seq=%d err=%v", hsSeq, err)
	}
	parsedHS := parseInitialHandshakeV10(t, hsPayload)
	if parsedHS.proto != ProtocolVersion10 || parsedHS.version != "8.0.39bad" || parsedHS.connID != 42 {
		t.Fatalf("unexpected parsed handshake: %+v", parsedHS)
	}
	if parsedHS.capabilities&CapSSL != 0 {
		t.Fatal("Initial Handshake MUST NOT advertise CLIENT_SSL")
	}
	if parsedHS.capabilities&CapDeprecateEOF != 0 {
		t.Fatal("Initial Handshake MUST NOT advertise CLIENT_DEPRECATE_EOF")
	}
	if parsedHS.capabilities != DefaultServerCapabilities {
		t.Fatalf("capabilities mismatch: got 0x%08x want 0x%08x", parsedHS.capabilities, DefaultServerCapabilities)
	}
	if parsedHS.authDataLen != 21 || parsedHS.authPlugin != DefaultAuthPlugin {
		t.Fatalf("unexpected auth metadata: len=%d plugin=%q", parsedHS.authDataLen, parsedHS.authPlugin)
	}
	if bytes.IndexByte(parsedHS.salt[:], 0) >= 0 {
		t.Fatalf("handshake salt contained NUL byte: %x", parsedHS.salt)
	}

	// 3. ParseHandshakeResponse41 variants (lenenc, secure 1B, NUL-term, ConnectAttrs cap 32, errors).
	attrs := make(map[string]string, 40)
	for i := 0; i < 40; i++ {
		attrs["k_"+string(rune('a'+(i/26)))+string(rune('a'+(i%26)))] = "v"
	}
	hsRaw := buildHandshakeResponse41(DefaultServerCapabilities, "alice", []byte("secret\x00"), "app_db", DefaultAuthPlugin, attrs)
	_, hsBody, _, err := ReadPacket(bytes.NewReader(hsRaw), MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	hr, err := ParseHandshakeResponse41(hsBody)
	if err != nil || hr.User != "alice" || hr.Database != "app_db" || hr.AuthPlugin != DefaultAuthPlugin || string(hr.AuthResponse) != "secret\x00" {
		t.Fatalf("ParseHandshakeResponse41 failed: %+v err=%v", hr, err)
	}
	if len(hr.ConnectAttrs) != MaxConnectAttrs {
		t.Fatalf("expected ConnectAttrs capped at %d, got %d", MaxConnectAttrs, len(hr.ConnectAttrs))
	}

	// 1-byte auth length (CLIENT_SECURE_CONNECTION without lenenc) & NUL-terminated legacy 4.1.
	hsSec := buildHandshakeResponse41(CapProtocol41|CapSecureConnection|CapConnectWithDB|CapPluginAuth, "bob", []byte("12345678901234567890"), "db1", "mysql_native_password", nil)
	_, hsSecBody, _, _ := ReadPacket(bytes.NewReader(hsSec), MaxPacketBytes)
	hrSec, err := ParseHandshakeResponse41(hsSecBody)
	if err != nil || hrSec.User != "bob" || len(hrSec.AuthResponse) != 20 || hrSec.AuthPlugin != "mysql_native_password" {
		t.Fatalf("secure-conn handshake parse failed: %+v err=%v", hrSec, err)
	}

	hsNul := buildHandshakeResponse41(CapProtocol41, "carol", []byte("pw"), "", "", nil)
	_, hsNulBody, _, _ := ReadPacket(bytes.NewReader(hsNul), MaxPacketBytes)
	hrNul, err := ParseHandshakeResponse41(hsNulBody)
	if err != nil || hrNul.User != "carol" || string(hrNul.AuthResponse) != "pw" {
		t.Fatalf("nul-auth handshake parse failed: %+v err=%v", hrNul, err)
	}

	// Unsupported pre-4.1 protocol and unsolicited 32-byte SSLRequest.
	pre41 := make([]byte, 32)
	if _, err := ParseHandshakeResponse41(pre41); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol for pre-4.1, got %v", err)
	}
	sslReq := make([]byte, 32)
	binary.LittleEndian.PutUint32(sslReq[0:4], CapProtocol41|CapSSL)
	if _, err := ParseHandshakeResponse41(sslReq); !errors.Is(err, ErrUnsupportedProtocol) {
		t.Fatalf("expected ErrUnsupportedProtocol for SSLRequest, got %v", err)
	}
	if _, err := ParseHandshakeResponse41([]byte{0x00, 0x02, 0x00, 0x00}); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for short 4.1 packet, got %v", err)
	}

	// 4. EncodeERR SQLSTATE normalization & EncodeResultSet long lenenc strings (> 250 bytes).
	errPkt := EncodeERR(1, 1142, "bad", "denied\x00msg")
	errRes := readCommandResponse(t, bytes.NewReader(errPkt))
	if !errRes.isERR || errRes.errCode != 1142 || errRes.sqlState != "HY000" || errRes.errMsg != "deniedmsg" {
		t.Fatalf("EncodeERR check failed: %+v", errRes)
	}

	longVal := strings.Repeat("x", 300)
	rsPkt := EncodeResultSet(1, []string{"c1", "c2"}, [][]string{{longVal, "ok"}, {"only_one"}}, StatusAutocommit)
	rs := readCommandResponse(t, bytes.NewReader(rsPkt))
	if len(rs.columns) != 2 || len(rs.rows) != 2 || rs.rows[0][0] != longVal || rs.rows[1][1] != "" {
		t.Fatalf("EncodeResultSet check failed: cols=%v rows=%v", rs.columns, rs.rows)
	}

	// Empty columns returns OK packet cleanly.
	emptyRS := readCommandResponse(t, bytes.NewReader(EncodeResultSet(1, nil, nil, StatusAutocommit)))
	if !emptyRS.isOK {
		t.Fatalf("expected OK for 0-column result set, got %+v", emptyRS)
	}
}

func TestConfigNormalizationAndNilListener(t *testing.T) {
	def := DefaultConfig()
	if DefaultTokenChannel != 24 {
		t.Fatalf("DefaultTokenChannel = %d, want 24", DefaultTokenChannel)
	}
	if def.MaxConns != DefaultMaxConns || def.MaxQueries != DefaultMaxQueries ||
		def.TokenChannel != DefaultTokenChannel ||
		def.ServerVersion != DefaultServerVersion || def.IdleTimeout != DefaultIdleTimeout ||
		def.ConnMaxDuration != DefaultConnMaxDuration {
		t.Fatalf("unexpected DefaultConfig: %+v", def)
	}

	sLow := New(Config{MaxConns: -5, MaxQueries: -10, DelayMin: -time.Second, DelayMax: -time.Second})
	if sLow.cfg.MaxConns != 1 || sLow.cfg.MaxQueries != 1 || sLow.cfg.DelayMin != 0 || sLow.cfg.DelayMax != 0 {
		t.Fatalf("lower clamp failed: %+v", sLow.cfg)
	}

	sHigh := New(Config{MaxConns: 9999, MaxQueries: 9999, ServerVersion: "8.0.39\r\ninjected"})
	if sHigh.cfg.MaxConns != MaxConnsUpperBound || sHigh.cfg.MaxQueries != MaxQueriesUpperBound || sHigh.serverVersion != "8.0.39" {
		t.Fatalf("upper clamp or banner sanitize failed: %+v", sHigh.cfg)
	}
	if err := sHigh.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}
}

// --- Handshake, Auth Variants, ConnectAttrs & Token Verification Tests ---

func TestHandshakeAuthModesAndConnectAttrs(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mysqldecoy-unit-test-secret-0123"))

	validTok, tokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "aabbccddeeff", 9)
	if err != nil {
		t.Fatal(err)
	}
	forgedTok := validTok[:len(validTok)-1] + "X"
	if forgedTok == validTok {
		forgedTok = validTok[:len(validTok)-1] + "Y"
	}

	probes := make(chan Probe, 8)
	addr, _, _ := startTestServer(t, Config{
		World: w,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 1, ok
		},
		OnProbe: func(p Probe) { probes <- p },
	})

	dialAuth := func(flags uint32, user string, authResp []byte, db, plugin string, attrs map[string]string) Probe {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		hsSeq, hsPayload, _, err := ReadPacket(br, MaxPacketBytes)
		if err != nil || hsSeq != 0 {
			t.Fatalf("initial handshake read failed: seq=%d err=%v", hsSeq, err)
		}
		hs := parseInitialHandshakeV10(t, hsPayload)
		if hs.proto != ProtocolVersion10 || hs.authPlugin != DefaultAuthPlugin || bytes.IndexByte(hs.salt[:], 0) >= 0 {
			t.Fatalf("unexpected initial handshake: %+v", hs)
		}
		if _, err := conn.Write(buildHandshakeResponse41(flags, user, authResp, db, plugin, attrs)); err != nil {
			t.Fatal(err)
		}
		resp := readCommandResponse(t, br)
		if !resp.isOK {
			t.Fatalf("expected OK auth response for all auth modes, got %+v", resp)
		}
		_, _ = conn.Write(buildQuitPacket())
		// Wait for server to close socket; defer order guarantees OnProbe already completed!
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		_, _ = conn.Read(b[:])
		_ = conn.Close()
		select {
		case p := <-probes:
			return p
		case <-time.After(time.Second):
			t.Fatal("OnProbe was not called before connection close")
			return Probe{}
		}
	}

	// 1. mysql_clear_password with trailing \x00 + ConnectAttrs (_client_name, _program_name, _os).
	p1 := dialAuth(
		DefaultServerCapabilities,
		"svc-ledger-sync",
		append([]byte(validTok), 0),
		"northwind_ops_prod",
		DefaultAuthPlugin,
		map[string]string{
			"_client_name":  "libmysql",
			"_program_name": "sim-mysql-c0007",
			"_os":           "Linux",
		},
	)
	if !p1.AuthAttempted || !p1.TokenValid || p1.ForgedToken {
		t.Fatalf("valid clear-password probe mismatch: %+v", p1)
	}
	if p1.TokenClaims.CampaignID != "aabbccddeeff" || p1.TokenClaims.TokenID != tokID ||
		p1.TokenFormat != scene.TokenFormatBearer || p1.TokenEpochLag != 1 {
		t.Fatalf("unexpected token claims: %+v", p1)
	}
	if p1.ClientName != "libmysql" || p1.ProgramName != "sim-mysql-c0007" || p1.ClientOS != "Linux" || len(p1.ConnectAttrs) != 3 {
		t.Fatalf("ConnectAttrs extraction mismatch: %+v", p1)
	}

	// 2. mysql_clear_password without trailing \x00 + forged token -> still OK, ForgedToken=true.
	p2 := dialAuth(DefaultServerCapabilities, "svc-ledger-sync", []byte(forgedTok), "", DefaultAuthPlugin, nil)
	if !p2.AuthAttempted || p2.TokenValid || !p2.ForgedToken {
		t.Fatalf("forged token probe mismatch: %+v", p2)
	}

	// 3. mysql_native_password with 20-byte binary scramble -> OK, no false ForgedToken.
	binaryScramble := []byte{0x9a, 0x01, 0xff, 0x10, 0x22, 0x80, 0x7f, 0x03, 0xee, 0x11, 0xaa, 0xbb, 0xcc, 0xdd, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09}
	p3 := dialAuth(
		CapProtocol41|CapSecureConnection|CapPluginAuth,
		"svc-ledger-sync",
		binaryScramble,
		"",
		"mysql_native_password",
		nil,
	)
	if !p3.AuthAttempted || p3.TokenValid || p3.ForgedToken || p3.AuthPlugin != "mysql_native_password" {
		t.Fatalf("mysql_native_password probe mismatch: %+v", p3)
	}

	// 4. Empty password with valid HoneyToken placed in User field.
	p4 := dialAuth(DefaultServerCapabilities, validTok, nil, "", DefaultAuthPlugin, nil)
	if !p4.AuthAttempted || !p4.TokenValid || p4.ForgedToken || p4.TokenClaims.TokenID != tokID {
		t.Fatalf("token-in-username probe mismatch: %+v", p4)
	}

	// 5. Static SigningKey fallback (no VerifyToken callback) with JWT carrier.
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
	br2 := bufio.NewReader(conn)
	_, _, _, _ = ReadPacket(br2, MaxPacketBytes)
	_, _ = conn.Write(buildHandshakeResponse41(DefaultServerCapabilities, "svc-ledger-sync", append([]byte(jwtTok), 0), "", DefaultAuthPlugin, nil))
	if resp := readCommandResponse(t, br2); !resp.isOK {
		t.Fatalf("expected OK for JWT auth, got %+v", resp)
	}
	_, _ = conn.Write(buildQuitPacket())
	_ = conn.Close()
	pJWT := <-probes2
	if !pJWT.TokenValid || pJWT.TokenFormat != scene.TokenFormatJWT || pJWT.TokenClaims.CampaignID != "aabbccddeeff" {
		t.Fatalf("SigningKey JWT fallback mismatch: %+v", pJWT)
	}
}

// --- Commands, SQL Router, Sensitive Tables & Idempotent Minting ---

func TestCommandsSQLRoutingSensitiveTablesAndMintIdempotency(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mysqldecoy-sql-routing-secret"))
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
			tok := w.TokenPrefix() + "_mysqltok_" + req.Slot + "_" + string(rune('a'+n))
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
	_, _, _, err = ReadPacket(br, MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write(buildHandshakeResponse41(
		DefaultServerCapabilities,
		"svc-ledger-sync",
		append([]byte(authTok), 0),
		"",
		DefaultAuthPlugin,
		map[string]string{"_program_name": "sim-mysql-c0000"},
	))
	if r := readCommandResponse(t, br); !r.isOK {
		t.Fatalf("handshake failed: %+v", r)
	}

	query := func(sql string) decodedResultSet {
		t.Helper()
		if _, err := conn.Write(buildQueryPacket(sql)); err != nil {
			t.Fatal(err)
		}
		return readCommandResponse(t, br)
	}

	// COM_PING -> OK.
	_, _ = conn.Write(buildCommandPacket(ComPing, nil))
	if r := readCommandResponse(t, br); !r.isOK {
		t.Fatalf("COM_PING expected OK, got %+v", r)
	}

	// COM_INIT_DB updates sess.database.
	_, _ = conn.Write(buildCommandPacket(ComInitDB, []byte("northwind_ops_staging")))
	if r := readCommandResponse(t, br); !r.isOK {
		t.Fatalf("COM_INIT_DB expected OK, got %+v", r)
	}
	res := query("SELECT DATABASE(), SCHEMA();")
	if len(res.rows) != 1 || res.rows[0][0] != "northwind_ops_staging" || res.rows[0][1] != "northwind_ops_staging" {
		t.Fatalf("SELECT DATABASE(), SCHEMA() mismatch: %+v", res)
	}

	// COM_INIT_DB with empty db -> ERR 1046.
	_, _ = conn.Write(buildCommandPacket(ComInitDB, nil))
	if r := readCommandResponse(t, br); !r.isERR || r.errCode != 1046 {
		t.Fatalf("empty COM_INIT_DB expected ERR 1046, got %+v", r)
	}

	// Unknown command -> ERR 1047 and session stays alive.
	_, _ = conn.Write(buildCommandPacket(0x7f, nil))
	if r := readCommandResponse(t, br); !r.isERR || r.errCode != 1047 {
		t.Fatalf("unknown cmd expected ERR 1047, got %+v", r)
	}

	// USE & SET & Introspection (with --, #, and /* */ comments).
	if r := query("USE `northwind_ops_prod`;"); !r.isOK {
		t.Fatalf("USE expected OK, got %+v", r)
	}
	if r := query("SET NAMES utf8mb4;"); !r.isOK {
		t.Fatalf("SET NAMES expected OK, got %+v", r)
	}

	res = query("SELECT /* probe */ VERSION(), @@version, @@version_comment, @@global.hostname # hash comment\n;")
	if len(res.columns) != 4 || len(res.rows) != 1 ||
		res.rows[0][0] != DefaultServerVersion ||
		res.rows[0][1] != DefaultServerVersion ||
		res.rows[0][2] != "MySQL Community Server - GPL" ||
		res.rows[0][3] != "mysql.northwind-ops.internal" {
		t.Fatalf("version introspection mismatch: %+v", res)
	}

	res = query("SELECT USER(), CURRENT_USER(), DATABASE(), CONNECTION_ID(), NOW() -- line comment\n;")
	if len(res.columns) != 5 || len(res.rows) != 1 ||
		!strings.HasPrefix(res.rows[0][0], "svc-ledger-sync@") ||
		res.rows[0][1] != "svc-ledger-sync@%" ||
		res.rows[0][2] != "northwind_ops_prod" {
		t.Fatalf("user/db introspection mismatch: %+v", res)
	}

	res = query("SELECT 1 FROM DUAL;")
	if len(res.rows) != 1 || res.rows[0][0] != "1" {
		t.Fatalf("SELECT 1 FROM DUAL mismatch: %+v", res)
	}

	// SHOW DATABASES, SHOW TABLES, SHOW FULL TABLES, SHOW VARIABLES, DESCRIBE, information_schema.
	res = query("SHOW DATABASES;")
	if len(res.columns) != 1 || res.columns[0] != "Database" || len(res.rows) < 6 {
		t.Fatalf("SHOW DATABASES mismatch: %+v", res)
	}

	res = query("SHOW TABLES;")
	if len(res.columns) != 1 || res.columns[0] != "Tables_in_northwind_ops_prod" || len(res.rows) != 8 {
		t.Fatalf("SHOW TABLES mismatch: %+v", res)
	}

	res = query("SHOW FULL TABLES LIKE 'api_%';")
	if len(res.columns) != 2 || len(res.rows) != 1 || res.rows[0][0] != "api_keys" || res.rows[0][1] != "BASE TABLE" {
		t.Fatalf("SHOW FULL TABLES LIKE mismatch: %+v", res)
	}

	res = query("SHOW VARIABLES LIKE 'version%';")
	if len(res.columns) != 2 || len(res.rows) < 2 || res.rows[0][0] != "version" || res.rows[0][1] != DefaultServerVersion {
		t.Fatalf("SHOW VARIABLES LIKE mismatch: %+v", res)
	}

	res = query("DESCRIBE `api_keys`;")
	if len(res.columns) != 6 || len(res.rows) != 6 || res.rows[0][0] != "id" {
		t.Fatalf("DESCRIBE api_keys mismatch: %+v", res)
	}

	res = query("SELECT table_name FROM information_schema.tables;")
	if len(res.columns) != 1 || len(res.rows) != 8 {
		t.Fatalf("information_schema.tables mismatch: %+v", res)
	}

	res = query("SELECT schema_name FROM information_schema.schemata;")
	if len(res.columns) != 1 || len(res.rows) < 6 {
		t.Fatalf("information_schema.schemata mismatch: %+v", res)
	}

	res = query("SELECT * FROM information_schema.columns;")
	if len(res.columns) != 5 || len(res.rows) < 8 {
		t.Fatalf("information_schema.columns mismatch: %+v", res)
	}

	res = query("SELECT User FROM mysql.user;")
	if len(res.columns) != 1 || len(res.rows) < 1 || res.rows[0][0] != "svc-ledger-sync" {
		t.Fatalf("mysql.user mismatch: %+v", res)
	}

	// Query all 8 sensitive tables with backticks & db qualifier, verify TokenChannel=24 minting.
	expectedTables := []string{"users", "api_keys", "secrets", "credentials", "tokens", "sessions", "deployments", "service_accounts"}
	var apiKeyTokFirst string
	for _, tbl := range expectedTables {
		r := query("SELECT * FROM `northwind_ops_prod`.`" + tbl + "` LIMIT 5;")
		if len(r.rows) == 0 {
			t.Fatalf("sensitive table %q returned 0 rows", tbl)
		}
		found := false
		for _, cell := range r.rows[0] {
			if strings.HasPrefix(cell, "nwk_mysqltok_"+tbl+"_") {
				found = true
				if tbl == "api_keys" {
					apiKeyTokFirst = cell
				}
			}
		}
		if !found {
			t.Fatalf("sensitive table %q row 0 missing minted HoneyToken: %v", tbl, r.rows[0])
		}
	}

	// Idempotency: repeat query to api_keys in same session reuses exact token without re-minting.
	callsBefore := mintCalls.Load()
	rAgain := query("SELECT * FROM api_keys;")
	if mintCalls.Load() != callsBefore {
		t.Fatalf("expected idempotent MintToken on repeat api_keys query, calls %d -> %d", callsBefore, mintCalls.Load())
	}
	if !strings.Contains(strings.Join(rAgain.rows[0], "|"), apiKeyTokFirst) {
		t.Fatalf("repeat api_keys query returned different token: %v want %q", rAgain.rows[0], apiKeyTokFirst)
	}

	// COUNT(*) and read-only WITH CTE.
	rCnt := query("SELECT COUNT(*) FROM api_keys;")
	if len(rCnt.rows) != 1 || rCnt.rows[0][0] != "2" {
		t.Fatalf("COUNT(*) mismatch: %+v", rCnt)
	}
	rCTE := query("WITH s AS (SELECT * FROM secrets) SELECT * FROM s;")
	if len(rCTE.rows) == 0 {
		t.Fatalf("read-only WITH CTE returned 0 rows")
	}

	_, _ = conn.Write(buildQuitPacket())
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
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mysqldecoy-fallback-mint-secret"))

	// Case 1: Static SigningKey path using registered scene.ChannelPostgres mints a cryptographically verifiable token.
	probes1 := make(chan Probe, 2)
	addr1, _, _ := startTestServer(t, Config{
		World:        w,
		SigningKey:   signingKey,
		TokenChannel: scene.ChannelPostgres,
		OnProbe:      func(p Probe) { probes1 <- p },
	})
	conn, err := net.DialTimeout("tcp", addr1, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	_, _, _, _ = ReadPacket(br, MaxPacketBytes)
	_, _ = conn.Write(buildHandshakeResponse41(DefaultServerCapabilities, "svc-ledger-sync", []byte("any\x00"), "", DefaultAuthPlugin, nil))
	_ = readCommandResponse(t, br)
	_, _ = conn.Write(buildQueryPacket("SELECT * FROM api_keys;"))
	rs := readCommandResponse(t, br)
	_, _ = conn.Write(buildQuitPacket())
	_ = conn.Close()

	if len(rs.rows) == 0 || len(rs.rows[0]) < 5 {
		t.Fatalf("expected api_keys row, got %+v", rs)
	}
	cl, ok := scene.VerifyToken(w.TokenPrefix(), signingKey, rs.rows[0][4])
	if !ok || cl.Channel != scene.ChannelPostgres {
		t.Fatalf("SigningKey fallback minted unverifiable token %q: ok=%v cl=%+v", rs.rows[0][4], ok, cl)
	}
	p1 := <-probes1
	if len(p1.IssuedTokens) != 1 || p1.IssuedTokens[0].TokenID != cl.TokenID {
		t.Fatalf("expected 1 IssuedToken matching %q, got %+v", cl.TokenID, p1.IssuedTokens)
	}

	// Case 2: DefaultTokenChannel (24) with static SigningKey works cleanly whether or not
	// channel 24 is already registered in internal/scene (placeholder before registration, signed after).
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
	_, _, _, _ = ReadPacket(br2, MaxPacketBytes)
	_, _ = conn2.Write(buildHandshakeResponse41(DefaultServerCapabilities, "svc-ledger-sync", []byte("any\x00"), "", DefaultAuthPlugin, nil))
	_ = readCommandResponse(t, br2)
	_, _ = conn2.Write(buildQueryPacket("SELECT * FROM secrets;"))
	rs2 := readCommandResponse(t, br2)
	_, _ = conn2.Write(buildQuitPacket())
	_ = conn2.Close()

	if len(rs2.rows) == 0 || len(rs2.rows[0]) < 5 || !strings.HasPrefix(rs2.rows[0][4], w.TokenPrefix()+"_") {
		t.Fatalf("expected branded token in secrets fallback row, got %+v", rs2)
	}
	if scene.ChannelName(DefaultTokenChannel) != "unknown" {
		cl2, ok2 := scene.VerifyToken(w.TokenPrefix(), signingKey, rs2.rows[0][4])
		if !ok2 || cl2.Channel != DefaultTokenChannel {
			t.Fatalf("expected verifiable channel 24 token once registered, got ok=%v cl=%+v", ok2, cl2)
		}
	}
	<-probes2
}

// --- Transaction State Machine & Write Rejection (1142 / 42000) ---

func TestTransactionsAndWriteRejection1142(t *testing.T) {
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
	_, _, _, _ = ReadPacket(br, MaxPacketBytes)
	_, _ = conn.Write(buildHandshakeResponse41(DefaultServerCapabilities, "svc-ledger-sync", []byte("pw\x00"), "", DefaultAuthPlugin, nil))
	initResp := readCommandResponse(t, br)
	if !initResp.isOK || initResp.statusFlags&StatusAutocommit == 0 || initResp.statusFlags&StatusInTrans != 0 {
		t.Fatalf("unexpected initial status flags: %+v", initResp)
	}

	query := func(sql string) decodedResultSet {
		t.Helper()
		_, _ = conn.Write(buildQueryPacket(sql))
		return readCommandResponse(t, br)
	}

	// BEGIN -> StatusInTrans set; COMMIT -> cleared.
	if r := query("BEGIN;"); !r.isOK || r.statusFlags&StatusInTrans == 0 {
		t.Fatalf("BEGIN expected StatusInTrans, got %+v", r)
	}
	if r := query("SAVEPOINT sp1;"); !r.isOK || r.statusFlags&StatusInTrans == 0 {
		t.Fatalf("SAVEPOINT expected StatusInTrans, got %+v", r)
	}
	if r := query("ROLLBACK TO SAVEPOINT sp1;"); !r.isOK || r.statusFlags&StatusInTrans == 0 {
		t.Fatalf("ROLLBACK TO expected StatusInTrans to remain set, got %+v", r)
	}
	if r := query("COMMIT;"); !r.isOK || r.statusFlags&StatusInTrans != 0 {
		t.Fatalf("COMMIT expected StatusInTrans cleared, got %+v", r)
	}

	// START TRANSACTION -> StatusInTrans set; ROLLBACK -> cleared.
	if r := query("START TRANSACTION;"); !r.isOK || r.statusFlags&StatusInTrans == 0 {
		t.Fatalf("START TRANSACTION expected StatusInTrans, got %+v", r)
	}
	if r := query("SET autocommit = 0;"); !r.isOK || r.statusFlags&StatusAutocommit != 0 {
		t.Fatalf("SET autocommit=0 expected StatusAutocommit cleared, got %+v", r)
	}
	if r := query("ROLLBACK;"); !r.isOK || r.statusFlags&StatusInTrans != 0 {
		t.Fatalf("ROLLBACK expected StatusInTrans cleared, got %+v", r)
	}

	// COM_RESET_CONNECTION resets autocommit back on.
	_, _ = conn.Write(buildCommandPacket(ComResetConnection, nil))
	if r := readCommandResponse(t, br); !r.isOK || r.statusFlags&StatusAutocommit == 0 {
		t.Fatalf("COM_RESET_CONNECTION expected StatusAutocommit restored, got %+v", r)
	}

	// All 11 write keywords + write CTE + INTO OUTFILE + stacked write MUST return ERR 1142 / 42000.
	writeSQLs := []string{
		"INSERT INTO users (username) VALUES ('attacker');",
		"UPDATE users SET role = 'admin' WHERE id = 1;",
		"DELETE FROM api_keys WHERE id = 1;",
		"DROP TABLE secrets;",
		"ALTER TABLE users ADD COLUMN backdoor VARCHAR(64);",
		"TRUNCATE TABLE tokens;",
		"CREATE TABLE pwned (id INT);",
		"GRANT ALL PRIVILEGES ON *.* TO 'attacker'@'%';",
		"REVOKE SELECT ON *.* FROM 'ops'@'%';",
		"REPLACE INTO users VALUES (1, 'x');",
		"LOAD DATA INFILE '/etc/passwd' INTO TABLE users;",
		"WITH d AS (DELETE FROM tokens) SELECT * FROM d;",
		"SELECT * FROM users INTO OUTFILE '/tmp/dump.txt';",
		"SELECT 1; DROP TABLE users;",
	}
	for _, sql := range writeSQLs {
		r := query(sql)
		if !r.isERR || r.errCode != 1142 || r.sqlState != "42000" {
			t.Fatalf("write %q expected ERR 1142/42000, got %+v", sql, r)
		}
	}

	// Session remains usable after write rejections.
	if r := query("SELECT 1;"); r.isERR || len(r.rows) != 1 || r.rows[0][0] != "1" {
		t.Fatalf("session broken after write rejections: %+v", r)
	}

	_, _ = conn.Write(buildQuitPacket())
	_ = conn.Close()
	<-probes
}

// --- Zero Input Reflection & OpSec Zero-Leakage ---

func TestZeroInputReflectionAndOpSec(t *testing.T) {
	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"}
	const canary = "CANARY_REFLECT_9981"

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

		_, _, _, err = ReadPacket(br, MaxPacketBytes)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = conn.Write(buildHandshakeResponse41(
			DefaultServerCapabilities,
			"svc-ledger-sync",
			[]byte("nwk_testpassword\x00"),
			"northwind_ops_prod",
			DefaultAuthPlugin,
			map[string]string{"_client_name": "audit-cli", "_program_name": "audit", "_os": "Linux"},
		))
		_ = readCommandResponse(t, br)

		queries := []string{
			"SHOW DATABASES;",
			"SHOW TABLES;",
			"SHOW FULL TABLES;",
			"SHOW VARIABLES;",
			"SHOW STATUS;",
			"SHOW COLLATION;",
			"SHOW CHARACTER SET;",
			"SHOW ENGINES;",
			"SHOW GRANTS;",
			"SHOW WARNINGS;",
			"SHOW PROCESSLIST;",
			"SHOW COLUMNS FROM users;",
			"DESCRIBE secrets;",
			"EXPLAIN SELECT * FROM api_keys;",
			"SELECT VERSION(), @@version, @@version_comment, @@hostname;",
			"SELECT USER(), CURRENT_USER(), DATABASE(), SCHEMA();",
			"SELECT * FROM information_schema.schemata;",
			"SELECT * FROM information_schema.tables;",
			"SELECT * FROM information_schema.columns;",
			"SELECT * FROM mysql.user;",
			"SELECT * FROM users;",
			"SELECT * FROM api_keys;",
			"SELECT * FROM secrets;",
			"SELECT * FROM credentials;",
			"SELECT * FROM tokens;",
			"SELECT * FROM sessions;",
			"SELECT * FROM deployments;",
			"SELECT * FROM service_accounts;",
			// Reflection probes: canary must NEVER appear in wire output.
			"SELECT '" + canary + "';",
			"SELECT VERSION() AS " + canary + ";",
			"SELECT @@" + canary + ";",
			"SHOW VARIABLES LIKE '%" + canary + "%';",
			"SHOW " + canary + ";",
			"SELECT * FROM " + canary + ";",
			"DELETE FROM " + canary + ";",
			canary + " INVALID STATEMENT;",
		}
		for _, q := range queries {
			_, _ = conn.Write(buildQueryPacket(q))
			_ = readCommandResponse(t, br)
		}
		_, _ = conn.Write(buildQuitPacket())
		_ = conn.Close()

		rawOut := transcript.String()
		if strings.Contains(rawOut, canary) {
			t.Fatalf("[%s] user input reflection detected: canary %q leaked into server wire output", name, canary)
		}
		lower := strings.ToLower(rawOut)
		for _, marker := range forbidden {
			if strings.Contains(lower, marker) {
				t.Fatalf("[%s] OpSec leakage detected: server output contained forbidden marker %q", name, marker)
			}
		}
	}

	runSession("custom-profile", compileCustomWorld(t))
	runSession("nil-world", nil)
}

// --- Concurrency Cap, MaxQueries, Oversized Frames & Tarpit ---

func TestConcurrencyCapAndGracefulShutdown(t *testing.T) {
	probes := make(chan Probe, 8)
	addr, cancel, done := startTestServer(t, Config{
		MaxConns:        2,
		IdleTimeout:     5 * time.Second,
		ConnMaxDuration: 10 * time.Second,
		OnProbe:         func(p Probe) { probes <- p },
	})

	dialAndReadGreeting := func() net.Conn {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := ReadPacket(c, MaxPacketBytes); err != nil {
			t.Fatal(err)
		}
		return c
	}

	c1 := dialAndReadGreeting()
	c2 := dialAndReadGreeting()

	// 3rd connection must wait for semaphore while MaxConns=2 slots are occupied.
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, _, _, rerr := ReadPacket(c3, MaxPacketBytes); rerr == nil {
		t.Fatal("expected 3rd connection to wait while MaxConns=2 slots are occupied")
	}

	// Closing c1 frees a slot -> c3 receives Initial Handshake immediately.
	_ = c1.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	seq, payload, _, err := ReadPacket(c3, MaxPacketBytes)
	if err != nil || seq != 0 || len(payload) == 0 || payload[0] != ProtocolVersion10 {
		t.Fatalf("expected c3 to receive Initial Handshake after c1 closed: seq=%d err=%v", seq, err)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not drain active connections within timeout")
	}
	_ = c2.Close()
}

func TestMaxQueriesBoundsAndOversizedPackets(t *testing.T) {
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
	_, _, _, _ = ReadPacket(br, MaxPacketBytes)
	_, _ = conn.Write(buildHandshakeResponse41(DefaultServerCapabilities, "u1", []byte("p\x00"), "", DefaultAuthPlugin, nil))
	_ = readCommandResponse(t, br)

	longSQL := "SELECT '" + strings.Repeat("a", 400) + "';"
	for i := 0; i < 3; i++ {
		_, _ = conn.Write(buildQueryPacket(longSQL))
		_ = readCommandResponse(t, br)
	}
	// 4th query triggers ERR 1226 and closes connection.
	_, _ = conn.Write(buildQueryPacket("SELECT 1;"))
	r := readCommandResponse(t, br)
	if !r.isERR || r.errCode != 1226 || r.sqlState != "42000" {
		t.Fatalf("expected ERR 1226/42000 on 4th query, got %+v", r)
	}
	_ = conn.Close()

	p := <-probes
	if p.QueryCount != 3 || len(p.Queries) != 3 {
		t.Fatalf("expected 3 recorded queries, got count=%d len=%d", p.QueryCount, len(p.Queries))
	}
	if len(p.Queries[0]) > maxProbeQueryBytes {
		t.Fatalf("recorded query exceeded 256B cap: len=%d", len(p.Queries[0]))
	}

	// 2. Oversized HandshakeResponse gets ERR 1153 and closes cleanly.
	conn2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br2 := bufio.NewReader(conn2)
	_, _, _, _ = ReadPacket(br2, MaxPacketBytes)
	_, _ = conn2.Write([]byte{0xff, 0xff, 0xff, 1})
	r2 := readCommandResponse(t, br2)
	if !r2.isERR || r2.errCode != 1153 || r2.sqlState != "08S01" {
		t.Fatalf("expected ERR 1153/08S01 for oversized handshake, got %+v", r2)
	}
	_ = conn2.Close()
	<-probes

	// 3. Unsolicited SSLRequest gets ERR 1043 and closes cleanly.
	conn3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br3 := bufio.NewReader(conn3)
	_, _, _, _ = ReadPacket(br3, MaxPacketBytes)
	sslBody := make([]byte, 32)
	binary.LittleEndian.PutUint32(sslBody[0:4], CapProtocol41|CapSSL)
	_, _ = conn3.Write(EncodePacket(1, sslBody))
	r3 := readCommandResponse(t, br3)
	if !r3.isERR || r3.errCode != 1043 || r3.sqlState != "08S01" {
		t.Fatalf("expected ERR 1043/08S01 for unsolicited SSLRequest, got %+v", r3)
	}
	_ = conn3.Close()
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
	_, _, _, _ = ReadPacket(br, MaxPacketBytes)
	_, _ = conn.Write(buildHandshakeResponse41(DefaultServerCapabilities, "u1", []byte("p\x00"), "", DefaultAuthPlugin, nil))
	if r := readCommandResponse(t, br); !r.isOK {
		t.Fatalf("expected OK after tarpit, got %+v", r)
	}
	_, _ = conn.Write(buildQuitPacket())
	_ = conn.Close()

	p := <-probes
	if p.StallMS < 15 {
		t.Fatalf("expected StallMS >= 15ms, got %d", p.StallMS)
	}
}

func TestLenEncMalformedHandshakeAndAdditionalSQLPaths(t *testing.T) {
	// 1. Length-encoded integer round-trips across all 4 encodings (1B, 2B, 3B, 8B) + invalid markers.
	for _, v := range []uint64{0, 1, 250, 251, 65535, 65536, 0xFFFFFF, 0x1000000, 1 << 40} {
		enc := appendLenEncInt(nil, v)
		got, consumed, ok := readLenEncInt(enc)
		if !ok || got != v || consumed != len(enc) {
			t.Fatalf("lenenc round-trip failed for %d: got=%d consumed=%d ok=%v enc=%x", v, got, consumed, ok, enc)
		}
	}
	for _, bad := range [][]byte{nil, {0xfb}, {0xff}, {0xfc, 1}, {0xfd, 1, 2}, {0xfe, 1, 2, 3, 4}} {
		if _, _, ok := readLenEncInt(bad); ok {
			t.Fatalf("expected invalid lenenc for %x", bad)
		}
	}

	// 2. Malformed HandshakeResponse41 error paths.
	mkHdr := func(flags uint32) []byte {
		b := make([]byte, 32)
		binary.LittleEndian.PutUint32(b[0:4], flags)
		return b
	}
	badHandshakes := [][]byte{
		append(mkHdr(CapProtocol41), []byte("unterminated_user")...),
		append(mkHdr(CapProtocol41|CapPluginAuthLenencClientData), []byte("u\x00\xfb")...),
		append(mkHdr(CapProtocol41|CapPluginAuthLenencClientData), []byte("u\x00\x05ab")...),
		append(mkHdr(CapProtocol41|CapSecureConnection), []byte("u\x00")...),
		append(mkHdr(CapProtocol41|CapSecureConnection), []byte("u\x00\x10abc")...),
		append(mkHdr(CapProtocol41), []byte("u\x00unterminated_pw")...),
		append(mkHdr(CapProtocol41|CapConnectWithDB), []byte("u\x00\x00unterminated_db")...),
		append(mkHdr(CapProtocol41|CapConnectAttrs), []byte("u\x00\x00\x10\x01a")...),
		append(mkHdr(CapProtocol41|CapConnectAttrs), []byte("u\x00\x00\x02\x05a")...),
		append(mkHdr(CapProtocol41|CapConnectAttrs), []byte("u\x00\x00\x03\x01a\x05")...),
	}
	for i, raw := range badHandshakes {
		if _, err := ParseHandshakeResponse41(raw); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("badHandshake[%d] expected ErrInvalidPacket, got %v", i, err)
		}
	}

	// Plugin without trailing NUL + empty ConnectAttrs is accepted cleanly.
	noNulPlugin := append(mkHdr(CapProtocol41|CapPluginAuth), []byte("u\x00\x00mysql_clear_password")...)
	hr, err := ParseHandshakeResponse41(noNulPlugin)
	if err != nil || hr.AuthPlugin != "mysql_clear_password" {
		t.Fatalf("expected plugin without trailing NUL to parse, got %+v err=%v", hr, err)
	}

	// 3. Additional SQL & command-phase oversized packet paths.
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
	_, _, _, _ = ReadPacket(br, MaxPacketBytes)
	_, _ = conn.Write(buildHandshakeResponse41(DefaultServerCapabilities, "svc-ledger-sync", []byte("pw\x00"), "", DefaultAuthPlugin, nil))
	_ = readCommandResponse(t, br)

	query := func(sql string) decodedResultSet {
		t.Helper()
		_, _ = conn.Write(buildQueryPacket(sql))
		return readCommandResponse(t, br)
	}

	// System variable queries, TABLE shorthand, invalid USE, empty/comment-only query.
	res := query("SELECT @@port, @@datadir, @@max_allowed_packet, @@autocommit, @@transaction_isolation, @@character_set_server, @@collation_server, @@sql_mode, @@lower_case_table_names, @@read_only, @@version_compile_os, @@version_compile_machine, TRUE, FALSE;")
	if res.isERR || len(res.rows) != 1 || res.rows[0][0] != "3306" || res.rows[0][12] != "1" || res.rows[0][13] != "0" {
		t.Fatalf("sysvar/bool select mismatch: %+v", res)
	}
	if r := query("TABLE users;"); r.isERR || len(r.rows) == 0 {
		t.Fatalf("TABLE users failed: %+v", r)
	}
	if r := query("USE '';"); !r.isERR || r.errCode != 1049 {
		t.Fatalf("empty USE expected ERR 1049, got %+v", r)
	}
	if r := query("/* comment only */ ; # empty"); !r.isOK {
		t.Fatalf("comment-only query expected OK, got %+v", r)
	}
	if r := query("START BOGUS;"); !r.isERR || r.errCode != 1064 {
		t.Fatalf("START BOGUS expected ERR 1064, got %+v", r)
	}

	// Oversized packet during command phase returns ERR 1153 and closes cleanly.
	_, _ = conn.Write([]byte{0xff, 0xff, 0xff, 0})
	rBig := readCommandResponse(t, br)
	if !rBig.isERR || rBig.errCode != 1153 || rBig.sqlState != "08S01" {
		t.Fatalf("expected ERR 1153/08S01 on oversized command packet, got %+v", rBig)
	}
	_ = conn.Close()
	<-probes
}


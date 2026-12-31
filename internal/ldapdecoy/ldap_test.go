package ldapdecoy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"math"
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

func startTestServer(t *testing.T, cfg Config) (addr string, cancel context.CancelFunc, done chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen failed: %v", err)
	}
	srv := New(cfg)
	ctx, cancelFn := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		if serr := srv.Serve(ctx, ln); serr != nil {
			t.Errorf("Serve returned error: %v", serr)
		}
	}()
	t.Cleanup(func() {
		cancelFn()
		_ = ln.Close()
		select {
		case <-doneCh:
		case <-time.After(3 * time.Second):
			t.Errorf("ldapdecoy server did not shut down cleanly")
		}
	})
	return ln.Addr().String(), cancelFn, doneCh
}

func buildNestedSequence(depth int) []byte {
	cur := []byte{}
	for i := 0; i < depth; i++ {
		cur = EncodeTLV(TagSequence, cur)
	}
	return cur
}

func attrValues(entry *SearchResultEntry, name string) []string {
	if entry == nil {
		return nil
	}
	for _, a := range entry.Attributes {
		if strings.EqualFold(a.Type, name) {
			return a.Values
		}
	}
	return nil
}

// --- BER Codec, Bounds & Filter Parser Tests ---

func TestBEREncodingAndPreAllocSecurityLimits(t *testing.T) {
	// 1. Signed integer round-trip across boundary encodings.
	for _, v := range []int64{0, 1, 127, 128, 255, 256, 32767, 32768, 65535, math.MaxInt32, -1, -128, -129, -32768, -32769} {
		enc := EncodeInteger(v)
		elem, err := DecodeBER(enc)
		if err != nil || elem.Tag != TagInteger {
			t.Fatalf("DecodeBER(EncodeInteger(%d)) failed: elem=%+v err=%v", v, elem, err)
		}
		got, err := decodeBERInt(elem.Value)
		if err != nil || got != v {
			t.Fatalf("int round-trip mismatch for %d: got=%d err=%v enc=%x", v, got, err, enc)
		}
	}

	// 2. Definite length encodings (short <128, 1-byte long 128..255, 2-byte long >=256).
	for _, sz := range []int{0, 1, 127, 128, 255, 256, 1024} {
		payload := bytes.Repeat([]byte{'a'}, sz)
		enc := EncodeOctetBytes(payload)
		elem, err := DecodeBER(enc)
		if err != nil || elem.Tag != TagOctetString || len(elem.Value) != sz {
			t.Fatalf("octet length %d round-trip failed: len=%d err=%v", sz, len(elem.Value), err)
		}
	}

	// 3. Non-minimal definite long-form length (0x81 0x05 and 0x84 0x00 0x00 0x00 0x05) is valid BER.
	unbindBody := []byte{0x02, 0x01, 0x07, AppUnbindRequest, 0x00}
	for _, raw := range [][]byte{
		append([]byte{TagSequence, 0x81, byte(len(unbindBody))}, unbindBody...),
		append([]byte{TagSequence, 0x84, 0x00, 0x00, 0x00, byte(len(unbindBody))}, unbindBody...),
	} {
		msg, n, err := ReadMessage(bytes.NewReader(raw), MaxPacketBytes)
		if err != nil || n != len(raw) || msg.MessageID != 7 || msg.OpTag != AppUnbindRequest {
			t.Fatalf("non-minimal definite length failed: msg=%+v n=%d err=%v", msg, n, err)
		}
	}

	// 4. Indefinite length (0x80) rejected immediately at top-level and nested.
	if _, n, err := ReadMessage(bytes.NewReader([]byte{TagSequence, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}), MaxPacketBytes); !errors.Is(err, ErrIndefiniteLength) || n != 2 {
		t.Fatalf("top-level 0x80: expected ErrIndefiniteLength with n=2, got n=%d err=%v", n, err)
	}
	nestedIndef := EncodeTLV(TagSequence, []byte{0x02, 0x01, 0x01, AppBindRequest, 0x80, 0x00, 0x00})
	if _, _, err := ReadMessage(bytes.NewReader(nestedIndef), MaxPacketBytes); !errors.Is(err, ErrIndefiniteLength) {
		t.Fatalf("nested 0x80: expected ErrIndefiniteLength, got %v", err)
	}

	// 5. Length-of-length numOctets > 4 (0x85..0xFE) and reserved 0xFF rejected before allocation.
	for _, lenByte := range []byte{0x85, 0x88, 0xFE, 0xFF} {
		raw := []byte{TagSequence, lenByte, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00}
		if _, n, err := ReadMessage(bytes.NewReader(raw), MaxPacketBytes); !errors.Is(err, ErrProtocol) || n != 2 {
			t.Fatalf("lenByte=0x%02x: expected ErrProtocol with n=2, got n=%d err=%v", lenByte, n, err)
		}
	}

	// 6. Pre-allocation OOM guard: huge 4-byte length rejected with ErrPacketTooLarge reading only 6 header bytes.
	hugeHeader := []byte{TagSequence, 0x84, 0x7F, 0xFF, 0xFF, 0xFF}
	if _, n, err := ReadMessage(bytes.NewReader(hugeHeader), MaxPacketBytes); !errors.Is(err, ErrPacketTooLarge) || n != 6 {
		t.Fatalf("huge header: expected ErrPacketTooLarge with n=6, got n=%d err=%v", n, err)
	}
	// Exact boundary: header(4) + valLen(32768) = 32772 > MaxPacketBytes(32768).
	justOver := []byte{TagSequence, 0x82, 0x80, 0x00}
	if _, n, err := ReadMessage(bytes.NewReader(justOver), MaxPacketBytes); !errors.Is(err, ErrPacketTooLarge) || n != 4 {
		t.Fatalf("just-over header: expected ErrPacketTooLarge with n=4, got n=%d err=%v", n, err)
	}
	// Custom small maxBytes enforcement.
	smallMsg := EncodeSimpleBindRequest(1, "cn=admin,dc=corp,dc=internal", "secret")
	if _, _, err := ReadMessage(bytes.NewReader(smallMsg), 8); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("small maxBytes expected ErrPacketTooLarge, got %v", err)
	}
	if _, _, err := ReadMessage(bytes.NewReader(smallMsg), 1); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("maxBytes=1 expected ErrPacketTooLarge, got %v", err)
	}

	// 7. Recursion depth limit (MaxBERDepth=8): depth 8 succeeds, depth 9 returns ErrBERDepthExceeded.
	if _, err := DecodeBER(buildNestedSequence(MaxBERDepth)); err != nil {
		t.Fatalf("DecodeBER depth=%d failed: %v", MaxBERDepth, err)
	}
	if _, err := DecodeBER(buildNestedSequence(MaxBERDepth + 1)); !errors.Is(err, ErrBERDepthExceeded) {
		t.Fatalf("DecodeBER depth=%d expected ErrBERDepthExceeded, got %v", MaxBERDepth+1, err)
	}
	// ReadMessage with deeply nested protocolOp (> MaxBERDepth).
	deepInMsg := EncodeLDAPMessage(1, buildNestedSequence(MaxBERDepth))
	if _, _, err := ReadMessage(bytes.NewReader(deepInMsg), MaxPacketBytes); !errors.Is(err, ErrBERDepthExceeded) {
		t.Fatalf("ReadMessage deep nesting expected ErrBERDepthExceeded, got %v", err)
	}

	// 8. Element count limit (MaxBERElements=256).
	var manyNulls bytes.Buffer
	for i := 0; i < MaxBERElements+10; i++ {
		manyNulls.Write([]byte{TagNull, 0x00})
	}
	tooManyElems := EncodeTLV(TagSequence, manyNulls.Bytes())
	if _, err := DecodeBER(tooManyElems); !errors.Is(err, ErrProtocol) {
		t.Fatalf("DecodeBER >MaxBERElements expected ErrProtocol, got %v", err)
	}

	// 9. DN > MaxDNBytes and Password > MaxPasswordBytes rejected.
	longDN := strings.Repeat("a", MaxDNBytes+1)
	if _, _, err := ReadMessage(bytes.NewReader(EncodeSimpleBindRequest(1, longDN, "pw")), MaxPacketBytes); !errors.Is(err, ErrProtocol) {
		t.Fatalf("long DN expected ErrProtocol, got %v", err)
	}
	longPass := strings.Repeat("p", MaxPasswordBytes+1)
	if _, _, err := ReadMessage(bytes.NewReader(EncodeSimpleBindRequest(1, "cn=u", longPass)), MaxPacketBytes); !errors.Is(err, ErrProtocol) {
		t.Fatalf("long password expected ErrProtocol, got %v", err)
	}

	// 10. Nil reader, clean EOF, truncated header/length/body, bad outer tag.
	if _, _, err := ReadMessage(nil, MaxPacketBytes); !errors.Is(err, ErrProtocol) {
		t.Fatalf("nil reader expected ErrProtocol, got %v", err)
	}
	if _, n, err := ReadMessage(bytes.NewReader(nil), MaxPacketBytes); !errors.Is(err, io.EOF) || n != 0 {
		t.Fatalf("empty reader expected io.EOF n=0, got n=%d err=%v", n, err)
	}
	for _, bad := range [][]byte{
		{TagSequence},
		{TagOctetString, 0x01, 0x00},
		{TagSequence, 0x00},
		{TagSequence, 0x82, 0x00},
		{TagSequence, 0x05, 0x02, 0x01},
	} {
		if _, _, err := ReadMessage(bytes.NewReader(bad), MaxPacketBytes); !errors.Is(err, ErrProtocol) {
			t.Fatalf("malformed input %x expected ErrProtocol, got %v", bad, err)
		}
	}
}

func TestSearchFilterRenderingAndControls(t *testing.T) {
	// Complex composite filter: (&(|(cn=svc*)(uid>=100)(!(description<=old)))(mail~=ops@corp)(objectClass=*)(cn:dn:caseIgnoreMatch:=admin))
	subFilter := appendTLVParts(nil, filterTagSubstrings,
		EncodeOctetString("cn"),
		EncodeSequence(
			EncodeTLV(0x80, []byte("svc")),
			EncodeTLV(0x81, []byte("ledger")),
			EncodeTLV(0x82, []byte("sync")),
		),
	)
	geFilter := appendTLVParts(nil, filterTagGreaterEq, EncodeOctetString("uid"), EncodeOctetString("100"))
	leFilter := appendTLVParts(nil, filterTagLessEq, EncodeOctetString("description"), EncodeOctetString("old"))
	notFilter := appendTLVParts(nil, filterTagNot, leFilter)
	orFilter := appendTLVParts(nil, filterTagOr, subFilter, geFilter, notFilter)
	approxFilter := appendTLVParts(nil, filterTagApprox, EncodeOctetString("mail"), EncodeOctetString("ops@corp"))
	presentFilter := EncodeFilterPresent("objectClass")
	extFilter := appendTLVParts(nil, filterTagExtensible,
		EncodeTLV(0x81, []byte("2.5.13.2")),
		EncodeTLV(0x82, []byte("cn")),
		EncodeTLV(0x83, []byte("admin")),
		EncodeTLV(0x84, []byte{0xFF}),
	)
	andFilter := appendTLVParts(nil, filterTagAnd, orFilter, approxFilter, presentFilter, extFilter)

	// Attach optional LDAPMessage [0] Controls (0xA0).
	searchOp := appendTLVParts(nil, AppSearchRequest,
		EncodeOctetString("dc=northwind-ops,dc=internal"),
		EncodeEnumerated(ScopeWholeSubtree),
		EncodeEnumerated(0),
		EncodeInteger(10),
		EncodeInteger(5),
		EncodeBoolean(false),
		andFilter,
		EncodeSequence(EncodeOctetString("cn"), EncodeOctetString("description")),
	)
	ctrl := EncodeTLV(ctxTagControls, EncodeSequence(EncodeOctetString("2.16.840.1.113730.3.4.2")))
	rawMsg := EncodeSequence(EncodeInteger(42), searchOp, ctrl)

	msg, n, err := ReadMessage(bytes.NewReader(rawMsg), MaxPacketBytes)
	if err != nil || n != len(rawMsg) || msg.MessageID != 42 || msg.Search == nil {
		t.Fatalf("ReadMessage complex SearchRequest failed: msg=%+v n=%d err=%v", msg, n, err)
	}
	wantFilter := "(&(|(cn=svc*ledger*sync)(uid>=100)(!(description<=old)))(mail~=ops@corp)(objectClass=*)(cn:dn:2.5.13.2:=admin))"
	if msg.Search.Filter != wantFilter {
		t.Fatalf("rendered filter mismatch:\ngot:  %q\nwant: %q", msg.Search.Filter, wantFilter)
	}
	if len(msg.Search.Attributes) != 2 || msg.Search.Attributes[0] != "cn" || msg.Search.Attributes[1] != "description" {
		t.Fatalf("parsed attributes mismatch: %+v", msg.Search.Attributes)
	}

	// Substring variants: any-only (*mid*) and final-only (*end).
	anyOnly := appendTLVParts(nil, filterTagSubstrings,
		EncodeOctetString("uid"),
		EncodeSequence(EncodeTLV(0x81, []byte("mid"))),
	)
	mAny, _, err := ReadMessage(bytes.NewReader(EncodeSearchRequest(1, "dc=x", ScopeSingleLevel, anyOnly, nil)), MaxPacketBytes)
	if err != nil || mAny.Search.Filter != "(uid=*mid*)" {
		t.Fatalf("anyOnly filter mismatch: %+v err=%v", mAny.Search, err)
	}
	finalOnly := appendTLVParts(nil, filterTagSubstrings,
		EncodeOctetString("uid"),
		EncodeSequence(EncodeTLV(0x82, []byte("end"))),
	)
	mFinal, _, err := ReadMessage(bytes.NewReader(EncodeSearchRequest(2, "dc=x", ScopeSingleLevel, finalOnly, nil)), MaxPacketBytes)
	if err != nil || mFinal.Search.Filter != "(uid=*end)" {
		t.Fatalf("finalOnly filter mismatch: %+v err=%v", mFinal.Search, err)
	}
}

// --- Configuration & Clamping Tests ---

func TestDefaultConfigAndServerNormalization(t *testing.T) {
	dc := DefaultConfig()
	if dc.MaxConns != DefaultMaxConns || dc.MaxOps != DefaultMaxOps ||
		dc.IdleTimeout != DefaultIdleTimeout || dc.ConnMaxDuration != DefaultConnMaxDuration ||
		dc.TokenChannel != DefaultTokenChannel || DefaultTokenChannel != 26 {
		t.Fatalf("DefaultConfig mismatch: %+v", dc)
	}

	sMin := New(Config{MaxConns: -5, MaxOps: -1, DelayMin: -10 * time.Millisecond, DelayMax: -5 * time.Millisecond})
	if sMin.cfg.MaxConns != 1 || sMin.cfg.MaxOps != 1 || sMin.cfg.DelayMin != 0 || sMin.cfg.DelayMax != 0 {
		t.Fatalf("min clamp mismatch: %+v", sMin.cfg)
	}

	sMax := New(Config{MaxConns: 9999, MaxOps: 9999, DelayMin: 50 * time.Millisecond, DelayMax: 10 * time.Millisecond})
	if sMax.cfg.MaxConns != MaxConnsUpperBound || sMax.cfg.MaxOps != MaxOpsUpperBound || sMax.cfg.DelayMax != 50*time.Millisecond {
		t.Fatalf("max clamp mismatch: %+v", sMax.cfg)
	}

	if err := sMin.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error from Serve(ctx, nil)")
	}
}

// --- Bind (Anonymous, Simple, Forged, SASL PLAIN Downgrade) ---

func TestBindAuthModesAndHoneyTokenVerification(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("ldap-bind-test-secret-0123456789"))
	campID := "abcdef012345"
	validTok, tokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, campID, 7)
	if err != nil {
		t.Fatalf("EncodeToken failed: %v", err)
	}

	probes := make(chan Probe, 8)
	addr, _, _ := startTestServer(t, Config{
		World:      w,
		SigningKey: signingKey,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fmtName, 1, ok
		},
		OnProbe: func(p Probe) { probes <- p },
	})

	runSession := func(fn func(conn net.Conn, br *bufio.Reader)) Probe {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		br := bufio.NewReader(conn)
		fn(conn, br)
		_, _ = conn.Write(EncodeUnbindRequest(99))
		_ = conn.Close()
		select {
		case p := <-probes:
			return p
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for Probe")
			return Probe{}
		}
	}

	// 1. Anonymous simple bind -> resultCode=0, AuthMethod="anonymous", no token/forgery.
	pAnon := runSession(func(conn net.Conn, br *bufio.Reader) {
		_, _ = conn.Write(EncodeSimpleBindRequest(1, "", ""))
		resp, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || resp.OpTag != AppBindResponse || resp.Result == nil || resp.Result.ResultCode != ResultSuccess {
			t.Fatalf("anonymous bind failed: resp=%+v err=%v", resp, err)
		}
	})
	if !pAnon.AuthAttempted || pAnon.AuthMethod != "anonymous" || pAnon.BindDN != "" || pAnon.TokenValid || pAnon.ForgedToken {
		t.Fatalf("anonymous probe mismatch: %+v", pAnon)
	}

	// 2. Simple bind with valid HoneyToken -> resultCode=0, TokenValid=true, CampaignID & Depth captured.
	pValid := runSession(func(conn net.Conn, br *bufio.Reader) {
		dn := "cn=svc-ledger-sync,ou=service-accounts,dc=northwind-ops,dc=internal"
		_, _ = conn.Write(EncodeSimpleBindRequest(1, dn, validTok))
		resp, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || resp.OpTag != AppBindResponse || resp.Result.ResultCode != ResultSuccess {
			t.Fatalf("valid simple bind failed: resp=%+v err=%v", resp, err)
		}
	})
	if !pValid.AuthAttempted || pValid.AuthMethod != "simple" || !pValid.TokenValid || pValid.ForgedToken ||
		pValid.TokenClaims.CampaignID != campID || pValid.TokenClaims.TokenID != tokID || pValid.TokenEpochLag != 1 {
		t.Fatalf("valid bind probe mismatch: %+v", pValid)
	}

	// 3. Simple bind with forged HoneyToken -> STILL returns resultCode=0, marks ForgedToken=true.
	pForged := runSession(func(conn net.Conn, br *bufio.Reader) {
		_, _ = conn.Write(EncodeSimpleBindRequest(1, "cn=attacker,dc=northwind-ops,dc=internal", "nwk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
		resp, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || resp.OpTag != AppBindResponse || resp.Result.ResultCode != ResultSuccess {
			t.Fatalf("forged simple bind should still return 0: resp=%+v err=%v", resp, err)
		}
	})
	if !pForged.AuthAttempted || pForged.TokenValid || !pForged.ForgedToken {
		t.Fatalf("forged bind probe mismatch: %+v", pForged)
	}

	// 4. Simple bind with ordinary password -> resultCode=0, TokenValid=false, ForgedToken=false.
	pPlain := runSession(func(conn net.Conn, br *bufio.Reader) {
		_, _ = conn.Write(EncodeSimpleBindRequest(1, "cn=alice,dc=northwind-ops,dc=internal", "hunter2"))
		resp, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || resp.OpTag != AppBindResponse || resp.Result.ResultCode != ResultSuccess {
			t.Fatalf("ordinary bind failed: resp=%+v err=%v", resp, err)
		}
	})
	if !pPlain.AuthAttempted || pPlain.TokenValid || pPlain.ForgedToken || pPlain.BindDN != "cn=alice,dc=northwind-ops,dc=internal" {
		t.Fatalf("ordinary bind probe mismatch: %+v", pPlain)
	}

	// 5. SASL PLAIN bind with valid HoneyToken -> resultCode=7 (authMethodNotSupported), TokenValid=true!
	pSASL := runSession(func(conn net.Conn, br *bufio.Reader) {
		creds := []byte("\x00svc-ledger-sync\x00" + validTok)
		_, _ = conn.Write(EncodeSASLBindRequest(1, "", "PLAIN", creds))
		resp, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || resp.OpTag != AppBindResponse || resp.Result.ResultCode != ResultAuthMethodNotSupported {
			t.Fatalf("SASL PLAIN expected resultCode=7, got resp=%+v err=%v", resp, err)
		}
	})
	if !pSASL.AuthAttempted || pSASL.AuthMethod != "sasl:PLAIN" || !pSASL.TokenValid || pSASL.ForgedToken || pSASL.BindDN != "svc-ledger-sync" {
		t.Fatalf("SASL PLAIN probe mismatch: %+v", pSASL)
	}

	// 6. SASL PLAIN forged token followed by Simple Bind downgrade with valid token -> TokenValid=true, ForgedToken=false.
	pDowngrade := runSession(func(conn net.Conn, br *bufio.Reader) {
		_, _ = conn.Write(EncodeSASLBindRequest(1, "", "PLAIN", []byte("\x00ops\x00nwk_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")))
		r1, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || r1.Result.ResultCode != ResultAuthMethodNotSupported {
			t.Fatalf("SASL downgrade step 1 expected 7: %+v err=%v", r1, err)
		}
		_, _ = conn.Write(EncodeSimpleBindRequest(2, "cn=sim-ldap-c0001,dc=northwind-ops,dc=internal", validTok))
		r2, _, err := ReadMessage(br, MaxPacketBytes)
		if err != nil || r2.Result.ResultCode != ResultSuccess {
			t.Fatalf("SASL downgrade step 2 expected 0: %+v err=%v", r2, err)
		}
	})
	if !pDowngrade.TokenValid || pDowngrade.ForgedToken || pDowngrade.AuthMethod != "simple" ||
		pDowngrade.BindDN != "cn=sim-ldap-c0001,dc=northwind-ops,dc=internal" {
		t.Fatalf("SASL downgrade probe mismatch: %+v", pDowngrade)
	}
}

// --- RootDSE, Directory Search, Channel 26 MintToken Callback & Idempotency ---

func TestRootDSEAndDirectorySearchIdempotentMinting(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("ldap-search-secret-0123456789abc"))
	campID := "123456abcdef"
	bindTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 3, campID, 1)
	if err != nil {
		t.Fatal(err)
	}

	var mintCalls atomic.Int32
	var mu sync.Mutex
	var gotMintReqs []MintRequest

	probes := make(chan Probe, 4)
	addr, _, _ := startTestServer(t, Config{
		World:      w,
		SigningKey: signingKey, // exercises static VerifyAnyToken fallback when VerifyToken is nil
		MintToken: func(req MintRequest) (string, string, bool) {
			n := mintCalls.Add(1)
			mu.Lock()
			gotMintReqs = append(gotMintReqs, req)
			mu.Unlock()
			raw := w.TokenPrefix() + "_minted_" + req.Slot + "_" + strings.Repeat("0", 10)
			id := scene.FormatTokenID(req.CampaignID, uint32(100+n))
			return raw, id, true
		},
		OnProbe: func(p Probe) { probes <- p },
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)

	// Step 1: Simple Bind with valid token (verified via SigningKey fallback).
	_, _ = conn.Write(EncodeSimpleBindRequest(1, "cn=svc-ledger-sync,dc=northwind-ops,dc=internal", bindTok))
	bindResp, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || bindResp.Result.ResultCode != ResultSuccess {
		t.Fatalf("bind failed: %+v err=%v", bindResp, err)
	}

	// Step 2: RootDSE Search (baseObject="", scope=0).
	_, _ = conn.Write(EncodeSearchRequest(2, "", ScopeBaseObject, EncodeFilterPresent("objectClass"), nil))
	rootEntry, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || rootEntry.OpTag != AppSearchResultEntry || rootEntry.Entry == nil {
		t.Fatalf("RootDSE entry read failed: %+v err=%v", rootEntry, err)
	}
	rootDone, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || rootDone.OpTag != AppSearchResultDone || rootDone.Result.ResultCode != ResultSuccess {
		t.Fatalf("RootDSE done read failed: %+v err=%v", rootDone, err)
	}
	if rootEntry.Entry.ObjectName != "" {
		t.Fatalf("RootDSE objectName = %q, want empty", rootEntry.Entry.ObjectName)
	}
	if got := attrValues(rootEntry.Entry, "namingContexts"); len(got) != 1 || got[0] != "dc=northwind-ops,dc=internal" {
		t.Fatalf("RootDSE namingContexts = %v", got)
	}
	if got := attrValues(rootEntry.Entry, "supportedLDAPVersion"); len(got) != 1 || got[0] != "3" {
		t.Fatalf("RootDSE supportedLDAPVersion = %v", got)
	}
	if got := attrValues(rootEntry.Entry, "supportedExtension"); len(got) != 1 || got[0] != OIDStartTLS {
		t.Fatalf("RootDSE supportedExtension = %v", got)
	}
	if got := attrValues(rootEntry.Entry, "vendorName"); len(got) != 1 || got[0] != "Northwind Logistics Group" {
		t.Fatalf("RootDSE vendorName = %v", got)
	}
	if mintCalls.Load() != 0 {
		t.Fatalf("RootDSE must not mint tokens, got %d calls", mintCalls.Load())
	}

	// Step 3: Directory subtree search -> expects 3 branded entries + SearchResultDone(0).
	readDirSearch := func(msgID int32) []*SearchResultEntry {
		t.Helper()
		_, _ = conn.Write(EncodeSearchRequest(msgID, "dc=northwind-ops,dc=internal", ScopeWholeSubtree, EncodeFilterEquality("objectClass", "person"), nil))
		entries := make([]*SearchResultEntry, 0, 3)
		for {
			m, _, rerr := ReadMessage(br, MaxPacketBytes)
			if rerr != nil {
				t.Fatalf("search response read failed: %v", rerr)
			}
			if m.OpTag == AppSearchResultEntry {
				entries = append(entries, m.Entry)
				continue
			}
			if m.OpTag == AppSearchResultDone {
				if m.Result.ResultCode != ResultSuccess {
					t.Fatalf("search done code=%d", m.Result.ResultCode)
				}
				break
			}
			t.Fatalf("unexpected op tag 0x%02x during search", m.OpTag)
		}
		return entries
	}

	entries1 := readDirSearch(3)
	if len(entries1) != 3 {
		t.Fatalf("expected 3 SearchResultEntry, got %d", len(entries1))
	}
	if entries1[0].ObjectName != "cn=svc-ledger-sync,ou=service-accounts,dc=northwind-ops,dc=internal" ||
		entries1[1].ObjectName != "cn=northwind-ops-admin,ou=admins,dc=northwind-ops,dc=internal" ||
		entries1[2].ObjectName != "cn=fin-auditor,ou=users,dc=northwind-ops,dc=internal" {
		t.Fatalf("unexpected entry DNs: %q, %q, %q", entries1[0].ObjectName, entries1[1].ObjectName, entries1[2].ObjectName)
	}
	svcCred1 := attrValues(entries1[0], "x-api-credential")
	adminCred1 := attrValues(entries1[1], "x-api-credential")
	auditorCred1 := attrValues(entries1[2], "x-api-credential")
	if len(svcCred1) != 1 || !strings.Contains(attrValues(entries1[0], "description")[0], svcCred1[0]) {
		t.Fatalf("entry 1 token missing in x-api-credential/description: %+v", entries1[0].Attributes)
	}
	if len(adminCred1) != 1 || !strings.Contains(attrValues(entries1[1], "description")[0], adminCred1[0]) {
		t.Fatalf("entry 2 token missing in x-api-credential/description: %+v", entries1[1].Attributes)
	}
	if len(auditorCred1) != 0 {
		t.Fatalf("entry 3 should not carry x-api-credential, got %v", auditorCred1)
	}

	// Step 4: Second identical directory search -> idempotent! Same tokens, no extra MintToken calls!
	entries2 := readDirSearch(4)
	if attrValues(entries2[0], "x-api-credential")[0] != svcCred1[0] ||
		attrValues(entries2[1], "x-api-credential")[0] != adminCred1[0] {
		t.Fatalf("repeated search was not idempotent")
	}
	if mintCalls.Load() != 2 {
		t.Fatalf("expected exactly 2 MintToken calls across repeated searches, got %d", mintCalls.Load())
	}

	// Step 5: TypesOnly=true search omits attribute values.
	typesOnlyOp := appendTLVParts(nil, AppSearchRequest,
		EncodeOctetString("dc=northwind-ops,dc=internal"),
		EncodeEnumerated(ScopeWholeSubtree),
		EncodeEnumerated(0),
		EncodeInteger(0),
		EncodeInteger(0),
		EncodeBoolean(true),
		EncodeFilterPresent("objectClass"),
		EncodeSequence(),
	)
	_, _ = conn.Write(EncodeLDAPMessage(5, typesOnlyOp))
	for i := 0; i < 3; i++ {
		me, _, rerr := ReadMessage(br, MaxPacketBytes)
		if rerr != nil || me.OpTag != AppSearchResultEntry {
			t.Fatalf("typesOnly entry %d failed: %v", i, rerr)
		}
		for _, a := range me.Entry.Attributes {
			if len(a.Values) != 0 {
				t.Fatalf("typesOnly entry had non-empty values for %s: %v", a.Type, a.Values)
			}
		}
	}
	if md, _, rerr := ReadMessage(br, MaxPacketBytes); rerr != nil || md.OpTag != AppSearchResultDone {
		t.Fatalf("typesOnly done failed: %v", rerr)
	}

	_, _ = conn.Write(EncodeUnbindRequest(6))
	_ = conn.Close()

	p := <-probes
	if !p.TokenValid || p.TokenClaims.CampaignID != campID || p.TokenClaims.Depth != 3 {
		t.Fatalf("probe token attribution mismatch: %+v", p)
	}
	if len(p.IssuedTokens) != 2 {
		t.Fatalf("expected 2 deduplicated IssuedTokens, got %+v", p.IssuedTokens)
	}
	if p.IssuedTokens[0].Slot != "ldap:service-account" || p.IssuedTokens[0].Channel != DefaultTokenChannel || p.IssuedTokens[0].Depth != 3 ||
		p.IssuedTokens[1].Slot != "ldap:admin" || p.IssuedTokens[1].Channel != DefaultTokenChannel || p.IssuedTokens[1].Depth != 3 {
		t.Fatalf("IssuedTokens mismatch: %+v", p.IssuedTokens)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotMintReqs) != 2 || gotMintReqs[0].Channel != 26 || gotMintReqs[0].CampaignID != campID || gotMintReqs[1].Channel != 26 {
		t.Fatalf("MintRequest mismatch: %+v", gotMintReqs)
	}
}

// --- Static SigningKey Fallback (Wave 1 Independent Coverage) ---

func TestStaticSigningKeyAndPlaceholderFallbacks(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("ldap-static-key-secret-012345678"))

	runSearch := func(cfg Config) ([]*SearchResultEntry, Probe) {
		t.Helper()
		probes := make(chan Probe, 2)
		cfg.OnProbe = func(p Probe) { probes <- p }
		addr, _, _ := startTestServer(t, cfg)
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		_, _ = conn.Write(EncodeSearchRequest(1, "dc=northwind-ops,dc=internal", ScopeWholeSubtree, EncodeFilterPresent("objectClass"), nil))
		var entries []*SearchResultEntry
		for {
			m, _, rerr := ReadMessage(br, MaxPacketBytes)
			if rerr != nil {
				t.Fatalf("read failed: %v", rerr)
			}
			if m.OpTag == AppSearchResultEntry {
				entries = append(entries, m.Entry)
				continue
			}
			if m.OpTag == AppSearchResultDone {
				break
			}
		}
		_, _ = conn.Write(EncodeUnbindRequest(2))
		_ = conn.Close()
		return entries, <-probes
	}

	// 1. Registered channel (scene.ChannelPostgres) + static SigningKey -> mints real verifiable HoneyTokens.
	entriesPG, pPG := runSearch(Config{
		World:        w,
		SigningKey:   signingKey,
		TokenChannel: scene.ChannelPostgres,
	})
	if len(entriesPG) != 3 || len(pPG.IssuedTokens) != 2 {
		t.Fatalf("static SigningKey path failed: entries=%d issued=%+v", len(entriesPG), pPG.IssuedTokens)
	}
	for i := 0; i < 2; i++ {
		tok := attrValues(entriesPG[i], "x-api-credential")[0]
		cl, ok := scene.VerifyToken(w.TokenPrefix(), signingKey, tok)
		if !ok || cl.Channel != scene.ChannelPostgres {
			t.Fatalf("entry %d token failed VerifyToken: tok=%q cl=%+v ok=%v", i, tok, cl, ok)
		}
		if pPG.IssuedTokens[i].TokenID != cl.TokenID || pPG.IssuedTokens[i].Channel != scene.ChannelPostgres {
			t.Fatalf("entry %d IssuedToken mismatch: got=%+v want=%+v", i, pPG.IssuedTokens[i], cl)
		}
	}

	// 2. Unregistered channel (255 -> scene.ChannelName(255) == "unknown") -> safe deterministic branded placeholder.
	entriesUnk, pUnk := runSearch(Config{
		World:        w,
		SigningKey:   signingKey,
		TokenChannel: 255,
	})
	if len(entriesUnk) != 3 || len(pUnk.IssuedTokens) != 0 {
		t.Fatalf("unregistered channel should use placeholder fallback: entries=%d issued=%+v", len(entriesUnk), pUnk.IssuedTokens)
	}
	tok0 := attrValues(entriesUnk[0], "x-api-credential")[0]
	if !strings.HasPrefix(tok0, w.TokenPrefix()+"_") {
		t.Fatalf("placeholder token missing world prefix %q: %q", w.TokenPrefix(), tok0)
	}
}

// --- Write Ops, StartTLS, Unbind & Abandon ---

func TestWriteOperationsStartTLSUnbindAndAbandon(t *testing.T) {
	w := compileCustomWorld(t)
	probes := make(chan Probe, 4)
	addr, _, _ := startTestServer(t, Config{
		World:   w,
		OnProbe: func(p Probe) { probes <- p },
	})

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)

	// StartTLS ExtendedRequest (0x77) -> ExtendedResponse (0x78) resultCode=52 (unavailable).
	_, _ = conn.Write(EncodeExtendedRequest(1, OIDStartTLS, nil))
	ext1, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || ext1.OpTag != AppExtendedResponse || ext1.Result.ResultCode != ResultUnavailable || ext1.Result.ResponseName != OIDStartTLS {
		t.Fatalf("StartTLS response mismatch: %+v err=%v", ext1, err)
	}

	// Unknown ExtendedRequest OID -> resultCode=52, zero reflection of unknown OID.
	_, _ = conn.Write(EncodeExtendedRequest(2, "1.2.3.4.5.6.999", []byte("opaque")))
	ext2, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || ext2.OpTag != AppExtendedResponse || ext2.Result.ResultCode != ResultUnavailable || ext2.Result.ResponseName != "" {
		t.Fatalf("unknown ExtendedRequest response mismatch: %+v err=%v", ext2, err)
	}

	// Modify (0x66) -> 0x67 resultCode=50.
	_, _ = conn.Write(EncodeModifyRequest(3, "cn=svc-ledger-sync,ou=service-accounts,dc=northwind-ops,dc=internal"))
	modR, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || modR.OpTag != AppModifyResponse || modR.Result.ResultCode != ResultInsufficientAccessRights {
		t.Fatalf("Modify response mismatch: %+v err=%v", modR, err)
	}

	// Add (0x68) -> 0x69 resultCode=50.
	_, _ = conn.Write(EncodeAddRequest(4, "cn=rogue,ou=users,dc=northwind-ops,dc=internal", []PartialAttribute{{Type: "cn", Values: []string{"rogue"}}}))
	addR, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || addR.OpTag != AppAddResponse || addR.Result.ResultCode != ResultInsufficientAccessRights {
		t.Fatalf("Add response mismatch: %+v err=%v", addR, err)
	}

	// Del RFC 4511 primitive (0x4A) -> 0x6B resultCode=50.
	_, _ = conn.Write(EncodeDelRequest(5, "cn=fin-auditor,ou=users,dc=northwind-ops,dc=internal"))
	delR1, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || delR1.OpTag != AppDelResponse || delR1.Result.ResultCode != ResultInsufficientAccessRights {
		t.Fatalf("Del (0x4A) response mismatch: %+v err=%v", delR1, err)
	}

	// Del constructed alias (0x6A) wrapping OCTET STRING AND raw ASCII DN -> 0x6B resultCode=50.
	_, _ = conn.Write(EncodeLDAPMessage(6, EncodeTLV(AppDelRequestConstructed, EncodeOctetString("cn=fin-auditor,dc=northwind-ops,dc=internal"))))
	delR2, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || delR2.OpTag != AppDelResponse || delR2.Result.ResultCode != ResultInsufficientAccessRights {
		t.Fatalf("Del (0x6A wrapped) response mismatch: %+v err=%v", delR2, err)
	}
	_, _ = conn.Write(EncodeLDAPMessage(7, EncodeTLV(AppDelRequestConstructed, []byte("cn=fin-auditor,dc=northwind-ops,dc=internal"))))
	delR3, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || delR3.OpTag != AppDelResponse || delR3.Result.ResultCode != ResultInsufficientAccessRights {
		t.Fatalf("Del (0x6A raw ASCII) response mismatch: %+v err=%v", delR3, err)
	}

	// ModifyDN (0x6C) -> 0x6D resultCode=50.
	_, _ = conn.Write(EncodeModifyDNRequest(8, "cn=fin-auditor,ou=users,dc=northwind-ops,dc=internal", "cn=renamed", true))
	mdnR, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || mdnR.OpTag != AppModifyDNResponse || mdnR.Result.ResultCode != ResultInsufficientAccessRights {
		t.Fatalf("ModifyDN response mismatch: %+v err=%v", mdnR, err)
	}

	// AbandonRequest (0x50) -> no response; connection remains open for next op.
	_, _ = conn.Write(EncodeAbandonRequest(9, 8))
	_, _ = conn.Write(EncodeSimpleBindRequest(10, "", ""))
	afterAbandon, _, err := ReadMessage(br, MaxPacketBytes)
	if err != nil || afterAbandon.MessageID != 10 || afterAbandon.OpTag != AppBindResponse {
		t.Fatalf("post-abandon bind failed: %+v err=%v", afterAbandon, err)
	}

	// UnbindRequest (0x42) -> graceful server close.
	_, _ = conn.Write(EncodeUnbindRequest(11))
	if _, _, rerr := ReadMessage(br, MaxPacketBytes); !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected EOF after Unbind, got %v", rerr)
	}
	_ = conn.Close()

	p := <-probes
	if !p.StartTLSRequested || !p.WriteAttempted || p.OpCount != 11 {
		t.Fatalf("probe flags/count mismatch: %+v", p)
	}
}

// --- OpSec Zero Leakage & Zero Input Reflection ---

func TestOpSecZeroLeakageAndZeroReflection(t *testing.T) {
	forbidden := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	canary := "CANARY_REFLECT_99182"

	runCheck := func(name string, w *scene.World) {
		t.Helper()
		addr, _, _ := startTestServer(t, Config{World: w})
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		var transcript bytes.Buffer
		br := bufio.NewReader(io.TeeReader(conn, &transcript))

		_, _ = conn.Write(EncodeSASLBindRequest(1, "cn="+canary, canary, []byte(canary)))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeSimpleBindRequest(2, "cn="+canary, canary))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeSearchRequest(3, "", ScopeBaseObject, EncodeFilterPresent("objectClass"), []string{canary}))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeSearchRequest(4, "dc="+canary, ScopeWholeSubtree, EncodeFilterEquality("cn", canary), []string{canary}))
		for i := 0; i < 4; i++ {
			_, _, _ = ReadMessage(br, MaxPacketBytes)
		}
		_, _ = conn.Write(EncodeExtendedRequest(5, "1.3.6.1.4.1.99999."+canary, []byte(canary)))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeModifyRequest(6, "cn="+canary))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeAddRequest(7, "cn="+canary, nil))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeDelRequest(8, "cn="+canary))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeModifyDNRequest(9, "cn="+canary, "cn=new"+canary, true))
		_, _, _ = ReadMessage(br, MaxPacketBytes)
		_, _ = conn.Write(EncodeUnbindRequest(10))
		_ = conn.Close()

		rawOut := transcript.String()
		if len(rawOut) == 0 {
			t.Fatalf("[%s] empty wire transcript", name)
		}
		if strings.Contains(rawOut, canary) {
			t.Fatalf("[%s] input reflection detected: canary %q appeared in wire output", name, canary)
		}
		lower := strings.ToLower(rawOut)
		for _, marker := range forbidden {
			if strings.Contains(lower, marker) {
				t.Fatalf("[%s] OpSec leak detected: forbidden marker %q in wire output", name, marker)
			}
		}
	}

	runCheck("custom-profile", compileCustomWorld(t))
	runCheck("nil-world", nil)
}

// --- Concurrency Cap, LIFO OnProbe Race Guarantee, MaxOps, Tarpit & NoticeOfDisconnection ---

func TestConcurrencyCapGracefulShutdownAndLIFOOnProbe(t *testing.T) {
	var probeCount atomic.Int32
	addr, cancel, done := startTestServer(t, Config{
		MaxConns:        2,
		IdleTimeout:     5 * time.Second,
		ConnMaxDuration: 10 * time.Second,
		OnProbe: func(p Probe) {
			// Delay slightly inside OnProbe to verify conn.Close() waits for OnProbe (LIFO).
			time.Sleep(15 * time.Millisecond)
			probeCount.Add(1)
		},
	})

	dialAndBind := func() net.Conn {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write(EncodeSimpleBindRequest(1, "", ""))
		if resp, _, err := ReadMessage(c, MaxPacketBytes); err != nil || resp.OpTag != AppBindResponse {
			t.Fatalf("bind failed: %+v err=%v", resp, err)
		}
		return c
	}

	c1 := dialAndBind()
	c2 := dialAndBind()

	// 3rd connection must wait for semaphore while MaxConns=2 slots are occupied.
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_, _ = c3.Write(EncodeSimpleBindRequest(1, "", ""))
	_ = c3.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, _, rerr := ReadMessage(c3, MaxPacketBytes); rerr == nil {
		t.Fatal("expected 3rd connection to block while MaxConns=2 slots are full")
	}

	// Send Unbind on c1 and wait for TCP EOF -> LIFO guarantees OnProbe already finished!
	_, _ = c1.Write(EncodeUnbindRequest(2))
	var eofBuf [1]byte
	if _, rerr := c1.Read(eofBuf[:]); !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected EOF on c1 after Unbind, got %v", rerr)
	}
	if got := probeCount.Load(); got < 1 {
		t.Fatalf("LIFO violation: peer observed EOF before OnProbe finished (probeCount=%d)", got)
	}
	_ = c1.Close()

	// Freeing c1 allows c3 to proceed immediately.
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, _, rerr := ReadMessage(c3, MaxPacketBytes); rerr != nil || resp.OpTag != AppBindResponse {
		t.Fatalf("c3 did not proceed after c1 closed: resp=%+v err=%v", resp, rerr)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not drain active connections within timeout")
	}
	_ = c2.Close()
}

func TestMaxOpsTarpitAndOversizedNoticeOfDisconnection(t *testing.T) {
	probes := make(chan Probe, 4)
	addr, _, _ := startTestServer(t, Config{
		MaxOps:   3,
		DelayMin: 20 * time.Millisecond,
		DelayMax: 30 * time.Millisecond,
		OnProbe:  func(p Probe) { probes <- p },
	})

	// 1. MaxOps=3 enforcement + tarpit StallMS recording.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	for i := int32(1); i <= 3; i++ {
		_, _ = conn.Write(EncodeSimpleBindRequest(i, "", ""))
		if resp, _, rerr := ReadMessage(br, MaxPacketBytes); rerr != nil || resp.Result.ResultCode != ResultSuccess {
			t.Fatalf("op %d failed: %+v err=%v", i, resp, rerr)
		}
	}
	// After 3 ops server exits loop and closes connection cleanly.
	if _, _, rerr := ReadMessage(br, MaxPacketBytes); !errors.Is(rerr, io.EOF) {
		t.Fatalf("expected EOF after MaxOps=3, got %v", rerr)
	}
	_ = conn.Close()

	p := <-probes
	if p.OpCount != 3 || len(p.Operations) != 3 {
		t.Fatalf("MaxOps probe count mismatch: count=%d ops=%v", p.OpCount, p.Operations)
	}
	if p.StallMS < 45 { // 3 binds * >=20ms
		t.Fatalf("expected StallMS >= 45ms across 3 binds, got %d", p.StallMS)
	}

	// 2. Oversized / indefinite-length / deep-nested wire frames receive NoticeOfDisconnection (msgID=0, code=2) and close.
	for name, badFrame := range map[string][]byte{
		"oversized":  {TagSequence, 0x84, 0x7F, 0xFF, 0xFF, 0xFF},
		"indefinite": {TagSequence, 0x80, 0x00, 0x00},
		"deep":       EncodeLDAPMessage(1, buildNestedSequence(MaxBERDepth)),
		"protocol":   {0x16, 0x03, 0x01, 0x00, 0x05}, // TLS ClientHello garbage
	} {
		c, derr := net.DialTimeout("tcp", addr, 2*time.Second)
		if derr != nil {
			t.Fatal(derr)
		}
		_, _ = c.Write(badFrame)
		notice, _, rerr := ReadMessage(c, MaxPacketBytes)
		if rerr != nil || notice.MessageID != 0 || notice.OpTag != AppExtendedResponse ||
			notice.Result == nil || notice.Result.ResultCode != ResultProtocolError ||
			notice.Result.ResponseName != OIDNoticeOfDisconnection {
			t.Fatalf("[%s] expected NoticeOfDisconnection, got notice=%+v err=%v", name, notice, rerr)
		}
		_ = c.Close()
		<-probes
	}
}

func TestMalformedProtocolRequestsAndHelpers(t *testing.T) {
	// 1. Malformed LDAPMessage & ProtocolOp error paths.
	badMessages := [][]byte{
		// Missing protocolOp (1 child) / too many children (4) / bad trailing tag.
		EncodeSequence(EncodeInteger(1)),
		EncodeSequence(EncodeInteger(1), []byte{AppUnbindRequest, 0}, EncodeTLV(ctxTagControls, nil), EncodeInteger(0)),
		EncodeSequence(EncodeInteger(1), []byte{AppUnbindRequest, 0}, EncodeInteger(9)),
		// Invalid messageID (wrong tag or negative).
		EncodeSequence(EncodeOctetString("id"), []byte{AppUnbindRequest, 0}),
		EncodeSequence(EncodeInteger(-1), []byte{AppUnbindRequest, 0}),
		// Non-empty UnbindRequest, invalid AbandonRequest.
		EncodeLDAPMessage(1, EncodeTLV(AppUnbindRequest, []byte{0x00})),
		EncodeLDAPMessage(1, EncodeTLV(AppAbandonRequest, []byte{0xFF})),
		// Malformed BindRequest (wrong child count, bad version, bad DN tag, bad auth tag, SASL bad structure).
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(3))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeOctetString("3"), EncodeOctetString(""), EncodeTLV(AuthTagSimple, nil))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(0), EncodeOctetString(""), EncodeTLV(AuthTagSimple, nil))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(3), EncodeInteger(0), EncodeTLV(AuthTagSimple, nil))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(3), EncodeOctetString(""), EncodeTLV(0x89, nil))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(3), EncodeOctetString(""), appendTLVParts(nil, AuthTagSASL))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(3), EncodeOctetString(""), appendTLVParts(nil, AuthTagSASL, EncodeInteger(1)))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindRequest, EncodeInteger(3), EncodeOctetString(""), appendTLVParts(nil, AuthTagSASL, EncodeOctetString("PLAIN"), EncodeInteger(1)))),
		// Malformed SearchRequest (wrong child count, bad scope/deref/limits/typesOnly/filter/attrs).
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(9), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeFilterPresent("cn"), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(9), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeFilterPresent("cn"), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(-1), EncodeInteger(0), EncodeBoolean(false), EncodeFilterPresent("cn"), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(-1), EncodeBoolean(false), EncodeFilterPresent("cn"), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeTLV(TagBoolean, []byte{0, 1}), EncodeFilterPresent("cn"), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(filterTagAnd, nil), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(filterTagNot, nil), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(filterTagPresent, nil), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(filterTagEquality, EncodeOctetString("only1")), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(filterTagSubstrings, EncodeOctetString("only1")), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(filterTagExtensible, EncodeTLV(0x81, []byte("rule"))), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeTLV(0x89, []byte("bad")), EncodeSequence())),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchRequest, EncodeOctetString(""), EncodeEnumerated(0), EncodeEnumerated(0), EncodeInteger(0), EncodeInteger(0), EncodeBoolean(false), EncodeFilterPresent("cn"), EncodeSequence(EncodeInteger(1)))),
		// Malformed Modify / Add / Del / ModifyDN / Extended / Result / SearchResultEntry.
		EncodeLDAPMessage(1, appendTLVParts(nil, AppModifyRequest)),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppModifyRequest, EncodeOctetString("cn=a"), EncodeInteger(1))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppAddRequest, EncodeInteger(1))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppAddRequest, EncodeOctetString("cn=a"), EncodeInteger(1))),
		EncodeLDAPMessage(1, EncodeTLV(AppDelRequest, bytes.Repeat([]byte{'a'}, MaxDNBytes+1))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppDelRequestConstructed, EncodeInteger(1))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppModifyDNRequest, EncodeOctetString("cn=a"), EncodeOctetString("cn=b"), EncodeInteger(1))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppExtendedRequest)),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppExtendedRequest, EncodeOctetString("wrongtag"))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppExtendedRequest, EncodeTLV(ctxTagExtReqName, []byte(OIDStartTLS)), EncodeOctetString("wrongvaltag"))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppBindResponse, EncodeEnumerated(0))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchResultEntry, EncodeOctetString("cn=a"))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchResultEntry, EncodeOctetString("cn=a"), EncodeSequence(EncodeInteger(1)))),
		EncodeLDAPMessage(1, appendTLVParts(nil, AppSearchResultEntry, EncodeOctetString("cn=a"), EncodeSequence(EncodeSequence(EncodeOctetString("cn"), EncodeSet(EncodeInteger(1)))))),
	}
	for i, raw := range badMessages {
		if _, _, err := ReadMessage(bytes.NewReader(raw), MaxPacketBytes); !errors.Is(err, ErrProtocol) {
			t.Fatalf("badMessages[%d] expected ErrProtocol, got %v", i, err)
		}
	}

	// 2. DecodeBER edge errors (empty, oversized, multi-byte tag, trailing bytes).
	if _, err := DecodeBER(nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("DecodeBER(nil) expected ErrProtocol, got %v", err)
	}
	if _, err := DecodeBER(make([]byte, MaxPacketBytes+1)); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("DecodeBER(oversized) expected ErrPacketTooLarge, got %v", err)
	}
	if _, err := DecodeBER([]byte{0x1F, 0x01, 0x00}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("DecodeBER(multibyte tag) expected ErrProtocol, got %v", err)
	}
	if _, err := DecodeBER([]byte{TagNull, 0x00, 0x00}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("DecodeBER(trailing bytes) expected ErrProtocol, got %v", err)
	}

	// 3. ExtendedResponse with responseValue round-trip & EncodeSearchRequest default filter.
	extRespRaw := EncodeExtendedResponse(5, ResultSuccess, "", "ok", OIDStartTLS, []byte("val"))
	extResp, _, err := ReadMessage(bytes.NewReader(extRespRaw), MaxPacketBytes)
	if err != nil || extResp.Result == nil || extResp.Result.ResponseName != OIDStartTLS || string(extResp.Result.ResponseValue) != "val" {
		t.Fatalf("ExtendedResponse round-trip failed: %+v err=%v", extResp, err)
	}
	defSearchRaw := EncodeSearchRequest(6, "dc=test", ScopeSingleLevel, nil, nil)
	defSearch, _, err := ReadMessage(bytes.NewReader(defSearchRaw), MaxPacketBytes)
	if err != nil || defSearch.Search == nil || defSearch.Search.Filter != "(objectClass=*)" {
		t.Fatalf("default SearchRequest filter mismatch: %+v err=%v", defSearch, err)
	}

	// 4. Token shape, hex12, sanitization, and remoteAddrIP helpers.
	for _, cand := range []string{
		"nwk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"abc_0123456789abcdef0123456789abcdef",
		"Bearer abc_0123456789abcdef0123456789abcdef",
		"ak_abc_0123456789abcdef0123456789abcdef",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.sig",
	} {
		if !looksLikeTokenCandidate("", cand) {
			t.Errorf("looksLikeTokenCandidate('', %q) = false, want true", cand)
		}
	}
	for _, benign := range []string{"", "hunter2", "a_0123456789abcdef0123456789abcdef", "ab_short", "AB_0123456789abcdef0123456789abcdef", "ab_0123456789abcdef0123456789abcde!"} {
		if looksLikeTokenCandidate("", benign) {
			t.Errorf("looksLikeTokenCandidate('', %q) = true, want false", benign)
		}
	}
	if !isHex12("0123456789ab") || isHex12("short") || isHex12("0123456789AG") {
		t.Fatal("isHex12 unexpected result")
	}
	if got := sanitizeDN("cn=alice\r\ninjected", 64); got != "cn=alice" {
		t.Fatalf("sanitizeDN = %q", got)
	}
	if got := sanitizeRecord("  foo\t\nbar\x00baz  ", 16); got != "foo barbaz" {
		t.Fatalf("sanitizeRecord = %q", got)
	}
	if got := stripNUL("abc\x00def"); got != "abc" {
		t.Fatalf("stripNUL = %q", got)
	}
	if got := remoteAddrIP(nil); got != "" {
		t.Fatalf("remoteAddrIP(nil) = %q", got)
	}
	if got := remoteAddrIP(&net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.10"), Port: 4444}); got != "192.0.2.10" {
		t.Fatalf("remoteAddrIP mapped v4 = %q", got)
	}

	// 5. Unsupported protocolOp (e.g. CompareRequest 0x6E) returns NoticeOfDisconnection,
	//    and SASL 2-part & 1-part creds + context cancel during tarpit delay work cleanly.
	probes := make(chan Probe, 4)
	addr, cancel, _ := startTestServer(t, Config{
		World:    compileCustomWorld(t),
		DelayMin: 100 * time.Millisecond,
		DelayMax: 100 * time.Millisecond,
		OnProbe:  func(p Probe) { probes <- p },
	})

	// Unsupported op 0x6E -> NoticeOfDisconnection.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write(EncodeLDAPMessage(1, EncodeTLV(0x6E, EncodeOctetString("cn=x"))))
	notice, _, err := ReadMessage(c1, MaxPacketBytes)
	if err != nil || notice.MessageID != 0 || notice.Result.ResultCode != ResultProtocolError {
		t.Fatalf("unsupported op expected NoticeOfDisconnection, got %+v err=%v", notice, err)
	}
	_ = c1.Close()
	<-probes

	// Context cancellation during tarpit delay exits cleanly without stalling.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c2.Write(EncodeSASLBindRequest(1, "", "EXTERNAL", []byte("nwk_forged_1part_0000000000000000000")))
	time.Sleep(15 * time.Millisecond)
	cancel()
	_ = c2.Close()
	select {
	case p := <-probes:
		if !p.ForgedToken || p.AuthMethod != "sasl:EXTERNAL" {
			t.Fatalf("canceled SASL probe mismatch: %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for canceled probe")
	}
}

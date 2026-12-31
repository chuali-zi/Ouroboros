package amqpdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customScenarioJSON = `{
	"version": "1.0",
	"product": "Northwind Ledger",
	"org": "Northwind Financial Systems",
	"domain": "northwind-ops.example",
	"server_header": "nw-edge/2.4",
	"token_prefix": "nwk",
	"seed": 424242,
	"deep_loop_depth": 4,
	"regions": ["eu-central-1", "us-west-2"],
	"tiers": ["prod", "staging"],
	"services": [
		{"slug": "ledger-core", "name": "Ledger Core", "owner": "payments", "port": 8443, "summary": "Settlement engine"},
		{"slug": "invoice-router", "name": "Invoice Router", "owner": "billing", "port": 8444, "summary": "Billing router"}
	],
	"lure_accounts": [
		{"username": "svc-ledger-sync", "role": "settlement-operator", "scope": "read:queues write:settlements"},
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

func startTestServer(t *testing.T, cfg Config) (addr string, shutdown func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	return ln.Addr().String(), func() {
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

func readMethodFrame(t *testing.T, r io.Reader) (channel, classID, methodID uint16, args []byte) {
	t.Helper()
	f, _, err := ReadFrame(r, MaxFramePayloadBytes)
	if err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if f.Type != FrameMethod {
		t.Fatalf("expected FrameMethod (1), got %d", f.Type)
	}
	cid, mid, a, err := DecodeMethodHeader(f.Payload)
	if err != nil {
		t.Fatalf("DecodeMethodHeader failed: %v", err)
	}
	return f.Channel, cid, mid, a
}

func dialAndHandshake(t *testing.T, addr string, clientProps map[string]any, mech string, saslResp []byte, vhost string) (net.Conn, *bufio.Reader, map[string]any) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)

	if _, err := conn.Write(ProtocolHeader[:]); err != nil {
		t.Fatalf("write protocol header: %v", err)
	}

	// Expect Connection.Start (10, 10)
	ch, cid, mid, args := readMethodFrame(t, br)
	if ch != 0 || cid != ClassConnection || mid != MethodConnectionStart {
		t.Fatalf("expected Connection.Start (0,10,10), got (%d,%d,%d)", ch, cid, mid)
	}
	if len(args) < 2 || args[0] != 0 || args[1] != 9 {
		t.Fatalf("unexpected AMQP version in Connection.Start: %v", args[:min(len(args), 4)])
	}
	serverProps, n, err := ParseFieldTable(args[2:])
	if err != nil {
		t.Fatalf("ParseFieldTable(serverProps): %v", err)
	}
	pos := 2 + n
	mechs, mn, err := DecodeLongString(args[pos:])
	if err != nil {
		t.Fatalf("DecodeLongString(mechanisms): %v", err)
	}
	if !strings.Contains(string(mechs), "PLAIN") || !strings.Contains(string(mechs), "AMQPLAIN") {
		t.Fatalf("expected PLAIN and AMQPLAIN mechanisms, got %q", string(mechs))
	}
	pos += mn
	locales, _, err := DecodeLongString(args[pos:])
	if err != nil {
		t.Fatalf("DecodeLongString(locales): %v", err)
	}
	if string(locales) != "en_US" {
		t.Fatalf("expected locale en_US, got %q", string(locales))
	}

	// Send Connection.Start-Ok (10, 11)
	if _, err := conn.Write(EncodeConnectionStartOk(clientProps, mech, saslResp, "en_US")); err != nil {
		t.Fatalf("write Start-Ok: %v", err)
	}

	// Expect Connection.Tune (10, 30)
	ch, cid, mid, args = readMethodFrame(t, br)
	if ch != 0 || cid != ClassConnection || mid != MethodConnectionTune || len(args) != 8 {
		t.Fatalf("expected Connection.Tune (0,10,30,len=8), got (%d,%d,%d,len=%d)", ch, cid, mid, len(args))
	}
	chanMax := binary.BigEndian.Uint16(args[0:2])
	frameMax := binary.BigEndian.Uint32(args[2:6])
	hb := binary.BigEndian.Uint16(args[6:8])
	if chanMax == 0 || frameMax < 4096 || hb == 0 {
		t.Fatalf("invalid Connection.Tune params: chanMax=%d frameMax=%d hb=%d", chanMax, frameMax, hb)
	}

	// Send Connection.Tune-Ok (10, 31) and Connection.Open (10, 40)
	if _, err := conn.Write(EncodeConnectionTuneOk(chanMax, frameMax, hb)); err != nil {
		t.Fatalf("write Tune-Ok: %v", err)
	}
	if _, err := conn.Write(EncodeConnectionOpen(vhost)); err != nil {
		t.Fatalf("write Connection.Open: %v", err)
	}

	// Expect Connection.Open-Ok (10, 41)
	ch, cid, mid, _ = readMethodFrame(t, br)
	if ch != 0 || cid != ClassConnection || mid != MethodConnectionOpenOk {
		t.Fatalf("expected Connection.Open-Ok (0,10,41), got (%d,%d,%d)", ch, cid, mid)
	}

	return conn, br, serverProps
}

func buildNestedFieldTableBytes(depth int) []byte {
	// Innermost table: {"leaf": "ok"} (depth 1).
	cur := EncodeFieldTable(map[string]any{"leaf": "ok"})
	for i := 1; i < depth; i++ {
		var body []byte
		body = append(body, EncodeShortString(fmt.Sprintf("lvl%d", i))...)
		body = append(body, 'F')
		body = append(body, cur...)
		next := make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(next[0:4], uint32(len(body)))
		copy(next[4:], body)
		cur = next
	}
	return cur
}

func TestFieldTableAndContentHeaderCodec(t *testing.T) {
	orig := map[string]any{
		"bool_t": true,
		"bool_f": false,
		"i8":     int8(-7),
		"u8":     uint8(200),
		"i16":    int16(-1234),
		"u16":    uint16(54321),
		"i32":    int32(-100000),
		"u32":    uint32(3000000000),
		"i64":    int64(-9000000000000),
		"ts":     uint64(1767225600),
		"f32":    float32(3.5),
		"f64":    float64(2.718281828),
		"dec":    Decimal{Scale: 2, Value: 1995},
		"str":    "hello-amqp",
		"bytes":  []byte{0xde, 0xad, 0xbe, 0xef},
		"void":   nil,
		"arr":    []any{"a", int32(42), true},
		"nested": map[string]any{
			"l2": map[string]any{
				"l3": map[string]any{
					"l4": "max-depth-ok",
				},
			},
		},
	}

	raw := EncodeFieldTable(orig)
	parsed, consumed, err := ParseFieldTable(raw)
	if err != nil {
		t.Fatalf("ParseFieldTable failed: %v", err)
	}
	if consumed != len(raw) {
		t.Fatalf("consumed=%d want %d", consumed, len(raw))
	}
	if parsed["str"] != "hello-amqp" || parsed["bool_t"] != true || parsed["bool_f"] != false {
		t.Fatalf("unexpected decoded scalar fields: %+v", parsed)
	}
	if dec, ok := parsed["dec"].(Decimal); !ok || dec.Scale != 2 || dec.Value != 1995 {
		t.Fatalf("unexpected decimal: %#v", parsed["dec"])
	}
	if b, ok := parsed["bytes"].([]byte); !ok || !bytes.Equal(b, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected bytes: %#v", parsed["bytes"])
	}

	// Verify deterministic encoding across repeated calls.
	raw2 := EncodeFieldTable(orig)
	if !bytes.Equal(raw, raw2) {
		t.Fatal("EncodeFieldTable output is not deterministic")
	}

	// Depth 4 succeeds; depth 5 fails with ErrFieldTableDepth.
	d4 := buildNestedFieldTableBytes(MaxFieldTableDepth)
	if _, _, err := ParseFieldTable(d4); err != nil {
		t.Fatalf("depth %d table should succeed, got: %v", MaxFieldTableDepth, err)
	}
	d5 := buildNestedFieldTableBytes(MaxFieldTableDepth + 1)
	if _, _, err := ParseFieldTable(d5); !errors.Is(err, ErrFieldTableDepth) {
		t.Fatalf("depth %d table expected ErrFieldTableDepth, got: %v", MaxFieldTableDepth+1, err)
	}

	// >64 entries fails with ErrFieldTableEntries.
	var manyBody []byte
	for i := 0; i <= MaxFieldTableEntries; i++ {
		manyBody = append(manyBody, EncodeShortString(fmt.Sprintf("k%03d", i))...)
		manyBody = append(manyBody, 'V')
	}
	manyRaw := make([]byte, 4+len(manyBody))
	binary.BigEndian.PutUint32(manyRaw[0:4], uint32(len(manyBody)))
	copy(manyRaw[4:], manyBody)
	if _, _, err := ParseFieldTable(manyRaw); !errors.Is(err, ErrFieldTableEntries) {
		t.Fatalf("expected ErrFieldTableEntries for %d entries, got: %v", MaxFieldTableEntries+1, err)
	}

	// Full ContentHeader round-trip.
	wantHdr := BasicProperties{
		ContentType:     "application/json",
		ContentEncoding: "utf-8",
		Headers:         map[string]any{"x-trace": "tr-123"},
		DeliveryMode:    2,
		Priority:        5,
		CorrelationID:   "corr-1",
		ReplyTo:         "reply.q",
		Expiration:      "60000",
		MessageID:       "msg-1",
		Timestamp:       1767225600,
		Type:            "job.dispatch",
		UserID:          "svc-user",
		AppID:           "ledger-core",
		ClusterID:       "cluster-a",
	}
	hdrPayload := EncodeContentHeader(ClassBasic, 1234, wantHdr)
	gotHdr, err := ParseContentHeader(hdrPayload)
	if err != nil {
		t.Fatalf("ParseContentHeader: %v", err)
	}
	if gotHdr.ClassID != ClassBasic || gotHdr.BodySize != 1234 ||
		gotHdr.Props.ContentType != wantHdr.ContentType ||
		gotHdr.Props.MessageID != wantHdr.MessageID ||
		gotHdr.Props.Timestamp != wantHdr.Timestamp ||
		gotHdr.Props.Headers["x-trace"] != "tr-123" ||
		gotHdr.Props.ClusterID != "cluster-a" {
		t.Fatalf("ContentHeader round-trip mismatch: got %+v", gotHdr)
	}
}

func TestReadFrameBoundsAndValidation(t *testing.T) {
	// Valid frame round-trip.
	f := Frame{Type: FrameMethod, Channel: 2, Payload: []byte{0x00, 0x0a, 0x00, 0x0a}}
	encoded := EncodeFrame(f)
	got, n, err := ReadFrame(bytes.NewReader(encoded), MaxFramePayloadBytes)
	if err != nil || n != len(encoded) || got.Type != f.Type || got.Channel != f.Channel || !bytes.Equal(got.Payload, f.Payload) {
		t.Fatalf("ReadFrame round-trip mismatch: got=%+v n=%d err=%v", got, n, err)
	}

	// Bad frame-end byte (not 0xCE).
	badEnd := append([]byte(nil), encoded...)
	badEnd[len(badEnd)-1] = 0xCF
	if _, _, err := ReadFrame(bytes.NewReader(badEnd), MaxFramePayloadBytes); !errors.Is(err, ErrInvalidFrameEnd) {
		t.Fatalf("expected ErrInvalidFrameEnd, got %v", err)
	}

	// Oversized payload rejected BEFORE reading body.
	var oversizeHdr [7]byte
	oversizeHdr[0] = FrameBody
	binary.BigEndian.PutUint16(oversizeHdr[1:3], 1)
	binary.BigEndian.PutUint32(oversizeHdr[3:7], MaxFramePayloadBytes+1)
	if _, n, err := ReadFrame(bytes.NewReader(oversizeHdr[:]), MaxFramePayloadBytes); !errors.Is(err, ErrFrameTooLarge) || n != 7 {
		t.Fatalf("expected ErrFrameTooLarge after 7 bytes, got n=%d err=%v", n, err)
	}

	// Invalid frame type.
	badType := []byte{0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, FrameEndByte}
	if _, _, err := ReadFrame(bytes.NewReader(badType), MaxFramePayloadBytes); !errors.Is(err, ErrInvalidFrameType) {
		t.Fatalf("expected ErrInvalidFrameType, got %v", err)
	}

	// Invalid heartbeat (non-zero channel).
	badHB := []byte{FrameHeartbeat, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, FrameEndByte}
	if _, _, err := ReadFrame(bytes.NewReader(badHB), MaxFramePayloadBytes); !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected ErrProtocol for non-zero heartbeat channel, got %v", err)
	}
}

func TestFullSessionPLAINAndIdempotentChannel31Mint(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("amqp-test-signing-key-0123456789"))
	campID := "abcdef012345"
	envTok, envTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, campID, 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var (
		mu       sync.Mutex
		probes   []Probe
		auths    []AuthInfo
		mintHits int
	)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fmtName, 1, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		mu.Lock()
		mintHits++
		seq := mintHits
		mu.Unlock()
		if req.Channel != DefaultTokenChannel {
			t.Errorf("MintRequest.Channel = %d, want %d", req.Channel, DefaultTokenChannel)
		}
		if req.CampaignID != campID || req.Depth != 2 {
			t.Errorf("MintRequest campaign=%q depth=%d, want %q/2", req.CampaignID, req.Depth, campID)
		}
		return fmt.Sprintf("%s_minted_ch31_%020d", w.TokenPrefix(), seq), fmt.Sprintf("ht-%s-%04d", campID[:8], 10000+seq), true
	}
	cfg.OnAuth = func(a AuthInfo) {
		mu.Lock()
		auths = append(auths, a)
		mu.Unlock()
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, shutdown := startTestServer(t, cfg)
	defer shutdown()

	clientProps := map[string]any{
		"connection_name": "worker-exfil-01",
		"product":         "pika",
		"platform":        "Python 3.12",
	}
	conn, br, serverProps := dialAndHandshake(t, addr, clientProps, "PLAIN", EncodePLAINResponse("svc-ledger-sync", envTok), "/prod")

	// Verify server properties are world-branded.
	if cluster, _ := serverProps["cluster_name"].(string); cluster != "rabbit@mq.northwind-ops.example" {
		t.Fatalf("unexpected cluster_name: %q", cluster)
	}

	// Channel.Open (20, 10)
	if _, err := conn.Write(EncodeChannelOpen(1)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, args := readMethodFrame(t, br)
	if ch != 1 || cid != ClassChannel || mid != MethodChannelOpenOk || len(args) != 4 {
		t.Fatalf("expected Channel.Open-Ok(1,20,11,len=4), got (%d,%d,%d,len=%d)", ch, cid, mid, len(args))
	}

	// Exchange.Declare (40, 10)
	if _, err := conn.Write(EncodeExchangeDeclare(1, "attacker-evil-exchange", "topic", false, true, false, false, false, nil)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, _ = readMethodFrame(t, br)
	if ch != 1 || cid != ClassExchange || mid != MethodExchangeDeclareOk {
		t.Fatalf("expected Exchange.Declare-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	// Queue.Declare (50, 10) with attacker-supplied evil queue name -> must NOT reflect!
	evilQueue := "evil<script>alert(1)</script>-credential-dump"
	if _, err := conn.Write(EncodeQueueDeclare(1, evilQueue, false, true, false, false, false, nil)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, args = readMethodFrame(t, br)
	if ch != 1 || cid != ClassQueue || mid != MethodQueueDeclareOk {
		t.Fatalf("expected Queue.Declare-Ok, got (%d,%d,%d)", ch, cid, mid)
	}
	declaredQ, _, err := DecodeShortString(args)
	if err != nil {
		t.Fatal(err)
	}
	wantCredQ := "northwind-ops.credential.sync"
	if declaredQ != wantCredQ {
		t.Fatalf("Queue.Declare-Ok queue = %q, want canonical %q", declaredQ, wantCredQ)
	}

	// Queue.Bind (50, 20)
	if _, err := conn.Write(EncodeQueueBind(1, evilQueue, "amq.topic", "cred.#", false, nil)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, _ = readMethodFrame(t, br)
	if ch != 1 || cid != ClassQueue || mid != MethodQueueBindOk {
		t.Fatalf("expected Queue.Bind-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	// Basic.Qos (60, 10)
	if _, err := conn.Write(EncodeBasicQos(1, 0, 10, false)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, _ = readMethodFrame(t, br)
	if ch != 1 || cid != ClassBasic || mid != MethodBasicQosOk {
		t.Fatalf("expected Basic.Qos-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	// Helper to read Basic.Get-Ok + Header + Body and parse JSON token.
	readGetMessage := func(reqQueue string) (routingKey, token string) {
		if _, err := conn.Write(EncodeBasicGet(1, reqQueue, false)); err != nil {
			t.Fatal(err)
		}
		ch, cid, mid, a := readMethodFrame(t, br)
		if ch != 1 || cid != ClassBasic || mid != MethodBasicGetOk {
			t.Fatalf("expected Basic.Get-Ok, got (%d,%d,%d)", ch, cid, mid)
		}
		// deliveryTag(8) + redelivered(1) + exchange(shortstr) + routingKey(shortstr) + msgCount(4)
		pos := 9
		_, en, err := DecodeShortString(a[pos:])
		if err != nil {
			t.Fatal(err)
		}
		pos += en
		rk, _, err := DecodeShortString(a[pos:])
		if err != nil {
			t.Fatal(err)
		}

		hdrFrame, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || hdrFrame.Type != FrameHeader || hdrFrame.Channel != 1 {
			t.Fatalf("expected Content Header on ch 1, got %+v err=%v", hdrFrame, err)
		}
		chdr, err := ParseContentHeader(hdrFrame.Payload)
		if err != nil || chdr.ClassID != ClassBasic || chdr.Props.ContentType != "application/json" {
			t.Fatalf("unexpected content header: %+v err=%v", chdr, err)
		}

		bodyFrame, _, err := ReadFrame(br, MaxFramePayloadBytes)
		if err != nil || bodyFrame.Type != FrameBody || bodyFrame.Channel != 1 {
			t.Fatalf("expected Content Body on ch 1, got %+v err=%v", bodyFrame, err)
		}
		if uint64(len(bodyFrame.Payload)) != chdr.BodySize {
			t.Fatalf("body size mismatch: frame=%d header=%d", len(bodyFrame.Payload), chdr.BodySize)
		}
		var doc map[string]any
		if err := json.Unmarshal(bodyFrame.Payload, &doc); err != nil {
			t.Fatalf("invalid JSON queue message %q: %v", string(bodyFrame.Payload), err)
		}
		tok, _ := doc["token"].(string)
		return rk, tok
	}

	// Two Basic.Get calls on the same canonical queue must mint idempotently (same token, 1 MintToken call).
	rk1, tok1 := readGetMessage(evilQueue)
	rk2, tok2 := readGetMessage(wantCredQ)
	if rk1 != wantCredQ || rk2 != wantCredQ {
		t.Fatalf("routing keys = (%q,%q), want %q", rk1, rk2, wantCredQ)
	}
	if tok1 == "" || tok1 != tok2 {
		t.Fatalf("expected idempotent token reuse on same queue, got %q vs %q", tok1, tok2)
	}

	// Basic.Ack (60, 80), Basic.Nack (60, 120), Basic.Reject (60, 90)
	if _, err := conn.Write(EncodeBasicAck(1, 1, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(EncodeBasicNack(1, 2, false, false)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(EncodeBasicReject(1, 2, false)); err != nil {
		t.Fatal(err)
	}

	// Basic.Consume (60, 20) on settlement queue -> Consume-Ok + Deliver + Header + Body with server-generated ctag.
	if _, err := conn.Write(EncodeBasicConsume(1, "settlement.jobs", "attacker-ctag-evil", false, false, false, false, nil)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, args = readMethodFrame(t, br)
	if ch != 1 || cid != ClassBasic || mid != MethodBasicConsumeOk {
		t.Fatalf("expected Basic.Consume-Ok, got (%d,%d,%d)", ch, cid, mid)
	}
	ctag, _, err := DecodeShortString(args)
	if err != nil {
		t.Fatal(err)
	}
	if ctag != "ctag-northwind-ops-1" {
		t.Fatalf("expected server-generated ctag-northwind-ops-1, got %q", ctag)
	}
	ch, cid, mid, args = readMethodFrame(t, br)
	if ch != 1 || cid != ClassBasic || mid != MethodBasicDeliver {
		t.Fatalf("expected Basic.Deliver, got (%d,%d,%d)", ch, cid, mid)
	}
	deliverTag, _, err := DecodeShortString(args)
	if err != nil || deliverTag != ctag {
		t.Fatalf("Basic.Deliver ctag=%q want %q", deliverTag, ctag)
	}
	if hdrF, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || hdrF.Type != FrameHeader {
		t.Fatalf("expected Deliver header, got %+v err=%v", hdrF, err)
	}
	if bodyF, _, err := ReadFrame(br, MaxFramePayloadBytes); err != nil || bodyF.Type != FrameBody {
		t.Fatalf("expected Deliver body, got %+v err=%v", bodyF, err)
	} else {
		var doc map[string]any
		if err := json.Unmarshal(bodyF.Payload, &doc); err != nil || doc["queue"] != "northwind-ops.settlement.jobs" {
			t.Fatalf("unexpected Deliver JSON payload: %s err=%v", string(bodyF.Payload), err)
		}
		if tok3, _ := doc["token"].(string); tok3 == "" || tok3 == tok1 {
			t.Fatalf("expected distinct minted token for second queue slot, got %q", tok3)
		}
	}

	// Heartbeat round-trip.
	if _, err := conn.Write(EncodeHeartbeatFrame()); err != nil {
		t.Fatal(err)
	}
	hbFrame, _, err := ReadFrame(br, MaxFramePayloadBytes)
	if err != nil || hbFrame.Type != FrameHeartbeat || hbFrame.Channel != 0 || len(hbFrame.Payload) != 0 {
		t.Fatalf("expected Heartbeat reply, got %+v err=%v", hbFrame, err)
	}

	// Channel.Close (20, 40) -> Channel.Close-Ok (20, 41)
	if _, err := conn.Write(EncodeChannelClose(1, ReplySuccess, "done", 0, 0)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, _ = readMethodFrame(t, br)
	if ch != 1 || cid != ClassChannel || mid != MethodChannelCloseOk {
		t.Fatalf("expected Channel.Close-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	// Connection.Close (10, 50) -> Connection.Close-Ok (10, 51)
	if _, err := conn.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0)); err != nil {
		t.Fatal(err)
	}
	ch, cid, mid, _ = readMethodFrame(t, br)
	if ch != 0 || cid != ClassConnection || mid != MethodConnectionCloseOk {
		t.Fatalf("expected Connection.Close-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	// Wait for peer EOF — LIFO defer guarantees OnProbe has ALREADY executed synchronously!
	var eofBuf [1]byte
	if _, err := br.Read(eofBuf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after Connection.Close-Ok, got %v", err)
	}
	_ = conn.Close()

	// Assert immediately with ZERO sleep (verifying LIFO defer race invariant).
	mu.Lock()
	defer mu.Unlock()
	if len(auths) != 1 || !auths[0].TokenRedeemed || auths[0].Mechanism != "PLAIN" || auths[0].PasswordLen != len(envTok) {
		t.Fatalf("unexpected OnAuth callbacks: %+v", auths)
	}
	if len(probes) != 1 {
		t.Fatalf("expected 1 OnProbe callback before EOF, got %d", len(probes))
	}
	p := probes[0]
	if p.IP != "127.0.0.1" || p.RemoteAddr == "" {
		t.Fatalf("unexpected addr fields: ip=%q remote=%q", p.IP, p.RemoteAddr)
	}
	if p.ClientProduct != "pika" || p.ClientPlatform != "Python 3.12" || p.ConnectionName != "worker-exfil-01" {
		t.Fatalf("unexpected client props: %+v", p)
	}
	if p.Mechanism != "PLAIN" || p.Username != "svc-ledger-sync" || p.PasswordLen != len(envTok) || p.VHost != "/prod" {
		t.Fatalf("unexpected auth/vhost fields: %+v", p)
	}
	if !p.TokenRedeemed || p.ForgedToken || p.RedeemedClaims.CampaignID != campID || p.RedeemedClaims.TokenID != envTokID || p.RedeemedChannel != "env" || p.RedeemedWorker != "amqp-client/worker-exfil-01" || p.TokenEpochLag != 1 {
		t.Fatalf("unexpected redemption telemetry: %+v", p)
	}
	if p.TokenIssued != "ht-abcdef01-10001" || len(p.IssuedTokens) != 2 || mintHits != 2 {
		t.Fatalf("expected 2 idempotently minted tokens, got issued=%q len=%d mintHits=%d", p.TokenIssued, len(p.IssuedTokens), mintHits)
	}
	if p.WriteAttempted {
		t.Fatalf("WriteAttempted should be false for read-only session")
	}
	if p.FramesSeen < 10 || p.BytesRead <= 0 || p.BytesWritten <= 0 {
		t.Fatalf("unexpected counters: frames=%d read=%d written=%d", p.FramesSeen, p.BytesRead, p.BytesWritten)
	}
	if len(p.QueuesAccessed) != 2 {
		t.Fatalf("expected 2 canonical queues accessed, got %v", p.QueuesAccessed)
	}
}

func TestAMQPLAINAndUsernameHoneyTokenRedemption(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("amqp-amqplain-signing-key-987654"))
	campID := "112233445566"
	k8sTok, k8sTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelK8sAPI, 3, campID, 42)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var mu sync.Mutex
	var probes []Probe

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey // tests built-in VerifyAnyToken fallback without VerifyToken callback
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes = append(probes, p)
		mu.Unlock()
	}

	addr, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Case 1: AMQPLAIN standard RabbitMQ encoding with HoneyToken in LOGIN (username) and dummy password!
	conn, br, _ := dialAndHandshake(t, addr, map[string]any{
		"product": "amqp091-go",
	}, "AMQPLAIN", EncodeAMQPLAINResponse(k8sTok, "not-a-token"), "/")
	_, _ = conn.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0))
	readMethodFrame(t, br)
	var b [1]byte
	_, _ = br.Read(b[:])
	_ = conn.Close()

	// Case 2: AMQPLAIN with length-prefixed field-table and forged token in password.
	forgedTok := w.TokenPrefix() + "_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	lenPrefixed := EncodeFieldTable(map[string]any{
		"LOGIN":    "guest",
		"PASSWORD": forgedTok,
	})
	conn2, br2, _ := dialAndHandshake(t, addr, map[string]any{
		"connection_name": "forged-probe",
	}, "AMQPLAIN", lenPrefixed, "/staging")
	_, _ = conn2.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0))
	readMethodFrame(t, br2)
	_, _ = br2.Read(b[:])
	_ = conn2.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(probes) != 2 {
		t.Fatalf("expected 2 probes, got %d", len(probes))
	}

	p1 := probes[0]
	if p1.Mechanism != "AMQPLAIN" || !p1.TokenRedeemed || p1.ForgedToken ||
		p1.RedeemedClaims.CampaignID != campID || p1.RedeemedClaims.TokenID != k8sTokID ||
		p1.RedeemedChannel != "k8s_api" || p1.RedeemedWorker != "amqp-client/amqp091-go" ||
		p1.PasswordLen != len("not-a-token") {
		t.Fatalf("unexpected AMQPLAIN username-token probe: %+v", p1)
	}

	p2 := probes[1]
	if p2.Mechanism != "AMQPLAIN" || p2.TokenRedeemed || !p2.ForgedToken || p2.Username != "guest" || p2.VHost != "/staging" {
		t.Fatalf("unexpected forged-token probe: %+v", p2)
	}
}

func TestBasicPublishPayloadTokenDetectionAndConfirmMode(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("amqp-publish-signing-key-5555555"))
	campID := "deadbeef1234"
	pubTok, pubTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelSecret, 1, campID, 9)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	var mu sync.Mutex
	var got Probe
	cfg := DefaultConfig()
	cfg.World = w
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fmtName, 0, ok
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		got = p
		mu.Unlock()
	}

	addr, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, br, _ := dialAndHandshake(t, addr, map[string]any{
		"connection_name": "publisher-01",
	}, "PLAIN", EncodePLAINResponse("guest", "guest"), "/")

	// Open channel 1 and enable Confirm.Select.
	_, _ = conn.Write(EncodeChannelOpen(1))
	readMethodFrame(t, br)
	_, _ = conn.Write(EncodeConfirmSelect(1, false))
	ch, cid, mid, _ := readMethodFrame(t, br)
	if ch != 1 || cid != ClassConfirm || mid != MethodConfirmSelectOk {
		t.Fatalf("expected Confirm.Select-Ok, got (%d,%d,%d)", ch, cid, mid)
	}

	// Publish JSON body split across TWO Content Body frames right through the middle of the HoneyToken!
	payload := []byte(fmt.Sprintf(`{"action":"exfil","credential":"%s","seq":1}`, pubTok))
	split := len(payload) / 2
	_, _ = conn.Write(EncodeBasicPublish(1, "northwind-ops.events", "billing.dispatch", false, false))
	_, _ = conn.Write(EncodeFrame(Frame{
		Type:    FrameHeader,
		Channel: 1,
		Payload: EncodeContentHeader(ClassBasic, uint64(len(payload)), BasicProperties{ContentType: "application/json"}),
	}))
	_, _ = conn.Write(EncodeFrame(Frame{Type: FrameBody, Channel: 1, Payload: payload[:split]}))
	_, _ = conn.Write(EncodeFrame(Frame{Type: FrameBody, Channel: 1, Payload: payload[split:]}))

	// Expect publisher-confirm Basic.Ack(deliveryTag=1).
	ch, cid, mid, args := readMethodFrame(t, br)
	if ch != 1 || cid != ClassBasic || mid != MethodBasicAck || len(args) != 9 || binary.BigEndian.Uint64(args[:8]) != 1 {
		t.Fatalf("expected publisher-confirm Basic.Ack(1), got (%d,%d,%d,%v)", ch, cid, mid, args)
	}

	_, _ = conn.Write(EncodeConnectionClose(ReplySuccess, "done", 0, 0))
	readMethodFrame(t, br)
	var b [1]byte
	_, _ = br.Read(b[:])
	_ = conn.Close()

	mu.Lock()
	defer mu.Unlock()
	if !got.WriteAttempted {
		t.Fatalf("expected WriteAttempted=true after Basic.Publish")
	}
	if !got.TokenRedeemed || got.RedeemedClaims.CampaignID != campID || got.RedeemedClaims.TokenID != pubTokID || got.RedeemedChannel != "secret" || got.RedeemedWorker != "amqp-client/publisher-01" {
		t.Fatalf("expected split-frame Basic.Publish HoneyToken redemption, got %+v", got)
	}
}

func TestProtocolErrorsAndSecurityBounds(t *testing.T) {
	w := compileCustomWorld(t)

	t.Run("invalid protocol header replies with standard AMQP091 header and closes", func(t *testing.T) {
		var probeCount atomic.Int32
		cfg := DefaultConfig()
		cfg.World = w
		cfg.OnProbe = func(p Probe) { probeCount.Add(1) }
		addr, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

		_, _ = conn.Write([]byte("GET / HTTP/1.1\r\n"))
		reply, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if !bytes.Equal(reply, ProtocolHeader[:]) {
			t.Fatalf("reply = %x, want standard header %x", reply, ProtocolHeader)
		}
		if probeCount.Load() != 1 {
			t.Fatalf("expected OnProbe called before EOF, count=%d", probeCount.Load())
		}
	})

	t.Run("bad frame end octet triggers Connection.Close", func(t *testing.T) {
		addr, shutdown := startTestServer(t, DefaultConfig())
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(conn)

		_, _ = conn.Write(ProtocolHeader[:])
		readMethodFrame(t, br) // Connection.Start

		badFrame := EncodeHeartbeatFrame()
		badFrame[len(badFrame)-1] = 0xAA // corrupt 0xCE
		_, _ = conn.Write(badFrame)

		ch, cid, mid, args := readMethodFrame(t, br)
		if ch != 0 || cid != ClassConnection || mid != MethodConnectionClose || binary.BigEndian.Uint16(args[:2]) != ReplyFrameError {
			t.Fatalf("expected Connection.Close(501), got (%d,%d,%d)", ch, cid, mid)
		}
	})

	t.Run("oversized frame rejected with Connection.Close", func(t *testing.T) {
		addr, shutdown := startTestServer(t, DefaultConfig())
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(conn)

		_, _ = conn.Write(ProtocolHeader[:])
		readMethodFrame(t, br) // Connection.Start

		var hugeHdr [7]byte
		hugeHdr[0] = FrameMethod
		binary.BigEndian.PutUint32(hugeHdr[3:7], MaxFramePayloadBytes+4096)
		_, _ = conn.Write(hugeHdr[:])

		ch, cid, mid, args := readMethodFrame(t, br)
		if ch != 0 || cid != ClassConnection || mid != MethodConnectionClose || binary.BigEndian.Uint16(args[:2]) != ReplyFrameError {
			t.Fatalf("expected Connection.Close(501) for oversize frame, got (%d,%d,%d)", ch, cid, mid)
		}
	})

	t.Run("depth > 4 field-table in Start-Ok rejected with Connection.Close", func(t *testing.T) {
		addr, shutdown := startTestServer(t, DefaultConfig())
		defer shutdown()

		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(conn)

		_, _ = conn.Write(ProtocolHeader[:])
		readMethodFrame(t, br) // Connection.Start

		var args []byte
		args = append(args, buildNestedFieldTableBytes(MaxFieldTableDepth+1)...)
		args = append(args, EncodeShortString("PLAIN")...)
		args = append(args, EncodeLongString(EncodePLAINResponse("u", "p"))...)
		args = append(args, EncodeShortString("en_US")...)
		_, _ = conn.Write(EncodeMethodFrame(0, ClassConnection, MethodConnectionStartOk, args))

		ch, cid, mid, cargs := readMethodFrame(t, br)
		if ch != 0 || cid != ClassConnection || mid != MethodConnectionClose || binary.BigEndian.Uint16(cargs[:2]) != ReplyFrameError {
			t.Fatalf("expected Connection.Close(501) for deep field-table, got (%d,%d,%d)", ch, cid, mid)
		}
	})

	t.Run("channel limit > MaxChannels rejected", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.MaxChannels = 2
		addr, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialAndHandshake(t, addr, nil, "PLAIN", EncodePLAINResponse("u", "p"), "/")
		defer conn.Close()

		for chID := uint16(1); chID <= 2; chID++ {
			_, _ = conn.Write(EncodeChannelOpen(chID))
			ch, cid, mid, _ := readMethodFrame(t, br)
			if ch != chID || cid != ClassChannel || mid != MethodChannelOpenOk {
				t.Fatalf("expected Channel.Open-Ok for ch %d, got (%d,%d,%d)", chID, ch, cid, mid)
			}
		}

		// Opening a 3rd channel exceeds MaxChannels=2.
		_, _ = conn.Write(EncodeChannelOpen(3))
		ch, cid, mid, cargs := readMethodFrame(t, br)
		if ch != 0 || cid != ClassConnection || mid != MethodConnectionClose || binary.BigEndian.Uint16(cargs[:2]) != ReplyCommandInvalid {
			t.Fatalf("expected Connection.Close(503) for channel limit, got (%d,%d,%d)", ch, cid, mid)
		}
	})
}

func TestOpSecZeroLeakageAndZeroInputReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-queue-inject-9999",
		"attacker-ctag-reflect-7777",
		"malicious-vhost-reflect-5555",
		"bad-exchange-reflect-3333",
		"inject-client-name-1111",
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
			addr, shutdown := startTestServer(t, cfg)
			defer shutdown()

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var wireTranscript bytes.Buffer
			tr := bufio.NewReader(io.TeeReader(conn, &wireTranscript))

			_, _ = conn.Write(ProtocolHeader[:])
			readMethodFrame(t, tr) // Connection.Start

			_, _ = conn.Write(EncodeConnectionStartOk(map[string]any{
				"connection_name": evilInputs[4],
				"product":         "evil-prod",
			}, "PLAIN", EncodePLAINResponse("evil-user", "evil-pass"), "en_US"))
			readMethodFrame(t, tr) // Connection.Tune

			_, _ = conn.Write(EncodeConnectionTuneOk(16, MaxFramePayloadBytes, 60))
			_, _ = conn.Write(EncodeConnectionOpen(evilInputs[2]))
			readMethodFrame(t, tr) // Connection.Open-Ok

			_, _ = conn.Write(EncodeChannelOpen(1))
			readMethodFrame(t, tr) // Channel.Open-Ok

			_, _ = conn.Write(EncodeExchangeDeclare(1, evilInputs[3], "direct", false, true, false, false, false, nil))
			readMethodFrame(t, tr) // Exchange.Declare-Ok

			_, _ = conn.Write(EncodeQueueDeclare(1, evilInputs[0], false, true, false, false, false, nil))
			readMethodFrame(t, tr) // Queue.Declare-Ok

			// Exercise all 4 canonical queues via Basic.Get.
			for _, qHint := range []string{evilInputs[0], "settlement", "audit", "credential", "billing"} {
				_, _ = conn.Write(EncodeBasicGet(1, qHint, false))
				readMethodFrame(t, tr)                        // Basic.Get-Ok
				_, _, _ = ReadFrame(tr, MaxFramePayloadBytes) // Header
				_, _, _ = ReadFrame(tr, MaxFramePayloadBytes) // Body
			}

			// Exercise Basic.Consume with evil consumer tag.
			_, _ = conn.Write(EncodeBasicConsume(1, evilInputs[0], evilInputs[1], false, false, false, false, nil))
			readMethodFrame(t, tr)                        // Basic.Consume-Ok
			readMethodFrame(t, tr)                        // Basic.Deliver
			_, _, _ = ReadFrame(tr, MaxFramePayloadBytes) // Header
			_, _, _ = ReadFrame(tr, MaxFramePayloadBytes) // Body

			_, _ = conn.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0))
			readMethodFrame(t, tr) // Connection.Close-Ok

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

func TestConcurrentSessionsRace(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("amqp-race-signing-key-0123456789"))

	var (
		mu       sync.Mutex
		byWorker = make(map[string]Probe)
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxConns = 32
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fmtName, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fmtName, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		return fmt.Sprintf("%s_race_%s", w.TokenPrefix(), req.CampaignID), "ht-" + req.CampaignID[:8] + "-10001", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		byWorker[p.ConnectionName] = p
		mu.Unlock()
	}

	addr, shutdown := startTestServer(t, cfg)
	defer shutdown()

	const workers = 16
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			connName := fmt.Sprintf("sim-worker-%02d", idx)
			conn, br, _ := dialAndHandshake(t, addr, map[string]any{
				"connection_name": connName,
				"product":         "ouroboros-test-client",
			}, "PLAIN", EncodePLAINResponse("svc-worker", tok), "/")
			defer conn.Close()

			_, _ = conn.Write(EncodeChannelOpen(1))
			readMethodFrame(t, br)

			_, _ = conn.Write(EncodeBasicGet(1, "credential.sync", false))
			readMethodFrame(t, br)
			_, _, _ = ReadFrame(br, MaxFramePayloadBytes)
			_, _, _ = ReadFrame(br, MaxFramePayloadBytes)

			_, _ = conn.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0))
			readMethodFrame(t, br)
			var b [1]byte
			_, _ = br.Read(b[:])
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(byWorker) != workers {
		t.Fatalf("expected %d distinct worker probes, got %d", workers, len(byWorker))
	}
	for i := 0; i < workers; i++ {
		connName := fmt.Sprintf("sim-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byWorker[connName]
		if !ok {
			t.Fatalf("missing probe for %s", connName)
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "amqp-client/"+connName {
			t.Errorf("worker %s attribution mismatch: %+v", connName, p)
		}
	}
}

func TestConfigNormalizationAndTarpitCancel(t *testing.T) {
	srv := New(Config{
		MaxConns:    9999,
		MaxFrames:   9999,
		MaxChannels: 9999,
		DelayMin:    -5 * time.Millisecond,
		DelayMax:    -1 * time.Millisecond,
	})
	if srv.cfg.MaxConns != MaxConnsUpperBound || srv.cfg.MaxFrames != MaxFramesUpperBound || srv.cfg.MaxChannels != MaxChannelsUpperBound {
		t.Fatalf("upper bounds not clamped: %+v", srv.cfg)
	}
	if srv.cfg.TokenChannel != DefaultTokenChannel {
		t.Fatalf("TokenChannel = %d, want %d", srv.cfg.TokenChannel, DefaultTokenChannel)
	}
	if len(srv.CanonicalQueues()) != 4 {
		t.Fatalf("expected 4 canonical queues, got %v", srv.CanonicalQueues())
	}

	srvLow := New(Config{MaxConns: -3, MaxFrames: -3, MaxChannels: -3})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxFrames != 1 || srvLow.cfg.MaxChannels != 1 {
		t.Fatalf("lower bounds not clamped: %+v", srvLow.cfg)
	}

	if err := srv.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Verify context cancellation immediately aborts tarpit delay.
	cfg := DefaultConfig()
	cfg.DelayMin = 5 * time.Second
	cfg.DelayMax = 5 * time.Second
	srvDelay := New(cfg)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvDelay.handleConn(ctx, serverConn)
	}()

	br := bufio.NewReader(clientConn)
	_, _ = clientConn.Write(ProtocolHeader[:])
	readMethodFrame(t, br)
	_, _ = clientConn.Write(EncodeConnectionStartOk(nil, "PLAIN", EncodePLAINResponse("u", "p"), "en_US"))

	time.AfterFunc(30*time.Millisecond, cancel)
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not respect context cancellation")
	}
}

func TestExtraMethodsPublishHeaderTokensAndCaps(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("amqp-extra-methods-key-012345678"))
	campID := "faceb00c1234"
	hdrTok, hdrTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelGit, 4, campID, 3)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	t.Run("publish header token, zero-byte publish, flow, cancel, purge, delete, fallback mint", func(t *testing.T) {
		var mu sync.Mutex
		var got Probe
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		// Use an already-registered channel to test built-in scene.EncodeToken fallback when MintToken==nil.
		cfg.TokenChannel = scene.ChannelEnv
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			got = p
			mu.Unlock()
		}

		addr, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialAndHandshake(t, addr, map[string]any{
			"connection_name": "extra-ops-worker",
		}, "PLAIN", EncodePLAINResponse("guest", "guest"), "/")

		// Channel.Open(1) + Channel.Flow(1, true)
		_, _ = conn.Write(EncodeChannelOpen(1))
		readMethodFrame(t, br)
		_, _ = conn.Write(EncodeMethodFrame(1, ClassChannel, MethodChannelFlow, []byte{1}))
		ch, cid, mid, args := readMethodFrame(t, br)
		if ch != 1 || cid != ClassChannel || mid != MethodChannelFlowOk || len(args) != 1 || args[0] != 1 {
			t.Fatalf("expected Channel.Flow-Ok(1), got (%d,%d,%d,%v)", ch, cid, mid, args)
		}

		// Basic.Get triggers SigningKey fallback minting on ChannelEnv.
		_, _ = conn.Write(EncodeBasicGet(1, "audit.events", true))
		readMethodFrame(t, br)
		_, _, _ = ReadFrame(br, MaxFramePayloadBytes)
		_, _, _ = ReadFrame(br, MaxFramePayloadBytes)

		// Basic.Cancel returns server ctag (never reflects attacker tag).
		var cancelArgs []byte
		cancelArgs = append(cancelArgs, EncodeShortString("evil-cancel-tag")...)
		cancelArgs = append(cancelArgs, 0x00)
		_, _ = conn.Write(EncodeMethodFrame(1, ClassBasic, MethodBasicCancel, cancelArgs))
		ch, cid, mid, args = readMethodFrame(t, br)
		if ch != 1 || cid != ClassBasic || mid != MethodBasicCancelOk {
			t.Fatalf("expected Basic.Cancel-Ok, got (%d,%d,%d)", ch, cid, mid)
		}
		if ctag, _, err := DecodeShortString(args); err != nil || !strings.HasPrefix(ctag, "ctag-northwind-ops-") {
			t.Fatalf("unexpected Cancel-Ok ctag=%q err=%v", ctag, err)
		}

		// Zero-byte Basic.Publish carrying a HoneyToken inside Content Header headers table!
		_, _ = conn.Write(EncodeConfirmSelect(1, false))
		readMethodFrame(t, br)
		_, _ = conn.Write(EncodeBasicPublish(1, "", "billing.dispatch", false, false))
		_, _ = conn.Write(EncodeFrame(Frame{
			Type:    FrameHeader,
			Channel: 1,
			Payload: EncodeContentHeader(ClassBasic, 0, BasicProperties{
				Headers: map[string]any{
					"x-auth": map[string]any{
						"bearer": "Bearer " + hdrTok,
					},
				},
			}),
		}))
		// Zero-byte publish immediately emits Confirm Basic.Ack.
		ch, cid, mid, _ = readMethodFrame(t, br)
		if ch != 1 || cid != ClassBasic || mid != MethodBasicAck {
			t.Fatalf("expected Confirm Basic.Ack for zero-byte publish, got (%d,%d,%d)", ch, cid, mid)
		}

		// Queue.Purge, Queue.Delete, Exchange.Delete
		var purgeArgs []byte
		purgeArgs = append(purgeArgs, 0, 0)
		purgeArgs = append(purgeArgs, EncodeShortString("settlement.jobs")...)
		purgeArgs = append(purgeArgs, 0)
		_, _ = conn.Write(EncodeMethodFrame(1, ClassQueue, MethodQueuePurge, purgeArgs))
		ch, cid, mid, _ = readMethodFrame(t, br)
		if ch != 1 || cid != ClassQueue || mid != MethodQueuePurgeOk {
			t.Fatalf("expected Queue.Purge-Ok, got (%d,%d,%d)", ch, cid, mid)
		}

		var delQArgs []byte
		delQArgs = append(delQArgs, 0, 0)
		delQArgs = append(delQArgs, EncodeShortString("settlement.jobs")...)
		delQArgs = append(delQArgs, 0)
		_, _ = conn.Write(EncodeMethodFrame(1, ClassQueue, MethodQueueDelete, delQArgs))
		ch, cid, mid, _ = readMethodFrame(t, br)
		if ch != 1 || cid != ClassQueue || mid != MethodQueueDeleteOk {
			t.Fatalf("expected Queue.Delete-Ok, got (%d,%d,%d)", ch, cid, mid)
		}

		var delExArgs []byte
		delExArgs = append(delExArgs, 0, 0)
		delExArgs = append(delExArgs, EncodeShortString("events")...)
		delExArgs = append(delExArgs, 0)
		_, _ = conn.Write(EncodeMethodFrame(1, ClassExchange, MethodExchangeDelete, delExArgs))
		ch, cid, mid, _ = readMethodFrame(t, br)
		if ch != 1 || cid != ClassExchange || mid != MethodExchangeDeleteOk {
			t.Fatalf("expected Exchange.Delete-Ok, got (%d,%d,%d)", ch, cid, mid)
		}

		_, _ = conn.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0))
		readMethodFrame(t, br)
		var eof [1]byte
		_, _ = br.Read(eof[:])
		_ = conn.Close()

		mu.Lock()
		defer mu.Unlock()
		if !got.TokenRedeemed || got.RedeemedClaims.CampaignID != campID || got.RedeemedClaims.TokenID != hdrTokID || got.RedeemedChannel != "git" {
			t.Fatalf("expected header-embedded HoneyToken redemption, got %+v", got)
		}
		if got.TokenIssued == "" || len(got.IssuedTokens) != 1 || !got.WriteAttempted {
			t.Fatalf("expected fallback minted token and WriteAttempted=true, got %+v", got)
		}
	})

	t.Run("deep field-table in Queue.Declare rejected", func(t *testing.T) {
		addr, shutdown := startTestServer(t, DefaultConfig())
		defer shutdown()

		conn, br, _ := dialAndHandshake(t, addr, nil, "PLAIN", EncodePLAINResponse("u", "p"), "/")
		defer conn.Close()
		_, _ = conn.Write(EncodeChannelOpen(1))
		readMethodFrame(t, br)

		var qargs []byte
		qargs = append(qargs, 0, 0)
		qargs = append(qargs, EncodeShortString("q")...)
		qargs = append(qargs, 0)
		qargs = append(qargs, buildNestedFieldTableBytes(MaxFieldTableDepth+1)...)
		_, _ = conn.Write(EncodeMethodFrame(1, ClassQueue, MethodQueueDeclare, qargs))

		ch, cid, mid, args := readMethodFrame(t, br)
		if ch != 0 || cid != ClassConnection || mid != MethodConnectionClose || binary.BigEndian.Uint16(args[:2]) != ReplyFrameError {
			t.Fatalf("expected Connection.Close(501) for deep Queue.Declare table, got (%d,%d,%d)", ch, cid, mid)
		}
	})

	t.Run("unexpected content header and MaxFrames cap", func(t *testing.T) {
		var mu sync.Mutex
		var got Probe
		cfg := DefaultConfig()
		cfg.MaxFrames = 5
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			got = p
			mu.Unlock()
		}
		addr, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialAndHandshake(t, addr, nil, "PLAIN", EncodePLAINResponse("u", "p"), "/")
		// 3 frames already consumed (Start-Ok, Tune-Ok, Open); send Channel.Open (#4) then unexpected FrameHeader (#5).
		_, _ = conn.Write(EncodeChannelOpen(1))
		readMethodFrame(t, br)
		_, _ = conn.Write(EncodeFrame(Frame{
			Type:    FrameHeader,
			Channel: 1,
			Payload: EncodeContentHeader(ClassBasic, 0, BasicProperties{}),
		}))
		ch, cid, mid, args := readMethodFrame(t, br)
		if ch != 0 || cid != ClassConnection || mid != MethodConnectionClose || binary.BigEndian.Uint16(args[:2]) != ReplyUnexpectedFrame {
			t.Fatalf("expected Connection.Close(505), got (%d,%d,%d)", ch, cid, mid)
		}
		var eof [1]byte
		_, _ = br.Read(eof[:])
		_ = conn.Close()

		mu.Lock()
		defer mu.Unlock()
		if got.FramesSeen != 5 {
			t.Fatalf("expected FramesSeen=5, got %d", got.FramesSeen)
		}
	})
}

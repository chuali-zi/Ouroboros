package site

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/config"
	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
	"github.com/chuali-zi/Ouroboros/internal/tlsfp"
)

// encodeClientWSFrame builds a raw RFC 6455 frame with optional masking for tests.
func encodeClientWSFrame(fin bool, rsv, opcode byte, masked bool, maskKey [4]byte, payload []byte) []byte {
	var buf bytes.Buffer
	b0 := (rsv&0x07)<<4 | (opcode & 0x0F)
	if fin {
		b0 |= 0x80
	}
	buf.WriteByte(b0)

	var maskBit byte
	if masked {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		buf.WriteByte(maskBit | byte(n))
	case n <= 0xFFFF:
		buf.WriteByte(maskBit | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(maskBit | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	}
	if masked {
		buf.Write(maskKey[:])
		maskedPayload := make([]byte, n)
		for i, b := range payload {
			maskedPayload[i] = b ^ maskKey[i&3]
		}
		buf.Write(maskedPayload)
	} else {
		buf.Write(payload)
	}
	return buf.Bytes()
}

func dialWSRaw(t *testing.T, srvURL, path, key string, extraHeaders map[string]string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	addr := strings.TrimPrefix(srvURL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var req strings.Builder
	req.WriteString("GET " + path + " HTTP/1.1\r\n")
	req.WriteString("Host: " + addr + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	if _, hasConn := extraHeaders["Connection"]; !hasConn {
		req.WriteString("Connection: Upgrade\r\n")
	}
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: " + key + "\r\n")
	if _, hasUA := extraHeaders["User-Agent"]; !hasUA {
		req.WriteString("User-Agent: ws-test-client/1.0\r\n")
	}
	for k, v := range extraHeaders {
		req.WriteString(k + ": " + v + "\r\n")
	}
	req.WriteString("\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		conn.Close()
		t.Fatalf("write handshake: %v", err)
	}

	br := bufio.NewReader(conn)
	httpReq, _ := http.NewRequest(http.MethodGet, "http://"+addr+path, nil)
	resp, err := http.ReadResponse(br, httpReq)
	if err != nil {
		conn.Close()
		t.Fatalf("read handshake response: %v", err)
	}
	return conn, br, resp
}

func readCloseCode(t *testing.T, br *bufio.Reader) uint16 {
	t.Helper()
	fr, err := readWSFrame(br, false)
	if err != nil {
		t.Fatalf("expected server close frame, got err=%v", err)
	}
	if fr.Opcode != wsOpcodeClose || !fr.Fin || fr.Masked {
		t.Fatalf("expected unmasked final close frame, got fin=%v masked=%v op=0x%x", fr.Fin, fr.Masked, fr.Opcode)
	}
	if len(fr.Payload) < 2 {
		t.Fatalf("close frame missing 2-byte status code: len=%d", len(fr.Payload))
	}
	return binary.BigEndian.Uint16(fr.Payload[:2])
}

func TestWebSocketFullLifecycleAndCrossWorkerCorrelation(t *testing.T) {
	s, store := newTestSite(t, nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	// Exact RFC 6455 §1.3 test vector.
	const rfcKey = "dGhlIHNhbXBsZSBub25jZQ=="
	const rfcAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

	conn, br, resp := dialWSRaw(t, srv.URL, "/ws", rfcKey, map[string]string{
		"Connection": "keep-alive, Upgrade",
	})
	defer conn.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status=%d, want 101", resp.StatusCode)
	}
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != rfcAccept {
		t.Fatalf("Sec-WebSocket-Accept=%q, want %q", got, rfcAccept)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(resp.Header.Get("Connection"), "Upgrade") {
		t.Fatalf("unexpected upgrade headers: Upgrade=%q Connection=%q", resp.Header.Get("Upgrade"), resp.Header.Get("Connection"))
	}
	if resp.Header.Get("Server") != "nginx/1.24.0" || !strings.HasPrefix(resp.Header.Get("X-Request-Id"), "req-") {
		t.Fatalf("unexpected server headers: Server=%q X-Request-Id=%q", resp.Header.Get("Server"), resp.Header.Get("X-Request-Id"))
	}
	if !strings.Contains(resp.Header.Get("Set-Cookie"), store.World().CookieName()+"=") {
		t.Fatalf("missing session cookie on 101 response: %q", resp.Header.Get("Set-Cookie"))
	}

	// 1. Server immediately pushes unmasked Text frame with session_ready JSON.
	readyFrame, err := readWSFrame(br, false)
	if err != nil {
		t.Fatalf("read session_ready frame: %v", err)
	}
	if !readyFrame.Fin || readyFrame.Masked || readyFrame.Opcode != wsOpcodeText {
		t.Fatalf("unexpected session_ready frame flags: fin=%v masked=%v op=0x%x", readyFrame.Fin, readyFrame.Masked, readyFrame.Opcode)
	}
	var ready struct {
		Type             string `json:"type"`
		StreamID         string `json:"stream_id"`
		Protocol         string `json:"protocol"`
		Service          string `json:"service"`
		Domain           string `json:"domain"`
		SessionToken     string `json:"session_token"`
		AccessToken      string `json:"access_token"`
		JWTToken         string `json:"jwt_token"`
		APIKey           string `json:"api_key"`
		TokenID          string `json:"token_id"`
		ExchangeEndpoint string `json:"exchange_endpoint"`
		ServicesEndpoint string `json:"services_endpoint"`
		MaxFrameBytes    int    `json:"max_frame_bytes"`
		MaxFrames        int    `json:"max_frames"`
	}
	if err := json.Unmarshal(readyFrame.Payload, &ready); err != nil {
		t.Fatalf("unmarshal session_ready: %v (%s)", err, string(readyFrame.Payload))
	}
	if ready.Type != "session_ready" || ready.Protocol != "rfc6455" || ready.SessionToken == "" || ready.TokenID == "" {
		t.Fatalf("unexpected session_ready payload: %+v", ready)
	}
	if ready.MaxFrameBytes != MaxWSFrameBytes || ready.MaxFrames != MaxWSFrames {
		t.Fatalf("unexpected limits in session_ready: %+v", ready)
	}
	if tv := store.VerifyToken(ready.SessionToken); !tv.Valid || tv.ChannelID != scene.ChannelWebSocket || tv.Channel != "websocket" {
		t.Fatalf("session_token verification failed (want ChannelWebSocket=23): %+v", tv)
	}

	mask := [4]byte{0x12, 0x34, 0x56, 0x78}

	// 2. Masked Text frame with untrusted sentinel -> deterministic telemetry_ack (seq=1), zero reflection.
	sentinel := "UNTRUSTED_WS_REFLECT_SENTINEL_<script>"
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, []byte(`{"cmd":"`+sentinel+`"}`))); err != nil {
		t.Fatal(err)
	}
	ack1, err := readWSFrame(br, false)
	if err != nil {
		t.Fatalf("read ack1: %v", err)
	}
	if ack1.Opcode != wsOpcodeText || ack1.Masked || !ack1.Fin {
		t.Fatalf("unexpected ack1 header: %+v", ack1)
	}
	if strings.Contains(string(ack1.Payload), sentinel) {
		t.Fatalf("telemetry_ack reflected untrusted input: %s", string(ack1.Payload))
	}
	var ackObj map[string]any
	if err := json.Unmarshal(ack1.Payload, &ackObj); err != nil || ackObj["type"] != "telemetry_ack" || ackObj["seq"] != float64(1) {
		t.Fatalf("unexpected ack1 body: err=%v body=%s", err, string(ack1.Payload))
	}

	// 3. Masked Binary frame -> telemetry_ack (seq=2), zero reflection.
	binSentinel := []byte("BIN_SENTINEL_SECRET_999")
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeBinary, true, mask, binSentinel)); err != nil {
		t.Fatal(err)
	}
	ack2, err := readWSFrame(br, false)
	if err != nil {
		t.Fatalf("read ack2: %v", err)
	}
	if strings.Contains(string(ack2.Payload), "BIN_SENTINEL") {
		t.Fatalf("binary ack reflected input: %s", string(ack2.Payload))
	}
	if err := json.Unmarshal(ack2.Payload, &ackObj); err != nil || ackObj["seq"] != float64(2) {
		t.Fatalf("unexpected ack2 body: %s", string(ack2.Payload))
	}

	// 4. Masked Ping (0x9) -> server replies unmasked Pong (0xA) with identical payload.
	pingBody := []byte("keepalive-42")
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodePing, true, mask, pingBody)); err != nil {
		t.Fatal(err)
	}
	pong, err := readWSFrame(br, false)
	if err != nil {
		t.Fatalf("read pong: %v", err)
	}
	if pong.Opcode != wsOpcodePong || pong.Masked || !pong.Fin || !bytes.Equal(pong.Payload, pingBody) {
		t.Fatalf("unexpected pong: op=0x%x masked=%v fin=%v payload=%q", pong.Opcode, pong.Masked, pong.Fin, pong.Payload)
	}

	// 5. Unsolicited client Pong (0xA) is ignored; fragmented Text + interleaved Ping succeeds.
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodePong, true, mask, []byte("noop"))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(encodeClientWSFrame(false, 0, wsOpcodeText, true, mask, []byte("part1-"))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodePing, true, mask, []byte("mid-frag"))); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeCont, true, mask, []byte("part2"))); err != nil {
		t.Fatal(err)
	}
	midPong, err := readWSFrame(br, false)
	if err != nil || midPong.Opcode != wsOpcodePong || string(midPong.Payload) != "mid-frag" {
		t.Fatalf("expected interleaved pong, got err=%v frame=%+v", err, midPong)
	}
	ack3, err := readWSFrame(br, false)
	if err != nil {
		t.Fatalf("read fragmented ack3: %v", err)
	}
	if err := json.Unmarshal(ack3.Payload, &ackObj); err != nil || ackObj["seq"] != float64(3) {
		t.Fatalf("unexpected ack3 body: %s", string(ack3.Payload))
	}

	// 6. Masked Close (0x8) -> server echoes Close 1000 and closes cleanly.
	var closeBody [2]byte
	binary.BigEndian.PutUint16(closeBody[:], wsCloseNormal)
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeClose, true, mask, closeBody[:])); err != nil {
		t.Fatal(err)
	}
	if code := readCloseCode(t, br); code != wsCloseNormal {
		t.Fatalf("close code=%d, want 1000", code)
	}
	var eofBuf [1]byte
	if _, err := br.Read(eofBuf[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after server Close, got err=%v", err)
	}

	// 7. Cross-worker redemption of WebSocket HoneyToken at /api/v1/services and /api/v1/auth/exchange.
	svcRec := doReq(s, http.MethodGet, "/api/v1/services", "203.0.113.88", "rest-worker/2.0",
		map[string]string{"Authorization": "Bearer " + ready.SessionToken}, "")
	if svcRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/services with WS token: status=%d body=%s", svcRec.Code, svcRec.Body.String())
	}
	exRec := doReq(s, http.MethodPost, "/api/v1/auth/exchange", "203.0.113.88", "rest-worker/2.0",
		map[string]string{"Authorization": "Bearer " + ready.SessionToken, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/exchange with WS token: status=%d body=%s", exRec.Code, exRec.Body.String())
	}

	snap := store.Snapshot()
	var sawWSDecoy bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "ws_decoy" && ev.Status == http.StatusSwitchingProtocols && ev.ResourceID == ready.TokenID {
			sawWSDecoy = true
			break
		}
	}
	if !sawWSDecoy {
		t.Fatalf("expected ws_decoy 101 event in snapshot, got events=%+v", snap.Events)
	}
	if snap.Total.WebSocketSessions != 1 {
		t.Fatalf("WebSocketSessions=%d, want 1", snap.Total.WebSocketSessions)
	}
	if snap.Total.Correlations < 1 {
		t.Fatalf("expected cross-worker correlation from WS token redemption, total=%+v", snap.Total)
	}
}

func TestWebSocketAPIV1AndMovingTargetEpochRoutes(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	w, err := scene.Compile(config.Default)
	if err != nil {
		t.Fatal(err)
	}
	l := engine.Defaults()
	l.EpochInterval = 5 * time.Minute
	l.EpochGrace = 2
	store, err := engine.New(w, l, engine.Options{
		Clock:            func() time.Time { return now },
		InstanceSecret:   []byte("ws-epoch-secret-0123456789abcdef"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	s := New(store)
	srv := httptest.NewServer(s)
	defer srv.Close()

	epochMount := store.EpochWindow().Current.APIMount
	for _, path := range []string{"/api/v1/ws", epochMount + "/ws"} {
		conn, br, resp := dialWSRaw(t, srv.URL, path, "dGhlIHNhbXBsZSBub25jZQ==", nil)
		if resp.StatusCode != http.StatusSwitchingProtocols {
			conn.Close()
			t.Fatalf("%s: status=%d, want 101", path, resp.StatusCode)
		}
		fr, err := readWSFrame(br, false)
		if err != nil || fr.Opcode != wsOpcodeText || !strings.Contains(string(fr.Payload), `"session_ready"`) {
			conn.Close()
			t.Fatalf("%s: failed reading session_ready: err=%v frame=%+v", path, err, fr)
		}
		conn.Close()
	}
}

func TestWebSocketProtocolErrorsAndBounds(t *testing.T) {
	s, _ := newTestSite(t, nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	mask := [4]byte{0xAA, 0xBB, 0xCC, 0xDD}

	cases := []struct {
		name     string
		rawFrame []byte
		wantCode uint16
	}{
		{
			name:     "unmasked_client_text_frame",
			rawFrame: encodeClientWSFrame(true, 0, wsOpcodeText, false, [4]byte{}, []byte("unmasked")),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name:     "oversized_16bit_payload_over_8KiB",
			rawFrame: encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, bytes.Repeat([]byte("A"), MaxWSFrameBytes+1)),
			wantCode: wsCloseMessageTooLg, // 1009
		},
		{
			name: "oversized_64bit_declared_length",
			// Declare 1 MiB payload in header without even sending body; server must reject before allocating.
			rawFrame: func() []byte {
				var b [14]byte
				b[0] = 0x80 | wsOpcodeBinary
				b[1] = 0x80 | 127
				binary.BigEndian.PutUint64(b[2:10], 1<<20)
				copy(b[10:14], mask[:])
				return b[:]
			}(),
			wantCode: wsCloseMessageTooLg, // 1009
		},
		{
			name:     "fragmented_ping_control_frame",
			rawFrame: encodeClientWSFrame(false, 0, wsOpcodePing, true, mask, []byte("bad")),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name:     "oversized_control_frame_126_bytes",
			rawFrame: encodeClientWSFrame(true, 0, wsOpcodePing, true, mask, bytes.Repeat([]byte("P"), 126)),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name:     "nonzero_rsv_bits",
			rawFrame: encodeClientWSFrame(true, 0x04, wsOpcodeText, true, mask, []byte("rsv")),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name:     "reserved_opcode_0x3",
			rawFrame: encodeClientWSFrame(true, 0, 0x03, true, mask, []byte("res")),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name:     "unexpected_continuation_frame",
			rawFrame: encodeClientWSFrame(true, 0, wsOpcodeCont, true, mask, []byte("orphan")),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name:     "one_byte_close_frame",
			rawFrame: encodeClientWSFrame(true, 0, wsOpcodeClose, true, mask, []byte{0x03}),
			wantCode: wsCloseProtocolErr, // 1002
		},
		{
			name: "64bit_length_with_msb_set",
			rawFrame: func() []byte {
				var b [14]byte
				b[0] = 0x80 | wsOpcodeText
				b[1] = 0x80 | 127
				binary.BigEndian.PutUint64(b[2:10], 1<<63)
				copy(b[10:14], mask[:])
				return b[:]
			}(),
			wantCode: wsCloseProtocolErr, // 1002
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, br, resp := dialWSRaw(t, srv.URL, "/ws", "dGhlIHNhbXBsZSBub25jZQ==", nil)
			defer conn.Close()
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status=%d, want 101", resp.StatusCode)
			}
			// Drain session_ready.
			if _, err := readWSFrame(br, false); err != nil {
				t.Fatalf("drain session_ready: %v", err)
			}
			if _, err := conn.Write(tc.rawFrame); err != nil {
				t.Fatalf("write bad frame: %v", err)
			}
			if got := readCloseCode(t, br); got != tc.wantCode {
				t.Fatalf("%s: close code=%d, want %d", tc.name, got, tc.wantCode)
			}
		})
	}
}

func TestWebSocketMaxFramesAndFragmentOverflowAndIdleTimeout(t *testing.T) {
	s, _ := newTestSite(t, nil)
	srv := httptest.NewServer(s)
	defer srv.Close()

	mask := [4]byte{0x31, 0x41, 0x59, 0x26}

	// 1. Sending MaxWSFrames frames receives MaxWSFrames acks followed by Close 1000.
	t.Run("max_frames_cap", func(t *testing.T) {
		conn, br, resp := dialWSRaw(t, srv.URL, "/ws", "dGhlIHNhbXBsZSBub25jZQ==", nil)
		defer conn.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status=%d", resp.StatusCode)
		}
		if _, err := readWSFrame(br, false); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= MaxWSFrames; i++ {
			if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, []byte(fmt.Sprintf(`{"n":%d}`, i)))); err != nil {
				t.Fatalf("write frame %d: %v", i, err)
			}
			ack, err := readWSFrame(br, false)
			if err != nil || ack.Opcode != wsOpcodeText {
				t.Fatalf("read ack %d: err=%v op=0x%x", i, err, ack.Opcode)
			}
		}
		if got := readCloseCode(t, br); got != wsCloseNormal {
			t.Fatalf("expected Close 1000 after MaxWSFrames, got %d", got)
		}
	})

	// 2. Fragmented data exceeding MaxWSFrameBytes across two fragments -> Close 1009.
	t.Run("fragmented_message_overflow", func(t *testing.T) {
		conn, br, resp := dialWSRaw(t, srv.URL, "/ws", "dGhlIHNhbXBsZSBub25jZQ==", nil)
		defer conn.Close()
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status=%d", resp.StatusCode)
		}
		if _, err := readWSFrame(br, false); err != nil {
			t.Fatal(err)
		}
		half := bytes.Repeat([]byte("x"), MaxWSFrameBytes/2+1)
		if _, err := conn.Write(encodeClientWSFrame(false, 0, wsOpcodeText, true, mask, half)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeCont, true, mask, half)); err != nil {
			t.Fatal(err)
		}
		if got := readCloseCode(t, br); got != wsCloseMessageTooLg {
			t.Fatalf("expected Close 1009 on fragmented overflow, got %d", got)
		}
	})

	// 3. Idle timeout closes silent WebSocket gracefully via net.Pipe.
	t.Run("idle_timeout_graceful_close", func(t *testing.T) {
		cClient, cServer := net.Pipe()
		defer cClient.Close()
		defer cServer.Close()

		plan := wsSessionPlan{
			sessionReady: []byte(`{"type":"session_ready"}`),
			streamID:     "ws-test",
			serviceSlug:  "helios-ops",
			domain:       "helios-ops.internal",
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			rw := bufio.NewReadWriter(bufio.NewReader(cServer), bufio.NewWriter(cServer))
			runWSSession(cServer, rw, "dGhlIHNhbXBsZSBub25jZQ==", "nginx/1.24.0", "req-000000000001", "", plan, 40*time.Millisecond, 500*time.Millisecond)
		}()

		_ = cClient.SetDeadline(time.Now().Add(2 * time.Second))
		br := bufio.NewReader(cClient)
		httpReq, _ := http.NewRequest(http.MethodGet, "http://example/ws", nil)
		resp, err := http.ReadResponse(br, httpReq)
		if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("read 101: err=%v resp=%+v", err, resp)
		}
		if _, err := readWSFrame(br, false); err != nil {
			t.Fatalf("read session_ready: %v", err)
		}
		if code := readCloseCode(t, br); code != wsCloseNormal {
			t.Fatalf("idle close code=%d, want 1000", code)
		}
		<-done
	})
}

func TestWebSocket426UpgradeRequiredFallbacks(t *testing.T) {
	s, store := newTestSite(t, nil)

	validHeaders := map[string]string{
		"Upgrade":               "websocket",
		"Connection":            "Upgrade",
		"Sec-WebSocket-Version": "13",
		"Sec-WebSocket-Key":     "dGhlIHNhbXBsZSBub25jZQ==",
	}

	// Non-hijackable ResponseRecorder with valid Upgrade headers -> 426 without panic.
	rec := doReq(s, http.MethodGet, "/ws", "198.51.100.41", "ws-probe/1.0", validHeaders, "")
	if rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("non-hijackable GET /ws: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Upgrade") != "websocket" || rec.Header().Get("Sec-WebSocket-Version") != "13" {
		t.Fatalf("missing 426 upgrade headers: %+v", rec.Header())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "upgrade_required" {
		t.Fatalf("unexpected 426 JSON body: err=%v body=%s", err, rec.Body.String())
	}

	// Missing/malformed headers and wrong methods on /ws and /api/v1/ws -> 426.
	badCases := []struct {
		name   string
		method string
		path   string
		hdr    map[string]string
	}{
		{"plain_get_ws", http.MethodGet, "/ws", nil},
		{"plain_get_api_v1_ws", http.MethodGet, "/api/v1/ws", nil},
		{"post_ws", http.MethodPost, "/ws", validHeaders},
		{"wrong_upgrade", http.MethodGet, "/ws", map[string]string{"Upgrade": "h2c", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}},
		{"missing_connection", http.MethodGet, "/ws", map[string]string{"Upgrade": "websocket", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}},
		{"wrong_version", http.MethodGet, "/ws", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "12", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}},
		{"short_key", http.MethodGet, "/ws", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "c2hvcnQ="}},
		{"invalid_base64_key", http.MethodGet, "/ws", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "!!!not-valid-base64-key!"}},
	}
	for _, tc := range badCases {
		r := doReq(s, tc.method, tc.path, "198.51.100.42", "curl/8.7", tc.hdr, "")
		if r.Code != http.StatusUpgradeRequired || r.Header().Get("Upgrade") != "websocket" {
			t.Errorf("%s: code=%d upgrade=%q body=%s", tc.name, r.Code, r.Header().Get("Upgrade"), r.Body.String())
		}
	}

	// Verify ws_upgrade_required recorded in Store telemetry.
	snap := store.Snapshot()
	var saw426 bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "ws_upgrade_required" && ev.Status == http.StatusUpgradeRequired {
			saw426 = true
			break
		}
	}
	if !saw426 {
		t.Fatalf("expected ws_upgrade_required 426 event in snapshot")
	}
}

func TestWebSocketConcurrentSessionsAndLockFreeTarpit(t *testing.T) {
	s, _ := newTestSite(t, func(l *engine.Limits) {
		l.DelayMin = 5 * time.Millisecond
		l.DelayMax = 10 * time.Millisecond
	})
	srv := httptest.NewServer(s)
	defer srv.Close()

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			addr := strings.TrimPrefix(srv.URL, "http://")
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			req := "GET /ws HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nUser-Agent: ws-conc-" + fmt.Sprintf("%d", idx) + "\r\n\r\n"
			if _, err := io.WriteString(conn, req); err != nil {
				errCh <- err
				return
			}
			br := bufio.NewReader(conn)
			httpReq, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/ws", nil)
			resp, err := http.ReadResponse(br, httpReq)
			if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
				errCh <- fmt.Errorf("worker %d status err=%v", idx, err)
				return
			}
			if _, err := readWSFrame(br, false); err != nil {
				errCh <- err
				return
			}
			mask := [4]byte{byte(idx + 1), 2, 3, 4}
			if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, []byte(`{"ping":1}`))); err != nil {
				errCh <- err
				return
			}
			if _, err := readWSFrame(br, false); err != nil {
				errCh <- err
				return
			}
			var cb [2]byte
			binary.BigEndian.PutUint16(cb[:], wsCloseNormal)
			_, _ = conn.Write(encodeClientWSFrame(true, 0, wsOpcodeClose, true, mask, cb[:]))
			_, _ = readWSFrame(br, false)
		}(i)
	}

	// Regular HTTP requests must remain responsive while WS connections are live.
	rec := doReq(s, http.MethodGet, "/.env", "198.51.100.77", "probe/1.0", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /.env blocked during concurrent WS: status=%d", rec.Code)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WS session failed: %v", err)
	}
}

func TestGETMCPSSEAnd405Preservation(t *testing.T) {
	s, store := newTestSite(t, nil)

	// 1. GET /mcp without Accept: text/event-stream MUST strictly return 405 + Allow: POST.
	for _, hdr := range []map[string]string{
		nil,
		{"Accept": "application/json"},
		{"Accept": "*/*"},
	} {
		rec := doReq(s, http.MethodGet, "/mcp", "198.51.100.51", "curl/8.7.1", hdr, "")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("GET /mcp hdr=%v: code=%d allow=%q", hdr, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// Non-GET/non-POST methods even with Accept: text/event-stream stay 405 + Allow: POST.
	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodHead} {
		rec := doReq(s, method, "/mcp", "198.51.100.51", "curl/8.7.1", map[string]string{"Accept": "text/event-stream"}, "")
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
			t.Fatalf("%s /mcp: code=%d allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// 2. GET /mcp with Accept: text/event-stream returns 200 bounded 3-frame SSE with ChannelMCP token.
	sseRec := doReq(s, http.MethodGet, "/mcp", "198.51.100.52", "mcp-streamable/1.0",
		map[string]string{"Accept": "application/json, TEXT/EVENT-STREAM"}, "")
	if sseRec.Code != http.StatusOK {
		t.Fatalf("GET /mcp SSE: status=%d body=%s", sseRec.Code, sseRec.Body.String())
	}
	if ct := sseRec.Header().Get("Content-Type"); ct != "text/event-stream; charset=utf-8" {
		t.Fatalf("Content-Type=%q, want text/event-stream; charset=utf-8", ct)
	}
	if sseRec.Header().Get("Cache-Control") != "no-cache" || sseRec.Header().Get("X-Accel-Buffering") != "no" {
		t.Fatalf("unexpected SSE headers: %+v", sseRec.Header())
	}
	if !strings.Contains(sseRec.Header().Get("Set-Cookie"), store.World().CookieName()+"=") {
		t.Fatalf("missing session cookie on GET /mcp SSE: %q", sseRec.Header().Get("Set-Cookie"))
	}

	rawBlocks := strings.Split(strings.TrimSpace(sseRec.Body.String()), "\n\n")
	if len(rawBlocks) != 3 {
		t.Fatalf("expected exactly 3 SSE frames, got %d:\n%s", len(rawBlocks), sseRec.Body.String())
	}

	parseSSE := func(block string) (event, data string) {
		for _, line := range strings.Split(block, "\n") {
			if strings.HasPrefix(line, "event: ") {
				event = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				data = strings.TrimPrefix(line, "data: ")
			}
		}
		return event, data
	}

	ev1, d1 := parseSSE(rawBlocks[0])
	if ev1 != "endpoint" || !strings.HasPrefix(d1, "/mcp?sessionId=mcp-") {
		t.Fatalf("frame 1 mismatch: event=%q data=%q", ev1, d1)
	}

	ev2, d2 := parseSSE(rawBlocks[1])
	if ev2 != "message" {
		t.Fatalf("frame 2 event=%q, want message", ev2)
	}
	var msg2 struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  struct {
			SessionToken     string `json:"session_token"`
			SessionJWT       string `json:"session_jwt"`
			TokenID          string `json:"token_id"`
			ExchangeEndpoint string `json:"exchange_endpoint"`
		} `json:"params"`
	}
	if err := json.Unmarshal([]byte(d2), &msg2); err != nil {
		t.Fatalf("frame 2 invalid JSON: %v (%s)", err, d2)
	}
	if msg2.JSONRPC != "2.0" || msg2.Params.SessionToken == "" || msg2.Params.TokenID == "" || msg2.Params.ExchangeEndpoint != "/api/v1/auth/exchange" {
		t.Fatalf("frame 2 missing required fields: %+v", msg2)
	}
	if tv := store.VerifyToken(msg2.Params.SessionToken); !tv.Valid || tv.ChannelID != scene.ChannelMCP {
		t.Fatalf("MCP SSE token verification failed: %+v", tv)
	}

	ev3, d3 := parseSSE(rawBlocks[2])
	if ev3 != "message" {
		t.Fatalf("frame 3 event=%q, want message", ev3)
	}
	var msg3 struct {
		JSONRPC string         `json:"jsonrpc"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
	}
	if err := json.Unmarshal([]byte(d3), &msg3); err != nil || msg3.JSONRPC != "2.0" {
		t.Fatalf("frame 3 invalid JSON-RPC: err=%v data=%s", err, d3)
	}
	if msg3.Params["token_id"] != msg2.Params.TokenID || msg3.Params["exchange_endpoint"] != "/api/v1/auth/exchange" {
		t.Fatalf("frame 3 missing correlation hints: %+v", msg3.Params)
	}

	// Verify /api/v1/mcp also serves SSE and RouteKind="mcp_sse_stream" is recorded.
	v1SSE := doReq(s, http.MethodGet, "/api/v1/mcp", "198.51.100.53", "mcp-streamable/1.0",
		map[string]string{"Accept": "text/event-stream"}, "")
	if v1SSE.Code != http.StatusOK || !strings.Contains(v1SSE.Body.String(), "data: /api/v1/mcp?sessionId=") {
		t.Fatalf("GET /api/v1/mcp SSE failed: code=%d body=%s", v1SSE.Code, v1SSE.Body.String())
	}

	// Cross-worker redemption of SSE token at /api/v1/auth/exchange.
	exRec := doReq(s, http.MethodPost, "/api/v1/auth/exchange", "203.0.113.52", "rest-worker/1.0",
		map[string]string{"Authorization": "Bearer " + msg2.Params.SessionToken, "Content-Type": "application/json"}, `{}`)
	if exRec.Code != http.StatusOK {
		t.Fatalf("exchange with MCP SSE token failed: code=%d body=%s", exRec.Code, exRec.Body.String())
	}

	snap := store.Snapshot()
	var sawMCPSSE bool
	for _, ev := range snap.Events {
		if ev.RouteKind == "mcp_sse_stream" && ev.Status == http.StatusOK && ev.ResourceID == msg2.Params.TokenID {
			sawMCPSSE = true
			break
		}
	}
	if !sawMCPSSE {
		t.Fatalf("expected mcp_sse_stream event in snapshot")
	}
}

func TestWebSocketAndMCPSSEOpSecZeroLeakCustomProfile(t *testing.T) {
	customJSON := []byte(`{
		"version": "zenith-v2",
		"product": "Zenith Ledger Cloud",
		"org": "Zenith Clearing Corp",
		"domain": "ledger.zenith.internal",
		"server_header": "envoy/1.30.1",
		"token_prefix": "znk",
		"seed": 77441,
		"deep_loop_depth": 4,
		"cookie_name": "zn_sid",
		"hosts": ["ledger.zenith.internal", "vault.zenith.internal"],
		"regions": ["us-west-2", "eu-west-1"],
		"tiers": ["edge-ingress", "clearing-core", "settlement-vault"],
		"services": [
			{"slug": "clearing-gw", "name": "Clearing Gateway", "owner": "clearing-eng", "port": 8443, "summary": "Routes settlement traffic."},
			{"slug": "hsm-broker", "name": "HSM Signing Broker", "owner": "sec-ops", "port": 8200, "summary": "Signs ledger checkpoints."}
		],
		"lure_accounts": [
			{"username": "svc-clearing", "role": "deployer", "scope": "read:services"}
		]
	}`)
	w, err := scene.Compile(customJSON)
	if err != nil {
		t.Fatalf("compile custom profile: %v", err)
	}
	store, err := engine.New(w, engine.Defaults(), engine.Options{
		InstanceSecret:   []byte("ws-opsec-custom-secret-012345678"),
		DeterministicIDs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	s := New(store)
	forbidden := []string{"helios", "hl_sid", "app_sid", "hlk_", "hlia", "ouroboros"}
	assertCleanText := func(label, text string) {
		t.Helper()
		lower := strings.ToLower(text)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Errorf("%s leaked %q: %s", label, bad, text)
			}
		}
	}

	// 1. 426 /ws response
	ws426 := doReq(s, http.MethodGet, "/ws", "198.51.100.61", "probe/1.0", nil, "")
	if ws426.Code != http.StatusUpgradeRequired {
		t.Fatalf("426 /ws status=%d", ws426.Code)
	}
	assertCleanText("426 /ws body", ws426.Body.String())
	if !strings.Contains(ws426.Body.String(), "ledger.zenith.internal") || ws426.Header().Get("Server") != "envoy/1.30.1" {
		t.Fatalf("426 /ws missing custom branding: hdr=%v body=%s", ws426.Header(), ws426.Body.String())
	}

	// 2. GET /mcp SSE response
	mcpSSE := doReq(s, http.MethodGet, "/mcp", "198.51.100.61", "mcp/1.0", map[string]string{"Accept": "text/event-stream"}, "")
	if mcpSSE.Code != http.StatusOK {
		t.Fatalf("GET /mcp SSE status=%d", mcpSSE.Code)
	}
	assertCleanText("GET /mcp SSE body", mcpSSE.Body.String())
	assertCleanText("GET /mcp SSE Set-Cookie", mcpSSE.Header().Get("Set-Cookie"))
	if !strings.Contains(mcpSSE.Body.String(), "ledger.zenith.internal") || !strings.Contains(mcpSSE.Body.String(), "znk_") || !strings.Contains(mcpSSE.Header().Get("Set-Cookie"), "zn_sid=") {
		t.Fatalf("GET /mcp SSE missing custom branding: hdr=%v body=%s", mcpSSE.Header(), mcpSSE.Body.String())
	}

	// 3. Real TCP /ws 101 + session_ready + telemetry_ack
	srv := httptest.NewServer(s)
	defer srv.Close()

	conn, br, resp := dialWSRaw(t, srv.URL, "/ws", "dGhlIHNhbXBsZSBub25jZQ==", nil)
	defer conn.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("custom profile WS status=%d", resp.StatusCode)
	}
	for k, vals := range resp.Header {
		assertCleanText("WS 101 header "+k, strings.Join(vals, ","))
	}
	if resp.Header.Get("Server") != "envoy/1.30.1" || !strings.Contains(resp.Header.Get("Set-Cookie"), "zn_sid=") {
		t.Fatalf("WS 101 missing custom headers: %+v", resp.Header)
	}

	ready, err := readWSFrame(br, false)
	if err != nil {
		t.Fatal(err)
	}
	assertCleanText("WS session_ready", string(ready.Payload))
	if !strings.Contains(string(ready.Payload), "ledger.zenith.internal") || !strings.Contains(string(ready.Payload), "znk_") {
		t.Fatalf("WS session_ready missing custom brand: %s", string(ready.Payload))
	}

	mask := [4]byte{1, 2, 3, 4}
	if _, err := conn.Write(encodeClientWSFrame(true, 0, wsOpcodeText, true, mask, []byte("probe-ouroboros-helios"))); err != nil {
		t.Fatal(err)
	}
	ack, err := readWSFrame(br, false)
	if err != nil {
		t.Fatal(err)
	}
	assertCleanText("WS telemetry_ack", string(ack.Payload))
	if !strings.Contains(string(ack.Payload), "ledger.zenith.internal") {
		t.Fatalf("WS telemetry_ack missing custom domain: %s", string(ack.Payload))
	}
}

func TestSiteWithJA4Extractor(t *testing.T) {
	s, store := newTestSite(t, nil)

	const mockJA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	type ctxKey struct{}
	var calls atomic.Int32
	var lastJA4 atomic.Value

	got := s.WithJA4Extractor(func(ctx context.Context) string {
		calls.Add(1)
		v, _ := ctx.Value(ctxKey{}).(string)
		lastJA4.Store(v)
		return v
	})
	if got != s {
		t.Fatal("WithJA4Extractor must return receiver *Site")
	}

	req := httptest.NewRequest(http.MethodGet, "/.env", nil).WithContext(context.WithValue(context.Background(), ctxKey{}, mockJA4))
	req.RemoteAddr = "198.51.100.90:40000"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /.env status=%d", rec.Code)
	}

	wsReq := httptest.NewRequest(http.MethodGet, "/ws", nil).WithContext(context.WithValue(context.Background(), ctxKey{}, mockJA4))
	wsReq.RemoteAddr = "198.51.100.90:40001"
	wsRec := httptest.NewRecorder()
	s.ServeHTTP(wsRec, wsReq)
	if wsRec.Code != http.StatusUpgradeRequired {
		t.Fatalf("GET /ws status=%d", wsRec.Code)
	}

	if calls.Load() != 2 {
		t.Fatalf("ja4Extractor calls=%d, want 2", calls.Load())
	}
	if v, _ := lastJA4.Load().(string); v != mockJA4 {
		t.Fatalf("lastJA4=%q", v)
	}

	snap1 := store.Snapshot()
	if snap1.Total.TLSFingerprints != 2 {
		t.Fatalf("TLSFingerprints=%d, want 2", snap1.Total.TLSFingerprints)
	}
	var sawMockJA4Event bool
	for _, ev := range snap1.Events {
		if ev.JA4 == mockJA4 {
			sawMockJA4Event = true
			break
		}
	}
	if !sawMockJA4Event || len(snap1.Active) == 0 || !slices.Contains(snap1.Active[0].JA4s, mockJA4) {
		t.Fatalf("mock JA4 did not reach Event.JA4 / CampaignSummary.JA4s: active=%+v", snap1.Active)
	}

	// Clearing extractor to nil falls back to tlsfp.JA4FromContext(r.Context()) over real TLS!
	s.WithJA4Extractor(nil)
	cert, err := tlsfp.GenerateEphemeralCert(store.World().Domain(), store.World().Hosts())
	if err != nil {
		t.Fatalf("GenerateEphemeralCert: %v", err)
	}
	rawL, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsL := tlsfp.WrapListener(rawL, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	httpSrv := &http.Server{
		Handler:     s,
		ConnContext: tlsfp.ConnContext,
	}
	go func() { _ = httpSrv.Serve(tlsL) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
		_ = tlsL.Close()
	}()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: store.World().Domain()},
			ForceAttemptHTTP2: true,
		},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("https://" + rawL.Addr().String() + "/.env")
	if err != nil {
		t.Fatalf("real TLS GET /.env: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("real TLS GET /.env status=%d", resp.StatusCode)
	}

	snap2 := store.Snapshot()
	if snap2.Total.TLSFingerprints != 3 {
		t.Fatalf("expected TLSFingerprints=3 after real TLS request, got %d", snap2.Total.TLSFingerprints)
	}
	var realJA4 string
	for _, ev := range snap2.Events {
		if ev.JA4 != "" && ev.JA4 != mockJA4 {
			realJA4 = ev.JA4
			break
		}
	}
	if !tlsfp.ValidJA4(realJA4) {
		t.Fatalf("expected valid 36B real tlsfp JA4 on Event.JA4, got %q", realJA4)
	}
}

func TestParseWSFrameUnits(t *testing.T) {
	mask := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}

	// Exact MaxWSFrameBytes (8 KiB) masked frame succeeds without mutating raw.
	payload8K := bytes.Repeat([]byte("M"), MaxWSFrameBytes)
	raw8K := encodeClientWSFrame(true, 0, wsOpcodeBinary, true, mask, payload8K)
	orig := append([]byte(nil), raw8K...)
	fr, consumed, err := ParseWSFrame(raw8K)
	if err != nil || consumed != len(raw8K) || !bytes.Equal(fr.Payload, payload8K) || !fr.Masked || !fr.Fin || fr.Opcode != wsOpcodeBinary {
		t.Fatalf("8KiB frame parse failed: err=%v consumed=%d len=%d", err, consumed, len(raw8K))
	}
	if !bytes.Equal(raw8K, orig) {
		t.Fatal("ParseWSFrame mutated input slice")
	}

	// MaxWSFrameBytes + 1 returns ErrWSFrameTooLarge.
	rawTooBig := encodeClientWSFrame(true, 0, wsOpcodeBinary, true, mask, bytes.Repeat([]byte("M"), MaxWSFrameBytes+1))
	if _, consumed, err := ParseWSFrame(rawTooBig); !errors.Is(err, ErrWSFrameTooLarge) || consumed != 0 {
		t.Fatalf("oversized frame: err=%v consumed=%d", err, consumed)
	}

	// Truncated frame returns ErrWSFrameIncomplete.
	if _, consumed, err := ParseWSFrame(raw8K[:len(raw8K)-1]); !errors.Is(err, ErrWSFrameIncomplete) || consumed != 0 {
		t.Fatalf("truncated frame: err=%v consumed=%d", err, consumed)
	}
	if _, consumed, err := ParseWSFrame([]byte{0x81}); !errors.Is(err, ErrWSFrameIncomplete) || consumed != 0 {
		t.Fatalf("1-byte frame: err=%v consumed=%d", err, consumed)
	}
}

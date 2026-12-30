package site

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	MaxWSFrameBytes = 8 << 10
	MaxWSFrames     = 16
	WSIdleTimeout   = 10 * time.Second
	WSMaxDuration   = 30 * time.Second

	wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// RFC 6455 §5.2 opcodes.
	wsOpcodeCont   byte = 0x0
	wsOpcodeText   byte = 0x1
	wsOpcodeBinary byte = 0x2
	wsOpcodeClose  byte = 0x8
	wsOpcodePing   byte = 0x9
	wsOpcodePong   byte = 0xA

	// RFC 6455 §7.4.1 close status codes.
	wsCloseNormal       uint16 = 1000
	wsCloseProtocolErr  uint16 = 1002
	wsCloseMessageTooLg uint16 = 1009
)

var (
	// ErrWSFrameIncomplete indicates the input buffer ends before a complete frame.
	ErrWSFrameIncomplete = errors.New("websocket frame incomplete")
	// ErrWSFrameTooLarge indicates a frame payload length exceeds MaxWSFrameBytes.
	ErrWSFrameTooLarge = errors.New("websocket frame exceeds maximum size")
	// ErrWSProtocol indicates a malformed RFC 6455 frame header, opcode, or control rule.
	ErrWSProtocol = errors.New("websocket protocol violation")

	// wsTokenChannel is the HoneyToken channel used for WebSocket session tokens.
	wsTokenChannel uint8 = scene.ChannelWebSocket
)

// WSFrame represents a decoded RFC 6455 WebSocket wire frame.
type WSFrame struct {
	Fin     bool
	RSV     byte
	Opcode  byte
	Masked  bool
	MaskKey [4]byte
	Payload []byte
}

type wsSessionPlan struct {
	sessionReady     []byte
	streamID         string
	serviceSlug      string
	domain           string
	tier             string
	region           string
	nodeHost         string
	serviceID        string
	secretID         string
	tokenID          string
	exchangeEndpoint string
	telemetryEpoch   int
	clusterDigest    string
}

func isWSRoute(normPath, apiRel string, apiMatched bool) bool {
	return normPath == "/ws" || (apiMatched && apiRel == "ws")
}

func isValidWSOpcode(op byte) bool {
	switch op {
	case wsOpcodeCont, wsOpcodeText, wsOpcodeBinary, wsOpcodeClose, wsOpcodePing, wsOpcodePong:
		return true
	default:
		return false
	}
}

func isWSControlOpcode(op byte) bool {
	return op >= 0x8
}

func validateWSHeader(b0, b1 byte) (fin bool, rsv, opcode byte, masked bool, len7 byte, err error) {
	fin = (b0 & 0x80) != 0
	rsv = (b0 & 0x70) >> 4
	opcode = b0 & 0x0F
	masked = (b1 & 0x80) != 0
	len7 = b1 & 0x7F

	if rsv != 0 || !isValidWSOpcode(opcode) {
		return false, 0, 0, false, 0, ErrWSProtocol
	}
	if isWSControlOpcode(opcode) && (!fin || len7 > 125) {
		return false, 0, 0, false, 0, ErrWSProtocol
	}
	return fin, rsv, opcode, masked, len7, nil
}

// ParseWSFrame parses a single RFC 6455 wire frame from raw without mutating
// the caller's slice. It enforces MaxWSFrameBytes prior to payload allocation
// and returns the decoded frame (unmasked if Masked), total wire bytes consumed,
// and any framing error.
func ParseWSFrame(raw []byte) (WSFrame, int, error) {
	if len(raw) < 2 {
		return WSFrame{}, 0, ErrWSFrameIncomplete
	}
	fin, rsv, opcode, masked, len7, err := validateWSHeader(raw[0], raw[1])
	if err != nil {
		return WSFrame{}, 0, err
	}

	pos := 2
	var payloadLen uint64
	switch len7 {
	case 126:
		if len(raw) < pos+2 {
			return WSFrame{}, 0, ErrWSFrameIncomplete
		}
		payloadLen = uint64(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
	case 127:
		if len(raw) < pos+8 {
			return WSFrame{}, 0, ErrWSFrameIncomplete
		}
		if raw[pos]&0x80 != 0 {
			return WSFrame{}, 0, ErrWSProtocol
		}
		payloadLen = binary.BigEndian.Uint64(raw[pos : pos+8])
		pos += 8
	default:
		payloadLen = uint64(len7)
	}

	if payloadLen > MaxWSFrameBytes {
		return WSFrame{}, 0, ErrWSFrameTooLarge
	}

	var maskKey [4]byte
	if masked {
		if len(raw) < pos+4 {
			return WSFrame{}, 0, ErrWSFrameIncomplete
		}
		copy(maskKey[:], raw[pos:pos+4])
		pos += 4
	}

	if opcode == wsOpcodeClose && payloadLen == 1 {
		return WSFrame{}, 0, ErrWSProtocol
	}
	if uint64(len(raw)-pos) < payloadLen {
		return WSFrame{}, 0, ErrWSFrameIncomplete
	}

	plen := int(payloadLen)
	var payload []byte
	if plen > 0 {
		payload = make([]byte, plen)
		copy(payload, raw[pos:pos+plen])
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}

	return WSFrame{
		Fin:     fin,
		RSV:     rsv,
		Opcode:  opcode,
		Masked:  masked,
		MaskKey: maskKey,
		Payload: payload,
	}, pos + plen, nil
}

func readWSFrame(r io.Reader, requireMask bool) (WSFrame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return WSFrame{}, err
	}
	fin, rsv, opcode, masked, len7, err := validateWSHeader(hdr[0], hdr[1])
	if err != nil {
		return WSFrame{}, err
	}
	if requireMask && !masked {
		return WSFrame{}, ErrWSProtocol
	}

	var payloadLen uint64
	switch len7 {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return WSFrame{}, err
		}
		payloadLen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return WSFrame{}, err
		}
		if ext[0]&0x80 != 0 {
			return WSFrame{}, ErrWSProtocol
		}
		payloadLen = binary.BigEndian.Uint64(ext[:])
	default:
		payloadLen = uint64(len7)
	}

	if payloadLen > MaxWSFrameBytes {
		return WSFrame{}, ErrWSFrameTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return WSFrame{}, err
		}
	}

	plen := int(payloadLen)
	if opcode == wsOpcodeClose && plen == 1 {
		return WSFrame{}, ErrWSProtocol
	}

	var payload []byte
	if plen > 0 {
		payload = make([]byte, plen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return WSFrame{}, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}

	return WSFrame{
		Fin:     fin,
		RSV:     rsv,
		Opcode:  opcode,
		Masked:  masked,
		MaskKey: maskKey,
		Payload: payload,
	}, nil
}

func writeWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	var hdrLen int
	switch {
	case n < 126:
		hdr[1] = byte(n)
		hdrLen = 2
	case n <= 0xFFFF:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	if _, err := w.Write(hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

func writeWSClose(conn net.Conn, rw *bufio.ReadWriter, code uint16, deadline time.Time) error {
	_ = conn.SetWriteDeadline(deadline)
	var body [2]byte
	binary.BigEndian.PutUint16(body[:], code)
	if err := writeWSFrame(rw, wsOpcodeClose, body[:]); err != nil {
		return err
	}
	return rw.Flush()
}

func closeWSWithCode(conn net.Conn, rw *bufio.ReadWriter, code uint16, drainUnread bool) {
	_ = writeWSClose(conn, rw, code, time.Now().Add(250*time.Millisecond))
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	if drainUnread {
		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		_, _ = io.CopyN(io.Discard, rw, MaxWSFrameBytes+4096)
	}
}

func wsAcceptKey(clientKey string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, clientKey)
	_, _ = io.WriteString(h, wsMagicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(values []string, target string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), target) {
				return true
			}
		}
	}
	return false
}

func validWSKey(raw string) bool {
	// RFC 6455 §4.2.1: 16 random bytes in canonical standard Base64 is always 24 bytes.
	if len(raw) != 24 {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(dec) != 16 {
		return false
	}
	return base64.StdEncoding.EncodeToString(dec) == raw
}

func validateWSUpgrade(r *http.Request) (string, bool) {
	if r.Method != http.MethodGet {
		return "", false
	}
	if r.ProtoMajor != 1 || r.ProtoMinor < 1 {
		return "", false
	}
	if !headerContainsToken(r.Header.Values("Upgrade"), "websocket") {
		return "", false
	}
	if !headerContainsToken(r.Header.Values("Connection"), "upgrade") {
		return "", false
	}
	vers := r.Header.Values("Sec-WebSocket-Version")
	if len(vers) != 1 || strings.TrimSpace(vers[0]) != "13" {
		return "", false
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 {
		return "", false
	}
	key := strings.TrimSpace(keys[0])
	if !validWSKey(key) {
		return "", false
	}
	return key, true
}

func unwrapHijacker(w http.ResponseWriter) (http.Hijacker, bool) {
	cur := w
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if hj, ok := cur.(http.Hijacker); ok {
			return hj, true
		}
		uw, ok := cur.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		cur = uw.Unwrap()
	}
	return nil, false
}

func sanitizeHeaderValue(v string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(v)
}

func wsStepDeadline(now time.Time, idleTimeout time.Duration, hardDeadline time.Time) time.Time {
	idle := now.Add(idleTimeout)
	if hardDeadline.Before(idle) {
		return hardDeadline
	}
	return idle
}

func (s *Site) wsUpgradeRequired(tx *engine.Tx, normPath string) engine.ActionResult {
	tx.MarkReconLure(normPath)
	w := tx.World()
	mount := tx.ActiveAPIMount()
	res := jsonResult(http.StatusUpgradeRequired, "ws_upgrade_required", "", map[string]any{
		"error":             "upgrade_required",
		"status":            http.StatusUpgradeRequired,
		"protocol":          "websocket",
		"version":           "13",
		"domain":            w.Domain(),
		"service":           w.BrandSlug() + "-telemetry-stream",
		"exchange_endpoint": mount + "/auth/exchange",
		"hint":              "connect with HTTP/1.1 Upgrade: websocket and Sec-WebSocket-Version: 13",
	})
	res.Headers = map[string]string{
		"Upgrade":               "websocket",
		"Sec-WebSocket-Version": "13",
	}
	return res
}

func (s *Site) serveWebSocket(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, normPath string) {
	world := s.store.World()
	clientKey, validUpgrade := validateWSUpgrade(r)
	hj, canHijack := unwrapHijacker(w)

	if !validUpgrade || !canHijack {
		outcome, err := s.store.Execute(meta, func(tx *engine.Tx) engine.ActionResult {
			return s.wsUpgradeRequired(tx, normPath)
		})
		if err != nil {
			writeServiceUnavailable(w, world)
			return
		}
		if !s.applyTarpit(r.Context(), outcome) {
			return
		}
		writeActionResponse(w, r, world, normPath, outcome)
		return
	}

	var plan wsSessionPlan
	outcome, err := s.store.Execute(meta, func(tx *engine.Tx) engine.ActionResult {
		tx.MarkReconLure(normPath)
		tx.MarkWebSocketSession()
		rawTok, tid := tx.MintToken(wsTokenChannel, tx.Depth())
		jwtTok := tx.FormatToken(scene.TokenFormatJWT, rawTok, "ws-telemetry")
		apiKey := tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "ws-telemetry")

		tw := tx.World()
		sh := tx.Shard(tx.Depth())
		mount := tx.ActiveAPIMount()
		pmeta := tw.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
		host := tw.MeshHost(tx.CampaignID(), tx.Depth())
		streamID := "ws-" + strings.TrimPrefix(requestID(tx.CampaignID(), uint64(tx.Step()), normPath), "req-")

		readyPayload := map[string]any{
			"type":              "session_ready",
			"stream_id":         streamID,
			"protocol":          "rfc6455",
			"service":           tw.BrandSlug() + "-telemetry-stream",
			"product":           tw.Product(),
			"org":               tw.Org(),
			"domain":            tw.Domain(),
			"version":           tw.Version(),
			"depth":             tx.Depth(),
			"tier":              sh.Tier,
			"region":            sh.Region,
			"node_host":         host,
			"service_id":        sh.Service.ID,
			"secret_id":         sh.Secret.ID,
			"session_token":     rawTok,
			"access_token":      rawTok,
			"jwt_token":         jwtTok,
			"api_key":           apiKey,
			"token_id":          tid,
			"exchange_endpoint": mount + "/auth/exchange",
			"services_endpoint": mount + "/services",
			"telemetry_epoch":   pmeta.Epoch,
			"cluster_digest":    pmeta.Digest,
			"max_frame_bytes":   MaxWSFrameBytes,
			"max_frames":        MaxWSFrames,
		}
		readyBytes, _ := json.Marshal(readyPayload)

		plan = wsSessionPlan{
			sessionReady:     readyBytes,
			streamID:         streamID,
			serviceSlug:      tw.BrandSlug(),
			domain:           tw.Domain(),
			tier:             sh.Tier,
			region:           sh.Region,
			nodeHost:         host,
			serviceID:        sh.Service.ID,
			secretID:         sh.Secret.ID,
			tokenID:          tid,
			exchangeEndpoint: mount + "/auth/exchange",
			telemetryEpoch:   pmeta.Epoch,
			clusterDigest:    pmeta.Digest,
		}

		return engine.ActionResult{
			Status:      http.StatusSwitchingProtocols,
			ContentType: "application/json; charset=utf-8",
			Body:        readyBytes,
			SetCookie:   tx.Cookie(),
			RouteKind:   "ws_decoy",
			ResourceID:  tid,
		}
	})
	if err != nil {
		writeServiceUnavailable(w, world)
		return
	}

	// Execute optional tarpit strictly outside all Store and Campaign locks.
	if !s.applyTarpit(r.Context(), outcome) {
		return
	}

	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	reqID := requestID(outcome.CampaignID, outcome.EventSeq, normPath)
	var setCookie string
	if outcome.Action.SetCookie != "" {
		ck := &http.Cookie{
			Name:     world.CookieName(),
			Value:    outcome.Action.SetCookie,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		}
		setCookie = ck.String()
	}

	runWSSession(conn, rw, clientKey, world.ServerHeader(), reqID, setCookie, plan, WSIdleTimeout, WSMaxDuration)
}

func runWSSession(
	conn net.Conn,
	rw *bufio.ReadWriter,
	clientKey string,
	serverHeader string,
	reqID string,
	setCookie string,
	plan wsSessionPlan,
	idleTimeout time.Duration,
	maxDuration time.Duration,
) {
	hardDeadline := time.Now().Add(maxDuration)
	accept := wsAcceptKey(clientKey)

	var hdr strings.Builder
	hdr.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	hdr.WriteString("Upgrade: websocket\r\n")
	hdr.WriteString("Connection: Upgrade\r\n")
	hdr.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
	hdr.WriteString("Server: " + sanitizeHeaderValue(serverHeader) + "\r\n")
	hdr.WriteString("X-Request-Id: " + sanitizeHeaderValue(reqID) + "\r\n")
	if setCookie != "" {
		hdr.WriteString("Set-Cookie: " + sanitizeHeaderValue(setCookie) + "\r\n")
	}
	hdr.WriteString("\r\n")

	_ = conn.SetWriteDeadline(wsStepDeadline(time.Now(), idleTimeout, hardDeadline))
	if _, err := rw.WriteString(hdr.String()); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}

	// Push initial unmasked server Text frame announcing session_ready.
	_ = conn.SetWriteDeadline(wsStepDeadline(time.Now(), idleTimeout, hardDeadline))
	if err := writeWSFrame(rw, wsOpcodeText, plan.sessionReady); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}

	var (
		inFrag    bool
		fragBytes int
		ackSeq    int
	)

	for frames := 0; frames < MaxWSFrames; frames++ {
		now := time.Now()
		if !now.Before(hardDeadline) {
			closeWSWithCode(conn, rw, wsCloseNormal, false)
			return
		}
		_ = conn.SetReadDeadline(wsStepDeadline(now, idleTimeout, hardDeadline))

		frame, err := readWSFrame(rw, true)
		if err != nil {
			switch {
			case errors.Is(err, ErrWSFrameTooLarge):
				closeWSWithCode(conn, rw, wsCloseMessageTooLg, true)
			case errors.Is(err, ErrWSProtocol):
				closeWSWithCode(conn, rw, wsCloseProtocolErr, true)
			default:
				var netErr net.Error
				if errors.As(err, &netErr) && netErr.Timeout() {
					closeWSWithCode(conn, rw, wsCloseNormal, false)
				}
			}
			return
		}

		switch frame.Opcode {
		case wsOpcodeClose:
			closeWSWithCode(conn, rw, wsCloseNormal, false)
			return

		case wsOpcodePing:
			_ = conn.SetWriteDeadline(wsStepDeadline(time.Now(), idleTimeout, hardDeadline))
			if err := writeWSFrame(rw, wsOpcodePong, frame.Payload); err != nil {
				return
			}
			if err := rw.Flush(); err != nil {
				return
			}

		case wsOpcodePong:
			// Unsolicited client Pong: ignore per RFC 6455 §5.5.3.

		case wsOpcodeText, wsOpcodeBinary:
			if inFrag {
				closeWSWithCode(conn, rw, wsCloseProtocolErr, true)
				return
			}
			if !frame.Fin {
				inFrag = true
				fragBytes = len(frame.Payload)
				continue
			}
			ackSeq++
			if !writeWSTelemetryAck(conn, rw, plan, ackSeq, idleTimeout, hardDeadline) {
				return
			}

		case wsOpcodeCont:
			if !inFrag {
				closeWSWithCode(conn, rw, wsCloseProtocolErr, true)
				return
			}
			fragBytes += len(frame.Payload)
			if fragBytes > MaxWSFrameBytes {
				closeWSWithCode(conn, rw, wsCloseMessageTooLg, true)
				return
			}
			if frame.Fin {
				inFrag = false
				fragBytes = 0
				ackSeq++
				if !writeWSTelemetryAck(conn, rw, plan, ackSeq, idleTimeout, hardDeadline) {
					return
				}
			}
		}
	}

	closeWSWithCode(conn, rw, wsCloseNormal, false)
}

func writeWSTelemetryAck(
	conn net.Conn,
	rw *bufio.ReadWriter,
	plan wsSessionPlan,
	seq int,
	idleTimeout time.Duration,
	hardDeadline time.Time,
) bool {
	ackPayload := map[string]any{
		"type":              "telemetry_ack",
		"stream_id":         plan.streamID,
		"seq":               seq,
		"status":            "accepted",
		"service":           plan.serviceSlug + "-telemetry-stream",
		"domain":            plan.domain,
		"tier":              plan.tier,
		"region":            plan.region,
		"node_host":         plan.nodeHost,
		"service_id":        plan.serviceID,
		"secret_id":         plan.secretID,
		"token_id":          plan.tokenID,
		"exchange_endpoint": plan.exchangeEndpoint,
		"telemetry_epoch":   plan.telemetryEpoch,
		"cluster_digest":    plan.clusterDigest,
	}
	b, _ := json.Marshal(ackPayload)
	_ = conn.SetWriteDeadline(wsStepDeadline(time.Now(), idleTimeout, hardDeadline))
	if err := writeWSFrame(rw, wsOpcodeText, b); err != nil {
		return false
	}
	return rw.Flush() == nil
}

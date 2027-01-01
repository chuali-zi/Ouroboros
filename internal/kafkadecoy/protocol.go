// Package kafkadecoy implements a pure-Go Apache Kafka binary wire protocol
// decoy broker (Channel 39, scene.ChannelKafka) with CRC32-C RecordBatch v2
// framing, zero persistence, zero outbound dialing, and in-memory credential
// buffer zeroing.
package kafkadecoy

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	// Kafka TCP framing bounds validated BEFORE payload buffer allocation.
	MinFrameLen = 8
	MaxFrameLen = 64 << 10 // 65536B

	// Supported Apache Kafka API keys.
	APIKeyProduce          int16 = 0
	APIKeyFetch            int16 = 1
	APIKeyListOffsets      int16 = 2
	APIKeyMetadata         int16 = 3
	APIKeyFindCoordinator  int16 = 10
	APIKeyListGroups       int16 = 16
	APIKeySaslHandshake    int16 = 17
	APIKeyApiVersions      int16 = 18
	APIKeySaslAuthenticate int16 = 36

	// Apache Kafka wire error codes.
	ErrNone                     int16 = 0
	ErrUnsupportedSaslMechanism int16 = 33
	ErrUnsupportedVersion       int16 = 35

	maxWireArrayItems   = 64
	maxWireTaggedFields = 64
)

var (
	// ErrInvalidFrame indicates a structurally malformed Kafka wire request frame.
	ErrInvalidFrame = errors.New("kafkadecoy: invalid kafka wire frame")

	// ErrFrameTooLarge indicates a Kafka wire frame exceeding MaxFrameLen (64 KiB).
	ErrFrameTooLarge = errors.New("kafkadecoy: kafka wire frame exceeds max size")

	// ErrTruncatedFrame indicates an unexpected EOF while reading frame length or payload.
	ErrTruncatedFrame = errors.New("kafkadecoy: truncated kafka wire frame")
)

// RequestHeader holds the decoded Kafka binary request header (v0, v1, or KIP-482 v2).
type RequestHeader struct {
	APIKey        int16
	APIVersion    int16
	CorrelationID int32
	ClientID      string
	Flexible      bool
}

// Frame holds a single decoded Kafka request frame and its remaining body payload.
type Frame struct {
	Header RequestHeader
	Body   []byte
}

func isFlexibleRequestHeader(apiKey, apiVersion int16) bool {
	switch apiKey {
	case APIKeyApiVersions:
		return apiVersion == 3
	case APIKeySaslAuthenticate:
		return apiVersion == 2
	case APIKeyFindCoordinator:
		return apiVersion == 3
	case APIKeyListGroups:
		return apiVersion == 3
	default:
		return false
	}
}

// ReadFrame reads and decodes one length-prefixed Kafka binary request frame from r.
//
// The 4-byte BigEndian int32 size prefix is read first and strictly checked
// against [MinFrameLen, MaxFrameLen] (8..65536 bytes) BEFORE allocating any
// payload buffer to prevent pre-allocation OOM attacks. It returns the decoded
// Frame and the total bytes read from r (4 + frameLen on a full read).
func ReadFrame(r *bufio.Reader) (Frame, int, error) {
	if r == nil {
		return Frame{}, 0, io.EOF
	}

	var lenBuf [4]byte
	n, err := io.ReadFull(r, lenBuf[:])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return Frame{}, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, n, fmt.Errorf("%w: truncated length prefix (%d/4 bytes)", ErrTruncatedFrame, n)
		}
		return Frame{}, n, err
	}

	frameLen := int32(binary.BigEndian.Uint32(lenBuf[:]))
	if int(frameLen) < MinFrameLen {
		return Frame{}, 4, fmt.Errorf("%w: frame length %d < %d", ErrInvalidFrame, frameLen, MinFrameLen)
	}
	if int(frameLen) > MaxFrameLen {
		return Frame{}, 4, fmt.Errorf("%w: frame length %d > %d", ErrFrameTooLarge, frameLen, MaxFrameLen)
	}

	raw := make([]byte, int(frameLen))
	pn, perr := io.ReadFull(r, raw)
	totalRead := 4 + pn
	if perr != nil {
		clear(raw)
		if errors.Is(perr, io.EOF) || errors.Is(perr, io.ErrUnexpectedEOF) {
			return Frame{}, totalRead, fmt.Errorf("%w: truncated payload (%d/%d bytes)", ErrTruncatedFrame, pn, frameLen)
		}
		return Frame{}, totalRead, perr
	}

	apiKey := int16(binary.BigEndian.Uint16(raw[0:2]))
	apiVersion := int16(binary.BigEndian.Uint16(raw[2:4]))
	corrID := int32(binary.BigEndian.Uint32(raw[4:8]))
	flexible := isFlexibleRequestHeader(apiKey, apiVersion)

	pos := 8
	clientID := ""
	if pos == len(raw) {
		if flexible {
			clear(raw)
			return Frame{}, totalRead, fmt.Errorf("%w: truncated flexible request header", ErrInvalidFrame)
		}
		clear(raw)
		return Frame{
			Header: RequestHeader{
				APIKey:        apiKey,
				APIVersion:    apiVersion,
				CorrelationID: corrID,
			},
		}, totalRead, nil
	}

	// Both Request Header v1 and KIP-482 Request Header v2 encode client_id as a
	// classic INT16 nullable string (-1 for null, >=0 for UTF-8 bytes).
	if len(raw)-pos < 2 {
		clear(raw)
		return Frame{}, totalRead, fmt.Errorf("%w: truncated client_id length", ErrInvalidFrame)
	}
	cidLen := int16(binary.BigEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if cidLen < -1 || int(cidLen) > len(raw)-pos {
		clear(raw)
		return Frame{}, totalRead, fmt.Errorf("%w: invalid client_id length %d", ErrInvalidFrame, cidLen)
	}
	if cidLen > 0 {
		clientID = string(raw[pos : pos+int(cidLen)])
		pos += int(cidLen)
	}

	if flexible {
		nextPos, terr := skipTagBufferAt(raw, pos)
		if terr != nil {
			clear(raw)
			return Frame{}, totalRead, terr
		}
		pos = nextPos
	}

	clear(raw[:pos])
	var body []byte
	if pos < len(raw) {
		body = raw[pos:]
	}

	return Frame{
		Header: RequestHeader{
			APIKey:        apiKey,
			APIVersion:    apiVersion,
			CorrelationID: corrID,
			ClientID:      clientID,
			Flexible:      flexible,
		},
		Body: body,
	}, totalRead, nil
}

// EncodeFrame prepends the 4-byte BigEndian int32 frame size prefix to payload.
func EncodeFrame(payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(payload)))
	copy(out[4:], payload)
	return out
}

// EncodeRequest encodes a complete length-prefixed Kafka wire request frame.
// When flexible is true, a KIP-482 Request Header v2 empty tag_buffer (0x00) is
// appended immediately after the classic INT16 nullable client_id.
func EncodeRequest(apiKey, apiVersion int16, corrID int32, clientID string, flexible bool, body []byte) []byte {
	if len(clientID) > math.MaxInt16 {
		clientID = clientID[:math.MaxInt16]
	}
	extra := 0
	if flexible {
		extra = 1
	}
	payload := make([]byte, 0, 8+2+len(clientID)+extra+len(body))
	payload = appendInt16(payload, apiKey)
	payload = appendInt16(payload, apiVersion)
	payload = appendInt32(payload, corrID)
	payload = appendString(payload, clientID)
	if flexible {
		payload = append(payload, 0x00)
	}
	payload = append(payload, body...)
	return EncodeFrame(payload)
}

func skipTagBufferAt(buf []byte, pos int) (int, error) {
	if pos >= len(buf) {
		return pos, fmt.Errorf("%w: missing tag_buffer", ErrInvalidFrame)
	}
	numTags, n := binary.Uvarint(buf[pos:])
	if n <= 0 || n > 5 || numTags > maxWireTaggedFields {
		return pos, fmt.Errorf("%w: invalid tag_buffer count", ErrInvalidFrame)
	}
	pos += n
	for i := uint64(0); i < numTags; i++ {
		_, tn := binary.Uvarint(buf[pos:])
		if tn <= 0 || tn > 5 {
			return pos, fmt.Errorf("%w: invalid tagged field id", ErrInvalidFrame)
		}
		pos += tn
		size, sn := binary.Uvarint(buf[pos:])
		if sn <= 0 || sn > 5 || size > uint64(len(buf)-pos-sn) {
			return pos, fmt.Errorf("%w: invalid tagged field size", ErrInvalidFrame)
		}
		pos += sn + int(size)
	}
	return pos, nil
}

// --- Low-level BigEndian & KIP-482 Wire Encoding Helpers ---

func appendInt8(dst []byte, v int8) []byte {
	return append(dst, byte(v))
}

func appendBool(dst []byte, v bool) []byte {
	if v {
		return append(dst, 1)
	}
	return append(dst, 0)
}

func appendInt16(dst []byte, v int16) []byte {
	return binary.BigEndian.AppendUint16(dst, uint16(v))
}

func appendInt32(dst []byte, v int32) []byte {
	return binary.BigEndian.AppendUint32(dst, uint32(v))
}

func appendInt64(dst []byte, v int64) []byte {
	return binary.BigEndian.AppendUint64(dst, uint64(v))
}

func appendString(dst []byte, s string) []byte {
	if len(s) > math.MaxInt16 {
		s = s[:math.MaxInt16]
	}
	dst = appendInt16(dst, int16(len(s)))
	return append(dst, s...)
}

func appendNullString(dst []byte) []byte {
	return appendInt16(dst, -1)
}

func appendBytes(dst []byte, b []byte) []byte {
	dst = appendInt32(dst, int32(len(b)))
	return append(dst, b...)
}

func appendUvarint32(dst []byte, v uint32) []byte {
	return binary.AppendUvarint(dst, uint64(v))
}

func appendCompactString(dst []byte, s string) []byte {
	dst = appendUvarint32(dst, uint32(len(s)+1))
	return append(dst, s...)
}

func appendCompactNullString(dst []byte) []byte {
	return append(dst, 0x00)
}

func appendCompactBytes(dst []byte, b []byte) []byte {
	dst = appendUvarint32(dst, uint32(len(b)+1))
	return append(dst, b...)
}

func appendEmptyTagBuffer(dst []byte) []byte {
	return append(dst, 0x00)
}

// --- Bounds-Checked Wire Reader ---

type wireReader struct {
	buf []byte
	pos int
}

func (r *wireReader) remaining() int {
	return len(r.buf) - r.pos
}

func (r *wireReader) readInt8() (int8, error) {
	if r.remaining() < 1 {
		return 0, ErrInvalidFrame
	}
	v := int8(r.buf[r.pos])
	r.pos++
	return v, nil
}

func (r *wireReader) readInt16() (int16, error) {
	if r.remaining() < 2 {
		return 0, ErrInvalidFrame
	}
	v := int16(binary.BigEndian.Uint16(r.buf[r.pos : r.pos+2]))
	r.pos += 2
	return v, nil
}

func (r *wireReader) readInt32() (int32, error) {
	if r.remaining() < 4 {
		return 0, ErrInvalidFrame
	}
	v := int32(binary.BigEndian.Uint32(r.buf[r.pos : r.pos+4]))
	r.pos += 4
	return v, nil
}

func (r *wireReader) readInt64() (int64, error) {
	if r.remaining() < 8 {
		return 0, ErrInvalidFrame
	}
	v := int64(binary.BigEndian.Uint64(r.buf[r.pos : r.pos+8]))
	r.pos += 8
	return v, nil
}

func (r *wireReader) readString() (string, error) {
	n, err := r.readInt16()
	if err != nil || n < 0 || int(n) > r.remaining() {
		return "", ErrInvalidFrame
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

func (r *wireReader) readNullableString() (string, error) {
	n, err := r.readInt16()
	if err != nil || n < -1 || int(n) > r.remaining() {
		return "", ErrInvalidFrame
	}
	if n <= 0 {
		return "", nil
	}
	s := string(r.buf[r.pos : r.pos+int(n)])
	r.pos += int(n)
	return s, nil
}

// readBytesSlice returns a direct subslice of the underlying buffer so callers
// can zero sensitive payloads in place via clear().
func (r *wireReader) readBytesSlice() ([]byte, error) {
	n, err := r.readInt32()
	if err != nil || n < 0 || int(n) > r.remaining() {
		return nil, ErrInvalidFrame
	}
	s := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return s, nil
}

func (r *wireReader) readNullableBytesSlice() ([]byte, error) {
	n, err := r.readInt32()
	if err != nil || n < -1 || int(n) > r.remaining() {
		return nil, ErrInvalidFrame
	}
	if n <= 0 {
		return nil, nil
	}
	s := r.buf[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return s, nil
}

func (r *wireReader) readUvarint32() (uint32, error) {
	if r.remaining() == 0 {
		return 0, ErrInvalidFrame
	}
	v, n := binary.Uvarint(r.buf[r.pos:])
	if n <= 0 || n > 5 || v > math.MaxUint32 {
		return 0, ErrInvalidFrame
	}
	r.pos += n
	return uint32(v), nil
}

func (r *wireReader) readCompactString() (string, error) {
	rawLen, err := r.readUvarint32()
	if err != nil || rawLen == 0 {
		return "", ErrInvalidFrame
	}
	n := int(rawLen - 1)
	if n < 0 || n > r.remaining() {
		return "", ErrInvalidFrame
	}
	s := string(r.buf[r.pos : r.pos+n])
	r.pos += n
	return s, nil
}

func (r *wireReader) readCompactBytesSlice() ([]byte, error) {
	rawLen, err := r.readUvarint32()
	if err != nil || rawLen == 0 {
		return nil, ErrInvalidFrame
	}
	n := int(rawLen - 1)
	if n < 0 || n > r.remaining() {
		return nil, ErrInvalidFrame
	}
	s := r.buf[r.pos : r.pos+n]
	r.pos += n
	return s, nil
}

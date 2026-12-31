// Package amqpdecoy implements a zero-dependency pure-Go AMQP 0-9-1 / RabbitMQ
// binary wire-protocol decoy server with strictly bounded frame and field-table
// parsing, SASL PLAIN/AMQPLAIN credential and HoneyToken verification,
// idempotent Channel 31 synthetic queue message delivery, and zero-reflection
// world branding.
package amqpdecoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"time"
)

const (
	// DefaultMaxConns is the default concurrent connection cap.
	DefaultMaxConns = 64
	// MaxConnsUpperBound is the hard ceiling for concurrent connections.
	MaxConnsUpperBound = 512

	// DefaultMaxFrames is the default maximum client frames processed per connection.
	DefaultMaxFrames = 128
	// MaxFramesUpperBound is the hard ceiling for frames processed per connection.
	MaxFramesUpperBound = 512

	// DefaultMaxChannels is the default maximum open AMQP channels per connection.
	DefaultMaxChannels = 16
	// MaxChannelsUpperBound is the hard ceiling for open AMQP channels per connection.
	MaxChannelsUpperBound = 64

	// DefaultIdleTimeout is the per-read/write idle deadline.
	DefaultIdleTimeout = 15 * time.Second
	// DefaultConnMaxDuration is the absolute lifetime cap for a single TCP connection.
	DefaultConnMaxDuration = 60 * time.Second

	// DefaultServerVersion is the RabbitMQ-compatible server version advertised in Connection.Start.
	DefaultServerVersion = "3.13.7"

	// DefaultTokenChannel is defined locally (31) so internal/amqpdecoy remains
	// independent of channel registry additions in internal/scene during parallel builds.
	DefaultTokenChannel uint8 = 31

	// MaxFramePayloadBytes bounds the maximum allowed single AMQP frame payload size (64 KiB).
	MaxFramePayloadBytes = 64 << 10

	// MaxFieldTableDepth bounds recursive field-table / field-array nesting depth
	// (depth 1 is the top-level table; nesting beyond depth 4 is rejected).
	MaxFieldTableDepth = 4

	// MaxFieldTableEntries bounds the maximum number of key/value pairs in a single field-table.
	MaxFieldTableEntries = 64

	// MaxFieldArrayItems bounds the maximum number of items in a single AMQP field-array.
	MaxFieldArrayItems = 64

	// maxTotalFieldValues bounds total decoded values across one ParseFieldTable call
	// to prevent nested amplification during parsing or fuzzing.
	maxTotalFieldValues = 512

	// FrameEndByte is the mandatory AMQP 0-9-1 frame-end octet (0xCE).
	FrameEndByte uint8 = 0xCE

	// AMQP 0-9-1 frame types.
	FrameMethod    uint8 = 1
	FrameHeader    uint8 = 2
	FrameBody      uint8 = 3
	FrameHeartbeat uint8 = 8

	// AMQP 0-9-1 method classes.
	ClassConnection uint16 = 10
	ClassChannel    uint16 = 20
	ClassExchange   uint16 = 40
	ClassQueue      uint16 = 50
	ClassBasic      uint16 = 60
	ClassConfirm    uint16 = 85

	// Connection class (10) methods.
	MethodConnectionStart   uint16 = 10
	MethodConnectionStartOk uint16 = 11
	MethodConnectionTune    uint16 = 30
	MethodConnectionTuneOk  uint16 = 31
	MethodConnectionOpen    uint16 = 40
	MethodConnectionOpenOk  uint16 = 41
	MethodConnectionClose   uint16 = 50
	MethodConnectionCloseOk uint16 = 51

	// Channel class (20) methods.
	MethodChannelOpen    uint16 = 10
	MethodChannelOpenOk  uint16 = 11
	MethodChannelFlow    uint16 = 20
	MethodChannelFlowOk  uint16 = 21
	MethodChannelClose   uint16 = 40
	MethodChannelCloseOk uint16 = 41

	// Exchange class (40) methods.
	MethodExchangeDeclare   uint16 = 10
	MethodExchangeDeclareOk uint16 = 11
	MethodExchangeDelete    uint16 = 20
	MethodExchangeDeleteOk  uint16 = 21

	// Queue class (50) methods.
	MethodQueueDeclare   uint16 = 10
	MethodQueueDeclareOk uint16 = 11
	MethodQueueBind      uint16 = 20
	MethodQueueBindOk    uint16 = 21
	MethodQueuePurge     uint16 = 30
	MethodQueuePurgeOk   uint16 = 31
	MethodQueueDelete    uint16 = 40
	MethodQueueDeleteOk  uint16 = 41

	// Basic class (60) methods.
	MethodBasicQos       uint16 = 10
	MethodBasicQosOk     uint16 = 11
	MethodBasicConsume   uint16 = 20
	MethodBasicConsumeOk uint16 = 21
	MethodBasicCancel    uint16 = 30
	MethodBasicCancelOk  uint16 = 31
	MethodBasicPublish   uint16 = 40
	MethodBasicDeliver   uint16 = 60
	MethodBasicGet       uint16 = 70
	MethodBasicGetOk     uint16 = 71
	MethodBasicGetEmpty  uint16 = 72
	MethodBasicAck       uint16 = 80
	MethodBasicReject    uint16 = 90
	MethodBasicNack      uint16 = 120

	// Confirm class (85) methods (RabbitMQ publisher confirms).
	MethodConfirmSelect   uint16 = 10
	MethodConfirmSelectOk uint16 = 11

	// AMQP 0-9-1 reply codes.
	ReplySuccess         uint16 = 200
	ReplyFrameError      uint16 = 501
	ReplySyntaxError     uint16 = 502
	ReplyCommandInvalid  uint16 = 503
	ReplyChannelError    uint16 = 504
	ReplyUnexpectedFrame uint16 = 505

	// AMQP 0-9-1 Basic content header property bitmask flags.
	propContentType     uint16 = 1 << 15
	propContentEncoding uint16 = 1 << 14
	propHeaders         uint16 = 1 << 13
	propDeliveryMode    uint16 = 1 << 12
	propPriority        uint16 = 1 << 11
	propCorrelationID   uint16 = 1 << 10
	propReplyTo         uint16 = 1 << 9
	propExpiration      uint16 = 1 << 8
	propMessageID       uint16 = 1 << 7
	propTimestamp       uint16 = 1 << 6
	propType            uint16 = 1 << 5
	propUserID          uint16 = 1 << 4
	propAppID           uint16 = 1 << 3
	propClusterID       uint16 = 1 << 2
)

// ProtocolHeader is the exact 8-byte AMQP 0-9-1 protocol negotiation header.
var ProtocolHeader = [8]byte{'A', 'M', 'Q', 'P', 0x00, 0x00, 0x09, 0x01}

var (
	// ErrProtocol indicates a malformed or invalid AMQP 0-9-1 wire structure.
	ErrProtocol = errors.New("amqpdecoy: protocol error")
	// ErrFrameTooLarge indicates a frame payload exceeding maxPayload / MaxFramePayloadBytes.
	ErrFrameTooLarge = errors.New("amqpdecoy: frame payload exceeds limit")
	// ErrInvalidFrameEnd indicates a frame missing the mandatory 0xCE frame-end octet.
	ErrInvalidFrameEnd = errors.New("amqpdecoy: invalid frame end octet")
	// ErrInvalidFrameType indicates an unrecognized AMQP frame type byte.
	ErrInvalidFrameType = errors.New("amqpdecoy: invalid frame type")
	// ErrFieldTableDepth indicates field-table / field-array recursion deeper than MaxFieldTableDepth.
	ErrFieldTableDepth = errors.New("amqpdecoy: field table nesting depth exceeded")
	// ErrFieldTableEntries indicates a field-table or field-array exceeding entry limits.
	ErrFieldTableEntries = errors.New("amqpdecoy: field table entry limit exceeded")
	// ErrTruncated indicates an unexpectedly truncated wire frame or payload.
	ErrTruncated = errors.New("amqpdecoy: truncated payload")
)

// Frame represents a single decoded AMQP 0-9-1 wire frame.
type Frame struct {
	Type    uint8
	Channel uint16
	Payload []byte
}

// Decimal represents an AMQP 0-9-1 'D' decimal field value.
type Decimal struct {
	Scale uint8
	Value int32
}

// BasicProperties holds AMQP 0-9-1 Class Basic (60) content header properties.
type BasicProperties struct {
	ContentType     string
	ContentEncoding string
	Headers         map[string]any
	DeliveryMode    uint8
	Priority        uint8
	CorrelationID   string
	ReplyTo         string
	Expiration      string
	MessageID       string
	Timestamp       uint64
	Type            string
	UserID          string
	AppID           string
	ClusterID       string
}

// ContentHeader represents a parsed AMQP 0-9-1 Content Header frame (type 2).
type ContentHeader struct {
	ClassID  uint16
	Weight   uint16
	BodySize uint64
	Props    BasicProperties
}

// ReadFrame reads a single AMQP 0-9-1 wire frame from r, strictly bounding the
// payload length to maxPayload (capped at MaxFramePayloadBytes) before allocating
// and strictly validating the trailing 0xCE frame-end octet.
func ReadFrame(r io.Reader, maxPayload int) (Frame, int, error) {
	if r == nil {
		return Frame{}, 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}
	if maxPayload <= 0 || maxPayload > MaxFramePayloadBytes {
		maxPayload = MaxFramePayloadBytes
	}

	var hdr [7]byte
	n, err := io.ReadFull(r, hdr[:])
	bytesRead := n
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return Frame{}, 0, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, bytesRead, fmt.Errorf("%w: frame header: %w", ErrTruncated, err)
		}
		return Frame{}, bytesRead, err
	}

	ftype := hdr[0]
	channel := binary.BigEndian.Uint16(hdr[1:3])
	size := binary.BigEndian.Uint32(hdr[3:7])

	switch ftype {
	case FrameMethod, FrameHeader, FrameBody, FrameHeartbeat:
	default:
		return Frame{}, bytesRead, fmt.Errorf("%w: 0x%02x", ErrInvalidFrameType, ftype)
	}

	if uint64(size) > uint64(maxPayload) {
		return Frame{}, bytesRead, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, size, maxPayload)
	}
	if ftype == FrameHeartbeat && (channel != 0 || size != 0) {
		return Frame{}, bytesRead, fmt.Errorf("%w: invalid heartbeat channel=%d size=%d", ErrProtocol, channel, size)
	}

	buf := make([]byte, int(size)+1)
	rn, err := io.ReadFull(r, buf)
	bytesRead += rn
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, bytesRead, fmt.Errorf("%w: frame payload: %w", ErrTruncated, err)
		}
		return Frame{}, bytesRead, err
	}

	if buf[size] != FrameEndByte {
		return Frame{}, bytesRead, fmt.Errorf("%w: got 0x%02x", ErrInvalidFrameEnd, buf[size])
	}

	var payload []byte
	if size > 0 {
		payload = buf[:size:size]
	}
	return Frame{
		Type:    ftype,
		Channel: channel,
		Payload: payload,
	}, bytesRead, nil
}

// EncodeFrame serializes an AMQP 0-9-1 wire frame including its 7-byte header
// and trailing 0xCE frame-end octet.
func EncodeFrame(f Frame) []byte {
	out := make([]byte, 7+len(f.Payload)+1)
	out[0] = f.Type
	binary.BigEndian.PutUint16(out[1:3], f.Channel)
	binary.BigEndian.PutUint32(out[3:7], uint32(len(f.Payload)))
	copy(out[7:], f.Payload)
	out[7+len(f.Payload)] = FrameEndByte
	return out
}

// EncodeHeartbeatFrame returns the canonical 8-byte AMQP 0-9-1 Heartbeat frame.
func EncodeHeartbeatFrame() []byte {
	return EncodeFrame(Frame{Type: FrameHeartbeat, Channel: 0})
}

// EncodeMethodPayload encodes a Method frame payload: classID(2) || methodID(2) || args.
func EncodeMethodPayload(classID, methodID uint16, args []byte) []byte {
	out := make([]byte, 4+len(args))
	binary.BigEndian.PutUint16(out[0:2], classID)
	binary.BigEndian.PutUint16(out[2:4], methodID)
	copy(out[4:], args)
	return out
}

// EncodeMethodFrame encodes a complete FrameMethod wire frame for (channel, classID, methodID, args).
func EncodeMethodFrame(channel, classID, methodID uint16, args []byte) []byte {
	return EncodeFrame(Frame{
		Type:    FrameMethod,
		Channel: channel,
		Payload: EncodeMethodPayload(classID, methodID, args),
	})
}

// DecodeMethodHeader splits a Method frame payload into classID, methodID, and remaining args.
func DecodeMethodHeader(payload []byte) (classID, methodID uint16, args []byte, err error) {
	if len(payload) < 4 {
		return 0, 0, nil, fmt.Errorf("%w: method payload shorter than 4 bytes", ErrTruncated)
	}
	classID = binary.BigEndian.Uint16(payload[0:2])
	methodID = binary.BigEndian.Uint16(payload[2:4])
	return classID, methodID, payload[4:], nil
}

// EncodeShortString encodes an AMQP short-string (1-byte length + up to 255 bytes).
func EncodeShortString(s string) []byte {
	if len(s) > 255 {
		s = s[:255]
	}
	out := make([]byte, 1+len(s))
	out[0] = byte(len(s))
	copy(out[1:], s)
	return out
}

// DecodeShortString decodes an AMQP short-string from data, returning string and bytes consumed.
func DecodeShortString(data []byte) (string, int, error) {
	if len(data) < 1 {
		return "", 0, fmt.Errorf("%w: short-string length", ErrTruncated)
	}
	n := int(data[0])
	if 1+n > len(data) {
		return "", 0, fmt.Errorf("%w: short-string body", ErrTruncated)
	}
	return string(data[1 : 1+n]), 1 + n, nil
}

// EncodeLongString encodes an AMQP long-string (4-byte big-endian length + bytes).
func EncodeLongString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(b)))
	copy(out[4:], b)
	return out
}

// DecodeLongString decodes an AMQP long-string from data, bounded to MaxFramePayloadBytes.
func DecodeLongString(data []byte) ([]byte, int, error) {
	if len(data) < 4 {
		return nil, 0, fmt.Errorf("%w: long-string length", ErrTruncated)
	}
	n := binary.BigEndian.Uint32(data[0:4])
	if uint64(n) > MaxFramePayloadBytes {
		return nil, 0, fmt.Errorf("%w: long-string %d bytes", ErrFrameTooLarge, n)
	}
	total := 4 + int(n)
	if total > len(data) {
		return nil, 0, fmt.Errorf("%w: long-string body", ErrTruncated)
	}
	val := make([]byte, int(n))
	copy(val, data[4:total])
	return val, total, nil
}

// EncodeFieldTable encodes a map[string]any as an AMQP 0-9-1 field-table
// (4-byte length prefix + deterministically sorted entries), bounded to
// MaxFieldTableDepth and MaxFieldTableEntries.
func EncodeFieldTable(table map[string]any) []byte {
	body := encodeFieldTableBody(table, 1)
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(body)))
	copy(out[4:], body)
	return out
}

func encodeFieldTableBody(table map[string]any, depth int) []byte {
	if len(table) == 0 || depth > MaxFieldTableDepth {
		return nil
	}
	keys := make([]string, 0, len(table))
	for k := range table {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > MaxFieldTableEntries {
		keys = keys[:MaxFieldTableEntries]
	}

	var buf []byte
	for _, k := range keys {
		buf = append(buf, EncodeShortString(k)...)
		buf = appendFieldValue(buf, table[k], depth)
	}
	return buf
}

func appendFieldValue(buf []byte, v any, depth int) []byte {
	switch val := v.(type) {
	case nil:
		return append(buf, 'V')
	case bool:
		if val {
			return append(buf, 't', 1)
		}
		return append(buf, 't', 0)
	case int8:
		return append(buf, 'b', byte(val))
	case uint8:
		return append(buf, 'B', val)
	case int16:
		buf = append(buf, 's')
		return binary.BigEndian.AppendUint16(buf, uint16(val))
	case uint16:
		buf = append(buf, 'u')
		return binary.BigEndian.AppendUint16(buf, val)
	case int32:
		buf = append(buf, 'I')
		return binary.BigEndian.AppendUint32(buf, uint32(val))
	case uint32:
		buf = append(buf, 'i')
		return binary.BigEndian.AppendUint32(buf, val)
	case int:
		if val >= math.MinInt32 && val <= math.MaxInt32 {
			buf = append(buf, 'I')
			return binary.BigEndian.AppendUint32(buf, uint32(int32(val)))
		}
		buf = append(buf, 'l')
		return binary.BigEndian.AppendUint64(buf, uint64(int64(val)))
	case int64:
		buf = append(buf, 'l')
		return binary.BigEndian.AppendUint64(buf, uint64(val))
	case uint64:
		buf = append(buf, 'T')
		return binary.BigEndian.AppendUint64(buf, val)
	case float32:
		buf = append(buf, 'f')
		return binary.BigEndian.AppendUint32(buf, math.Float32bits(val))
	case float64:
		buf = append(buf, 'd')
		return binary.BigEndian.AppendUint64(buf, math.Float64bits(val))
	case Decimal:
		buf = append(buf, 'D', val.Scale)
		return binary.BigEndian.AppendUint32(buf, uint32(val.Value))
	case string:
		buf = append(buf, 'S')
		return append(buf, EncodeLongString([]byte(val))...)
	case []byte:
		buf = append(buf, 'x')
		return append(buf, EncodeLongString(val)...)
	case map[string]any:
		buf = append(buf, 'F')
		if depth >= MaxFieldTableDepth {
			return binary.BigEndian.AppendUint32(buf, 0)
		}
		sub := encodeFieldTableBody(val, depth+1)
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(sub)))
		return append(buf, sub...)
	case []any:
		buf = append(buf, 'A')
		if depth >= MaxFieldTableDepth {
			return binary.BigEndian.AppendUint32(buf, 0)
		}
		limit := min(len(val), MaxFieldArrayItems)
		var arr []byte
		for i := 0; i < limit; i++ {
			arr = appendFieldValue(arr, val[i], depth+1)
		}
		buf = binary.BigEndian.AppendUint32(buf, uint32(len(arr)))
		return append(buf, arr...)
	default:
		s := fmt.Sprint(val)
		buf = append(buf, 'S')
		return append(buf, EncodeLongString([]byte(s))...)
	}
}

// ParseFieldTable decodes an AMQP 0-9-1 length-prefixed field-table from data,
// returning the decoded map, total bytes consumed (including the 4-byte length),
// and any validation error. Enforces MaxFieldTableDepth (<= 4) and
// MaxFieldTableEntries (<= 64).
func ParseFieldTable(data []byte) (map[string]any, int, error) {
	budget := maxTotalFieldValues
	return parseFieldTableBounded(data, 1, &budget)
}

func parseFieldTableBounded(data []byte, depth int, budget *int) (map[string]any, int, error) {
	if depth > MaxFieldTableDepth {
		return nil, 0, fmt.Errorf("%w: depth %d > %d", ErrFieldTableDepth, depth, MaxFieldTableDepth)
	}
	if len(data) < 4 {
		return nil, 0, fmt.Errorf("%w: field-table length", ErrTruncated)
	}
	tableLen := binary.BigEndian.Uint32(data[0:4])
	if uint64(tableLen) > MaxFramePayloadBytes {
		return nil, 0, fmt.Errorf("%w: field-table %d bytes", ErrFrameTooLarge, tableLen)
	}
	total := 4 + int(tableLen)
	if total > len(data) {
		return nil, 0, fmt.Errorf("%w: field-table body", ErrTruncated)
	}

	tbl, err := parseFieldTableEntries(data[4:total], depth, budget)
	if err != nil {
		return nil, 0, err
	}
	return tbl, total, nil
}

func parseFieldTableEntries(raw []byte, depth int, budget *int) (map[string]any, error) {
	if depth > MaxFieldTableDepth {
		return nil, fmt.Errorf("%w: depth %d > %d", ErrFieldTableDepth, depth, MaxFieldTableDepth)
	}
	out := make(map[string]any)
	pos := 0
	entries := 0
	for pos < len(raw) {
		entries++
		if entries > MaxFieldTableEntries {
			return nil, fmt.Errorf("%w: entries > %d", ErrFieldTableEntries, MaxFieldTableEntries)
		}
		if *budget <= 0 {
			return nil, fmt.Errorf("%w: total value budget exceeded", ErrFieldTableEntries)
		}
		*budget--

		key, kn, err := DecodeShortString(raw[pos:])
		if err != nil {
			return nil, err
		}
		pos += kn

		val, vn, err := parseFieldValue(raw[pos:], depth, budget)
		if err != nil {
			return nil, err
		}
		pos += vn
		out[key] = val
	}
	return out, nil
}

func parseFieldValue(data []byte, depth int, budget *int) (any, int, error) {
	if len(data) < 1 {
		return nil, 0, fmt.Errorf("%w: field-value type", ErrTruncated)
	}
	tag := data[0]
	rest := data[1:]

	switch tag {
	case 't': // boolean
		if len(rest) < 1 {
			return nil, 0, fmt.Errorf("%w: bool", ErrTruncated)
		}
		return rest[0] != 0, 2, nil
	case 'b': // int8
		if len(rest) < 1 {
			return nil, 0, fmt.Errorf("%w: int8", ErrTruncated)
		}
		return int8(rest[0]), 2, nil
	case 'B': // uint8
		if len(rest) < 1 {
			return nil, 0, fmt.Errorf("%w: uint8", ErrTruncated)
		}
		return rest[0], 2, nil
	case 's', 'U': // int16 (RabbitMQ errata uses 's'; AMQP 0-9-1 original uses 'U')
		if len(rest) < 2 {
			return nil, 0, fmt.Errorf("%w: int16", ErrTruncated)
		}
		return int16(binary.BigEndian.Uint16(rest[0:2])), 3, nil
	case 'u': // uint16
		if len(rest) < 2 {
			return nil, 0, fmt.Errorf("%w: uint16", ErrTruncated)
		}
		return binary.BigEndian.Uint16(rest[0:2]), 3, nil
	case 'I': // int32
		if len(rest) < 4 {
			return nil, 0, fmt.Errorf("%w: int32", ErrTruncated)
		}
		return int32(binary.BigEndian.Uint32(rest[0:4])), 5, nil
	case 'i': // uint32
		if len(rest) < 4 {
			return nil, 0, fmt.Errorf("%w: uint32", ErrTruncated)
		}
		return binary.BigEndian.Uint32(rest[0:4]), 5, nil
	case 'l', 'L': // int64
		if len(rest) < 8 {
			return nil, 0, fmt.Errorf("%w: int64", ErrTruncated)
		}
		return int64(binary.BigEndian.Uint64(rest[0:8])), 9, nil
	case 'f': // float32
		if len(rest) < 4 {
			return nil, 0, fmt.Errorf("%w: float32", ErrTruncated)
		}
		return math.Float32frombits(binary.BigEndian.Uint32(rest[0:4])), 5, nil
	case 'd': // float64
		if len(rest) < 8 {
			return nil, 0, fmt.Errorf("%w: float64", ErrTruncated)
		}
		return math.Float64frombits(binary.BigEndian.Uint64(rest[0:8])), 9, nil
	case 'D': // decimal
		if len(rest) < 5 {
			return nil, 0, fmt.Errorf("%w: decimal", ErrTruncated)
		}
		return Decimal{
			Scale: rest[0],
			Value: int32(binary.BigEndian.Uint32(rest[1:5])),
		}, 6, nil
	case 'S': // long-string
		b, n, err := DecodeLongString(rest)
		if err != nil {
			return nil, 0, err
		}
		return string(b), 1 + n, nil
	case 'x': // byte-array (RabbitMQ extension)
		b, n, err := DecodeLongString(rest)
		if err != nil {
			return nil, 0, err
		}
		return b, 1 + n, nil
	case 'T': // timestamp (uint64)
		if len(rest) < 8 {
			return nil, 0, fmt.Errorf("%w: timestamp", ErrTruncated)
		}
		return binary.BigEndian.Uint64(rest[0:8]), 9, nil
	case 'F': // nested field-table
		tbl, n, err := parseFieldTableBounded(rest, depth+1, budget)
		if err != nil {
			return nil, 0, err
		}
		return tbl, 1 + n, nil
	case 'A': // field-array
		if depth+1 > MaxFieldTableDepth {
			return nil, 0, fmt.Errorf("%w: array depth %d > %d", ErrFieldTableDepth, depth+1, MaxFieldTableDepth)
		}
		if len(rest) < 4 {
			return nil, 0, fmt.Errorf("%w: field-array length", ErrTruncated)
		}
		arrLen := binary.BigEndian.Uint32(rest[0:4])
		if uint64(arrLen) > MaxFramePayloadBytes {
			return nil, 0, fmt.Errorf("%w: field-array %d bytes", ErrFrameTooLarge, arrLen)
		}
		total := 4 + int(arrLen)
		if total > len(rest) {
			return nil, 0, fmt.Errorf("%w: field-array body", ErrTruncated)
		}
		sub := rest[4:total]
		var items []any
		pos := 0
		for pos < len(sub) {
			if len(items) >= MaxFieldArrayItems {
				return nil, 0, fmt.Errorf("%w: array items > %d", ErrFieldTableEntries, MaxFieldArrayItems)
			}
			if *budget <= 0 {
				return nil, 0, fmt.Errorf("%w: total value budget exceeded", ErrFieldTableEntries)
			}
			*budget--
			item, n, err := parseFieldValue(sub[pos:], depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			items = append(items, item)
			pos += n
		}
		return items, 1 + total, nil
	case 'V': // void
		return nil, 1, nil
	default:
		return nil, 0, fmt.Errorf("%w: unknown field-value tag 0x%02x", ErrProtocol, tag)
	}
}

// EncodeContentHeader encodes an AMQP 0-9-1 Content Header frame (type 2) payload.
func EncodeContentHeader(classID uint16, bodySize uint64, props BasicProperties) []byte {
	var flags uint16
	var pbuf []byte

	if props.ContentType != "" {
		flags |= propContentType
		pbuf = append(pbuf, EncodeShortString(props.ContentType)...)
	}
	if props.ContentEncoding != "" {
		flags |= propContentEncoding
		pbuf = append(pbuf, EncodeShortString(props.ContentEncoding)...)
	}
	if len(props.Headers) > 0 {
		flags |= propHeaders
		pbuf = append(pbuf, EncodeFieldTable(props.Headers)...)
	}
	if props.DeliveryMode != 0 {
		flags |= propDeliveryMode
		pbuf = append(pbuf, props.DeliveryMode)
	}
	if props.Priority != 0 {
		flags |= propPriority
		pbuf = append(pbuf, props.Priority)
	}
	if props.CorrelationID != "" {
		flags |= propCorrelationID
		pbuf = append(pbuf, EncodeShortString(props.CorrelationID)...)
	}
	if props.ReplyTo != "" {
		flags |= propReplyTo
		pbuf = append(pbuf, EncodeShortString(props.ReplyTo)...)
	}
	if props.Expiration != "" {
		flags |= propExpiration
		pbuf = append(pbuf, EncodeShortString(props.Expiration)...)
	}
	if props.MessageID != "" {
		flags |= propMessageID
		pbuf = append(pbuf, EncodeShortString(props.MessageID)...)
	}
	if props.Timestamp != 0 {
		flags |= propTimestamp
		pbuf = binary.BigEndian.AppendUint64(pbuf, props.Timestamp)
	}
	if props.Type != "" {
		flags |= propType
		pbuf = append(pbuf, EncodeShortString(props.Type)...)
	}
	if props.UserID != "" {
		flags |= propUserID
		pbuf = append(pbuf, EncodeShortString(props.UserID)...)
	}
	if props.AppID != "" {
		flags |= propAppID
		pbuf = append(pbuf, EncodeShortString(props.AppID)...)
	}
	if props.ClusterID != "" {
		flags |= propClusterID
		pbuf = append(pbuf, EncodeShortString(props.ClusterID)...)
	}

	out := make([]byte, 14+len(pbuf))
	binary.BigEndian.PutUint16(out[0:2], classID)
	binary.BigEndian.PutUint16(out[2:4], 0) // weight
	binary.BigEndian.PutUint64(out[4:12], bodySize)
	binary.BigEndian.PutUint16(out[12:14], flags)
	copy(out[14:], pbuf)
	return out
}

// ParseContentHeader decodes an AMQP 0-9-1 Content Header frame (type 2) payload.
func ParseContentHeader(payload []byte) (ContentHeader, error) {
	if len(payload) < 14 {
		return ContentHeader{}, fmt.Errorf("%w: content header shorter than 14 bytes", ErrTruncated)
	}
	ch := ContentHeader{
		ClassID:  binary.BigEndian.Uint16(payload[0:2]),
		Weight:   binary.BigEndian.Uint16(payload[2:4]),
		BodySize: binary.BigEndian.Uint64(payload[4:12]),
	}
	flags := binary.BigEndian.Uint16(payload[12:14])
	pos := 14

	// Consume up to 4 continuation flag words if bit 0 is set.
	contFlags := flags
	for words := 0; contFlags&0x0001 != 0; words++ {
		if words >= 4 {
			return ContentHeader{}, fmt.Errorf("%w: too many property-flag continuation words", ErrProtocol)
		}
		if pos+2 > len(payload) {
			return ContentHeader{}, fmt.Errorf("%w: property-flag continuation", ErrTruncated)
		}
		contFlags = binary.BigEndian.Uint16(payload[pos : pos+2])
		pos += 2
	}

	var err error
	var n int
	if flags&propContentType != 0 {
		ch.Props.ContentType, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propContentEncoding != 0 {
		ch.Props.ContentEncoding, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propHeaders != 0 {
		ch.Props.Headers, n, err = ParseFieldTable(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propDeliveryMode != 0 {
		if pos+1 > len(payload) {
			return ContentHeader{}, fmt.Errorf("%w: delivery-mode", ErrTruncated)
		}
		ch.Props.DeliveryMode = payload[pos]
		pos++
	}
	if flags&propPriority != 0 {
		if pos+1 > len(payload) {
			return ContentHeader{}, fmt.Errorf("%w: priority", ErrTruncated)
		}
		ch.Props.Priority = payload[pos]
		pos++
	}
	if flags&propCorrelationID != 0 {
		ch.Props.CorrelationID, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propReplyTo != 0 {
		ch.Props.ReplyTo, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propExpiration != 0 {
		ch.Props.Expiration, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propMessageID != 0 {
		ch.Props.MessageID, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propTimestamp != 0 {
		if pos+8 > len(payload) {
			return ContentHeader{}, fmt.Errorf("%w: timestamp", ErrTruncated)
		}
		ch.Props.Timestamp = binary.BigEndian.Uint64(payload[pos : pos+8])
		pos += 8
	}
	if flags&propType != 0 {
		ch.Props.Type, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propUserID != 0 {
		ch.Props.UserID, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propAppID != 0 {
		ch.Props.AppID, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}
	if flags&propClusterID != 0 {
		ch.Props.ClusterID, n, err = DecodeShortString(payload[pos:])
		if err != nil {
			return ContentHeader{}, err
		}
		pos += n
	}

	return ch, nil
}

// --- Client & Server Method Frame Encoders (Reusable by Fuzz, Sim, Adversary) ---

// EncodePLAINResponse encodes an RFC 4616 SASL PLAIN payload: "\x00<user>\x00<pass>".
func EncodePLAINResponse(user, pass string) []byte {
	out := make([]byte, 0, 2+len(user)+len(pass))
	out = append(out, 0)
	out = append(out, user...)
	out = append(out, 0)
	out = append(out, pass...)
	return out
}

// EncodeAMQPLAINResponse encodes a RabbitMQ AMQPLAIN SASL response (field-table
// entries without an outer 4-byte table length prefix, as Connection.Start-Ok
// carries it inside a length-prefixed long-string).
func EncodeAMQPLAINResponse(user, pass string) []byte {
	return encodeFieldTableBody(map[string]any{
		"LOGIN":    user,
		"PASSWORD": pass,
	}, 1)
}

// EncodeConnectionStart encodes a server Connection.Start (10, 10) frame on channel 0.
func EncodeConnectionStart(serverProps map[string]any, mechanisms, locales string) []byte {
	var args []byte
	args = append(args, 0, 9) // version-major=0, version-minor=9
	args = append(args, EncodeFieldTable(serverProps)...)
	args = append(args, EncodeLongString([]byte(mechanisms))...)
	args = append(args, EncodeLongString([]byte(locales))...)
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionStart, args)
}

// EncodeConnectionStartOk encodes a client Connection.Start-Ok (10, 11) frame on channel 0.
func EncodeConnectionStartOk(clientProps map[string]any, mechanism string, response []byte, locale string) []byte {
	if locale == "" {
		locale = "en_US"
	}
	var args []byte
	args = append(args, EncodeFieldTable(clientProps)...)
	args = append(args, EncodeShortString(mechanism)...)
	args = append(args, EncodeLongString(response)...)
	args = append(args, EncodeShortString(locale)...)
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionStartOk, args)
}

// EncodeConnectionTune encodes a server Connection.Tune (10, 30) frame on channel 0.
func EncodeConnectionTune(channelMax uint16, frameMax uint32, heartbeat uint16) []byte {
	var args [8]byte
	binary.BigEndian.PutUint16(args[0:2], channelMax)
	binary.BigEndian.PutUint32(args[2:6], frameMax)
	binary.BigEndian.PutUint16(args[6:8], heartbeat)
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionTune, args[:])
}

// EncodeConnectionTuneOk encodes a client Connection.Tune-Ok (10, 31) frame on channel 0.
func EncodeConnectionTuneOk(channelMax uint16, frameMax uint32, heartbeat uint16) []byte {
	var args [8]byte
	binary.BigEndian.PutUint16(args[0:2], channelMax)
	binary.BigEndian.PutUint32(args[2:6], frameMax)
	binary.BigEndian.PutUint16(args[6:8], heartbeat)
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionTuneOk, args[:])
}

// EncodeConnectionOpen encodes a client Connection.Open (10, 40) frame on channel 0.
func EncodeConnectionOpen(vhost string) []byte {
	if vhost == "" {
		vhost = "/"
	}
	var args []byte
	args = append(args, EncodeShortString(vhost)...)
	args = append(args, 0x00) // reserved-1 short-string ""
	args = append(args, 0x00) // reserved-2 bit 0
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionOpen, args)
}

// EncodeConnectionOpenOk encodes a server Connection.Open-Ok (10, 41) frame on channel 0.
func EncodeConnectionOpenOk() []byte {
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionOpenOk, []byte{0x00})
}

// EncodeConnectionClose encodes a Connection.Close (10, 50) frame on channel 0.
func EncodeConnectionClose(replyCode uint16, replyText string, classID, methodID uint16) []byte {
	var args []byte
	args = binary.BigEndian.AppendUint16(args, replyCode)
	args = append(args, EncodeShortString(replyText)...)
	args = binary.BigEndian.AppendUint16(args, classID)
	args = binary.BigEndian.AppendUint16(args, methodID)
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionClose, args)
}

// EncodeConnectionCloseOk encodes a Connection.Close-Ok (10, 51) frame on channel 0.
func EncodeConnectionCloseOk() []byte {
	return EncodeMethodFrame(0, ClassConnection, MethodConnectionCloseOk, nil)
}

// EncodeChannelOpen encodes a client Channel.Open (20, 10) frame.
func EncodeChannelOpen(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassChannel, MethodChannelOpen, []byte{0x00})
}

// EncodeChannelOpenOk encodes a server Channel.Open-Ok (20, 11) frame.
// Per AMQP 0-9-1, reserved-1 is a long-string (4 zero bytes).
func EncodeChannelOpenOk(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassChannel, MethodChannelOpenOk, []byte{0x00, 0x00, 0x00, 0x00})
}

// EncodeChannelFlowOk encodes a Channel.Flow-Ok (20, 21) frame.
func EncodeChannelFlowOk(channel uint16, active bool) []byte {
	var b byte
	if active {
		b = 1
	}
	return EncodeMethodFrame(channel, ClassChannel, MethodChannelFlowOk, []byte{b})
}

// EncodeChannelClose encodes a Channel.Close (20, 40) frame.
func EncodeChannelClose(channel, replyCode uint16, replyText string, classID, methodID uint16) []byte {
	var args []byte
	args = binary.BigEndian.AppendUint16(args, replyCode)
	args = append(args, EncodeShortString(replyText)...)
	args = binary.BigEndian.AppendUint16(args, classID)
	args = binary.BigEndian.AppendUint16(args, methodID)
	return EncodeMethodFrame(channel, ClassChannel, MethodChannelClose, args)
}

// EncodeChannelCloseOk encodes a Channel.Close-Ok (20, 41) frame.
func EncodeChannelCloseOk(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassChannel, MethodChannelCloseOk, nil)
}

// EncodeExchangeDeclare encodes a client Exchange.Declare (40, 10) frame.
func EncodeExchangeDeclare(channel uint16, exchange, kind string, passive, durable, autoDelete, internal, noWait bool, table map[string]any) []byte {
	var bits byte
	if passive {
		bits |= 1 << 0
	}
	if durable {
		bits |= 1 << 1
	}
	if autoDelete {
		bits |= 1 << 2
	}
	if internal {
		bits |= 1 << 3
	}
	if noWait {
		bits |= 1 << 4
	}
	var args []byte
	args = append(args, 0x00, 0x00) // reserved-1
	args = append(args, EncodeShortString(exchange)...)
	args = append(args, EncodeShortString(kind)...)
	args = append(args, bits)
	args = append(args, EncodeFieldTable(table)...)
	return EncodeMethodFrame(channel, ClassExchange, MethodExchangeDeclare, args)
}

// EncodeExchangeDeclareOk encodes a server Exchange.Declare-Ok (40, 11) frame.
func EncodeExchangeDeclareOk(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassExchange, MethodExchangeDeclareOk, nil)
}

// EncodeQueueDeclare encodes a client Queue.Declare (50, 10) frame.
func EncodeQueueDeclare(channel uint16, queue string, passive, durable, exclusive, autoDelete, noWait bool, table map[string]any) []byte {
	var bits byte
	if passive {
		bits |= 1 << 0
	}
	if durable {
		bits |= 1 << 1
	}
	if exclusive {
		bits |= 1 << 2
	}
	if autoDelete {
		bits |= 1 << 3
	}
	if noWait {
		bits |= 1 << 4
	}
	var args []byte
	args = append(args, 0x00, 0x00) // reserved-1
	args = append(args, EncodeShortString(queue)...)
	args = append(args, bits)
	args = append(args, EncodeFieldTable(table)...)
	return EncodeMethodFrame(channel, ClassQueue, MethodQueueDeclare, args)
}

// EncodeQueueDeclareOk encodes a server Queue.Declare-Ok (50, 11) frame.
func EncodeQueueDeclareOk(channel uint16, queue string, messageCount, consumerCount uint32) []byte {
	var args []byte
	args = append(args, EncodeShortString(queue)...)
	args = binary.BigEndian.AppendUint32(args, messageCount)
	args = binary.BigEndian.AppendUint32(args, consumerCount)
	return EncodeMethodFrame(channel, ClassQueue, MethodQueueDeclareOk, args)
}

// EncodeQueueBind encodes a client Queue.Bind (50, 20) frame.
func EncodeQueueBind(channel uint16, queue, exchange, routingKey string, noWait bool, table map[string]any) []byte {
	var nw byte
	if noWait {
		nw = 1
	}
	var args []byte
	args = append(args, 0x00, 0x00) // reserved-1
	args = append(args, EncodeShortString(queue)...)
	args = append(args, EncodeShortString(exchange)...)
	args = append(args, EncodeShortString(routingKey)...)
	args = append(args, nw)
	args = append(args, EncodeFieldTable(table)...)
	return EncodeMethodFrame(channel, ClassQueue, MethodQueueBind, args)
}

// EncodeQueueBindOk encodes a server Queue.Bind-Ok (50, 21) frame.
func EncodeQueueBindOk(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassQueue, MethodQueueBindOk, nil)
}

// EncodeBasicQos encodes a client Basic.Qos (60, 10) frame.
func EncodeBasicQos(channel uint16, prefetchSize uint32, prefetchCount uint16, global bool) []byte {
	var args [7]byte
	binary.BigEndian.PutUint32(args[0:4], prefetchSize)
	binary.BigEndian.PutUint16(args[4:6], prefetchCount)
	if global {
		args[6] = 1
	}
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicQos, args[:])
}

// EncodeBasicQosOk encodes a server Basic.Qos-Ok (60, 11) frame.
func EncodeBasicQosOk(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicQosOk, nil)
}

// EncodeBasicConsume encodes a client Basic.Consume (60, 20) frame.
func EncodeBasicConsume(channel uint16, queue, consumerTag string, noLocal, noAck, exclusive, noWait bool, table map[string]any) []byte {
	var bits byte
	if noLocal {
		bits |= 1 << 0
	}
	if noAck {
		bits |= 1 << 1
	}
	if exclusive {
		bits |= 1 << 2
	}
	if noWait {
		bits |= 1 << 3
	}
	var args []byte
	args = append(args, 0x00, 0x00) // reserved-1
	args = append(args, EncodeShortString(queue)...)
	args = append(args, EncodeShortString(consumerTag)...)
	args = append(args, bits)
	args = append(args, EncodeFieldTable(table)...)
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicConsume, args)
}

// EncodeBasicConsumeOk encodes a server Basic.Consume-Ok (60, 21) frame.
func EncodeBasicConsumeOk(channel uint16, consumerTag string) []byte {
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicConsumeOk, EncodeShortString(consumerTag))
}

// EncodeBasicPublish encodes a client Basic.Publish (60, 40) frame.
func EncodeBasicPublish(channel uint16, exchange, routingKey string, mandatory, immediate bool) []byte {
	var bits byte
	if mandatory {
		bits |= 1 << 0
	}
	if immediate {
		bits |= 1 << 1
	}
	var args []byte
	args = append(args, 0x00, 0x00) // reserved-1
	args = append(args, EncodeShortString(exchange)...)
	args = append(args, EncodeShortString(routingKey)...)
	args = append(args, bits)
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicPublish, args)
}

// EncodeBasicDeliver encodes a server Basic.Deliver (60, 60) frame.
func EncodeBasicDeliver(channel uint16, consumerTag string, deliveryTag uint64, redelivered bool, exchange, routingKey string) []byte {
	var redel byte
	if redelivered {
		redel = 1
	}
	var args []byte
	args = append(args, EncodeShortString(consumerTag)...)
	args = binary.BigEndian.AppendUint64(args, deliveryTag)
	args = append(args, redel)
	args = append(args, EncodeShortString(exchange)...)
	args = append(args, EncodeShortString(routingKey)...)
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicDeliver, args)
}

// EncodeBasicGet encodes a client Basic.Get (60, 70) frame.
func EncodeBasicGet(channel uint16, queue string, noAck bool) []byte {
	var na byte
	if noAck {
		na = 1
	}
	var args []byte
	args = append(args, 0x00, 0x00) // reserved-1
	args = append(args, EncodeShortString(queue)...)
	args = append(args, na)
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicGet, args)
}

// EncodeBasicGetOk encodes a server Basic.Get-Ok (60, 71) frame.
func EncodeBasicGetOk(channel uint16, deliveryTag uint64, redelivered bool, exchange, routingKey string, messageCount uint32) []byte {
	var redel byte
	if redelivered {
		redel = 1
	}
	var args []byte
	args = binary.BigEndian.AppendUint64(args, deliveryTag)
	args = append(args, redel)
	args = append(args, EncodeShortString(exchange)...)
	args = append(args, EncodeShortString(routingKey)...)
	args = binary.BigEndian.AppendUint32(args, messageCount)
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicGetOk, args)
}

// EncodeBasicAck encodes a Basic.Ack (60, 80) frame.
func EncodeBasicAck(channel uint16, deliveryTag uint64, multiple bool) []byte {
	var args [9]byte
	binary.BigEndian.PutUint64(args[0:8], deliveryTag)
	if multiple {
		args[8] = 1
	}
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicAck, args[:])
}

// EncodeBasicReject encodes a client Basic.Reject (60, 90) frame.
func EncodeBasicReject(channel uint16, deliveryTag uint64, requeue bool) []byte {
	var args [9]byte
	binary.BigEndian.PutUint64(args[0:8], deliveryTag)
	if requeue {
		args[8] = 1
	}
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicReject, args[:])
}

// EncodeBasicNack encodes a client Basic.Nack (60, 120) frame.
func EncodeBasicNack(channel uint16, deliveryTag uint64, multiple, requeue bool) []byte {
	var bits byte
	if multiple {
		bits |= 1 << 0
	}
	if requeue {
		bits |= 1 << 1
	}
	var args [9]byte
	binary.BigEndian.PutUint64(args[0:8], deliveryTag)
	args[8] = bits
	return EncodeMethodFrame(channel, ClassBasic, MethodBasicNack, args[:])
}

// EncodeConfirmSelect encodes a client Confirm.Select (85, 10) frame.
func EncodeConfirmSelect(channel uint16, noWait bool) []byte {
	var nw byte
	if noWait {
		nw = 1
	}
	return EncodeMethodFrame(channel, ClassConfirm, MethodConfirmSelect, []byte{nw})
}

// EncodeConfirmSelectOk encodes a server Confirm.Select-Ok (85, 11) frame.
func EncodeConfirmSelectOk(channel uint16) []byte {
	return EncodeMethodFrame(channel, ClassConfirm, MethodConfirmSelectOk, nil)
}

// Package grpcdecoy implements a zero-dependency pure-Go gRPC / HTTP/2
// Cleartext (h2c) wire-protocol decoy server with RFC 7540/9113 framing,
// RFC 7541 HPACK + Appendix B Huffman codec, strictly bounded dynamic table,
// minimal Protobuf wire parsing/encoding, cross-channel HoneyToken redemption,
// idempotent Channel 34 token minting, and zero-reflection world branding.
package grpcdecoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// DefaultMaxConns is the default concurrent connection cap.
	DefaultMaxConns = 64
	// MaxConnsUpperBound is the hard ceiling for concurrent connections.
	MaxConnsUpperBound = 512

	// DefaultMaxFrames is the default maximum client HTTP/2 frames processed per connection.
	DefaultMaxFrames = 128
	// MaxFramesUpperBound is the hard ceiling for client HTTP/2 frames per connection.
	MaxFramesUpperBound = 512

	// DefaultMaxStreams is the default MAX_CONCURRENT_STREAMS advertised in SETTINGS.
	DefaultMaxStreams = 32
	// MaxStreamsUpperBound is the hard ceiling for concurrent streams per connection.
	MaxStreamsUpperBound = 128

	// DefaultIdleTimeout is the per-read/write idle deadline.
	DefaultIdleTimeout = 15 * time.Second
	// DefaultConnMaxDuration is the absolute lifetime cap for a single TCP connection.
	DefaultConnMaxDuration = 60 * time.Second

	// DefaultServerHeader is the neutral HTTP/2 server header used when World is nil.
	DefaultServerHeader = "grpc-mesh/1.30"

	// DefaultTokenChannel is defined locally (34) so internal/grpcdecoy remains
	// independent of channel registry additions in internal/scene during parallel builds.
	DefaultTokenChannel uint8 = 34

	// ClientPreface is the mandatory 24-byte HTTP/2 client connection preface (RFC 7540 §3.5).
	ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	// FrameHeaderLen is the fixed 9-byte HTTP/2 frame header size (RFC 7540 §4.1).
	FrameHeaderLen = 9

	// DefaultInitialWindowSize is the HTTP/2 flow-control initial window advertised in SETTINGS.
	DefaultInitialWindowSize = 65536

	// MaxFramePayloadBytes is the hard ceiling for a single HTTP/2 frame payload (64 KiB).
	MaxFramePayloadBytes = 64 << 10

	// MaxHeaderBlockBytes is the hard ceiling for an assembled HPACK header block
	// (including CONTINUATION fragments) and total decoded header bytes per block (16 KiB).
	MaxHeaderBlockBytes = 16 << 10

	// MaxHeaderStringBytes is the hard ceiling for a single decoded HPACK string (4 KiB).
	MaxHeaderStringBytes = 4 << 10

	// MaxHeaderFields bounds the maximum number of header fields decoded from one block.
	MaxHeaderFields = 64

	// MaxDynamicTableBytes bounds the HPACK decoder dynamic table size (4 KiB).
	MaxDynamicTableBytes = 4096

	// MaxDynamicTableEntries bounds the HPACK decoder dynamic table entry count.
	MaxDynamicTableEntries = 64

	// HTTP/2 frame types (RFC 7540 §6).
	FrameData         uint8 = 0x0
	FrameHeaders      uint8 = 0x1
	FramePriority     uint8 = 0x2
	FrameRSTStream    uint8 = 0x3
	FrameSettings     uint8 = 0x4
	FramePushPromise  uint8 = 0x5
	FramePing         uint8 = 0x6
	FrameGoAway       uint8 = 0x7
	FrameWindowUpdate uint8 = 0x8
	FrameContinuation uint8 = 0x9

	// HTTP/2 frame flags.
	FlagEndStream  uint8 = 0x01
	FlagAck        uint8 = 0x01
	FlagEndHeaders uint8 = 0x04
	FlagPadded     uint8 = 0x08
	FlagPriority   uint8 = 0x20

	// HTTP/2 SETTINGS parameter identifiers (RFC 7540 §6.5.2).
	SettingHeaderTableSize      uint16 = 0x1
	SettingEnablePush           uint16 = 0x2
	SettingMaxConcurrentStreams uint16 = 0x3
	SettingInitialWindowSize    uint16 = 0x4
	SettingMaxFrameSize         uint16 = 0x5
	SettingMaxHeaderListSize    uint16 = 0x6

	// HTTP/2 error codes (RFC 7540 §7).
	ErrCodeNoError          uint32 = 0x0
	ErrCodeProtocolError    uint32 = 0x1
	ErrCodeInternalError    uint32 = 0x2
	ErrCodeFlowControlError uint32 = 0x3
	ErrCodeSettingsTimeout  uint32 = 0x4
	ErrCodeStreamClosed     uint32 = 0x5
	ErrCodeFrameSizeError   uint32 = 0x6
	ErrCodeRefusedStream    uint32 = 0x7
	ErrCodeCancel           uint32 = 0x8
	ErrCodeCompressionError uint32 = 0x9
	ErrCodeEnhanceYourCalm  uint32 = 0xB

	// gRPC status codes used in HTTP/2 trailers and reflection responses.
	GRPCStatusOK                = 0
	GRPCStatusNotFound          = 5
	GRPCStatusResourceExhausted = 8
	GRPCStatusUnimplemented     = 12
)

var (
	// ErrFrameTooLarge is returned when a frame's 24-bit Length exceeds the allowed maximum.
	ErrFrameTooLarge = errors.New("grpcdecoy: frame payload exceeds limit")
	// ErrTruncated is returned when a frame or message ends unexpectedly before its declared length.
	ErrTruncated = errors.New("grpcdecoy: truncated frame or message")
	// ErrProtocol is returned on HTTP/2 framing or state-machine violations.
	ErrProtocol = errors.New("grpcdecoy: HTTP/2 protocol error")
	// ErrCompression is returned on HPACK decoding or dynamic-table violations.
	ErrCompression = errors.New("grpcdecoy: HPACK compression error")
	// ErrHuffmanInvalid is returned on invalid RFC 7541 Appendix B Huffman bitstreams (EOS, bad padding).
	ErrHuffmanInvalid = errors.New("grpcdecoy: invalid Huffman encoding")
	// ErrHeaderBlockTooLarge is returned when an HPACK header block or decoded string exceeds hard limits.
	ErrHeaderBlockTooLarge = errors.New("grpcdecoy: header block exceeds limit")
	// ErrMessageTooLarge is returned when a 5-byte gRPC message exceeds MaxGRPCMessageBytes.
	ErrMessageTooLarge = errors.New("grpcdecoy: gRPC message exceeds limit")
	// ErrInvalidProto is returned on malformed Protobuf wire data.
	ErrInvalidProto = errors.New("grpcdecoy: malformed protobuf wire data")
)

// FrameHeader represents the 9-byte HTTP/2 frame header (RFC 7540 §4.1).
type FrameHeader struct {
	Length   uint32
	Type     uint8
	Flags    uint8
	StreamID uint32 // 31-bit stream identifier (reserved high bit cleared)
}

// Frame represents a single HTTP/2 wire frame.
type Frame struct {
	Header  FrameHeader
	Payload []byte
}

// Setting represents one 6-byte HTTP/2 SETTINGS parameter pair.
type Setting struct {
	ID  uint16
	Val uint32
}

// HeaderField represents a single HPACK header name/value pair.
type HeaderField struct {
	Name  string
	Value string
}

// ReadFrame reads one bounded HTTP/2 frame from r. The 24-bit Length header is
// checked against maxPayload BEFORE allocating or reading the payload buffer.
func ReadFrame(r io.Reader, maxPayload int) (Frame, int, error) {
	if r == nil {
		return Frame{}, 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}
	if maxPayload <= 0 || maxPayload > MaxFramePayloadBytes {
		maxPayload = MaxFramePayloadBytes
	}

	var hdr [FrameHeaderLen]byte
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

	length := uint32(hdr[0])<<16 | uint32(hdr[1])<<8 | uint32(hdr[2])
	fh := FrameHeader{
		Length:   length,
		Type:     hdr[3],
		Flags:    hdr[4],
		StreamID: binary.BigEndian.Uint32(hdr[5:9]) & 0x7FFFFFFF,
	}

	if length > uint32(maxPayload) {
		return Frame{Header: fh}, bytesRead, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, length, maxPayload)
	}

	if length == 0 {
		return Frame{Header: fh}, bytesRead, nil
	}

	payload := make([]byte, int(length))
	rn, err := io.ReadFull(r, payload)
	bytesRead += rn
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{Header: fh}, bytesRead, fmt.Errorf("%w: frame payload: %w", ErrTruncated, err)
		}
		return Frame{Header: fh}, bytesRead, err
	}

	return Frame{Header: fh, Payload: payload}, bytesRead, nil
}

// EncodeFrame serializes one HTTP/2 frame (9-byte header + payload).
// FrameHeader.Length is derived from len(f.Payload) and the reserved StreamID high bit is cleared.
func EncodeFrame(f Frame) []byte {
	payload := f.Payload
	if len(payload) > 0xFFFFFF {
		payload = payload[:0xFFFFFF]
	}
	n := len(payload)
	buf := make([]byte, FrameHeaderLen+n)
	buf[0] = byte(n >> 16)
	buf[1] = byte(n >> 8)
	buf[2] = byte(n)
	buf[3] = f.Header.Type
	buf[4] = f.Header.Flags
	binary.BigEndian.PutUint32(buf[5:9], f.Header.StreamID&0x7FFFFFFF)
	copy(buf[FrameHeaderLen:], payload)
	return buf
}

// EncodeSettings encodes an HTTP/2 SETTINGS frame on stream 0.
func EncodeSettings(settings ...Setting) []byte {
	payload := make([]byte, len(settings)*6)
	for i, st := range settings {
		off := i * 6
		binary.BigEndian.PutUint16(payload[off:off+2], st.ID)
		binary.BigEndian.PutUint32(payload[off+2:off+6], st.Val)
	}
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameSettings, Flags: 0, StreamID: 0},
		Payload: payload,
	})
}

// EncodeSettingsAck encodes an empty HTTP/2 SETTINGS ACK frame on stream 0.
func EncodeSettingsAck() []byte {
	return EncodeFrame(Frame{
		Header: FrameHeader{Type: FrameSettings, Flags: FlagAck, StreamID: 0},
	})
}

// EncodePing encodes an 8-byte HTTP/2 PING (or PING ACK) frame on stream 0.
func EncodePing(ack bool, data [8]byte) []byte {
	var flags uint8
	if ack {
		flags = FlagAck
	}
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FramePing, Flags: flags, StreamID: 0},
		Payload: data[:],
	})
}

// EncodeWindowUpdate encodes a 4-byte HTTP/2 WINDOW_UPDATE frame.
func EncodeWindowUpdate(streamID, increment uint32) []byte {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], increment&0x7FFFFFFF)
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameWindowUpdate, Flags: 0, StreamID: streamID & 0x7FFFFFFF},
		Payload: payload[:],
	})
}

// EncodeGoAway encodes an HTTP/2 GOAWAY frame on stream 0 with optional bounded debug data.
func EncodeGoAway(lastStreamID, errCode uint32, debugData []byte) []byte {
	if len(debugData) > 256 {
		debugData = debugData[:256]
	}
	payload := make([]byte, 8+len(debugData))
	binary.BigEndian.PutUint32(payload[0:4], lastStreamID&0x7FFFFFFF)
	binary.BigEndian.PutUint32(payload[4:8], errCode)
	copy(payload[8:], debugData)
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameGoAway, Flags: 0, StreamID: 0},
		Payload: payload,
	})
}

// EncodeRSTStream encodes a 4-byte HTTP/2 RST_STREAM frame.
func EncodeRSTStream(streamID, errCode uint32) []byte {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], errCode)
	return EncodeFrame(Frame{
		Header:  FrameHeader{Type: FrameRSTStream, Flags: 0, StreamID: streamID & 0x7FFFFFFF},
		Payload: payload[:],
	})
}

// --- RFC 7541 Appendix A Static Table (61 entries, 1-indexed) ---

var hpackStaticTable = [61]HeaderField{
	{Name: ":authority", Value: ""},
	{Name: ":method", Value: "GET"},
	{Name: ":method", Value: "POST"},
	{Name: ":path", Value: "/"},
	{Name: ":path", Value: "/index.html"},
	{Name: ":scheme", Value: "http"},
	{Name: ":scheme", Value: "https"},
	{Name: ":status", Value: "200"},
	{Name: ":status", Value: "204"},
	{Name: ":status", Value: "206"},
	{Name: ":status", Value: "304"},
	{Name: ":status", Value: "400"},
	{Name: ":status", Value: "404"},
	{Name: ":status", Value: "500"},
	{Name: "accept-charset", Value: ""},
	{Name: "accept-encoding", Value: "gzip, deflate"},
	{Name: "accept-language", Value: ""},
	{Name: "accept-ranges", Value: ""},
	{Name: "accept", Value: ""},
	{Name: "access-control-allow-origin", Value: ""},
	{Name: "age", Value: ""},
	{Name: "allow", Value: ""},
	{Name: "authorization", Value: ""},
	{Name: "cache-control", Value: ""},
	{Name: "content-disposition", Value: ""},
	{Name: "content-encoding", Value: ""},
	{Name: "content-language", Value: ""},
	{Name: "content-length", Value: ""},
	{Name: "content-location", Value: ""},
	{Name: "content-range", Value: ""},
	{Name: "content-type", Value: ""},
	{Name: "cookie", Value: ""},
	{Name: "date", Value: ""},
	{Name: "etag", Value: ""},
	{Name: "expect", Value: ""},
	{Name: "expires", Value: ""},
	{Name: "from", Value: ""},
	{Name: "host", Value: ""},
	{Name: "if-match", Value: ""},
	{Name: "if-modified-since", Value: ""},
	{Name: "if-none-match", Value: ""},
	{Name: "if-range", Value: ""},
	{Name: "if-unmodified-since", Value: ""},
	{Name: "last-modified", Value: ""},
	{Name: "link", Value: ""},
	{Name: "location", Value: ""},
	{Name: "max-forwards", Value: ""},
	{Name: "proxy-authenticate", Value: ""},
	{Name: "proxy-authorization", Value: ""},
	{Name: "range", Value: ""},
	{Name: "referer", Value: ""},
	{Name: "refresh", Value: ""},
	{Name: "retry-after", Value: ""},
	{Name: "server", Value: ""},
	{Name: "set-cookie", Value: ""},
	{Name: "strict-transport-security", Value: ""},
	{Name: "transfer-encoding", Value: ""},
	{Name: "user-agent", Value: ""},
	{Name: "vary", Value: ""},
	{Name: "via", Value: ""},
	{Name: "www-authenticate", Value: ""},
}

// --- RFC 7541 Appendix B Static Huffman Code Table (256 symbols) ---

var huffmanCodes = [256]uint32{
	0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
	0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
	0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
	0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
	0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
	0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
	0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
	0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
	0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
	0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
	0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
	0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
	0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
	0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
	0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
	0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
	0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
	0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
	0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
	0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
	0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
	0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
	0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
	0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
	0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
	0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
	0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
	0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
	0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
	0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
	0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
	0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
}

var huffmanCodeLen = [256]uint8{
	13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
	28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
	6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
	5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
	13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
	15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
	6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
	20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
	24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
	22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
	21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
	26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
	19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
	20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
	26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
}

type huffmanNode struct {
	children [2]uint16
	sym      uint8
	isLeaf   bool
}

// Flat binary trie compiled once in init() from the 256 RFC 7541 Appendix B
// byte symbols (256 internal nodes + 256 leaf nodes = 512 nodes; EOS 0x3fffffff
// is intentionally absent so traversing its 30th 1-bit hits child 0 and fails).
var huffmanTree [512]huffmanNode

func init() {
	nextFree := uint16(1)
	for sym := 0; sym < 256; sym++ {
		code := huffmanCodes[sym]
		bitLen := huffmanCodeLen[sym]
		cur := uint16(0)
		for i := int(bitLen) - 1; i >= 0; i-- {
			bit := (code >> uint(i)) & 1
			child := huffmanTree[cur].children[bit]
			if child == 0 {
				child = nextFree
				nextFree++
				huffmanTree[cur].children[bit] = child
			}
			cur = child
		}
		huffmanTree[cur].sym = uint8(sym)
		huffmanTree[cur].isLeaf = true
	}
}

// EncodeHuffman encodes src using the static RFC 7541 Appendix B Huffman code,
// padding the trailing incomplete octet with 1-bits (MSB of EOS).
func EncodeHuffman(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	out := make([]byte, 0, len(src))
	var acc uint64
	var nbits uint
	for _, b := range src {
		blen := uint(huffmanCodeLen[b])
		acc = (acc << blen) | uint64(huffmanCodes[b])
		nbits += blen
		for nbits >= 8 {
			nbits -= 8
			out = append(out, byte(acc>>nbits))
		}
	}
	if nbits > 0 {
		pad := 8 - nbits
		out = append(out, byte((acc<<pad)|((uint64(1)<<pad)-1)))
	}
	return out
}

// DecodeHuffman decodes an RFC 7541 Appendix B Huffman-encoded byte slice,
// enforcing the single-string hard ceiling (MaxHeaderStringBytes = 4 KiB) and
// strictly rejecting in-stream EOS (0x3fffffff), non-all-1 padding, and >7-bit padding.
func DecodeHuffman(src []byte) ([]byte, error) {
	return decodeHuffmanBounded(src, MaxHeaderStringBytes)
}

func decodeHuffmanBounded(src []byte, maxOut int) ([]byte, error) {
	if maxOut < 0 {
		maxOut = 0
	}
	if len(src) == 0 {
		return []byte{}, nil
	}
	capHint := len(src) + len(src)/2
	if capHint > maxOut {
		capHint = maxOut
	}
	out := make([]byte, 0, capHint)

	var cur uint16
	pendingBits := 0
	allOnes := true

	for _, b := range src {
		for shift := 7; shift >= 0; shift-- {
			bit := (b >> uint(shift)) & 1
			if bit == 0 {
				allOnes = false
			}
			pendingBits++
			next := huffmanTree[cur].children[bit]
			if next == 0 {
				// Reached the 30-bit EOS (0x3fffffff) path inside the stream.
				return nil, ErrHuffmanInvalid
			}
			cur = next
			if huffmanTree[cur].isLeaf {
				if len(out) >= maxOut {
					return nil, ErrHeaderBlockTooLarge
				}
				out = append(out, huffmanTree[cur].sym)
				cur = 0
				pendingBits = 0
				allOnes = true
			}
		}
	}

	if pendingBits > 0 {
		if pendingBits > 7 || !allOnes {
			return nil, ErrHuffmanInvalid
		}
	}
	return out, nil
}

// --- HPACK Encoding (H=0, Static Table + Literal Without Indexing) ---

func appendHPACKInt(dst []byte, prefixMask byte, prefixBits uint8, val uint64) []byte {
	maxPrefix := uint64((1 << prefixBits) - 1)
	if val < maxPrefix {
		return append(dst, prefixMask|byte(val))
	}
	dst = append(dst, prefixMask|byte(maxPrefix))
	val -= maxPrefix
	for val >= 128 {
		dst = append(dst, byte(val&0x7f)|0x80)
		val >>= 7
	}
	return append(dst, byte(val))
}

func appendHPACKRawString(dst []byte, s string) []byte {
	dst = appendHPACKInt(dst, 0x00, 7, uint64(len(s))) // H=0
	return append(dst, s...)
}

func lookupStaticTable(name, value string) (exactIdx, nameIdx int) {
	for i := range hpackStaticTable {
		e := hpackStaticTable[i]
		if e.Name != name {
			continue
		}
		if nameIdx == 0 {
			nameIdx = i + 1
		}
		if e.Value == value {
			return i + 1, nameIdx
		}
	}
	return 0, nameIdx
}

// EncodeHeadersLiteral encodes headers into an HPACK header block using static
// table entries and literal-without-indexing fields with H=0 (never mutating
// any dynamic table and never using Huffman on server responses).
func EncodeHeadersLiteral(headers []HeaderField) []byte {
	if len(headers) == 0 {
		return nil
	}
	dst := make([]byte, 0, len(headers)*24)
	for _, hf := range headers {
		exactIdx, nameIdx := lookupStaticTable(hf.Name, hf.Value)
		if exactIdx > 0 {
			dst = appendHPACKInt(dst, 0x80, 7, uint64(exactIdx))
			continue
		}
		if nameIdx > 0 {
			dst = appendHPACKInt(dst, 0x00, 4, uint64(nameIdx))
			dst = appendHPACKRawString(dst, hf.Value)
			continue
		}
		dst = append(dst, 0x00) // literal without indexing, new name
		dst = appendHPACKRawString(dst, hf.Name)
		dst = appendHPACKRawString(dst, hf.Value)
	}
	return dst
}

// --- Bounded HPACK Decoder (RFC 7541) ---

type hpackDecoder struct {
	maxSize int
	size    int
	// entries[0] is the oldest entry; entries[len-1] is the newest (HPACK index 62).
	entries []HeaderField
}

func newHPACKDecoder() *hpackDecoder {
	return &hpackDecoder{
		maxSize: MaxDynamicTableBytes,
	}
}

func (d *hpackDecoder) evictOldest(count int) {
	if count <= 0 {
		return
	}
	if count >= len(d.entries) {
		clear(d.entries)
		d.entries = d.entries[:0]
		d.size = 0
		return
	}
	for i := 0; i < count; i++ {
		d.size -= len(d.entries[i].Name) + len(d.entries[i].Value) + 32
	}
	rem := copy(d.entries, d.entries[count:])
	clear(d.entries[rem:])
	d.entries = d.entries[:rem]
}

func (d *hpackDecoder) evictTo(target int) {
	evict := 0
	sz := d.size
	for evict < len(d.entries) && sz > target {
		sz -= len(d.entries[evict].Name) + len(d.entries[evict].Value) + 32
		evict++
	}
	d.evictOldest(evict)
}

func (d *hpackDecoder) setMaxSize(newMax uint64) error {
	if newMax > MaxDynamicTableBytes {
		return fmt.Errorf("%w: dynamic table size update %d > %d", ErrCompression, newMax, MaxDynamicTableBytes)
	}
	d.maxSize = int(newMax)
	d.evictTo(d.maxSize)
	return nil
}

func (d *hpackDecoder) add(hf HeaderField) {
	entrySize := len(hf.Name) + len(hf.Value) + 32
	if entrySize > d.maxSize {
		// RFC 7541 §4.4: adding an entry larger than maxSize empties the dynamic table.
		d.evictOldest(len(d.entries))
		return
	}
	evict := 0
	sz := d.size
	n := len(d.entries)
	for evict < n && (sz+entrySize > d.maxSize || n-evict >= MaxDynamicTableEntries) {
		sz -= len(d.entries[evict].Name) + len(d.entries[evict].Value) + 32
		evict++
	}
	d.evictOldest(evict)
	d.entries = append(d.entries, hf)
	d.size += entrySize
}

func (d *hpackDecoder) lookup(idx uint64) (HeaderField, error) {
	if idx == 0 {
		return HeaderField{}, fmt.Errorf("%w: index 0", ErrCompression)
	}
	if idx <= uint64(len(hpackStaticTable)) {
		return hpackStaticTable[idx-1], nil
	}
	dynIdx := idx - uint64(len(hpackStaticTable)) // 1-based newest-first
	if dynIdx > uint64(len(d.entries)) {
		return HeaderField{}, fmt.Errorf("%w: index %d out of range", ErrCompression, idx)
	}
	return d.entries[len(d.entries)-int(dynIdx)], nil
}

func decodeHPACKInt(src []byte, prefixBits uint8) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, fmt.Errorf("%w: truncated integer", ErrCompression)
	}
	maxPrefix := uint64((1 << prefixBits) - 1)
	v := uint64(src[0]) & maxPrefix
	if v < maxPrefix {
		return v, 1, nil
	}
	var m uint
	pos := 1
	for {
		if pos >= len(src) {
			return 0, pos, fmt.Errorf("%w: truncated integer continuation", ErrCompression)
		}
		b := src[pos]
		pos++
		if m > 28 || (m == 28 && (b&0x7f) > 0x0f) {
			return 0, pos, fmt.Errorf("%w: integer overflow", ErrCompression)
		}
		v += uint64(b&0x7f) << m
		m += 7
		if b&0x80 == 0 {
			return v, pos, nil
		}
	}
}

func decodeHPACKString(src []byte, maxOut int) (string, int, error) {
	if len(src) == 0 {
		return "", 0, fmt.Errorf("%w: truncated string", ErrCompression)
	}
	if maxOut > MaxHeaderStringBytes {
		maxOut = MaxHeaderStringBytes
	}
	if maxOut < 0 {
		return "", 0, ErrHeaderBlockTooLarge
	}

	huffman := (src[0] & 0x80) != 0
	slen, n, err := decodeHPACKInt(src, 7)
	if err != nil {
		return "", n, err
	}
	if slen > uint64(len(src)-n) {
		return "", n, fmt.Errorf("%w: string length %d exceeds block", ErrCompression, slen)
	}
	raw := src[n : n+int(slen)]
	consumed := n + int(slen)

	if !huffman {
		if len(raw) > maxOut {
			return "", consumed, ErrHeaderBlockTooLarge
		}
		return string(raw), consumed, nil
	}

	decoded, err := decodeHuffmanBounded(raw, maxOut)
	if err != nil {
		return "", consumed, err
	}
	return string(decoded), consumed, nil
}

func (d *hpackDecoder) decode(block []byte) ([]HeaderField, error) {
	if len(block) > MaxHeaderBlockBytes {
		return nil, ErrHeaderBlockTooLarge
	}
	out := make([]HeaderField, 0, 8)
	totalDecoded := 0
	seenHeader := false
	pos := 0

	for pos < len(block) {
		b := block[pos]
		switch {
		case b&0x80 != 0:
			// Indexed Header Field (RFC 7541 §6.1)
			seenHeader = true
			if len(out) >= MaxHeaderFields {
				return nil, ErrHeaderBlockTooLarge
			}
			idx, n, err := decodeHPACKInt(block[pos:], 7)
			if err != nil {
				return nil, err
			}
			pos += n
			hf, err := d.lookup(idx)
			if err != nil {
				return nil, err
			}
			if len(hf.Name) > MaxHeaderStringBytes || len(hf.Value) > MaxHeaderStringBytes {
				return nil, ErrHeaderBlockTooLarge
			}
			totalDecoded += len(hf.Name) + len(hf.Value)
			if totalDecoded > MaxHeaderBlockBytes {
				return nil, ErrHeaderBlockTooLarge
			}
			out = append(out, hf)

		case b&0xC0 == 0x40:
			// Literal Header Field with Incremental Indexing (RFC 7541 §6.2.1)
			seenHeader = true
			if len(out) >= MaxHeaderFields {
				return nil, ErrHeaderBlockTooLarge
			}
			idx, n, err := decodeHPACKInt(block[pos:], 6)
			if err != nil {
				return nil, err
			}
			pos += n
			hf, consumed, err := d.decodeLiteralPair(idx, block[pos:], MaxHeaderBlockBytes-totalDecoded)
			if err != nil {
				return nil, err
			}
			pos += consumed
			totalDecoded += len(hf.Name) + len(hf.Value)
			if totalDecoded > MaxHeaderBlockBytes {
				return nil, ErrHeaderBlockTooLarge
			}
			d.add(hf)
			out = append(out, hf)

		case b&0xE0 == 0x20:
			// Dynamic Table Size Update (RFC 7541 §6.3)
			if seenHeader {
				return nil, fmt.Errorf("%w: dynamic table size update after header field", ErrCompression)
			}
			newMax, n, err := decodeHPACKInt(block[pos:], 5)
			if err != nil {
				return nil, err
			}
			pos += n
			if err := d.setMaxSize(newMax); err != nil {
				return nil, err
			}

		default:
			// Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx)
			seenHeader = true
			if len(out) >= MaxHeaderFields {
				return nil, ErrHeaderBlockTooLarge
			}
			idx, n, err := decodeHPACKInt(block[pos:], 4)
			if err != nil {
				return nil, err
			}
			pos += n
			hf, consumed, err := d.decodeLiteralPair(idx, block[pos:], MaxHeaderBlockBytes-totalDecoded)
			if err != nil {
				return nil, err
			}
			pos += consumed
			totalDecoded += len(hf.Name) + len(hf.Value)
			if totalDecoded > MaxHeaderBlockBytes {
				return nil, ErrHeaderBlockTooLarge
			}
			out = append(out, hf)
		}
	}

	return out, nil
}

func (d *hpackDecoder) decodeLiteralPair(nameIdx uint64, rest []byte, budget int) (HeaderField, int, error) {
	if budget < 0 {
		return HeaderField{}, 0, ErrHeaderBlockTooLarge
	}
	pos := 0
	var name string
	if nameIdx > 0 {
		entry, err := d.lookup(nameIdx)
		if err != nil {
			return HeaderField{}, 0, err
		}
		name = entry.Name
		if len(name) > MaxHeaderStringBytes || len(name) > budget {
			return HeaderField{}, 0, ErrHeaderBlockTooLarge
		}
	} else {
		var n int
		var err error
		name, n, err = decodeHPACKString(rest[pos:], min(MaxHeaderStringBytes, budget))
		if err != nil {
			return HeaderField{}, pos, err
		}
		pos += n
	}

	valBudget := min(MaxHeaderStringBytes, budget-len(name))
	val, n, err := decodeHPACKString(rest[pos:], valBudget)
	if err != nil {
		return HeaderField{}, pos, err
	}
	pos += n
	return HeaderField{Name: name, Value: val}, pos, nil
}

// DecodeHeaderBlock decodes a standalone HPACK header block using a fresh
// strictly bounded dynamic table (<=4096 B, <=64 entries) and hard output caps
// (4 KiB per string, 16 KiB total).
func DecodeHeaderBlock(block []byte) ([]HeaderField, error) {
	return newHPACKDecoder().decode(block)
}

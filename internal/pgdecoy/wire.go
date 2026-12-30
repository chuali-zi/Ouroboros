// Package pgdecoy implements a zero-dependency pure-Go PostgreSQL v3.0
// wire-protocol decoy server with bounded frame parsing, lexical SQL routing,
// HoneyToken attribution, and deterministic world-branded synthetic tables.
package pgdecoy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	MaxStartupBytes   = 8 << 10
	MaxMessageBytes   = 32 << 10
	MaxStartupParams  = 32
	ProtocolVersion30 = uint32(196608)
	SSLRequestCode    = uint32(80877103)
	CancelRequestCode = uint32(80877102)

	// pgTextOID is PostgreSQL's built-in OID for the text data type.
	pgTextOID uint32 = 25
)

var (
	// ErrInvalidFrame indicates a malformed or truncated PostgreSQL wire frame.
	ErrInvalidFrame = errors.New("pgdecoy: invalid wire frame")

	// ErrFrameTooLarge indicates a PostgreSQL wire frame exceeding configured bounds.
	ErrFrameTooLarge = errors.New("pgdecoy: wire frame exceeds max size")

	// ErrUnsupportedProtocol indicates an unrecognized startup protocol version or request code.
	ErrUnsupportedProtocol = errors.New("pgdecoy: unsupported startup protocol")
)

// StartupPacket represents a parsed PostgreSQL v3.0 initial connection packet:
// SSLRequest, CancelRequest, or StartupMessage.
type StartupPacket struct {
	Code            uint32
	Params          map[string]string
	CancelPID       uint32
	CancelSecretKey uint32
}

// ReadStartupPacket reads a single length-prefixed PostgreSQL startup packet
// (SSLRequest, CancelRequest, or StartupMessage v3.0) from r without exceeding
// maxBytes total wire bytes. Frame length bounds are strictly verified before
// any payload allocation.
func ReadStartupPacket(r io.Reader, maxBytes int) (pkt StartupPacket, bytesRead int, err error) {
	if r == nil {
		return StartupPacket{}, 0, fmt.Errorf("%w: nil reader", ErrInvalidFrame)
	}
	if maxBytes <= 0 {
		maxBytes = MaxStartupBytes
	}

	var hdr [4]byte
	n, err := io.ReadFull(r, hdr[:])
	bytesRead = n
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return StartupPacket{}, 0, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return StartupPacket{}, bytesRead, fmt.Errorf("%w: truncated startup header: %w", ErrInvalidFrame, err)
		}
		return StartupPacket{}, bytesRead, err
	}

	totalLen := binary.BigEndian.Uint32(hdr[:])
	if totalLen < 8 {
		return StartupPacket{}, bytesRead, fmt.Errorf("%w: startup length %d < 8", ErrInvalidFrame, totalLen)
	}
	if uint64(totalLen) > uint64(maxBytes) {
		return StartupPacket{}, bytesRead, fmt.Errorf("%w: startup length %d > %d", ErrFrameTooLarge, totalLen, maxBytes)
	}

	body := make([]byte, int(totalLen)-4)
	n, err = io.ReadFull(r, body)
	bytesRead += n
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return StartupPacket{}, bytesRead, fmt.Errorf("%w: truncated startup body: %w", ErrInvalidFrame, err)
		}
		return StartupPacket{}, bytesRead, err
	}

	code := binary.BigEndian.Uint32(body[0:4])
	switch code {
	case SSLRequestCode:
		if totalLen != 8 {
			return StartupPacket{}, bytesRead, fmt.Errorf("%w: SSLRequest length %d != 8", ErrInvalidFrame, totalLen)
		}
		return StartupPacket{Code: SSLRequestCode}, bytesRead, nil

	case CancelRequestCode:
		if totalLen != 16 {
			return StartupPacket{}, bytesRead, fmt.Errorf("%w: CancelRequest length %d != 16", ErrInvalidFrame, totalLen)
		}
		return StartupPacket{
			Code:            CancelRequestCode,
			CancelPID:       binary.BigEndian.Uint32(body[4:8]),
			CancelSecretKey: binary.BigEndian.Uint32(body[8:12]),
		}, bytesRead, nil

	case ProtocolVersion30:
		params, perr := parseStartupParams(body[4:])
		if perr != nil {
			return StartupPacket{}, bytesRead, perr
		}
		return StartupPacket{
			Code:   ProtocolVersion30,
			Params: params,
		}, bytesRead, nil

	default:
		return StartupPacket{Code: code}, bytesRead, fmt.Errorf("%w: protocol code %d", ErrUnsupportedProtocol, code)
	}
}

func parseStartupParams(raw []byte) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: startup message missing parameter terminator", ErrInvalidFrame)
	}
	var params map[string]string
	pos := 0
	for {
		if pos >= len(raw) {
			return nil, fmt.Errorf("%w: startup parameters missing final terminator", ErrInvalidFrame)
		}
		if raw[pos] == 0 {
			pos++
			if pos != len(raw) {
				return nil, fmt.Errorf("%w: trailing bytes after startup parameter terminator", ErrInvalidFrame)
			}
			return params, nil
		}
		keyEnd := bytes.IndexByte(raw[pos:], 0)
		if keyEnd <= 0 {
			return nil, fmt.Errorf("%w: unterminated startup parameter key", ErrInvalidFrame)
		}
		key := string(raw[pos : pos+keyEnd])
		pos += keyEnd + 1
		if pos >= len(raw) {
			return nil, fmt.Errorf("%w: startup parameter %q missing value", ErrInvalidFrame, key)
		}
		valEnd := bytes.IndexByte(raw[pos:], 0)
		if valEnd < 0 {
			return nil, fmt.Errorf("%w: unterminated startup parameter value for %q", ErrInvalidFrame, key)
		}
		val := string(raw[pos : pos+valEnd])
		pos += valEnd + 1

		if params == nil {
			params = make(map[string]string, 8)
		}
		if _, exists := params[key]; exists || len(params) < MaxStartupParams {
			params[key] = val
		}
	}
}

// ReadFrontendMessage reads a single PostgreSQL v3.0 frontend message
// (1-byte message type + 4-byte length inclusive of length field + payload)
// without exceeding maxBytes total wire bytes (1 + msgLen).
// Frame length bounds are strictly verified before allocating payload.
func ReadFrontendMessage(r io.Reader, maxBytes int) (msgType byte, payload []byte, bytesRead int, err error) {
	if r == nil {
		return 0, nil, 0, fmt.Errorf("%w: nil reader", ErrInvalidFrame)
	}
	if maxBytes <= 0 {
		maxBytes = MaxMessageBytes
	}

	var hdr [5]byte
	n, err := io.ReadFull(r, hdr[:])
	bytesRead = n
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return 0, nil, 0, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, bytesRead, fmt.Errorf("%w: truncated message header: %w", ErrInvalidFrame, err)
		}
		return 0, nil, bytesRead, err
	}

	msgType = hdr[0]
	msgLen := binary.BigEndian.Uint32(hdr[1:5])
	if msgLen < 4 {
		return msgType, nil, bytesRead, fmt.Errorf("%w: message length %d < 4", ErrInvalidFrame, msgLen)
	}
	if uint64(msgLen)+1 > uint64(maxBytes) {
		return msgType, nil, bytesRead, fmt.Errorf("%w: message wire size %d > %d", ErrFrameTooLarge, uint64(msgLen)+1, maxBytes)
	}

	payloadLen := int(msgLen) - 4
	if payloadLen == 0 {
		return msgType, nil, bytesRead, nil
	}

	payload = make([]byte, payloadLen)
	n, err = io.ReadFull(r, payload)
	bytesRead += n
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return msgType, nil, bytesRead, fmt.Errorf("%w: truncated message body: %w", ErrInvalidFrame, err)
		}
		return msgType, nil, bytesRead, err
	}

	return msgType, payload, bytesRead, nil
}

// EncodeAuthCleartextPassword encodes an AuthenticationCleartextPassword ('R', 3) frame.
func EncodeAuthCleartextPassword() []byte {
	return []byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}
}

// EncodeAuthOK encodes an AuthenticationOk ('R', 0) frame.
func EncodeAuthOK() []byte {
	return []byte{'R', 0, 0, 0, 8, 0, 0, 0, 0}
}

// EncodeParameterStatus encodes a ParameterStatus ('S') frame.
func EncodeParameterStatus(name, value string) []byte {
	cleanName := stripNUL(name)
	cleanVal := stripNUL(value)
	msgLen := uint32(4 + len(cleanName) + 1 + len(cleanVal) + 1)
	buf := make([]byte, 0, 1+int(msgLen))
	buf = append(buf, 'S', 0, 0, 0, 0)
	binary.BigEndian.PutUint32(buf[1:5], msgLen)
	buf = append(buf, cleanName...)
	buf = append(buf, 0)
	buf = append(buf, cleanVal...)
	buf = append(buf, 0)
	return buf
}

// EncodeBackendKeyData encodes a BackendKeyData ('K') frame.
func EncodeBackendKeyData(pid, secretKey uint32) []byte {
	var buf [13]byte
	buf[0] = 'K'
	binary.BigEndian.PutUint32(buf[1:5], 12)
	binary.BigEndian.PutUint32(buf[5:9], pid)
	binary.BigEndian.PutUint32(buf[9:13], secretKey)
	return buf[:]
}

// EncodeReadyForQuery encodes a ReadyForQuery ('Z') frame with transaction
// status indicator ('I' idle, 'T' in transaction, 'E' failed transaction).
func EncodeReadyForQuery(txStatus byte) []byte {
	if txStatus != 'I' && txStatus != 'T' && txStatus != 'E' {
		txStatus = 'I'
	}
	return []byte{'Z', 0, 0, 0, 5, txStatus}
}

// EncodeRowDescription encodes a RowDescription ('T') frame declaring all
// columns in text wire format (TEXTOID = 25).
func EncodeRowDescription(columns []string) []byte {
	if len(columns) > math.MaxInt16 {
		columns = columns[:math.MaxInt16]
	}
	totalBody := 4 + 2
	for _, col := range columns {
		totalBody += len(stripNUL(col)) + 1 + 18
	}
	buf := make([]byte, 0, 1+totalBody)
	buf = append(buf, 'T', 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(buf[1:5], uint32(totalBody))
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(columns)))

	var meta [18]byte
	// tableOID (0:4) = 0, attnum (4:6) = 0
	binary.BigEndian.PutUint32(meta[6:10], pgTextOID)
	binary.BigEndian.PutUint16(meta[10:12], 0xffff)     // typlen = -1
	binary.BigEndian.PutUint32(meta[12:16], 0xffffffff) // typmod = -1
	// formatCode (16:18) = 0 (text)

	for _, col := range columns {
		buf = append(buf, stripNUL(col)...)
		buf = append(buf, 0)
		buf = append(buf, meta[:]...)
	}
	return buf
}

// EncodeDataRow encodes a DataRow ('D') frame containing text-encoded column values.
func EncodeDataRow(values []string) []byte {
	if len(values) > math.MaxInt16 {
		values = values[:math.MaxInt16]
	}
	totalBody := 4 + 2
	for _, v := range values {
		totalBody += 4 + len(v)
	}
	buf := make([]byte, 0, 1+totalBody)
	buf = append(buf, 'D', 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(buf[1:5], uint32(totalBody))
	binary.BigEndian.PutUint16(buf[5:7], uint16(len(values)))

	var lenBuf [4]byte
	for _, v := range values {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(v)))
		buf = append(buf, lenBuf[:]...)
		buf = append(buf, v...)
	}
	return buf
}

// EncodeCommandComplete encodes a CommandComplete ('C') frame.
func EncodeCommandComplete(tag string) []byte {
	cleanTag := stripNUL(tag)
	msgLen := uint32(4 + len(cleanTag) + 1)
	buf := make([]byte, 0, 1+int(msgLen))
	buf = append(buf, 'C', 0, 0, 0, 0)
	binary.BigEndian.PutUint32(buf[1:5], msgLen)
	buf = append(buf, cleanTag...)
	buf = append(buf, 0)
	return buf
}

// EncodeEmptyQueryResponse encodes an EmptyQueryResponse ('I') frame.
func EncodeEmptyQueryResponse() []byte {
	return []byte{'I', 0, 0, 0, 4}
}

// EncodeErrorResponse encodes an ErrorResponse ('E') frame with severity ('S'/'V'),
// SQLSTATE code ('C'), and human-readable message ('M').
func EncodeErrorResponse(severity, code, message string) []byte {
	sev := stripNUL(severity)
	if sev == "" {
		sev = "ERROR"
	}
	sqlState := stripNUL(code)
	if sqlState == "" {
		sqlState = "XX000"
	}
	msg := stripNUL(message)

	// 4 (len) + ('S'+sev+0) + ('V'+sev+0) + ('C'+code+0) + ('M'+msg+0) + 0
	bodyLen := 4 + (1 + len(sev) + 1) + (1 + len(sev) + 1) + (1 + len(sqlState) + 1) + (1 + len(msg) + 1) + 1
	buf := make([]byte, 0, 1+bodyLen)
	buf = append(buf, 'E', 0, 0, 0, 0)
	binary.BigEndian.PutUint32(buf[1:5], uint32(bodyLen))

	buf = append(buf, 'S')
	buf = append(buf, sev...)
	buf = append(buf, 0)

	buf = append(buf, 'V')
	buf = append(buf, sev...)
	buf = append(buf, 0)

	buf = append(buf, 'C')
	buf = append(buf, sqlState...)
	buf = append(buf, 0)

	buf = append(buf, 'M')
	buf = append(buf, msg...)
	buf = append(buf, 0)

	buf = append(buf, 0)
	return buf
}

func stripNUL(s string) string {
	if strings.IndexByte(s, 0) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != 0 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func decodeCString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

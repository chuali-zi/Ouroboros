// Package mysqldecoy implements a zero-dependency pure-Go MySQL Protocol v10
// wire-protocol decoy server with bounded packet framing, lexical SQL routing,
// HoneyToken attribution, and deterministic world-branded synthetic tables.
package mysqldecoy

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
	// MaxPacketBytes bounds the maximum allowed single MySQL packet payload size (32 KiB).
	MaxPacketBytes = 32 << 10

	// MaxConnectAttrs bounds the maximum number of connection attributes retained from HandshakeResponse41.
	MaxConnectAttrs = 32

	// ProtocolVersion10 is the MySQL client/server protocol version 10 identifier.
	ProtocolVersion10 uint8 = 0x0a

	// CharsetUTF8MB4 is the MySQL utf8mb4_general_ci character set ID universally supported by clients.
	CharsetUTF8MB4 uint8 = 45

	// DefaultAuthPlugin is advertised in Initial Handshake v10 to capture cleartext credentials/tokens.
	DefaultAuthPlugin = "mysql_clear_password"

	// MySQL Client/Server capability flags (include/mysql_com.h).
	CapLongPassword               uint32 = 1 << 0
	CapFoundRows                  uint32 = 1 << 1
	CapLongFlag                   uint32 = 1 << 2
	CapConnectWithDB              uint32 = 1 << 3
	CapProtocol41                 uint32 = 1 << 9
	CapSSL                        uint32 = 1 << 11
	CapTransactions               uint32 = 1 << 13
	CapSecureConnection           uint32 = 1 << 15
	CapPluginAuth                 uint32 = 1 << 19
	CapConnectAttrs               uint32 = 1 << 20
	CapPluginAuthLenencClientData uint32 = 1 << 21
	CapDeprecateEOF               uint32 = 1 << 24

	// DefaultServerCapabilities deliberately omits CLIENT_SSL and CLIENT_DEPRECATE_EOF
	// so handshakes stay cleartext and text result sets always emit standard EOF (0xfe) frames.
	DefaultServerCapabilities uint32 = CapLongPassword |
		CapFoundRows |
		CapLongFlag |
		CapConnectWithDB |
		CapProtocol41 |
		CapTransactions |
		CapSecureConnection |
		CapPluginAuth |
		CapConnectAttrs |
		CapPluginAuthLenencClientData

	// MySQL server status flags.
	StatusInTrans    uint16 = 0x0001
	StatusAutocommit uint16 = 0x0002

	// MySQL command phase opcodes.
	ComQuit            byte = 0x01
	ComInitDB          byte = 0x02
	ComQuery           byte = 0x03
	ComPing            byte = 0x0e
	ComResetConnection byte = 0x1f

	// FieldTypeVarString is MYSQL_TYPE_VAR_STRING (0xfd) used for text-protocol column definitions.
	FieldTypeVarString byte = 0xfd

	// mysqlMultiPacketSentinel is the 24-bit max payload length (16 MiB - 1) reserved for split packets.
	mysqlMultiPacketSentinel = 0xFFFFFF
)

var (
	// ErrInvalidPacket indicates a malformed, truncated, or structurally invalid MySQL wire packet.
	ErrInvalidPacket = errors.New("mysqldecoy: invalid wire packet")

	// ErrPacketTooLarge indicates a MySQL wire packet exceeding maxBytes or using the 0xFFFFFF split sentinel.
	ErrPacketTooLarge = errors.New("mysqldecoy: wire packet exceeds max size")

	// ErrUnsupportedProtocol indicates a non-Protocol41 handshake or unsolicited SSL upgrade request.
	ErrUnsupportedProtocol = errors.New("mysqldecoy: unsupported mysql protocol")
)

// HandshakeResponse41 represents a parsed MySQL Protocol 4.1 client handshake response.
type HandshakeResponse41 struct {
	ClientFlags   uint32
	MaxPacketSize uint32
	Charset       uint8
	User          string
	Database      string
	AuthPlugin    string
	AuthResponse  []byte
	ConnectAttrs  map[string]string
}

// ReadPacket reads a single MySQL wire packet (3-byte LE payload length + 1-byte seq + payload)
// from r. The 24-bit length is strictly checked against maxBytes and the 0xFFFFFF multi-packet
// sentinel before any payload buffer is allocated.
func ReadPacket(r io.Reader, maxBytes int) (seq uint8, payload []byte, bytesRead int, err error) {
	if r == nil {
		return 0, nil, 0, fmt.Errorf("%w: nil reader", ErrInvalidPacket)
	}
	if maxBytes <= 0 {
		maxBytes = MaxPacketBytes
	}

	var hdr [4]byte
	n, err := io.ReadFull(r, hdr[:])
	bytesRead = n
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return 0, nil, 0, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, bytesRead, fmt.Errorf("%w: truncated packet header: %w", ErrInvalidPacket, err)
		}
		return 0, nil, bytesRead, err
	}

	payloadLen := int(uint32(hdr[0]) | uint32(hdr[1])<<8 | uint32(hdr[2])<<16)
	seq = hdr[3]

	if payloadLen == mysqlMultiPacketSentinel {
		return seq, nil, bytesRead, fmt.Errorf("%w: multi-packet sentinel 0xFFFFFF rejected", ErrPacketTooLarge)
	}
	if payloadLen > maxBytes {
		return seq, nil, bytesRead, fmt.Errorf("%w: payload length %d > %d", ErrPacketTooLarge, payloadLen, maxBytes)
	}
	if payloadLen == 0 {
		return seq, nil, bytesRead, nil
	}

	payload = make([]byte, payloadLen)
	n, err = io.ReadFull(r, payload)
	bytesRead += n
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return seq, nil, bytesRead, fmt.Errorf("%w: truncated packet body: %w", ErrInvalidPacket, err)
		}
		return seq, nil, bytesRead, err
	}

	return seq, payload, bytesRead, nil
}

// EncodePacket frames payload with a 4-byte MySQL packet header (24-bit LE length + seq).
func EncodePacket(seq uint8, payload []byte) []byte {
	if len(payload) >= mysqlMultiPacketSentinel {
		payload = payload[:mysqlMultiPacketSentinel-1]
	}
	n := len(payload)
	out := make([]byte, 4+n)
	out[0] = byte(n)
	out[1] = byte(n >> 8)
	out[2] = byte(n >> 16)
	out[3] = seq
	copy(out[4:], payload)
	return out
}

// EncodeInitialHandshake encodes a MySQL Protocol v10 Initial Handshake packet (seq 0)
// with a 20-byte non-NUL auth plugin scramble and capability flags that strictly exclude
// CLIENT_SSL and CLIENT_DEPRECATE_EOF.
func EncodeInitialHandshake(connID uint32, serverVersion string, salt [20]byte, capabilities uint32, authPlugin string) []byte {
	ver := stripNUL(serverVersion)
	if ver == "" {
		ver = DefaultServerVersion
	}
	plugin := stripNUL(authPlugin)
	if plugin == "" {
		plugin = DefaultAuthPlugin
	}
	if capabilities == 0 {
		capabilities = DefaultServerCapabilities
	}
	// Never advertise SSL upgrade or EOF deprecation.
	capabilities &^= CapSSL | CapDeprecateEOF

	// Guarantee the 20-byte salt contains no NUL bytes so C-string parsers never truncate it.
	var safeSalt [20]byte
	for i, b := range salt {
		if b == 0 {
			safeSalt[i] = '1'
		} else {
			safeSalt[i] = b
		}
	}

	bodyLen := 1 + len(ver) + 1 + 4 + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10 + 13
	if capabilities&CapPluginAuth != 0 {
		bodyLen += len(plugin) + 1
	}

	buf := make([]byte, 0, bodyLen)
	buf = append(buf, ProtocolVersion10)
	buf = append(buf, ver...)
	buf = append(buf, 0)

	var u4 [4]byte
	binary.LittleEndian.PutUint32(u4[:], connID)
	buf = append(buf, u4[:]...)

	// auth_plugin_data_part_1 (8 bytes) + filler (0x00)
	buf = append(buf, safeSalt[:8]...)
	buf = append(buf, 0)

	var u2 [2]byte
	binary.LittleEndian.PutUint16(u2[:], uint16(capabilities&0xFFFF))
	buf = append(buf, u2[:]...)

	buf = append(buf, CharsetUTF8MB4)

	binary.LittleEndian.PutUint16(u2[:], StatusAutocommit)
	buf = append(buf, u2[:]...)

	binary.LittleEndian.PutUint16(u2[:], uint16((capabilities>>16)&0xFFFF))
	buf = append(buf, u2[:]...)

	if capabilities&CapPluginAuth != 0 {
		// Combined auth_plugin_data length including terminating NUL byte (8 + 12 + 1 = 21).
		buf = append(buf, 21)
	} else {
		buf = append(buf, 0)
	}

	// 10 reserved NUL bytes.
	var reserved [10]byte
	buf = append(buf, reserved[:]...)

	// auth_plugin_data_part_2 (12 bytes) + NUL terminator (total 13 bytes).
	buf = append(buf, safeSalt[8:20]...)
	buf = append(buf, 0)

	if capabilities&CapPluginAuth != 0 {
		buf = append(buf, plugin...)
		buf = append(buf, 0)
	}

	return EncodePacket(0, buf)
}

// ParseHandshakeResponse41 parses a MySQL Protocol 4.1 HandshakeResponse41 payload
// with strict bounds validation on auth response data and connection attributes.
func ParseHandshakeResponse41(payload []byte) (HandshakeResponse41, error) {
	if len(payload) < 32 {
		if len(payload) >= 4 {
			flags := binary.LittleEndian.Uint32(payload[0:4])
			if flags&CapProtocol41 == 0 {
				return HandshakeResponse41{}, fmt.Errorf("%w: missing CLIENT_PROTOCOL_41", ErrUnsupportedProtocol)
			}
		}
		return HandshakeResponse41{}, fmt.Errorf("%w: handshake response shorter than 32 bytes", ErrInvalidPacket)
	}

	flags := binary.LittleEndian.Uint32(payload[0:4])
	if flags&CapProtocol41 == 0 {
		return HandshakeResponse41{}, fmt.Errorf("%w: missing CLIENT_PROTOCOL_41", ErrUnsupportedProtocol)
	}
	if len(payload) == 32 && flags&CapSSL != 0 {
		return HandshakeResponse41{}, fmt.Errorf("%w: SSL upgrade requested without CLIENT_SSL capability", ErrUnsupportedProtocol)
	}

	resp := HandshakeResponse41{
		ClientFlags:   flags,
		MaxPacketSize: binary.LittleEndian.Uint32(payload[4:8]),
		Charset:       payload[8],
	}

	pos := 32

	// 1. NUL-terminated username.
	userEnd := bytes.IndexByte(payload[pos:], 0)
	if userEnd < 0 {
		return HandshakeResponse41{}, fmt.Errorf("%w: unterminated username in handshake response", ErrInvalidPacket)
	}
	resp.User = string(payload[pos : pos+userEnd])
	pos += userEnd + 1

	// 2. Auth response payload (length-encoded, 1-byte length, or NUL-terminated).
	switch {
	case flags&CapPluginAuthLenencClientData != 0:
		authLen, consumed, ok := readLenEncInt(payload[pos:])
		if !ok {
			return HandshakeResponse41{}, fmt.Errorf("%w: invalid lenenc auth response length", ErrInvalidPacket)
		}
		pos += consumed
		if authLen > uint64(len(payload)-pos) {
			return HandshakeResponse41{}, fmt.Errorf("%w: auth response length %d exceeds packet bounds", ErrInvalidPacket, authLen)
		}
		if authLen > 0 {
			resp.AuthResponse = make([]byte, int(authLen))
			copy(resp.AuthResponse, payload[pos:pos+int(authLen)])
			pos += int(authLen)
		}

	case flags&CapSecureConnection != 0:
		if pos >= len(payload) {
			return HandshakeResponse41{}, fmt.Errorf("%w: missing auth response length byte", ErrInvalidPacket)
		}
		authLen := int(payload[pos])
		pos++
		if authLen > len(payload)-pos {
			return HandshakeResponse41{}, fmt.Errorf("%w: auth response length %d exceeds packet bounds", ErrInvalidPacket, authLen)
		}
		if authLen > 0 {
			resp.AuthResponse = make([]byte, authLen)
			copy(resp.AuthResponse, payload[pos:pos+authLen])
			pos += authLen
		}

	default:
		if pos < len(payload) {
			authEnd := bytes.IndexByte(payload[pos:], 0)
			if authEnd < 0 {
				return HandshakeResponse41{}, fmt.Errorf("%w: unterminated auth response", ErrInvalidPacket)
			}
			if authEnd > 0 {
				resp.AuthResponse = make([]byte, authEnd)
				copy(resp.AuthResponse, payload[pos:pos+authEnd])
			}
			pos += authEnd + 1
		}
	}

	// 3. Optional NUL-terminated database name when CLIENT_CONNECT_WITH_DB is set.
	if flags&CapConnectWithDB != 0 && pos < len(payload) {
		dbEnd := bytes.IndexByte(payload[pos:], 0)
		if dbEnd < 0 {
			return HandshakeResponse41{}, fmt.Errorf("%w: unterminated database name", ErrInvalidPacket)
		}
		resp.Database = string(payload[pos : pos+dbEnd])
		pos += dbEnd + 1
	}

	// 4. Optional auth plugin name when CLIENT_PLUGIN_AUTH is set.
	if flags&CapPluginAuth != 0 && pos < len(payload) {
		if pluginEnd := bytes.IndexByte(payload[pos:], 0); pluginEnd >= 0 {
			resp.AuthPlugin = string(payload[pos : pos+pluginEnd])
			pos += pluginEnd + 1
		} else {
			// Some older connectors omit the trailing NUL when auth_plugin_name is final.
			resp.AuthPlugin = string(payload[pos:])
			pos = len(payload)
		}
	}

	// 5. Optional length-encoded key-value connection attributes when CLIENT_CONNECT_ATTRS is set.
	if flags&CapConnectAttrs != 0 && pos < len(payload) {
		attrsLen, consumed, ok := readLenEncInt(payload[pos:])
		if !ok {
			return HandshakeResponse41{}, fmt.Errorf("%w: invalid connect_attrs length", ErrInvalidPacket)
		}
		pos += consumed
		if attrsLen > uint64(len(payload)-pos) {
			return HandshakeResponse41{}, fmt.Errorf("%w: connect_attrs length %d exceeds packet bounds", ErrInvalidPacket, attrsLen)
		}
		attrsEnd := pos + int(attrsLen)
		for pos < attrsEnd {
			kLen, kc, kok := readLenEncInt(payload[pos:attrsEnd])
			if !kok {
				return HandshakeResponse41{}, fmt.Errorf("%w: invalid connect_attrs key length", ErrInvalidPacket)
			}
			pos += kc
			if kLen > uint64(attrsEnd-pos) {
				return HandshakeResponse41{}, fmt.Errorf("%w: connect_attrs key exceeds bounds", ErrInvalidPacket)
			}
			key := string(payload[pos : pos+int(kLen)])
			pos += int(kLen)

			vLen, vc, vok := readLenEncInt(payload[pos:attrsEnd])
			if !vok {
				return HandshakeResponse41{}, fmt.Errorf("%w: invalid connect_attrs value length", ErrInvalidPacket)
			}
			pos += vc
			if vLen > uint64(attrsEnd-pos) {
				return HandshakeResponse41{}, fmt.Errorf("%w: connect_attrs value exceeds bounds", ErrInvalidPacket)
			}
			val := string(payload[pos : pos+int(vLen)])
			pos += int(vLen)

			if resp.ConnectAttrs == nil {
				resp.ConnectAttrs = make(map[string]string, 8)
			}
			if _, exists := resp.ConnectAttrs[key]; exists || len(resp.ConnectAttrs) < MaxConnectAttrs {
				resp.ConnectAttrs[key] = val
			}
		}
	}

	return resp, nil
}

// EncodeOK encodes a MySQL Protocol 4.1 OK packet (header 0x00).
func EncodeOK(seq uint8, affectedRows, lastInsertID uint64, statusFlags, warnings uint16) []byte {
	buf := make([]byte, 0, 16)
	buf = append(buf, 0x00)
	buf = appendLenEncInt(buf, affectedRows)
	buf = appendLenEncInt(buf, lastInsertID)
	var tail [4]byte
	binary.LittleEndian.PutUint16(tail[0:2], statusFlags)
	binary.LittleEndian.PutUint16(tail[2:4], warnings)
	buf = append(buf, tail[:]...)
	return EncodePacket(seq, buf)
}

// EncodeERR encodes a MySQL Protocol 4.1 ERR packet (header 0xff) with 16-bit error code,
// '#' marker, 5-byte SQLSTATE, and human-readable message.
func EncodeERR(seq uint8, code uint16, sqlState, message string) []byte {
	state := normalizeSQLState(sqlState)
	msg := stripNUL(message)
	buf := make([]byte, 0, 9+len(msg))
	buf = append(buf, 0xff)
	var cbuf [2]byte
	binary.LittleEndian.PutUint16(cbuf[:], code)
	buf = append(buf, cbuf[:]...)
	buf = append(buf, '#')
	buf = append(buf, state...)
	buf = append(buf, msg...)
	return EncodePacket(seq, buf)
}

// EncodeEOF encodes a MySQL Protocol 4.1 EOF packet (header 0xfe).
func EncodeEOF(seq uint8, warnings, statusFlags uint16) []byte {
	var buf [5]byte
	buf[0] = 0xfe
	binary.LittleEndian.PutUint16(buf[1:3], warnings)
	binary.LittleEndian.PutUint16(buf[3:5], statusFlags)
	return EncodePacket(seq, buf[:])
}

// EncodeResultSet encodes a complete MySQL text-protocol result set starting at sequence ID seq:
// ColumnCount -> ColumnDefinition41 (per column) -> EOF -> ResultsetRow (per row) -> EOF.
func EncodeResultSet(seq uint8, columns []string, rows [][]string, statusFlags uint16) []byte {
	if len(columns) == 0 {
		return EncodeOK(seq, 0, 0, statusFlags, 0)
	}
	if len(columns) > math.MaxInt16 {
		columns = columns[:math.MaxInt16]
	}

	var out bytes.Buffer
	out.Grow(64 + len(columns)*48 + len(rows)*64)

	// 1. Column count packet.
	colCountPayload := appendLenEncInt(make([]byte, 0, 4), uint64(len(columns)))
	out.Write(EncodePacket(seq, colCountPayload))
	seq++

	// 2. ColumnDefinition41 packet for each column.
	for _, rawCol := range columns {
		col := stripNUL(rawCol)
		out.Write(EncodePacket(seq, encodeColumnDefinition41(col)))
		seq++
	}

	// 3. Intermediate EOF packet terminating column definitions.
	out.Write(EncodeEOF(seq, 0, statusFlags))
	seq++

	// 4. Length-encoded text resultset rows.
	var rowBuf []byte
	for _, row := range rows {
		rowBuf = rowBuf[:0]
		for i := 0; i < len(columns); i++ {
			if i < len(row) {
				rowBuf = appendLenEncString(rowBuf, row[i])
			} else {
				rowBuf = append(rowBuf, 0x00)
			}
		}
		out.Write(EncodePacket(seq, rowBuf))
		seq++
	}

	// 5. Final EOF packet terminating rows.
	out.Write(EncodeEOF(seq, 0, statusFlags))
	return out.Bytes()
}

func encodeColumnDefinition41(name string) []byte {
	// catalog("def") + schema("") + table("") + org_table("") + name + org_name + 0x0c + 12 fixed bytes.
	buf := make([]byte, 0, 24+len(name)*2)
	buf = appendLenEncString(buf, "def")
	buf = appendLenEncString(buf, "")
	buf = appendLenEncString(buf, "")
	buf = appendLenEncString(buf, "")
	buf = appendLenEncString(buf, name)
	buf = appendLenEncString(buf, name)
	buf = append(buf, 0x0c) // length of fixed-length fields (12 bytes)

	var fixed [12]byte
	binary.LittleEndian.PutUint16(fixed[0:2], uint16(CharsetUTF8MB4))
	binary.LittleEndian.PutUint32(fixed[2:6], 1024) // max display length
	fixed[6] = FieldTypeVarString                   // column type
	// fixed[7:9] flags = 0
	// fixed[9] decimals = 0
	// fixed[10:12] filler = 0x0000
	buf = append(buf, fixed[:]...)
	return buf
}

func readLenEncInt(b []byte) (val uint64, consumed int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfb, 0xff:
		return 0, 0, false
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:3])), 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:9]), 9, true
	default:
		return uint64(b[0]), 1, true
	}
}

func appendLenEncInt(dst []byte, v uint64) []byte {
	switch {
	case v < 251:
		return append(dst, byte(v))
	case v < 1<<16:
		return append(dst, 0xfc, byte(v), byte(v>>8))
	case v < 1<<24:
		return append(dst, 0xfd, byte(v), byte(v>>8), byte(v>>16))
	default:
		var b [9]byte
		b[0] = 0xfe
		binary.LittleEndian.PutUint64(b[1:], v)
		return append(dst, b[:]...)
	}
}

func appendLenEncString(dst []byte, s string) []byte {
	dst = appendLenEncInt(dst, uint64(len(s)))
	return append(dst, s...)
}

func normalizeSQLState(state string) string {
	if len(state) != 5 {
		return "HY000"
	}
	for i := 0; i < 5; i++ {
		c := state[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return "HY000"
		}
	}
	return state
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

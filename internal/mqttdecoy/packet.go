// Package mqttdecoy implements a pure-Go MQTT 3.1.1 and MQTT 3.1 IoT/OT broker
// wire-protocol decoy listener using only the Go standard library and
// internal/scene. It never forwards or broadcasts client-published messages
// across connections or subscriptions.
package mqttdecoy

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultListenPort                = 1883
	DefaultMaxConns                  = 64
	MaxConnsUpperBound               = 64
	DefaultMaxSubscriptions          = 32
	MaxSubscriptionsUpperBound       = 32
	DefaultMaxPackets                = 128
	MaxPacketsUpperBound             = 512
	MaxPacketBytes                   = 64 << 10 // 64 KiB Remaining Length ceiling
	DefaultIdleTimeout               = 15 * time.Second
	DefaultConnMaxDuration           = 60 * time.Second
	DefaultTokenChannel        uint8 = 35
	DefaultBrokerVersion             = "iot-mqtt-broker/2.0.18"

	// MQTT 3.1.1 §2.2.1 Control Packet Types.
	PacketConnect     uint8 = 1
	PacketConnAck     uint8 = 2
	PacketPublish     uint8 = 3
	PacketPubAck      uint8 = 4
	PacketPubRec      uint8 = 5
	PacketPubRel      uint8 = 6
	PacketPubComp     uint8 = 7
	PacketSubscribe   uint8 = 8
	PacketSubAck      uint8 = 9
	PacketUnsubscribe uint8 = 10
	PacketUnsubAck    uint8 = 11
	PacketPingReq     uint8 = 12
	PacketPingResp    uint8 = 13
	PacketDisconnect  uint8 = 14

	// MQTT 3.1.1 §3.2.2.3 CONNACK Return Codes.
	ConnAckAccepted           byte = 0x00
	ConnAckUnacceptableProto  byte = 0x01
	ConnAckIdentifierRejected byte = 0x02
	ConnAckServerUnavailable  byte = 0x03
	ConnAckBadUserOrPass      byte = 0x04
	ConnAckNotAuthorized      byte = 0x05

	// MQTT 3.1.1 §3.9.3 SUBACK Return Codes.
	SubAckQoS0    byte = 0x00
	SubAckQoS1    byte = 0x01
	SubAckQoS2    byte = 0x02
	SubAckFailure byte = 0x80

	// MQTT 3.1.1 §3.1.2.3 CONNECT Flags bitmasks.
	ConnectFlagReserved     byte = 0x01
	ConnectFlagCleanSession byte = 0x02
	ConnectFlagWillFlag     byte = 0x04
	ConnectFlagWillQoSMask  byte = 0x18
	ConnectFlagWillRetain   byte = 0x20
	ConnectFlagPassword     byte = 0x40
	ConnectFlagUsername     byte = 0x80

	maxMQTTRemainingLength = 268435455 // (1<<28)-1 per MQTT 3.1.1 §2.2.3
	maxFiltersPerPacket    = 128
)

var (
	ErrTruncated           = errors.New("mqttdecoy: truncated packet")
	ErrMalformedVarInt     = errors.New("mqttdecoy: malformed remaining length")
	ErrPacketTooLarge      = errors.New("mqttdecoy: packet exceeds maximum remaining length")
	ErrInvalidFlags        = errors.New("mqttdecoy: invalid fixed header or connect flags")
	ErrInvalidPacket       = errors.New("mqttdecoy: invalid control packet")
	ErrInvalidTopic        = errors.New("mqttdecoy: invalid topic name or filter")
	ErrUnsupportedProtocol = errors.New("mqttdecoy: unacceptable protocol level")
)

// Packet represents a single decoded MQTT 3.1.1 / 3.1 control packet.
type Packet struct {
	Type    uint8
	Flags   uint8
	Payload []byte
}

// ConnectPacket holds the parsed variable header and payload of a CONNECT packet.
type ConnectPacket struct {
	ProtocolName  string
	ProtocolLevel uint8
	ConnectFlags  byte
	CleanSession  bool
	WillFlag      bool
	WillQoS       uint8
	WillRetain    bool
	HasUsername   bool
	HasPassword   bool
	KeepAlive     uint16
	ClientID      string
	WillTopic     string
	WillMessage   []byte
	Username      string
	Password      []byte
}

// PublishPacket holds the parsed fields of a PUBLISH packet.
type PublishPacket struct {
	Topic    string
	QoS      uint8
	Retain   bool
	Dup      bool
	PacketID uint16
	Payload  []byte
}

// SubscribeFilter represents a single (TopicFilter, RequestedQoS) entry in SUBSCRIBE.
type SubscribeFilter struct {
	Filter string
	QoS    uint8
}

// SubscribePacket holds the parsed fields of a SUBSCRIBE packet.
type SubscribePacket struct {
	PacketID uint16
	Filters  []SubscribeFilter
}

// UnsubscribePacket holds the parsed fields of an UNSUBSCRIBE packet.
type UnsubscribePacket struct {
	PacketID uint16
	Filters  []string
}

func validFixedHeaderFlags(pktType, flags uint8) bool {
	switch pktType {
	case PacketConnect, PacketConnAck, PacketPubAck, PacketPubRec, PacketPubComp,
		PacketSubAck, PacketUnsubAck, PacketPingReq, PacketPingResp, PacketDisconnect:
		return flags == 0x00
	case PacketPubRel, PacketSubscribe, PacketUnsubscribe:
		return flags == 0x02
	case PacketPublish:
		qos := (flags >> 1) & 0x03
		return qos != 3
	default:
		return false
	}
}

// DecodePacket reads and validates a single MQTT 3.1.1 / 3.1 control packet from r.
// Remaining Length is validated against maxPacketBytes BEFORE any payload buffer is
// allocated to guarantee OOM safety under adversarial inputs.
func DecodePacket(r io.Reader, maxPacketBytes int) (Packet, int, error) {
	if maxPacketBytes <= 0 || maxPacketBytes > MaxPacketBytes {
		maxPacketBytes = MaxPacketBytes
	}

	var b [1]byte
	n, err := io.ReadFull(r, b[:])
	if err != nil {
		if errors.Is(err, io.EOF) {
			return Packet{}, 0, io.EOF
		}
		return Packet{}, n, err
	}
	bytesRead := n

	pktType := b[0] >> 4
	flags := b[0] & 0x0F
	if pktType < PacketConnect || pktType > PacketDisconnect {
		return Packet{}, bytesRead, ErrInvalidPacket
	}
	if !validFixedHeaderFlags(pktType, flags) {
		return Packet{}, bytesRead, ErrInvalidFlags
	}

	// MQTT 3.1.1 §2.2.3: 1..4 byte base-128 Remaining Length.
	remLen := 0
	for i := 0; i < 4; i++ {
		rn, rerr := io.ReadFull(r, b[:])
		bytesRead += rn
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				return Packet{}, bytesRead, ErrTruncated
			}
			return Packet{}, bytesRead, rerr
		}
		digit := b[0]
		remLen += int(digit&0x7F) << (7 * i)
		if digit&0x80 == 0 {
			break
		}
		if i == 3 {
			// Continuation bit set on 4th byte (>4 byte varint) is strictly forbidden.
			return Packet{}, bytesRead, ErrMalformedVarInt
		}
	}

	// Enforce hard memory cap BEFORE allocating payload slice.
	if remLen > maxPacketBytes {
		return Packet{}, bytesRead, ErrPacketTooLarge
	}

	var payload []byte
	if remLen > 0 {
		payload = make([]byte, remLen)
		pn, perr := io.ReadFull(r, payload)
		bytesRead += pn
		if perr != nil {
			if errors.Is(perr, io.EOF) || errors.Is(perr, io.ErrUnexpectedEOF) {
				return Packet{}, bytesRead, ErrTruncated
			}
			return Packet{}, bytesRead, perr
		}
	}

	return Packet{
		Type:    pktType,
		Flags:   flags,
		Payload: payload,
	}, bytesRead, nil
}

func appendRemainingLength(dst []byte, n int) []byte {
	for {
		b := byte(n & 0x7F)
		n >>= 7
		if n > 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if n == 0 {
			break
		}
	}
	return dst
}

func appendMQTTBytes(dst []byte, data []byte) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(data)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, data...)
}

func appendMQTTString(dst []byte, s string) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(s)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, s...)
}

func readMQTTBytes(buf []byte, off int) ([]byte, int, error) {
	if off+2 > len(buf) {
		return nil, off, ErrTruncated
	}
	n := int(binary.BigEndian.Uint16(buf[off : off+2]))
	off += 2
	if off+n > len(buf) {
		return nil, off, ErrTruncated
	}
	return buf[off : off+n], off + n, nil
}

func readMQTTUTF8String(buf []byte, off int) (string, int, error) {
	raw, next, err := readMQTTBytes(buf, off)
	if err != nil {
		return "", off, err
	}
	if !utf8.Valid(raw) {
		return "", off, ErrInvalidTopic
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == 0 {
			return "", off, ErrInvalidTopic
		}
	}
	return string(raw), next, nil
}

// EncodePacket encodes a control packet with validated fixed header and variable-length Remaining Length.
func EncodePacket(pktType, flags uint8, payload []byte) ([]byte, error) {
	if pktType < PacketConnect || pktType > PacketDisconnect {
		return nil, ErrInvalidPacket
	}
	if !validFixedHeaderFlags(pktType, flags) {
		return nil, ErrInvalidFlags
	}
	if len(payload) > maxMQTTRemainingLength {
		return nil, ErrPacketTooLarge
	}
	out := make([]byte, 0, 1+4+len(payload))
	out = append(out, (pktType<<4)|(flags&0x0F))
	out = appendRemainingLength(out, len(payload))
	out = append(out, payload...)
	return out, nil
}

// IsSupportedProtocol returns true for MQTT 3.1.1 ("MQTT"/4) and MQTT 3.1 ("MQIsdp"/3).
func IsSupportedProtocol(protoName string, protoLevel uint8) bool {
	return (protoName == "MQTT" && protoLevel == 4) || (protoName == "MQIsdp" && protoLevel == 3)
}

// DecodeConnect parses a CONNECT control packet payload according to MQTT 3.1.1 §3.1 and MQTT 3.1.
// If the protocol name/level pair is unsupported, it returns the extracted ProtocolName and
// ProtocolLevel alongside ErrUnsupportedProtocol so the server can emit CONNACK rc=0x01.
func DecodeConnect(payload []byte) (ConnectPacket, error) {
	protoBytes, off, err := readMQTTBytes(payload, 0)
	if err != nil {
		return ConnectPacket{}, err
	}
	if off >= len(payload) {
		return ConnectPacket{ProtocolName: string(protoBytes)}, ErrTruncated
	}
	protoName := string(protoBytes)
	protoLevel := payload[off]
	off++

	cp := ConnectPacket{
		ProtocolName:  protoName,
		ProtocolLevel: protoLevel,
	}

	if !IsSupportedProtocol(protoName, protoLevel) {
		return cp, ErrUnsupportedProtocol
	}

	if off+3 > len(payload) {
		return cp, ErrTruncated
	}
	flags := payload[off]
	off++
	cp.ConnectFlags = flags
	if flags&ConnectFlagReserved != 0 {
		return cp, ErrInvalidFlags
	}

	cp.CleanSession = flags&ConnectFlagCleanSession != 0
	cp.WillFlag = flags&ConnectFlagWillFlag != 0
	cp.WillQoS = (flags & ConnectFlagWillQoSMask) >> 3
	cp.WillRetain = flags&ConnectFlagWillRetain != 0
	cp.HasPassword = flags&ConnectFlagPassword != 0
	cp.HasUsername = flags&ConnectFlagUsername != 0

	if cp.WillFlag {
		if cp.WillQoS == 3 {
			return cp, ErrInvalidFlags
		}
	} else {
		if cp.WillQoS != 0 || cp.WillRetain {
			return cp, ErrInvalidFlags
		}
	}

	cp.KeepAlive = binary.BigEndian.Uint16(payload[off : off+2])
	off += 2

	clientBytes, next, err := readMQTTBytes(payload, off)
	if err != nil {
		return cp, err
	}
	cp.ClientID = string(clientBytes)
	off = next

	if cp.WillFlag {
		wt, next, err := readMQTTUTF8String(payload, off)
		if err != nil {
			return cp, err
		}
		if !ValidTopicName(wt) {
			return cp, ErrInvalidTopic
		}
		cp.WillTopic = wt
		off = next

		wm, next, err := readMQTTBytes(payload, off)
		if err != nil {
			return cp, err
		}
		cp.WillMessage = wm
		off = next
	}

	if cp.HasUsername {
		ub, next, err := readMQTTBytes(payload, off)
		if err != nil {
			return cp, err
		}
		cp.Username = string(ub)
		off = next
	}

	if cp.HasPassword {
		pb, next, err := readMQTTBytes(payload, off)
		if err != nil {
			return cp, err
		}
		cp.Password = pb
		off = next
	}

	if off != len(payload) {
		return cp, ErrInvalidPacket
	}
	return cp, nil
}

// DecodePublish parses a PUBLISH control packet, enforcing topic name rules (no wildcards)
// and QoS 0..2 Packet Identifier rules.
func DecodePublish(pkt Packet) (PublishPacket, error) {
	if pkt.Type != PacketPublish {
		return PublishPacket{}, ErrInvalidPacket
	}
	qos := (pkt.Flags >> 1) & 0x03
	if qos == 3 {
		return PublishPacket{}, ErrInvalidFlags
	}
	topic, off, err := readMQTTUTF8String(pkt.Payload, 0)
	if err != nil {
		return PublishPacket{}, err
	}
	if !ValidTopicName(topic) {
		return PublishPacket{}, ErrInvalidTopic
	}

	var pid uint16
	if qos == 1 || qos == 2 {
		if off+2 > len(pkt.Payload) {
			return PublishPacket{}, ErrTruncated
		}
		pid = binary.BigEndian.Uint16(pkt.Payload[off : off+2])
		if pid == 0 {
			return PublishPacket{}, ErrInvalidPacket
		}
		off += 2
	}

	return PublishPacket{
		Topic:    topic,
		QoS:      qos,
		Retain:   pkt.Flags&0x01 != 0,
		Dup:      pkt.Flags&0x08 != 0,
		PacketID: pid,
		Payload:  pkt.Payload[off:],
	}, nil
}

// DecodePacketIDOnly extracts the mandatory 2-byte non-zero Packet Identifier from
// PUBACK, PUBREC, PUBREL, PUBCOMP, or UNSUBACK packets.
func DecodePacketIDOnly(pkt Packet) (uint16, error) {
	if len(pkt.Payload) != 2 {
		return 0, ErrInvalidPacket
	}
	pid := binary.BigEndian.Uint16(pkt.Payload[:2])
	if pid == 0 {
		return 0, ErrInvalidPacket
	}
	return pid, nil
}

// DecodeSubscribe parses a SUBSCRIBE control packet (MQTT 3.1.1 §3.8).
func DecodeSubscribe(pkt Packet) (SubscribePacket, error) {
	if pkt.Type != PacketSubscribe {
		return SubscribePacket{}, ErrInvalidPacket
	}
	if pkt.Flags != 0x02 {
		return SubscribePacket{}, ErrInvalidFlags
	}
	if len(pkt.Payload) < 2 {
		return SubscribePacket{}, ErrTruncated
	}
	pid := binary.BigEndian.Uint16(pkt.Payload[:2])
	if pid == 0 {
		return SubscribePacket{}, ErrInvalidPacket
	}

	off := 2
	filters := make([]SubscribeFilter, 0, 4)
	for off < len(pkt.Payload) {
		if len(filters) >= maxFiltersPerPacket {
			return SubscribePacket{}, ErrInvalidPacket
		}
		f, next, err := readMQTTUTF8String(pkt.Payload, off)
		if err != nil {
			return SubscribePacket{}, err
		}
		if len(f) == 0 {
			return SubscribePacket{}, ErrInvalidTopic
		}
		off = next
		if off >= len(pkt.Payload) {
			return SubscribePacket{}, ErrTruncated
		}
		qosByte := pkt.Payload[off]
		off++
		if qosByte > 2 {
			return SubscribePacket{}, ErrInvalidPacket
		}
		filters = append(filters, SubscribeFilter{Filter: f, QoS: qosByte})
	}
	if len(filters) == 0 {
		return SubscribePacket{}, ErrInvalidPacket
	}
	return SubscribePacket{PacketID: pid, Filters: filters}, nil
}

// DecodeUnsubscribe parses an UNSUBSCRIBE control packet (MQTT 3.1.1 §3.10).
func DecodeUnsubscribe(pkt Packet) (UnsubscribePacket, error) {
	if pkt.Type != PacketUnsubscribe {
		return UnsubscribePacket{}, ErrInvalidPacket
	}
	if pkt.Flags != 0x02 {
		return UnsubscribePacket{}, ErrInvalidFlags
	}
	if len(pkt.Payload) < 2 {
		return UnsubscribePacket{}, ErrTruncated
	}
	pid := binary.BigEndian.Uint16(pkt.Payload[:2])
	if pid == 0 {
		return UnsubscribePacket{}, ErrInvalidPacket
	}

	off := 2
	filters := make([]string, 0, 4)
	for off < len(pkt.Payload) {
		if len(filters) >= maxFiltersPerPacket {
			return UnsubscribePacket{}, ErrInvalidPacket
		}
		f, next, err := readMQTTUTF8String(pkt.Payload, off)
		if err != nil {
			return UnsubscribePacket{}, err
		}
		if len(f) == 0 {
			return UnsubscribePacket{}, ErrInvalidTopic
		}
		off = next
		filters = append(filters, f)
	}
	if len(filters) == 0 {
		return UnsubscribePacket{}, ErrInvalidPacket
	}
	return UnsubscribePacket{PacketID: pid, Filters: filters}, nil
}

// EncodeConnect encodes a CONNECT control packet.
func EncodeConnect(c ConnectPacket) []byte {
	protoName := c.ProtocolName
	protoLevel := c.ProtocolLevel
	if protoName == "" {
		protoName = "MQTT"
		if protoLevel == 0 {
			protoLevel = 4
		}
	}

	flags := c.ConnectFlags
	if c.CleanSession {
		flags |= ConnectFlagCleanSession
	}
	if c.WillFlag {
		flags |= ConnectFlagWillFlag
		flags |= (c.WillQoS & 0x03) << 3
		if c.WillRetain {
			flags |= ConnectFlagWillRetain
		}
	}
	if c.HasUsername || c.Username != "" {
		flags |= ConnectFlagUsername
	}
	if c.HasPassword || len(c.Password) > 0 {
		flags |= ConnectFlagPassword
	}

	var body []byte
	body = appendMQTTString(body, protoName)
	body = append(body, protoLevel)
	body = append(body, flags)
	var ka [2]byte
	binary.BigEndian.PutUint16(ka[:], c.KeepAlive)
	body = append(body, ka[:]...)
	body = appendMQTTString(body, c.ClientID)
	if flags&ConnectFlagWillFlag != 0 {
		body = appendMQTTString(body, c.WillTopic)
		body = appendMQTTBytes(body, c.WillMessage)
	}
	if flags&ConnectFlagUsername != 0 {
		body = appendMQTTString(body, c.Username)
	}
	if flags&ConnectFlagPassword != 0 {
		body = appendMQTTBytes(body, c.Password)
	}

	pkt, _ := EncodePacket(PacketConnect, 0x00, body)
	return pkt
}

// EncodeConnAck encodes a 4-byte CONNACK control packet (0x20 0x02 sp rc).
func EncodeConnAck(sessionPresent bool, returnCode byte) []byte {
	var sp byte
	if sessionPresent {
		sp = 0x01
	}
	return []byte{PacketConnAck << 4, 0x02, sp, returnCode}
}

// EncodePublish encodes a PUBLISH control packet. For QoS=0 RETAIN=1 (fixed header 0x31),
// PacketID is omitted per MQTT 3.1.1 §3.3.2.2.
func EncodePublish(topic string, qos uint8, retain, dup bool, packetID uint16, payload []byte) ([]byte, error) {
	if qos > 2 {
		return nil, ErrInvalidFlags
	}
	if !ValidTopicName(topic) || len(topic) > 65535 {
		return nil, ErrInvalidTopic
	}
	if (qos == 1 || qos == 2) && packetID == 0 {
		return nil, ErrInvalidPacket
	}
	var flags uint8
	flags |= (qos & 0x03) << 1
	if retain {
		flags |= 0x01
	}
	if dup {
		flags |= 0x08
	}

	extra := 2 + len(topic) + len(payload)
	if qos > 0 {
		extra += 2
	}
	body := make([]byte, 0, extra)
	body = appendMQTTString(body, topic)
	if qos > 0 {
		var pidBuf [2]byte
		binary.BigEndian.PutUint16(pidBuf[:], packetID)
		body = append(body, pidBuf[:]...)
	}
	body = append(body, payload...)
	return EncodePacket(PacketPublish, flags, body)
}

func encodeTwoBytePacket(pktType, flags uint8, packetID uint16) []byte {
	return []byte{
		(pktType << 4) | (flags & 0x0F),
		0x02,
		byte(packetID >> 8),
		byte(packetID),
	}
}

// EncodePubAck encodes a 4-byte PUBACK packet (0x40 0x02 pid).
func EncodePubAck(packetID uint16) []byte {
	return encodeTwoBytePacket(PacketPubAck, 0x00, packetID)
}

// EncodePubRec encodes a 4-byte PUBREC packet (0x50 0x02 pid).
func EncodePubRec(packetID uint16) []byte {
	return encodeTwoBytePacket(PacketPubRec, 0x00, packetID)
}

// EncodePubRel encodes a 4-byte PUBREL packet (0x62 0x02 pid).
func EncodePubRel(packetID uint16) []byte {
	return encodeTwoBytePacket(PacketPubRel, 0x02, packetID)
}

// EncodePubComp encodes a 4-byte PUBCOMP packet (0x70 0x02 pid).
func EncodePubComp(packetID uint16) []byte {
	return encodeTwoBytePacket(PacketPubComp, 0x00, packetID)
}

// EncodeSubscribe encodes a SUBSCRIBE control packet (fixed header 0x82).
func EncodeSubscribe(packetID uint16, filters []SubscribeFilter) ([]byte, error) {
	if packetID == 0 || len(filters) == 0 {
		return nil, ErrInvalidPacket
	}
	var body []byte
	body = append(body, byte(packetID>>8), byte(packetID))
	for _, f := range filters {
		if len(f.Filter) == 0 || len(f.Filter) > 65535 {
			return nil, ErrInvalidTopic
		}
		if f.QoS > 2 {
			return nil, ErrInvalidPacket
		}
		body = appendMQTTString(body, f.Filter)
		body = append(body, f.QoS)
	}
	return EncodePacket(PacketSubscribe, 0x02, body)
}

// EncodeSubAck encodes a SUBACK control packet (fixed header 0x90).
func EncodeSubAck(packetID uint16, returnCodes []byte) []byte {
	body := make([]byte, 2+len(returnCodes))
	binary.BigEndian.PutUint16(body[:2], packetID)
	copy(body[2:], returnCodes)
	pkt, _ := EncodePacket(PacketSubAck, 0x00, body)
	return pkt
}

// EncodeUnsubscribe encodes an UNSUBSCRIBE control packet (fixed header 0xA2).
func EncodeUnsubscribe(packetID uint16, filters []string) ([]byte, error) {
	if packetID == 0 || len(filters) == 0 {
		return nil, ErrInvalidPacket
	}
	var body []byte
	body = append(body, byte(packetID>>8), byte(packetID))
	for _, f := range filters {
		if len(f) == 0 || len(f) > 65535 {
			return nil, ErrInvalidTopic
		}
		body = appendMQTTString(body, f)
	}
	return EncodePacket(PacketUnsubscribe, 0x02, body)
}

// EncodeUnsubAck encodes a 4-byte UNSUBACK packet (0xB0 0x02 pid).
func EncodeUnsubAck(packetID uint16) []byte {
	return encodeTwoBytePacket(PacketUnsubAck, 0x00, packetID)
}

// EncodePingReq encodes a 2-byte PINGREQ packet (0xC0 0x00).
func EncodePingReq() []byte {
	return []byte{PacketPingReq << 4, 0x00}
}

// EncodePingResp encodes a 2-byte PINGRESP packet (0xD0 0x00).
func EncodePingResp() []byte {
	return []byte{PacketPingResp << 4, 0x00}
}

// EncodeDisconnect encodes a 2-byte DISCONNECT packet (0xE0 0x00).
func EncodeDisconnect() []byte {
	return []byte{PacketDisconnect << 4, 0x00}
}

// ValidTopicName validates an MQTT 3.1.1 §4.7.1 / §4.7.3 Topic Name:
// non-empty, valid UTF-8, no U+0000, and no wildcard characters '+' or '#'.
func ValidTopicName(topic string) bool {
	if len(topic) == 0 || !utf8.ValidString(topic) {
		return false
	}
	for i := 0; i < len(topic); i++ {
		switch topic[i] {
		case 0, '+', '#':
			return false
		}
	}
	return true
}

// ValidTopicFilter validates an MQTT 3.1.1 §4.7.1 / §4.7.3 Topic Filter:
// non-empty, valid UTF-8, no U+0000, '#' only as the sole final level, and '+'
// occupying an entire level on its own.
func ValidTopicFilter(filter string) bool {
	if len(filter) == 0 || !utf8.ValidString(filter) {
		return false
	}
	n := len(filter)
	for i := 0; i < n; i++ {
		switch filter[i] {
		case 0:
			return false
		case '#':
			if i != n-1 {
				return false
			}
			if i > 0 && filter[i-1] != '/' {
				return false
			}
		case '+':
			if i > 0 && filter[i-1] != '/' {
				return false
			}
			if i+1 < n && filter[i+1] != '/' {
				return false
			}
		}
	}
	return true
}

// MatchTopicFilter evaluates MQTT 3.1.1 §4.7 topic filter matching without regular expressions,
// strictly enforcing §4.7.2: leading '#' or '+' wildcards NEVER match '$'-prefixed topics
// (such as "$SYS/..."). Only explicit '$SYS/...' or '$SYS/#' filters match '$SYS' topics.
func MatchTopicFilter(filter, topic string) bool {
	if !ValidTopicFilter(filter) || !ValidTopicName(topic) {
		return false
	}
	// MQTT 3.1.1 §4.7.2 [MQTT-4.7.2-1]: leading wildcard never matches '$'-prefixed topic.
	if topic[0] == '$' && (filter[0] == '#' || filter[0] == '+') {
		return false
	}

	fi, ti := 0, 0
	for {
		fSlash := strings.IndexByte(filter[fi:], '/')
		fMore := fSlash >= 0
		var fSeg string
		if fMore {
			fSeg = filter[fi : fi+fSlash]
		} else {
			fSeg = filter[fi:]
		}

		if fSeg == "#" {
			return true
		}

		tSlash := strings.IndexByte(topic[ti:], '/')
		tMore := tSlash >= 0
		var tSeg string
		if tMore {
			tSeg = topic[ti : ti+tSlash]
		} else {
			tSeg = topic[ti:]
		}

		if fSeg != "+" && fSeg != tSeg {
			return false
		}

		if !fMore && !tMore {
			return true
		}
		if !fMore {
			return false
		}
		if !tMore {
			return filter[fi+fSlash+1:] == "#"
		}

		fi += fSlash + 1
		ti += tSlash + 1
	}
}

// Package dnsdecoy implements a standalone, zero-dependency pure-Go RFC 1035
// UDP DNS out-of-band (OOB) canary decoy server with strict anti-amplification
// bounds, compression-pointer loop protection, case-preserving HoneyToken
// extraction, per-IP token-bucket rate limiting, and deterministic world-branded
// synthesis across A, AAAA, TXT, SRV, CNAME, MX, and NS records.
package dnsdecoy

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	// RFC 1035 fixed sizes and strict anti-amplification bounds.
	DNSHeaderBytes      = 12
	MaxPacketBytes      = 512
	MaxResponseBytes    = 512
	MaxCompressionJumps = 16
	MaxLabels           = 128
	MaxLabelBytes       = 63
	MaxQNameBytes       = 253
	MaxTXTSegmentBytes  = 255
	DefaultTTL          = uint32(60)

	// DNS classes.
	ClassIN  uint16 = 1
	ClassANY uint16 = 255

	// DNS RR / query types.
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeOPT   uint16 = 41
	TypeIXFR  uint16 = 251
	TypeAXFR  uint16 = 252
	TypeANY   uint16 = 255

	// DNS response codes.
	RCodeNoError  uint8 = 0
	RCodeFormErr  uint8 = 1
	RCodeServFail uint8 = 2
	RCodeNXDomain uint8 = 3
	RCodeNotImp   uint8 = 4
	RCodeRefused  uint8 = 5

	// Internal bounds.
	maxQueryARCount    = 4
	maxTXTPayloadBytes = 192
	qnamePointerHi     = 0xC0
	qnamePointerLo     = 0x0C // byte offset 12 (start of Question QNAME)
)

var (
	ErrPacketTooShort   = errors.New("dnsdecoy: packet shorter than 12-byte DNS header")
	ErrPacketTooLarge   = errors.New("dnsdecoy: packet exceeds 512-byte UDP limit")
	ErrNotStandardQuery = errors.New("dnsdecoy: packet is not a standard single-question query")
	ErrMalformedName    = errors.New("dnsdecoy: malformed DNS domain name")
	ErrCompressionLoop  = errors.New("dnsdecoy: DNS compression pointer loop or jump limit exceeded")
	ErrTruncatedPacket  = errors.New("dnsdecoy: truncated DNS packet")
	ErrResponseTooLarge = errors.New("dnsdecoy: DNS response exceeds 512-byte UDP limit")
)

// Header represents the fixed 12-byte RFC 1035 DNS message header.
type Header struct {
	ID      uint16
	Flags   uint16
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// QR reports whether the message is a response (true) or query (false).
func (h Header) QR() bool { return (h.Flags & 0x8000) != 0 }

// Opcode extracts the 4-bit OPCODE field.
func (h Header) Opcode() uint8 { return uint8((h.Flags >> 11) & 0x0F) }

// AA reports whether the Authoritative Answer bit is set.
func (h Header) AA() bool { return (h.Flags & 0x0400) != 0 }

// TC reports whether the Truncation bit is set.
func (h Header) TC() bool { return (h.Flags & 0x0200) != 0 }

// RD reports whether the Recursion Desired bit is set.
func (h Header) RD() bool { return (h.Flags & 0x0100) != 0 }

// RA reports whether the Recursion Available bit is set.
func (h Header) RA() bool { return (h.Flags & 0x0080) != 0 }

// RCode extracts the 4-bit response code field.
func (h Header) RCode() uint8 { return uint8(h.Flags & 0x000F) }

// Question holds a parsed DNS question section, preserving both the original
// wire case (RawName/RawLabels, required for base64url HoneyToken verification)
// and ASCII-lowercased forms (Name/Labels, used for zone and record routing).
type Question struct {
	RawName   string
	Name      string
	RawLabels []string
	Labels    []string
	Type      uint16
	Class     uint16
}

// Query represents a validated standard RFC 1035 single-question DNS query.
type Query struct {
	Header   Header
	Question Question
	RawLen   int
}

// AnswerRecord represents a single DNS resource record in the Answer section.
type AnswerRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte
	Text  string
}

// QTypeName returns the canonical mnemonic name for a DNS query/RR type.
func QTypeName(qtype uint16) string {
	switch qtype {
	case TypeA:
		return "A"
	case TypeNS:
		return "NS"
	case TypeCNAME:
		return "CNAME"
	case TypeSOA:
		return "SOA"
	case TypePTR:
		return "PTR"
	case TypeMX:
		return "MX"
	case TypeTXT:
		return "TXT"
	case TypeAAAA:
		return "AAAA"
	case TypeSRV:
		return "SRV"
	case TypeOPT:
		return "OPT"
	case TypeIXFR:
		return "IXFR"
	case TypeAXFR:
		return "AXFR"
	case TypeANY:
		return "ANY"
	default:
		return "TYPE" + strconv.Itoa(int(qtype))
	}
}

// RCodeName returns the canonical mnemonic name for a DNS response code.
func RCodeName(rcode uint8) string {
	switch rcode {
	case RCodeNoError:
		return "NOERROR"
	case RCodeFormErr:
		return "FORMERR"
	case RCodeServFail:
		return "SERVFAIL"
	case RCodeNXDomain:
		return "NXDOMAIN"
	case RCodeNotImp:
		return "NOTIMP"
	case RCodeRefused:
		return "REFUSED"
	default:
		return "RCODE" + strconv.Itoa(int(rcode))
	}
}

func parseHeader(pkt []byte) Header {
	return Header{
		ID:      binary.BigEndian.Uint16(pkt[0:2]),
		Flags:   binary.BigEndian.Uint16(pkt[2:4]),
		QDCount: binary.BigEndian.Uint16(pkt[4:6]),
		ANCount: binary.BigEndian.Uint16(pkt[6:8]),
		NSCount: binary.BigEndian.Uint16(pkt[8:10]),
		ARCount: binary.BigEndian.Uint16(pkt[10:12]),
	}
}

func isStandardQueryHeader(h Header) bool {
	return !h.QR() &&
		h.Opcode() == 0 &&
		!h.TC() &&
		h.QDCount == 1 &&
		h.ANCount == 0 &&
		h.NSCount == 0 &&
		h.ARCount <= maxQueryARCount
}

func isValidLabelByte(c byte) bool {
	// Allow printable non-space ASCII [0x21..0x7e] (including '_' and mixed case
	// for base64url HoneyTokens and SRV labels), rejecting '.' to prevent label
	// ambiguity when joining labels into a dot-separated domain name.
	return c >= 0x21 && c <= 0x7e && c != '.'
}

func toLowerASCII(s string) string {
	hasUpper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

// decodeName parses an RFC 1035 domain name starting at offset start within pkt
// (len(pkt) <= MaxPacketBytes). It uses a stack-allocated [8]uint64 visited-offset
// bitmap (512 bits) plus MaxCompressionJumps to prevent pointer loops without
// heap overhead.
func decodeName(pkt []byte, start int) (rawLabels []string, lowerLabels []string, nextPos int, err error) {
	if len(pkt) > MaxPacketBytes {
		return nil, nil, 0, ErrPacketTooLarge
	}
	if start < DNSHeaderBytes || start >= len(pkt) {
		return nil, nil, 0, ErrTruncatedPacket
	}

	var visited [8]uint64
	pos := start
	jumped := false
	jumps := 0
	totalLen := 0

	for {
		if pos >= len(pkt) {
			return nil, nil, 0, ErrTruncatedPacket
		}
		word := pos >> 6
		bit := uint64(1) << uint(pos&63)
		if (visited[word] & bit) != 0 {
			return nil, nil, 0, ErrCompressionLoop
		}
		visited[word] |= bit

		length := pkt[pos]
		if length == 0 {
			if !jumped {
				nextPos = pos + 1
			}
			return rawLabels, lowerLabels, nextPos, nil
		}
		if rawLabels == nil && (length&0xC0) == 0 {
			rawLabels = make([]string, 0, 8)
			lowerLabels = make([]string, 0, 8)
		}

		switch length & 0xC0 {
		case 0xC0:
			if pos+1 >= len(pkt) {
				return nil, nil, 0, ErrTruncatedPacket
			}
			jumps++
			if jumps > MaxCompressionJumps {
				return nil, nil, 0, ErrCompressionLoop
			}
			ptr := int(length&0x3F)<<8 | int(pkt[pos+1])
			if ptr < len(pkt) {
				if (visited[ptr>>6] & (uint64(1) << uint(ptr&63))) != 0 {
					return nil, nil, 0, ErrCompressionLoop
				}
			}
			if ptr < DNSHeaderBytes || ptr >= len(pkt) {
				return nil, nil, 0, ErrMalformedName
			}
			if !jumped {
				nextPos = pos + 2
				jumped = true
			}
			pos = ptr
			continue

		case 0x00:
			labelLen := int(length)
			if labelLen > MaxLabelBytes {
				return nil, nil, 0, ErrMalformedName
			}
			if pos+1+labelLen > len(pkt) {
				return nil, nil, 0, ErrTruncatedPacket
			}
			if len(rawLabels) >= MaxLabels {
				return nil, nil, 0, ErrMalformedName
			}
			if len(rawLabels) > 0 {
				totalLen++
			}
			totalLen += labelLen
			if totalLen > MaxQNameBytes {
				return nil, nil, 0, ErrMalformedName
			}

			labelBytes := pkt[pos+1 : pos+1+labelLen]
			for i := 0; i < labelLen; i++ {
				if !isValidLabelByte(labelBytes[i]) {
					return nil, nil, 0, ErrMalformedName
				}
			}
			raw := string(labelBytes)
			rawLabels = append(rawLabels, raw)
			lowerLabels = append(lowerLabels, toLowerASCII(raw))
			pos += 1 + labelLen

		default:
			// Label type bits 0x40 and 0x80 are reserved/unsupported in RFC 1035.
			return nil, nil, 0, ErrMalformedName
		}
	}
}

func skipRRs(pkt []byte, start int, count uint16) (int, error) {
	pos := start
	for i := 0; i < int(count); i++ {
		_, _, next, err := decodeName(pkt, pos)
		if err != nil {
			return 0, err
		}
		if next+10 > len(pkt) {
			return 0, ErrTruncatedPacket
		}
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		if next+10+rdLen > len(pkt) {
			return 0, ErrTruncatedPacket
		}
		pos = next + 10 + rdLen
	}
	return pos, nil
}

// ParseQuery validates and decodes a single-question RFC 1035 UDP DNS query
// bounded strictly to [DNSHeaderBytes, MaxPacketBytes].
func ParseQuery(pkt []byte) (Query, error) {
	if len(pkt) < DNSHeaderBytes {
		return Query{}, ErrPacketTooShort
	}
	if len(pkt) > MaxPacketBytes {
		return Query{}, ErrPacketTooLarge
	}

	hdr := parseHeader(pkt)
	if !isStandardQueryHeader(hdr) {
		return Query{}, ErrNotStandardQuery
	}

	rawLabels, lowerLabels, next, err := decodeName(pkt, DNSHeaderBytes)
	if err != nil {
		return Query{}, err
	}
	if next+4 > len(pkt) {
		return Query{}, ErrTruncatedPacket
	}
	qtype := binary.BigEndian.Uint16(pkt[next : next+2])
	qclass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
	pos := next + 4

	if hdr.ARCount > 0 {
		if _, err := skipRRs(pkt, pos, hdr.ARCount); err != nil {
			return Query{}, err
		}
	}

	return Query{
		Header: hdr,
		Question: Question{
			RawName:   strings.Join(rawLabels, "."),
			Name:      strings.Join(lowerLabels, "."),
			RawLabels: rawLabels,
			Labels:    lowerLabels,
			Type:      qtype,
			Class:     qclass,
		},
		RawLen: len(pkt),
	}, nil
}

func appendEncodedName(dst []byte, name string) ([]byte, error) {
	if name == "" || name == "." {
		return append(dst, 0x00), nil
	}
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" || len(trimmed) > MaxQNameBytes {
		return nil, ErrMalformedName
	}

	labelCount := 0
	start := 0
	for i := 0; i <= len(trimmed); i++ {
		if i < len(trimmed) && trimmed[i] != '.' {
			continue
		}
		labelLen := i - start
		if labelLen == 0 || labelLen > MaxLabelBytes {
			return nil, ErrMalformedName
		}
		labelCount++
		if labelCount > MaxLabels {
			return nil, ErrMalformedName
		}
		dst = append(dst, byte(labelLen))
		for j := start; j < i; j++ {
			c := trimmed[j]
			if !isValidLabelByte(c) {
				return nil, ErrMalformedName
			}
			dst = append(dst, c)
		}
		start = i + 1
	}
	return append(dst, 0x00), nil
}

func appendEncodedLabels(dst []byte, labels []string) ([]byte, error) {
	if len(labels) > MaxLabels {
		return nil, ErrMalformedName
	}
	totalLen := 0
	for idx, label := range labels {
		if len(label) == 0 || len(label) > MaxLabelBytes {
			return nil, ErrMalformedName
		}
		if idx > 0 {
			totalLen++
		}
		totalLen += len(label)
		if totalLen > MaxQNameBytes {
			return nil, ErrMalformedName
		}
		dst = append(dst, byte(len(label)))
		for i := 0; i < len(label); i++ {
			if !isValidLabelByte(label[i]) {
				return nil, ErrMalformedName
			}
			dst = append(dst, label[i])
		}
	}
	return append(dst, 0x00), nil
}

// BuildQueryPacket encodes a standard RFC 1035 single-question DNS query packet
// preserving the original case of qname.
func BuildQueryPacket(id uint16, qname string, qtype uint16) ([]byte, error) {
	buf := make([]byte, DNSHeaderBytes, DNSHeaderBytes+len(qname)+8)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // QR=0, OPCODE=0, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCount=1

	var err error
	buf, err = appendEncodedName(buf, qname)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, ClassIN)

	if len(buf) > MaxPacketBytes {
		return nil, ErrPacketTooLarge
	}
	return buf, nil
}

// buildFormErrPacket encodes a minimal 12-byte FORMERR response (0 questions,
// 0 answers) strictly guaranteeing len(resp) == 12 <= len(req).
func buildFormErrPacket(hdr Header) []byte {
	var resp [DNSHeaderBytes]byte
	binary.BigEndian.PutUint16(resp[0:2], hdr.ID)
	flags := uint16(0x8400) | (hdr.Flags & 0x0100) | uint16(RCodeFormErr) // QR=1, AA=1, copy RD, RCODE=FORMERR
	binary.BigEndian.PutUint16(resp[2:4], flags)
	return resp[:]
}

// buildResponsePacket encodes an authoritative RFC 1035 DNS response echoing
// the Question in its original case and using 0xC00C compression pointers for
// every Answer RR NAME.
func buildResponsePacket(q Query, rcode uint8, answers []AnswerRecord) ([]byte, error) {
	buf := make([]byte, DNSHeaderBytes, min(MaxResponseBytes, 128))
	binary.BigEndian.PutUint16(buf[0:2], q.Header.ID)
	flags := uint16(0x8400) | (q.Header.Flags & 0x0100) | uint16(rcode&0x0F) // QR=1, AA=1, TC=0, copy RD, RA=0
	binary.BigEndian.PutUint16(buf[2:4], flags)
	binary.BigEndian.PutUint16(buf[4:6], 1)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(answers)))

	var err error
	buf, err = appendEncodedLabels(buf, q.Question.RawLabels)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint16(buf, q.Question.Type)
	buf = binary.BigEndian.AppendUint16(buf, q.Question.Class)

	for _, ans := range answers {
		if len(ans.RData) > 0xFFFF {
			return nil, ErrResponseTooLarge
		}
		class := ans.Class
		if class == 0 {
			class = ClassIN
		}
		ttl := ans.TTL
		if ttl == 0 {
			ttl = DefaultTTL
		}
		// Always compress Answer RR NAME to Question QNAME at offset 12 (0xC00C).
		buf = append(buf, qnamePointerHi, qnamePointerLo)
		buf = binary.BigEndian.AppendUint16(buf, ans.Type)
		buf = binary.BigEndian.AppendUint16(buf, class)
		buf = binary.BigEndian.AppendUint32(buf, ttl)
		buf = binary.BigEndian.AppendUint16(buf, uint16(len(ans.RData)))
		buf = append(buf, ans.RData...)
		if len(buf) > MaxResponseBytes {
			return nil, ErrResponseTooLarge
		}
	}

	if len(buf) > MaxResponseBytes {
		return nil, ErrResponseTooLarge
	}
	return buf, nil
}

func encodeTXTRData(text string) []byte {
	if len(text) > maxTXTPayloadBytes {
		text = text[:maxTXTPayloadBytes]
	}
	if len(text) == 0 {
		return []byte{0x00}
	}
	out := make([]byte, 0, len(text)+1)
	for len(text) > 0 {
		chunk := len(text)
		if chunk > MaxTXTSegmentBytes {
			chunk = MaxTXTSegmentBytes
		}
		out = append(out, byte(chunk))
		out = append(out, text[:chunk]...)
		text = text[chunk:]
	}
	return out
}

func encodeNameRData(target string) ([]byte, error) {
	return appendEncodedName(make([]byte, 0, len(target)+2), target)
}

func encodeMXRData(pref uint16, exchange string) ([]byte, error) {
	buf := make([]byte, 2, len(exchange)+4)
	binary.BigEndian.PutUint16(buf[0:2], pref)
	return appendEncodedName(buf, exchange)
}

func encodeSRVRData(priority, weight, port uint16, target string) ([]byte, error) {
	buf := make([]byte, 6, len(target)+8)
	binary.BigEndian.PutUint16(buf[0:2], priority)
	binary.BigEndian.PutUint16(buf[2:4], weight)
	binary.BigEndian.PutUint16(buf[4:6], port)
	return appendEncodedName(buf, target)
}

func encodeSOARData(mname, rname string, serial, refresh, retry, expire, minimum uint32) ([]byte, error) {
	buf := make([]byte, 0, len(mname)+len(rname)+24)
	var err error
	buf, err = appendEncodedName(buf, mname)
	if err != nil {
		return nil, err
	}
	buf, err = appendEncodedName(buf, rname)
	if err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint32(buf, serial)
	buf = binary.BigEndian.AppendUint32(buf, refresh)
	buf = binary.BigEndian.AppendUint32(buf, retry)
	buf = binary.BigEndian.AppendUint32(buf, expire)
	buf = binary.BigEndian.AppendUint32(buf, minimum)
	return buf, nil
}

// ParseResponse decodes an RFC 1035 DNS response packet (bounded to
// MaxResponseBytes) into its Header, first Question (if QDCount >= 1), and
// Answer records, resolving 0xC00C and nested RDATA compression pointers safely.
func ParseResponse(pkt []byte) (Header, Question, []AnswerRecord, error) {
	if len(pkt) < DNSHeaderBytes {
		return Header{}, Question{}, nil, ErrPacketTooShort
	}
	if len(pkt) > MaxResponseBytes {
		return Header{}, Question{}, nil, ErrPacketTooLarge
	}

	hdr := parseHeader(pkt)
	if !hdr.QR() {
		return Header{}, Question{}, nil, ErrNotStandardQuery
	}

	pos := DNSHeaderBytes
	var firstQ Question
	for i := 0; i < int(hdr.QDCount); i++ {
		rawLabels, lowerLabels, next, err := decodeName(pkt, pos)
		if err != nil {
			return Header{}, Question{}, nil, err
		}
		if next+4 > len(pkt) {
			return Header{}, Question{}, nil, ErrTruncatedPacket
		}
		qtype := binary.BigEndian.Uint16(pkt[next : next+2])
		qclass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		if i == 0 {
			firstQ = Question{
				RawName:   strings.Join(rawLabels, "."),
				Name:      strings.Join(lowerLabels, "."),
				RawLabels: rawLabels,
				Labels:    lowerLabels,
				Type:      qtype,
				Class:     qclass,
			}
		}
		pos = next + 4
	}

	answers := make([]AnswerRecord, 0, min(int(hdr.ANCount), 32))
	for i := 0; i < int(hdr.ANCount); i++ {
		_, lowerLabels, next, err := decodeName(pkt, pos)
		if err != nil {
			return Header{}, Question{}, nil, err
		}
		if next+10 > len(pkt) {
			return Header{}, Question{}, nil, ErrTruncatedPacket
		}
		rrType := binary.BigEndian.Uint16(pkt[next : next+2])
		rrClass := binary.BigEndian.Uint16(pkt[next+2 : next+4])
		rrTTL := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(pkt) {
			return Header{}, Question{}, nil, ErrTruncatedPacket
		}

		rdata := make([]byte, rdLen)
		copy(rdata, pkt[rdataStart:rdataEnd])

		text, err := decodeRDataText(pkt, rrType, rdataStart, rdataEnd)
		if err != nil {
			return Header{}, Question{}, nil, err
		}

		answers = append(answers, AnswerRecord{
			Name:  strings.Join(lowerLabels, "."),
			Type:  rrType,
			Class: rrClass,
			TTL:   rrTTL,
			RData: rdata,
			Text:  text,
		})
		pos = rdataEnd
	}

	if hdr.NSCount > 0 {
		var err error
		pos, err = skipRRs(pkt, pos, hdr.NSCount)
		if err != nil {
			return Header{}, Question{}, nil, err
		}
	}
	if hdr.ARCount > 0 {
		if _, err := skipRRs(pkt, pos, hdr.ARCount); err != nil {
			return Header{}, Question{}, nil, err
		}
	}

	return hdr, firstQ, answers, nil
}

func decodeRDataText(pkt []byte, rrType uint16, start, end int) (string, error) {
	rdata := pkt[start:end]
	switch rrType {
	case TypeA:
		if len(rdata) != 4 {
			return "", ErrTruncatedPacket
		}
		var b4 [4]byte
		copy(b4[:], rdata)
		return netip.AddrFrom4(b4).String(), nil

	case TypeAAAA:
		if len(rdata) != 16 {
			return "", ErrTruncatedPacket
		}
		var b16 [16]byte
		copy(b16[:], rdata)
		return netip.AddrFrom16(b16).String(), nil

	case TypeTXT:
		var b strings.Builder
		b.Grow(len(rdata))
		off := 0
		for off < len(rdata) {
			segLen := int(rdata[off])
			off++
			if off+segLen > len(rdata) {
				return "", ErrTruncatedPacket
			}
			b.Write(rdata[off : off+segLen])
			off += segLen
		}
		return b.String(), nil

	case TypeCNAME, TypeNS, TypePTR:
		_, lower, next, err := decodeName(pkt, start)
		if err != nil {
			return "", err
		}
		if next != end {
			return "", ErrMalformedName
		}
		return strings.Join(lower, "."), nil

	case TypeMX:
		if len(rdata) < 3 {
			return "", ErrTruncatedPacket
		}
		pref := binary.BigEndian.Uint16(rdata[0:2])
		_, lower, next, err := decodeName(pkt, start+2)
		if err != nil {
			return "", err
		}
		if next != end {
			return "", ErrMalformedName
		}
		return fmt.Sprintf("%d %s", pref, strings.Join(lower, ".")), nil

	case TypeSRV:
		if len(rdata) < 7 {
			return "", ErrTruncatedPacket
		}
		prio := binary.BigEndian.Uint16(rdata[0:2])
		weight := binary.BigEndian.Uint16(rdata[2:4])
		port := binary.BigEndian.Uint16(rdata[4:6])
		_, lower, next, err := decodeName(pkt, start+6)
		if err != nil {
			return "", err
		}
		if next != end {
			return "", ErrMalformedName
		}
		return fmt.Sprintf("%d %d %d %s", prio, weight, port, strings.Join(lower, ".")), nil

	case TypeSOA:
		_, mname, next, err := decodeName(pkt, start)
		if err != nil {
			return "", err
		}
		_, rname, next, err := decodeName(pkt, next)
		if err != nil {
			return "", err
		}
		if next+20 != end {
			return "", ErrTruncatedPacket
		}
		serial := binary.BigEndian.Uint32(pkt[next : next+4])
		return fmt.Sprintf("%s %s %d", strings.Join(mname, "."), strings.Join(rname, "."), serial), nil

	default:
		return hex.EncodeToString(rdata), nil
	}
}

// Package tlsfp provides pure-Go standard-library TLS ClientHello wire
// fingerprinting (JA4), concrete *tls.Conn peeking listeners, and hardened
// ephemeral/file TLS certificate helpers.
package tlsfp

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
)

// MaxClientHelloBytes is the maximum TLS ClientHello record size accepted for
// JA4 parsing and connection peeking (16 KiB).
const MaxClientHelloBytes = 16 << 10

const (
	recordTypeHandshake      = 0x16
	handshakeTypeClientHello = 0x01

	extTypeSNI               = 0x0000
	extTypeSignatureAlgs     = 0x000d
	extTypeALPN              = 0x0010
	extTypeSupportedVersions = 0x002b

	hexDigits     = "0123456789abcdef"
	emptyHash12   = "000000000000"
	ja4Length     = 36
	maxSessionLen = 32
)

// Info holds the parsed TLS ClientHello metadata and deterministic 36-byte JA4
// fingerprint extracted from the initial TLS record.
type Info struct {
	JA4         string `json:"ja4"`
	SNI         string `json:"sni,omitempty"`
	TLSVersion  string `json:"tls_version"` // "13","12","11","10","s3","s2","00"
	ALPN        string `json:"alpn,omitempty"`
	CipherCount int    `json:"cipher_count"`
	ExtCount    int    `json:"ext_count"`
}

var (
	errRecordTooLarge  = errors.New("tlsfp: client hello record exceeds max size")
	errRecordTruncated = errors.New("tlsfp: truncated tls record")
	errNotHandshake    = errors.New("tlsfp: not a tls handshake record")
	errNotClientHello  = errors.New("tlsfp: not a tls client hello")
	errMalformedHello  = errors.New("tlsfp: malformed client hello")
	errMalformedExt    = errors.New("tlsfp: malformed client hello extension")
)

// isGREASE reports whether v is an RFC 8701 GREASE value (0x?a?a with
// matching high and low bytes).
func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func tlsVersionCode(v uint16) (string, bool) {
	switch v {
	case 0x0304:
		return "13", true
	case 0x0303:
		return "12", true
	case 0x0302:
		return "11", true
	case 0x0301:
		return "10", true
	case 0x0300:
		return "s3", true
	case 0x0002:
		return "s2", true
	default:
		return "00", false
	}
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isLowerHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

func isIPLiteral(s string) bool {
	if s == "" {
		return false
	}
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

func formatJA4ALPN(proto []byte) (byte, byte) {
	if len(proto) == 0 {
		return '0', '0'
	}
	first := proto[0]
	last := proto[len(proto)-1]
	if isASCIIAlnum(first) && isASCIIAlnum(last) {
		return first, last
	}
	return hexDigits[first>>4], hexDigits[last&0x0f]
}

func clamp99(n int) int {
	if n > 99 {
		return 99
	}
	if n < 0 {
		return 0
	}
	return n
}

func appendHexUint16(dst []byte, v uint16) []byte {
	return append(dst,
		hexDigits[(v>>12)&0x0f],
		hexDigits[(v>>8)&0x0f],
		hexDigits[(v>>4)&0x0f],
		hexDigits[v&0x0f],
	)
}

func writeHash12(dst []byte, sum [sha256.Size]byte) {
	for i := 0; i < 6; i++ {
		b := sum[i]
		dst[i*2] = hexDigits[b>>4]
		dst[i*2+1] = hexDigits[b&0x0f]
	}
}

// ParseClientHello parses a raw TLS ClientHello record (starting with the
// 5-byte TLS record header 0x16 ...) and computes its deterministic 36-byte
// JA4 fingerprint and metadata.
func ParseClientHello(record []byte) (Info, error) {
	if len(record) > MaxClientHelloBytes {
		return Info{}, errRecordTooLarge
	}
	if len(record) < 5 {
		return Info{}, errRecordTruncated
	}
	if record[0] != recordTypeHandshake {
		return Info{}, errNotHandshake
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recLen < 4 || 5+recLen > len(record) {
		return Info{}, errRecordTruncated
	}

	payload := record[5 : 5+recLen]
	if payload[0] != handshakeTypeClientHello {
		return Info{}, errNotClientHello
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if 4+hsLen > len(payload) {
		return Info{}, errMalformedHello
	}

	body := payload[4 : 4+hsLen]
	// legacy_version (2) + random (32) + session_id_len (1)
	if len(body) < 35 {
		return Info{}, errMalformedHello
	}
	legacyVer := binary.BigEndian.Uint16(body[0:2])
	off := 34

	sidLen := int(body[off])
	off++
	if sidLen > maxSessionLen || off+sidLen > len(body) {
		return Info{}, errMalformedHello
	}
	off += sidLen

	// cipher_suites<2..2^16-2>
	if off+2 > len(body) {
		return Info{}, errMalformedHello
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if csLen == 0 || csLen%2 != 0 || off+csLen > len(body) {
		return Info{}, errMalformedHello
	}

	var cipherStack [64]uint16
	ciphers := cipherStack[:0]
	for end := off + csLen; off < end; off += 2 {
		cs := binary.BigEndian.Uint16(body[off : off+2])
		if isGREASE(cs) {
			continue
		}
		ciphers = append(ciphers, cs)
	}

	// compression_methods<1..2^8-1>
	if off+1 > len(body) {
		return Info{}, errMalformedHello
	}
	compLen := int(body[off])
	off++
	if compLen == 0 || off+compLen > len(body) {
		return Info{}, errMalformedHello
	}
	off += compLen

	var (
		extCount             int
		sni                  string
		firstALPN            []byte
		hasSupportedVer      bool
		hasKnownSupportedVer bool
		bestSupportedVer     uint16
	)

	var extStack [64]uint16
	extsForHash := extStack[:0]
	var sigStack [32]uint16
	sigs := sigStack[:0]

	if off < len(body) {
		if off+2 > len(body) {
			return Info{}, errMalformedExt
		}
		extTotalLen := int(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		if off+extTotalLen != len(body) {
			return Info{}, errMalformedExt
		}

		for off < len(body) {
			if off+4 > len(body) {
				return Info{}, errMalformedExt
			}
			extType := binary.BigEndian.Uint16(body[off : off+2])
			extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
			off += 4
			if off+extLen > len(body) {
				return Info{}, errMalformedExt
			}
			extData := body[off : off+extLen]
			off += extLen

			if isGREASE(extType) {
				continue
			}

			extCount++
			if extType != extTypeSNI && extType != extTypeALPN {
				extsForHash = append(extsForHash, extType)
			}

			switch extType {
			case extTypeSNI:
				if len(extData) > 0 {
					parsedSNI, err := parseSNIExtension(extData)
					if err != nil {
						return Info{}, err
					}
					if sni == "" && parsedSNI != "" {
						sni = parsedSNI
					}
				}
			case extTypeALPN:
				parsedALPN, err := parseALPNExtension(extData)
				if err != nil {
					return Info{}, err
				}
				if firstALPN == nil && len(parsedALPN) > 0 {
					firstALPN = parsedALPN
				}
			case extTypeSupportedVersions:
				if len(extData) < 1 {
					return Info{}, errMalformedExt
				}
				vLen := int(extData[0])
				if vLen < 2 || vLen%2 != 0 || 1+vLen != len(extData) {
					return Info{}, errMalformedExt
				}
				for p := 1; p < len(extData); p += 2 {
					v := binary.BigEndian.Uint16(extData[p : p+2])
					if isGREASE(v) {
						continue
					}
					hasSupportedVer = true
					if _, ok := tlsVersionCode(v); ok && (!hasKnownSupportedVer || v > bestSupportedVer) {
						bestSupportedVer = v
						hasKnownSupportedVer = true
					}
				}
			case extTypeSignatureAlgs:
				if len(extData) < 2 {
					return Info{}, errMalformedExt
				}
				sigLen := int(binary.BigEndian.Uint16(extData[0:2]))
				if sigLen%2 != 0 || 2+sigLen != len(extData) {
					return Info{}, errMalformedExt
				}
				for p := 2; p < len(extData); p += 2 {
					alg := binary.BigEndian.Uint16(extData[p : p+2])
					if isGREASE(alg) {
						continue
					}
					sigs = append(sigs, alg)
				}
			}
		}
	}

	var tlsVer string
	switch {
	case hasKnownSupportedVer:
		tlsVer, _ = tlsVersionCode(bestSupportedVer)
	case hasSupportedVer:
		tlsVer = "00"
	default:
		tlsVer, _ = tlsVersionCode(legacyVer)
	}

	sniChar := byte('i')
	if sni != "" && !isIPLiteral(sni) {
		sniChar = 'd'
	}

	alpn0, alpn1 := formatJA4ALPN(firstALPN)
	clampedCiphers := clamp99(len(ciphers))
	clampedExts := clamp99(extCount)

	var out [ja4Length]byte
	out[0] = 't'
	out[1] = tlsVer[0]
	out[2] = tlsVer[1]
	out[3] = sniChar
	out[4] = byte('0' + clampedCiphers/10)
	out[5] = byte('0' + clampedCiphers%10)
	out[6] = byte('0' + clampedExts/10)
	out[7] = byte('0' + clampedExts%10)
	out[8] = alpn0
	out[9] = alpn1
	out[10] = '_'

	var scratch [512]byte

	// JA4_b: sorted non-GREASE cipher suites.
	if len(ciphers) == 0 {
		copy(out[11:23], emptyHash12)
	} else {
		slices.Sort(ciphers)
		buf := scratch[:0]
		for i, cs := range ciphers {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendHexUint16(buf, cs)
		}
		writeHash12(out[11:23], sha256.Sum256(buf))
	}

	out[23] = '_'

	// JA4_c: sorted non-GREASE extensions (excluding SNI 0x0000 and ALPN 0x0010),
	// followed by "_" + wire-order non-GREASE signature algorithms when non-empty.
	if len(extsForHash) == 0 && len(sigs) == 0 {
		copy(out[24:36], emptyHash12)
	} else {
		slices.Sort(extsForHash)
		buf := scratch[:0]
		for i, ext := range extsForHash {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = appendHexUint16(buf, ext)
		}
		if len(sigs) > 0 {
			buf = append(buf, '_')
			for i, alg := range sigs {
				if i > 0 {
					buf = append(buf, ',')
				}
				buf = appendHexUint16(buf, alg)
			}
		}
		writeHash12(out[24:36], sha256.Sum256(buf))
	}

	alpnStr := ""
	if len(firstALPN) > 0 {
		alpnStr = string(firstALPN)
	}

	return Info{
		JA4:         string(out[:]),
		SNI:         sni,
		TLSVersion:  tlsVer,
		ALPN:        alpnStr,
		CipherCount: len(ciphers),
		ExtCount:    extCount,
	}, nil
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errMalformedExt
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen != len(data) {
		return "", errMalformedExt
	}
	list := data[2 : 2+listLen]
	var host string
	for p := 0; p < len(list); {
		if p+3 > len(list) {
			return "", errMalformedExt
		}
		nameType := list[p]
		nameLen := int(binary.BigEndian.Uint16(list[p+1 : p+3]))
		p += 3
		if p+nameLen > len(list) {
			return "", errMalformedExt
		}
		if nameType == 0x00 && nameLen > 0 && host == "" {
			host = string(list[p : p+nameLen])
		}
		p += nameLen
	}
	return host, nil
}

func parseALPNExtension(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return nil, errMalformedExt
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen != len(data) {
		return nil, errMalformedExt
	}
	list := data[2 : 2+listLen]
	var first []byte
	for p := 0; p < len(list); {
		n := int(list[p])
		p++
		if n == 0 || p+n > len(list) {
			return nil, errMalformedExt
		}
		if first == nil {
			first = list[p : p+n]
		}
		p += n
	}
	return first, nil
}

// ValidJA4 reports whether s matches the canonical 36-byte JA4 format:
// <proto:t|q|d><ver:2><sni:d|i><ciphers:02d><exts:02d><alpn:2>_<12hex>_<12hex>.
func ValidJA4(s string) bool {
	if len(s) != ja4Length {
		return false
	}
	switch s[0] {
	case 't', 'q', 'd':
	default:
		return false
	}
	switch s[1:3] {
	case "13", "12", "11", "10", "s3", "s2", "00":
	default:
		return false
	}
	if s[3] != 'd' && s[3] != 'i' {
		return false
	}
	if !isASCIIDigit(s[4]) || !isASCIIDigit(s[5]) || !isASCIIDigit(s[6]) || !isASCIIDigit(s[7]) {
		return false
	}
	if !isASCIIAlnum(s[8]) || !isASCIIAlnum(s[9]) {
		return false
	}
	if s[10] != '_' || s[23] != '_' {
		return false
	}
	for i := 11; i < 23; i++ {
		if !isLowerHex(s[i]) {
			return false
		}
	}
	for i := 24; i < 36; i++ {
		if !isLowerHex(s[i]) {
			return false
		}
	}
	return true
}

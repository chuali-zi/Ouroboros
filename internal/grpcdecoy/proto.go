package grpcdecoy

import (
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

const (
	// MaxGRPCMessageBytes bounds a single length-prefixed gRPC message payload (64 KiB).
	MaxGRPCMessageBytes = 64 << 10

	// MaxProtoDepth bounds recursive Protobuf embedded message inspection depth.
	MaxProtoDepth = 4

	// MaxProtoStrings bounds total strings extracted from a single Protobuf payload.
	MaxProtoStrings = 64

	// MaxProtoStringLen bounds any individual extracted UTF-8 string length (4 KiB).
	MaxProtoStringLen = 4096

	// maxProtoFieldVisits bounds total Protobuf fields scanned per extraction call.
	maxProtoFieldVisits = 512

	// maxProtoFieldNum is the maximum legal Protobuf field number (2^29 - 1).
	maxProtoFieldNum = (1 << 29) - 1
)

// EncodeGRPCMessage frames payload with the 5-byte gRPC Length-Prefixed-Message
// header: [Compressed-Flag: 1 byte][Message-Length: 4 bytes big-endian][Payload].
func EncodeGRPCMessage(payload []byte, compressed bool) []byte {
	out := make([]byte, 5+len(payload))
	if compressed {
		out[0] = 1
	}
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

// DecodeGRPCMessage parses one 5-byte gRPC Length-Prefixed-Message from raw.
// It checks the declared 4-byte length against maxLen (capped at MaxGRPCMessageBytes)
// before slicing and NEVER decompresses compressed frames (anti-compression-bomb).
func DecodeGRPCMessage(raw []byte, maxLen int) (payload []byte, compressed bool, consumed int, err error) {
	if maxLen <= 0 || maxLen > MaxGRPCMessageBytes {
		maxLen = MaxGRPCMessageBytes
	}
	if len(raw) < 5 {
		return nil, false, 0, ErrTruncated
	}
	compressed = raw[0] != 0
	msgLen := binary.BigEndian.Uint32(raw[1:5])
	if msgLen > uint32(maxLen) {
		return nil, compressed, 5, fmt.Errorf("%w: %d > %d", ErrMessageTooLarge, msgLen, maxLen)
	}
	if uint64(len(raw)-5) < uint64(msgLen) {
		return nil, compressed, 0, ErrTruncated
	}
	end := 5 + int(msgLen)
	if msgLen == 0 {
		return nil, compressed, end, nil
	}
	cp := make([]byte, int(msgLen))
	copy(cp, raw[5:end])
	return cp, compressed, end, nil
}

// AppendVarint appends an unsigned base-128 Protobuf varint to dst.
func AppendVarint(dst []byte, v uint64) []byte {
	return binary.AppendUvarint(dst, v)
}

// AppendVarintField appends a Protobuf wire-type 0 (varint) field to dst.
func AppendVarintField(dst []byte, fieldNum uint32, v uint64) []byte {
	if fieldNum == 0 {
		return dst
	}
	dst = AppendVarint(dst, uint64(fieldNum)<<3)
	return AppendVarint(dst, v)
}

// AppendString appends a Protobuf wire-type 2 (length-delimited) string field to dst.
func AppendString(dst []byte, fieldNum uint32, s string) []byte {
	if fieldNum == 0 {
		return dst
	}
	dst = AppendVarint(dst, (uint64(fieldNum)<<3)|2)
	dst = AppendVarint(dst, uint64(len(s)))
	return append(dst, s...)
}

// AppendMessage appends a Protobuf wire-type 2 (length-delimited) embedded message field to dst.
func AppendMessage(dst []byte, fieldNum uint32, msg []byte) []byte {
	if fieldNum == 0 {
		return dst
	}
	dst = AppendVarint(dst, (uint64(fieldNum)<<3)|2)
	dst = AppendVarint(dst, uint64(len(msg)))
	return append(dst, msg...)
}

// ExtractProtoStrings recursively extracts bounded, clean UTF-8 strings from raw
// Protobuf wire bytes without requiring a compiled .proto schema. Depth is capped
// at MaxProtoDepth (4), total strings at MaxProtoStrings (64), and individual
// string length at MaxProtoStringLen (4096).
func ExtractProtoStrings(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, 8)
	visits := 0
	extractProtoStringsDepth(raw, 1, &visits, &out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractProtoStringsDepth(raw []byte, depth int, visits *int, out *[]string) {
	if depth > MaxProtoDepth || len(raw) == 0 || len(*out) >= MaxProtoStrings {
		return
	}
	pos := 0
	for pos < len(raw) && len(*out) < MaxProtoStrings && *visits < maxProtoFieldVisits {
		*visits++
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > maxProtoFieldNum {
			return
		}
		switch wireType {
		case 0: // Varint
			_, vn := binary.Uvarint(raw[pos:])
			if vn <= 0 {
				return
			}
			pos += vn
		case 1: // 64-bit fixed
			if pos+8 > len(raw) {
				return
			}
			pos += 8
		case 2: // Length-delimited (string, bytes, embedded message, packed repeated)
			length, ln := binary.Uvarint(raw[pos:])
			if ln <= 0 {
				return
			}
			pos += ln
			if length > uint64(len(raw)-pos) {
				return
			}
			chunk := raw[pos : pos+int(length)]
			pos += int(length)
			if len(chunk) == 0 {
				continue
			}

			before := len(*out)
			if depth < MaxProtoDepth && len(chunk) >= 2 && looksLikeProtoMessage(chunk) {
				extractProtoStringsDepth(chunk, depth+1, visits, out)
			}
			// If nested parsing yielded no strings, emit chunk itself when it is clean UTF-8.
			if len(*out) == before && len(*out) < MaxProtoStrings && isCleanUTF8(chunk) {
				*out = append(*out, string(chunk))
			}
		case 5: // 32-bit fixed
			if pos+4 > len(raw) {
				return
			}
			pos += 4
		default:
			// Wire types 3/4 (deprecated groups) or 6/7 (invalid) terminate scanning safely.
			return
		}
	}
}

// looksLikeProtoMessage reports whether raw parses cleanly from byte 0 to len(raw)
// as a sequence of valid Protobuf wire fields (wire types 0, 1, 2, 5).
func looksLikeProtoMessage(raw []byte) bool {
	if len(raw) < 2 {
		return false
	}
	pos := 0
	fields := 0
	for pos < len(raw) && fields < 64 {
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			return false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > maxProtoFieldNum {
			return false
		}
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(raw[pos:])
			if vn <= 0 {
				return false
			}
			pos += vn
		case 1:
			if pos+8 > len(raw) {
				return false
			}
			pos += 8
		case 2:
			length, ln := binary.Uvarint(raw[pos:])
			if ln <= 0 {
				return false
			}
			pos += ln
			if length > uint64(len(raw)-pos) {
				return false
			}
			pos += int(length)
		case 5:
			if pos+4 > len(raw) {
				return false
			}
			pos += 4
		default:
			return false
		}
		fields++
	}
	return pos == len(raw) && fields > 0
}

func isCleanUTF8(b []byte) bool {
	if len(b) == 0 || len(b) > MaxProtoStringLen || !utf8.Valid(b) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			return false
		}
		if c == 0x7f {
			return false
		}
	}
	return true
}

// --- Standard gRPC Health & Server Reflection Protobuf Codecs ---

// encodeHealthCheckServing returns HealthCheckResponse{status = SERVING(1)}.
func encodeHealthCheckServing() []byte {
	return AppendVarintField(nil, 1, 1) // 0x08 0x01
}

// encodeHealthListResponse encodes HealthListResponse{statuses: map<string, HealthCheckResponse>}.
func encodeHealthListResponse(services []string) []byte {
	serving := encodeHealthCheckServing()
	out := make([]byte, 0, len(services)*48)
	for _, svc := range services {
		var entry []byte
		entry = AppendString(entry, 1, svc)
		entry = AppendMessage(entry, 2, serving)
		out = AppendMessage(out, 1, entry)
	}
	return out
}

type reflectionReqKind uint8

const (
	reflectionListServices reflectionReqKind = iota
	reflectionDescriptorQuery
)

func parseReflectionRequestKind(raw []byte) reflectionReqKind {
	if len(raw) == 0 {
		return reflectionListServices
	}
	pos := 0
	hasList := false
	hasDescriptor := false
	for visits := 0; pos < len(raw) && visits < maxProtoFieldVisits; visits++ {
		tag, n := binary.Uvarint(raw[pos:])
		if n <= 0 {
			break
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > maxProtoFieldNum {
			break
		}
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(raw[pos:])
			if vn <= 0 {
				return reflectionListServices
			}
			pos += vn
		case 1:
			if pos+8 > len(raw) {
				return reflectionListServices
			}
			pos += 8
		case 2:
			length, ln := binary.Uvarint(raw[pos:])
			if ln <= 0 {
				return reflectionListServices
			}
			pos += ln
			if length > uint64(len(raw)-pos) {
				return reflectionListServices
			}
			pos += int(length)
			switch fieldNum {
			case 7: // list_services
				hasList = true
			case 3, 4, 5, 6: // file_by_filename, file_containing_symbol, file_containing_extension, all_extension_numbers_of_type
				hasDescriptor = true
			}
		case 5:
			if pos+4 > len(raw) {
				return reflectionListServices
			}
			pos += 4
		default:
			return reflectionListServices
		}
	}
	if hasList {
		return reflectionListServices
	}
	if hasDescriptor {
		return reflectionDescriptorQuery
	}
	return reflectionListServices
}

// encodeReflectionListServices builds ServerReflectionResponse with field 1 = valid_host
// and field 6 = list_services_response (zero attacker input reflection).
func encodeReflectionListServices(validHost string, services []string) []byte {
	var listResp []byte
	for _, svc := range services {
		svcMsg := AppendString(nil, 1, svc)
		listResp = AppendMessage(listResp, 1, svcMsg)
	}
	var resp []byte
	if validHost != "" {
		resp = AppendString(resp, 1, validHost)
	}
	resp = AppendMessage(resp, 6, listResp)
	return resp
}

// encodeReflectionError builds ServerReflectionResponse with field 1 = valid_host
// and field 7 = ErrorResponse{error_code, error_message}.
func encodeReflectionError(validHost string, code int32, msg string) []byte {
	var errResp []byte
	errResp = AppendVarintField(errResp, 1, uint64(uint32(code)))
	if msg != "" {
		errResp = AppendString(errResp, 2, msg)
	}
	var resp []byte
	if validHost != "" {
		resp = AppendString(resp, 1, validHost)
	}
	resp = AppendMessage(resp, 7, errResp)
	return resp
}

// --- World-Branded Synthetic Service Protobuf Responses ---

func encodeTokenServiceResponse(token, principal, scope, issuer string) []byte {
	var resp []byte
	resp = AppendString(resp, 1, token)
	resp = AppendString(resp, 2, "Bearer")
	resp = AppendVarintField(resp, 3, 3600)
	resp = AppendString(resp, 4, principal)
	resp = AppendString(resp, 5, scope)
	resp = AppendString(resp, 6, issuer)
	return resp
}

func encodeVaultServiceResponse(secretID, secretValue, version, region, owner string) []byte {
	var resp []byte
	resp = AppendString(resp, 1, secretID)
	resp = AppendString(resp, 2, secretValue)
	resp = AppendString(resp, 3, version)
	resp = AppendString(resp, 4, region)
	resp = AppendString(resp, 5, owner)
	return resp
}

func encodeLedgerServiceResponse(accountID, service, apiToken, region, ledgerDomain, tier string) []byte {
	var acct []byte
	acct = AppendString(acct, 1, accountID)
	acct = AppendString(acct, 2, service)
	acct = AppendString(acct, 3, apiToken)
	acct = AppendString(acct, 4, region)
	acct = AppendString(acct, 5, "ACTIVE")

	var resp []byte
	resp = AppendMessage(resp, 1, acct)
	resp = AppendString(resp, 2, ledgerDomain)
	resp = AppendString(resp, 3, tier)
	return resp
}

// Package redisdecoy implements a pure-Go, zero-dependency Redis RESP2/RESP3
// deception listener with strict pre-allocation wire bounds, deterministic
// world-branded keyspace emulation, progressive tarpit delays, and callback-based
// HoneyToken verification and minting.
package redisdecoy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultMaxConns              = 64 // clamp 1..512
	MaxConnsUpperBound           = 512
	DefaultIdleTimeout           = 15 * time.Second
	DefaultConnMaxDuration       = 60 * time.Second
	DefaultMaxCommands           = 128 // clamp 1..1024
	MaxCommandsUpperBound        = 1024
	MaxArgs                      = 64
	MaxLineBytes                 = 4 << 10
	MaxBulkBytes                 = 16 << 10
	MaxTotalCommandBytes         = 32 << 10
	DefaultTokenChannel    uint8 = 16 // matches scene.ChannelRedis
	DefaultRedisVersion          = "7.2.5"

	maxEmptyLines = 8
	maxGlobLen    = 256
)

var (
	// ErrProtocol indicates a malformed, truncated, or unsafe RESP/inline frame.
	ErrProtocol = errors.New("redisdecoy: malformed RESP frame")

	// ErrCommandTooLarge indicates a line, bulk string, or total command exceeding bounds.
	ErrCommandTooLarge = errors.New("redisdecoy: command exceeds bounds")

	// ErrTooManyArgs indicates a command argument count exceeding MaxArgs.
	ErrTooManyArgs = errors.New("redisdecoy: argument count exceeds MaxArgs")
)

// Field represents a RESP map/array entry whose value is already RESP-encoded.
type Field struct {
	Key   string
	Value []byte
}

// KV represents a string key-value pair encoded as a RESP2 flat array or RESP3 map.
type KV struct {
	Key   string
	Value string
}

// ReadCommand reads one Redis RESP2/RESP3 multibulk array or inline command
// from br while strictly enforcing MaxArgs, MaxLineBytes, MaxBulkBytes, and
// MaxTotalCommandBytes prior to allocating command buffers.
//
// It skips at most 8 consecutive empty inline lines and returns io.EOF when
// the stream closes cleanly between commands.
func ReadCommand(br *bufio.Reader) (args []string, bytesRead int, err error) {
	if br == nil {
		return nil, 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}

	var lineScratch [256]byte
	emptyLines := 0

	for {
		remaining := MaxTotalCommandBytes - bytesRead
		if remaining <= 0 {
			return nil, bytesRead, fmt.Errorf("%w: command exceeds %d bytes", ErrCommandTooLarge, MaxTotalCommandBytes)
		}
		lineLimit := min(MaxLineBytes, remaining)

		line, n, lerr := readLineBounded(br, lineScratch[:0], lineLimit)
		bytesRead += n
		if lerr != nil {
			if errors.Is(lerr, io.EOF) && n == 0 {
				return nil, bytesRead, io.EOF
			}
			return nil, bytesRead, lerr
		}

		// Strip trailing '\n' (and one optional preceding '\r').
		hasCRLF := len(line) >= 2 && line[len(line)-2] == '\r'
		trimmed := line[:len(line)-1]
		if hasCRLF {
			trimmed = trimmed[:len(trimmed)-1]
		}

		// Multibulk RESP array: *<count>\r\n
		if len(trimmed) > 0 && trimmed[0] == '*' {
			if !hasCRLF {
				return nil, bytesRead, fmt.Errorf("%w: RESP array header missing CRLF", ErrProtocol)
			}
			return readMultibulk(br, trimmed[1:], bytesRead, lineScratch[:0])
		}

		// Inline command: reject NUL, control characters, and non-UTF-8 binary garbage.
		if !validInlineLine(trimmed) {
			return nil, bytesRead, fmt.Errorf("%w: invalid control or binary byte in inline command", ErrProtocol)
		}

		parsed, perr := splitInlineArgs(trimmed)
		if perr != nil {
			return nil, bytesRead, perr
		}
		if len(parsed) == 0 {
			emptyLines++
			if emptyLines > maxEmptyLines {
				return nil, bytesRead, fmt.Errorf("%w: too many consecutive empty lines", ErrProtocol)
			}
			continue
		}
		return parsed, bytesRead, nil
	}
}

func readMultibulk(br *bufio.Reader, countBytes []byte, bytesRead int, lineScratch []byte) ([]string, int, error) {
	argc, err := parseNonNegBoundedInt(countBytes, ErrTooManyArgs)
	if err != nil {
		return nil, bytesRead, err
	}
	if argc == 0 {
		return nil, bytesRead, fmt.Errorf("%w: empty RESP array", ErrProtocol)
	}
	if argc > MaxArgs {
		return nil, bytesRead, fmt.Errorf("%w: %d > %d", ErrTooManyArgs, argc, MaxArgs)
	}

	args := make([]string, 0, argc)
	var bulkScratch [256]byte

	for i := 0; i < argc; i++ {
		remaining := MaxTotalCommandBytes - bytesRead
		if remaining <= 0 {
			return nil, bytesRead, fmt.Errorf("%w: total command exceeds %d bytes", ErrCommandTooLarge, MaxTotalCommandBytes)
		}
		lineLimit := min(MaxLineBytes, remaining)

		hdr, n, lerr := readLineBounded(br, lineScratch[:0], lineLimit)
		bytesRead += n
		if lerr != nil {
			if errors.Is(lerr, io.EOF) {
				return nil, bytesRead, fmt.Errorf("%w: unexpected EOF in bulk header", ErrProtocol)
			}
			return nil, bytesRead, lerr
		}
		if len(hdr) < 4 || hdr[0] != '$' || hdr[len(hdr)-2] != '\r' || hdr[len(hdr)-1] != '\n' {
			return nil, bytesRead, fmt.Errorf("%w: expected bulk string header", ErrProtocol)
		}

		bulkLen, perr := parseNonNegBoundedInt(hdr[1:len(hdr)-2], ErrCommandTooLarge)
		if perr != nil {
			return nil, bytesRead, perr
		}
		if bulkLen > MaxBulkBytes {
			return nil, bytesRead, fmt.Errorf("%w: bulk length %d > %d", ErrCommandTooLarge, bulkLen, MaxBulkBytes)
		}

		need := bulkLen + 2
		if need > MaxTotalCommandBytes-bytesRead {
			return nil, bytesRead, fmt.Errorf("%w: bulk payload exceeds MaxTotalCommandBytes (%d)", ErrCommandTooLarge, MaxTotalCommandBytes)
		}

		var buf []byte
		if need <= len(bulkScratch) {
			buf = bulkScratch[:need]
		} else {
			buf = make([]byte, need)
		}

		m, rerr := io.ReadFull(br, buf)
		bytesRead += m
		if rerr != nil {
			return nil, bytesRead, fmt.Errorf("%w: truncated bulk string: %v", ErrProtocol, rerr)
		}
		if buf[bulkLen] != '\r' || buf[bulkLen+1] != '\n' {
			return nil, bytesRead, fmt.Errorf("%w: bulk string missing trailing CRLF", ErrProtocol)
		}

		args = append(args, string(buf[:bulkLen]))
	}

	return args, bytesRead, nil
}

// readLineBounded reads up to maxLen bytes ending with '\n' without ever
// buffering or allocating beyond maxLen.
func readLineBounded(br *bufio.Reader, dst []byte, maxLen int) ([]byte, int, error) {
	if maxLen <= 0 {
		return nil, 0, fmt.Errorf("%w: line limit exhausted", ErrCommandTooLarge)
	}
	n := 0
	for n < maxLen {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if n == 0 {
					return nil, 0, io.EOF
				}
				return dst, n, fmt.Errorf("%w: unterminated line at EOF", ErrProtocol)
			}
			return dst, n, err
		}
		dst = append(dst, b)
		n++
		if b == '\n' {
			return dst, n, nil
		}
	}
	return dst, n, fmt.Errorf("%w: line exceeds %d bytes", ErrCommandTooLarge, maxLen)
}

func parseNonNegBoundedInt(raw []byte, overflowErr error) (int, error) {
	if len(raw) == 0 {
		return 0, fmt.Errorf("%w: empty integer", ErrProtocol)
	}
	if raw[0] == '-' {
		// Negative array or bulk length is invalid for client commands.
		for i := 1; i < len(raw); i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return 0, fmt.Errorf("%w: invalid integer", ErrProtocol)
			}
		}
		return 0, fmt.Errorf("%w: negative length not allowed", ErrProtocol)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%w: non-digit in length", ErrProtocol)
		}
	}
	// Avoid overflowing int on very long digit sequences.
	v, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("%w: integer length overflow", overflowErr)
		}
		return 0, fmt.Errorf("%w: invalid integer", ErrProtocol)
	}
	if v > int64(MaxTotalCommandBytes) {
		// Caller will also apply tighter specific cap, but clamp-check avoids int32 truncation.
		return int(MaxTotalCommandBytes) + 1, nil
	}
	return int(v), nil
}

func validInlineLine(line []byte) bool {
	if !utf8.Valid(line) {
		return false
	}
	for _, b := range line {
		if b == 0x00 || b == 0x7f || (b < 0x20 && b != '\t') {
			return false
		}
	}
	return true
}

func splitInlineArgs(line []byte) ([]string, error) {
	var args []string
	i := 0
	n := len(line)

	for i < n {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		if len(args) >= MaxArgs {
			return nil, fmt.Errorf("%w: inline command exceeds %d arguments", ErrTooManyArgs, MaxArgs)
		}

		c := line[i]
		if c == '"' || c == '\'' {
			quote := c
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				ch := line[i]
				if ch == '\\' && i+1 < n {
					next := line[i+1]
					if quote == '"' {
						switch next {
						case 'n':
							sb.WriteByte('\n')
						case 'r':
							sb.WriteByte('\r')
						case 't':
							sb.WriteByte('\t')
						case '"', '\\':
							sb.WriteByte(next)
						default:
							sb.WriteByte(next)
						}
						i += 2
						continue
					}
					if next == '\'' || next == '\\' {
						sb.WriteByte(next)
						i += 2
						continue
					}
				}
				if ch == quote {
					closed = true
					i++
					break
				}
				sb.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("%w: unterminated quoted argument", ErrProtocol)
			}
			if i < n && line[i] != ' ' && line[i] != '\t' {
				return nil, fmt.Errorf("%w: unexpected character after closing quote", ErrProtocol)
			}
			args = append(args, sb.String())
			continue
		}

		start := i
		for i < n && line[i] != ' ' && line[i] != '\t' {
			if line[i] == '"' || line[i] == '\'' {
				return nil, fmt.Errorf("%w: unexpected quote inside unquoted argument", ErrProtocol)
			}
			i++
		}
		args = append(args, string(line[start:i]))
	}

	return args, nil
}

// sanitizeSingleLine strips CR, LF, and NUL so simple strings and errors can
// never break RESP wire framing.
func sanitizeSingleLine(s string) string {
	if !strings.ContainsAny(s, "\r\n\x00") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\r', '\n', 0x00:
			b.WriteByte(' ')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// EncodeSimpleString encodes a RESP simple string (+<msg>\r\n).
func EncodeSimpleString(s string) []byte {
	clean := sanitizeSingleLine(s)
	out := make([]byte, 0, len(clean)+3)
	out = append(out, '+')
	out = append(out, clean...)
	out = append(out, '\r', '\n')
	return out
}

// EncodeError encodes a RESP error reply (-<msg>\r\n).
func EncodeError(msg string) []byte {
	clean := sanitizeSingleLine(msg)
	out := make([]byte, 0, len(clean)+3)
	out = append(out, '-')
	out = append(out, clean...)
	out = append(out, '\r', '\n')
	return out
}

// EncodeInteger encodes a RESP integer reply (:<n>\r\n).
func EncodeInteger(n int64) []byte {
	out := make([]byte, 0, 24)
	out = append(out, ':')
	out = strconv.AppendInt(out, n, 10)
	out = append(out, '\r', '\n')
	return out
}

// EncodeBulkString encodes a RESP bulk string ($<len>\r\n<s>\r\n).
func EncodeBulkString(s string) []byte {
	out := make([]byte, 0, len(s)+16)
	out = append(out, '$')
	out = strconv.AppendInt(out, int64(len(s)), 10)
	out = append(out, '\r', '\n')
	out = append(out, s...)
	out = append(out, '\r', '\n')
	return out
}

// EncodeNull encodes a RESP2 null bulk string ($-1\r\n) or RESP3 null (_\r\n).
func EncodeNull(proto int) []byte {
	if proto >= 3 {
		return []byte("_\r\n")
	}
	return []byte("$-1\r\n")
}

// EncodeArray encodes a RESP array (*<N>\r\n...) of pre-encoded elements.
func EncodeArray(items [][]byte) []byte {
	size := 16
	for _, it := range items {
		size += len(it)
	}
	out := make([]byte, 0, size)
	out = append(out, '*')
	out = strconv.AppendInt(out, int64(len(items)), 10)
	out = append(out, '\r', '\n')
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

// EncodeBulkArray encodes a RESP array of bulk strings.
func EncodeBulkArray(items []string) []byte {
	size := 16
	for _, s := range items {
		size += len(s) + 12
	}
	out := make([]byte, 0, size)
	out = append(out, '*')
	out = strconv.AppendInt(out, int64(len(items)), 10)
	out = append(out, '\r', '\n')
	for _, s := range items {
		out = append(out, '$')
		out = strconv.AppendInt(out, int64(len(s)), 10)
		out = append(out, '\r', '\n')
		out = append(out, s...)
		out = append(out, '\r', '\n')
	}
	return out
}

// EncodeMap encodes key-value fields with pre-encoded values as a RESP3 map
// (%<N>\r\n...) when proto >= 3, or a RESP2 flat array (*<2N>\r\n...) otherwise.
func EncodeMap(proto int, fields []Field) []byte {
	size := 16
	for _, f := range fields {
		size += len(f.Key) + len(f.Value) + 12
	}
	out := make([]byte, 0, size)
	if proto >= 3 {
		out = append(out, '%')
		out = strconv.AppendInt(out, int64(len(fields)), 10)
	} else {
		out = append(out, '*')
		out = strconv.AppendInt(out, int64(len(fields)*2), 10)
	}
	out = append(out, '\r', '\n')
	for _, f := range fields {
		out = append(out, '$')
		out = strconv.AppendInt(out, int64(len(f.Key)), 10)
		out = append(out, '\r', '\n')
		out = append(out, f.Key...)
		out = append(out, '\r', '\n')
		out = append(out, f.Value...)
	}
	return out
}

// EncodeKVMap encodes string key-value pairs as a RESP3 map (%<N>\r\n...) when
// proto >= 3, or a RESP2 flat array (*<2N>\r\n...) otherwise.
func EncodeKVMap(proto int, pairs []KV) []byte {
	size := 16
	for _, p := range pairs {
		size += len(p.Key) + len(p.Value) + 24
	}
	out := make([]byte, 0, size)
	if proto >= 3 {
		out = append(out, '%')
		out = strconv.AppendInt(out, int64(len(pairs)), 10)
	} else {
		out = append(out, '*')
		out = strconv.AppendInt(out, int64(len(pairs)*2), 10)
	}
	out = append(out, '\r', '\n')
	for _, p := range pairs {
		out = append(out, '$')
		out = strconv.AppendInt(out, int64(len(p.Key)), 10)
		out = append(out, '\r', '\n')
		out = append(out, p.Key...)
		out = append(out, '\r', '\n')
		out = append(out, '$')
		out = strconv.AppendInt(out, int64(len(p.Value)), 10)
		out = append(out, '\r', '\n')
		out = append(out, p.Value...)
		out = append(out, '\r', '\n')
	}
	return out
}

// matchGlob performs bounded, non-backtracking Redis glob matching supporting
// '*', '?', character classes '[...]' (with '^' negation and 'a-z' ranges),
// and '\' escapes. Time complexity is strictly O(len(pattern) * len(str)).
func matchGlob(pattern, str string) bool {
	if len(pattern) > maxGlobLen || len(str) > maxGlobLen {
		return false
	}
	if pattern == "*" {
		return true
	}

	n := len(str)
	var dpBuf [maxGlobLen + 1]bool
	var nextBuf [maxGlobLen + 1]bool
	dp := dpBuf[:n+1]
	next := nextBuf[:n+1]
	dp[0] = true

	for pi := 0; pi < len(pattern); {
		p := pattern[pi]
		switch p {
		case '*':
			// Collapse consecutive '*' to keep DP minimal.
			for pi+1 < len(pattern) && pattern[pi+1] == '*' {
				pi++
			}
			for j := 1; j <= n; j++ {
				if dp[j-1] {
					dp[j] = true
				}
			}
			pi++
		case '?':
			next[0] = false
			for j := 1; j <= n; j++ {
				next[j] = dp[j-1]
			}
			copy(dp, next)
			pi++
		case '[':
			closeIdx := findGlobClassEnd(pattern, pi+1)
			if closeIdx < 0 {
				// Unclosed '[' matches literal '[' in Redis glob semantics.
				next[0] = false
				for j := 1; j <= n; j++ {
					next[j] = dp[j-1] && str[j-1] == '['
				}
				copy(dp, next)
				pi++
				continue
			}
			cls := pattern[pi+1 : closeIdx]
			next[0] = false
			for j := 1; j <= n; j++ {
				next[j] = dp[j-1] && matchCharClass(cls, str[j-1])
			}
			copy(dp, next)
			pi = closeIdx + 1
		case '\\':
			var lit byte
			if pi+1 < len(pattern) {
				lit = pattern[pi+1]
				pi += 2
			} else {
				lit = '\\'
				pi++
			}
			next[0] = false
			for j := 1; j <= n; j++ {
				next[j] = dp[j-1] && str[j-1] == lit
			}
			copy(dp, next)
		default:
			next[0] = false
			for j := 1; j <= n; j++ {
				next[j] = dp[j-1] && str[j-1] == p
			}
			copy(dp, next)
			pi++
		}
	}

	return dp[n]
}

func findGlobClassEnd(pattern string, start int) int {
	for i := start; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			i++
			continue
		}
		if pattern[i] == ']' {
			return i
		}
	}
	return -1
}

func matchCharClass(cls string, c byte) bool {
	if cls == "" {
		return false
	}
	neg := false
	if cls[0] == '^' {
		neg = true
		cls = cls[1:]
	}
	matched := false
	for i := 0; i < len(cls); i++ {
		lo := cls[i]
		if lo == '\\' && i+1 < len(cls) {
			i++
			lo = cls[i]
		}
		if i+2 < len(cls) && cls[i+1] == '-' {
			hi := cls[i+2]
			if hi == '\\' && i+3 < len(cls) {
				hi = cls[i+3]
				i += 3
			} else {
				i += 2
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			if c >= lo && c <= hi {
				matched = true
			}
			continue
		}
		if c == lo {
			matched = true
		}
	}
	if neg {
		return !matched
	}
	return matched
}

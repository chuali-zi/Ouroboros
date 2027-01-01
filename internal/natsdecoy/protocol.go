// Package natsdecoy implements a pure-Go NATS and JetStream wire-protocol
// decoy listener using only the Go standard library and internal/scene.
// It performs zero persistence, zero outbound network connections, and zero
// cross-connection or same-connection message fan-out.
package natsdecoy

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	DefaultListenPort      = 4222
	DefaultTokenChannel    = uint8(40) // scene.ChannelNATS
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 64
	DefaultMaxCommands     = 128
	MaxCommandsUpperBound  = 128
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second

	MaxLineBytes    = 8 << 10  // 8 KiB maximum wire control line (incl. CRLF)
	MaxPayloadBytes = 64 << 10 // 64 KiB maximum PUB/HPUB total payload bytes

	maxSubjectBytes    = 128
	maxSIDBytes        = 32
	maxQueueGroupBytes = 128
	maxUnsubMsgs       = 1 << 30
)

var (
	ErrLineTooLong      = errors.New("natsdecoy: protocol line exceeds maximum length")
	ErrPayloadTooLarge  = errors.New("natsdecoy: payload exceeds maximum size")
	ErrInvalidCommand   = errors.New("natsdecoy: invalid protocol operation")
	ErrTruncatedPayload = errors.New("natsdecoy: truncated payload")
)

var (
	wireOK             = []byte("+OK\r\n")
	wirePong           = []byte("PONG\r\n")
	wireErrUnknownOp   = []byte("-ERR 'Unknown Protocol Operation'\r\n")
	wireErrLineTooLong = []byte("-ERR 'Maximum Control Line Exceeded'\r\n")
	wireErrMaxPayload  = []byte("-ERR 'Maximum Payload Violation'\r\n")
)

// ValidSubject validates a NATS subject or subscription pattern without regular
// expressions. Subjects must be non-empty, <= 128 bytes of printable
// non-whitespace ASCII, and contain no empty dot-delimited tokens. When
// allowWildcards is true, '*' is permitted only as a full single token and '>'
// is permitted only as the final full token.
func ValidSubject(s string, allowWildcards bool) bool {
	if len(s) == 0 || len(s) > maxSubjectBytes {
		return false
	}
	tokStart := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			c := s[i]
			if c < 0x21 || c > 0x7e {
				return false
			}
			continue
		}
		tokLen := i - tokStart
		if tokLen == 0 {
			return false
		}
		tok := s[tokStart:i]
		switch tok {
		case "*":
			if !allowWildcards {
				return false
			}
		case ">":
			if !allowWildcards || i != len(s) {
				return false
			}
		default:
			for j := 0; j < len(tok); j++ {
				if tok[j] == '*' || tok[j] == '>' {
					return false
				}
			}
		}
		tokStart = i + 1
	}
	return true
}

// MatchSubject reports whether a NATS subscription pattern matches a concrete
// subject using zero-allocation, zero-regex token matching ('*' matches one
// token, trailing '>' matches one or more remaining tokens).
func MatchSubject(pattern, subject string) bool {
	if !ValidSubject(pattern, true) || !ValidSubject(subject, false) {
		return false
	}
	pi, si := 0, 0
	for {
		pEnd := pi
		for pEnd < len(pattern) && pattern[pEnd] != '.' {
			pEnd++
		}
		pTok := pattern[pi:pEnd]

		sEnd := si
		for sEnd < len(subject) && subject[sEnd] != '.' {
			sEnd++
		}
		sTok := subject[si:sEnd]

		if pTok == ">" {
			return true
		}
		if pTok != "*" && pTok != sTok {
			return false
		}

		pDone := pEnd == len(pattern)
		sDone := sEnd == len(subject)
		if pDone && sDone {
			return true
		}
		if pDone || sDone {
			return false
		}
		pi = pEnd + 1
		si = sEnd + 1
	}
}

// validSID validates a NATS subscription identifier against the strict whitelist
// [A-Za-z0-9_-]{1,32} to prevent CRLF or token injection in server MSG headers.
func validSID(s string) bool {
	if len(s) == 0 || len(s) > maxSIDBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validQueueGroup(s string) bool {
	if len(s) == 0 || len(s) > maxQueueGroupBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

type commandKind uint8

const (
	cmdUnknown commandKind = iota
	cmdConnect
	cmdPing
	cmdPong
	cmdSub
	cmdUnsub
	cmdPub
	cmdHPub
)

type parsedCommand struct {
	kind        commandKind
	connectJSON []byte // sub-slice of raw line for CONNECT; caller clears line
	subject     string
	queue       string
	replyTo     string
	sid         string
	maxMsgs     int
	hasMaxMsgs  bool
	headerBytes int
	totalBytes  int
}

// readProtocolLine reads a single CRLF-terminated control line from br,
// enforcing maxBytes BEFORE decoding to prevent unbounded buffering / OOM.
// The returned slice omits the trailing CRLF. On any error, buffered bytes
// are cleared before returning.
func readProtocolLine(br *bufio.Reader, maxBytes int) ([]byte, int, error) {
	if maxBytes <= 0 || maxBytes > MaxLineBytes {
		maxBytes = MaxLineBytes
	}
	buf := make([]byte, 0, 128)
	bytesRead := 0
	for {
		b, err := br.ReadByte()
		if err != nil {
			clear(buf)
			if errors.Is(err, io.EOF) {
				if bytesRead == 0 {
					return nil, 0, io.EOF
				}
				return nil, bytesRead, io.ErrUnexpectedEOF
			}
			return nil, bytesRead, err
		}
		bytesRead++
		if bytesRead > maxBytes {
			clear(buf)
			return nil, bytesRead, ErrLineTooLong
		}
		if b == '\n' {
			if len(buf) == 0 || buf[len(buf)-1] != '\r' {
				clear(buf)
				return nil, bytesRead, ErrInvalidCommand
			}
			line := buf[:len(buf)-1]
			if bytes.IndexByte(line, '\r') >= 0 {
				clear(buf)
				return nil, bytesRead, ErrInvalidCommand
			}
			return line, bytesRead, nil
		}
		buf = append(buf, b)
	}
}

// readBoundedPayload validates 0 <= headerBytes <= totalBytes <= MaxPayloadBytes
// BEFORE allocating any buffer, then reads totalBytes plus the required
// trailing CRLF. On any error, any allocated bytes are cleared immediately.
func readBoundedPayload(br *bufio.Reader, headerBytes, totalBytes int) ([]byte, int, error) {
	if totalBytes > MaxPayloadBytes || headerBytes > MaxPayloadBytes {
		return nil, 0, ErrPayloadTooLarge
	}
	if headerBytes < 0 || totalBytes < 0 || headerBytes > totalBytes {
		return nil, 0, ErrInvalidCommand
	}

	var payload []byte
	totalRead := 0
	if totalBytes > 0 {
		payload = make([]byte, totalBytes)
		n, err := io.ReadFull(br, payload)
		totalRead += n
		if err != nil {
			clear(payload)
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, totalRead, ErrTruncatedPayload
			}
			return nil, totalRead, err
		}
	}

	var crlf [2]byte
	n, err := io.ReadFull(br, crlf[:])
	totalRead += n
	if err != nil {
		clear(payload)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, totalRead, ErrTruncatedPayload
		}
		return nil, totalRead, err
	}
	if crlf[0] != '\r' || crlf[1] != '\n' {
		clear(payload)
		return nil, totalRead, ErrInvalidCommand
	}
	return payload, totalRead, nil
}

// parseCommandLine decodes a single NATS client control line (without trailing CRLF).
// It validates payload bounds before any payload allocation and returns
// closeOnErr=true when framing may be desynchronized (e.g., invalid PUB/HPUB).
func parseCommandLine(line []byte) (cmd parsedCommand, closeOnErr bool, err error) {
	if len(line) == 0 {
		return parsedCommand{}, false, ErrInvalidCommand
	}
	// Reject leading whitespace or control characters in the command verb.
	if line[0] == ' ' || line[0] == '\t' {
		return parsedCommand{}, false, ErrInvalidCommand
	}

	verbEnd := 0
	for verbEnd < len(line) && line[verbEnd] != ' ' && line[verbEnd] != '\t' {
		verbEnd++
	}
	verbBytes := line[:verbEnd]
	rest := line[verbEnd:]

	if len(verbBytes) == 0 || len(verbBytes) > 8 {
		return parsedCommand{}, false, ErrInvalidCommand
	}
	var upperBuf [8]byte
	for i, c := range verbBytes {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		upperBuf[i] = c
	}
	verb := string(upperBuf[:len(verbBytes)])

	switch verb {
	case "CONNECT":
		trimmed := trimNATSSpace(rest)
		if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		return parsedCommand{
			kind:        cmdConnect,
			connectJSON: trimmed,
		}, false, nil

	case "PING":
		if len(trimNATSSpace(rest)) != 0 {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		return parsedCommand{kind: cmdPing}, false, nil

	case "PONG":
		if len(trimNATSSpace(rest)) != 0 {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		return parsedCommand{kind: cmdPong}, false, nil

	case "SUB":
		fields, ok := splitNATSArgs(rest, 3)
		if !ok || (len(fields) != 2 && len(fields) != 3) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		subject := string(fields[0])
		if !ValidSubject(subject, true) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		var queue, sid string
		if len(fields) == 2 {
			sid = string(fields[1])
		} else {
			queue = string(fields[1])
			sid = string(fields[2])
			if !validQueueGroup(queue) {
				return parsedCommand{}, false, ErrInvalidCommand
			}
		}
		if !validSID(sid) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		return parsedCommand{
			kind:    cmdSub,
			subject: subject,
			queue:   queue,
			sid:     sid,
		}, false, nil

	case "UNSUB":
		fields, ok := splitNATSArgs(rest, 2)
		if !ok || (len(fields) != 1 && len(fields) != 2) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		sid := string(fields[0])
		if !validSID(sid) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		pc := parsedCommand{
			kind: cmdUnsub,
			sid:  sid,
		}
		if len(fields) == 2 {
			n, valid := parseNonNegDecimal(fields[1], maxUnsubMsgs)
			if !valid {
				return parsedCommand{}, false, ErrInvalidCommand
			}
			pc.maxMsgs = n
			pc.hasMaxMsgs = true
		}
		return pc, false, nil

	case "PUB":
		fields, ok := splitNATSArgs(rest, 3)
		if !ok || (len(fields) != 2 && len(fields) != 3) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		sizeBytes := fields[len(fields)-1]
		totalSize, serr := parsePayloadSize(sizeBytes)
		if serr != nil {
			return parsedCommand{}, errors.Is(serr, ErrPayloadTooLarge), serr
		}
		subject := string(fields[0])
		if !ValidSubject(subject, false) {
			// A valid integer byte count may precede payload bytes on the wire,
			// so close on error to prevent payload-as-command smuggling.
			return parsedCommand{}, true, ErrInvalidCommand
		}
		var replyTo string
		if len(fields) == 3 {
			replyTo = string(fields[1])
			if !ValidSubject(replyTo, false) {
				return parsedCommand{}, true, ErrInvalidCommand
			}
		}
		return parsedCommand{
			kind:        cmdPub,
			subject:     subject,
			replyTo:     replyTo,
			headerBytes: 0,
			totalBytes:  totalSize,
		}, false, nil

	case "HPUB":
		fields, ok := splitNATSArgs(rest, 4)
		if !ok || (len(fields) != 3 && len(fields) != 4) {
			return parsedCommand{}, false, ErrInvalidCommand
		}
		hdrSize, herr := parsePayloadSize(fields[len(fields)-2])
		if herr != nil {
			return parsedCommand{}, errors.Is(herr, ErrPayloadTooLarge), herr
		}
		totalSize, terr := parsePayloadSize(fields[len(fields)-1])
		if terr != nil {
			return parsedCommand{}, errors.Is(terr, ErrPayloadTooLarge), terr
		}
		if hdrSize > totalSize {
			return parsedCommand{}, true, ErrInvalidCommand
		}
		subject := string(fields[0])
		if !ValidSubject(subject, false) {
			return parsedCommand{}, true, ErrInvalidCommand
		}
		var replyTo string
		if len(fields) == 4 {
			replyTo = string(fields[1])
			if !ValidSubject(replyTo, false) {
				return parsedCommand{}, true, ErrInvalidCommand
			}
		}
		return parsedCommand{
			kind:        cmdHPub,
			subject:     subject,
			replyTo:     replyTo,
			headerBytes: hdrSize,
			totalBytes:  totalSize,
		}, false, nil

	default:
		return parsedCommand{}, false, ErrInvalidCommand
	}
}

func trimNATSSpace(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}

// splitNATSArgs splits b on ASCII spaces/tabs, returning false if more than
// maxFields tokens are present.
func splitNATSArgs(b []byte, maxFields int) ([][]byte, bool) {
	var fields [][]byte
	i := 0
	for i < len(b) {
		for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
			i++
		}
		if i >= len(b) {
			break
		}
		start := i
		for i < len(b) && b[i] != ' ' && b[i] != '\t' {
			i++
		}
		if len(fields) >= maxFields {
			return nil, false
		}
		fields = append(fields, b[start:i])
	}
	return fields, true
}

// parsePayloadSize parses a strict non-negative ASCII decimal integer and
// enforces <= MaxPayloadBytes before any payload allocation occurs.
func parsePayloadSize(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, ErrInvalidCommand
	}
	n := 0
	exceeded := false
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, ErrInvalidCommand
		}
		if !exceeded {
			n = n*10 + int(c-'0')
			if n > MaxPayloadBytes {
				exceeded = true
			}
		}
	}
	if exceeded {
		return 0, ErrPayloadTooLarge
	}
	return n, nil
}

func parseNonNegDecimal(b []byte, maxVal int) (int, bool) {
	if len(b) == 0 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		if n > (maxVal-int(c-'0'))/10 {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// encodeMSG formats a NATS MSG wire frame: "MSG <subject> <sid> <len>\r\n<payload>\r\n".
func encodeMSG(subject, sid string, payload []byte) []byte {
	out := make([]byte, 0, 4+len(subject)+1+len(sid)+1+10+2+len(payload)+2)
	out = append(out, "MSG "...)
	out = append(out, subject...)
	out = append(out, ' ')
	out = append(out, sid...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, '\r', '\n')
	out = append(out, payload...)
	out = append(out, '\r', '\n')
	return out
}

// decodeJSONStringBytes decodes an RFC 8259 JSON string literal directly into a
// mutable byte slice so sensitive credential fields can be cleared via clear()
// without retaining immutable string copies. Returns (nil, false, nil) when raw
// is empty or JSON null.
func decodeJSONStringBytes(raw []byte) ([]byte, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false, nil
	}
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return nil, false, ErrInvalidCommand
	}
	inner := trimmed[1 : len(trimmed)-1]
	if len(inner) == 0 {
		return nil, true, nil
	}
	out := make([]byte, 0, len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '"' || c < 0x20 {
			clear(out)
			return nil, false, ErrInvalidCommand
		}
		if c != '\\' {
			out = append(out, c)
			continue
		}
		i++
		if i >= len(inner) {
			clear(out)
			return nil, false, ErrInvalidCommand
		}
		switch inner[i] {
		case '"', '\\', '/':
			out = append(out, inner[i])
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 >= len(inner) {
				clear(out)
				return nil, false, ErrInvalidCommand
			}
			r1, ok := parseHex4(inner[i+1 : i+5])
			if !ok {
				clear(out)
				return nil, false, ErrInvalidCommand
			}
			i += 4
			if utf16.IsSurrogate(r1) && i+6 < len(inner) && inner[i+1] == '\\' && inner[i+2] == 'u' {
				if r2, ok2 := parseHex4(inner[i+3 : i+7]); ok2 {
					if combined := utf16.DecodeRune(r1, r2); combined != unicodeReplacement {
						out = utf8.AppendRune(out, combined)
						i += 6
						continue
					}
				}
			}
			out = utf8.AppendRune(out, r1)
		default:
			clear(out)
			return nil, false, ErrInvalidCommand
		}
	}
	return out, true, nil
}

const unicodeReplacement = '\uFFFD'

func parseHex4(b []byte) (rune, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v rune
	for _, c := range b {
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			v |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= rune(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

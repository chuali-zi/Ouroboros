// Package smtpdecoy implements a pure-Go, zero-dependency RFC 5321/4954 SMTP
// credential-trapping and zero-relay blackhole decoy listener with strict
// pre-allocation wire bounds, world-branded VRFY/EXPN HoneyToken issuance,
// progressive context-cancellable tarpit delays, and callback-based telemetry.
package smtpdecoy

import (
	"bufio"
	"bytes"
	"encoding/base64"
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
	DefaultMaxCommands           = 64 // clamp 1..512
	MaxCommandsUpperBound        = 512
	DefaultIdleTimeout           = 15 * time.Second
	DefaultConnMaxDuration       = 60 * time.Second
	MaxLineBytes                 = 2048
	MaxDataBytes                 = 32 << 10 // 32 KiB blackhole limit
	DefaultTokenChannel    uint8 = 22       // matches ChannelSMTP (22) without importing future symbol
	DefaultMailHost              = "mail.internal.local"
)

var (
	// ErrLineTooLong indicates a client command or auth line exceeding MaxLineBytes.
	ErrLineTooLong = errors.New("smtpdecoy: line exceeds MaxLineBytes")

	// ErrProtocol indicates a malformed, truncated, or unsafe SMTP wire frame.
	ErrProtocol = errors.New("smtpdecoy: malformed SMTP frame")

	// ErrDataTooLarge indicates a DATA payload exceeding MaxDataBytes.
	ErrDataTooLarge = errors.New("smtpdecoy: DATA payload exceeds MaxDataBytes")
)

// ReadLine reads a single LF- or CRLF-terminated SMTP line from br while
// strictly enforcing MaxLineBytes before allocating any unbounded buffer.
//
// It returns io.EOF when the stream ends cleanly with zero bytes read,
// ErrLineTooLong when MaxLineBytes bytes are read without encountering '\n',
// and ErrProtocol on nil readers, unterminated EOF lines, NUL/control bytes,
// embedded bare CR (SMTP smuggling guard), or invalid UTF-8 sequences.
func ReadLine(br *bufio.Reader) (string, int, error) {
	if br == nil {
		return "", 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}

	var scratch [256]byte
	buf := scratch[:0]
	n := 0

	for n < MaxLineBytes {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if n == 0 {
					return "", 0, io.EOF
				}
				return "", n, fmt.Errorf("%w: unterminated line at EOF", ErrProtocol)
			}
			return "", n, err
		}
		buf = append(buf, b)
		n++
		if b == '\n' {
			trimmed := buf[:len(buf)-1]
			if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
				trimmed = trimmed[:len(trimmed)-1]
			}
			if !validCommandLine(trimmed) {
				return "", n, fmt.Errorf("%w: invalid control or binary byte in SMTP line", ErrProtocol)
			}
			return string(trimmed), n, nil
		}
	}

	return "", n, fmt.Errorf("%w: exceeds %d bytes", ErrLineTooLong, MaxLineBytes)
}

func validCommandLine(line []byte) bool {
	if !utf8.Valid(line) {
		return false
	}
	for _, b := range line {
		// Reject NUL, bare CR (smuggling), DEL, and C0 control bytes other than HTAB.
		if b == 0x00 || b == '\r' || b == 0x7f || (b < 0x20 && b != '\t') {
			return false
		}
	}
	return true
}

// ParseCommand splits an SMTP command line into an uppercase command verb and
// its trimmed argument string. Empty or whitespace-only lines yield ("", "").
func ParseCommand(line string) (verb, arg string) {
	s := strings.Trim(line, " \t\r\n")
	if s == "" {
		return "", ""
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return strings.ToUpper(s), ""
	}
	return strings.ToUpper(s[:idx]), strings.Trim(s[idx+1:], " \t")
}

// DecodeAuthPlain decodes an RFC 4616 / RFC 4954 SASL PLAIN base64 payload of
// the form "[authzid]\x00authcid\x00passwd". It validates base64 framing, exact
// two-NUL separation, UTF-8 validity, and non-empty authentication material.
func DecodeAuthPlain(b64 string) (authzid, authcid, passwd string, ok bool) {
	s := strings.TrimSpace(b64)
	if s == "" || s == "=" || len(s) > MaxLineBytes {
		return "", "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", "", "", false
	}
	if !utf8.Valid(raw) {
		return "", "", "", false
	}
	i1 := bytes.IndexByte(raw, 0)
	if i1 < 0 {
		return "", "", "", false
	}
	rest := raw[i1+1:]
	i2 := bytes.IndexByte(rest, 0)
	if i2 < 0 {
		return "", "", "", false
	}
	tail := rest[i2+1:]
	if bytes.IndexByte(tail, 0) >= 0 {
		return "", "", "", false
	}
	authzid = string(raw[:i1])
	authcid = string(rest[:i2])
	passwd = string(tail)
	if authcid == "" && passwd == "" {
		return "", "", "", false
	}
	return authzid, authcid, passwd, true
}

// decodeBase64Loose decodes a bounded base64 credential line (used for AUTH
// LOGIN Username/Password prompts), falling back to raw trimmed input if a
// probing client sends unencoded text.
func decodeBase64Loose(line string) string {
	s := strings.TrimSpace(line)
	if s == "" || s == "=" || len(s) > MaxLineBytes {
		return ""
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil && utf8.Valid(raw) {
		return string(raw)
	}
	if !strings.ContainsRune(s, '=') {
		if raw, err := base64.RawStdEncoding.DecodeString(s); err == nil && utf8.Valid(raw) {
			return string(raw)
		}
	}
	return s
}

// envelopePath holds the parsed address and optional SIZE parameter from a
// MAIL FROM or RCPT TO command argument.
type envelopePath struct {
	addr    string
	isNull  bool
	hasSize bool
	size    int64
}

// parseEnvelopePath parses "FROM:<addr> [params]" or "TO:<addr> [params]"
// without regexp. allowNull controls whether "<>" is accepted (true for MAIL,
// false for RCPT).
func parseEnvelopePath(arg, keyword string, allowNull bool) (envelopePath, error) {
	prefix := keyword + ":"
	if len(arg) < len(prefix) || !strings.EqualFold(arg[:len(prefix)], prefix) {
		return envelopePath{}, fmt.Errorf("%w: missing %s", ErrProtocol, prefix)
	}

	rest := strings.TrimLeft(arg[len(prefix):], " \t")
	if rest == "" {
		return envelopePath{}, fmt.Errorf("%w: empty path", ErrProtocol)
	}

	var addr, paramStr string
	var ep envelopePath

	if rest[0] == '<' {
		closeIdx := strings.IndexByte(rest, '>')
		if closeIdx < 0 {
			return envelopePath{}, fmt.Errorf("%w: unclosed angle bracket", ErrProtocol)
		}
		addr = strings.TrimSpace(rest[1:closeIdx])
		paramStr = strings.TrimSpace(rest[closeIdx+1:])
		if addr == "" {
			if !allowNull {
				return envelopePath{}, fmt.Errorf("%w: empty recipient path", ErrProtocol)
			}
			ep.isNull = true
			ep.addr = "<>"
		} else {
			ep.addr = addr
		}
	} else {
		// Tolerate bare addresses without angle brackets from minimal scripts.
		if sp := strings.IndexAny(rest, " \t"); sp >= 0 {
			addr = rest[:sp]
			paramStr = strings.TrimSpace(rest[sp+1:])
		} else {
			addr = rest
		}
		if addr == "" {
			return envelopePath{}, fmt.Errorf("%w: empty path", ErrProtocol)
		}
		ep.addr = addr
	}

	// Parse optional ESMTP parameters (e.g., SIZE=1024 BODY=8BITMIME).
	if paramStr != "" {
		for _, tok := range strings.Fields(paramStr) {
			k, v, hasEq := strings.Cut(tok, "=")
			if hasEq && strings.EqualFold(k, "SIZE") {
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil || n < 0 {
					return envelopePath{}, fmt.Errorf("%w: invalid SIZE parameter", ErrProtocol)
				}
				ep.hasSize = true
				ep.size = n
			}
		}
	}

	return ep, nil
}

const (
	dataStateStart = iota
	dataStateBody
	dataStateCR
	dataStateDot
	dataStateDotCR
)

// readDataBlackhole consumes an RFC 5321 DATA stream until a line containing
// only "." (terminated by CRLF or LF) without retaining any payload bytes in
// memory or on disk. It stops immediately with ErrDataTooLarge as soon as the
// confirmed payload exceeds maxBytes.
func readDataBlackhole(br *bufio.Reader, maxBytes int) (dataBytes int, wireBytes int, err error) {
	if br == nil {
		return 0, 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}
	if maxBytes <= 0 {
		maxBytes = MaxDataBytes
	}

	state := dataStateStart
	for {
		b, rerr := br.ReadByte()
		if rerr != nil {
			pending := pendingTermBytes(state)
			payload := wireBytes - pending
			if payload < 0 {
				payload = 0
			}
			if errors.Is(rerr, io.EOF) {
				return payload, wireBytes, fmt.Errorf("%w: unterminated DATA payload at EOF", ErrProtocol)
			}
			return payload, wireBytes, rerr
		}
		wireBytes++

		switch state {
		case dataStateStart:
			switch b {
			case '.':
				state = dataStateDot
			case '\r':
				state = dataStateCR
			case '\n':
				state = dataStateStart
			default:
				state = dataStateBody
			}
		case dataStateDot:
			switch b {
			case '\r':
				state = dataStateDotCR
			case '\n':
				return wireBytes - 2, wireBytes, nil
			default:
				state = dataStateBody
			}
		case dataStateDotCR:
			switch b {
			case '\n':
				return wireBytes - 3, wireBytes, nil
			case '\r':
				state = dataStateCR
			default:
				state = dataStateBody
			}
		case dataStateCR:
			switch b {
			case '\n':
				state = dataStateStart
			case '\r':
				state = dataStateCR
			default:
				state = dataStateBody
			}
		default: // dataStateBody
			switch b {
			case '\r':
				state = dataStateCR
			case '\n':
				state = dataStateStart
			}
		}

		payload := wireBytes - pendingTermBytes(state)
		if payload > maxBytes {
			return payload, wireBytes, fmt.Errorf("%w: exceeded %d bytes", ErrDataTooLarge, maxBytes)
		}
	}
}

func pendingTermBytes(state int) int {
	switch state {
	case dataStateDot:
		return 1
	case dataStateDotCR:
		return 2
	default:
		return 0
	}
}

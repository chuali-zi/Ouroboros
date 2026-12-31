// Package memcacheddecoy implements a pure-Go, zero-dependency Memcached ASCII
// text protocol deception listener with strict pre-allocation wire bounds,
// deterministic world-branded keyspace emulation, progressive tarpit delays,
// and callback-based HoneyToken verification and minting.
package memcacheddecoy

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
	MaxLineBytes           = 4096
	MaxValueBytes          = 16 << 10
	MaxKeysPerGet          = 32
	MaxKeyBytes            = 250
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 512
	DefaultMaxCommands     = 128
	MaxCommandsUpperBound  = 1024
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second
	DefaultVersion         = "1.6.29"

	// DefaultTokenChannel is defined locally (27) so internal/memcacheddecoy
	// stays decoupled from internal/scene channel registry edits during parallel
	// builds while matching scene.ChannelMemcached.
	DefaultTokenChannel uint8 = 27

	maxEmptyLines  = 8
	maxGenericArgs = 16
)

var (
	// ErrProtocol indicates a malformed, truncated, or unsafe Memcached ASCII frame.
	ErrProtocol = errors.New("memcacheddecoy: malformed protocol frame")

	// ErrLineTooLong indicates a command line exceeding MaxLineBytes.
	ErrLineTooLong = errors.New("memcacheddecoy: line exceeds MaxLineBytes")

	// ErrValueTooLarge indicates a storage command value exceeding MaxValueBytes.
	ErrValueTooLarge = errors.New("memcacheddecoy: value exceeds MaxValueBytes")

	// ErrTooManyKeys indicates a retrieval command requesting more than MaxKeysPerGet keys.
	ErrTooManyKeys = errors.New("memcacheddecoy: key count exceeds MaxKeysPerGet")
)

// Command represents one parsed Memcached ASCII protocol command.
type Command struct {
	Name    string   // canonical lowercase command verb
	Key     string   // primary key for single-key commands
	Keys    []string // key list for get/gets (1..MaxKeysPerGet)
	Args    []string // subcommand or trailing arguments
	Flags   uint32   // storage command flags
	ExpTime int64    // expiration seconds / timestamp for storage, touch, or flush_all
	Bytes   int      // declared byte length for storage commands
	CAS     uint64   // cas_unique token for cas
	Delta   uint64   // delta for incr/decr
	Value   []byte   // binary-safe data block for storage commands
	NoReply bool     // true when optional "noreply" flag is present
}

// ReadCommand parses a single Memcached ASCII command (including any trailing
// binary-safe data block for storage commands) from br while strictly enforcing
// MaxLineBytes, MaxKeyBytes, MaxKeysPerGet, and MaxValueBytes BEFORE allocating
// value buffers.
//
// It skips at most 8 consecutive empty lines and returns io.EOF when the peer
// closes cleanly between commands.
func ReadCommand(br *bufio.Reader) (cmd Command, bytesRead int, err error) {
	if br == nil {
		return Command{}, 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}

	var lineScratch [256]byte
	emptyLines := 0

	for {
		line, n, lerr := readLineBounded(br, lineScratch[:0], MaxLineBytes)
		bytesRead += n
		if lerr != nil {
			if errors.Is(lerr, io.EOF) && n == 0 {
				return Command{}, bytesRead, io.EOF
			}
			return Command{}, bytesRead, lerr
		}

		// Strip trailing '\n' and optional single preceding '\r'.
		trimmed := line[:len(line)-1]
		if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
			trimmed = trimmed[:len(trimmed)-1]
		}

		// Reject Memcached binary protocol magic byte (0x80), NUL, control chars,
		// DEL, and invalid UTF-8 immediately.
		if !validCommandLine(trimmed) {
			return Command{}, bytesRead, fmt.Errorf("%w: invalid control or binary byte in command line", ErrProtocol)
		}

		// Skip genuinely empty lines up to maxEmptyLines.
		if len(trimmed) == 0 {
			emptyLines++
			if emptyLines > maxEmptyLines {
				return Command{}, bytesRead, fmt.Errorf("%w: too many consecutive empty lines", ErrProtocol)
			}
			continue
		}

		verbBytes, rest := nextSpaceToken(trimmed)
		if len(verbBytes) == 0 {
			// Whitespace-only non-empty line.
			emptyLines++
			if emptyLines > maxEmptyLines {
				return Command{}, bytesRead, fmt.Errorf("%w: too many consecutive empty lines", ErrProtocol)
			}
			continue
		}

		verb := asciiLower(verbBytes)
		switch verb {
		case "get", "gets":
			parsed, perr := parseGetCommand(verb, rest)
			return parsed, bytesRead, perr

		case "set", "add", "replace", "append", "prepend", "cas":
			parsed, nVal, perr := parseStorageCommand(br, verb, rest)
			bytesRead += nVal
			return parsed, bytesRead, perr

		case "delete":
			parsed, perr := parseDeleteCommand(rest)
			return parsed, bytesRead, perr

		case "incr", "decr":
			parsed, perr := parseDeltaCommand(verb, rest)
			return parsed, bytesRead, perr

		case "touch":
			parsed, perr := parseTouchCommand(rest)
			return parsed, bytesRead, perr

		case "flush_all":
			parsed, perr := parseFlushAllCommand(rest)
			return parsed, bytesRead, perr

		case "stats", "lru_crawler":
			args := splitSpaceTokensBounded(rest, maxGenericArgs)
			return Command{Name: verb, Args: args}, bytesRead, nil

		case "version", "quit":
			args := splitSpaceTokensBounded(rest, 4)
			return Command{Name: verb, Args: args}, bytesRead, nil

		default:
			args := splitSpaceTokensBounded(rest, 4)
			return Command{Name: verb, Args: args}, bytesRead, nil
		}
	}
}

func parseGetCommand(verb string, rest []byte) (Command, error) {
	keys := make([]string, 0, 4)
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextSpaceToken(rest)
		if len(tok) == 0 {
			break
		}
		if len(keys) >= MaxKeysPerGet {
			return Command{}, fmt.Errorf("%w: %d+ > %d", ErrTooManyKeys, len(keys)+1, MaxKeysPerGet)
		}
		if len(tok) > MaxKeyBytes {
			return Command{}, fmt.Errorf("%w: key exceeds %d bytes", ErrProtocol, MaxKeyBytes)
		}
		keys = append(keys, string(tok))
	}
	return Command{
		Name: verb,
		Keys: keys,
	}, nil
}

func parseStorageCommand(br *bufio.Reader, verb string, rest []byte) (Command, int, error) {
	isCAS := verb == "cas"
	// Max 6 trailing tokens for cas (key flags exptime bytes cas [noreply]),
	// max 5 for set/add/replace/append/prepend.
	var toks [7][]byte
	ntok := 0
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextSpaceToken(rest)
		if len(tok) == 0 {
			break
		}
		if ntok >= len(toks) {
			return Command{}, 0, fmt.Errorf("%w: too many arguments for %s", ErrProtocol, verb)
		}
		toks[ntok] = tok
		ntok++
	}

	minToks := 4
	maxToks := 5
	if isCAS {
		minToks = 5
		maxToks = 6
	}
	if ntok < minToks || ntok > maxToks {
		return Command{}, 0, fmt.Errorf("%w: invalid argument count for %s", ErrProtocol, verb)
	}

	keyBytes := toks[0]
	if len(keyBytes) == 0 || len(keyBytes) > MaxKeyBytes {
		return Command{}, 0, fmt.Errorf("%w: invalid key length for %s", ErrProtocol, verb)
	}

	flagsU64, err := strconv.ParseUint(string(toks[1]), 10, 32)
	if err != nil {
		return Command{}, 0, fmt.Errorf("%w: invalid flags for %s", ErrProtocol, verb)
	}

	expTime, err := strconv.ParseInt(string(toks[2]), 10, 64)
	if err != nil {
		return Command{}, 0, fmt.Errorf("%w: invalid exptime for %s", ErrProtocol, verb)
	}

	// Pre-allocation strict check: reject negative, non-numeric, overflowing,
	// or > MaxValueBytes lengths BEFORE allocating or reading any payload bytes.
	valLen, err := parseBoundedValueLen(toks[3])
	if err != nil {
		return Command{}, 0, err
	}

	var casUnique uint64
	var noReply bool
	if isCAS {
		casUnique, err = strconv.ParseUint(string(toks[4]), 10, 64)
		if err != nil {
			return Command{}, 0, fmt.Errorf("%w: invalid cas token", ErrProtocol)
		}
		if ntok == 6 {
			if !equalFoldASCII(toks[5], "noreply") {
				return Command{}, 0, fmt.Errorf("%w: expected noreply flag", ErrProtocol)
			}
			noReply = true
		}
	} else if ntok == 5 {
		if !equalFoldASCII(toks[4], "noreply") {
			return Command{}, 0, fmt.Errorf("%w: expected noreply flag", ErrProtocol)
		}
		noReply = true
	}

	// Read exact <bytes> payload followed by CRLF.
	var val []byte
	var dataRead int
	if valLen == 0 {
		var crlf [2]byte
		m, rerr := io.ReadFull(br, crlf[:])
		dataRead = m
		if rerr != nil {
			return Command{}, dataRead, fmt.Errorf("%w: truncated empty data block", ErrProtocol)
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return Command{}, dataRead, fmt.Errorf("%w: data block missing CRLF", ErrProtocol)
		}
	} else {
		buf := make([]byte, valLen+2)
		m, rerr := io.ReadFull(br, buf)
		dataRead = m
		if rerr != nil {
			return Command{}, dataRead, fmt.Errorf("%w: truncated data block", ErrProtocol)
		}
		if buf[valLen] != '\r' || buf[valLen+1] != '\n' {
			return Command{}, dataRead, fmt.Errorf("%w: data block missing CRLF", ErrProtocol)
		}
		val = buf[:valLen:valLen]
	}

	return Command{
		Name:    verb,
		Key:     string(keyBytes),
		Flags:   uint32(flagsU64),
		ExpTime: expTime,
		Bytes:   valLen,
		CAS:     casUnique,
		Value:   val,
		NoReply: noReply,
	}, dataRead, nil
}

func parseDeleteCommand(rest []byte) (Command, error) {
	var toks [4][]byte
	ntok := 0
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextSpaceToken(rest)
		if len(tok) == 0 {
			break
		}
		if ntok >= len(toks) {
			return Command{}, fmt.Errorf("%w: too many arguments for delete", ErrProtocol)
		}
		toks[ntok] = tok
		ntok++
	}
	if ntok == 0 {
		return Command{Name: "delete"}, nil
	}
	if len(toks[0]) > MaxKeyBytes {
		return Command{}, fmt.Errorf("%w: key exceeds %d bytes", ErrProtocol, MaxKeyBytes)
	}
	cmd := Command{
		Name: "delete",
		Key:  string(toks[0]),
	}
	switch ntok {
	case 1:
		return cmd, nil
	case 2:
		if equalFoldASCII(toks[1], "noreply") {
			cmd.NoReply = true
			return cmd, nil
		}
		// Legacy memcached delete <key> <time>
		exp, err := strconv.ParseInt(string(toks[1]), 10, 64)
		if err != nil {
			return Command{}, fmt.Errorf("%w: invalid delete argument", ErrProtocol)
		}
		cmd.ExpTime = exp
		return cmd, nil
	case 3:
		exp, err := strconv.ParseInt(string(toks[1]), 10, 64)
		if err != nil {
			return Command{}, fmt.Errorf("%w: invalid delete time", ErrProtocol)
		}
		if !equalFoldASCII(toks[2], "noreply") {
			return Command{}, fmt.Errorf("%w: expected noreply flag", ErrProtocol)
		}
		cmd.ExpTime = exp
		cmd.NoReply = true
		return cmd, nil
	default:
		return Command{}, fmt.Errorf("%w: invalid delete syntax", ErrProtocol)
	}
}

func parseDeltaCommand(verb string, rest []byte) (Command, error) {
	var toks [4][]byte
	ntok := 0
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextSpaceToken(rest)
		if len(tok) == 0 {
			break
		}
		if ntok >= len(toks) {
			return Command{}, fmt.Errorf("%w: too many arguments for %s", ErrProtocol, verb)
		}
		toks[ntok] = tok
		ntok++
	}
	if ntok < 2 || ntok > 3 {
		return Command{}, fmt.Errorf("%w: invalid argument count for %s", ErrProtocol, verb)
	}
	if len(toks[0]) > MaxKeyBytes {
		return Command{}, fmt.Errorf("%w: key exceeds %d bytes", ErrProtocol, MaxKeyBytes)
	}
	delta, err := strconv.ParseUint(string(toks[1]), 10, 64)
	if err != nil {
		return Command{}, fmt.Errorf("%w: invalid numeric delta for %s", ErrProtocol, verb)
	}
	noReply := false
	if ntok == 3 {
		if !equalFoldASCII(toks[2], "noreply") {
			return Command{}, fmt.Errorf("%w: expected noreply flag", ErrProtocol)
		}
		noReply = true
	}
	return Command{
		Name:    verb,
		Key:     string(toks[0]),
		Delta:   delta,
		NoReply: noReply,
	}, nil
}

func parseTouchCommand(rest []byte) (Command, error) {
	var toks [4][]byte
	ntok := 0
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextSpaceToken(rest)
		if len(tok) == 0 {
			break
		}
		if ntok >= len(toks) {
			return Command{}, fmt.Errorf("%w: too many arguments for touch", ErrProtocol)
		}
		toks[ntok] = tok
		ntok++
	}
	if ntok < 2 || ntok > 3 {
		return Command{}, fmt.Errorf("%w: invalid argument count for touch", ErrProtocol)
	}
	if len(toks[0]) > MaxKeyBytes {
		return Command{}, fmt.Errorf("%w: key exceeds %d bytes", ErrProtocol, MaxKeyBytes)
	}
	exp, err := strconv.ParseInt(string(toks[1]), 10, 64)
	if err != nil {
		return Command{}, fmt.Errorf("%w: invalid exptime for touch", ErrProtocol)
	}
	noReply := false
	if ntok == 3 {
		if !equalFoldASCII(toks[2], "noreply") {
			return Command{}, fmt.Errorf("%w: expected noreply flag", ErrProtocol)
		}
		noReply = true
	}
	return Command{
		Name:    "touch",
		Key:     string(toks[0]),
		ExpTime: exp,
		NoReply: noReply,
	}, nil
}

func parseFlushAllCommand(rest []byte) (Command, error) {
	var toks [3][]byte
	ntok := 0
	for len(rest) > 0 {
		var tok []byte
		tok, rest = nextSpaceToken(rest)
		if len(tok) == 0 {
			break
		}
		if ntok >= len(toks) {
			return Command{}, fmt.Errorf("%w: too many arguments for flush_all", ErrProtocol)
		}
		toks[ntok] = tok
		ntok++
	}
	cmd := Command{Name: "flush_all"}
	switch ntok {
	case 0:
		return cmd, nil
	case 1:
		if equalFoldASCII(toks[0], "noreply") {
			cmd.NoReply = true
			return cmd, nil
		}
		delay, err := strconv.ParseInt(string(toks[0]), 10, 64)
		if err != nil || delay < 0 {
			return Command{}, fmt.Errorf("%w: invalid flush_all delay", ErrProtocol)
		}
		cmd.ExpTime = delay
		return cmd, nil
	case 2:
		delay, err := strconv.ParseInt(string(toks[0]), 10, 64)
		if err != nil || delay < 0 {
			return Command{}, fmt.Errorf("%w: invalid flush_all delay", ErrProtocol)
		}
		if !equalFoldASCII(toks[1], "noreply") {
			return Command{}, fmt.Errorf("%w: expected noreply flag", ErrProtocol)
		}
		cmd.ExpTime = delay
		cmd.NoReply = true
		return cmd, nil
	default:
		return Command{}, fmt.Errorf("%w: invalid flush_all syntax", ErrProtocol)
	}
}

func parseBoundedValueLen(raw []byte) (int, error) {
	if len(raw) == 0 {
		return 0, fmt.Errorf("%w: empty value length", ErrProtocol)
	}
	if raw[0] == '-' {
		return 0, fmt.Errorf("%w: negative value length", ErrProtocol)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%w: non-digit value length", ErrProtocol)
		}
	}
	v, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return 0, fmt.Errorf("%w: value length overflow", ErrValueTooLarge)
		}
		return 0, fmt.Errorf("%w: invalid value length", ErrProtocol)
	}
	if v > int64(MaxValueBytes) {
		return 0, fmt.Errorf("%w: %d > %d", ErrValueTooLarge, v, MaxValueBytes)
	}
	return int(v), nil
}

// readLineBounded reads up to maxLen bytes ending with '\n' without ever
// allocating beyond maxLen.
func readLineBounded(br *bufio.Reader, dst []byte, maxLen int) ([]byte, int, error) {
	if maxLen <= 0 {
		return nil, 0, fmt.Errorf("%w: line limit exhausted", ErrLineTooLong)
	}
	n := 0
	for n < maxLen {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				if n == 0 {
					return nil, 0, io.EOF
				}
				return dst, n, fmt.Errorf("%w: unterminated command line at EOF", ErrProtocol)
			}
			return dst, n, err
		}
		dst = append(dst, b)
		n++
		if b == '\n' {
			return dst, n, nil
		}
	}
	return dst, n, fmt.Errorf("%w: line exceeds %d bytes", ErrLineTooLong, maxLen)
}

func validCommandLine(line []byte) bool {
	if len(line) > 0 && line[0] == 0x80 {
		return false
	}
	if !utf8.Valid(line) {
		return false
	}
	for _, b := range line {
		if b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

func nextSpaceToken(b []byte) (tok, rest []byte) {
	i := 0
	n := len(b)
	for i < n && b[i] == ' ' {
		i++
	}
	if i >= n {
		return nil, nil
	}
	start := i
	for i < n && b[i] != ' ' {
		i++
	}
	return b[start:i], b[i:]
}

func splitSpaceTokensBounded(b []byte, limit int) []string {
	var out []string
	for len(b) > 0 && len(out) < limit {
		var tok []byte
		tok, b = nextSpaceToken(b)
		if len(tok) == 0 {
			break
		}
		out = append(out, string(tok))
	}
	return out
}

func asciiLower(b []byte) string {
	allLower := true
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			allLower = false
			break
		}
	}
	if allLower {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

func equalFoldASCII(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// --- Memcached ASCII Wire Response Encoders ---

// AppendValue appends a Memcached VALUE block for get (hasCAS=false) or gets
// (hasCAS=true) to dst.
func AppendValue(dst []byte, key string, flags uint32, value []byte, hasCAS bool, cas uint64) []byte {
	dst = append(dst, "VALUE "...)
	dst = append(dst, key...)
	dst = append(dst, ' ')
	dst = strconv.AppendUint(dst, uint64(flags), 10)
	dst = append(dst, ' ')
	dst = strconv.AppendInt(dst, int64(len(value)), 10)
	if hasCAS {
		dst = append(dst, ' ')
		dst = strconv.AppendUint(dst, cas, 10)
	}
	dst = append(dst, '\r', '\n')
	dst = append(dst, value...)
	dst = append(dst, '\r', '\n')
	return dst
}

// AppendStat appends one "STAT <name> <val>\r\n" line to dst.
func AppendStat(dst []byte, name, val string) []byte {
	dst = append(dst, "STAT "...)
	dst = append(dst, name...)
	dst = append(dst, ' ')
	dst = append(dst, val...)
	dst = append(dst, '\r', '\n')
	return dst
}

// AppendItem appends one "ITEM <key> [<size> b; <exp> s]\r\n" cachedump line to dst.
func AppendItem(dst []byte, key string, size int, expUnix int64) []byte {
	dst = append(dst, "ITEM "...)
	dst = append(dst, key...)
	dst = append(dst, " ["...)
	dst = strconv.AppendInt(dst, int64(size), 10)
	dst = append(dst, " b; "...)
	dst = strconv.AppendInt(dst, expUnix, 10)
	dst = append(dst, " s]\r\n"...)
	return dst
}

// AppendMetaDump appends one "lru_crawler metadump" line to dst.
func AppendMetaDump(dst []byte, key string, expUnix, lastAccess int64, cas uint64, slabClass, size int) []byte {
	dst = append(dst, "key="...)
	dst = append(dst, key...)
	dst = append(dst, " exp="...)
	dst = strconv.AppendInt(dst, expUnix, 10)
	dst = append(dst, " la="...)
	dst = strconv.AppendInt(dst, lastAccess, 10)
	dst = append(dst, " cas="...)
	dst = strconv.AppendUint(dst, cas, 10)
	dst = append(dst, " fetch=yes cls="...)
	dst = strconv.AppendInt(dst, int64(slabClass), 10)
	dst = append(dst, " size="...)
	dst = strconv.AppendInt(dst, int64(size), 10)
	dst = append(dst, '\r', '\n')
	return dst
}

// EncodeClientError formats a Memcached ASCII CLIENT_ERROR line.
func EncodeClientError(msg string) []byte {
	clean := sanitizeErrorMsg(msg)
	if clean == "" {
		clean = "bad command line format"
	}
	out := make([]byte, 0, len("CLIENT_ERROR ")+len(clean)+2)
	out = append(out, "CLIENT_ERROR "...)
	out = append(out, clean...)
	out = append(out, '\r', '\n')
	return out
}

func sanitizeErrorMsg(raw string) string {
	if len(raw) > 128 {
		raw = raw[:128]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

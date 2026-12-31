// Package socksdecoy implements a pure-Go SOCKS5 (RFC 1928 / RFC 1929)
// internal lateral-movement proxy wire-protocol decoy listener.
//
// It performs strictly ZERO outbound network connections; every CONNECT tunnel
// is terminated in-process with world-branded synthetic responses embedding
// idempotent Channel 37 HoneyTokens.
package socksdecoy

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultListenPort         = 1080
	DefaultMaxConns           = 64
	MaxConnsUpperBound        = 64
	DefaultIdleTimeout        = 15 * time.Second
	DefaultConnMaxDuration    = 60 * time.Second
	DefaultMaxTunnelReadBytes = 8 << 10
	DefaultTokenChannel       = uint8(37)
	DefaultBindIPv4           = "10.240.0.10"
	DefaultBindPort           = uint16(1080)

	// RFC 1928 / RFC 1929 wire constants.
	VersionSOCKS5           uint8 = 0x05
	AuthUserPassVersion     uint8 = 0x01
	MethodNoAuth            uint8 = 0x00
	MethodUserPass          uint8 = 0x02
	MethodNoAcceptable      uint8 = 0xFF
	AuthStatusOK            uint8 = 0x00
	AuthStatusFail          uint8 = 0x01
	CmdConnect              uint8 = 0x01
	CmdBind                 uint8 = 0x02
	CmdUDPAssociate         uint8 = 0x03
	AtypIPv4                uint8 = 0x01
	AtypDomain              uint8 = 0x03
	AtypIPv6                uint8 = 0x04
	RepSucceeded            uint8 = 0x00
	RepGeneralFailure       uint8 = 0x01
	RepCmdNotSupported      uint8 = 0x07
	RepAddrTypeNotSupported uint8 = 0x08

	// Canonical TargetClass values.
	TargetClassIMDS            = "imds"
	TargetClassLoopback        = "loopback"
	TargetClassInternalRFC1918 = "internal_rfc1918"
	TargetClassInternalDomain  = "internal_domain"
	TargetClassExternal        = "external"

	maxTargetHostBytes = 255
)

var (
	ErrInvalidVersion      = errors.New("socksdecoy: invalid socks version")
	ErrInvalidAuthVersion  = errors.New("socksdecoy: invalid auth version")
	ErrNoMethods           = errors.New("socksdecoy: no authentication methods offered")
	ErrInvalidReserved     = errors.New("socksdecoy: non-zero reserved field")
	ErrUnsupportedAddrType = errors.New("socksdecoy: unsupported address type")
	ErrInvalidDomain       = errors.New("socksdecoy: invalid domain name")
	ErrTruncated           = errors.New("socksdecoy: truncated wire message")
)

var (
	imdsAddrAWSv4 = netip.MustParseAddr("169.254.169.254")
	imdsAddrECSv4 = netip.MustParseAddr("169.254.170.2")
	imdsAddrAWSv6 = netip.MustParseAddr("fd00:ec2::254")

	internalIPPrefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	}

	internalDomainSuffixes = []string{
		".internal",
		".local",
		".corp",
		".lan",
		".svc",
		".cluster.local",
	}
)

// Greeting represents a parsed RFC 1928 client method-selection greeting.
type Greeting struct {
	Version uint8
	Methods []uint8
}

// UserPassAuth represents a parsed RFC 1929 username/password authentication
// message. Callers MUST wipe Password with clear(auth.Password) immediately
// after in-memory HoneyToken inspection and never persist plaintext bytes.
type UserPassAuth struct {
	Version  uint8
	Username string
	Password []byte
}

// Request represents a parsed RFC 1928 client connection request.
type Request struct {
	Version     uint8
	Command     uint8
	Reserved    uint8
	AddressType uint8
	TargetHost  string
	TargetPort  uint16
}

// ParseGreeting decodes an RFC 1928 client greeting (VER, NMETHODS, METHODS)
// from r with strict bounds (at most 257 bytes read).
func ParseGreeting(r io.Reader) (Greeting, int, error) {
	if r == nil {
		return Greeting{}, 0, io.EOF
	}
	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		var g Greeting
		if n >= 1 {
			g.Version = hdr[0]
		}
		if n == 0 && errors.Is(err, io.EOF) {
			return g, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return g, n, ErrTruncated
		}
		return g, n, err
	}

	g := Greeting{Version: hdr[0]}
	if hdr[0] != VersionSOCKS5 {
		return g, n, ErrInvalidVersion
	}
	nmethods := int(hdr[1])
	if nmethods == 0 {
		return g, n, ErrNoMethods
	}

	methods := make([]uint8, nmethods)
	mn, err := io.ReadFull(r, methods)
	total := n + mn
	if err != nil {
		if mn > 0 {
			g.Methods = methods[:mn]
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return g, total, ErrTruncated
		}
		return g, total, err
	}
	g.Methods = methods
	return g, total, nil
}

// SelectAuthMethod chooses an authentication method from the client's offered
// list, preferring RFC 1929 Username/Password (0x02) over NoAuth (0x00) to
// capture cross-channel credentials when supported by the client.
func SelectAuthMethod(methods []uint8) uint8 {
	hasNoAuth := false
	for _, m := range methods {
		if m == MethodUserPass {
			return MethodUserPass
		}
		if m == MethodNoAuth {
			hasNoAuth = true
		}
	}
	if hasNoAuth {
		return MethodNoAuth
	}
	return MethodNoAcceptable
}

// ParseUserPassAuth decodes an RFC 1929 Username/Password sub-negotiation
// frame (VER, ULEN, UNAME, PLEN, PASSWD) with strict uint8 bounds (<= 513B).
func ParseUserPassAuth(r io.Reader) (UserPassAuth, int, error) {
	if r == nil {
		return UserPassAuth{}, 0, io.EOF
	}
	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		var auth UserPassAuth
		if n >= 1 {
			auth.Version = hdr[0]
		}
		if n == 0 && errors.Is(err, io.EOF) {
			return auth, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return auth, n, ErrTruncated
		}
		return auth, n, err
	}

	auth := UserPassAuth{Version: hdr[0]}
	total := n
	if hdr[0] != AuthUserPassVersion {
		return auth, total, ErrInvalidAuthVersion
	}

	ulen := int(hdr[1])
	if ulen > 0 {
		ubuf := make([]byte, ulen)
		un, uerr := io.ReadFull(r, ubuf)
		total += un
		if uerr != nil {
			if errors.Is(uerr, io.EOF) || errors.Is(uerr, io.ErrUnexpectedEOF) {
				return auth, total, ErrTruncated
			}
			return auth, total, uerr
		}
		auth.Username = string(ubuf)
	}

	var plenBuf [1]byte
	pn, perr := io.ReadFull(r, plenBuf[:])
	total += pn
	if perr != nil {
		if errors.Is(perr, io.EOF) || errors.Is(perr, io.ErrUnexpectedEOF) {
			return auth, total, ErrTruncated
		}
		return auth, total, perr
	}

	plen := int(plenBuf[0])
	if plen > 0 {
		pbuf := make([]byte, plen)
		wn, werr := io.ReadFull(r, pbuf)
		total += wn
		if werr != nil {
			clear(pbuf)
			if errors.Is(werr, io.EOF) || errors.Is(werr, io.ErrUnexpectedEOF) {
				return auth, total, ErrTruncated
			}
			return auth, total, werr
		}
		auth.Password = pbuf
	}

	return auth, total, nil
}

// ParseRequest decodes an RFC 1928 client request (VER, CMD, RSV, ATYP,
// DST.ADDR, DST.PORT) supporting IPv4 (0x01), Domain (0x03), and IPv6 (0x04).
func ParseRequest(r io.Reader) (Request, int, error) {
	if r == nil {
		return Request{}, 0, io.EOF
	}
	var hdr [4]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		var req Request
		if n >= 1 {
			req.Version = hdr[0]
		}
		if n >= 2 {
			req.Command = hdr[1]
		}
		if n >= 3 {
			req.Reserved = hdr[2]
		}
		if n == 0 && errors.Is(err, io.EOF) {
			return req, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return req, n, ErrTruncated
		}
		return req, n, err
	}

	req := Request{
		Version:     hdr[0],
		Command:     hdr[1],
		Reserved:    hdr[2],
		AddressType: hdr[3],
	}
	total := n

	if req.Version != VersionSOCKS5 {
		return req, total, ErrInvalidVersion
	}
	if req.Reserved != 0x00 {
		return req, total, ErrInvalidReserved
	}

	switch req.AddressType {
	case AtypIPv4:
		var body [6]byte
		bn, berr := io.ReadFull(r, body[:])
		total += bn
		if berr != nil {
			if errors.Is(berr, io.EOF) || errors.Is(berr, io.ErrUnexpectedEOF) {
				return req, total, ErrTruncated
			}
			return req, total, berr
		}
		var ip4 [4]byte
		copy(ip4[:], body[:4])
		req.TargetHost = netip.AddrFrom4(ip4).String()
		req.TargetPort = binary.BigEndian.Uint16(body[4:6])
		return req, total, nil

	case AtypDomain:
		var dlenBuf [1]byte
		dn, derr := io.ReadFull(r, dlenBuf[:])
		total += dn
		if derr != nil {
			if errors.Is(derr, io.EOF) || errors.Is(derr, io.ErrUnexpectedEOF) {
				return req, total, ErrTruncated
			}
			return req, total, derr
		}
		dlen := int(dlenBuf[0])
		if dlen == 0 {
			return req, total, ErrInvalidDomain
		}
		body := make([]byte, dlen+2)
		bn, berr := io.ReadFull(r, body)
		total += bn
		if berr != nil {
			if errors.Is(berr, io.EOF) || errors.Is(berr, io.ErrUnexpectedEOF) {
				return req, total, ErrTruncated
			}
			return req, total, berr
		}
		host := sanitizeField(string(body[:dlen]), maxTargetHostBytes)
		req.TargetPort = binary.BigEndian.Uint16(body[dlen : dlen+2])
		if host == "" {
			return req, total, ErrInvalidDomain
		}
		req.TargetHost = host
		return req, total, nil

	case AtypIPv6:
		var body [18]byte
		bn, berr := io.ReadFull(r, body[:])
		total += bn
		if berr != nil {
			if errors.Is(berr, io.EOF) || errors.Is(berr, io.ErrUnexpectedEOF) {
				return req, total, ErrTruncated
			}
			return req, total, berr
		}
		var ip16 [16]byte
		copy(ip16[:], body[:16])
		req.TargetHost = netip.AddrFrom16(ip16).String()
		req.TargetPort = binary.BigEndian.Uint16(body[16:18])
		return req, total, nil

	default:
		return req, total, ErrUnsupportedAddrType
	}
}

// CommandName maps an RFC 1928 CMD byte to its canonical telemetry name.
func CommandName(cmd uint8) string {
	switch cmd {
	case CmdConnect:
		return "CONNECT"
	case CmdBind:
		return "BIND"
	case CmdUDPAssociate:
		return "UDP_ASSOCIATE"
	default:
		return "UNKNOWN"
	}
}

// ClassifyTarget categorizes a requested SOCKS5 target host into one of the
// five canonical TargetClass labels: imds, loopback, internal_rfc1918,
// internal_domain, or external.
func ClassifyTarget(host, worldDomain string) string {
	h := strings.TrimSpace(host)
	if len(h) >= 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	h = strings.TrimSuffix(h, ".")
	lh := strings.ToLower(h)
	if lh == "" {
		return TargetClassExternal
	}

	if addr, err := netip.ParseAddr(lh); err == nil {
		a := addr.WithZone("").Unmap()
		if a == imdsAddrAWSv4 || a == imdsAddrECSv4 || a == imdsAddrAWSv6 {
			return TargetClassIMDS
		}
		if a.IsLoopback() {
			return TargetClassLoopback
		}
		for _, pfx := range internalIPPrefixes {
			if pfx.Contains(a) {
				return TargetClassInternalRFC1918
			}
		}
		return TargetClassExternal
	}

	if lh == "metadata.google.internal" || lh == "metadata.goog" {
		return TargetClassIMDS
	}
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
		return TargetClassLoopback
	}

	wd := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(worldDomain), "."))
	if wd != "" && (lh == wd || strings.HasSuffix(lh, "."+wd)) {
		return TargetClassInternalDomain
	}
	for _, sfx := range internalDomainSuffixes {
		if strings.HasSuffix(lh, sfx) {
			return TargetClassInternalDomain
		}
	}
	if !strings.Contains(lh, ".") {
		return TargetClassInternalDomain
	}

	return TargetClassExternal
}

// BuildReply constructs a 10-byte RFC 1928 reply frame with IPv4 BND.ADDR and BND.PORT.
func BuildReply(rep uint8, bindIP [4]byte, bindPort uint16) []byte {
	out := make([]byte, 10)
	out[0] = VersionSOCKS5
	out[1] = rep
	out[2] = 0x00
	out[3] = AtypIPv4
	copy(out[4:8], bindIP[:])
	binary.BigEndian.PutUint16(out[8:10], bindPort)
	return out
}

func normalizeTargetClass(tc string) string {
	switch tc {
	case TargetClassIMDS,
		TargetClassLoopback,
		TargetClassInternalRFC1918,
		TargetClassInternalDomain,
		TargetClassExternal:
		return tc
	default:
		return TargetClassExternal
	}
}

func sanitizeField(raw string, maxBytes int) string {
	if idx := strings.IndexAny(raw, "\r\n\x00"); idx >= 0 {
		raw = raw[:idx]
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl < 0 || b.Len()+rl > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

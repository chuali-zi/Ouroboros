package socksdecoy

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fuzzAddr string

func (a fuzzAddr) Network() string { return "tcp" }
func (a fuzzAddr) String() string  { return string(a) }

type fuzzConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *fuzzConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *fuzzConn) Write(p []byte) (int, error) {
	if c.w.Len() < 64<<10 {
		rem := (64 << 10) - c.w.Len()
		if len(p) > rem {
			c.w.Write(p[:rem])
		} else {
			c.w.Write(p)
		}
	}
	return len(p), nil
}
func (c *fuzzConn) Close() error                     { return nil }
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:1080") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:51234") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func validTargetClass(tc string) bool {
	switch tc {
	case TargetClassIMDS,
		TargetClassLoopback,
		TargetClassInternalRFC1918,
		TargetClassInternalDomain,
		TargetClassExternal:
		return true
	default:
		return false
	}
}

// FuzzSOCKS5WireAndTunnel (Fuzz #41) bombards RFC 1928/1929 pure wire parsers,
// TargetClass classification, synthetic HTTP/raw tunnel synthesis, and full
// handleConn execution without sockets while enforcing strict bounds, memory
// safety, and OpSec zero-leak invariants.
func FuzzSOCKS5WireAndTunnel(f *testing.F) {
	// Seed 1: Full UserPass + CONNECT IMDS IPv4 + HTTP GET.
	var s1 bytes.Buffer
	s1.Write(encodeGreeting(MethodNoAuth, MethodUserPass))
	s1.Write(encodeUserPass("svc-grid-egress", "nwk_forged_sample_0000000000000001"))
	s1.Write(encodeRequestIPv4(CmdConnect, [4]byte{169, 254, 169, 254}, 80))
	s1.WriteString("GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
	f.Add(s1.Bytes())

	// Seed 2: NoAuth + CONNECT internal domain + HTTP POST with body.
	var s2 bytes.Buffer
	s2.Write(encodeGreeting(MethodNoAuth))
	s2.Write(encodeRequestDomain(CmdConnect, "api.northwind-grid.example", 8443))
	s2.WriteString("POST /api/v1/sync HTTP/1.1\r\nHost: api.northwind-grid.example\r\nContent-Length: 16\r\n\r\n{\"token\":\"test\"}")
	f.Add(s2.Bytes())

	// Seed 3: NoAuth + CONNECT IPv6 IMDS + HTTP HEAD.
	var s3 bytes.Buffer
	s3.Write(encodeGreeting(MethodNoAuth))
	s3.Write(encodeRequestIPv6(CmdConnect, netip.MustParseAddr("fd00:ec2::254").As16(), 80))
	s3.WriteString("HEAD /latest/meta-data/ HTTP/1.1\r\nHost: [fd00:ec2::254]\r\n\r\n")
	f.Add(s3.Bytes())

	// Seed 4: NoAuth + CONNECT loopback + raw payload.
	var s4 bytes.Buffer
	s4.Write(encodeGreeting(MethodNoAuth))
	s4.Write(encodeRequestIPv4(CmdConnect, [4]byte{127, 0, 0, 1}, 6379))
	s4.WriteString("INFO\r\n")
	f.Add(s4.Bytes())

	// Seed 5: BIND / UDP ASSOCIATE / unsupported ATYP / bad versions / edge bytes.
	var s5 bytes.Buffer
	s5.Write(encodeGreeting(MethodNoAuth))
	s5.Write(encodeRequestIPv4(CmdBind, [4]byte{10, 0, 0, 1}, 8080))
	f.Add(s5.Bytes())

	var s6 bytes.Buffer
	s6.Write(encodeGreeting(MethodNoAuth))
	s6.Write(encodeRequestIPv4(CmdUDPAssociate, [4]byte{192, 168, 1, 1}, 53))
	f.Add(s6.Bytes())

	f.Add([]byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0x00})
	f.Add([]byte{VersionSOCKS5, 0x00})
	f.Add([]byte{VersionSOCKS5, 0x01, MethodUserPass, 0x02, 0x01, 'u', 0x01, 'p'})
	f.Add([]byte{VersionSOCKS5, 0x01, MethodNoAuth, VersionSOCKS5, CmdConnect, 0x00, 0x09, 1, 2, 3, 4})
	f.Add([]byte{VersionSOCKS5, 0x01, MethodNoAuth, VersionSOCKS5, CmdConnect, 0x00, AtypDomain, 0x00, 0x00, 0x50})
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{})

	world := compileCustomWorld(f)
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Pure wire parsers: strict byte-count bounds and panic freedom.
		_, gn, _ := ParseGreeting(bytes.NewReader(data))
		if gn < 0 || gn > len(data) || gn > 257 {
			t.Fatalf("ParseGreeting bytesRead out of bounds: n=%d len=%d", gn, len(data))
		}

		auth, an, _ := ParseUserPassAuth(bytes.NewReader(data))
		clear(auth.Password)
		if an < 0 || an > len(data) || an > 513 {
			t.Fatalf("ParseUserPassAuth bytesRead out of bounds: n=%d len=%d", an, len(data))
		}

		req, qn, qerr := ParseRequest(bytes.NewReader(data))
		if qn < 0 || qn > len(data) || qn > 262 {
			t.Fatalf("ParseRequest bytesRead out of bounds: n=%d len=%d", qn, len(data))
		}
		if qerr == nil && len(req.TargetHost) > maxTargetHostBytes {
			t.Fatalf("ParseRequest TargetHost exceeded 255B: %d", len(req.TargetHost))
		}

		// 2. ClassifyTarget & BuildReply invariants.
		hostSample := data
		if len(hostSample) > 300 {
			hostSample = hostSample[:300]
		}
		tc := ClassifyTarget(string(hostSample), world.Domain())
		if !validTargetClass(tc) {
			t.Fatalf("ClassifyTarget returned non-canonical class %q", tc)
		}
		var repCode uint8
		if len(data) > 0 {
			repCode = data[0]
		}
		reply := BuildReply(repCode, [4]byte{10, 240, 0, 10}, DefaultBindPort)
		if len(reply) != 10 || reply[0] != VersionSOCKS5 || reply[1] != repCode {
			t.Fatalf("BuildReply malformed: %x", reply)
		}

		// 3. BuildTunnelResponse invariants.
		var gotProbe Probe
		srv := New(Config{
			World:              world,
			MaxTunnelReadBytes: DefaultMaxTunnelReadBytes,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		tunnelSample := data
		if len(tunnelSample) > DefaultMaxTunnelReadBytes {
			tunnelSample = tunnelSample[:DefaultMaxTunnelReadBytes]
		}
		proto, _, httpPath, resp := srv.BuildTunnelResponse(tc, 80, tunnelSample, "")
		if proto != "http" && proto != "raw" {
			t.Fatalf("BuildTunnelResponse invalid proto: %q", proto)
		}
		if len(httpPath) > maxRecordedFieldBytes {
			t.Fatalf("BuildTunnelResponse httpPath exceeded 128B: %d", len(httpPath))
		}
		lowerResp := strings.ToLower(string(resp))
		for _, word := range banned {
			if strings.Contains(lowerResp, word) {
				t.Fatalf("BuildTunnelResponse OpSec leak %q", word)
			}
		}

		// 4. Full handleConn state-machine execution without sockets.
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.AuthMethods) > maxProbeAuthMethods {
			t.Fatalf("Probe.AuthMethods exceeded cap: %d", len(gotProbe.AuthMethods))
		}
		if len(gotProbe.Username) > maxUsernameBytes {
			t.Fatalf("Probe.Username exceeded 64B: %d", len(gotProbe.Username))
		}
		if gotProbe.PasswordLen < 0 {
			t.Fatalf("negative PasswordLen: %d", gotProbe.PasswordLen)
		}
		if len(gotProbe.TargetHost) > maxTargetHostBytes {
			t.Fatalf("Probe.TargetHost exceeded 255B: %d", len(gotProbe.TargetHost))
		}
		if len(gotProbe.TunnelPath) > maxRecordedFieldBytes {
			t.Fatalf("Probe.TunnelPath exceeded 128B: %d", len(gotProbe.TunnelPath))
		}
		if len(gotProbe.TunnelSnippet) > maxRecordedFieldBytes {
			t.Fatalf("Probe.TunnelSnippet exceeded 128B: %d", len(gotProbe.TunnelSnippet))
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.TargetClass != "" && !validTargetClass(gotProbe.TargetClass) {
			t.Fatalf("Probe.TargetClass non-canonical: %q", gotProbe.TargetClass)
		}
		if gotProbe.TunnelProtocol != "" && gotProbe.TunnelProtocol != "http" && gotProbe.TunnelProtocol != "raw" {
			t.Fatalf("Probe.TunnelProtocol invalid: %q", gotProbe.TunnelProtocol)
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
		lowerWire := strings.ToLower(fc.w.String())
		for _, word := range banned {
			if strings.Contains(lowerWire, word) {
				t.Fatalf("handleConn wire OpSec leak %q", word)
			}
		}
	})
}

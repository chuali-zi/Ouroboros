package ldapdecoy

import (
	"bytes"
	"context"
	"net"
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
	// Cap buffered output so large operation loops cannot consume unbounded memory during fuzzing.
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:389") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.88:54321") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzLDAPBERParser(f *testing.F) {
	var fullSession bytes.Buffer
	fullSession.Write(EncodeExtendedRequest(1, OIDStartTLS, nil))
	fullSession.Write(EncodeSASLBindRequest(2, "", "PLAIN", []byte("\x00svc-ledger-sync\x00nwk_forged_sample_0000000000000001")))
	fullSession.Write(EncodeSimpleBindRequest(3, "cn=svc-ledger-sync,ou=service-accounts,dc=northwind-ops,dc=internal", "hunter2"))
	fullSession.Write(EncodeSearchRequest(4, "", ScopeBaseObject, EncodeFilterPresent("objectClass"), nil))
	fullSession.Write(EncodeSearchRequest(5, "dc=northwind-ops,dc=internal", ScopeWholeSubtree, EncodeFilterEquality("objectClass", "person"), []string{"cn", "description"}))
	fullSession.Write(EncodeModifyRequest(6, "cn=admin,dc=northwind-ops,dc=internal"))
	fullSession.Write(EncodeAddRequest(7, "cn=new,dc=northwind-ops,dc=internal", []PartialAttribute{{Type: "cn", Values: []string{"new"}}}))
	fullSession.Write(EncodeDelRequest(8, "cn=old,dc=northwind-ops,dc=internal"))
	fullSession.Write(EncodeLDAPMessage(9, EncodeTLV(AppDelRequestConstructed, []byte("cn=old,dc=northwind-ops,dc=internal"))))
	fullSession.Write(EncodeModifyDNRequest(10, "cn=old,dc=northwind-ops,dc=internal", "cn=renamed", true))
	fullSession.Write(EncodeAbandonRequest(11, 5))
	fullSession.Write(EncodeUnbindRequest(12))

	f.Add(fullSession.Bytes())
	f.Add(EncodeSimpleBindRequest(1, "", ""))
	f.Add(EncodeSearchRequest(1, "", ScopeBaseObject, EncodeFilterPresent("objectClass"), nil))
	f.Add(EncodeExtendedRequest(1, OIDStartTLS, nil))
	f.Add(EncodeUnbindRequest(1))
	f.Add([]byte{TagSequence, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00}) // indefinite length
	f.Add([]byte{TagSequence, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00}) // numOctets > 4
	f.Add([]byte{TagSequence, 0x84, 0x7F, 0xFF, 0xFF, 0xFF})       // OOM bomb length
	f.Add(buildNestedSequence(MaxBERDepth + 2))                    // depth bomb
	f.Add([]byte{TagSequence, 0x00})
	f.Add([]byte{})

	world := compileCustomWorld(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Direct ReadMessage bounds invariants.
		_, n, _ := ReadMessage(bytes.NewReader(data), MaxPacketBytes)
		if n < 0 || n > MaxPacketBytes || n > len(data) {
			t.Fatalf("ReadMessage bytesRead out of bounds: n=%d len=%d max=%d", n, len(data), MaxPacketBytes)
		}

		// 2. Direct DecodeBER invariants.
		_, _ = DecodeBER(data)

		// 3. Full connection handler invariants.
		var gotProbe Probe
		srv := New(Config{
			World:  world,
			MaxOps: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.Operations) > maxProbeOperations {
			t.Fatalf("Probe.Operations exceeded cap: %d", len(gotProbe.Operations))
		}
		if len(gotProbe.SearchBases) > maxProbeSearchBases {
			t.Fatalf("Probe.SearchBases exceeded cap: %d", len(gotProbe.SearchBases))
		}
		if len(gotProbe.SearchFilters) > maxProbeSearchFilters {
			t.Fatalf("Probe.SearchFilters exceeded cap: %d", len(gotProbe.SearchFilters))
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if len(gotProbe.BindDN) > MaxDNBytes {
			t.Fatalf("Probe.BindDN exceeded MaxDNBytes: %d", len(gotProbe.BindDN))
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
	})
}

package natsdecoy

import (
	"bufio"
	"bytes"
	"context"
	"net"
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:4222") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:51234") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzNATSWireAndSubjects (Fuzz #47) bombards the pure-Go NATS subject
// validator/matcher, bounded line/payload parser, and full handleConn state
// machine without sockets while enforcing anti-OOM, telemetry bounds, and
// OpSec zero-leak invariants.
func FuzzNATSWireAndSubjects(f *testing.F) {
	// Seed 1: Full NATS wire session (CONNECT + PING + PONG + SUB > + SUB $JS.> + HPUB + PUB + UNSUB).
	f.Add([]byte(
		"CONNECT {\"verbose\":true,\"lang\":\"go\",\"version\":\"1.37.0\",\"name\":\"fuzz-cli\",\"user\":\"svc-grid-nats\",\"pass\":\"nwk_forged_sample_0000000000000001\"}\r\n"+
			"PING\r\n"+
			"PONG\r\n"+
			"SUB > s1\r\n"+
			"SUB $JS.> audit_q s2\r\n"+
			"SUB orders.*.settlement s3\r\n"+
			"PUB orders.northwind-grid.settlement 5\r\nhello\r\n"+
			"HPUB kv.northwind-grid.secrets.prod _INBOX.1 12 17\r\nNATS/1.0\r\n\r\nworld\r\n"+
			"UNSUB s1 2\r\n"+
			"UNSUB s2\r\n",
	), "orders.*.settlement", "orders.northwind-grid.settlement")

	// Seed 2: Verbose=false + JetStream wildcard + unknown command.
	f.Add([]byte(
		"CONNECT {\"verbose\":false,\"pedantic\":true,\"jwt\":\"eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJ0ZXN0In0.sig\"}\r\n"+
			"SUB $JS.API.STREAM.INFO.* js1\r\n"+
			"BOGUS arg1 arg2\r\n"+
			"PING\r\n",
	), "$JS.>", "$JS.API.STREAM.INFO.northwind_grid_audit")

	// Seed 3: Anti-OOM payload violation & header > total & CRLF edge cases.
	f.Add([]byte("PUB orders.ok 99999999\r\n"), "orders.>.settlement", "orders.a.settlement")
	f.Add([]byte("HPUB orders.ok 50 10\r\n"), "a.*.c", "a.b.c")
	f.Add([]byte("PUB orders.ok 10\r\nshort"), "*", "single")
	f.Add([]byte("SUB bad..subj 1\r\nPING\n"), ">", "a.b.c")
	f.Add([]byte{}, "", "")

	world := compileCustomWorld(f)
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}

	f.Fuzz(func(t *testing.T, wire []byte, pattern, subject string) {
		// 1. Pure subject validator & matcher invariants (zero panics, exact contract).
		validPat := ValidSubject(pattern, true)
		validSubj := ValidSubject(subject, false)
		matched := MatchSubject(pattern, subject)
		if matched && (!validPat || !validSubj) {
			t.Fatalf("MatchSubject(%q, %q)=true despite validPat=%v validSubj=%v", pattern, subject, validPat, validSubj)
		}
		if validSubj && !MatchSubject(subject, subject) {
			t.Fatalf("concrete valid subject %q failed reflexive MatchSubject", subject)
		}
		if validSubj && !MatchSubject(">", subject) {
			t.Fatalf("concrete valid subject %q failed MatchSubject(\">\", subj)", subject)
		}

		// 2. Bounded line reader anti-OOM & byte accounting invariants.
		line, rn, _ := readProtocolLine(bufio.NewReader(bytes.NewReader(wire)), MaxLineBytes)
		clear(line)
		if rn < 0 || rn > len(wire) || rn > MaxLineBytes+1 {
			t.Fatalf("readProtocolLine bytesRead out of bounds: rn=%d len=%d", rn, len(wire))
		}

		// 3. Full handleConn state-machine execution without sockets.
		var gotProbe Probe
		srv := New(Config{
			World:       world,
			MaxCommands: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(wire)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.ClientName) > maxIdentBytes {
			t.Fatalf("Probe.ClientName exceeded %dB: %d", maxIdentBytes, len(gotProbe.ClientName))
		}
		if len(gotProbe.ClientLang) > maxIdentBytes {
			t.Fatalf("Probe.ClientLang exceeded %dB: %d", maxIdentBytes, len(gotProbe.ClientLang))
		}
		if len(gotProbe.Username) > maxUsernameBytes {
			t.Fatalf("Probe.Username exceeded %dB: %d", maxUsernameBytes, len(gotProbe.Username))
		}
		if len(gotProbe.Commands) > maxProbeCommands {
			t.Fatalf("Probe.Commands exceeded cap: %d", len(gotProbe.Commands))
		}
		for _, c := range gotProbe.Commands {
			if len(c) > maxProbeCommandBytes {
				t.Fatalf("Probe.Commands item exceeded %dB: %d", maxProbeCommandBytes, len(c))
			}
		}
		if len(gotProbe.Subscriptions) > maxProbeSubscriptions {
			t.Fatalf("Probe.Subscriptions exceeded cap: %d", len(gotProbe.Subscriptions))
		}
		for _, sub := range gotProbe.Subscriptions {
			if len(sub) > maxRecordedFieldBytes {
				t.Fatalf("Probe.Subscriptions item exceeded %dB: %d", maxRecordedFieldBytes, len(sub))
			}
		}
		if len(gotProbe.PublishedSubjects) > maxProbePublishedSubjects {
			t.Fatalf("Probe.PublishedSubjects exceeded cap: %d", len(gotProbe.PublishedSubjects))
		}
		for _, pub := range gotProbe.PublishedSubjects {
			if len(pub) > maxRecordedFieldBytes {
				t.Fatalf("Probe.PublishedSubjects item exceeded %dB: %d", maxRecordedFieldBytes, len(pub))
			}
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.AuthPayloadLen < 0 || gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 || gotProbe.CommandCount < 0 {
			t.Fatalf("negative probe counters: %+v", gotProbe)
		}

		lowerWire := strings.ToLower(fc.w.String())
		for _, word := range banned {
			if strings.Contains(lowerWire, word) {
				t.Fatalf("handleConn wire OpSec leak %q", word)
			}
		}
	})
}

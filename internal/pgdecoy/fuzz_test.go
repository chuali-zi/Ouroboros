package pgdecoy

import (
	"bytes"
	"context"
	"io"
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
	// Cap buffered output so huge query loops cannot consume unbounded memory in fuzzing.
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:5432") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:54321") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzPGWireProtocol(f *testing.F) {
	var fullSession bytes.Buffer
	fullSession.Write(buildSSLRequest())
	fullSession.Write(buildStartupMessage("user", "svc-ledger-sync", "database", "northwind_ops_prod", "application_name", "fuzz"))
	fullSession.Write(buildPasswordMessage("nwk_forged_token_sample"))
	fullSession.Write(buildSimpleQuery("SELECT /* nested /* comment */ */ * FROM \"public\".\"api_keys\"; -- tail"))
	fullSession.Write(buildSimpleQuery("BEGIN; SELECT version(), current_user, current_database(), current_schema(); DELETE FROM users; COMMIT;"))
	fullSession.Write(buildSimpleQuery("SHOW ALL; SELECT * FROM pg_tables; SELECT * FROM information_schema.tables;"))
	fullSession.Write(buildTerminate())

	f.Add(fullSession.Bytes())
	f.Add(buildSSLRequest())
	f.Add(buildCancelRequest(10001, 0x12345678))
	f.Add(buildStartupMessage("user", "postgres"))
	f.Add(buildStartupMessage())
	f.Add(buildSimpleQuery("SELECT 1;"))
	f.Add(buildPasswordMessage("secret"))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{'Q', 0, 0, 0, 3})
	f.Add([]byte{'Q', 0x7f, 0xff, 0xff, 0xff})
	f.Add([]byte{'P', 0, 0, 0, 8, 0, 'S', 0, 0})
	f.Add([]byte{})

	world := compileCustomWorld(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Direct startup packet parser invariants.
		pkt, sn, serr := ReadStartupPacket(bytes.NewReader(data), MaxStartupBytes)
		if sn < 0 || sn > MaxStartupBytes || sn > len(data) {
			t.Fatalf("ReadStartupPacket out-of-bounds bytesRead=%d (len=%d max=%d)", sn, len(data), MaxStartupBytes)
		}
		if serr == nil && len(pkt.Params) > MaxStartupParams {
			t.Fatalf("ReadStartupPacket params=%d > MaxStartupParams=%d", len(pkt.Params), MaxStartupParams)
		}

		// 2. Direct frontend message parser invariants.
		_, payload, fn, ferr := ReadFrontendMessage(bytes.NewReader(data), MaxMessageBytes)
		if fn < 0 || fn > MaxMessageBytes || fn > len(data) {
			t.Fatalf("ReadFrontendMessage out-of-bounds bytesRead=%d (len=%d max=%d)", fn, len(data), MaxMessageBytes)
		}
		if ferr == nil && len(payload) > MaxMessageBytes-5 {
			t.Fatalf("ReadFrontendMessage payload=%d exceeds MaxMessageBytes-5", len(payload))
		}
		if ferr != nil && ferr != io.EOF && payload != nil {
			t.Fatalf("ReadFrontendMessage returned non-nil payload on error: %v", ferr)
		}

		// 3. Lexical SQL parser invariants.
		sqlInput := data
		if len(sqlInput) > MaxMessageBytes {
			sqlInput = sqlInput[:MaxMessageBytes]
		}
		stmts := splitSQLStatements(string(sqlInput))
		if len(stmts) > maxStatementsPerQuery {
			t.Fatalf("splitSQLStatements exceeded cap: %d > %d", len(stmts), maxStatementsPerQuery)
		}
		for _, stmt := range stmts {
			toks := tokenizeSQL(stmt)
			if len(toks) > maxSQLTokens {
				t.Fatalf("tokenizeSQL exceeded cap: %d > %d", len(toks), maxSQLTokens)
			}
		}

		// 4. Full connection handler invariants.
		var gotProbe Probe
		srv := New(Config{
			World:      world,
			MaxQueries: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.Queries) > maxProbeQueries {
			t.Fatalf("Probe.Queries exceeded cap: %d", len(gotProbe.Queries))
		}
		for _, q := range gotProbe.Queries {
			if len(q) > maxProbeQueryBytes {
				t.Fatalf("Probe.Queries entry exceeded 256B: %d", len(q))
			}
		}
		if len(gotProbe.SensitiveTables) > maxProbeSensitiveTables {
			t.Fatalf("Probe.SensitiveTables exceeded cap: %d", len(gotProbe.SensitiveTables))
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
	})
}

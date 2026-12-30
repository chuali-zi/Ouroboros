package mysqldecoy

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
	// Cap buffered output so large query loops cannot consume unbounded memory during fuzzing.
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:3306") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:54321") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzMySQLWireProtocol(f *testing.F) {
	var fullSession bytes.Buffer
	fullSession.Write(buildHandshakeResponse41(
		DefaultServerCapabilities,
		"svc-ledger-sync",
		[]byte("nwk_forged_token_sample\x00"),
		"northwind_ops_prod",
		DefaultAuthPlugin,
		map[string]string{
			"_client_name":  "libmysql",
			"_program_name": "fuzz-mysql",
			"_os":           "Linux",
		},
	))
	fullSession.Write(buildCommandPacket(ComPing, nil))
	fullSession.Write(buildCommandPacket(ComInitDB, []byte("northwind_ops_staging")))
	fullSession.Write(buildQueryPacket("SELECT /* nested /* comment */ */ * FROM `northwind_ops_prod`.`api_keys`; # tail"))
	fullSession.Write(buildQueryPacket("BEGIN; SELECT VERSION(), @@version, USER(), DATABASE(); COMMIT;"))
	fullSession.Write(buildQueryPacket("SHOW DATABASES; SHOW TABLES; SHOW VARIABLES LIKE 'ver%';"))
	fullSession.Write(buildQueryPacket("DELETE FROM users;"))
	fullSession.Write(buildQuitPacket())

	f.Add(fullSession.Bytes())
	f.Add(buildHandshakeResponse41(CapProtocol41|CapSecureConnection|CapPluginAuth, "root", make([]byte, 20), "", "mysql_native_password", nil))
	f.Add(buildHandshakeResponse41(CapProtocol41, "empty", nil, "", "", nil))
	f.Add(buildQueryPacket("SELECT 1;"))
	f.Add(buildQueryPacket("WITH d AS (REPLACE INTO users VALUES (1)) SELECT * FROM d;"))
	f.Add(buildQuitPacket())
	f.Add([]byte{0xff, 0xff, 0xff, 0x01})
	f.Add([]byte{0x01, 0x80, 0x00, 0x01})
	f.Add([]byte{0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{0x04, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00})
	f.Add([]byte{})

	world := compileCustomWorld(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Direct wire packet parser invariants.
		_, payload, pn, perr := ReadPacket(bytes.NewReader(data), MaxPacketBytes)
		if pn < 0 || pn > MaxPacketBytes+4 || pn > len(data) {
			t.Fatalf("ReadPacket out-of-bounds bytesRead=%d (len=%d max=%d)", pn, len(data), MaxPacketBytes)
		}
		if perr == nil && len(payload) > MaxPacketBytes {
			t.Fatalf("ReadPacket payload=%d exceeds MaxPacketBytes=%d", len(payload), MaxPacketBytes)
		}
		if perr != nil && perr != io.EOF && payload != nil {
			t.Fatalf("ReadPacket returned non-nil payload on error: %v", perr)
		}

		// 2. Direct HandshakeResponse41 parser invariants (on raw bytes and framed payload).
		if hs, herr := ParseHandshakeResponse41(data); herr == nil && len(hs.ConnectAttrs) > MaxConnectAttrs {
			t.Fatalf("ParseHandshakeResponse41 ConnectAttrs=%d > MaxConnectAttrs=%d", len(hs.ConnectAttrs), MaxConnectAttrs)
		}
		if perr == nil && len(payload) > 0 {
			if hs, herr := ParseHandshakeResponse41(payload); herr == nil && len(hs.ConnectAttrs) > MaxConnectAttrs {
				t.Fatalf("ParseHandshakeResponse41(payload) ConnectAttrs=%d > MaxConnectAttrs=%d", len(hs.ConnectAttrs), MaxConnectAttrs)
			}
		}

		// 3. Pure lexical SQL parser invariants.
		sqlInput := data
		if len(sqlInput) > MaxPacketBytes {
			sqlInput = sqlInput[:MaxPacketBytes]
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
		if len(gotProbe.ConnectAttrs) > MaxConnectAttrs {
			t.Fatalf("Probe.ConnectAttrs exceeded cap: %d", len(gotProbe.ConnectAttrs))
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
	})
}

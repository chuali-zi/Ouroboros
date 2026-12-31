package mongodecoy

import (
	"bytes"
	"context"
	"encoding/binary"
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:27017") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:51234") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzMongoWireAndBSON (Fuzz #43) bombards the pure-Go BSON 1.1 codec,
// MongoDB Wire Protocol OP_MSG/OP_QUERY/OP_REPLY parser, and full handleConn
// state machine without sockets while enforcing anti-OOM, recursion depth,
// telemetry bounds, and OpSec zero-leak invariants.
func FuzzMongoWireAndBSON(f *testing.F) {
	// Seed 1: Full OP_MSG session (hello + buildInfo + saslStart PLAIN + listDatabases + find + insert).
	var s1 bytes.Buffer
	s1.Write(mustEncodeOpMsg(f, 1, BSONDoc{
		{Key: "hello", Type: BSONTypeInt32, Int32: 1},
		{Key: "client", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "application", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: "mongosh"}}},
			{Key: "driver", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: "nodejs"}}},
		}},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	}))
	s1.Write(mustEncodeOpMsg(f, 2, BSONDoc{{Key: "buildInfo", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "admin"}}))
	s1.Write(mustEncodeOpMsg(f, 3, BSONDoc{
		{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: BSONTypeBinary, Binary: []byte("\x00svc-grid-db\x00nwk_forged_sample_0000000000000001")},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	}))
	s1.Write(mustEncodeOpMsg(f, 4, BSONDoc{{Key: "listDatabases", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "admin"}}))
	s1.Write(mustEncodeOpMsg(f, 5, BSONDoc{{Key: "find", Type: BSONTypeString, Str: "service_tokens"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}}))
	f.Add(s1.Bytes())

	// Seed 2: OP_MSG with Section Kind 1 doc sequence + FlagChecksumPresent.
	f.Add(encodeTestOpMsgWithSeqAndFlags(f, 9, FlagChecksumPresent,
		BSONDoc{{Key: "insert", Type: BSONTypeString, Str: "users"}, {Key: "$db", Type: BSONTypeString, Str: "admin"}},
		"documents",
		[]BSONDoc{{{Key: "k", Type: BSONTypeString, Str: "v"}}},
	))

	// Seed 3: OP_MSG with SCRAM-SHA-256 + speculativeAuthenticate.
	f.Add(mustEncodeOpMsg(f, 10, BSONDoc{
		{Key: "hello", Type: BSONTypeInt32, Int32: 1},
		{Key: "speculativeAuthenticate", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
			{Key: "mechanism", Type: BSONTypeString, Str: "SCRAM-SHA-256"},
			{Key: "payload", Type: BSONTypeBinary, Binary: []byte("n,,n=ops=2Cadmin,r=nonce12345")},
		}},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	}))

	// Seed 4: Legacy OP_QUERY isMaster + direct collection find.
	var s4 bytes.Buffer
	s4.Write(encodeTestOpQuery(f, 1, "admin.$cmd", BSONDoc{{Key: "isMaster", Type: BSONTypeInt32, Int32: 1}}, nil))
	s4.Write(encodeTestOpQuery(f, 2, "northwind_grid_prod.api_credentials", BSONDoc{{Key: "active", Type: BSONTypeBool, Bool: true}}, nil))
	f.Add(s4.Bytes())

	// Seed 5: BSON depth bomb (9 levels nested) & raw BSON document with all types.
	f.Add(buildRawNestedBSON(MaxBSONNestingDepth+1, BSONTypeDocument))
	f.Add(buildRawNestedBSON(MaxBSONNestingDepth+1, BSONTypeArray))
	rawAll, _ := EncodeBSON(BSONDoc{
		{Key: "d", Type: BSONTypeDouble, Float64: 1.0},
		{Key: "s", Type: BSONTypeString, Str: "hello"},
		{Key: "b", Type: BSONTypeBool, Bool: true},
		{Key: "n", Type: BSONTypeNull},
		{Key: "i32", Type: BSONTypeInt32, Int32: 7},
		{Key: "i64", Type: BSONTypeInt64, Int64: 42},
		{Key: "ts", Type: BSONTypeTimestamp, Timestamp: 99},
		{Key: "bin", Type: BSONTypeBinary, Binary: []byte{1, 2, 3}},
	})
	f.Add(rawAll)

	// Seed 6: Oversized header OOM probe & edge bytes.
	var huge [16]byte
	binary.LittleEndian.PutUint32(huge[0:4], 1<<30)
	binary.LittleEndian.PutUint32(huge[12:16], uint32(OpMsg))
	f.Add(huge[:])
	f.Add([]byte{5, 0, 0, 0, 0})
	f.Add([]byte{})

	world := compileCustomWorld(f)
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Pure BSON decoder/encoder invariants.
		doc, consumed, berr := DecodeBSON(data)
		if berr == nil {
			if consumed < MinBSONDocBytes || consumed > len(data) || consumed > MaxBSONDocBytes {
				t.Fatalf("DecodeBSON consumed out of bounds: consumed=%d len=%d", consumed, len(data))
			}
			if _, eerr := EncodeBSON(doc); eerr != nil {
				clearBSONDocBinary(doc)
				t.Fatalf("EncodeBSON failed on valid decoded BSONDoc: %v", eerr)
			}
			clearBSONDocBinary(doc)
		}

		// 2. Pure Wire parser invariants (pre-alloc OOM safety & exact read bounds).
		msg, rn, _ := ReadMessage(bytes.NewReader(data))
		clearWireMessageBinary(&msg)
		if rn < 0 || rn > len(data) || rn > MaxMessageBytes {
			t.Fatalf("ReadMessage bytesRead out of bounds: n=%d len=%d", rn, len(data))
		}

		// 3. Full handleConn state-machine execution without sockets.
		var gotProbe Probe
		srv := New(Config{
			World:       world,
			MaxMessages: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.Username) > maxUsernameBytes {
			t.Fatalf("Probe.Username exceeded 64B: %d", len(gotProbe.Username))
		}
		if len(gotProbe.Commands) > maxProbeCommands {
			t.Fatalf("Probe.Commands exceeded cap: %d", len(gotProbe.Commands))
		}
		if len(gotProbe.Databases) > maxProbeDatabases {
			t.Fatalf("Probe.Databases exceeded cap: %d", len(gotProbe.Databases))
		}
		if len(gotProbe.Collections) > maxProbeCollections {
			t.Fatalf("Probe.Collections exceeded cap: %d", len(gotProbe.Collections))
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

package mongodecoy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const customScenarioJSON = `{
	"version": "1.0",
	"product": "Northwind Grid",
	"org": "Northwind Industrial Telemetry",
	"domain": "northwind-grid.example",
	"server_header": "nw-edge/2.4",
	"token_prefix": "nwk",
	"seed": 424242,
	"deep_loop_depth": 4,
	"regions": ["eu-central-1", "us-west-2"],
	"tiers": ["prod", "staging"],
	"services": [
		{"slug": "grid-telemetry", "name": "Grid Telemetry", "owner": "ot-ops", "port": 8443, "summary": "SCADA telemetry ingest"},
		{"slug": "substation-ctrl", "name": "Substation Controller", "owner": "ot-ops", "port": 8444, "summary": "PLC control gateway"}
	],
	"lure_accounts": [
		{"username": "svc-grid-db", "role": "db-operator", "scope": "db:read api:internal"},
		{"username": "audit-bot", "role": "compliance-reader", "scope": "read:audit"}
	]
}`

func compileCustomWorld(tb testing.TB) *scene.World {
	tb.Helper()
	w, err := scene.Compile([]byte(customScenarioJSON))
	if err != nil {
		tb.Fatalf("scene.Compile custom profile: %v", err)
	}
	return w
}

func startTestServer(t *testing.T, cfg Config) (addr string, srv *Server, shutdown func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv = New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, ln)
	}()
	return ln.Addr().String(), srv, func() {
		cancel()
		_ = ln.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve returned error: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("Serve did not exit promptly")
		}
	}
}

func readProbe(t *testing.T, ch <-chan Probe) Probe {
	t.Helper()
	select {
	case p := <-ch:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OnProbe callback")
		return Probe{}
	}
}

func mustEncodeOpMsg(tb testing.TB, reqID int32, doc BSONDoc) []byte {
	tb.Helper()
	b, err := EncodeOpMsg(reqID, 0, doc)
	if err != nil {
		tb.Fatalf("EncodeOpMsg: %v", err)
	}
	return b
}

func encodeTestOpQuery(tb testing.TB, reqID int32, fullColl string, query BSONDoc, proj BSONDoc) []byte {
	tb.Helper()
	qBytes, err := EncodeBSON(query)
	if err != nil {
		tb.Fatalf("EncodeBSON query: %v", err)
	}
	var pBytes []byte
	if proj != nil {
		pBytes, err = EncodeBSON(proj)
		if err != nil {
			tb.Fatalf("EncodeBSON proj: %v", err)
		}
	}
	bodyLen := 4 + len(fullColl) + 1 + 8 + len(qBytes) + len(pBytes)
	totalLen := MsgHeaderLen + bodyLen
	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(out[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(out[8:12], 0)
	binary.LittleEndian.PutUint32(out[12:16], uint32(OpQuery))
	pos := 16
	binary.LittleEndian.PutUint32(out[pos:pos+4], 0) // flags
	pos += 4
	copy(out[pos:], fullColl)
	pos += len(fullColl)
	out[pos] = 0x00
	pos++
	binary.LittleEndian.PutUint32(out[pos:pos+4], 0)           // numberToSkip
	binary.LittleEndian.PutUint32(out[pos+4:pos+8], uint32(1)) // numberToReturn
	pos += 8
	copy(out[pos:], qBytes)
	pos += len(qBytes)
	copy(out[pos:], pBytes)
	return out
}

func encodeTestOpMsgWithSeqAndFlags(tb testing.TB, reqID int32, flags uint32, body BSONDoc, seqIdent string, seqDocs []BSONDoc) []byte {
	tb.Helper()
	bodyBytes, err := EncodeBSON(body)
	if err != nil {
		tb.Fatalf("EncodeBSON body: %v", err)
	}
	var payload bytes.Buffer
	var u4 [4]byte
	binary.LittleEndian.PutUint32(u4[:], flags)
	payload.Write(u4[:])
	payload.WriteByte(SectionKindBody)
	payload.Write(bodyBytes)

	if seqIdent != "" {
		var seqBuf bytes.Buffer
		seqBuf.WriteString(seqIdent)
		seqBuf.WriteByte(0x00)
		for _, sd := range seqDocs {
			sb, err := EncodeBSON(sd)
			if err != nil {
				tb.Fatalf("EncodeBSON seq doc: %v", err)
			}
			seqBuf.Write(sb)
		}
		payload.WriteByte(SectionKindDocSequence)
		binary.LittleEndian.PutUint32(u4[:], uint32(4+seqBuf.Len()))
		payload.Write(u4[:])
		payload.Write(seqBuf.Bytes())
	}

	if flags&FlagChecksumPresent != 0 {
		payload.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF})
	}

	totalLen := MsgHeaderLen + payload.Len()
	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(out[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(out[8:12], 0)
	binary.LittleEndian.PutUint32(out[12:16], uint32(OpMsg))
	copy(out[16:], payload.Bytes())
	return out
}

func sendOpMsgAndRead(t *testing.T, conn net.Conn, reqID int32, doc BSONDoc) WireMessage {
	t.Helper()
	frame := mustEncodeOpMsg(t, reqID, doc)
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write OP_MSG reqID=%d: %v", reqID, err)
	}
	reply, _, err := ReadMessage(conn)
	if err != nil {
		t.Fatalf("ReadMessage reply reqID=%d: %v", reqID, err)
	}
	if reply.OpCode != OpMsg {
		t.Fatalf("expected OpMsg reply (%d), got %d", OpMsg, reply.OpCode)
	}
	if reply.ResponseTo != reqID {
		t.Fatalf("reply ResponseTo=%d, want %d", reply.ResponseTo, reqID)
	}
	return reply
}

// TestZeroOutboundDialingAndImportDAGAST statically inspects the AST of every
// non-test Go source file in internal/mongodecoy to guarantee:
//  1. Strictly ZERO outbound dialing symbols (net.Dial*, net.Dialer, http.Client, etc.).
//  2. Strict Import DAG (Go stdlib + internal/scene only; zero engine,
//     zero regex, zero net/http, zero command-execution packages including comments).
func TestZeroOutboundDialingAndImportDAGAST(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("os.ReadDir: %v", err)
	}

	forbiddenImports := map[string]bool{
		"net/http":     true,
		"reg" + "exp":  true,
		"os/" + "exec": true,
		"github.com/chuali-zi/Ouroboros/internal/" + "engine": true,
	}
	forbiddenSelectors := map[string]bool{
		"Dial":             true,
		"DialTimeout":      true,
		"DialTCP":          true,
		"DialUDP":          true,
		"DialIP":           true,
		"DialUnix":         true,
		"DialContext":      true,
		"Dialer":           true,
		"DefaultClient":    true,
		"DefaultTransport": true,
	}

	fset := token.NewFileSet()
	nonTestCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		nonTestCount++

		file, perr := parser.ParseFile(fset, filepath.Clean(name), nil, parser.ParseComments)
		if perr != nil {
			t.Fatalf("parser.ParseFile(%s): %v", name, perr)
		}

		for _, cg := range file.Comments {
			for _, c := range cg.List {
				if strings.Contains(strings.ToLower(c.Text), "os/"+"exec") {
					t.Errorf("%s:%d: prohibited reference in comment: %s",
						name, fset.Position(c.Pos()).Line, c.Text)
				}
			}
		}

		for _, imp := range file.Imports {
			path, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				t.Fatalf("%s: unquote import %s: %v", name, imp.Path.Value, uerr)
			}
			if forbiddenImports[path] {
				t.Errorf("%s: forbidden import %q", name, path)
			}
			firstElem, _, _ := strings.Cut(path, "/")
			if strings.Contains(firstElem, ".") && path != "github.com/chuali-zi/Ouroboros/internal/scene" {
				t.Errorf("%s: import %q violates strict Import DAG", name, path)
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if forbiddenSelectors[sel.Sel.Name] {
				t.Errorf("%s:%d: forbidden outbound dial symbol %q",
					name, fset.Position(sel.Pos()).Line, sel.Sel.Name)
			}
			return true
		})
	}
	if nonTestCount < 3 {
		t.Fatalf("expected >= 3 non-test source files, found %d", nonTestCount)
	}
}

func TestBSONAllTypesRoundTrip(t *testing.T) {
	orig := BSONDoc{
		{Key: "cmd", Type: BSONTypeString, Str: "hello"},
		{Key: "ok", Type: BSONTypeDouble, Float64: 1.5},
		{Key: "count", Type: BSONTypeInt32, Int32: -42},
		{Key: "big", Type: BSONTypeInt64, Int64: math.MaxInt64 - 7},
		{Key: "flag_t", Type: BSONTypeBool, Bool: true},
		{Key: "flag_f", Type: BSONTypeBool, Bool: false},
		{Key: "empty", Type: BSONTypeNull},
		{Key: "ts", Type: BSONTypeTimestamp, Timestamp: 0x0102030405060708},
		{Key: "bin", Type: BSONTypeBinary, BinSubtype: BSONBinaryGeneric, Binary: []byte{0x00, 0x01, 0xFE, 0xFF}},
		{Key: "bin_empty", Type: BSONTypeBinary, BinSubtype: 0x04, Binary: []byte{}},
		{Key: "nested", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "inner", Type: BSONTypeString, Str: "val"},
			{Key: "empty_doc", Type: BSONTypeDocument, Doc: BSONDoc{}},
		}},
		{Key: "arr", Type: BSONTypeArray, Arr: []BSONElem{
			{Type: BSONTypeString, Str: "SCRAM-SHA-256"},
			{Type: BSONTypeInt32, Int32: 21},
			{Type: BSONTypeDocument, Doc: BSONDoc{{Key: "k", Type: BSONTypeBool, Bool: true}}},
		}},
	}

	encoded, err := EncodeBSON(orig)
	if err != nil {
		t.Fatalf("EncodeBSON: %v", err)
	}
	// Append trailing sentinel bytes to ensure DecodeBSON consumes only the document prefix.
	withTail := append(append([]byte(nil), encoded...), 0xAA, 0xBB)
	decoded, consumed, err := DecodeBSON(withTail)
	if err != nil {
		t.Fatalf("DecodeBSON: %v", err)
	}
	if consumed != len(encoded) {
		t.Fatalf("consumed=%d, want %d", consumed, len(encoded))
	}
	if len(decoded) != len(orig) {
		t.Fatalf("len(decoded)=%d, want %d", len(decoded), len(orig))
	}
	// Check key ordering preserved (critical for MongoDB command name as first key).
	if decoded[0].Key != "cmd" || decoded[0].Str != "hello" {
		t.Fatalf("first elem mismatch: %+v", decoded[0])
	}
	if decoded[1].Float64 != 1.5 || decoded[2].Int32 != -42 || decoded[3].Int64 != math.MaxInt64-7 {
		t.Fatalf("numeric decode mismatch: %+v", decoded[1:4])
	}
	if !decoded[4].Bool || decoded[5].Bool || decoded[6].Type != BSONTypeNull {
		t.Fatalf("bool/null decode mismatch: %+v", decoded[4:7])
	}
	if decoded[7].Timestamp != 0x0102030405060708 {
		t.Fatalf("timestamp mismatch: %x", decoded[7].Timestamp)
	}
	if !bytes.Equal(decoded[8].Binary, []byte{0x00, 0x01, 0xFE, 0xFF}) || decoded[9].BinSubtype != 0x04 || len(decoded[9].Binary) != 0 {
		t.Fatalf("binary mismatch: %+v %+v", decoded[8], decoded[9])
	}
	if len(decoded[10].Doc) != 2 || decoded[10].Doc[0].Str != "val" || len(decoded[10].Doc[1].Doc) != 0 {
		t.Fatalf("nested doc mismatch: %+v", decoded[10])
	}
	if len(decoded[11].Arr) != 3 || decoded[11].Arr[0].Key != "0" || decoded[11].Arr[0].Str != "SCRAM-SHA-256" ||
		decoded[11].Arr[1].Key != "1" || decoded[11].Arr[1].Int32 != 21 || !decoded[11].Arr[2].Doc[0].Bool {
		t.Fatalf("array mismatch: %+v", decoded[11])
	}
}

func TestBSONToleratesObjectIDAndDateTime(t *testing.T) {
	// Hand-craft a BSON document containing find="users", _id=ObjectID(12B), ts=DateTime(8B), $db="admin".
	var body bytes.Buffer
	// find: "users"
	body.WriteByte(BSONTypeString)
	body.WriteString("find\x00")
	_ = binary.Write(&body, binary.LittleEndian, int32(6))
	body.WriteString("users\x00")
	// _id: ObjectID (0x07, 12 bytes)
	body.WriteByte(BSONTypeObjectID)
	body.WriteString("_id\x00")
	body.Write([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	// createdAt: DateTime (0x09, 8 bytes)
	body.WriteByte(BSONTypeDateTime)
	body.WriteString("createdAt\x00")
	_ = binary.Write(&body, binary.LittleEndian, int64(1767225600000))
	// $db: "admin"
	body.WriteByte(BSONTypeString)
	body.WriteString("$db\x00")
	_ = binary.Write(&body, binary.LittleEndian, int32(6))
	body.WriteString("admin\x00")

	total := 4 + body.Len() + 1
	raw := make([]byte, total)
	binary.LittleEndian.PutUint32(raw[0:4], uint32(total))
	copy(raw[4:], body.Bytes())
	raw[total-1] = 0x00

	doc, n, err := DecodeBSON(raw)
	if err != nil {
		t.Fatalf("DecodeBSON with ObjectID+DateTime failed: %v", err)
	}
	if n != total {
		t.Fatalf("consumed=%d, want %d", n, total)
	}
	if len(doc) != 2 || doc[0].Key != "find" || doc[0].Str != "users" || doc[1].Key != "$db" || doc[1].Str != "admin" {
		t.Fatalf("unexpected decoded doc: %+v", doc)
	}

	// Truncated ObjectID and DateTime must fail cleanly.
	truncOID := []byte{16, 0, 0, 0, BSONTypeObjectID, 'a', 0, 1, 2, 3, 4, 5, 6, 7, 8, 0}
	if _, _, err := DecodeBSON(truncOID); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("truncated ObjectID: got %v, want ErrInvalidBSON", err)
	}
	truncDT := []byte{12, 0, 0, 0, BSONTypeDateTime, 'd', 0, 1, 2, 3, 4, 0}
	if _, _, err := DecodeBSON(truncDT); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("truncated DateTime: got %v, want ErrInvalidBSON", err)
	}
}

func buildRawNestedBSON(levels int, elemType byte) []byte {
	// Leaf doc: {x: int32(1)}
	inner, err := EncodeBSON(BSONDoc{{Key: "x", Type: BSONTypeInt32, Int32: 1}})
	if err != nil {
		panic(err)
	}
	for i := 0; i < levels; i++ {
		var buf bytes.Buffer
		buf.Write([]byte{0, 0, 0, 0})
		buf.WriteByte(elemType)
		buf.WriteString("n\x00")
		buf.Write(inner)
		buf.WriteByte(0x00)
		b := buf.Bytes()
		binary.LittleEndian.PutUint32(b[0:4], uint32(len(b)))
		inner = b
	}
	return inner
}

func TestBSONDepthBombAndBounds(t *testing.T) {
	// Depth 8 succeeds for both Document and Array nesting.
	okDocRaw := buildRawNestedBSON(MaxBSONNestingDepth, BSONTypeDocument)
	if _, _, err := DecodeBSON(okDocRaw); err != nil {
		t.Fatalf("depth %d doc should succeed: %v", MaxBSONNestingDepth, err)
	}
	okArrRaw := buildRawNestedBSON(MaxBSONNestingDepth, BSONTypeArray)
	if _, _, err := DecodeBSON(okArrRaw); err != nil {
		t.Fatalf("depth %d array should succeed: %v", MaxBSONNestingDepth, err)
	}

	// Depth 9 MUST return ErrBSONDepthExceeded for both Document and Array nesting.
	bombDocRaw := buildRawNestedBSON(MaxBSONNestingDepth+1, BSONTypeDocument)
	if _, _, err := DecodeBSON(bombDocRaw); !errors.Is(err, ErrBSONDepthExceeded) {
		t.Fatalf("depth %d doc: got %v, want ErrBSONDepthExceeded", MaxBSONNestingDepth+1, err)
	}
	bombArrRaw := buildRawNestedBSON(MaxBSONNestingDepth+1, BSONTypeArray)
	if _, _, err := DecodeBSON(bombArrRaw); !errors.Is(err, ErrBSONDepthExceeded) {
		t.Fatalf("depth %d array: got %v, want ErrBSONDepthExceeded", MaxBSONNestingDepth+1, err)
	}

	// EncodeBSON also enforces MaxBSONNestingDepth.
	deep := BSONDoc{{Key: "leaf", Type: BSONTypeInt32, Int32: 1}}
	for i := 0; i < MaxBSONNestingDepth+1; i++ {
		deep = BSONDoc{{Key: "n", Type: BSONTypeDocument, Doc: deep}}
	}
	if _, err := EncodeBSON(deep); !errors.Is(err, ErrBSONDepthExceeded) {
		t.Fatalf("EncodeBSON depth bomb: got %v, want ErrBSONDepthExceeded", err)
	}

	// Pre-allocation OOM: declared docLen > 64 KiB on tiny input must fail fast with ErrBSONTooLarge.
	hugeHeader := []byte{0xFF, 0xFF, 0xFF, 0x3F, 0x00}
	if _, _, err := DecodeBSON(hugeHeader); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("huge docLen: got %v, want ErrBSONTooLarge", err)
	}

	// Negative / tiny docLen and missing NUL terminator.
	negHeader := []byte{0xFF, 0xFF, 0xFF, 0xFF, 0x00}
	if _, _, err := DecodeBSON(negHeader); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("negative docLen: got %v, want ErrInvalidBSON", err)
	}
	noNul := []byte{5, 0, 0, 0, 0x01}
	if _, _, err := DecodeBSON(noNul); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("missing NUL: got %v, want ErrInvalidBSON", err)
	}
	// Truncated document claiming 100 bytes with only 8 provided.
	truncDoc := []byte{100, 0, 0, 0, BSONTypeNull, 'a', 0, 0}
	if _, _, err := DecodeBSON(truncDoc); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("truncated doc: got %v, want ErrInvalidBSON", err)
	}
	// Invalid bool byte (0x02).
	badBool := []byte{9, 0, 0, 0, BSONTypeBool, 'b', 0, 0x02, 0}
	if _, _, err := DecodeBSON(badBool); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("bad bool: got %v, want ErrInvalidBSON", err)
	}
	// Unsupported type tag (0x77).
	badType := []byte{9, 0, 0, 0, 0x77, 'x', 0, 0x01, 0}
	if _, _, err := DecodeBSON(badType); !errors.Is(err, ErrBSONUnsupportedType) {
		t.Fatalf("unsupported type: got %v, want ErrBSONUnsupportedType", err)
	}

	// String > MaxBSONStringBytes & Binary > MaxBSONBinaryBytes rejected on encode and decode.
	if _, err := EncodeBSON(BSONDoc{{Key: "s", Type: BSONTypeString, Str: strings.Repeat("a", MaxBSONStringBytes+1)}}); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("oversized string encode: got %v, want ErrBSONTooLarge", err)
	}
	if _, err := EncodeBSON(BSONDoc{{Key: "b", Type: BSONTypeBinary, Binary: make([]byte, MaxBSONBinaryBytes+1)}}); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("oversized binary encode: got %v, want ErrBSONTooLarge", err)
	}
	if _, err := EncodeBSON(BSONDoc{{Key: strings.Repeat("k", MaxBSONKeyBytes+1), Type: BSONTypeNull}}); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("oversized key encode: got %v, want ErrBSONTooLarge", err)
	}
	if _, err := EncodeBSON(BSONDoc{{Key: "bad\x00key", Type: BSONTypeNull}}); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("NUL key encode: got %v, want ErrInvalidBSON", err)
	}
	if _, err := EncodeBSON(BSONDoc{{Key: "u", Type: 0x77}}); !errors.Is(err, ErrBSONUnsupportedType) {
		t.Fatalf("unsupported type encode: got %v, want ErrBSONUnsupportedType", err)
	}

	// MaxBSONFields (129 fields in one doc) -> ErrBSONElementLimit.
	tooManyFields := make(BSONDoc, MaxBSONFields+1)
	for i := range tooManyFields {
		tooManyFields[i] = BSONElem{Key: fmt.Sprintf("f%d", i), Type: BSONTypeNull}
	}
	if _, err := EncodeBSON(tooManyFields); !errors.Is(err, ErrBSONElementLimit) {
		t.Fatalf("too many fields encode: got %v, want ErrBSONElementLimit", err)
	}

	// MaxBSONTotalElements (>512 total across subdocs) -> ErrBSONElementLimit.
	bigTree := make(BSONDoc, 0, 6)
	for g := 0; g < 6; g++ {
		sub := make(BSONDoc, 90)
		for i := range sub {
			sub[i] = BSONElem{Key: fmt.Sprintf("k%d", i), Type: BSONTypeNull}
		}
		bigTree = append(bigTree, BSONElem{Key: fmt.Sprintf("g%d", g), Type: BSONTypeDocument, Doc: sub})
	}
	if _, err := EncodeBSON(bigTree); !errors.Is(err, ErrBSONElementLimit) {
		t.Fatalf("too many total elements encode: got %v, want ErrBSONElementLimit", err)
	}

	// Hand-craft decoded huge string/binary claims to verify pre-alloc decode guard.
	hugeStrClaim := make([]byte, 16)
	binary.LittleEndian.PutUint32(hugeStrClaim[0:4], 16)
	hugeStrClaim[4] = BSONTypeString
	hugeStrClaim[5] = 's'
	hugeStrClaim[6] = 0
	binary.LittleEndian.PutUint32(hugeStrClaim[7:11], uint32(MaxBSONStringBytes+50))
	if _, _, err := DecodeBSON(hugeStrClaim); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("huge string claim decode: got %v, want ErrBSONTooLarge", err)
	}
	hugeBinClaim := make([]byte, 16)
	binary.LittleEndian.PutUint32(hugeBinClaim[0:4], 16)
	hugeBinClaim[4] = BSONTypeBinary
	hugeBinClaim[5] = 'b'
	hugeBinClaim[6] = 0
	binary.LittleEndian.PutUint32(hugeBinClaim[7:11], uint32(MaxBSONBinaryBytes+50))
	if _, _, err := DecodeBSON(hugeBinClaim); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("huge binary claim decode: got %v, want ErrBSONTooLarge", err)
	}
}

func TestWireOpMsgOpQueryOpReplyAndPreAllocOOM(t *testing.T) {
	// 1. OP_MSG with Section Kind 0 + Kind 1 doc sequence + FlagChecksumPresent.
	body := BSONDoc{
		{Key: "insert", Type: BSONTypeString, Str: "users"},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
	}
	seqDocs := []BSONDoc{
		{{Key: "name", Type: BSONTypeString, Str: "doc1"}},
		{{Key: "name", Type: BSONTypeString, Str: "doc2"}},
	}
	rawMsg := encodeTestOpMsgWithSeqAndFlags(t, 7, FlagChecksumPresent, body, "documents", seqDocs)
	parsed, n, err := ReadMessage(bytes.NewReader(rawMsg))
	if err != nil {
		t.Fatalf("ReadMessage OP_MSG+seq+checksum: %v", err)
	}
	if n != len(rawMsg) || parsed.OpCode != OpMsg || parsed.RequestID != 7 || !parsed.ChecksumPresent {
		t.Fatalf("unexpected OP_MSG header: n=%d msg=%+v", n, parsed)
	}
	if len(parsed.Sequences) != 1 || parsed.Sequences[0].Identifier != "documents" || len(parsed.Sequences[0].Docs) != 2 {
		t.Fatalf("unexpected OP_MSG sequences: %+v", parsed.Sequences)
	}

	// 2. OP_QUERY with optional projection + OP_REPLY round-trip.
	qRaw := encodeTestOpQuery(t, 11, "admin.$cmd",
		BSONDoc{{Key: "isMaster", Type: BSONTypeInt32, Int32: 1}},
		BSONDoc{{Key: "ok", Type: BSONTypeInt32, Int32: 1}},
	)
	qParsed, qn, err := ReadMessage(bytes.NewReader(qRaw))
	if err != nil {
		t.Fatalf("ReadMessage OP_QUERY: %v", err)
	}
	if qn != len(qRaw) || qParsed.OpCode != OpQuery || qParsed.FullCollectionName != "admin.$cmd" || len(qParsed.Projection) != 1 {
		t.Fatalf("unexpected OP_QUERY: %+v", qParsed)
	}

	repRaw, err := EncodeOpReply(22, 11, BSONDoc{{Key: "ok", Type: BSONTypeDouble, Float64: 1.0}})
	if err != nil {
		t.Fatalf("EncodeOpReply: %v", err)
	}
	repParsed, rn, err := ReadMessage(bytes.NewReader(repRaw))
	if err != nil {
		t.Fatalf("ReadMessage OP_REPLY: %v", err)
	}
	if rn != len(repRaw) || repParsed.OpCode != OpReply || repParsed.ResponseTo != 11 || repParsed.NumberReturned != 1 {
		t.Fatalf("unexpected OP_REPLY: %+v", repParsed)
	}

	// 3. Pre-allocation OOM defense: 1 GiB declared length on a 16-byte reader MUST reject immediately.
	var oomHdr [16]byte
	binary.LittleEndian.PutUint32(oomHdr[0:4], 1<<30)
	binary.LittleEndian.PutUint32(oomHdr[4:8], 1)
	binary.LittleEndian.PutUint32(oomHdr[8:12], 0)
	binary.LittleEndian.PutUint32(oomHdr[12:16], uint32(OpMsg))
	_, on, err := ReadMessage(bytes.NewReader(oomHdr[:]))
	if !errors.Is(err, ErrMessageTooLarge) || on != MsgHeaderLen {
		t.Fatalf("OOM header: n=%d err=%v, want n=16 ErrMessageTooLarge", on, err)
	}

	// 4. Too-small length (<16), unsupported opcode, truncated header/body, nil reader.
	var smallHdr [16]byte
	binary.LittleEndian.PutUint32(smallHdr[0:4], 8)
	binary.LittleEndian.PutUint32(smallHdr[12:16], uint32(OpMsg))
	if _, _, err := ReadMessage(bytes.NewReader(smallHdr[:])); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("small header: got %v, want ErrInvalidMessage", err)
	}

	var badOpHdr [16]byte
	binary.LittleEndian.PutUint32(badOpHdr[0:4], 32)
	binary.LittleEndian.PutUint32(badOpHdr[12:16], 2001) // legacy OP_UPDATE unsupported
	if _, _, err := ReadMessage(bytes.NewReader(badOpHdr[:])); !errors.Is(err, ErrUnsupportedOpCode) {
		t.Fatalf("unsupported opcode: got %v, want ErrUnsupportedOpCode", err)
	}

	if _, _, err := ReadMessage(bytes.NewReader([]byte{1, 2, 3})); !errors.Is(err, ErrTruncatedMessage) {
		t.Fatalf("truncated header: got %v, want ErrTruncatedMessage", err)
	}
	if _, _, err := ReadMessage(bytes.NewReader(rawMsg[:len(rawMsg)-3])); !errors.Is(err, ErrTruncatedMessage) {
		t.Fatalf("truncated body: got %v, want ErrTruncatedMessage", err)
	}
	if _, _, err := ReadMessage(nil); !errors.Is(err, io.EOF) {
		t.Fatalf("nil reader: got %v, want io.EOF", err)
	}
	if _, _, err := ReadMessage(bytes.NewReader(nil)); !errors.Is(err, io.EOF) {
		t.Fatalf("empty reader: got %v, want io.EOF", err)
	}

	// 5. Overlong OP_QUERY fullCollectionName (>256B) rejected cleanly.
	longColl := encodeTestOpQuery(t, 1, strings.Repeat("a", MaxFullCollNameBytes+1)+".users", BSONDoc{{Key: "ping", Type: BSONTypeInt32, Int32: 1}}, nil)
	if _, _, err := ReadMessage(bytes.NewReader(longColl)); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("overlong fullCollectionName: got %v, want ErrInvalidMessage", err)
	}
}

func TestFullOpMsgCommandSessionAndLegacyOpQuery(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mongo-full-session-secret-012345"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "abcdef012345", 9)
	if err != nil {
		t.Fatalf("EncodeToken env: %v", err)
	}

	var mintCalls atomic.Int32
	mintedMap := map[string]string{}
	var mintMu sync.Mutex

	probeCh := make(chan Probe, 4)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		if req.Channel != DefaultTokenChannel {
			t.Errorf("MintRequest.Channel=%d, want %d", req.Channel, DefaultTokenChannel)
		}
		n := mintCalls.Add(1)
		raw, _, merr := scene.EncodeToken(w.TokenPrefix(), signingKey, req.Channel, uint16(req.Depth), "abcdef012345", uint32(3800+n))
		if merr != nil {
			t.Errorf("mint EncodeToken: %v", merr)
			return "", "", false
		}
		tid := fmt.Sprintf("ht-abcdef01-%04d", 3800+n)
		mintMu.Lock()
		mintedMap[req.Slot] = raw
		mintMu.Unlock()
		return raw, tid, true
	}
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Session 1: Full OP_MSG command workflow.
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// 1) hello with client metadata
	helloRep := sendOpMsgAndRead(t, conn, 1, BSONDoc{
		{Key: "hello", Type: BSONTypeInt32, Int32: 1},
		{Key: "client", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "application", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: "mongosh 2.2.6"}}},
			{Key: "driver", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: "nodejs"}}},
		}},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	if e, ok := helloRep.Body.find("isWritablePrimary"); !ok || !e.Bool {
		t.Fatalf("hello missing isWritablePrimary=true: %+v", helloRep.Body)
	}
	if e, ok := helloRep.Body.find("maxWireVersion"); !ok || e.Int32 != 21 {
		t.Fatalf("hello maxWireVersion mismatch: %+v", helloRep.Body)
	}

	// 2) buildInfo
	biRep := sendOpMsgAndRead(t, conn, 2, BSONDoc{
		{Key: "buildInfo", Type: BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	if biRep.Body.getString("version") != DefaultServerVersion {
		t.Fatalf("buildInfo version=%q, want %q", biRep.Body.getString("version"), DefaultServerVersion)
	}
	if va, ok := biRep.Body.find("versionArray"); !ok || len(va.Arr) != 4 || va.Arr[0].Int32 != 7 || va.Arr[1].Int32 != 0 || va.Arr[2].Int32 != 14 {
		t.Fatalf("buildInfo versionArray mismatch: %+v", va)
	}

	// 3) ping
	pingRep := sendOpMsgAndRead(t, conn, 3, BSONDoc{
		{Key: "ping", Type: BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	if e, ok := pingRep.Body.find("ok"); !ok || e.Float64 != 1.0 {
		t.Fatalf("ping reply mismatch: %+v", pingRep.Body)
	}

	// 4) saslStart PLAIN redeeming envTok + saslContinue
	plainPayload := append([]byte("\x00svc-grid-db\x00"), []byte(envTok)...)
	saslRep := sendOpMsgAndRead(t, conn, 4, BSONDoc{
		{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: BSONTypeBinary, BinSubtype: BSONBinaryGeneric, Binary: plainPayload},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	if e, ok := saslRep.Body.find("done"); !ok || !e.Bool {
		t.Fatalf("saslStart done != true: %+v", saslRep.Body)
	}
	saslContRep := sendOpMsgAndRead(t, conn, 5, BSONDoc{
		{Key: "saslContinue", Type: BSONTypeInt32, Int32: 1},
		{Key: "conversationId", Type: BSONTypeInt32, Int32: 1},
		{Key: "payload", Type: BSONTypeBinary, BinSubtype: BSONBinaryGeneric, Binary: []byte{}},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	if e, ok := saslContRep.Body.find("ok"); !ok || e.Float64 != 1.0 {
		t.Fatalf("saslContinue reply mismatch: %+v", saslContRep.Body)
	}

	// 5) listDatabases (world brand DBs with '-' -> '_')
	dbsRep := sendOpMsgAndRead(t, conn, 6, BSONDoc{
		{Key: "listDatabases", Type: BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	dbsElem, ok := dbsRep.Body.find("databases")
	if !ok || len(dbsElem.Arr) != 5 {
		t.Fatalf("listDatabases expected 5 dbs, got %+v", dbsElem)
	}
	wantDBs := []string{"admin", "config", "northwind_grid_prod", "northwind_grid_billing", "northwind_grid_auth"}
	for i, want := range wantDBs {
		if got := dbsElem.Arr[i].Doc.getString("name"); got != want {
			t.Fatalf("db[%d]=%q, want %q", i, got, want)
		}
	}

	// 6) listCollections
	collsRep := sendOpMsgAndRead(t, conn, 7, BSONDoc{
		{Key: "listCollections", Type: BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
	})
	lcCursor, ok := collsRep.Body.getDoc("cursor")
	if !ok || lcCursor.getString("ns") != "northwind_grid_prod.$cmd.listCollections" {
		t.Fatalf("listCollections cursor mismatch: %+v", collsRep.Body)
	}
	lcBatch, _ := lcCursor.find("firstBatch")
	if len(lcBatch.Arr) != 4 || lcBatch.Arr[0].Doc.getString("name") != "users" || lcBatch.Arr[1].Doc.getString("name") != "service_tokens" {
		t.Fatalf("listCollections batch mismatch: %+v", lcBatch)
	}

	// 7) find, aggregate, getMore — verify Channel 38 tokens + idempotent minting (only 3 mint calls total!)
	findRep := sendOpMsgAndRead(t, conn, 8, BSONDoc{
		{Key: "find", Type: BSONTypeString, Str: "api_credentials"},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
	})
	fCur, _ := findRep.Body.getDoc("cursor")
	if fCur.getString("ns") != "northwind_grid_prod.api_credentials" {
		t.Fatalf("find ns=%q", fCur.getString("ns"))
	}
	fBatch, _ := fCur.find("firstBatch")
	if len(fBatch.Arr) < 1 {
		t.Fatalf("find empty firstBatch")
	}
	doc0 := fBatch.Arr[0].Doc
	apiKeyVal := doc0.getString("api_key")
	svcTokVal := doc0.getString("service_token")
	jwtTokVal := doc0.getString("jwt_token")
	if !strings.HasPrefix(apiKeyVal, "ak_"+w.TokenPrefix()+"_") {
		t.Fatalf("unexpected api_key format: %q", apiKeyVal)
	}
	if !strings.HasPrefix(svcTokVal, w.TokenPrefix()+"_") {
		t.Fatalf("unexpected service_token format: %q", svcTokVal)
	}
	if strings.Count(jwtTokVal, ".") != 2 {
		t.Fatalf("unexpected jwt_token format: %q", jwtTokVal)
	}

	// aggregate & getMore in same session must reuse cached tokens (idempotent!).
	aggRep := sendOpMsgAndRead(t, conn, 9, BSONDoc{
		{Key: "aggregate", Type: BSONTypeString, Str: "service_tokens"},
		{Key: "pipeline", Type: BSONTypeArray, Arr: []BSONElem{}},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
	})
	aCur, _ := aggRep.Body.getDoc("cursor")
	aBatch, _ := aCur.find("firstBatch")
	if aBatch.Arr[0].Doc.getString("api_key") != apiKeyVal || aBatch.Arr[0].Doc.getString("jwt_token") != jwtTokVal {
		t.Fatalf("aggregate did not return idempotent session tokens")
	}

	gmRep := sendOpMsgAndRead(t, conn, 10, BSONDoc{
		{Key: "getMore", Type: BSONTypeInt64, Int64: 1},
		{Key: "collection", Type: BSONTypeString, Str: "audit_keys"},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_auth"},
	})
	gmCur, _ := gmRep.Body.getDoc("cursor")
	gmBatch, ok := gmCur.find("nextBatch")
	if !ok || len(gmBatch.Arr) < 1 || gmBatch.Arr[0].Doc.getString("service_token") != svcTokVal {
		t.Fatalf("getMore nextBatch mismatch: %+v", gmCur)
	}

	// 8) Unknown command returns {ok: 1.0}
	unkRep := sendOpMsgAndRead(t, conn, 11, BSONDoc{
		{Key: "whatsmyuri", Type: BSONTypeInt32, Int32: 1},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	if e, ok := unkRep.Body.find("ok"); !ok || e.Float64 != 1.0 {
		t.Fatalf("unknown cmd reply mismatch: %+v", unkRep.Body)
	}

	// 9) OP_MSG with FlagChecksumPresent + FlagMoreToCome (no reply expected), followed by ping.
	mtcFrame := encodeTestOpMsgWithSeqAndFlags(t, 12, FlagChecksumPresent|FlagMoreToCome,
		BSONDoc{{Key: "endSessions", Type: BSONTypeArray, Arr: []BSONElem{}}, {Key: "$db", Type: BSONTypeString, Str: "admin"}},
		"", nil,
	)
	if _, err := conn.Write(mtcFrame); err != nil {
		t.Fatalf("write moreToCome: %v", err)
	}
	// Ping immediately afterward must get ResponseTo=13 (confirming FlagMoreToCome sent no reply).
	_ = sendOpMsgAndRead(t, conn, 13, BSONDoc{{Key: "ping", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "admin"}})

	_ = conn.Close()
	p1 := readProbe(t, probeCh)

	if mintCalls.Load() != 3 {
		t.Fatalf("expected exactly 3 idempotent mint calls per session, got %d", mintCalls.Load())
	}
	if p1.WireOp != "OP_MSG" || p1.ClientApp != "mongosh 2.2.6" || p1.DriverName != "nodejs" {
		t.Fatalf("probe client metadata mismatch: %+v", p1)
	}
	if !p1.AuthAttempted || p1.AuthMechanism != "PLAIN" || p1.Username != "svc-grid-db" || p1.AuthPayloadLen != len(plainPayload) {
		t.Fatalf("probe auth metadata mismatch: %+v", p1)
	}
	if !p1.TokenRedeemed || p1.RedeemedClaims.TokenID != envTID || p1.RedeemedChannel != "env" || p1.RedeemedWorker != "mongo-client/svc-grid-db" || p1.ForgedToken {
		t.Fatalf("probe token redemption mismatch: %+v", p1)
	}
	if len(p1.IssuedTokens) != 3 || p1.TokenIssued == "" {
		t.Fatalf("probe IssuedTokens mismatch: %+v", p1.IssuedTokens)
	}
	if p1.CommandCount != 13 || len(p1.Commands) != 13 || p1.WriteAttempted {
		t.Fatalf("probe commands mismatch: count=%d cmds=%v write=%v", p1.CommandCount, p1.Commands, p1.WriteAttempted)
	}

	// Session 2: Cross-channel redemption of each minted token format (api_key, bearer, jwt) via OP_QUERY + OP_MSG!
	for idx, tc := range []struct {
		tok    string
		format string
	}{
		{apiKeyVal, scene.TokenFormatAPIKey},
		{svcTokVal, scene.TokenFormatBearer},
		{jwtTokVal, scene.TokenFormatJWT},
	} {
		c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %d: %v", idx, err)
		}
		_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
		// Legacy OP_QUERY isMaster on admin.$cmd -> OP_REPLY
		q1 := encodeTestOpQuery(t, 1, "admin.$cmd", BSONDoc{{Key: "isMaster", Type: BSONTypeInt32, Int32: 1}}, nil)
		if _, err := c2.Write(q1); err != nil {
			t.Fatalf("write OP_QUERY: %v", err)
		}
		rep1, _, err := ReadMessage(c2)
		if err != nil || rep1.OpCode != OpReply || rep1.ResponseTo != 1 {
			t.Fatalf("OP_QUERY isMaster reply: op=%d err=%v", rep1.OpCode, err)
		}
		if e, ok := rep1.Body.find("ismaster"); !ok || !e.Bool {
			t.Fatalf("OP_REPLY missing ismaster=true: %+v", rep1.Body)
		}

		// Legacy OP_QUERY saslStart with replayed token from Session 1
		qAuth := encodeTestOpQuery(t, 2, "admin.$cmd", BSONDoc{
			{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
			{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
			{Key: "payload", Type: BSONTypeBinary, Binary: append([]byte("\x00replay-bot\x00"), []byte(tc.tok)...)},
		}, nil)
		if _, err := c2.Write(qAuth); err != nil {
			t.Fatalf("write OP_QUERY auth: %v", err)
		}
		if _, _, err := ReadMessage(c2); err != nil {
			t.Fatalf("read OP_QUERY auth reply: %v", err)
		}

		// Legacy direct OP_QUERY find on <db>.<coll> (non-$cmd)
		qFind := encodeTestOpQuery(t, 3, "northwind_grid_prod.users", BSONDoc{}, nil)
		if _, err := c2.Write(qFind); err != nil {
			t.Fatalf("write direct OP_QUERY: %v", err)
		}
		repFind, _, err := ReadMessage(c2)
		if err != nil || repFind.OpCode != OpReply || repFind.Body.getString("api_key") == "" {
			t.Fatalf("direct OP_QUERY find reply mismatch: %+v err=%v", repFind.Body, err)
		}

		_ = c2.Close()
		p2 := readProbe(t, probeCh)
		if p2.WireOp != "OP_QUERY" {
			t.Fatalf("tc %d WireOp=%q, want OP_QUERY", idx, p2.WireOp)
		}
		if !p2.TokenRedeemed || p2.TokenFormat != tc.format || p2.RedeemedClaims.CampaignID != "abcdef012345" {
			t.Fatalf("tc %d cross-channel redeem failed: %+v", idx, p2)
		}
	}
}

func TestSASLPlainSCRAMSpeculativeAndZeroing(t *testing.T) {
	// 1. Reflection check: Probe MUST NOT contain any plaintext password or proof field.
	pt := reflect.TypeOf(Probe{})
	forbiddenFields := []string{"password", "passwd", "secret", "proof", "authpayload", "rawpayload"}
	for i := 0; i < pt.NumField(); i++ {
		fname := strings.ToLower(pt.Field(i).Name)
		if fname == "authpayloadlen" {
			continue
		}
		for _, bad := range forbiddenFields {
			if strings.Contains(fname, bad) {
				t.Fatalf("Probe contains forbidden sensitive field %q", pt.Field(i).Name)
			}
		}
	}

	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mongo-sasl-zero-test-key-0123456"))
	validTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "112233445566", 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	// 2. Direct memory zeroing check on elem.Binary inside processSASLDoc.
	srv := New(Config{World: w, SigningKey: signingKey})
	secretBytes := []byte("\x00alice-ops\x00super-secret-password-never-persist")
	probe := Probe{}
	sess := &mongoSession{ip: "198.51.100.10", minted: map[string]mintedEntry{}, seenDBs: map[string]bool{}, seenColls: map[string]bool{}, probe: &probe}
	doc := BSONDoc{
		{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: BSONTypeBinary, BinSubtype: BSONBinaryGeneric, Binary: secretBytes},
	}
	srv.processSASLDoc(sess, doc)
	for i, b := range secretBytes {
		if b != 0 {
			t.Fatalf("secretBytes[%d] = 0x%02x was not zeroed by clear()", i, b)
		}
	}
	if probe.Username != "alice-ops" || probe.AuthPayloadLen != len(secretBytes) || probe.ForgedToken {
		t.Fatalf("unexpected probe after PLAIN auth: %+v", probe)
	}
	if strings.Contains(fmt.Sprintf("%+v", probe), "super-secret-password") {
		t.Fatalf("plaintext password leaked into Probe struct: %+v", probe)
	}

	// 3. SCRAM-SHA-256 normal handshake (no false-positive ForgedToken!) + username unescaping (=2C / =3D).
	probeCh := make(chan Probe, 4)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) { probeCh <- p }
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	scramFirst := []byte("n,,n=ops=2Cuser=3D1,r=fyko+d2lbbFgONRv9qkxdawL")
	scramFinal := []byte("c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
	_ = sendOpMsgAndRead(t, c1, 1, BSONDoc{
		{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: BSONTypeString, Str: "SCRAM-SHA-256"},
		{Key: "payload", Type: BSONTypeBinary, Binary: scramFirst},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	_ = sendOpMsgAndRead(t, c1, 2, BSONDoc{
		{Key: "saslContinue", Type: BSONTypeInt32, Int32: 1},
		{Key: "conversationId", Type: BSONTypeInt32, Int32: 1},
		{Key: "payload", Type: BSONTypeBinary, Binary: scramFinal},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	_ = c1.Close()

	pScram := readProbe(t, probeCh)
	if !pScram.AuthAttempted || pScram.AuthMechanism != "SCRAM-SHA-256" || pScram.Username != "ops,user=1" {
		t.Fatalf("SCRAM probe mismatch: %+v", pScram)
	}
	if pScram.AuthPayloadLen != len(scramFirst)+len(scramFinal) {
		t.Fatalf("SCRAM AuthPayloadLen=%d, want %d", pScram.AuthPayloadLen, len(scramFirst)+len(scramFinal))
	}
	if pScram.ForgedToken || pScram.TokenRedeemed {
		t.Fatalf("normal SCRAM-SHA-256 must not trigger ForgedToken/TokenRedeemed: %+v", pScram)
	}
	if strings.Contains(fmt.Sprintf("%+v", pScram), "dHzbZapWIk4jUhN") {
		t.Fatalf("SCRAM proof leaked into Probe: %+v", pScram)
	}

	// 4. hello with speculativeAuthenticate redeeming a valid token.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	_ = sendOpMsgAndRead(t, c2, 1, BSONDoc{
		{Key: "hello", Type: BSONTypeInt32, Int32: 1},
		{Key: "speculativeAuthenticate", Type: BSONTypeDocument, Doc: BSONDoc{
			{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
			{Key: "mechanism", Type: BSONTypeString, Str: "SCRAM-SHA-256"},
			{Key: "payload", Type: BSONTypeBinary, Binary: []byte("n,,n=spec-agent,r=" + validTok)},
			{Key: "db", Type: BSONTypeString, Str: "admin"},
		}},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	_ = c2.Close()
	pSpec := readProbe(t, probeCh)
	if !pSpec.AuthAttempted || !pSpec.TokenRedeemed || pSpec.Username != "spec-agent" || pSpec.RedeemedClaims.CampaignID != "112233445566" {
		t.Fatalf("speculativeAuthenticate mismatch: %+v", pSpec)
	}

	// 5. Forged token detection in saslStart.
	c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c3.SetDeadline(time.Now().Add(5 * time.Second))
	_ = sendOpMsgAndRead(t, c3, 1, BSONDoc{
		{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
		{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
		{Key: "payload", Type: BSONTypeBinary, Binary: []byte("\x00forger\x00nwk_forged_bad_signature_0000000001")},
		{Key: "$db", Type: BSONTypeString, Str: "admin"},
	})
	_ = c3.Close()
	pForged := readProbe(t, probeCh)
	if !pForged.ForgedToken || pForged.TokenRedeemed {
		t.Fatalf("expected ForgedToken=true, TokenRedeemed=false: %+v", pForged)
	}
}

func TestWriteCommandsZeroPersistence(t *testing.T) {
	w := compileCustomWorld(t)
	probeCh := make(chan Probe, 4)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Conn 1 sends all 8 write commands including OP_MSG Kind 1 document sequence.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))

	// Insert with Kind 1 doc sequence.
	insFrame := encodeTestOpMsgWithSeqAndFlags(t, 1, 0,
		BSONDoc{{Key: "insert", Type: BSONTypeString, Str: "users"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
		"documents",
		[]BSONDoc{{{Key: "evil_inserted", Type: BSONTypeString, Str: "backdoor-record-999"}}},
	)
	if _, err := c1.Write(insFrame); err != nil {
		t.Fatal(err)
	}
	insRep, _, err := ReadMessage(c1)
	if err != nil {
		t.Fatal(err)
	}
	if nElem, ok := insRep.Body.find("n"); !ok || nElem.Int32 != 1 {
		t.Fatalf("insert reply n != 1: %+v", insRep.Body)
	}

	writeCmds := []BSONDoc{
		{{Key: "update", Type: BSONTypeString, Str: "users"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
		{{Key: "delete", Type: BSONTypeString, Str: "users"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
		{{Key: "drop", Type: BSONTypeString, Str: "users"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
		{{Key: "dropDatabase", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
		{{Key: "createUser", Type: BSONTypeString, Str: "eviladmin"}, {Key: "$db", Type: BSONTypeString, Str: "admin"}},
		{{Key: "findAndModify", Type: BSONTypeString, Str: "service_tokens"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
		{{Key: "createIndexes", Type: BSONTypeString, Str: "audit_keys"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}},
	}
	for i, cmd := range writeCmds {
		rep := sendOpMsgAndRead(t, c1, int32(i+2), cmd)
		nElem, nOK := rep.Body.find("n")
		okElem, okOK := rep.Body.find("ok")
		if !nOK || nElem.Int32 != 1 || !okOK || okElem.Float64 != 1.0 {
			t.Fatalf("write cmd %d reply mismatch: %+v", i, rep.Body)
		}
	}
	_ = c1.Close()
	p1 := readProbe(t, probeCh)
	if !p1.WriteAttempted || p1.CommandCount != 8 {
		t.Fatalf("conn1 probe mismatch: write=%v count=%d", p1.WriteAttempted, p1.CommandCount)
	}

	// Conn 2 verifies zero persistence and zero cross-connection contamination.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	dbsRep := sendOpMsgAndRead(t, c2, 1, BSONDoc{{Key: "listDatabases", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "admin"}})
	dbsElem, _ := dbsRep.Body.find("databases")
	if len(dbsElem.Arr) != 5 {
		t.Fatalf("dropDatabase persisted across connections: %+v", dbsElem)
	}
	findRep := sendOpMsgAndRead(t, c2, 2, BSONDoc{{Key: "find", Type: BSONTypeString, Str: "users"}, {Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"}})
	rawFind, _ := EncodeBSON(findRep.Body)
	if bytes.Contains(rawFind, []byte("backdoor-record-999")) || bytes.Contains(rawFind, []byte("eviladmin")) {
		t.Fatalf("write command state leaked across connections!")
	}
	_ = c2.Close()
	p2 := readProbe(t, probeCh)
	if p2.WriteAttempted {
		t.Fatalf("conn2 unexpectedly marked WriteAttempted=true")
	}
}

func TestLIFODeferTelemetryBeforeEOF(t *testing.T) {
	var onProbeFinished atomic.Int64
	cfg := DefaultConfig()
	cfg.MaxMessages = 1
	cfg.OnProbe = func(p Probe) {
		time.Sleep(30 * time.Millisecond)
		onProbeFinished.Store(time.Now().UnixNano())
	}

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	_ = sendOpMsgAndRead(t, conn, 1, BSONDoc{{Key: "ping", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "admin"}})

	// Wait until server closes socket after hitting MaxMessages=1.
	var buf [16]byte
	_, err = conn.Read(buf[:])
	eofTime := time.Now().UnixNano()
	if err == nil {
		t.Fatal("expected EOF after MaxMessages=1")
	}
	probeDone := onProbeFinished.Load()
	if probeDone == 0 {
		t.Fatal("OnProbe had not finished before client observed TCP EOF (LIFO defer violated!)")
	}
	if probeDone > eofTime {
		t.Fatalf("OnProbe finished (%d) AFTER client observed TCP EOF (%d)", probeDone, eofTime)
	}
}

func TestMaxConns64SemaphoreAndZeroGoroutineLeak(t *testing.T) {
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mongo-concurrency-secret-0123456"))

	var mu sync.Mutex
	byUser := make(map[string]Probe, MaxConnsUpperBound+1)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.MaxConns = MaxConnsUpperBound
	cfg.IdleTimeout = 5 * time.Second
	cfg.ConnMaxDuration = 15 * time.Second
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		cid := req.CampaignID
		if len(cid) < 8 {
			cid = "00000000"
		}
		return fmt.Sprintf("%s_race_%s_%s", w.TokenPrefix(), cid, req.Slot),
			"ht-" + cid[:8] + "-3801", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		byUser[p.Username] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)

	const maxCap = MaxConnsUpperBound
	conns := make([]net.Conn, maxCap)
	var openWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		openWG.Add(1)
		go func(idx int) {
			defer openWG.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			user := fmt.Sprintf("mongo-worker-%02d", idx)
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Errorf("worker %d dial: %v", idx, err)
				return
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			frame := mustEncodeOpMsg(t, 1, BSONDoc{
				{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
				{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
				{Key: "payload", Type: BSONTypeBinary, Binary: append([]byte("\x00"+user+"\x00"), []byte(tok)...)},
				{Key: "$db", Type: BSONTypeString, Str: "admin"},
			})
			if _, err := c.Write(frame); err != nil {
				t.Errorf("worker %d write: %v", idx, err)
				_ = c.Close()
				return
			}
			if _, _, err := ReadMessage(c); err != nil {
				t.Errorf("worker %d read: %v", idx, err)
				_ = c.Close()
				return
			}
			conns[idx] = c
		}(i)
	}
	openWG.Wait()

	extraDone := make(chan struct{})
	go func() {
		defer close(extraDone)
		c65, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Errorf("conn 65 dial: %v", err)
			return
		}
		defer c65.Close()
		_ = c65.SetDeadline(time.Now().Add(5 * time.Second))
		fAuth := mustEncodeOpMsg(t, 1, BSONDoc{
			{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
			{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
			{Key: "payload", Type: BSONTypeBinary, Binary: []byte("\x00mongo-worker-65\x00pass65")},
			{Key: "$db", Type: BSONTypeString, Str: "admin"},
		})
		_, _ = c65.Write(fAuth)
		_, _, _ = ReadMessage(c65)
		fFind := mustEncodeOpMsg(t, 2, BSONDoc{
			{Key: "find", Type: BSONTypeString, Str: "service_tokens"},
			{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
		})
		_, _ = c65.Write(fFind)
		_, _, _ = ReadMessage(c65)
	}()

	select {
	case <-extraDone:
		t.Fatal("65th connection completed while all 64 semaphore slots were occupied")
	case <-time.After(60 * time.Millisecond):
	}

	var closeWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		closeWG.Add(1)
		go func(idx int) {
			defer closeWG.Done()
			c := conns[idx]
			if c == nil {
				return
			}
			fFind := mustEncodeOpMsg(t, 2, BSONDoc{
				{Key: "find", Type: BSONTypeString, Str: "api_credentials"},
				{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
			})
			_, _ = c.Write(fFind)
			_, _, _ = ReadMessage(c)
			_ = c.Close()
		}(i)
	}
	closeWG.Wait()

	select {
	case <-extraDone:
	case <-time.After(3 * time.Second):
		t.Fatal("65th connection did not complete after semaphore slots opened")
	}

	shutdown()

	mu.Lock()
	if len(byUser) != maxCap+1 {
		t.Errorf("expected %d distinct worker probes, got %d", maxCap+1, len(byUser))
	}
	for i := 0; i < maxCap; i++ {
		user := fmt.Sprintf("mongo-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byUser[user]
		if !ok {
			t.Errorf("missing probe for %s", user)
			continue
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "mongo-client/"+user {
			t.Errorf("worker %s attribution mismatch: %+v", user, p)
		}
	}
	mu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("goroutine leak suspected: base=%d final=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestOpSecZeroBannedWordsAndZeroReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-app-reflect-9999",
		"evil-driver-reflect-8888",
		"evil-user-reflect-7777",
		"evil-pass-reflect-6666",
		"evil-db-reflect-5555",
		"evil-coll-reflect-4444",
		"evil-cmd-reflect-3333",
		"evil-filter-reflect-2222",
	}

	for _, wtc := range []struct {
		name  string
		world *scene.World
	}{
		{"custom_profile", compileCustomWorld(t)},
		{"nil_world", nil},
	} {
		t.Run(wtc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = wtc.world
			addr, _, shutdown := startTestServer(t, cfg)
			defer shutdown()

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var transcript bytes.Buffer
			tr := io.TeeReader(conn, &transcript)

			sendAndCollect := func(reqID int32, doc BSONDoc) {
				frame := mustEncodeOpMsg(t, reqID, doc)
				if _, err := conn.Write(frame); err != nil {
					t.Fatalf("write req %d: %v", reqID, err)
				}
				if _, _, err := ReadMessage(tr); err != nil {
					t.Fatalf("read reply %d: %v", reqID, err)
				}
			}

			sendAndCollect(1, BSONDoc{
				{Key: "hello", Type: BSONTypeInt32, Int32: 1},
				{Key: "client", Type: BSONTypeDocument, Doc: BSONDoc{
					{Key: "application", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: evilInputs[0]}}},
					{Key: "driver", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "name", Type: BSONTypeString, Str: evilInputs[1]}}},
				}},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			sendAndCollect(2, BSONDoc{{Key: "buildInfo", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: evilInputs[4]}})
			sendAndCollect(3, BSONDoc{
				{Key: "saslStart", Type: BSONTypeInt32, Int32: 1},
				{Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"},
				{Key: "payload", Type: BSONTypeBinary, Binary: []byte("\x00" + evilInputs[2] + "\x00" + evilInputs[3])},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			sendAndCollect(4, BSONDoc{{Key: "listDatabases", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: evilInputs[4]}})
			sendAndCollect(5, BSONDoc{{Key: "listCollections", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: evilInputs[4]}})
			sendAndCollect(6, BSONDoc{
				{Key: "find", Type: BSONTypeString, Str: evilInputs[5]},
				{Key: "filter", Type: BSONTypeDocument, Doc: BSONDoc{{Key: "q", Type: BSONTypeString, Str: evilInputs[7]}}},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			sendAndCollect(7, BSONDoc{
				{Key: "aggregate", Type: BSONTypeString, Str: evilInputs[5]},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			sendAndCollect(8, BSONDoc{
				{Key: "getMore", Type: BSONTypeInt64, Int64: 99},
				{Key: "collection", Type: BSONTypeString, Str: evilInputs[5]},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			sendAndCollect(9, BSONDoc{
				{Key: "insert", Type: BSONTypeString, Str: evilInputs[5]},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			sendAndCollect(10, BSONDoc{
				{Key: evilInputs[6], Type: BSONTypeInt32, Int32: 1},
				{Key: "$db", Type: BSONTypeString, Str: evilInputs[4]},
			})
			_ = conn.Close()

			lower := strings.ToLower(transcript.String())
			for _, word := range banned {
				if strings.Contains(lower, word) {
					t.Errorf("OpSec banned word %q leaked in wire output", word)
				}
			}
			for _, evil := range evilInputs {
				if strings.Contains(lower, strings.ToLower(evil)) {
					t.Errorf("attacker input %q reflected in wire output", evil)
				}
			}
		})
	}
}

func TestConfigNormalizationFallbackMintAndTarpitCancel(t *testing.T) {
	srvHigh := New(Config{
		MaxConns:    9999,
		MaxMessages: 9999,
		DelayMin:    -5 * time.Millisecond,
		DelayMax:    -1 * time.Millisecond,
	})
	if srvHigh.cfg.MaxConns != MaxConnsUpperBound ||
		srvHigh.cfg.MaxMessages != MaxMessagesUpperBound ||
		srvHigh.cfg.ServerVersion != DefaultServerVersion ||
		srvHigh.cfg.TokenChannel != DefaultTokenChannel ||
		srvHigh.cfg.DelayMin != 0 || srvHigh.cfg.DelayMax != 0 {
		t.Fatalf("high config normalization failed: %+v", srvHigh.cfg)
	}

	srvLow := New(Config{
		MaxConns:      -5,
		MaxMessages:   -2,
		ServerVersion: "8.0.3-enterprise",
	})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxMessages != 1 || srvLow.versionArray != [4]int32{8, 0, 3, 0} {
		t.Fatalf("low config normalization failed: %+v ver=%v", srvLow.cfg, srvLow.versionArray)
	}
	if err := srvLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Fallback native scene.EncodeToken path (when MintToken==nil and channel registered in scene).
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mongo-fallback-mint-secret-01234"))
	probeCh := make(chan Probe, 2)
	dcfg := DefaultConfig()
	dcfg.World = w
	dcfg.SigningKey = signingKey
	dcfg.DelayMin = 5 * time.Millisecond
	dcfg.DelayMax = 10 * time.Millisecond
	dcfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, dcfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	rep := sendOpMsgAndRead(t, conn, 1, BSONDoc{
		{Key: "find", Type: BSONTypeString, Str: "users"},
		{Key: "$db", Type: BSONTypeString, Str: "northwind_grid_prod"},
	})
	cur, _ := rep.Body.getDoc("cursor")
	batch, _ := cur.find("firstBatch")
	jwtTok := batch.Arr[0].Doc.getString("jwt_token")
	if cl, format, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, jwtTok); !ok || format != scene.TokenFormatJWT || cl.Channel != DefaultTokenChannel {
		t.Fatalf("fallback EncodeToken + FormatJWT failed verification: cl=%+v format=%q ok=%v", cl, format, ok)
	}
	_ = conn.Close()

	got := readProbe(t, probeCh)
	if got.StallMS < 4 || len(got.IssuedTokens) != 3 {
		t.Fatalf("expected StallMS >= 4 and 3 issued tokens, got stall=%d issued=%d", got.StallMS, len(got.IssuedTokens))
	}

	// Context cancellation aborts long tarpit delay promptly.
	cancelCfg := DefaultConfig()
	cancelCfg.DelayMin = 5 * time.Second
	cancelCfg.DelayMax = 5 * time.Second
	srvCancel := New(cancelCfg)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvCancel.handleConn(ctx, serverConn)
	}()
	_, _ = clientConn.Write(mustEncodeOpMsg(t, 1, BSONDoc{{Key: "ping", Type: BSONTypeInt32, Int32: 1}, {Key: "$db", Type: BSONTypeString, Str: "admin"}}))
	time.AfterFunc(30*time.Millisecond, cancel)

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not abort promptly on context cancellation")
	}
}

func TestEdgeCasesBSONWireAndServer(t *testing.T) {
	// 1. BSON decode error paths: premature NUL, unterminated key, overlong key,
	// truncated value per type, and decode field/total element limits.
	badDocs := [][]byte{
		{7, 0, 0, 0, 0x00, 0x00, 0x00},                                         // premature NUL
		{7, 0, 0, 0, BSONTypeNull, 'a', 0x01},                                  // missing trailing NUL
		{8, 0, 0, 0, BSONTypeDouble, 'd', 0, 0},                                // truncated double
		{8, 0, 0, 0, BSONTypeString, 's', 0, 0},                                // truncated string header
		{13, 0, 0, 0, BSONTypeString, 's', 0, 0, 0, 0, 0, 0, 0},                // string len 0
		{13, 0, 0, 0, BSONTypeString, 's', 0, 5, 0, 0, 0, 'a', 0},              // truncated string body
		{14, 0, 0, 0, BSONTypeString, 's', 0, 2, 0, 0, 0, 'a', 'b', 0},         // string missing NUL
		{10, 0, 0, 0, BSONTypeDocument, 'd', 0, 5, 0, 0},                       // truncated subdoc
		{10, 0, 0, 0, BSONTypeArray, 'a', 0, 5, 0, 0},                          // truncated subarray
		{10, 0, 0, 0, BSONTypeBinary, 'b', 0, 0, 0, 0},                         // truncated binary header
		{14, 0, 0, 0, BSONTypeBinary, 'b', 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0}, // negative binary len
		{14, 0, 0, 0, BSONTypeBinary, 'b', 0, 10, 0, 0, 0, 0, 1, 0},            // truncated binary payload
		{8, 0, 0, 0, BSONTypeBool, 'b', 0, 0},                                  // truncated bool
		{10, 0, 0, 0, BSONTypeInt32, 'i', 0, 1, 2, 0},                          // truncated int32
		{10, 0, 0, 0, BSONTypeTimestamp, 't', 0, 1, 2, 0},                      // truncated timestamp
		{10, 0, 0, 0, BSONTypeInt64, 'j', 0, 1, 2, 0},                          // truncated int64
	}
	for idx, raw := range badDocs {
		if _, _, err := DecodeBSON(raw); err == nil {
			t.Errorf("badDocs[%d] unexpectedly succeeded", idx)
		}
	}

	// Unterminated key (no NUL inside [pos, end)).
	untermKey := []byte{8, 0, 0, 0, BSONTypeNull, 'a', 'b', 0}
	if _, _, err := DecodeBSON(untermKey); !errors.Is(err, ErrInvalidBSON) {
		t.Fatalf("unterminated key: got %v, want ErrInvalidBSON", err)
	}

	// Overlong key (> MaxBSONKeyBytes) on decode.
	longKeyDoc := make([]byte, 0, 4+1+MaxBSONKeyBytes+3)
	longKeyDoc = append(longKeyDoc, 0, 0, 0, 0, BSONTypeNull)
	longKeyDoc = append(longKeyDoc, bytes.Repeat([]byte{'k'}, MaxBSONKeyBytes+1)...)
	longKeyDoc = append(longKeyDoc, 0x00, 0x00)
	binary.LittleEndian.PutUint32(longKeyDoc[0:4], uint32(len(longKeyDoc)))
	if _, _, err := DecodeBSON(longKeyDoc); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("overlong key decode: got %v, want ErrBSONTooLarge", err)
	}

	// Decode > MaxBSONFields (129 fields) -> ErrBSONElementLimit.
	var manyFields bytes.Buffer
	manyFields.Write([]byte{0, 0, 0, 0})
	for i := 0; i < MaxBSONFields+1; i++ {
		manyFields.WriteByte(BSONTypeNull)
		fmt.Fprintf(&manyFields, "f%d\x00", i)
	}
	manyFields.WriteByte(0x00)
	mfBytes := manyFields.Bytes()
	binary.LittleEndian.PutUint32(mfBytes[0:4], uint32(len(mfBytes)))
	if _, _, err := DecodeBSON(mfBytes); !errors.Is(err, ErrBSONElementLimit) {
		t.Fatalf("decode >MaxBSONFields: got %v, want ErrBSONElementLimit", err)
	}

	// Decode > MaxBSONTotalElements across subdocs -> ErrBSONElementLimit.
	sub90 := make(BSONDoc, 90)
	for i := range sub90 {
		sub90[i] = BSONElem{Key: fmt.Sprintf("k%d", i), Type: BSONTypeNull}
	}
	sub90Raw, err := EncodeBSON(sub90)
	if err != nil {
		t.Fatal(err)
	}
	var treeBuf bytes.Buffer
	treeBuf.Write([]byte{0, 0, 0, 0})
	for g := 0; g < 6; g++ {
		treeBuf.WriteByte(BSONTypeDocument)
		fmt.Fprintf(&treeBuf, "g%d\x00", g)
		treeBuf.Write(sub90Raw)
	}
	treeBuf.WriteByte(0x00)
	tbBytes := treeBuf.Bytes()
	binary.LittleEndian.PutUint32(tbBytes[0:4], uint32(len(tbBytes)))
	if _, _, err := DecodeBSON(tbBytes); !errors.Is(err, ErrBSONElementLimit) {
		t.Fatalf("decode >MaxBSONTotalElements: got %v, want ErrBSONElementLimit", err)
	}

	// Encode total doc size > MaxBSONDocBytes (5 * 15KiB > 64KiB) -> ErrBSONTooLarge.
	bigStr := strings.Repeat("x", 15<<10)
	oversizedDoc := BSONDoc{
		{Key: "a", Type: BSONTypeString, Str: bigStr},
		{Key: "b", Type: BSONTypeString, Str: bigStr},
		{Key: "c", Type: BSONTypeString, Str: bigStr},
		{Key: "d", Type: BSONTypeString, Str: bigStr},
		{Key: "e", Type: BSONTypeString, Str: bigStr},
	}
	if _, err := EncodeBSON(oversizedDoc); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("oversized total doc encode: got %v, want ErrBSONTooLarge", err)
	}
	if _, err := EncodeOpMsg(1, 0, oversizedDoc); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("EncodeOpMsg oversized doc: got %v", err)
	}
	if _, err := EncodeOpReply(1, 0, oversizedDoc); !errors.Is(err, ErrBSONTooLarge) {
		t.Fatalf("EncodeOpReply oversized doc: got %v", err)
	}

	// 2. Wire protocol malformed OP_MSG / OP_QUERY / OP_REPLY cases.
	mkFrame := func(op int32, payload []byte) []byte {
		out := make([]byte, MsgHeaderLen+len(payload))
		binary.LittleEndian.PutUint32(out[0:4], uint32(len(out)))
		binary.LittleEndian.PutUint32(out[4:8], 1)
		binary.LittleEndian.PutUint32(out[12:16], uint32(op))
		copy(out[16:], payload)
		return out
	}
	emptyDoc, _ := EncodeBSON(BSONDoc{})

	badWire := [][]byte{
		mkFrame(OpMsg, nil),                                           // empty body
		mkFrame(OpMsg, []byte{0, 0}),                                  // <4B flags
		mkFrame(OpMsg, []byte{1, 0, 0, 0, 0, 0}),                      // checksumPresent but <8B
		mkFrame(OpMsg, append([]byte{0, 0, 0, 0, 0x02}, emptyDoc...)), // bad section kind 2
		mkFrame(OpMsg, append(append([]byte{0, 0, 0, 0, 0}, emptyDoc...), append([]byte{0}, emptyDoc...)...)), // duplicate kind 0
		mkFrame(OpMsg, []byte{0, 0, 0, 0, 1, 5, 0, 0, 0, 0}),                                                  // only kind 1, missing kind 0
		mkFrame(OpMsg, []byte{0, 0, 0, 0, 1, 1, 2}),                                                           // truncated kind 1 len
		mkFrame(OpMsg, []byte{0, 0, 0, 0, 1, 3, 0, 0, 0, 0}),                                                  // kind 1 size < 5
		mkFrame(OpMsg, []byte{0, 0, 0, 0, 1, 6, 0, 0, 0, 'a', 'b'}),                                           // unterminated kind 1 ident
		mkFrame(OpQuery, []byte{0, 0, 0, 0, 'a', 0}),                                                          // too short OP_QUERY
		mkFrame(OpQuery, append(make([]byte, 20), 0x01)),                                                      // truncated skip/return
		mkFrame(OpReply, []byte{0, 0, 0, 0}),                                                                  // too short OP_REPLY
		mkFrame(OpReply, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF}),      // negative numberReturned
	}
	for idx, raw := range badWire {
		if _, _, err := ReadMessage(bytes.NewReader(raw)); err == nil {
			t.Errorf("badWire[%d] unexpectedly succeeded", idx)
		}
	}

	// OP_MSG exceeding MaxMsgSections (9 sections).
	var tooManySec bytes.Buffer
	tooManySec.Write([]byte{0, 0, 0, 0})
	for i := 0; i < MaxMsgSections+1; i++ {
		tooManySec.Write([]byte{SectionKindDocSequence, 6, 0, 0, 0, 'a', 0})
	}
	if _, _, err := ReadMessage(bytes.NewReader(mkFrame(OpMsg, tooManySec.Bytes()))); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("too many sections: got %v, want ErrInvalidMessage", err)
	}

	// OP_REPLY with numberReturned=2 (multi-doc) + trailing garbage rejection.
	twoDocReplyPayload := make([]byte, 20)
	binary.LittleEndian.PutUint32(twoDocReplyPayload[16:20], 2)
	twoDocReplyPayload = append(twoDocReplyPayload, emptyDoc...)
	twoDocReplyPayload = append(twoDocReplyPayload, emptyDoc...)
	rep2, _, err := ReadMessage(bytes.NewReader(mkFrame(OpReply, twoDocReplyPayload)))
	if err != nil || rep2.NumberReturned != 2 || len(rep2.Sequences) != 1 || len(rep2.Sequences[0].Docs) != 1 {
		t.Fatalf("multi-doc OP_REPLY failed: rep=%+v err=%v", rep2, err)
	}
	if _, _, err := ReadMessage(bytes.NewReader(mkFrame(OpReply, append(twoDocReplyPayload, 0x99)))); !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("OP_REPLY trailing bytes: got %v, want ErrInvalidMessage", err)
	}

	// 3. Server helper & edge branches: clientTag fallback, SASL string/single-NUL/authzid/raw/forged JWT,
	// firstCommandElem with $db first and empty doc, parseVersionArray, channelLabel, isHex12, nil addr, OP_REPLY sent to server.
	w := compileCustomWorld(t)
	srv := New(Config{World: w})

	if got := parseVersionArray("7"); got != [4]int32{7, 0, 14, 0} {
		t.Fatalf("parseVersionArray(7)=%v", got)
	}
	if got := parseVersionArray("7.x.1"); got != [4]int32{7, 0, 14, 0} {
		t.Fatalf("parseVersionArray(7.x.1)=%v", got)
	}
	if got := parseVersionArray("7.0.-rc"); got != [4]int32{7, 0, 14, 0} {
		t.Fatalf("parseVersionArray(7.0.-rc)=%v", got)
	}
	if channelLabel(DefaultTokenChannel) != "mongodb" || channelLabel(255) != "unknown" || channelLabel(scene.ChannelEnv) != "env" {
		t.Fatalf("channelLabel mismatch")
	}
	if !isHex12("0123456789ab") || isHex12("short") || isHex12("0123456789ag") {
		t.Fatalf("isHex12 mismatch")
	}
	if stripNUL("abc\x00def") != "abc" || remoteAddrString(nil) != "" || remoteAddrIP(nil) != "" {
		t.Fatalf("stripNUL/remoteAddr nil mismatch")
	}
	if sanitizeField("a\tb\rc\nd\x01e", 5) != "a b c" {
		t.Fatalf("sanitizeField mismatch: %q", sanitizeField("a\tb\rc\nd\x01e", 5))
	}

	// clientTag priority fallback: token-like username -> ClientApp -> DriverName -> unknown.
	sProbe := &Probe{Username: "nwk_0123456789abcdef0123456789abcdef", ClientApp: "my-app", DriverName: "go-drv"}
	sess := &mongoSession{ip: "127.0.0.1", minted: map[string]mintedEntry{}, seenDBs: map[string]bool{}, seenColls: map[string]bool{}, probe: sProbe}
	if tag := sess.clientTag("nwk"); tag != "my-app" {
		t.Fatalf("clientTag app fallback=%q", tag)
	}
	sProbe.ClientApp = ""
	if tag := sess.clientTag("nwk"); tag != "go-drv" {
		t.Fatalf("clientTag driver fallback=%q", tag)
	}
	sProbe.DriverName = ""
	if tag := sess.clientTag("nwk"); tag != "unknown" {
		t.Fatalf("clientTag unknown fallback=%q", tag)
	}

	// firstCommandElem with empty doc & leading $db.
	if _, ok := firstCommandElem(BSONDoc{}); ok {
		t.Fatalf("expected empty doc to return ok=false")
	}
	if elem, ok := firstCommandElem(BSONDoc{{Key: "$db", Type: BSONTypeString, Str: "admin"}, {Key: "ping", Type: BSONTypeInt32, Int32: 1}}); !ok || elem.Key != "ping" {
		t.Fatalf("firstCommandElem leading $db failed: %+v %v", elem, ok)
	}

	// SASL variants: string payload, single-NUL PLAIN, authzid-only PLAIN, PLAIN no-NUL, raw JWT forged, generic native shape forged.
	for _, tc := range []struct {
		name       string
		doc        BSONDoc
		wantUser   string
		wantForged bool
	}{
		{
			name:       "plain_string_single_nul",
			doc:        BSONDoc{{Key: "saslStart", Type: BSONTypeInt32, Int32: 1}, {Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"}, {Key: "payload", Type: BSONTypeString, Str: "singleuser\x00eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJ4In0.sig"}},
			wantUser:   "singleuser",
			wantForged: true,
		},
		{
			name:       "plain_authzid_only",
			doc:        BSONDoc{{Key: "saslStart", Type: BSONTypeInt32, Int32: 1}, {Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"}, {Key: "payload", Type: BSONTypeBinary, Binary: []byte("authzid-user\x00\x00ab_0123456789abcdef0123456789abcdef")}},
			wantUser:   "authzid-user",
			wantForged: true,
		},
		{
			name:       "plain_no_nul_bearer",
			doc:        BSONDoc{{Key: "saslStart", Type: BSONTypeInt32, Int32: 1}, {Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"}, {Key: "payload", Type: BSONTypeBinary, Binary: []byte("Bearer ak_zz_0123456789abcdef0123456789abcdef")}},
			wantUser:   "",
			wantForged: true,
		},
		{
			name:       "raw_non_scram_forged",
			doc:        BSONDoc{{Key: "saslStart", Type: BSONTypeInt32, Int32: 1}, {Key: "mechanism", Type: BSONTypeString, Str: "EXTERNAL"}, {Key: "payload", Type: BSONTypeBinary, Binary: []byte("nwk_forged_external_00000000000000")}},
			wantUser:   "",
			wantForged: true,
		},
		{
			name:     "missing_payload",
			doc:      BSONDoc{{Key: "saslStart", Type: BSONTypeInt32, Int32: 1}, {Key: "mechanism", Type: BSONTypeString, Str: "PLAIN"}},
			wantUser: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Probe{}
			ls := &mongoSession{ip: "127.0.0.1", minted: map[string]mintedEntry{}, seenDBs: map[string]bool{}, seenColls: map[string]bool{}, probe: &p}
			srv.processSASLDoc(ls, tc.doc)
			if p.Username != tc.wantUser || p.ForgedToken != tc.wantForged {
				t.Fatalf("%s: got user=%q forged=%v, want user=%q forged=%v", tc.name, p.Username, p.ForgedToken, tc.wantUser, tc.wantForged)
			}
		})
	}

	// Client sending OP_REPLY to server causes clean close without panic.
	replyFrame, _ := EncodeOpReply(1, 0, BSONDoc{{Key: "ok", Type: BSONTypeDouble, Float64: 1.0}})
	fc := &fuzzConn{r: bytes.NewReader(replyFrame)}
	srv.handleConn(context.Background(), fc)
	if fc.w.Len() != 0 {
		t.Fatalf("server unexpectedly replied to client-sent OP_REPLY")
	}

	// Empty BSON command document in OP_MSG handled cleanly with {ok: 1.0}.
	emptyCmdFrame := mustEncodeOpMsg(t, 1, BSONDoc{})
	fcEmpty := &fuzzConn{r: bytes.NewReader(emptyCmdFrame)}
	srv.handleConn(context.Background(), fcEmpty)
	if fcEmpty.w.Len() == 0 {
		t.Fatalf("server failed to reply to empty OP_MSG body")
	}
}

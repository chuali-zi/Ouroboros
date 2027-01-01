package kafkadecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"hash/crc32"
	"io"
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
		{"username": "svc-grid-stream", "role": "stream-operator", "scope": "kafka:read api:internal"},
		{"username": "audit-stream", "role": "compliance-reader", "scope": "read:audit"}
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

func readResponsePayload(tb testing.TB, r io.Reader) []byte {
	tb.Helper()
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		tb.Fatalf("read response length: %v", err)
	}
	n := int(binary.BigEndian.Uint32(lenBuf[:]))
	if n < 4 || n > MaxFrameLen {
		tb.Fatalf("unexpected response frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		tb.Fatalf("read response payload (%dB): %v", n, err)
	}
	return buf
}

func sendReqAndRead(tb testing.TB, conn net.Conn, reqFrame []byte, wantCorrID int32) []byte {
	tb.Helper()
	if _, err := conn.Write(reqFrame); err != nil {
		tb.Fatalf("write request corrID=%d: %v", wantCorrID, err)
	}
	resp := readResponsePayload(tb, conn)
	gotCorr := int32(binary.BigEndian.Uint32(resp[0:4]))
	if gotCorr != wantCorrID {
		tb.Fatalf("response correlation_id=%d, want %d", gotCorr, wantCorrID)
	}
	return resp
}

// --- Test Request Builders ---

func buildApiVersionsV3Body(swName, swVer string) []byte {
	var b []byte
	b = appendCompactString(b, swName)
	b = appendCompactString(b, swVer)
	b = appendEmptyTagBuffer(b)
	return b
}

func buildSaslHandshakeBody(mech string) []byte {
	return appendString(nil, mech)
}

func buildSaslAuthBody(ver int16, authBytes []byte) []byte {
	var b []byte
	if ver == 2 {
		b = appendCompactBytes(b, authBytes)
		b = appendEmptyTagBuffer(b)
	} else {
		b = appendBytes(b, authBytes)
	}
	return b
}

func buildMetadataBody(ver int16, topics []string) []byte {
	var b []byte
	if topics == nil {
		b = appendInt32(b, -1)
	} else {
		b = appendInt32(b, int32(len(topics)))
		for _, t := range topics {
			b = appendString(b, t)
		}
	}
	if ver >= 4 {
		b = appendBool(b, false) // allow_auto_topic_creation
	}
	if ver >= 8 {
		b = appendBool(b, false) // include_cluster_authorized_operations
		b = appendBool(b, false) // include_topic_authorized_operations
	}
	return b
}

func buildListOffsetsBody(ver int16, topic string, partition int32, timestamp int64) []byte {
	var b []byte
	b = appendInt32(b, -1) // replica_id
	if ver >= 2 {
		b = appendInt8(b, 0) // isolation_level
	}
	b = appendInt32(b, 1) // topics count
	b = appendString(b, topic)
	b = appendInt32(b, 1) // partitions count
	b = appendInt32(b, partition)
	if ver >= 4 {
		b = appendInt32(b, -1) // current_leader_epoch
	}
	b = appendInt64(b, timestamp)
	if ver == 0 {
		b = appendInt32(b, 1) // max_num_offsets
	}
	return b
}

func buildFetchBody(ver int16, topic string, partition int32, fetchOffset int64) []byte {
	var b []byte
	b = appendInt32(b, -1)  // replica_id
	b = appendInt32(b, 100) // max_wait_ms
	b = appendInt32(b, 1)   // min_bytes
	if ver >= 3 {
		b = appendInt32(b, 65536) // max_bytes
	}
	if ver >= 4 {
		b = appendInt8(b, 0) // isolation_level
	}
	if ver >= 7 {
		b = appendInt32(b, 0)  // session_id
		b = appendInt32(b, -1) // session_epoch
	}
	b = appendInt32(b, 1) // topics count
	b = appendString(b, topic)
	b = appendInt32(b, 1) // partitions count
	b = appendInt32(b, partition)
	if ver >= 9 {
		b = appendInt32(b, -1) // current_leader_epoch
	}
	b = appendInt64(b, fetchOffset)
	if ver >= 5 {
		b = appendInt64(b, 0) // log_start_offset
	}
	b = appendInt32(b, 65536) // partition_max_bytes
	if ver >= 7 {
		b = appendInt32(b, 0) // forgotten_topics_data
	}
	if ver >= 11 {
		b = appendString(b, "") // rack_id
	}
	return b
}

func buildProduceBody(ver int16, acks int16, topic string, partition int32, recordBytes []byte) []byte {
	var b []byte
	if ver >= 3 {
		b = appendNullString(b) // transactional_id
	}
	b = appendInt16(b, acks)
	b = appendInt32(b, 3000) // timeout_ms
	b = appendInt32(b, 1)    // topic_data count
	b = appendString(b, topic)
	b = appendInt32(b, 1) // partition_data count
	b = appendInt32(b, partition)
	b = appendBytes(b, recordBytes)
	return b
}

func buildFindCoordinatorBody(ver int16, key string) []byte {
	var b []byte
	if ver == 3 {
		b = appendCompactString(b, key)
		b = appendInt8(b, 0) // key_type = GROUP
		b = appendEmptyTagBuffer(b)
		return b
	}
	b = appendString(b, key)
	if ver >= 1 {
		b = appendInt8(b, 0) // key_type = GROUP
	}
	return b
}

// TestZeroOutboundDialingAndImportDAGAST statically inspects the AST of every
// non-test Go source file in internal/kafkadecoy to guarantee:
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

func TestRecordBatchV2CodecCRC32CAndBounds(t *testing.T) {
	orig := []Record{
		{
			TimestampDelta: 0,
			OffsetDelta:    0,
			Key:            []byte("k0"),
			Value:          []byte(`{"event":"alpha"}`),
			Headers: []RecordHeader{
				{Key: "h1", Value: []byte("v1")},
				{Key: "h2", Value: nil},
				{Key: "h3", Value: []byte{}},
			},
		},
		{
			TimestampDelta: 2500,
			OffsetDelta:    1,
			Key:            nil,
			Value:          []byte{},
		},
		{
			TimestampDelta: -50,
			OffsetDelta:    2,
			Key:            []byte{},
			Value:          nil,
		},
	}

	raw, err := EncodeRecordBatchV2(42, 1767225600000, orig)
	if err != nil {
		t.Fatalf("EncodeRecordBatchV2: %v", err)
	}
	if len(raw) <= recordBatchHeaderLen {
		t.Fatalf("encoded batch too short: %d", len(raw))
	}

	// Verify exact 61-byte header invariants directly on wire bytes.
	if gotBase := int64(binary.BigEndian.Uint64(raw[0:8])); gotBase != 42 {
		t.Fatalf("baseOffset=%d, want 42", gotBase)
	}
	if gotBatchLen := int32(binary.BigEndian.Uint32(raw[8:12])); int(gotBatchLen) != len(raw)-12 {
		t.Fatalf("batchLength=%d, want %d", gotBatchLen, len(raw)-12)
	}
	if raw[16] != 2 {
		t.Fatalf("magic=%d, want 2", raw[16])
	}
	wantCRC := crc32.Checksum(raw[21:], crc32.MakeTable(crc32.Castagnoli))
	gotCRC := binary.BigEndian.Uint32(raw[17:21])
	if gotCRC != wantCRC {
		t.Fatalf("CRC32-C=0x%08x, want 0x%08x", gotCRC, wantCRC)
	}
	if gotCount := int32(binary.BigEndian.Uint32(raw[57:61])); gotCount != 3 {
		t.Fatalf("recordsCount=%d, want 3", gotCount)
	}

	dec, err := DecodeRecordBatchV2(raw)
	if err != nil {
		t.Fatalf("DecodeRecordBatchV2: %v", err)
	}
	if dec.BaseOffset != 42 || dec.PartitionLeaderEpoch != 0 || dec.Magic != 2 || dec.CRC != wantCRC ||
		dec.Attributes != 0 || dec.LastOffsetDelta != 2 || dec.BaseTimestamp != 1767225600000 ||
		dec.MaxTimestamp != 1767225602500 || dec.ProducerID != -1 || dec.ProducerEpoch != -1 ||
		dec.BaseSequence != -1 || len(dec.Records) != 3 {
		t.Fatalf("decoded batch header mismatch: %+v", dec)
	}
	if !bytes.Equal(dec.Records[0].Key, []byte("k0")) || !bytes.Equal(dec.Records[0].Value, []byte(`{"event":"alpha"}`)) ||
		len(dec.Records[0].Headers) != 3 || dec.Records[0].Headers[1].Value != nil || dec.Records[0].Headers[2].Value == nil || len(dec.Records[0].Headers[2].Value) != 0 {
		t.Fatalf("record[0] mismatch: %+v", dec.Records[0])
	}
	if dec.Records[1].Key != nil || dec.Records[1].Value == nil || len(dec.Records[1].Value) != 0 || dec.Records[1].TimestampDelta != 2500 {
		t.Fatalf("record[1] mismatch: %+v", dec.Records[1])
	}
	if dec.Records[2].Key == nil || len(dec.Records[2].Key) != 0 || dec.Records[2].Value != nil || dec.Records[2].TimestampDelta != -50 {
		t.Fatalf("record[2] mismatch: %+v", dec.Records[2])
	}

	// Empty 0-record batch produces exact 61-byte wire payload.
	emptyRaw, err := EncodeRecordBatchV2(0, 1767225600000, nil)
	if err != nil || len(emptyRaw) != 61 {
		t.Fatalf("empty batch: len=%d err=%v, want 61 nil", len(emptyRaw), err)
	}
	emptyDec, err := DecodeRecordBatchV2(emptyRaw)
	if err != nil || len(emptyDec.Records) != 0 || emptyDec.LastOffsetDelta != 0 {
		t.Fatalf("decode empty batch: %+v err=%v", emptyDec, err)
	}

	// Flipping ANY byte in CRC or CRC-covered region [17..len-1] must fail CRC32-C verification.
	for i := 17; i < len(raw); i++ {
		mut := append([]byte(nil), raw...)
		mut[i] ^= 0x01
		if _, err := DecodeRecordBatchV2(mut); !errors.Is(err, ErrInvalidRecordBatchCRC) {
			t.Fatalf("byte flip at offset %d: got %v, want ErrInvalidRecordBatchCRC", i, err)
		}
	}

	// Malformed header & bounds checks.
	if _, err := DecodeRecordBatchV2(raw[:60]); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("short batch: got %v, want ErrInvalidRecordBatch", err)
	}
	if _, err := DecodeRecordBatchV2(make([]byte, MaxFrameLen+1)); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("oversized batch: got %v, want ErrInvalidRecordBatch", err)
	}
	badMagic := append([]byte(nil), raw...)
	badMagic[16] = 1
	if _, err := DecodeRecordBatchV2(badMagic); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("bad magic: got %v, want ErrInvalidRecordBatch", err)
	}
	badLen := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(badLen[8:12], 49)
	if _, err := DecodeRecordBatchV2(badLen); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("bad batchLength: got %v, want ErrInvalidRecordBatch", err)
	}

	// Valid CRC but recordsCount > 64 or compressed codec must fail.
	makeWithHeaderMutation := func(mutate func(b []byte)) []byte {
		b := append([]byte(nil), emptyRaw...)
		mutate(b)
		crc := crc32.Checksum(b[21:], crc32.MakeTable(crc32.Castagnoli))
		binary.BigEndian.PutUint32(b[17:21], crc)
		return b
	}
	tooMany := makeWithHeaderMutation(func(b []byte) {
		binary.BigEndian.PutUint32(b[57:61], 65)
	})
	if _, err := DecodeRecordBatchV2(tooMany); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("recordsCount=65: got %v, want ErrInvalidRecordBatch", err)
	}
	compressed := makeWithHeaderMutation(func(b []byte) {
		binary.BigEndian.PutUint16(b[21:23], 0x01) // gzip
		binary.BigEndian.PutUint32(b[57:61], 1)
	})
	if _, err := DecodeRecordBatchV2(compressed); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("compressed batch: got %v, want ErrInvalidRecordBatch", err)
	}

	// Valid CRC but trailing bytes after recordsCount=0 must fail.
	trailing := append(append([]byte(nil), emptyRaw...), 0xAA)
	binary.BigEndian.PutUint32(trailing[8:12], uint32(len(trailing)-12))
	binary.BigEndian.PutUint32(trailing[17:21], crc32.Checksum(trailing[21:], crc32.MakeTable(crc32.Castagnoli)))
	if _, err := DecodeRecordBatchV2(trailing); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("trailing bytes batch: got %v, want ErrInvalidRecordBatch", err)
	}

	// EncodeRecordBatchV2 bounds: >64 records, >32 headers, >MaxFrameLen.
	if _, err := EncodeRecordBatchV2(0, 0, make([]Record, 65)); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("encode 65 records: got %v, want ErrInvalidRecordBatch", err)
	}
	if _, err := EncodeRecordBatchV2(0, 0, []Record{{Headers: make([]RecordHeader, 33)}}); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("encode 33 headers: got %v, want ErrInvalidRecordBatch", err)
	}
	if _, err := EncodeRecordBatchV2(0, 0, []Record{{Value: make([]byte, MaxFrameLen)}}); !errors.Is(err, ErrInvalidRecordBatch) {
		t.Fatalf("encode >64KiB batch: got %v, want ErrInvalidRecordBatch", err)
	}
}

func TestWireFrameReadEncodeAndPreAllocOOM(t *testing.T) {
	// 1. Classic Request Header v1 round-trip.
	req := EncodeRequest(APIKeyMetadata, 8, 77, "kcat-client", false, []byte{0xFF, 0xFF, 0xFF, 0xFF})
	f, n, err := ReadFrame(bufio.NewReader(bytes.NewReader(req)))
	if err != nil {
		t.Fatalf("ReadFrame classic: %v", err)
	}
	if n != len(req) || f.Header.APIKey != APIKeyMetadata || f.Header.APIVersion != 8 ||
		f.Header.CorrelationID != 77 || f.Header.ClientID != "kcat-client" || f.Header.Flexible ||
		!bytes.Equal(f.Body, []byte{0xFF, 0xFF, 0xFF, 0xFF}) {
		t.Fatalf("classic frame mismatch: n=%d frame=%+v", n, f)
	}

	// 2. Flexible KIP-482 Request Header v2 round-trip (ApiVersions v3).
	flexBody := buildApiVersionsV3Body("franz-go", "1.17.0")
	flexReq := EncodeRequest(APIKeyApiVersions, 3, 99, "franz-cli", true, flexBody)
	ff, fn, err := ReadFrame(bufio.NewReader(bytes.NewReader(flexReq)))
	if err != nil {
		t.Fatalf("ReadFrame flexible v3: %v", err)
	}
	if fn != len(flexReq) || !ff.Header.Flexible || ff.Header.ClientID != "franz-cli" || !bytes.Equal(ff.Body, flexBody) {
		t.Fatalf("flexible frame mismatch: n=%d frame=%+v", fn, ff)
	}

	// 3. Request Header v2 with non-empty tagged field in header tag_buffer.
	var taggedPayload []byte
	taggedPayload = appendInt16(taggedPayload, APIKeyListGroups)
	taggedPayload = appendInt16(taggedPayload, 3)
	taggedPayload = appendInt32(taggedPayload, 101)
	taggedPayload = appendNullString(taggedPayload) // null client_id (-1)
	taggedPayload = appendUvarint32(taggedPayload, 1)
	taggedPayload = appendUvarint32(taggedPayload, 0) // tag id 0
	taggedPayload = appendUvarint32(taggedPayload, 2) // tag len 2
	taggedPayload = append(taggedPayload, 0xAB, 0xCD)
	taggedPayload = appendEmptyTagBuffer(taggedPayload)
	tf, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(EncodeFrame(taggedPayload))))
	if err != nil || !tf.Header.Flexible || tf.Header.ClientID != "" || len(tf.Body) != 1 {
		t.Fatalf("tagged flexible header failed: frame=%+v err=%v", tf, err)
	}

	// 4. Minimal 8-byte frame (MinFrameLen boundary).
	minPayload := make([]byte, MinFrameLen)
	binary.BigEndian.PutUint16(minPayload[0:2], uint16(APIKeyApiVersions))
	binary.BigEndian.PutUint16(minPayload[2:4], 0)
	binary.BigEndian.PutUint32(minPayload[4:8], 5)
	mf, mn, err := ReadFrame(bufio.NewReader(bytes.NewReader(EncodeFrame(minPayload))))
	if err != nil || mn != 12 || mf.Header.CorrelationID != 5 || mf.Header.ClientID != "" {
		t.Fatalf("min 8B frame failed: n=%d frame=%+v err=%v", mn, mf, err)
	}

	// 5. Pre-allocation OOM defense: 1 GiB length prefix on 4-byte reader MUST reject immediately.
	var oomLen [4]byte
	binary.BigEndian.PutUint32(oomLen[:], 1<<30)
	_, on, err := ReadFrame(bufio.NewReader(bytes.NewReader(oomLen[:])))
	if !errors.Is(err, ErrFrameTooLarge) || on != 4 {
		t.Fatalf("OOM frameLen: n=%d err=%v, want n=4 ErrFrameTooLarge", on, err)
	}

	// 6. Too-small (<8B), negative, truncated length, truncated payload, nil/empty reader, malformed client_id/tags.
	var smallLen [4]byte
	binary.BigEndian.PutUint32(smallLen[:], 7)
	if _, n, err := ReadFrame(bufio.NewReader(bytes.NewReader(smallLen[:]))); !errors.Is(err, ErrInvalidFrame) || n != 4 {
		t.Fatalf("small frameLen: n=%d err=%v", n, err)
	}
	var negLen [4]byte
	binary.BigEndian.PutUint32(negLen[:], 0xFFFFFFFF)
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(negLen[:]))); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("negative frameLen: got %v, want ErrInvalidFrame", err)
	}
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader([]byte{0, 0}))); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("truncated length prefix: got %v, want ErrTruncatedFrame", err)
	}
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(req[:len(req)-2]))); !errors.Is(err, ErrTruncatedFrame) {
		t.Fatalf("truncated payload: got %v, want ErrTruncatedFrame", err)
	}
	if _, _, err := ReadFrame(nil); !errors.Is(err, io.EOF) {
		t.Fatalf("nil reader: got %v, want io.EOF", err)
	}
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(nil))); !errors.Is(err, io.EOF) {
		t.Fatalf("empty reader: got %v, want io.EOF", err)
	}

	// Bad client_id length (-2) and missing tag_buffer on flexible request.
	badCID := EncodeFrame([]byte{0, 3, 0, 0, 0, 0, 0, 1, 0xFF, 0xFE})
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(badCID))); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("bad client_id len -2: got %v, want ErrInvalidFrame", err)
	}
	missingTag := EncodeFrame([]byte{0, 18, 0, 3, 0, 0, 0, 1, 0, 0})
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(missingTag))); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("missing flexible tag_buffer: got %v, want ErrInvalidFrame", err)
	}
	shortFlex := EncodeFrame([]byte{0, 18, 0, 3, 0, 0, 0, 1})
	if _, _, err := ReadFrame(bufio.NewReader(bytes.NewReader(shortFlex))); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("8B flexible frame: got %v, want ErrInvalidFrame", err)
	}
}

func TestAll9APIsFullSessionAndKIP511(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("kafka-full-session-secret-012345"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, "abcdef012345", 9)
	if err != nil {
		t.Fatalf("EncodeToken env: %v", err)
	}

	var mintCalls atomic.Int32
	probeCh := make(chan Probe, 8)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	if DefaultTokenChannel != scene.ChannelKafka {
		t.Fatalf("DefaultTokenChannel=%d, want scene.ChannelKafka=%d", DefaultTokenChannel, scene.ChannelKafka)
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		if req.Channel != DefaultTokenChannel {
			t.Errorf("MintRequest.Channel=%d, want %d", req.Channel, DefaultTokenChannel)
		}
		n := mintCalls.Add(1)
		raw, tid, merr := scene.EncodeToken(w.TokenPrefix(), signingKey, req.Channel, uint16(req.Depth), "abcdef012345", uint32(3900+n))
		if merr != nil {
			t.Errorf("mint EncodeToken: %v", merr)
			return "", "", false
		}
		return raw, tid, true
	}
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// 1a) ApiVersions v3 (KIP-511: ReqHeader v2, RespHeader v0 with NO tag_buffer, compact body).
	av3Resp := sendReqAndRead(t, conn,
		EncodeRequest(APIKeyApiVersions, 3, 1, "franz-client", true, buildApiVersionsV3Body("franz-go", "1.17.1")),
		1,
	)
	// Exact KIP-511 wire verification:
	// [0:4] corrID=1, [4:6] error_code=0 (NO tag_buffer!), [6] compact array len = 9+1 = 10,
	// 9 entries * 7B (apiKey+min+max+tagBuf=0), [70:74] throttle_time_ms=0, [74] trailing tagBuf=0.
	if len(av3Resp) != 4+2+1+9*7+4+1 {
		t.Fatalf("KIP-511 ApiVersions v3 resp len=%d, want %d (raw=%x)", len(av3Resp), 4+2+1+9*7+4+1, av3Resp)
	}
	r := wireReader{buf: av3Resp[4:]}
	errCode, err := r.readInt16()
	if err != nil || errCode != ErrNone {
		t.Fatalf("ApiVersions v3 error_code=%d err=%v (KIP-511 Response Header v0 violated?)", errCode, err)
	}
	arrLenPlus1, err := r.readUvarint32()
	if err != nil || arrLenPlus1 != 10 {
		t.Fatalf("ApiVersions v3 compact api_keys len+1=%d err=%v, want 10", arrLenPlus1, err)
	}
	seenAPIs := map[int16][2]int16{}
	for i := 0; i < 9; i++ {
		ak, _ := r.readInt16()
		minV, _ := r.readInt16()
		maxV, _ := r.readInt16()
		tag, _ := r.readInt8()
		if tag != 0 {
			t.Fatalf("ApiVersions v3 entry %d tag_buffer=%d, want 0", i, tag)
		}
		seenAPIs[ak] = [2]int16{minV, maxV}
	}
	if seenAPIs[APIKeyProduce] != [2]int16{0, 8} ||
		seenAPIs[APIKeyFetch] != [2]int16{0, 11} ||
		seenAPIs[APIKeyListOffsets] != [2]int16{0, 5} ||
		seenAPIs[APIKeyMetadata] != [2]int16{0, 8} ||
		seenAPIs[APIKeyFindCoordinator] != [2]int16{0, 3} ||
		seenAPIs[APIKeyListGroups] != [2]int16{0, 3} ||
		seenAPIs[APIKeySaslHandshake] != [2]int16{0, 1} ||
		seenAPIs[APIKeyApiVersions] != [2]int16{0, 3} ||
		seenAPIs[APIKeySaslAuthenticate] != [2]int16{0, 2} {
		t.Fatalf("ApiVersions v3 advertised ranges mismatch: %+v", seenAPIs)
	}
	throttle, _ := r.readInt32()
	tailTag, _ := r.readInt8()
	if throttle != 0 || tailTag != 0 || r.remaining() != 0 {
		t.Fatalf("ApiVersions v3 tail mismatch: throttle=%d tag=%d rem=%d", throttle, tailTag, r.remaining())
	}

	// 1b) ApiVersions v0 & v2 + unsupported v4 returning v0 error_code=35.
	av0Resp := sendReqAndRead(t, conn, EncodeRequest(APIKeyApiVersions, 0, 2, "franz-client", false, nil), 2)
	if int16(binary.BigEndian.Uint16(av0Resp[4:6])) != ErrNone || int32(binary.BigEndian.Uint32(av0Resp[6:10])) != 9 {
		t.Fatalf("ApiVersions v0 mismatch: %x", av0Resp)
	}
	av2Resp := sendReqAndRead(t, conn, EncodeRequest(APIKeyApiVersions, 2, 3, "franz-client", false, nil), 3)
	if len(av2Resp) != len(av0Resp)+4 {
		t.Fatalf("ApiVersions v2 len=%d, want %d", len(av2Resp), len(av0Resp)+4)
	}
	avBadResp := sendReqAndRead(t, conn, EncodeRequest(APIKeyApiVersions, 4, 4, "franz-client", false, nil), 4)
	if gotErr := int16(binary.BigEndian.Uint16(avBadResp[4:6])); gotErr != ErrUnsupportedVersion {
		t.Fatalf("ApiVersions v4 error_code=%d, want %d", gotErr, ErrUnsupportedVersion)
	}

	// 2) SaslHandshake v1: unsupported GSSAPI -> 33, then PLAIN -> 0.
	shBad := sendReqAndRead(t, conn, EncodeRequest(APIKeySaslHandshake, 1, 5, "franz-client", false, buildSaslHandshakeBody("GSSAPI")), 5)
	if gotErr := int16(binary.BigEndian.Uint16(shBad[4:6])); gotErr != ErrUnsupportedSaslMechanism {
		t.Fatalf("SaslHandshake GSSAPI error_code=%d, want %d", gotErr, ErrUnsupportedSaslMechanism)
	}
	shOK := sendReqAndRead(t, conn, EncodeRequest(APIKeySaslHandshake, 1, 6, "franz-client", false, buildSaslHandshakeBody("PLAIN")), 6)
	if gotErr := int16(binary.BigEndian.Uint16(shOK[4:6])); gotErr != ErrNone {
		t.Fatalf("SaslHandshake PLAIN error_code=%d, want 0", gotErr)
	}

	// 3) SaslAuthenticate v2 (flexible ReqHeader v2 + RespHeader v1) redeeming ChannelEnv token.
	plainPayload := append([]byte("\x00svc-grid-stream\x00"), []byte(envTok)...)
	saResp := sendReqAndRead(t, conn, EncodeRequest(APIKeySaslAuthenticate, 2, 7, "franz-client", true, buildSaslAuthBody(2, plainPayload)), 7)
	sr := wireReader{buf: saResp[4:]}
	respHdrTag, _ := sr.readInt8()
	saErr, _ := sr.readInt16()
	errMsgTag, _ := sr.readUvarint32()
	authRespBytes, _ := sr.readCompactBytesSlice()
	lifetimeMS, _ := sr.readInt64()
	saTailTag, _ := sr.readInt8()
	if respHdrTag != 0 || saErr != ErrNone || errMsgTag != 0 || len(authRespBytes) != 0 || lifetimeMS != 3600000 || saTailTag != 0 || sr.remaining() != 0 {
		t.Fatalf("SaslAuthenticate v2 mismatch: hdrTag=%d err=%d errMsg=%d authLen=%d life=%d tail=%d rem=%d",
			respHdrTag, saErr, errMsgTag, len(authRespBytes), lifetimeMS, saTailTag, sr.remaining())
	}

	// 4a) Metadata v8 (all topics = null) -> verifies broker + 4 canonical topics.
	mdResp := sendReqAndRead(t, conn, EncodeRequest(APIKeyMetadata, 8, 8, "franz-client", false, buildMetadataBody(8, nil)), 8)
	mr := wireReader{buf: mdResp[4:]}
	_, _ = mr.readInt32() // throttle_time_ms
	bCount, _ := mr.readInt32()
	bNode, _ := mr.readInt32()
	bHost, _ := mr.readString()
	bPort, _ := mr.readInt32()
	bRack, _ := mr.readNullableString()
	clusterID, _ := mr.readNullableString()
	ctrlID, _ := mr.readInt32()
	if bCount != 1 || bNode != 1 || bHost != "kafka.northwind-grid.example" || bPort != 9092 ||
		bRack != "eu-central-1" || clusterID != "northwind-grid-kafka-prod-01" || ctrlID != 1 {
		t.Fatalf("Metadata v8 broker mismatch: count=%d node=%d host=%q port=%d rack=%q cluster=%q ctrl=%d",
			bCount, bNode, bHost, bPort, bRack, clusterID, ctrlID)
	}
	tCount, _ := mr.readInt32()
	wantTopics := []string{
		"northwind-grid.payments.ledger",
		"northwind-grid.auth.sessions",
		"northwind-grid.cdc.users",
		"northwind-grid.ai.audit-prompts",
	}
	if int(tCount) != len(wantTopics) {
		t.Fatalf("Metadata v8 topic count=%d, want %d", tCount, len(wantTopics))
	}
	for i, want := range wantTopics {
		tErr, _ := mr.readInt16()
		tName, _ := mr.readString()
		isInt, _ := mr.readInt8()
		pCount, _ := mr.readInt32()
		pErr, _ := mr.readInt16()
		pIdx, _ := mr.readInt32()
		pLeader, _ := mr.readInt32()
		pEpoch, _ := mr.readInt32()
		rCnt, _ := mr.readInt32()
		r0, _ := mr.readInt32()
		iCnt, _ := mr.readInt32()
		i0, _ := mr.readInt32()
		oCnt, _ := mr.readInt32()
		tAuthOps, _ := mr.readInt32()
		if tErr != 0 || tName != want || isInt != 0 || pCount != 1 || pErr != 0 || pIdx != 0 ||
			pLeader != 1 || pEpoch != 0 || rCnt != 1 || r0 != 1 || iCnt != 1 || i0 != 1 || oCnt != 0 || tAuthOps != kafkaAuthOpsUnset {
			t.Fatalf("Metadata v8 topic[%d] mismatch: name=%q err=%d leader=%d", i, tName, tErr, pLeader)
		}
	}
	cAuthOps, _ := mr.readInt32()
	if cAuthOps != kafkaAuthOpsUnset || mr.remaining() != 0 {
		t.Fatalf("Metadata v8 tail mismatch: authOps=%d rem=%d", cAuthOps, mr.remaining())
	}

	// 4b) Metadata v0 filtered to 1 canonical topic subset.
	mdSub := sendReqAndRead(t, conn, EncodeRequest(APIKeyMetadata, 0, 9, "franz-client", false, buildMetadataBody(0, []string{"northwind-grid.payments.ledger"})), 9)
	if !bytes.Contains(mdSub, []byte("northwind-grid.payments.ledger")) || bytes.Contains(mdSub, []byte("northwind-grid.cdc.users")) {
		t.Fatalf("Metadata v0 canonical subset filtering failed")
	}

	// 5) ListOffsets v5 (earliest -2 -> 0, latest -1 -> 128) & v0.
	loEarly := sendReqAndRead(t, conn, EncodeRequest(APIKeyListOffsets, 5, 10, "franz-client", false, buildListOffsetsBody(5, "northwind-grid.payments.ledger", 0, -2)), 10)
	lr := wireReader{buf: loEarly[4:]}
	_, _ = lr.readInt32() // throttle
	_, _ = lr.readInt32() // topics len
	loTopic, _ := lr.readString()
	_, _ = lr.readInt32() // partitions len
	_, _ = lr.readInt32() // partition index
	loErr, _ := lr.readInt16()
	_, _ = lr.readInt64() // timestamp
	loOff, _ := lr.readInt64()
	_, _ = lr.readInt32() // leader_epoch
	if loTopic != "northwind-grid.payments.ledger" || loErr != 0 || loOff != 0 || lr.remaining() != 0 {
		t.Fatalf("ListOffsets v5 earliest mismatch: topic=%q err=%d off=%d rem=%d", loTopic, loErr, loOff, lr.remaining())
	}

	loLate := sendReqAndRead(t, conn, EncodeRequest(APIKeyListOffsets, 0, 11, "franz-client", false, buildListOffsetsBody(0, "unknown-topic", 0, -1)), 11)
	lr0 := wireReader{buf: loLate[4:]}
	_, _ = lr0.readInt32()
	lo0Topic, _ := lr0.readString()
	_, _ = lr0.readInt32()
	_, _ = lr0.readInt32()
	_, _ = lr0.readInt16()
	offArrLen, _ := lr0.readInt32()
	off0, _ := lr0.readInt64()
	if lo0Topic != "northwind-grid.auth.sessions" || offArrLen != 1 || off0 != 128 || lr0.remaining() != 0 {
		t.Fatalf("ListOffsets v0 latest mismatch: topic=%q arrLen=%d off=%d rem=%d", lo0Topic, offArrLen, off0, lr0.remaining())
	}

	// 6a) Fetch v11 -> decode CRC32-C RecordBatch v2 + extract all 3 Channel 39 HoneyTokens.
	fetchResp := sendReqAndRead(t, conn, EncodeRequest(APIKeyFetch, 11, 12, "franz-client", false, buildFetchBody(11, "northwind-grid.auth.sessions", 0, 0)), 12)
	fr := wireReader{buf: fetchResp[4:]}
	_, _ = fr.readInt32() // throttle_time_ms
	fTopErr, _ := fr.readInt16()
	_, _ = fr.readInt32() // session_id
	fTopicCnt, _ := fr.readInt32()
	fTopic, _ := fr.readString()
	fPartCnt, _ := fr.readInt32()
	fPartIdx, _ := fr.readInt32()
	fPartErr, _ := fr.readInt16()
	fHWM, _ := fr.readInt64()
	fLSO, _ := fr.readInt64()
	fLogStart, _ := fr.readInt64()
	fAborted, _ := fr.readInt32()
	fPrefRep, _ := fr.readInt32()
	batchBytes, err := fr.readBytesSlice()
	if err != nil || fTopErr != 0 || fTopicCnt != 1 || fTopic != "northwind-grid.auth.sessions" ||
		fPartCnt != 1 || fPartIdx != 0 || fPartErr != 0 || fHWM != 128 || fLSO != 128 ||
		fLogStart != 0 || fAborted != 0 || fPrefRep != -1 || fr.remaining() != 0 {
		t.Fatalf("Fetch v11 envelope mismatch: err=%v topic=%q hwm=%d logStart=%d rem=%d", err, fTopic, fHWM, fLogStart, fr.remaining())
	}

	batch, err := DecodeRecordBatchV2(batchBytes)
	if err != nil {
		t.Fatalf("DecodeRecordBatchV2 from Fetch v11 failed: %v", err)
	}
	if len(batch.Records) != 2 || batch.Magic != 2 {
		t.Fatalf("expected 2 records in Fetch RecordBatch v2, got %d", len(batch.Records))
	}
	var ev0 syntheticKafkaCredentialEvent
	if err := json.Unmarshal(batch.Records[0].Value, &ev0); err != nil {
		t.Fatalf("unmarshal record[0] JSON: %v", err)
	}
	var ev1 syntheticKafkaAuditEvent
	if err := json.Unmarshal(batch.Records[1].Value, &ev1); err != nil {
		t.Fatalf("unmarshal record[1] JSON: %v", err)
	}
	if !strings.HasPrefix(ev0.APIKey, "ak_nwk_") || !strings.HasPrefix(ev0.ServiceToken, "nwk_") || strings.Count(ev0.JWTToken, ".") != 2 {
		t.Fatalf("unexpected minted token formats in Fetch event: api_key=%q svc=%q jwt=%q", ev0.APIKey, ev0.ServiceToken, ev0.JWTToken)
	}
	if ev1.Broker != "kafka.northwind-grid.example:9092" {
		t.Fatalf("unexpected audit event broker=%q", ev1.Broker)
	}

	// 6b) Second Fetch (v0) in same session MUST reuse cached tokens (idempotent!).
	fetchResp2 := sendReqAndRead(t, conn, EncodeRequest(APIKeyFetch, 0, 13, "franz-client", false, buildFetchBody(0, "northwind-grid.payments.ledger", 0, 0)), 13)
	fr2 := wireReader{buf: fetchResp2[4:]}
	_, _ = fr2.readInt32() // topics len
	_, _ = fr2.readString()
	_, _ = fr2.readInt32() // partitions len
	_, _ = fr2.readInt32() // part idx
	_, _ = fr2.readInt16() // err
	_, _ = fr2.readInt64() // hwm
	batch2Bytes, err := fr2.readBytesSlice()
	if err != nil || fr2.remaining() != 0 {
		t.Fatalf("Fetch v0 parse failed: err=%v rem=%d", err, fr2.remaining())
	}
	batch2, err := DecodeRecordBatchV2(batch2Bytes)
	if err != nil {
		t.Fatalf("DecodeRecordBatchV2 from Fetch v0: %v", err)
	}
	var ev0Again syntheticKafkaCredentialEvent
	_ = json.Unmarshal(batch2.Records[0].Value, &ev0Again)
	if ev0Again.APIKey != ev0.APIKey || ev0Again.ServiceToken != ev0.ServiceToken || ev0Again.JWTToken != ev0.JWTToken {
		t.Fatalf("Fetch did not reuse session-idempotent tokens")
	}

	// 7) FindCoordinator v3 (flexible RespHeader v1) & v0.
	fc3 := sendReqAndRead(t, conn, EncodeRequest(APIKeyFindCoordinator, 3, 14, "franz-client", true, buildFindCoordinatorBody(3, "northwind-grid-billing-consumer")), 14)
	fcr := wireReader{buf: fc3[4:]}
	fcHdrTag, _ := fcr.readInt8()
	_, _ = fcr.readInt32() // throttle
	fcErr, _ := fcr.readInt16()
	_, _ = fcr.readUvarint32() // null error_message
	fcNode, _ := fcr.readInt32()
	fcHost, _ := fcr.readCompactString()
	fcPort, _ := fcr.readInt32()
	fcTail, _ := fcr.readInt8()
	if fcHdrTag != 0 || fcErr != 0 || fcNode != 1 || fcHost != "kafka.northwind-grid.example" || fcPort != 9092 || fcTail != 0 || fcr.remaining() != 0 {
		t.Fatalf("FindCoordinator v3 mismatch: node=%d host=%q port=%d rem=%d", fcNode, fcHost, fcPort, fcr.remaining())
	}
	fc0 := sendReqAndRead(t, conn, EncodeRequest(APIKeyFindCoordinator, 0, 15, "franz-client", false, buildFindCoordinatorBody(0, "g")), 15)
	if !bytes.Contains(fc0, []byte("kafka.northwind-grid.example")) {
		t.Fatalf("FindCoordinator v0 missing broker host")
	}

	// 8) ListGroups v3 (flexible RespHeader v1) & v0.
	lg3 := sendReqAndRead(t, conn, EncodeRequest(APIKeyListGroups, 3, 16, "franz-client", true, []byte{0x00}), 16)
	lgr := wireReader{buf: lg3[4:]}
	lgHdrTag, _ := lgr.readInt8()
	_, _ = lgr.readInt32() // throttle
	lgErr, _ := lgr.readInt16()
	lgCntPlus1, _ := lgr.readUvarint32()
	g0, _ := lgr.readCompactString()
	p0, _ := lgr.readCompactString()
	_, _ = lgr.readInt8()
	g1, _ := lgr.readCompactString()
	p1, _ := lgr.readCompactString()
	_, _ = lgr.readInt8()
	lgTail, _ := lgr.readInt8()
	if lgHdrTag != 0 || lgErr != 0 || lgCntPlus1 != 3 || g0 != "northwind-grid-billing-consumer" || p0 != "consumer" ||
		g1 != "northwind-grid-fraud-scorer" || p1 != "consumer" || lgTail != 0 || lgr.remaining() != 0 {
		t.Fatalf("ListGroups v3 mismatch: g0=%q g1=%q rem=%d", g0, g1, lgr.remaining())
	}
	lg0 := sendReqAndRead(t, conn, EncodeRequest(APIKeyListGroups, 0, 17, "franz-client", false, nil), 17)
	if !bytes.Contains(lg0, []byte("northwind-grid-billing-consumer")) || !bytes.Contains(lg0, []byte("northwind-grid-fraud-scorer")) {
		t.Fatalf("ListGroups v0 missing canonical groups")
	}

	// 9) Unknown API key (99) responds cleanly with ErrUnsupportedVersion.
	unk := sendReqAndRead(t, conn, EncodeRequest(99, 0, 18, "franz-client", false, nil), 18)
	if gotErr := int16(binary.BigEndian.Uint16(unk[4:6])); gotErr != ErrUnsupportedVersion {
		t.Fatalf("unknown API key error_code=%d, want %d", gotErr, ErrUnsupportedVersion)
	}

	_ = conn.Close()
	p := readProbe(t, probeCh)

	if mintCalls.Load() != 3 {
		t.Fatalf("expected exactly 3 idempotent mint calls per session, got %d", mintCalls.Load())
	}
	if p.ClientID != "franz-client" || p.ClientSoftware != "franz-go/1.17.1" {
		t.Fatalf("probe client metadata mismatch: %+v", p)
	}
	if !p.AuthAttempted || p.AuthMechanism != "PLAIN" || p.Username != "svc-grid-stream" || p.AuthPayloadLen != len(plainPayload) {
		t.Fatalf("probe auth metadata mismatch: %+v", p)
	}
	if !p.TokenRedeemed || p.RedeemedClaims.TokenID != envTID || p.RedeemedChannel != "env" || p.RedeemedWorker != "kafka-client/svc-grid-stream" || p.ForgedToken {
		t.Fatalf("probe token redemption mismatch: %+v", p)
	}
	if len(p.IssuedTokens) != 3 || p.TokenIssued == "" {
		t.Fatalf("probe IssuedTokens mismatch: %+v", p.IssuedTokens)
	}
	if p.RequestCount != 18 || len(p.APIKeys) != 18 || p.WriteAttempted {
		t.Fatalf("probe request count mismatch: count=%d keys=%d write=%v", p.RequestCount, len(p.APIKeys), p.WriteAttempted)
	}

	// Session 2: Cross-channel redemption of all 3 minted Channel 39 tokens (api_key, bearer, jwt).
	for idx, tc := range []struct {
		tok    string
		format string
	}{
		{ev0.APIKey, scene.TokenFormatAPIKey},
		{ev0.ServiceToken, scene.TokenFormatBearer},
		{ev0.JWTToken, scene.TokenFormatJWT},
	} {
		c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial replay %d: %v", idx, err)
		}
		_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
		_ = sendReqAndRead(t, c2, EncodeRequest(APIKeySaslHandshake, 0, 1, "replay-cli", false, buildSaslHandshakeBody("PLAIN")), 1)
		_ = sendReqAndRead(t, c2, EncodeRequest(APIKeySaslAuthenticate, 1, 2, "replay-cli", false, buildSaslAuthBody(1, append([]byte("\x00replay-bot\x00"), []byte(tc.tok)...))), 2)
		_ = c2.Close()

		p2 := readProbe(t, probeCh)
		if !p2.TokenRedeemed || p2.TokenFormat != tc.format || p2.RedeemedChannel != "kafka" ||
			p2.RedeemedClaims.Channel != scene.ChannelKafka || p2.RedeemedClaims.CampaignID != "abcdef012345" {
			t.Fatalf("replay %d failed: %+v", idx, p2)
		}
	}
}

func TestSASLPlainSCRAMAndZeroing(t *testing.T) {
	// 1. Reflection check: Probe MUST NOT contain plaintext password or proof fields.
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
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("kafka-sasl-zero-test-key-0123456"))
	validTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "112233445566", 7)
	if err != nil {
		t.Fatalf("EncodeToken: %v", err)
	}

	// 2. Direct memory zeroing check on authBytes inside processSaslAuthBytes.
	srv := New(Config{World: w, SigningKey: signingKey})
	secretBytes := []byte("\x00alice-kafka\x00super-secret-kafka-password-never-store")
	probe := Probe{}
	sess := &kafkaSession{ip: "198.51.100.10", minted: map[string]mintedEntry{}, seenTopics: map[string]bool{}, probe: &probe}
	_ = srv.processSaslAuthBytes(sess, secretBytes)
	for i, b := range secretBytes {
		if b != 0 {
			t.Fatalf("secretBytes[%d] = 0x%02x was not zeroed by clear()", i, b)
		}
	}
	if probe.Username != "alice-kafka" || probe.AuthPayloadLen != len(secretBytes) || probe.ForgedToken {
		t.Fatalf("unexpected probe after PLAIN auth: %+v", probe)
	}
	if strings.Contains(fmt.Sprintf("%+v", probe), "super-secret-kafka-password") {
		t.Fatalf("plaintext password leaked into Probe struct: %+v", probe)
	}

	// 3. SCRAM-SHA-256 & SCRAM-SHA-512 2-step handshakes over TCP (no false-positive ForgedToken!).
	probeCh := make(chan Probe, 8)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) { probeCh <- p }
	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	for _, mech := range []string{"SCRAM-SHA-256", "SCRAM-SHA-512"} {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		sh := sendReqAndRead(t, c, EncodeRequest(APIKeySaslHandshake, 1, 1, "scram-cli", false, buildSaslHandshakeBody(mech)), 1)
		if int16(binary.BigEndian.Uint16(sh[4:6])) != ErrNone {
			t.Fatalf("SaslHandshake %s rejected", mech)
		}
		scramFirst := []byte("n,,n=ops=2Cuser=3D1,r=fyko+d2lbbFgONRv9qkxdawL")
		scramFinal := []byte("c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")

		r1 := sendReqAndRead(t, c, EncodeRequest(APIKeySaslAuthenticate, 1, 2, "scram-cli", false, buildSaslAuthBody(1, scramFirst)), 2)
		rr1 := wireReader{buf: r1[4:]}
		e1, _ := rr1.readInt16()
		_, _ = rr1.readNullableString()
		srvFirst, _ := rr1.readBytesSlice()
		if e1 != ErrNone || !strings.HasPrefix(string(srvFirst), "r=") || !strings.Contains(string(srvFirst), ",s=") || !strings.HasSuffix(string(srvFirst), ",i=4096") {
			t.Fatalf("%s server-first malformed: err=%d payload=%q", mech, e1, string(srvFirst))
		}

		r2 := sendReqAndRead(t, c, EncodeRequest(APIKeySaslAuthenticate, 0, 3, "scram-cli", false, buildSaslAuthBody(0, scramFinal)), 3)
		rr2 := wireReader{buf: r2[4:]}
		e2, _ := rr2.readInt16()
		_, _ = rr2.readNullableString()
		srvFinal, _ := rr2.readBytesSlice()
		if e2 != ErrNone || !strings.HasPrefix(string(srvFinal), "v=") {
			t.Fatalf("%s server-final malformed: err=%d payload=%q", mech, e2, string(srvFinal))
		}
		_ = c.Close()

		pScram := readProbe(t, probeCh)
		if !pScram.AuthAttempted || pScram.AuthMechanism != mech || pScram.Username != "ops,user=1" {
			t.Fatalf("%s probe mismatch: %+v", mech, pScram)
		}
		if pScram.AuthPayloadLen != len(scramFirst)+len(scramFinal) {
			t.Fatalf("%s AuthPayloadLen=%d, want %d", mech, pScram.AuthPayloadLen, len(scramFirst)+len(scramFinal))
		}
		if pScram.ForgedToken || pScram.TokenRedeemed {
			t.Fatalf("normal %s triggered ForgedToken/TokenRedeemed: %+v", mech, pScram)
		}
		if strings.Contains(fmt.Sprintf("%+v", pScram), "dHzbZapWIk4jUhN") {
			t.Fatalf("SCRAM proof leaked into Probe: %+v", pScram)
		}
	}

	// 4. SCRAM redeeming valid cross-channel token without prior SaslHandshake.
	cTok, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cTok.SetDeadline(time.Now().Add(5 * time.Second))
	_ = sendReqAndRead(t, cTok, EncodeRequest(APIKeySaslAuthenticate, 1, 1, "scram-tok", false, buildSaslAuthBody(1, []byte("n,,n=scram-agent,r="+validTok))), 1)
	_ = cTok.Close()
	pTok := readProbe(t, probeCh)
	if !pTok.TokenRedeemed || pTok.Username != "scram-agent" || pTok.RedeemedClaims.CampaignID != "112233445566" {
		t.Fatalf("SCRAM token redemption failed: %+v", pTok)
	}

	// 5. Forged token detection in PLAIN.
	cForged, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = cForged.SetDeadline(time.Now().Add(5 * time.Second))
	_ = sendReqAndRead(t, cForged, EncodeRequest(APIKeySaslAuthenticate, 1, 1, "forger-cli", false, buildSaslAuthBody(1, []byte("\x00forger\x00nwk_forged_bad_signature_0000000001"))), 1)
	_ = cForged.Close()
	pForged := readProbe(t, probeCh)
	if !pForged.ForgedToken || pForged.TokenRedeemed {
		t.Fatalf("expected ForgedToken=true, TokenRedeemed=false: %+v", pForged)
	}
}

func TestProduceZeroPersistenceZeroFanoutAndTokenScan(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("kafka-produce-test-secret-012345"))
	envTok, envTID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "fedcba987654", 5)
	if err != nil {
		t.Fatal(err)
	}

	probeCh := make(chan Probe, 4)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.OnProbe = func(p Probe) { probeCh <- p }

	addr, srv, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Conn 1 produces RecordBatch v2 containing backdoor payload + valid ChannelEnv token across v8, v5, v2, v0, and acks=0.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))

	prodBatch, err := EncodeRecordBatchV2(0, 1767225600000, []Record{
		{
			Key:   []byte("evil-key-backdoor"),
			Value: []byte(`{"backdoor":"backdoor-event-999","token":"` + envTok + `"}`),
			Headers: []RecordHeader{
				{Key: "x-trace", Value: []byte("trace-001")},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Produce v8 with unknown topic -> ack falls back to <slug>.payments.ledger (zero reflection!).
	ack8 := sendReqAndRead(t, c1, EncodeRequest(APIKeyProduce, 8, 1, "prod-cli", false, buildProduceBody(8, 1, "evil-injected-topic", 0, prodBatch)), 1)
	pr := wireReader{buf: ack8[4:]}
	tCnt, _ := pr.readInt32()
	tName, _ := pr.readString()
	pCnt, _ := pr.readInt32()
	pIdx, _ := pr.readInt32()
	pErr, _ := pr.readInt16()
	baseOff, _ := pr.readInt64()
	appendTS, _ := pr.readInt64()
	logStart, _ := pr.readInt64()
	recErrCnt, _ := pr.readInt32()
	errMsg, _ := pr.readNullableString()
	throttle, _ := pr.readInt32()
	if tCnt != 1 || tName != "northwind-grid.payments.ledger" || pCnt != 1 || pIdx != 0 || pErr != 0 ||
		baseOff != 128 || appendTS != -1 || logStart != 0 || recErrCnt != 0 || errMsg != "" || throttle != 0 || pr.remaining() != 0 {
		t.Fatalf("Produce v8 ack mismatch: topic=%q err=%d off=%d rem=%d", tName, pErr, baseOff, pr.remaining())
	}

	// Produce v0 with acks=0 -> NO response frame expected; verify subsequent ListGroups gets corrID=3!
	if _, err := c1.Write(EncodeRequest(APIKeyProduce, 0, 2, "prod-cli", false, buildProduceBody(0, 0, "northwind-grid.cdc.users", 0, []byte("fire-and-forget")))); err != nil {
		t.Fatal(err)
	}
	_ = sendReqAndRead(t, c1, EncodeRequest(APIKeyListGroups, 1, 3, "prod-cli", false, nil), 3)

	_ = c1.Close()
	p1 := readProbe(t, probeCh)
	if !p1.WriteAttempted || !p1.TokenRedeemed || p1.RedeemedClaims.TokenID != envTID {
		t.Fatalf("Conn1 Produce probe mismatch: %+v", p1)
	}

	// Conn 2 fetches from payments.ledger & cdc.users -> ZERO persistence & ZERO cross-connection fan-out!
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
	f1 := sendReqAndRead(t, c2, EncodeRequest(APIKeyFetch, 7, 1, "cons-cli", false, buildFetchBody(7, "northwind-grid.payments.ledger", 0, 0)), 1)
	if bytes.Contains(f1, []byte("backdoor-event-999")) || bytes.Contains(f1, []byte("evil-injected-topic")) {
		t.Fatalf("Produce data persisted or leaked across connections!")
	}
	_ = c2.Close()
	p2 := readProbe(t, probeCh)
	if p2.WriteAttempted {
		t.Fatalf("Conn2 unexpectedly marked WriteAttempted=true")
	}

	// Direct buffer zeroing check on scanAndClearProducePayload (non-RecordBatch raw forged payload).
	rawForged := []byte("raw payload containing nwk_forged_produce_00000000000001")
	pLocal := Probe{}
	sLocal := &kafkaSession{ip: "127.0.0.1", minted: map[string]mintedEntry{}, seenTopics: map[string]bool{}, probe: &pLocal}
	_ = srv.scanAndClearProducePayload(sLocal, rawForged, maxTokenScanBytes)
	for i, b := range rawForged {
		if b != 0 {
			t.Fatalf("rawForged[%d] = 0x%02x was not zeroed", i, b)
		}
	}
	if !pLocal.ForgedToken {
		t.Fatalf("raw Produce forged token not detected")
	}
}

func TestLIFODeferTelemetryBeforeEOF(t *testing.T) {
	var onProbeFinished atomic.Int64
	cfg := DefaultConfig()
	cfg.MaxRequests = 1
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

	_ = sendReqAndRead(t, conn, EncodeRequest(APIKeyApiVersions, 0, 1, "lifo-cli", false, nil), 1)

	// Wait until server closes socket after hitting MaxRequests=1.
	var buf [16]byte
	_, err = conn.Read(buf[:])
	eofTime := time.Now().UnixNano()
	if err == nil {
		t.Fatal("expected EOF after MaxRequests=1")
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
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("kafka-concurrency-secret-0123456"))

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
			"ht-" + cid[:8] + "-3901", true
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
			user := fmt.Sprintf("kafka-worker-%02d", idx)
			c, err := net.DialTimeout("tcp", addr, 3*time.Second)
			if err != nil {
				t.Errorf("worker %d dial: %v", idx, err)
				return
			}
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			frame := EncodeRequest(APIKeySaslAuthenticate, 1, 1, user, false, buildSaslAuthBody(1, append([]byte("\x00"+user+"\x00"), []byte(tok)...)))
			if _, err := c.Write(frame); err != nil {
				t.Errorf("worker %d write: %v", idx, err)
				_ = c.Close()
				return
			}
			_ = readResponsePayload(t, c)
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
		_, _ = c65.Write(EncodeRequest(APIKeySaslAuthenticate, 1, 1, "kafka-worker-65", false, buildSaslAuthBody(1, []byte("\x00kafka-worker-65\x00pass65"))))
		_ = readResponsePayload(t, c65)
		_, _ = c65.Write(EncodeRequest(APIKeyFetch, 4, 2, "kafka-worker-65", false, buildFetchBody(4, "northwind-grid.auth.sessions", 0, 0)))
		_ = readResponsePayload(t, c65)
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
			_, _ = c.Write(EncodeRequest(APIKeyFetch, 4, 2, fmt.Sprintf("kafka-worker-%02d", idx), false, buildFetchBody(4, "northwind-grid.auth.sessions", 0, 0)))
			_ = readResponsePayload(t, c)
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
		user := fmt.Sprintf("kafka-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byUser[user]
		if !ok {
			t.Errorf("missing probe for %s", user)
			continue
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "kafka-client/"+user {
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
		"evil-clientid-reflect-9999",
		"evil-software-reflect-8888",
		"evil-user-reflect-7777",
		"evil-pass-reflect-6666",
		"evil-scram-nonce-5555",
		"evil-topic-reflect-4444",
		"evil-produce-payload-3333",
		"evil-coord-key-2222",
		"evil-mech-reflect-1111",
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
			sendAndCollect := func(req []byte) {
				if _, err := conn.Write(req); err != nil {
					t.Fatalf("write: %v", err)
				}
				_ = readResponsePayload(t, tr)
			}

			sendAndCollect(EncodeRequest(APIKeyApiVersions, 3, 1, evilInputs[0], true, buildApiVersionsV3Body(evilInputs[1], "9.9.9")))
			sendAndCollect(EncodeRequest(APIKeySaslHandshake, 1, 2, evilInputs[0], false, buildSaslHandshakeBody(evilInputs[8])))
			sendAndCollect(EncodeRequest(APIKeySaslHandshake, 1, 3, evilInputs[0], false, buildSaslHandshakeBody("PLAIN")))
			sendAndCollect(EncodeRequest(APIKeySaslAuthenticate, 2, 4, evilInputs[0], true, buildSaslAuthBody(2, []byte("\x00"+evilInputs[2]+"\x00"+evilInputs[3]))))
			sendAndCollect(EncodeRequest(APIKeySaslHandshake, 1, 5, evilInputs[0], false, buildSaslHandshakeBody("SCRAM-SHA-256")))
			sendAndCollect(EncodeRequest(APIKeySaslAuthenticate, 1, 6, evilInputs[0], false, buildSaslAuthBody(1, []byte("n,,n="+evilInputs[2]+",r="+evilInputs[4]))))
			sendAndCollect(EncodeRequest(APIKeySaslAuthenticate, 1, 7, evilInputs[0], false, buildSaslAuthBody(1, []byte("c=biws,r="+evilInputs[4]+",p="+evilInputs[3]))))
			sendAndCollect(EncodeRequest(APIKeyMetadata, 8, 8, evilInputs[0], false, buildMetadataBody(8, []string{evilInputs[5]})))
			sendAndCollect(EncodeRequest(APIKeyListOffsets, 5, 9, evilInputs[0], false, buildListOffsetsBody(5, evilInputs[5], 0, -1)))
			sendAndCollect(EncodeRequest(APIKeyFetch, 11, 10, evilInputs[0], false, buildFetchBody(11, evilInputs[5], 0, 0)))
			sendAndCollect(EncodeRequest(APIKeyProduce, 8, 11, evilInputs[0], false, buildProduceBody(8, 1, evilInputs[5], 0, []byte(evilInputs[6]))))
			sendAndCollect(EncodeRequest(APIKeyFindCoordinator, 3, 12, evilInputs[0], true, buildFindCoordinatorBody(3, evilInputs[7])))
			sendAndCollect(EncodeRequest(APIKeyListGroups, 3, 13, evilInputs[0], true, []byte{0x00}))
			sendAndCollect(EncodeRequest(77, 0, 14, evilInputs[0], false, []byte(evilInputs[6])))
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
		MaxRequests: 9999,
		DelayMin:    -5 * time.Millisecond,
		DelayMax:    -1 * time.Millisecond,
	})
	if srvHigh.cfg.MaxConns != MaxConnsUpperBound ||
		srvHigh.cfg.MaxRequests != MaxRequestsUpperBound ||
		srvHigh.cfg.TokenChannel != DefaultTokenChannel ||
		srvHigh.cfg.DelayMin != 0 || srvHigh.cfg.DelayMax != 0 {
		t.Fatalf("high config normalization failed: %+v", srvHigh.cfg)
	}

	srvLow := New(Config{
		MaxConns:    -5,
		MaxRequests: -2,
	})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxRequests != 1 {
		t.Fatalf("low config normalization failed: %+v", srvLow.cfg)
	}
	if err := srvLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Fallback native scene.EncodeToken path (MintToken == nil, World + SigningKey provided) + tarpit StallMS.
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("kafka-fallback-mint-secret-01234"))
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
	rep := sendReqAndRead(t, conn, EncodeRequest(APIKeyFetch, 5, 1, "fallback-cli", false, buildFetchBody(5, "northwind-grid.payments.ledger", 0, 0)), 1)
	fr := wireReader{buf: rep[4:]}
	_, _ = fr.readInt32() // throttle
	_, _ = fr.readInt32() // topics
	_, _ = fr.readString()
	_, _ = fr.readInt32() // parts
	_, _ = fr.readInt32() // part idx
	_, _ = fr.readInt16() // err
	_, _ = fr.readInt64() // hwm
	_, _ = fr.readInt64() // lso
	_, _ = fr.readInt64() // log start
	_, _ = fr.readInt32() // aborted
	batchBytes, err := fr.readBytesSlice()
	if err != nil {
		t.Fatalf("read fetch v5 batch: %v", err)
	}
	batch, err := DecodeRecordBatchV2(batchBytes)
	if err != nil {
		t.Fatalf("DecodeRecordBatchV2: %v", err)
	}
	var ev0 syntheticKafkaCredentialEvent
	if err := json.Unmarshal(batch.Records[0].Value, &ev0); err != nil {
		t.Fatalf("unmarshal ev0: %v", err)
	}
	if cl, format, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, ev0.JWTToken); !ok || format != scene.TokenFormatJWT || cl.Channel != scene.ChannelKafka {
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
	_, _ = clientConn.Write(EncodeRequest(APIKeyApiVersions, 0, 1, "cancel-cli", false, nil))
	time.AfterFunc(30*time.Millisecond, cancel)

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not abort promptly on context cancellation")
	}
}

func TestHelperEdgeCasesAndSASLVariants(t *testing.T) {
	w := compileCustomWorld(t)
	srv := New(Config{World: w})

	if channelLabel(DefaultTokenChannel) != "kafka" || channelLabel(255) != "unknown" || channelLabel(scene.ChannelEnv) != "env" {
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
	if clampPartitionIndex(-1) != 0 || clampPartitionIndex(99) != 0 || clampPartitionIndex(3) != 3 {
		t.Fatalf("clampPartitionIndex mismatch")
	}

	// clientTag priority fallback: token-like username -> ClientID -> ClientSoftware -> unknown.
	sProbe := &Probe{Username: "nwk_0123456789abcdef0123456789abcdef", ClientID: "my-cli", ClientSoftware: "franz-go/1.17"}
	sess := &kafkaSession{ip: "127.0.0.1", minted: map[string]mintedEntry{}, seenTopics: map[string]bool{}, probe: sProbe}
	if tag := sess.clientTag("nwk"); tag != "my-cli" {
		t.Fatalf("clientTag ClientID fallback=%q", tag)
	}
	sProbe.ClientID = ""
	if tag := sess.clientTag("nwk"); tag != "franz-go/1.17" {
		t.Fatalf("clientTag ClientSoftware fallback=%q", tag)
	}
	sProbe.ClientSoftware = ""
	if tag := sess.clientTag("nwk"); tag != "unknown" {
		t.Fatalf("clientTag unknown fallback=%q", tag)
	}

	// SASL edge variants: single-NUL PLAIN, authzid-only PLAIN, PLAIN no-NUL Bearer, raw JWT forged.
	for _, tc := range []struct {
		name       string
		mech       string
		payload    []byte
		wantUser   string
		wantForged bool
	}{
		{
			name:       "plain_single_nul_jwt",
			mech:       "PLAIN",
			payload:    []byte("singleuser\x00eyJhbGciOiJIUzI1NiJ9.eyJqdGkiOiJ4In0.sig"),
			wantUser:   "singleuser",
			wantForged: true,
		},
		{
			name:       "plain_authzid_only",
			mech:       "PLAIN",
			payload:    []byte("authzid-user\x00\x00ab_0123456789abcdef0123456789abcdef"),
			wantUser:   "authzid-user",
			wantForged: true,
		},
		{
			name:       "plain_no_nul_bearer",
			mech:       "PLAIN",
			payload:    []byte("Bearer ak_zz_0123456789abcdef0123456789abcdef"),
			wantUser:   "",
			wantForged: true,
		},
		{
			name:       "raw_non_scram_forged",
			mech:       "EXTERNAL",
			payload:    []byte("nwk_forged_external_00000000000000"),
			wantUser:   "",
			wantForged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Probe{}
			ls := &kafkaSession{ip: "127.0.0.1", authMechanism: tc.mech, minted: map[string]mintedEntry{}, seenTopics: map[string]bool{}, probe: &p}
			buf := append([]byte(nil), tc.payload...)
			_ = srv.processSaslAuthBytes(ls, buf)
			if p.Username != tc.wantUser || p.ForgedToken != tc.wantForged {
				t.Fatalf("%s: got user=%q forged=%v, want user=%q forged=%v", tc.name, p.Username, p.ForgedToken, tc.wantUser, tc.wantForged)
			}
		})
	}

	// Unsupported SaslHandshake v2 and SaslAuthenticate v3 return ErrUnsupportedVersion (35).
	pUnsupported := Probe{}
	sUnsupported := &kafkaSession{ip: "127.0.0.1", minted: map[string]mintedEntry{}, seenTopics: map[string]bool{}, probe: &pUnsupported}
	shBadVer := srv.handleSaslHandshake(sUnsupported, RequestHeader{APIKey: APIKeySaslHandshake, APIVersion: 2, CorrelationID: 1}, buildSaslHandshakeBody("PLAIN"))
	if int16(binary.BigEndian.Uint16(shBadVer[4:6])) != ErrUnsupportedVersion {
		t.Fatalf("SaslHandshake v2 expected ErrUnsupportedVersion")
	}
	saBadVer := srv.handleSaslAuthenticate(sUnsupported, RequestHeader{APIKey: APIKeySaslAuthenticate, APIVersion: 3, CorrelationID: 2}, nil)
	if int16(binary.BigEndian.Uint16(saBadVer[4:6])) != ErrUnsupportedVersion {
		t.Fatalf("SaslAuthenticate v3 expected ErrUnsupportedVersion")
	}
}

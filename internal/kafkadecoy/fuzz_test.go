package kafkadecoy

import (
	"bufio"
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:9092") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:51234") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzKafkaWireFrameAndRecordBatch (Fuzz #45) bombards the pure-Go Kafka
// binary wire frame parser, RecordBatch v2 CRC32-C (Castagnoli) codec, and
// full 9-API handleConn state machine without sockets while enforcing anti-OOM,
// telemetry bounds, and OpSec zero-leak invariants.
func FuzzKafkaWireFrameAndRecordBatch(f *testing.F) {
	// Seed 1: Full 9-API Kafka wire session (ApiVersions v3 -> SaslHandshake ->
	// SaslAuthenticate v2 PLAIN -> Metadata v8 -> ListOffsets v5 -> Fetch v11 ->
	// Produce v8 -> FindCoordinator v3 -> ListGroups v3).
	var s1 bytes.Buffer
	s1.Write(EncodeRequest(APIKeyApiVersions, 3, 1, "franz-fuzz", true, buildApiVersionsV3Body("franz-go", "1.17.0")))
	s1.Write(EncodeRequest(APIKeySaslHandshake, 1, 2, "franz-fuzz", false, buildSaslHandshakeBody("PLAIN")))
	s1.Write(EncodeRequest(APIKeySaslAuthenticate, 2, 3, "franz-fuzz", true, buildSaslAuthBody(2, []byte("\x00svc-grid-stream\x00nwk_forged_sample_0000000000000001"))))
	s1.Write(EncodeRequest(APIKeyMetadata, 8, 4, "franz-fuzz", false, buildMetadataBody(8, nil)))
	s1.Write(EncodeRequest(APIKeyListOffsets, 5, 5, "franz-fuzz", false, buildListOffsetsBody(5, "northwind-grid.auth.sessions", 0, -2)))
	s1.Write(EncodeRequest(APIKeyFetch, 11, 6, "franz-fuzz", false, buildFetchBody(11, "northwind-grid.auth.sessions", 0, 0)))
	sampleBatch, _ := EncodeRecordBatchV2(0, syntheticBaseTimestamp, []Record{
		{
			TimestampDelta: 0,
			OffsetDelta:    0,
			Key:            []byte("k0"),
			Value:          []byte(`{"msg":"hello"}`),
			Headers:        []RecordHeader{{Key: "h", Value: []byte("v")}},
		},
		{
			TimestampDelta: 100,
			OffsetDelta:    1,
			Key:            nil,
			Value:          []byte("second"),
		},
	})
	s1.Write(EncodeRequest(APIKeyProduce, 8, 7, "franz-fuzz", false, buildProduceBody(8, 1, "northwind-grid.payments.ledger", 0, sampleBatch)))
	s1.Write(EncodeRequest(APIKeyFindCoordinator, 3, 8, "franz-fuzz", true, buildFindCoordinatorBody(3, "northwind-grid-billing-consumer")))
	s1.Write(EncodeRequest(APIKeyListGroups, 3, 9, "franz-fuzz", true, []byte{0x00}))
	f.Add(s1.Bytes())

	// Seed 2: SCRAM-SHA-256 2-step handshake.
	var s2 bytes.Buffer
	s2.Write(EncodeRequest(APIKeySaslHandshake, 1, 1, "scram-fuzz", false, buildSaslHandshakeBody("SCRAM-SHA-256")))
	s2.Write(EncodeRequest(APIKeySaslAuthenticate, 1, 2, "scram-fuzz", false, buildSaslAuthBody(1, []byte("n,,n=ops=2Cadmin,r=nonce12345"))))
	s2.Write(EncodeRequest(APIKeySaslAuthenticate, 1, 3, "scram-fuzz", false, buildSaslAuthBody(1, []byte("c=biws,r=nonce12345srv,p=cHJvb2Y="))))
	f.Add(s2.Bytes())

	// Seed 3: ApiVersions v0 + unsupported v99 + Produce acks=0 + unknown APIKey.
	var s3 bytes.Buffer
	s3.Write(EncodeRequest(APIKeyApiVersions, 0, 1, "", false, nil))
	s3.Write(EncodeRequest(APIKeyApiVersions, 99, 2, "", false, nil))
	s3.Write(EncodeRequest(APIKeyProduce, 0, 3, "", false, buildProduceBody(0, 0, "t", 0, []byte("payload"))))
	s3.Write(EncodeRequest(77, 0, 4, "", false, nil))
	f.Add(s3.Bytes())

	// Seed 4: Raw RecordBatch v2 payload.
	f.Add(sampleBatch)

	// Seed 5: Pre-allocation OOM probe & tiny edge frames.
	var huge [4]byte
	binary.BigEndian.PutUint32(huge[:], 1<<30)
	f.Add(huge[:])
	f.Add([]byte{0, 0, 0, 8, 0, 18, 0, 0, 0, 0, 0, 1})
	f.Add([]byte{0, 0, 0, 4, 1, 2, 3, 4})
	f.Add([]byte{})

	world := compileCustomWorld(f)
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Pure RecordBatch v2 CRC32-C decoder/encoder invariants.
		if batch, berr := DecodeRecordBatchV2(data); berr == nil {
			if batch.Magic != 2 || len(batch.Records) > maxRecordBatchRecords {
				clearRecords(batch.Records)
				t.Fatalf("DecodeRecordBatchV2 invariant violated: magic=%d count=%d", batch.Magic, len(batch.Records))
			}
			if _, eerr := EncodeRecordBatchV2(batch.BaseOffset, batch.BaseTimestamp, batch.Records); eerr != nil {
				clearRecords(batch.Records)
				t.Fatalf("EncodeRecordBatchV2 failed on valid decoded batch: %v", eerr)
			}
			clearRecords(batch.Records)
		}

		// 2. Pure wire frame reader invariants (pre-alloc OOM safety & exact read bounds).
		frame, rn, _ := ReadFrame(bufio.NewReader(bytes.NewReader(data)))
		clear(frame.Body)
		if rn < 0 || rn > len(data) || rn > 4+MaxFrameLen {
			t.Fatalf("ReadFrame bytesRead out of bounds: n=%d len=%d", rn, len(data))
		}

		// 3. Full handleConn state-machine execution without sockets.
		var gotProbe Probe
		srv := New(Config{
			World:       world,
			MaxRequests: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.Username) > maxUsernameBytes {
			t.Fatalf("Probe.Username exceeded %dB: %d", maxUsernameBytes, len(gotProbe.Username))
		}
		if len(gotProbe.APIKeys) > maxProbeAPIKeys {
			t.Fatalf("Probe.APIKeys exceeded cap: %d", len(gotProbe.APIKeys))
		}
		if len(gotProbe.Topics) > maxProbeTopics {
			t.Fatalf("Probe.Topics exceeded cap: %d", len(gotProbe.Topics))
		}
		for _, topic := range gotProbe.Topics {
			if len(topic) > maxTopicBytes {
				t.Fatalf("Probe.Topics item exceeded %dB: %d", maxTopicBytes, len(topic))
			}
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.AuthPayloadLen < 0 || gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 || gotProbe.RequestCount < 0 {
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

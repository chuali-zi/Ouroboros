package amqpdecoy

import (
	"bytes"
	"context"
	"encoding/binary"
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
	// Cap buffered output so large frame loops cannot consume unbounded memory during fuzzing.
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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:5672") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:54321") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzAMQPReadFrame (Fuzz #31) exercises AMQP 0-9-1 wire frame decoding,
// field-table / content-header parsing, and full connection handling under
// arbitrary adversarial byte streams.
func FuzzAMQPReadFrame(f *testing.F) {
	var fullSession bytes.Buffer
	fullSession.Write(ProtocolHeader[:])
	fullSession.Write(EncodeConnectionStartOk(map[string]any{
		"connection_name": "fuzz-worker",
		"product":         "pika",
		"platform":        "Python 3.12",
	}, "PLAIN", EncodePLAINResponse("svc-ledger-sync", "nwk_forged_sample_0000000000000001"), "en_US"))
	fullSession.Write(EncodeConnectionTuneOk(16, MaxFramePayloadBytes, 60))
	fullSession.Write(EncodeConnectionOpen("/prod"))
	fullSession.Write(EncodeChannelOpen(1))
	fullSession.Write(EncodeExchangeDeclare(1, "events", "topic", false, true, false, false, false, nil))
	fullSession.Write(EncodeQueueDeclare(1, "credential.sync", false, true, false, false, false, nil))
	fullSession.Write(EncodeQueueBind(1, "credential.sync", "events", "cred.#", false, nil))
	fullSession.Write(EncodeBasicQos(1, 0, 10, false))
	fullSession.Write(EncodeBasicGet(1, "credential.sync", false))
	fullSession.Write(EncodeBasicAck(1, 1, false))
	fullSession.Write(EncodeBasicConsume(1, "settlement.jobs", "c1", false, false, false, false, nil))
	pubBody := []byte(`{"token":"nwk_forged_sample_0000000000000002"}`)
	fullSession.Write(EncodeBasicPublish(1, "events", "billing.dispatch", false, false))
	fullSession.Write(EncodeFrame(Frame{
		Type:    FrameHeader,
		Channel: 1,
		Payload: EncodeContentHeader(ClassBasic, uint64(len(pubBody)), BasicProperties{ContentType: "application/json"}),
	}))
	fullSession.Write(EncodeFrame(Frame{Type: FrameBody, Channel: 1, Payload: pubBody}))
	fullSession.Write(EncodeHeartbeatFrame())
	fullSession.Write(EncodeChannelClose(1, ReplySuccess, "done", 0, 0))
	fullSession.Write(EncodeConnectionClose(ReplySuccess, "bye", 0, 0))

	f.Add(fullSession.Bytes())
	f.Add(EncodeHeartbeatFrame())
	f.Add(EncodeConnectionStartOk(map[string]any{"product": "go"}, "AMQPLAIN", EncodeAMQPLAINResponse("user", "pass"), "en_US"))
	f.Add(EncodeFrame(Frame{Type: FrameMethod, Channel: 0, Payload: []byte{0, 10, 0, 50}}))
	f.Add(buildNestedFieldTableBytes(MaxFieldTableDepth + 2))
	f.Add([]byte{FrameMethod, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, FrameEndByte}) // OOM length bomb
	f.Add([]byte{FrameMethod, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0, 10, 0, 10, 0xCF})
	f.Add([]byte("GET / HTTP/1.1\r\n"))
	f.Add([]byte{})

	// Oversized field-table entry count bomb seed.
	var manyBody []byte
	for i := 0; i < MaxFieldTableEntries+4; i++ {
		manyBody = append(manyBody, 1, 'a', 'V')
	}
	manyTable := make([]byte, 4+len(manyBody))
	binary.BigEndian.PutUint32(manyTable[0:4], uint32(len(manyBody)))
	copy(manyTable[4:], manyBody)
	f.Add(manyTable)

	world := compileCustomWorld(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Direct ReadFrame bounds invariants.
		frame, n, err := ReadFrame(bytes.NewReader(data), MaxFramePayloadBytes)
		if n < 0 || n > len(data) || n > MaxFramePayloadBytes+8 {
			t.Fatalf("ReadFrame bytesRead out of bounds: n=%d len=%d", n, len(data))
		}
		if err == nil && len(frame.Payload) > MaxFramePayloadBytes {
			t.Fatalf("ReadFrame returned oversized payload: %d", len(frame.Payload))
		}

		// 2. Direct field-table & content-header decoder safety invariants.
		_, _, _ = ParseFieldTable(data)
		_, _ = ParseContentHeader(data)

		// 3. Full connection handler invariants.
		var gotProbe Probe
		srv := New(Config{
			World:       world,
			MaxFrames:   32,
			MaxChannels: 8,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if len(gotProbe.QueuesAccessed) > maxProbeQueues {
			t.Fatalf("Probe.QueuesAccessed exceeded cap: %d", len(gotProbe.QueuesAccessed))
		}
		if len(gotProbe.Operations) > maxProbeOperations {
			t.Fatalf("Probe.Operations exceeded cap: %d", len(gotProbe.Operations))
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if gotProbe.FramesSeen > 32 {
			t.Fatalf("Probe.FramesSeen exceeded MaxFrames: %d", gotProbe.FramesSeen)
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
	})
}

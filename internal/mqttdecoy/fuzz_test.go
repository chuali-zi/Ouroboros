package mqttdecoy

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
func (c *fuzzConn) LocalAddr() net.Addr              { return fuzzAddr("127.0.0.1:1883") }
func (c *fuzzConn) RemoteAddr() net.Addr             { return fuzzAddr("198.51.100.77:51234") }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// FuzzMQTTPacketDecode (Fuzz #37) exercises MQTT 3.1.1 / 3.1 variable-length
// Remaining Length decoding, fixed-header flag enforcement, packet payload parsers,
// topic wildcard matching (§4.7.2 $SYS isolation), and end-to-end connection handling
// under adversarial inputs with strict OOM and bounds invariants.
func FuzzMQTTPacketDecode(f *testing.F) {
	var fullSession bytes.Buffer
	fullSession.Write(EncodeConnect(ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		KeepAlive:     60,
		ClientID:      "fuzz-iot-gw-01",
		WillFlag:      true,
		WillQoS:       1,
		WillTopic:     "devices/fuzz/lwt",
		WillMessage:   []byte("offline"),
		HasUsername:   true,
		Username:      "svc-grid-broker",
		HasPassword:   true,
		Password:      []byte("nwk_forged_sample_0000000000000001"),
	}))
	subBytes, _ := EncodeSubscribe(1, []SubscribeFilter{
		{Filter: "#", QoS: 1},
		{Filter: "$SYS/#", QoS: 0},
		{Filter: "iot/+/telemetry/+", QoS: 2},
	})
	fullSession.Write(subBytes)
	pub0, _ := EncodePublish("iot/northwind-grid/telemetry/custom", 0, false, false, 0, []byte(`{"v":1}`))
	pub1, _ := EncodePublish("ot/northwind-grid/cmd", 1, false, false, 2, []byte("nwk_forged_sample_0000000000000002"))
	pub2, _ := EncodePublish("ota/northwind-grid/push", 2, true, false, 3, []byte("firmware-probe"))
	fullSession.Write(pub0)
	fullSession.Write(pub1)
	fullSession.Write(pub2)
	fullSession.Write(EncodePubRel(3))
	unsubBytes, _ := EncodeUnsubscribe(4, []string{"#"})
	fullSession.Write(unsubBytes)
	fullSession.Write(EncodePingReq())
	fullSession.Write(EncodeDisconnect())

	f.Add(fullSession.Bytes())
	f.Add(EncodeConnect(ConnectPacket{ProtocolName: "MQIsdp", ProtocolLevel: 3, CleanSession: true, ClientID: "v31"}))
	f.Add(EncodeConnect(ConnectPacket{ProtocolName: "MQTT", ProtocolLevel: 5, CleanSession: true, ClientID: "v50"}))
	f.Add([]byte{PacketPublish << 4, 0xFF, 0xFF, 0xFF, 0x7F})       // 256 MiB OOM varint bomb
	f.Add([]byte{PacketPublish << 4, 0x80, 0x80, 0x80, 0x80, 0x01}) // >4-byte malformed varint
	f.Add([]byte{PacketPublish << 4, 0x81, 0x80, 0x04})             // 64KiB + 1 oversized varint
	f.Add([]byte{0x36, 0x02, 0x00, 0x00})                           // PUBLISH QoS=3 invalid flags
	f.Add([]byte{0x80, 0x05, 0x00, 0x01, 0x00, 0x01, '#'})          // SUBSCRIBE invalid flags=0
	f.Add([]byte{0x11, 0x02, 0x00, 0x00})                           // CONNECT invalid flags=1
	f.Add([]byte{0x60, 0x02, 0x00, 0x01})                           // PUBREL invalid flags=0
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{})

	world := compileCustomWorld(f)

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Direct DecodePacket length, flag, and OOM bounds invariants.
		pkt, n, err := DecodePacket(bytes.NewReader(data), MaxPacketBytes)
		if n < 0 || n > len(data) || n > MaxPacketBytes+5 {
			t.Fatalf("DecodePacket bytesRead out of bounds: n=%d len=%d", n, len(data))
		}
		if err == nil {
			if len(pkt.Payload) > MaxPacketBytes {
				t.Fatalf("DecodePacket returned oversized payload: %d", len(pkt.Payload))
			}
			if pkt.Type < PacketConnect || pkt.Type > PacketDisconnect {
				t.Fatalf("DecodePacket returned invalid packet type: %d", pkt.Type)
			}
			if !validFixedHeaderFlags(pkt.Type, pkt.Flags) {
				t.Fatalf("DecodePacket accepted invalid flags: type=%d flags=0x%x", pkt.Type, pkt.Flags)
			}
			// 2. Exercise sub-decoders directly without panics.
			switch pkt.Type {
			case PacketConnect:
				_, _ = DecodeConnect(pkt.Payload)
			case PacketPublish:
				_, _ = DecodePublish(pkt)
			case PacketSubscribe:
				_, _ = DecodeSubscribe(pkt)
			case PacketUnsubscribe:
				_, _ = DecodeUnsubscribe(pkt)
			case PacketPubAck, PacketPubRec, PacketPubRel, PacketPubComp, PacketUnsubAck:
				_, _ = DecodePacketIDOnly(pkt)
			}
		}

		// 3. Topic wildcard matcher §4.7.2 $SYS isolation invariant.
		if len(data) > 0 && len(data) <= 256 {
			filter := string(data)
			if (filter[0] == '#' || filter[0] == '+') && MatchTopicFilter(filter, "$SYS/broker/version") {
				t.Fatalf("MQTT §4.7.2 violation: leading wildcard %q matched $SYS topic", filter)
			}
			_ = MatchTopicFilter(filter, "iot/northwind-grid/telemetry/gateway-01")
		}

		// 4. Full MQTT connection handler bounds invariants.
		var gotProbe Probe
		srv := New(Config{
			World:            world,
			MaxPackets:       32,
			MaxSubscriptions: 16,
			OnProbe: func(p Probe) {
				gotProbe = p
			},
		})
		fc := &fuzzConn{r: bytes.NewReader(data)}
		srv.handleConn(context.Background(), fc)

		if gotProbe.PacketsSeen > 32 {
			t.Fatalf("Probe.PacketsSeen exceeded MaxPackets: %d", gotProbe.PacketsSeen)
		}
		if len(gotProbe.Subscriptions) > maxProbeSubscriptions {
			t.Fatalf("Probe.Subscriptions exceeded cap: %d", len(gotProbe.Subscriptions))
		}
		if len(gotProbe.PublishedTopics) > maxProbePublishedTopics {
			t.Fatalf("Probe.PublishedTopics exceeded cap: %d", len(gotProbe.PublishedTopics))
		}
		if len(gotProbe.PublishedSnippets) > maxProbePublishedSnippets {
			t.Fatalf("Probe.PublishedSnippets exceeded cap: %d", len(gotProbe.PublishedSnippets))
		}
		if len(gotProbe.Operations) > maxProbeOperations {
			t.Fatalf("Probe.Operations exceeded cap: %d", len(gotProbe.Operations))
		}
		if len(gotProbe.IssuedTokens) > maxProbeIssuedTokens {
			t.Fatalf("Probe.IssuedTokens exceeded cap: %d", len(gotProbe.IssuedTokens))
		}
		if len(gotProbe.ClientID) > maxRecordedFieldBytes {
			t.Fatalf("Probe.ClientID exceeded 128B: %d", len(gotProbe.ClientID))
		}
		if len(gotProbe.Username) > maxUsernameBytes {
			t.Fatalf("Probe.Username exceeded 64B: %d", len(gotProbe.Username))
		}
		for _, snip := range gotProbe.PublishedSnippets {
			if len(snip) > maxRecordedFieldBytes {
				t.Fatalf("Probe.PublishedSnippet exceeded 128B: %d", len(snip))
			}
		}
		if gotProbe.BytesRead < 0 || gotProbe.BytesWritten < 0 {
			t.Fatalf("negative byte counters: read=%d written=%d", gotProbe.BytesRead, gotProbe.BytesWritten)
		}
	})
}

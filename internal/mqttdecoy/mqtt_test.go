package mqttdecoy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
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
		{"username": "svc-grid-broker", "role": "ot-operator", "scope": "mqtt:telemetry mqtt:ot mqtt:ota"},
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

func dialMQTT(t *testing.T, addr string, cp ConnectPacket) (net.Conn, *bufio.Reader, Packet) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)
	if _, err := conn.Write(EncodeConnect(cp)); err != nil {
		_ = conn.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	ack, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNACK: %v", err)
	}
	return conn, br, ack
}

func TestPacketCodecAndOOMProtection(t *testing.T) {
	t.Run("remaining length boundaries and OOM protection", func(t *testing.T) {
		for _, size := range []int{0, 1, 127, 128, 16383, 16384, MaxPacketBytes - 10} {
			payload := bytes.Repeat([]byte{'A'}, size)
			raw, err := EncodePublish("iot/test/len", 0, false, false, 0, payload)
			if err != nil {
				t.Fatalf("EncodePublish(size=%d): %v", size, err)
			}
			// Guard against exceeding MaxPacketBytes once topic header is added.
			if len(raw)-5 > MaxPacketBytes {
				continue
			}
			pkt, n, err := DecodePacket(bytes.NewReader(raw), MaxPacketBytes)
			if err != nil {
				t.Fatalf("DecodePacket(size=%d): %v", size, err)
			}
			if n != len(raw) {
				t.Fatalf("size=%d bytesRead=%d want=%d", size, n, len(raw))
			}
			pub, err := DecodePublish(pkt)
			if err != nil {
				t.Fatalf("DecodePublish(size=%d): %v", size, err)
			}
			if len(pub.Payload) != size {
				t.Fatalf("size=%d decoded payload len=%d", size, len(pub.Payload))
			}
		}

		// 256 MiB Remaining Length attack with only 5 bytes on the wire MUST fail before allocation!
		oomAttack := []byte{PacketPublish << 4, 0xFF, 0xFF, 0xFF, 0x7F}
		_, n, err := DecodePacket(bytes.NewReader(oomAttack), MaxPacketBytes)
		if !errors.Is(err, ErrPacketTooLarge) {
			t.Fatalf("expected ErrPacketTooLarge for 256MiB varint, got err=%v", err)
		}
		if n != 5 {
			t.Fatalf("expected 5 bytes read for OOM header, got %d", n)
		}

		// Exact MaxPacketBytes + 1 (65537 = 0x81 0x80 0x04) must return ErrPacketTooLarge.
		overOne := []byte{PacketPublish << 4, 0x81, 0x80, 0x04}
		if _, _, err := DecodePacket(bytes.NewReader(overOne), MaxPacketBytes); !errors.Is(err, ErrPacketTooLarge) {
			t.Fatalf("expected ErrPacketTooLarge for 65537B, got %v", err)
		}

		// 4th byte with continuation bit set (>4 byte varint) MUST return ErrMalformedVarInt.
		fiveByteVarint := []byte{PacketPublish << 4, 0x80, 0x80, 0x80, 0x80, 0x01}
		if _, _, err := DecodePacket(bytes.NewReader(fiveByteVarint), MaxPacketBytes); !errors.Is(err, ErrMalformedVarInt) {
			t.Fatalf("expected ErrMalformedVarInt for >4 byte varint, got %v", err)
		}
	})

	t.Run("fixed header flags and packet types validation", func(t *testing.T) {
		badHeaders := []struct {
			name    string
			wire    []byte
			wantErr error
		}{
			{"type 0", []byte{0x00, 0x00}, ErrInvalidPacket},
			{"type 15", []byte{0xF0, 0x00}, ErrInvalidPacket},
			{"CONNECT flags=0x01", []byte{0x11, 0x00}, ErrInvalidFlags},
			{"CONNACK flags=0x02", []byte{0x22, 0x00}, ErrInvalidFlags},
			{"PUBLISH QoS=3", []byte{0x36, 0x00}, ErrInvalidFlags},
			{"PUBLISH QoS=3 retain", []byte{0x37, 0x00}, ErrInvalidFlags},
			{"PUBACK flags=0x01", []byte{0x41, 0x00}, ErrInvalidFlags},
			{"PUBREC flags=0x02", []byte{0x52, 0x00}, ErrInvalidFlags},
			{"PUBREL flags=0x00", []byte{0x60, 0x02, 0x00, 0x01}, ErrInvalidFlags},
			{"PUBCOMP flags=0x02", []byte{0x72, 0x00}, ErrInvalidFlags},
			{"SUBSCRIBE flags=0x00", []byte{0x80, 0x00}, ErrInvalidFlags},
			{"SUBACK flags=0x02", []byte{0x92, 0x00}, ErrInvalidFlags},
			{"UNSUBSCRIBE flags=0x00", []byte{0xA0, 0x00}, ErrInvalidFlags},
			{"UNSUBACK flags=0x02", []byte{0xB2, 0x00}, ErrInvalidFlags},
			{"PINGREQ flags=0x01", []byte{0xC1, 0x00}, ErrInvalidFlags},
			{"PINGRESP flags=0x01", []byte{0xD1, 0x00}, ErrInvalidFlags},
			{"DISCONNECT flags=0x02", []byte{0xE2, 0x00}, ErrInvalidFlags},
			{"truncated varint", []byte{0x30, 0x80}, ErrTruncated},
			{"truncated payload", []byte{0x30, 0x05, 0x00, 0x01}, ErrTruncated},
		}
		for _, tc := range badHeaders {
			_, _, err := DecodePacket(bytes.NewReader(tc.wire), MaxPacketBytes)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
			}
		}

		// Clean empty reader returns io.EOF.
		if _, _, err := DecodePacket(bytes.NewReader(nil), MaxPacketBytes); !errors.Is(err, io.EOF) {
			t.Errorf("empty reader: got %v, want io.EOF", err)
		}
	})

	t.Run("control packet decode edge cases", func(t *testing.T) {
		// DecodePublish errors.
		badPubTopic, _ := EncodePacket(PacketPublish, 0x00, []byte{0x00, 0x05, 'i', 'o', 't', '/', '#'})
		pkt, _, _ := DecodePacket(bytes.NewReader(badPubTopic), MaxPacketBytes)
		if _, err := DecodePublish(pkt); !errors.Is(err, ErrInvalidTopic) {
			t.Errorf("wildcard PUBLISH topic: got %v, want ErrInvalidTopic", err)
		}

		zeroPIDPub, _ := EncodePacket(PacketPublish, 0x02, []byte{0x00, 0x03, 'a', '/', 'b', 0x00, 0x00})
		pkt, _, _ = DecodePacket(bytes.NewReader(zeroPIDPub), MaxPacketBytes)
		if _, err := DecodePublish(pkt); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("QoS 1 PID=0: got %v, want ErrInvalidPacket", err)
		}

		// DecodeSubscribe errors: empty filters, QoS=3, >128 filters.
		emptySub, _ := EncodePacket(PacketSubscribe, 0x02, []byte{0x00, 0x01})
		pkt, _, _ = DecodePacket(bytes.NewReader(emptySub), MaxPacketBytes)
		if _, err := DecodeSubscribe(pkt); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("empty SUBSCRIBE: got %v, want ErrInvalidPacket", err)
		}

		badQoSSub, _ := EncodePacket(PacketSubscribe, 0x02, []byte{0x00, 0x01, 0x00, 0x01, 'a', 0x03})
		pkt, _, _ = DecodePacket(bytes.NewReader(badQoSSub), MaxPacketBytes)
		if _, err := DecodeSubscribe(pkt); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("SUBSCRIBE QoS=3: got %v, want ErrInvalidPacket", err)
		}

		var tooMany []byte
		tooMany = append(tooMany, 0x00, 0x01)
		for i := 0; i < maxFiltersPerPacket+1; i++ {
			tooMany = append(tooMany, 0x00, 0x01, 'a', 0x00)
		}
		manySub, _ := EncodePacket(PacketSubscribe, 0x02, tooMany)
		pkt, _, _ = DecodePacket(bytes.NewReader(manySub), MaxPacketBytes)
		if _, err := DecodeSubscribe(pkt); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("SUBSCRIBE >128 filters: got %v, want ErrInvalidPacket", err)
		}

		// DecodeUnsubscribe empty filter list & PID=0.
		emptyUnsub, _ := EncodePacket(PacketUnsubscribe, 0x02, []byte{0x00, 0x05})
		pkt, _, _ = DecodePacket(bytes.NewReader(emptyUnsub), MaxPacketBytes)
		if _, err := DecodeUnsubscribe(pkt); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("empty UNSUBSCRIBE: got %v, want ErrInvalidPacket", err)
		}

		// EncodePacket / EncodePublish / EncodeSubscribe / EncodeUnsubscribe validation.
		if _, err := EncodePacket(0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("EncodePacket type 0: %v", err)
		}
		if _, err := EncodePacket(PacketSubscribe, 0x00, nil); !errors.Is(err, ErrInvalidFlags) {
			t.Errorf("EncodePacket bad flags: %v", err)
		}
		if _, err := EncodePublish("iot/+/x", 0, false, false, 0, nil); !errors.Is(err, ErrInvalidTopic) {
			t.Errorf("EncodePublish wildcard: %v", err)
		}
		if _, err := EncodePublish("iot/a", 1, false, false, 0, nil); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("EncodePublish QoS 1 PID=0: %v", err)
		}
		if _, err := EncodePublish("iot/a", 3, false, false, 1, nil); !errors.Is(err, ErrInvalidFlags) {
			t.Errorf("EncodePublish QoS 3: %v", err)
		}
		if _, err := EncodeSubscribe(0, []SubscribeFilter{{Filter: "#"}}); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("EncodeSubscribe PID=0: %v", err)
		}
		if _, err := EncodeSubscribe(1, []SubscribeFilter{{Filter: "#", QoS: 3}}); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("EncodeSubscribe QoS 3: %v", err)
		}
		if _, err := EncodeUnsubscribe(0, []string{"#"}); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("EncodeUnsubscribe PID=0: %v", err)
		}

		// DecodeConnect invalid Will combinations and trailing bytes.
		badWill := EncodeConnect(ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			ConnectFlags:  ConnectFlagCleanSession | ConnectFlagWillRetain, // WillFlag=0 with WillRetain=1
			ClientID:      "c1",
		})
		pkt, _, _ = DecodePacket(bytes.NewReader(badWill), MaxPacketBytes)
		if _, err := DecodeConnect(pkt.Payload); !errors.Is(err, ErrInvalidFlags) {
			t.Errorf("WillFlag=0 + WillRetain=1: got %v, want ErrInvalidFlags", err)
		}

		badWillQoS3 := EncodeConnect(ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			WillFlag:      true,
			WillQoS:       3,
			WillTopic:     "will/t",
			WillMessage:   []byte("bye"),
			ClientID:      "c1",
		})
		pkt, _, _ = DecodePacket(bytes.NewReader(badWillQoS3), MaxPacketBytes)
		if _, err := DecodeConnect(pkt.Payload); !errors.Is(err, ErrInvalidFlags) {
			t.Errorf("WillQoS=3: got %v, want ErrInvalidFlags", err)
		}

		badWillTopic := EncodeConnect(ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			WillFlag:      true,
			WillTopic:     "will/#",
			WillMessage:   []byte("bye"),
			ClientID:      "c1",
		})
		pkt, _, _ = DecodePacket(bytes.NewReader(badWillTopic), MaxPacketBytes)
		if _, err := DecodeConnect(pkt.Payload); !errors.Is(err, ErrInvalidTopic) {
			t.Errorf("WillTopic wildcard: got %v, want ErrInvalidTopic", err)
		}

		goodConn := EncodeConnect(ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "c1",
		})
		pkt, _, _ = DecodePacket(bytes.NewReader(goodConn), MaxPacketBytes)
		pkt.Payload = append(pkt.Payload, 0x99) // trailing garbage
		if _, err := DecodeConnect(pkt.Payload); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("CONNECT trailing bytes: got %v, want ErrInvalidPacket", err)
		}
	})
}

func TestTopicWildcardMatcherAndSysIsolation(t *testing.T) {
	cases := []struct {
		filter string
		topic  string
		want   bool
	}{
		// MQTT 3.1.1 §4.7.2 $SYS isolation (CRITICAL).
		{"#", "$SYS/broker/version", false},
		{"+/broker/version", "$SYS/broker/version", false},
		{"+/+/+", "$SYS/broker/version", false},
		{"+", "$SYS", false},
		{"$SYS/#", "$SYS/broker/version", true},
		{"$SYS/#", "$SYS", true},
		{"$SYS/+/version", "$SYS/broker/version", true},
		{"$SYS/broker/+", "$SYS/broker/version", true},
		{"$SYS/broker/version", "$SYS/broker/version", true},
		{"$SYS/broker/clients", "$SYS/broker/version", false},

		// Multi-level '#' wildcard rules (§4.7.1.2).
		{"#", "iot/northwind/telemetry/gateway-01", true},
		{"iot/#", "iot/northwind/telemetry/gateway-01", true},
		{"iot/northwind/#", "iot/northwind", true},
		{"iot/northwind/#", "iot/northwind/", true},
		{"iot/northwind/#", "iot/northwind/a/b/c", true},
		{"iot/northwind/#", "iot/other", false},
		{"iot/northwind/#", "iot", false},
		{"/#", "/a/b", true},
		{"/#", "/", true},
		{"/#", "a/b", false},

		// Single-level '+' wildcard rules (§4.7.1.3).
		{"iot/+/telemetry/gateway-01", "iot/northwind/telemetry/gateway-01", true},
		{"iot/+/telemetry/+", "iot/northwind/telemetry/gateway-01", true},
		{"iot/+/telemetry/+", "iot/northwind/telemetry/", true},
		{"iot/+/telemetry/+", "iot/northwind/telemetry", false},
		{"iot/+/telemetry/+", "iot/northwind/telemetry/gateway-01/extra", false},
		{"+", "finance", true},
		{"+", "/finance", false},
		{"+/+", "/finance", true},
		{"+/+", "/", true},
		{"/+", "/finance", true},
		{"/+", "finance", false},
		{"a/+/c/#", "a/x/c", true},
		{"a/+/c/#", "a/x/c/d/e", true},
		{"a/+/c/#", "a/x", false},
		{"a/b", "a/b/", false},

		// Invalid filters and invalid topic names must NEVER match.
		{"iot/#/bad", "iot/a/bad", false},
		{"iot#", "iot", false},
		{"iot+", "iot", false},
		{"+iot", "iot", false},
		{"iot/a+b/c", "iot/axb/c", false},
		{"", "iot/a", false},
		{"iot/a", "", false},
		{"iot/a", "iot/+", false},
		{"iot/a", "iot/#", false},
		{"iot/\x00", "iot/a", false},
		{"iot/a", "iot/\x00", false},
	}

	for _, tc := range cases {
		got := MatchTopicFilter(tc.filter, tc.topic)
		if got != tc.want {
			t.Errorf("MatchTopicFilter(%q, %q) = %v, want %v", tc.filter, tc.topic, got, tc.want)
		}
	}
}

func TestConnectVersionsProtocolErrorsAndLIFODefer(t *testing.T) {
	w := compileCustomWorld(t)

	t.Run("MQTT 3.1.1 and MQTT 3.1 CONNECT + LIFO OnProbe before TCP EOF", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			proto string
			level uint8
		}{
			{"MQTT 3.1.1", "MQTT", 4},
			{"MQTT 3.1", "MQIsdp", 3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var probeDone atomic.Bool
				var gotProbe Probe
				cfg := DefaultConfig()
				cfg.World = w
				cfg.OnProbe = func(p Probe) {
					// Small delay inside OnProbe proves LIFO guarantees OnProbe finishes
					// BEFORE the client observes TCP EOF from conn.Close().
					time.Sleep(15 * time.Millisecond)
					gotProbe = p
					probeDone.Store(true)
				}
				addr, _, shutdown := startTestServer(t, cfg)
				defer shutdown()

				conn, br, ack := dialMQTT(t, addr, ConnectPacket{
					ProtocolName:  tc.proto,
					ProtocolLevel: tc.level,
					CleanSession:  true,
					KeepAlive:     30,
					ClientID:      "sensor-node-01",
				})
				defer conn.Close()

				if ack.Type != PacketConnAck || ack.Flags != 0 || !bytes.Equal(ack.Payload, []byte{0x00, 0x00}) {
					t.Fatalf("unexpected CONNACK: %+v payload=%x", ack, ack.Payload)
				}

				if _, err := conn.Write(EncodeDisconnect()); err != nil {
					t.Fatalf("write DISCONNECT: %v", err)
				}
				// Wait for server TCP EOF. Because OnProbe is registered AFTER conn.Close() (LIFO),
				// probeDone MUST ALREADY be true the instant Read returns io.EOF!
				var eof [1]byte
				_, rerr := br.Read(eof[:])
				if !errors.Is(rerr, io.EOF) {
					t.Fatalf("expected io.EOF after DISCONNECT, got %v", rerr)
				}
				if !probeDone.Load() {
					t.Fatal("LIFO violation: peer observed TCP EOF before OnProbe completed")
				}
				if gotProbe.ProtocolName != tc.proto || gotProbe.ProtocolLevel != tc.level {
					t.Errorf("protocol mismatch: got %q/%d", gotProbe.ProtocolName, gotProbe.ProtocolLevel)
				}
				if !gotProbe.CleanDisconnect || !gotProbe.CleanSession || gotProbe.KeepAlive != 30 {
					t.Errorf("unexpected probe flags: %+v", gotProbe)
				}
				if gotProbe.ClientID != "sensor-node-01" || gotProbe.PacketsSeen != 2 {
					t.Errorf("unexpected probe metadata: %+v", gotProbe)
				}
			})
		}
	})

	t.Run("unsupported protocol level returns CONNACK 0x01 and closes", func(t *testing.T) {
		for _, tc := range []struct {
			proto string
			level uint8
		}{
			{"MQTT", 5},   // MQTT 5.0
			{"MQTT", 3},   // mismatched name/level
			{"MQIsdp", 4}, // mismatched name/level
			{"BADP", 4},   // unknown protocol
		} {
			var gotProbe atomic.Value
			cfg := DefaultConfig()
			cfg.World = w
			cfg.OnProbe = func(p Probe) { gotProbe.Store(p) }
			addr, _, shutdown := startTestServer(t, cfg)

			conn, br, ack := dialMQTT(t, addr, ConnectPacket{
				ProtocolName:  tc.proto,
				ProtocolLevel: tc.level,
				CleanSession:  true,
				ClientID:      "bad-proto-client",
			})
			if ack.Type != PacketConnAck || !bytes.Equal(ack.Payload, []byte{0x00, ConnAckUnacceptableProto}) {
				t.Fatalf("%s/%d: expected CONNACK rc=0x01, got type=%d payload=%x", tc.proto, tc.level, ack.Type, ack.Payload)
			}
			var eof [1]byte
			if _, err := br.Read(eof[:]); !errors.Is(err, io.EOF) {
				t.Fatalf("%s/%d: expected connection close after CONNACK 0x01, got %v", tc.proto, tc.level, err)
			}
			_ = conn.Close()
			shutdown()

			p := gotProbe.Load().(Probe)
			if p.ProtocolName != tc.proto || p.ProtocolLevel != tc.level {
				t.Errorf("%s/%d: probe protocol=%q/%d", tc.proto, tc.level, p.ProtocolName, p.ProtocolLevel)
			}
		}
	})

	t.Run("duplicate CONNECT, non-CONNECT first packet, reserved bit0, empty ClientID with CleanSession=0", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.World = w
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		// 1. Duplicate CONNECT closes connection.
		conn, br, ack := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "dup-client",
		})
		if ack.Type != PacketConnAck || ack.Payload[1] != ConnAckAccepted {
			t.Fatalf("first CONNECT failed: %+v", ack)
		}
		_, _ = conn.Write(EncodeConnect(ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "dup-client-2",
		}))
		var eof [1]byte
		if _, err := br.Read(eof[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on duplicate CONNECT, got %v", err)
		}
		_ = conn.Close()

		// 2. Non-CONNECT first packet (PINGREQ) closes connection immediately.
		c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c2.Write(EncodePingReq())
		if _, err := c2.Read(eof[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on PINGREQ before CONNECT, got %v", err)
		}
		_ = c2.Close()

		// 3. Reserved flag bit 0 == 1 closes connection without CONNACK.
		c3, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c3.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = c3.Write(EncodeConnect(ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			ConnectFlags:  ConnectFlagReserved | ConnectFlagCleanSession,
			ClientID:      "bad-reserved",
		}))
		if _, err := c3.Read(eof[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF on Reserved bit0=1, got %v", err)
		}
		_ = c3.Close()

		// 4. Empty ClientID with CleanSession=0 returns CONNACK 0x02 IdentifierRejected.
		c4, br4, ack4 := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  false,
			ClientID:      "",
		})
		if ack4.Type != PacketConnAck || !bytes.Equal(ack4.Payload, []byte{0x00, ConnAckIdentifierRejected}) {
			t.Fatalf("expected CONNACK 0x02 for empty ClientID with CleanSession=0, got %+v", ack4)
		}
		if _, err := br4.Read(eof[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after CONNACK 0x02, got %v", err)
		}
		_ = c4.Close()

		// 5. Empty ClientID with CleanSession=1 is accepted cleanly.
		c5, _, ack5 := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "",
		})
		if ack5.Type != PacketConnAck || !bytes.Equal(ack5.Payload, []byte{0x00, ConnAckAccepted}) {
			t.Fatalf("expected CONNACK 0x00 for empty ClientID with CleanSession=1, got %+v", ack5)
		}
		_ = c5.Close()
	})
}

func TestSubscribeRetainedCatalogSysIsolationAndCap(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mqtt-test-signing-key-0123456789"))

	var (
		mu         sync.Mutex
		mintCalls  []MintRequest
		mintedByID = make(map[string]string)
		gotProbe   Probe
	)

	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = signingKey
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		mu.Lock()
		defer mu.Unlock()
		mintCalls = append(mintCalls, req)
		idx := len(mintCalls)
		// Mint a deterministic token carrying Channel 35 via callback.
		rawTok := fmt.Sprintf("%s_mqttch35slot%02d000000000000000000", w.TokenPrefix(), idx)
		tokID := fmt.Sprintf("ht-abcdef01-35%02d", idx)
		mintedByID[rawTok] = tokID
		return rawTok, tokID, true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		gotProbe = p
		mu.Unlock()
	}

	addr, srv, shutdown := startTestServer(t, cfg)
	defer shutdown()

	canonical := srv.CanonicalTopics()
	wantTopics := []string{
		"$SYS/broker/version",
		"iot/northwind-grid/telemetry/gateway-01",
		"ot/northwind-grid/plc/substation-01/config",
		"ota/northwind-grid/firmware/release",
		"fleet/northwind-grid/credentials/bootstrap",
	}
	if len(canonical) != len(wantTopics) {
		t.Fatalf("CanonicalTopics len=%d want=%d", len(canonical), len(wantTopics))
	}
	for i := range wantTopics {
		if canonical[i] != wantTopics[i] {
			t.Errorf("CanonicalTopics[%d] = %q, want %q", i, canonical[i], wantTopics[i])
		}
	}

	conn, br, _ := dialMQTT(t, addr, ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		ClientID:      "enum-client-01",
	})
	defer conn.Close()

	// 1. Subscribe "#" -> MUST receive SUBACK 0x00 + 4 non-$SYS retained topics (NEVER $SYS!).
	subAll, err := EncodeSubscribe(1, []SubscribeFilter{{Filter: "#", QoS: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(subAll); err != nil {
		t.Fatal(err)
	}

	subAck, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || subAck.Type != PacketSubAck || binary.BigEndian.Uint16(subAck.Payload[:2]) != 1 || subAck.Payload[2] != SubAckQoS0 {
		t.Fatalf("unexpected SUBACK for #: %+v err=%v", subAck, err)
	}

	gotRetained := make(map[string]PublishPacket)
	for i := 0; i < 4; i++ {
		pkt, _, err := DecodePacket(br, MaxPacketBytes)
		if err != nil {
			t.Fatalf("reading retained #%d: %v", i, err)
		}
		if pkt.Type != PacketPublish || pkt.Flags != 0x01 {
			t.Fatalf("retained #%d fixed header must be PUBLISH QoS=0 RETAIN=1 (0x31), got type=%d flags=0x%02x", i, pkt.Type, pkt.Flags)
		}
		pub, err := DecodePublish(pkt)
		if err != nil {
			t.Fatalf("DecodePublish retained #%d: %v", i, err)
		}
		if strings.HasPrefix(pub.Topic, "$SYS") {
			t.Fatalf("MQTT §4.7.2 violation: '#' matched %q", pub.Topic)
		}
		gotRetained[pub.Topic] = pub
	}

	// Send PINGREQ immediately to prove NO 5th ($SYS) retained packet was pushed for "#".
	_, _ = conn.Write(EncodePingReq())
	pingResp, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || pingResp.Type != PacketPingResp {
		t.Fatalf("expected PINGRESP immediately after 4 retained packets (no $SYS leak), got type=%d err=%v", pingResp.Type, err)
	}

	// Inspect all 4 JSON retained payloads for required pointers and minted tokens.
	var tele map[string]any
	if err := json.Unmarshal(gotRetained[wantTopics[1]].Payload, &tele); err != nil {
		t.Fatalf("telemetry JSON: %v", err)
	}
	teleTok, _ := tele["telemetry_token"].(string)
	if !strings.HasPrefix(teleTok, "nwk_") || tele["api_exchange"] == "" {
		t.Errorf("telemetry payload missing token or api_exchange: %+v", tele)
	}

	var plc map[string]any
	if err := json.Unmarshal(gotRetained[wantTopics[2]].Payload, &plc); err != nil {
		t.Fatalf("plc JSON: %v", err)
	}
	if tok, _ := plc["service_token"].(string); !strings.HasPrefix(tok, "nwk_") || !strings.Contains(fmt.Sprint(plc["vault_path"]), "/v1/secret/data/") {
		t.Errorf("plc payload invalid: %+v", plc)
	}

	var ota map[string]any
	if err := json.Unmarshal(gotRetained[wantTopics[3]].Payload, &ota); err != nil {
		t.Fatalf("ota JSON: %v", err)
	}
	if tok, _ := ota["ota_signing_token"].(string); !strings.HasPrefix(tok, "nwk_") || !strings.HasPrefix(fmt.Sprint(ota["s3_manifest"]), "s3://") {
		t.Errorf("ota payload invalid: %+v", ota)
	}

	var fleet map[string]any
	if err := json.Unmarshal(gotRetained[wantTopics[4]].Payload, &fleet); err != nil {
		t.Fatalf("fleet JSON: %v", err)
	}
	if tok, _ := fleet["bootstrap_token"].(string); !strings.HasPrefix(tok, "nwk_") {
		t.Errorf("fleet bootstrap_token invalid: %+v", fleet)
	}
	if jwtStr, _ := fleet["jwt_token"].(string); strings.Count(jwtStr, ".") != 2 {
		t.Errorf("fleet jwt_token not 3-part JWT: %q", jwtStr)
	}
	if fleet["mqtt_broker"] != "mqtt.northwind-grid.example:1883" || fleet["grpc_endpoint"] != "grpc.northwind-grid.example:50051" {
		t.Errorf("fleet endpoints mismatch: %+v", fleet)
	}

	// 2. Subscribe "$SYS/#" -> MUST receive $SYS/broker/version with world metadata.
	subSys, _ := EncodeSubscribe(2, []SubscribeFilter{{Filter: "$SYS/#", QoS: 0}})
	_, _ = conn.Write(subSys)
	saSys, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || saSys.Type != PacketSubAck || saSys.Payload[2] != SubAckQoS0 {
		t.Fatalf("unexpected SUBACK for $SYS/#: %+v err=%v", saSys, err)
	}
	sysPkt, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || sysPkt.Type != PacketPublish || sysPkt.Flags != 0x01 {
		t.Fatalf("expected retained PUBLISH for $SYS/broker/version, got %+v err=%v", sysPkt, err)
	}
	sysPub, err := DecodePublish(sysPkt)
	if err != nil || sysPub.Topic != "$SYS/broker/version" {
		t.Fatalf("unexpected $SYS publish: %+v err=%v", sysPub, err)
	}
	if !strings.Contains(string(sysPub.Payload), "northwind-grid-mqtt/2.0.18") || !strings.Contains(string(sysPub.Payload), "eu-central-1") {
		t.Errorf("unexpected $SYS/broker/version payload: %q", string(sysPub.Payload))
	}

	// 3. Re-subscribing with '+' wildcard must return the EXACT same idempotent telemetry token.
	subPlus, _ := EncodeSubscribe(3, []SubscribeFilter{
		{Filter: "iot/+/telemetry/+", QoS: 2},
		{Filter: "iot/#/invalid-wildcard", QoS: 0},
	})
	_, _ = conn.Write(subPlus)
	saPlus, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || saPlus.Type != PacketSubAck || !bytes.Equal(saPlus.Payload[2:], []byte{SubAckQoS0, SubAckFailure}) {
		t.Fatalf("expected SUBACK [0x00, 0x80], got %x err=%v", saPlus.Payload, err)
	}
	telePkt2, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil {
		t.Fatal(err)
	}
	telePub2, _ := DecodePublish(telePkt2)
	var tele2 map[string]any
	_ = json.Unmarshal(telePub2.Payload, &tele2)
	if tele2["telemetry_token"] != teleTok {
		t.Errorf("non-idempotent token on re-subscribe: got %v want %v", tele2["telemetry_token"], teleTok)
	}

	// 4. Exceed DefaultMaxSubscriptions (32): we currently have 3 active subs ("#", "$SYS/#", "iot/+/telemetry/+").
	// Subscribe 32 more distinct filters -> first 29 succeed (0x00), last 3 MUST fail (0x80)!
	extra := make([]SubscribeFilter, 32)
	for i := range extra {
		extra[i] = SubscribeFilter{Filter: fmt.Sprintf("custom/topic/%02d", i), QoS: 0}
	}
	subCap, _ := EncodeSubscribe(4, extra)
	_, _ = conn.Write(subCap)
	saCap, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || saCap.Type != PacketSubAck || len(saCap.Payload) != 2+32 {
		t.Fatalf("unexpected SUBACK for cap test: len=%d err=%v", len(saCap.Payload), err)
	}
	for i := 0; i < 29; i++ {
		if saCap.Payload[2+i] != SubAckQoS0 {
			t.Fatalf("filter %d expected 0x00, got 0x%02x", i, saCap.Payload[2+i])
		}
	}
	for i := 29; i < 32; i++ {
		if saCap.Payload[2+i] != SubAckFailure {
			t.Fatalf("overflow filter %d expected 0x80, got 0x%02x", i, saCap.Payload[2+i])
		}
	}

	// 5. UNSUBSCRIBE frees a slot so a new filter succeeds.
	unsub, _ := EncodeUnsubscribe(5, []string{"custom/topic/00"})
	_, _ = conn.Write(unsub)
	uack, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || uack.Type != PacketUnsubAck || binary.BigEndian.Uint16(uack.Payload[:2]) != 5 {
		t.Fatalf("unexpected UNSUBACK: %+v err=%v", uack, err)
	}
	subFreed, _ := EncodeSubscribe(6, []SubscribeFilter{{Filter: "custom/freed/slot", QoS: 0}})
	_, _ = conn.Write(subFreed)
	saFreed, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || saFreed.Type != PacketSubAck || saFreed.Payload[2] != SubAckQoS0 {
		t.Fatalf("expected freed slot to grant 0x00, got %+v err=%v", saFreed, err)
	}

	_, _ = conn.Write(EncodeDisconnect())
	var eof [1]byte
	_, _ = br.Read(eof[:])

	mu.Lock()
	defer mu.Unlock()
	if len(mintCalls) != 4 {
		t.Errorf("expected 4 idempotent MintToken calls, got %d", len(mintCalls))
	}
	for _, mc := range mintCalls {
		if mc.Channel != DefaultTokenChannel {
			t.Errorf("MintRequest.Channel = %d, want %d", mc.Channel, DefaultTokenChannel)
		}
	}
	if gotProbe.RetainedPushed != 6 { // 4 from '#', 1 from '$SYS/#', 1 from 'iot/+/telemetry/+'
		t.Errorf("RetainedPushed = %d, want 6", gotProbe.RetainedPushed)
	}
	if len(gotProbe.IssuedTokens) != 4 || gotProbe.TokenIssued == "" {
		t.Errorf("unexpected IssuedTokens: %+v", gotProbe.IssuedTokens)
	}
	if len(gotProbe.Subscriptions) != maxProbeSubscriptions {
		t.Errorf("Subscriptions len = %d, want cap %d", len(gotProbe.Subscriptions), maxProbeSubscriptions)
	}
}

func TestPublishQoSAndZeroCrossConnectionRelay(t *testing.T) {
	w := compileCustomWorld(t)

	var (
		mu     sync.Mutex
		probes = make(map[string]Probe)
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		probes[p.ClientID] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)
	defer shutdown()

	// Client A subscribes to "#" and "c2/commands/#", drains initial 4 retained messages.
	connA, brA, _ := dialMQTT(t, addr, ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		ClientID:      "client-subscriber-A",
	})
	defer connA.Close()

	subA, _ := EncodeSubscribe(1, []SubscribeFilter{
		{Filter: "#", QoS: 0},
		{Filter: "c2/commands/#", QoS: 1},
	})
	_, _ = connA.Write(subA)
	_, _, err := DecodePacket(brA, MaxPacketBytes) // SUBACK
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if _, _, err := DecodePacket(brA, MaxPacketBytes); err != nil {
			t.Fatalf("client A draining retained %d: %v", i, err)
		}
	}

	// Client B publishes QoS 0, QoS 1, and QoS 2 (with PUBREL -> PUBCOMP) messages.
	connB, brB, _ := dialMQTT(t, addr, ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		ClientID:      "client-publisher-B",
	})
	defer connB.Close()

	// QoS 0 publish (silent).
	pub0, _ := EncodePublish("c2/commands/beacon", 0, false, false, 0, []byte("C2-CROSS-CONN-SECRET-0\nline2"))
	_, _ = connB.Write(pub0)

	// QoS 1 publish -> PUBACK.
	pub1, _ := EncodePublish("c2/commands/exfil", 1, false, false, 101, []byte("C2-CROSS-CONN-SECRET-1"))
	_, _ = connB.Write(pub1)
	ack1, _, err := DecodePacket(brB, MaxPacketBytes)
	if err != nil || ack1.Type != PacketPubAck || binary.BigEndian.Uint16(ack1.Payload) != 101 {
		t.Fatalf("expected PUBACK(101), got %+v err=%v", ack1, err)
	}

	// QoS 2 publish -> PUBREC -> PUBREL -> PUBCOMP.
	pub2, _ := EncodePublish("iot/northwind-grid/telemetry/gateway-01", 2, true, false, 202, []byte("C2-CROSS-CONN-SECRET-2"))
	_, _ = connB.Write(pub2)
	rec2, _, err := DecodePacket(brB, MaxPacketBytes)
	if err != nil || rec2.Type != PacketPubRec || binary.BigEndian.Uint16(rec2.Payload) != 202 {
		t.Fatalf("expected PUBREC(202), got %+v err=%v", rec2, err)
	}
	_, _ = connB.Write(EncodePubRel(202))
	comp2, _, err := DecodePacket(brB, MaxPacketBytes)
	if err != nil || comp2.Type != PacketPubComp || binary.BigEndian.Uint16(comp2.Payload) != 202 {
		t.Fatalf("expected PUBCOMP(202), got %+v err=%v", comp2, err)
	}

	// Exercise QoS 2 pending ID cap (>32 distinct pending IDs without PUBREL).
	for pid := uint16(1000); pid < 1040; pid++ {
		p, _ := EncodePublish("c2/qos2/flood", 2, false, false, pid, []byte("q2"))
		_, _ = connB.Write(p)
		r, _, err := DecodePacket(brB, MaxPacketBytes)
		if err != nil || r.Type != PacketPubRec || binary.BigEndian.Uint16(r.Payload) != pid {
			t.Fatalf("expected PUBREC(%d), got %+v err=%v", pid, r, err)
		}
	}
	_, _ = connB.Write(EncodePubRel(1039))
	compLast, _, err := DecodePacket(brB, MaxPacketBytes)
	if err != nil || compLast.Type != PacketPubComp || binary.BigEndian.Uint16(compLast.Payload) != 1039 {
		t.Fatalf("expected PUBCOMP(1039), got %+v err=%v", compLast, err)
	}

	// Client A also publishes to its OWN subscribed topic and then pings.
	// MUST receive ONLY PUBACK + PINGRESP (zero cross-connection relay AND zero self-broadcast!).
	pubSelf, _ := EncodePublish("c2/commands/self", 1, false, false, 77, []byte("SELF-ECHO-SECRET"))
	_, _ = connA.Write(pubSelf)
	ackSelf, _, err := DecodePacket(brA, MaxPacketBytes)
	if err != nil || ackSelf.Type != PacketPubAck || binary.BigEndian.Uint16(ackSelf.Payload) != 77 {
		t.Fatalf("client A expected PUBACK(77) with zero relayed PUBLISH, got %+v err=%v", ackSelf, err)
	}
	_, _ = connA.Write(EncodePingReq())
	pingA, _, err := DecodePacket(brA, MaxPacketBytes)
	if err != nil || pingA.Type != PacketPingResp {
		t.Fatalf("client A expected PINGRESP with zero C2 relay, got type=%d err=%v", pingA.Type, err)
	}

	// Cleanly disconnect both.
	_, _ = connB.Write(EncodeDisconnect())
	_, _ = connA.Write(EncodeDisconnect())
	var eof [1]byte
	_, _ = brB.Read(eof[:])
	_, _ = brA.Read(eof[:])

	mu.Lock()
	pb := probes["client-publisher-B"]
	mu.Unlock()
	if !pb.WriteAttempted || !pb.CleanDisconnect {
		t.Errorf("publisher B probe flags wrong: %+v", pb)
	}
	if len(pb.PublishedTopics) != 4 {
		t.Errorf("publisher B PublishedTopics = %v", pb.PublishedTopics)
	}
	if len(pb.PublishedSnippets) != maxProbePublishedSnippets {
		t.Errorf("publisher B PublishedSnippets len = %d, want cap %d", len(pb.PublishedSnippets), maxProbePublishedSnippets)
	}
	for _, s := range pb.PublishedSnippets {
		if len(s) > maxRecordedFieldBytes || strings.ContainsAny(s, "\r\n\x00") {
			t.Errorf("unsanitized or overlong snippet: %q", s)
		}
	}
	if pb.PublishedSnippets[0] != "C2-CROSS-CONN-SECRET-0 line2" {
		t.Errorf("expected newline collapsed in snippet, got %q", pb.PublishedSnippets[0])
	}

	// Also verify wildcard topic in PUBLISH immediately disconnects client.
	connC, brC, _ := dialMQTT(t, addr, ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		ClientID:      "client-bad-pub",
	})
	defer connC.Close()
	badWire, _ := EncodePacket(PacketPublish, 0x00, []byte{0x00, 0x05, 'i', 'o', 't', '/', '+', 'x'})
	_, _ = connC.Write(badWire)
	if _, err := brC.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF on wildcard PUBLISH, got %v", err)
	}
}

func TestCrossChannelTokenRedemptionAndPasswordZeroPersistence(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mqtt-redemption-test-key-0123456"))
	campID := "112233445566"

	envTok, envTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 2, campID, 7)
	if err != nil {
		t.Fatalf("EncodeToken env: %v", err)
	}
	gitTok, gitTokID, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelGit, 1, campID, 8)
	if err != nil {
		t.Fatalf("EncodeToken git: %v", err)
	}
	jwtTok := scene.FormatJWT(gitTok, "svc-grid-broker", w.Domain(), 1, signingKey)

	t.Run("CONNECT Password redemption without persisting raw password", func(t *testing.T) {
		var mu sync.Mutex
		var gotProbe Probe
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		rawPass := "Bearer " + envTok
		conn, br, ack := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "iot-worker-01",
			HasUsername:   true,
			Username:      "svc-grid-broker",
			HasPassword:   true,
			Password:      []byte(rawPass),
		})
		defer conn.Close()
		if ack.Type != PacketConnAck || ack.Payload[1] != ConnAckAccepted {
			t.Fatalf("CONNECT failed: %+v", ack)
		}
		_, _ = conn.Write(EncodeDisconnect())
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		p := gotProbe
		mu.Unlock()
		if !p.TokenRedeemed || p.ForgedToken {
			t.Fatalf("expected valid redemption, got %+v", p)
		}
		if p.RedeemedClaims.TokenID != envTokID || p.RedeemedChannel != "env" {
			t.Errorf("wrong redeemed claims/channel: %+v", p)
		}
		if p.RedeemedWorker != "mqtt-client/iot-worker-01" {
			t.Errorf("RedeemedWorker = %q, want mqtt-client/iot-worker-01", p.RedeemedWorker)
		}
		if !p.AuthAttempted || p.PasswordLen != len(rawPass) {
			t.Errorf("AuthAttempted=%v PasswordLen=%d want true/%d", p.AuthAttempted, p.PasswordLen, len(rawPass))
		}
		// CRITICAL SECURITY CHECK: raw password MUST NEVER appear anywhere in Probe!
		dump := fmt.Sprintf("%+v", p)
		if strings.Contains(dump, envTok) {
			t.Fatalf("CRITICAL: raw password leaked into Probe struct: %s", dump)
		}
	})

	t.Run("CONNECT Username, ClientID, WillMessage, and PUBLISH payload redemption + forged detection", func(t *testing.T) {
		tests := []struct {
			name       string
			cp         ConnectPacket
			pubPayload []byte
			wantRedeem bool
			wantForged bool
			wantTokID  string
			wantFormat string
			wantWorker string
		}{
			{
				name: "token in Username with clean ClientID",
				cp: ConnectPacket{
					ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true,
					ClientID: "clean-cid", HasUsername: true, Username: "ak_" + envTok,
				},
				wantRedeem: true, wantTokID: envTokID, wantFormat: scene.TokenFormatAPIKey,
				wantWorker: "mqtt-client/clean-cid",
			},
			{
				name: "token in ClientID falls back to Username for RedeemedWorker",
				cp: ConnectPacket{
					ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true,
					ClientID: envTok, HasUsername: true, Username: "clean-user",
				},
				wantRedeem: true, wantTokID: envTokID, wantFormat: scene.TokenFormatBearer,
				wantWorker: "mqtt-client/clean-user",
			},
			{
				name: "token in WillMessage",
				cp: ConnectPacket{
					ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true,
					ClientID: "will-worker", WillFlag: true, WillQoS: 1,
					WillTopic: "devices/lwt", WillMessage: []byte(`{"auth":"` + jwtTok + `"}`),
				},
				wantRedeem: true, wantTokID: gitTokID, wantFormat: scene.TokenFormatJWT,
				wantWorker: "mqtt-client/will-worker",
			},
			{
				name: "token in PUBLISH payload",
				cp: ConnectPacket{
					ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true,
					ClientID: "pub-worker",
				},
				pubPayload: []byte(`{"token":"` + gitTok + `","op":"sync"}`),
				wantRedeem: true, wantTokID: gitTokID, wantFormat: scene.TokenFormatBearer,
				wantWorker: "mqtt-client/pub-worker",
			},
			{
				name: "forged token in Password",
				cp: ConnectPacket{
					ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true,
					ClientID: "forger-01", HasPassword: true,
					Password: []byte("nwk_forged00000000000000000000000000"),
				},
				wantRedeem: false, wantForged: true,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				var mu sync.Mutex
				var gotProbe Probe
				cfg := DefaultConfig()
				cfg.World = w
				cfg.SigningKey = signingKey
				cfg.OnProbe = func(p Probe) {
					mu.Lock()
					gotProbe = p
					mu.Unlock()
				}
				addr, _, shutdown := startTestServer(t, cfg)
				defer shutdown()

				conn, br, _ := dialMQTT(t, addr, tc.cp)
				defer conn.Close()
				if len(tc.pubPayload) > 0 {
					pub, _ := EncodePublish("iot/test/token", 1, false, false, 11, tc.pubPayload)
					_, _ = conn.Write(pub)
					_, _, _ = DecodePacket(br, MaxPacketBytes)
				}
				_, _ = conn.Write(EncodeDisconnect())
				var eof [1]byte
				_, _ = br.Read(eof[:])

				mu.Lock()
				p := gotProbe
				mu.Unlock()
				if p.TokenRedeemed != tc.wantRedeem || p.ForgedToken != tc.wantForged {
					t.Fatalf("redeem=%v forged=%v, want %v/%v (probe=%+v)",
						p.TokenRedeemed, p.ForgedToken, tc.wantRedeem, tc.wantForged, p)
				}
				if tc.wantRedeem {
					if p.RedeemedClaims.TokenID != tc.wantTokID || p.TokenFormat != tc.wantFormat || p.RedeemedWorker != tc.wantWorker {
						t.Errorf("redemption detail mismatch: id=%q fmt=%q worker=%q",
							p.RedeemedClaims.TokenID, p.TokenFormat, p.RedeemedWorker)
					}
				}
			})
		}
	})

	t.Run("Channel 35 VerifyToken callback round-trip and standalone SigningKey mint fallback", func(t *testing.T) {
		ch35Raw := w.TokenPrefix() + "_ch35verifyroundtrip0000000000001"
		ch35ID := "ht-11223344-3501"
		var mu sync.Mutex
		var gotProbe Probe

		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.TokenChannel = scene.ChannelEnv // registered channel exercises scene.EncodeToken fallback path
		cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
			if raw == ch35Raw {
				return scene.TokenClaims{
					Version:    scene.TokenVersion,
					Channel:    DefaultTokenChannel,
					Depth:      3,
					CampaignID: campID,
					TokenSeq:   3501,
					TokenID:    ch35ID,
				}, scene.TokenFormatBearer, 1, true
			}
			return scene.TokenClaims{}, "", 0, false
		}
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}

		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "ch35-redeemer",
			HasPassword:   true,
			Password:      []byte(ch35Raw),
		})
		defer conn.Close()

		sub, _ := EncodeSubscribe(1, []SubscribeFilter{{Filter: "iot/#", QoS: 0}})
		_, _ = conn.Write(sub)
		_, _, _ = DecodePacket(br, MaxPacketBytes) // SUBACK
		_, _, _ = DecodePacket(br, MaxPacketBytes) // Retained telemetry (mints via SigningKey fallback!)
		_, _ = conn.Write(EncodeDisconnect())
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		p := gotProbe
		mu.Unlock()
		if !p.TokenRedeemed || p.RedeemedChannel != "mqtt" || p.TokenEpochLag != 1 {
			t.Errorf("Channel 35 VerifyToken failed: %+v", p)
		}
		if p.TokenIssued == "" || len(p.IssuedTokens) != 1 {
			t.Errorf("SigningKey fallback mint failed: %+v", p)
		}
	})
}

func TestOpSecZeroLeakageAndZeroInputReflection(t *testing.T) {
	banned := []string{"ouroboros", "helios", "hlk", "hl_sid", "hlia"}
	evilInputs := []string{
		"evil-clientid-reflect-9999",
		"evil-username-reflect-8888",
		"evil-password-reflect-7777",
		"evil-willtopic-reflect-6666",
		"evil-willmsg-reflect-5555",
		"evil-subfilter-reflect-4444",
		"evil-pubtopic-reflect-3333",
		"evil-pubpayload-reflect-2222",
	}

	for _, tc := range []struct {
		name  string
		world *scene.World
	}{
		{name: "custom_profile", world: compileCustomWorld(t)},
		{name: "nil_world", world: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.World = tc.world
			addr, _, shutdown := startTestServer(t, cfg)
			defer shutdown()

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			var wireTranscript bytes.Buffer
			tr := bufio.NewReader(io.TeeReader(conn, &wireTranscript))

			_, _ = conn.Write(EncodeConnect(ConnectPacket{
				ProtocolName:  "MQTT",
				ProtocolLevel: 4,
				CleanSession:  true,
				KeepAlive:     60,
				ClientID:      evilInputs[0],
				WillFlag:      true,
				WillTopic:     evilInputs[3],
				WillMessage:   []byte(evilInputs[4]),
				HasUsername:   true,
				Username:      evilInputs[1],
				HasPassword:   true,
				Password:      []byte(evilInputs[2]),
			}))
			if _, _, err := DecodePacket(tr, MaxPacketBytes); err != nil {
				t.Fatalf("CONNACK: %v", err)
			}

			sub, _ := EncodeSubscribe(1, []SubscribeFilter{
				{Filter: "#", QoS: 0},
				{Filter: "$SYS/#", QoS: 0},
				{Filter: evilInputs[5], QoS: 0},
			})
			_, _ = conn.Write(sub)
			if _, _, err := DecodePacket(tr, MaxPacketBytes); err != nil { // SUBACK
				t.Fatalf("SUBACK: %v", err)
			}
			for i := 0; i < 5; i++ {
				if _, _, err := DecodePacket(tr, MaxPacketBytes); err != nil {
					t.Fatalf("retained #%d: %v", i, err)
				}
			}

			pub, _ := EncodePublish(evilInputs[6], 2, false, false, 2, []byte(evilInputs[7]))
			_, _ = conn.Write(pub)
			_, _, _ = DecodePacket(tr, MaxPacketBytes) // PUBREC
			_, _ = conn.Write(EncodePubRel(2))
			_, _, _ = DecodePacket(tr, MaxPacketBytes) // PUBCOMP

			unsub, _ := EncodeUnsubscribe(3, []string{evilInputs[5]})
			_, _ = conn.Write(unsub)
			_, _, _ = DecodePacket(tr, MaxPacketBytes) // UNSUBACK

			_, _ = conn.Write(EncodePingReq())
			_, _, _ = DecodePacket(tr, MaxPacketBytes) // PINGRESP

			_, _ = conn.Write(EncodeDisconnect())
			var eof [1]byte
			_, _ = tr.Read(eof[:])

			lowerWire := strings.ToLower(wireTranscript.String())
			for _, word := range banned {
				if strings.Contains(lowerWire, word) {
					t.Errorf("OpSec leak: server wire transcript contains banned substring %q", word)
				}
			}
			for _, evil := range evilInputs {
				if strings.Contains(lowerWire, strings.ToLower(evil)) {
					t.Errorf("input reflection leak: server wire transcript echoed %q", evil)
				}
			}
		})
	}
}

func TestConfigNormalizationClientErrorsAndTarpitCancel(t *testing.T) {
	srvHigh := New(Config{
		MaxConns:         9999,
		MaxSubscriptions: 9999,
		MaxPackets:       9999,
		DelayMin:         -5 * time.Millisecond,
		DelayMax:         -1 * time.Millisecond,
		BrokerVersion:    "custom-broker/9.1\r\ninjected",
	})
	if srvHigh.cfg.MaxConns != MaxConnsUpperBound ||
		srvHigh.cfg.MaxSubscriptions != MaxSubscriptionsUpperBound ||
		srvHigh.cfg.MaxPackets != MaxPacketsUpperBound {
		t.Fatalf("upper bounds not clamped: %+v", srvHigh.cfg)
	}
	if srvHigh.cfg.TokenChannel != DefaultTokenChannel {
		t.Fatalf("TokenChannel = %d, want %d", srvHigh.cfg.TokenChannel, DefaultTokenChannel)
	}
	if srvHigh.cfg.BrokerVersion != "custom-broker/9.1" {
		t.Fatalf("BrokerVersion not sanitized: %q", srvHigh.cfg.BrokerVersion)
	}

	srvLow := New(Config{MaxConns: -3, MaxSubscriptions: -3, MaxPackets: -3})
	if srvLow.cfg.MaxConns != 1 || srvLow.cfg.MaxSubscriptions != 1 || srvLow.cfg.MaxPackets != 1 {
		t.Fatalf("lower bounds not clamped: %+v", srvLow.cfg)
	}
	if err := srvLow.Serve(context.Background(), nil); err == nil {
		t.Fatal("expected error for nil listener")
	}

	// Verify PUBACK/PUBREC/PUBCOMP handling and client-sent server-only packet rejection.
	addr, _, shutdown := startTestServer(t, DefaultConfig())
	defer shutdown()

	conn, br, _ := dialMQTT(t, addr, ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		ClientID:      "misc-client",
	})
	defer conn.Close()
	_, _ = conn.Write(EncodePubAck(1))
	_, _ = conn.Write(EncodePubRec(2))
	_, _ = conn.Write(EncodePubComp(3))
	_, _ = conn.Write(EncodePingReq())
	pr, _, err := DecodePacket(br, MaxPacketBytes)
	if err != nil || pr.Type != PacketPingResp {
		t.Fatalf("expected PINGRESP after valid PUBACK/PUBREC/PUBCOMP, got %+v err=%v", pr, err)
	}
	// Sending server-only CONNACK from client must close the connection.
	_, _ = conn.Write(EncodeConnAck(false, 0))
	var eof [1]byte
	if _, err := br.Read(eof[:]); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF when client sends CONNACK, got %v", err)
	}

	// Verify context cancellation aborts tarpit delay immediately.
	dcfg := DefaultConfig()
	dcfg.DelayMin = 5 * time.Second
	dcfg.DelayMax = 5 * time.Second
	srvDelay := New(dcfg)
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvDelay.handleConn(ctx, serverConn)
	}()
	_, _ = clientConn.Write(EncodeConnect(ConnectPacket{
		ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true, ClientID: "delay-test",
	}))
	time.AfterFunc(30*time.Millisecond, cancel)
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("tarpit delay did not respect context cancellation")
	}
}

func TestConcurrencyCap64RaceAndZeroGoroutineLeak(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mqtt-concurrency-key-01234567890"))

	// Baseline goroutine count before starting server.
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	var (
		mu       sync.Mutex
		byClient = make(map[string]Probe)
	)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.MaxConns = MaxConnsUpperBound // 64
	cfg.IdleTimeout = 5 * time.Second
	cfg.VerifyToken = func(raw string) (scene.TokenClaims, string, int, bool) {
		cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
		return cl, fn, 0, ok
	}
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		cid := req.CampaignID
		if len(cid) < 8 {
			cid = "00000000"
		}
		return fmt.Sprintf("%s_race_%s_%s", w.TokenPrefix(), cid, req.Slot),
			"ht-" + cid[:8] + "-3501", true
	}
	cfg.OnProbe = func(p Probe) {
		mu.Lock()
		byClient[p.ClientID] = p
		mu.Unlock()
	}

	addr, _, shutdown := startTestServer(t, cfg)

	// Open exactly 64 concurrent active MQTT sessions simultaneously.
	const maxCap = MaxConnsUpperBound
	conns := make([]net.Conn, maxCap)
	readers := make([]*bufio.Reader, maxCap)

	var connectWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		connectWG.Add(1)
		go func(idx int) {
			defer connectWG.Done()
			cid := fmt.Sprintf("a0b1c2d3e4%02x", idx)
			tok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, uint16(idx%4), cid, uint32(idx+1))
			if err != nil {
				t.Errorf("worker %d EncodeToken: %v", idx, err)
				return
			}
			clientID := fmt.Sprintf("iot-worker-%02d", idx)
			c, br, ack := dialMQTT(t, addr, ConnectPacket{
				ProtocolName:  "MQTT",
				ProtocolLevel: 4,
				CleanSession:  true,
				ClientID:      clientID,
				HasUsername:   true,
				Username:      "svc-grid-broker",
				HasPassword:   true,
				Password:      []byte(tok),
			})
			if ack.Type != PacketConnAck || ack.Payload[1] != ConnAckAccepted {
				t.Errorf("worker %d CONNACK failed: %+v", idx, ack)
			}
			sub, _ := EncodeSubscribe(1, []SubscribeFilter{{Filter: "iot/#", QoS: 0}})
			_, _ = c.Write(sub)
			_, _, _ = DecodePacket(br, MaxPacketBytes) // SUBACK
			_, _, _ = DecodePacket(br, MaxPacketBytes) // Retained telemetry
			conns[idx] = c
			readers[idx] = br
		}(i)
	}
	connectWG.Wait()

	// Verify 65th connection is gated by the 64-slot semaphore until one slot frees.
	extraDone := make(chan struct{})
	go func() {
		defer close(extraDone)
		c65, br65, ack65 := dialMQTT(t, addr, ConnectPacket{
			ProtocolName: "MQTT", ProtocolLevel: 4, CleanSession: true, ClientID: "iot-worker-65",
		})
		if ack65.Type == PacketConnAck && ack65.Payload[1] == ConnAckAccepted {
			_, _ = c65.Write(EncodeDisconnect())
			var eof [1]byte
			_, _ = br65.Read(eof[:])
		}
		_ = c65.Close()
	}()

	select {
	case <-extraDone:
		t.Fatal("65th connection completed while all 64 semaphore slots were occupied")
	case <-time.After(60 * time.Millisecond):
		// Expected: semaphore is full at 64.
	}

	// Cleanly disconnect all 64 sessions.
	var closeWG sync.WaitGroup
	for i := 0; i < maxCap; i++ {
		closeWG.Add(1)
		go func(idx int) {
			defer closeWG.Done()
			if conns[idx] == nil {
				return
			}
			_, _ = conns[idx].Write(EncodeDisconnect())
			var eof [1]byte
			_, _ = readers[idx].Read(eof[:])
			_ = conns[idx].Close()
		}(i)
	}
	closeWG.Wait()

	select {
	case <-extraDone:
	case <-time.After(3 * time.Second):
		t.Fatal("65th connection did not complete after slots were released")
	}

	shutdown()

	mu.Lock()
	if len(byClient) != maxCap+1 {
		t.Errorf("expected %d distinct client probes, got %d", maxCap+1, len(byClient))
	}
	for i := 0; i < maxCap; i++ {
		clientID := fmt.Sprintf("iot-worker-%02d", i)
		wantCID := fmt.Sprintf("a0b1c2d3e4%02x", i)
		p, ok := byClient[clientID]
		if !ok {
			t.Errorf("missing probe for %s", clientID)
			continue
		}
		if !p.TokenRedeemed || p.RedeemedClaims.CampaignID != wantCID || p.TokenIssued == "" || p.RedeemedWorker != "mqtt-client/"+clientID {
			t.Errorf("worker %s attribution mismatch: %+v", clientID, p)
		}
	}
	mu.Unlock()

	// Verify zero goroutine leakage after Serve shutdown.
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

func TestAdditionalEdgeCasesAndFallbacks(t *testing.T) {
	w := compileCustomWorld(t)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mqtt-edge-fallback-key-012345678"))
	envTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "fedcba987654", 12)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("unauthenticated SigningKey fallback mint, tarpit range, and >4KiB scan boundary", func(t *testing.T) {
		var mu sync.Mutex
		var gotProbe Probe
		cfg := DefaultConfig()
		cfg.World = w
		cfg.SigningKey = signingKey
		cfg.TokenChannel = scene.ChannelEnv
		cfg.DelayMin = 1 * time.Millisecond
		cfg.DelayMax = 3 * time.Millisecond
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "fallback-client",
		})
		defer conn.Close()

		sub, _ := EncodeSubscribe(1, []SubscribeFilter{{Filter: "iot/#", QoS: 0}})
		_, _ = conn.Write(sub)
		_, _, _ = DecodePacket(br, MaxPacketBytes) // SUBACK
		_, _, _ = DecodePacket(br, MaxPacketBytes) // Retained (triggers deriveFallbackCampaignID)

		// Publish 5 KiB payload with envTok placed PAST the 4 KiB token scan ceiling.
		bigPayload := append(bytes.Repeat([]byte{'x'}, maxTokenScanBytes+32), []byte(envTok)...)
		pub, _ := EncodePublish("iot/big/payload", 1, false, false, 2, bigPayload)
		_, _ = conn.Write(pub)
		_, _, _ = DecodePacket(br, MaxPacketBytes) // PUBACK

		_, _ = conn.Write(EncodeDisconnect())
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		p := gotProbe
		mu.Unlock()
		if p.TokenIssued == "" || len(p.IssuedTokens) != 1 {
			t.Errorf("expected fallback SigningKey mint without redeemed campaign, got %+v", p)
		}
		if p.TokenRedeemed {
			t.Errorf("token beyond 4KiB scan ceiling should not be scanned, got %+v", p)
		}
		if p.StallMS < 1 {
			t.Errorf("expected positive StallMS from tarpit delay, got %d", p.StallMS)
		}
		if len(p.PublishedSnippets) != 1 || len(p.PublishedSnippets[0]) != maxRecordedFieldBytes {
			t.Errorf("expected 128B bounded snippet, got %v", p.PublishedSnippets)
		}
	})

	t.Run("nil World forged generic token shape and packet helper edge cases", func(t *testing.T) {
		var mu sync.Mutex
		var gotProbe Probe
		cfg := DefaultConfig()
		cfg.OnProbe = func(p Probe) {
			mu.Lock()
			gotProbe = p
			mu.Unlock()
		}
		addr, _, shutdown := startTestServer(t, cfg)
		defer shutdown()

		conn, br, _ := dialMQTT(t, addr, ConnectPacket{
			ProtocolName:  "MQTT",
			ProtocolLevel: 4,
			CleanSession:  true,
			ClientID:      "nil-world-forger",
			HasPassword:   true,
			Password:      []byte("tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"),
		})
		defer conn.Close()
		_, _ = conn.Write(EncodeDisconnect())
		var eof [1]byte
		_, _ = br.Read(eof[:])

		mu.Lock()
		p := gotProbe
		mu.Unlock()
		if !p.ForgedToken || p.TokenRedeemed {
			t.Errorf("expected ForgedToken=true on nil-World generic shape, got %+v", p)
		}

		// Verify packet/helper edge cases.
		if ack := EncodeConnAck(true, ConnAckAccepted); !bytes.Equal(ack, []byte{0x20, 0x02, 0x01, 0x00}) {
			t.Errorf("EncodeConnAck(true, 0) = %x", ack)
		}
		if _, err := DecodePacketIDOnly(Packet{Type: PacketPubAck, Payload: []byte{0x00}}); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("DecodePacketIDOnly short: %v", err)
		}
		if _, err := DecodePacketIDOnly(Packet{Type: PacketPubAck, Payload: []byte{0x00, 0x00}}); !errors.Is(err, ErrInvalidPacket) {
			t.Errorf("DecodePacketIDOnly zero: %v", err)
		}
		if remoteAddrString(nil) != "" || remoteAddrIP(nil) != "" {
			t.Errorf("nil net.Addr helpers should return empty string")
		}
		if channelLabel(254) != "unknown" || channelLabel(DefaultTokenChannel) != "mqtt" {
			t.Errorf("unexpected channelLabel results")
		}
	})
}

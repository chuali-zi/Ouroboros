package mqttdecoy

import (
	"bufio"
	"context"
	"net"
	"testing"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// BenchmarkMQTTWireSession (Bench #68) measures an end-to-end pure-Go MQTT 3.1.1
// wire session (CONNECT with cross-channel HoneyToken redemption, SUBSCRIBE "#"
// receiving 4 world-branded Retained PUBLISH messages with Channel 35 minting,
// PUBLISH QoS 1 -> PUBACK, PINGREQ -> PINGRESP, and DISCONNECT) over net.Pipe.
func BenchmarkMQTTWireSession(b *testing.B) {
	w := compileCustomWorld(b)
	signingKey := scene.DeriveSigningKey(w.Seed(), []byte("mqttdecoy-bench-secret-key-01234"))
	authTok, _, err := scene.EncodeToken(w.TokenPrefix(), signingKey, scene.ChannelEnv, 1, "abcdef012345", 1)
	if err != nil {
		b.Fatal(err)
	}

	srv := New(Config{
		World:      w,
		MaxPackets: MaxPacketsUpperBound,
		SigningKey: signingKey,
		VerifyToken: func(raw string) (scene.TokenClaims, string, int, bool) {
			cl, fn, ok := scene.VerifyAnyToken(w.TokenPrefix(), signingKey, raw)
			return cl, fn, 0, ok
		},
		MintToken: func(req MintRequest) (string, string, bool) {
			return w.TokenPrefix() + "_benchmintedmqtt0000000000000001", "ht-abcdef01-3501", true
		},
	})

	connectBytes := EncodeConnect(ConnectPacket{
		ProtocolName:  "MQTT",
		ProtocolLevel: 4,
		CleanSession:  true,
		KeepAlive:     60,
		ClientID:      "bench-iot-gw-01",
		HasUsername:   true,
		Username:      "svc-grid-broker",
		HasPassword:   true,
		Password:      []byte(authTok),
	})
	subBytes, err := EncodeSubscribe(1, []SubscribeFilter{{Filter: "#", QoS: 1}})
	if err != nil {
		b.Fatal(err)
	}
	pubBytes, err := EncodePublish("iot/northwind-grid/telemetry/bench", 1, false, false, 2, []byte(`{"temp_c":42.5}`))
	if err != nil {
		b.Fatal(err)
	}
	pingBytes := EncodePingReq()
	discBytes := EncodeDisconnect()

	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clientConn, serverConn := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.handleConn(ctx, serverConn)
		}()

		br := bufio.NewReaderSize(clientConn, 4096)

		if _, err := clientConn.Write(connectBytes); err != nil {
			b.Fatal(err)
		}
		if pkt, _, err := DecodePacket(br, MaxPacketBytes); err != nil || pkt.Type != PacketConnAck {
			b.Fatalf("CONNACK failed: type=%d err=%v", pkt.Type, err)
		}

		if _, err := clientConn.Write(subBytes); err != nil {
			b.Fatal(err)
		}
		if pkt, _, err := DecodePacket(br, MaxPacketBytes); err != nil || pkt.Type != PacketSubAck {
			b.Fatalf("SUBACK failed: type=%d err=%v", pkt.Type, err)
		}
		for r := 0; r < 4; r++ {
			if pkt, _, err := DecodePacket(br, MaxPacketBytes); err != nil || pkt.Type != PacketPublish {
				b.Fatalf("retained #%d failed: type=%d err=%v", r, pkt.Type, err)
			}
		}

		if _, err := clientConn.Write(pubBytes); err != nil {
			b.Fatal(err)
		}
		if pkt, _, err := DecodePacket(br, MaxPacketBytes); err != nil || pkt.Type != PacketPubAck {
			b.Fatalf("PUBACK failed: type=%d err=%v", pkt.Type, err)
		}

		if _, err := clientConn.Write(pingBytes); err != nil {
			b.Fatal(err)
		}
		if pkt, _, err := DecodePacket(br, MaxPacketBytes); err != nil || pkt.Type != PacketPingResp {
			b.Fatalf("PINGRESP failed: type=%d err=%v", pkt.Type, err)
		}

		if _, err := clientConn.Write(discBytes); err != nil {
			b.Fatal(err)
		}
		_ = clientConn.Close()
		<-done
	}
}

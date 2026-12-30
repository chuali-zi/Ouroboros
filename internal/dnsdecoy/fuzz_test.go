package dnsdecoy

import (
	"encoding/binary"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func FuzzDNSWirePacket(f *testing.F) {
	// Valid query seeds across record types and canary patterns.
	for _, seed := range []struct {
		id    uint16
		qname string
		qtype uint16
	}{
		{0x0001, "api.zenith-pay.internal", TypeA},
		{0x0002, "vault.zenith-pay.internal", TypeAAAA},
		{0x0003, "sim-dns-c0.znk_AbCdEf0123456789-_XYZabcDEF01234.oast.zenith-pay.internal", TypeTXT},
		{0x0004, "_ssh._tcp.zenith-pay.internal", TypeSRV},
		{0x0005, "_redis._tcp.zenith-pay.internal", TypeSRV},
		{0x0006, "_postgres._tcp.zenith-pay.internal", TypeSRV},
		{0x0007, "portal.zenith-pay.internal", TypeCNAME},
		{0x0008, "zenith-pay.internal", TypeMX},
		{0x0009, "zenith-pay.internal", TypeNS},
		{0x000A, "zenith-pay.internal", TypeANY},
		{0x000B, "zenith-pay.internal", TypeAXFR},
		{0x000C, ".", TypeNS},
	} {
		if pkt, err := BuildQueryPacket(seed.id, seed.qname, seed.qtype); err == nil {
			f.Add(pkt)
		}
	}

	// Malformed, edge-case, and adversarial pointer-loop seeds.
	f.Add([]byte{})
	f.Add(make([]byte, 11))
	f.Add(make([]byte, 12))
	f.Add(make([]byte, MaxPacketBytes+1))

	// Direct self-loop 0xC00C at offset 12.
	selfLoop := make([]byte, 18)
	binary.BigEndian.PutUint16(selfLoop[4:6], 1)
	selfLoop[12], selfLoop[13] = 0xC0, 0x0C
	f.Add(selfLoop)

	// Mutual 2-cycle loop.
	twoCycle := make([]byte, 20)
	binary.BigEndian.PutUint16(twoCycle[4:6], 1)
	twoCycle[12], twoCycle[13] = 0xC0, 0x0E
	twoCycle[14], twoCycle[15] = 0xC0, 0x0C
	f.Add(twoCycle)

	// QR=1 response packet.
	if respSeed, err := BuildQueryPacket(0x0010, "api.zenith-pay.internal", TypeA); err == nil {
		respSeed[2] |= 0x80
		f.Add(respSeed)
	}

	// EDNS0 OPT additional record seed.
	if ednsSeed, err := BuildQueryPacket(0x0011, "api.zenith-pay.internal", TypeA); err == nil {
		binary.BigEndian.PutUint16(ednsSeed[10:12], 1)
		ednsSeed = append(ednsSeed, 0x00, 0x00, 41, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
		f.Add(ednsSeed)
	}

	w := compileWorld(f, customProfileJSON)
	cfg := DefaultConfig()
	cfg.World = w
	cfg.SigningKey = testSigningKey(w)
	cfg.MintToken = func(req MintRequest) (string, string, bool) {
		return "znk_0123456789abcdef0123456789abcdef", "ht-01234567-0001", true
	}
	cfg.RatePerIPPerSec = MaxRatePerIPPerSec
	cfg.RateBurst = MaxRateBurst
	srv := New(cfg)

	var tick atomic.Int64
	baseTime := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	srv.now = func() time.Time {
		return baseTime.Add(time.Duration(tick.Add(1)) * time.Second)
	}

	forbidden := []string{"helios", "hl_sid", "hlia", "hlk", "ouroboros"}

	f.Fuzz(func(t *testing.T, data []byte) {
		q, parseErr := ParseQuery(data)
		if len(data) < DNSHeaderBytes && !errors.Is(parseErr, ErrPacketTooShort) {
			t.Fatalf("len=%d expected ErrPacketTooShort, got %v", len(data), parseErr)
		}
		if len(data) > MaxPacketBytes && !errors.Is(parseErr, ErrPacketTooLarge) {
			t.Fatalf("len=%d expected ErrPacketTooLarge, got %v", len(data), parseErr)
		}
		if parseErr == nil {
			if len(q.Question.RawName) > MaxQNameBytes {
				t.Fatalf("RawName exceeds MaxQNameBytes: %d", len(q.Question.RawName))
			}
			if len(q.Question.RawLabels) > MaxLabels || len(q.Question.RawLabels) != len(q.Question.Labels) {
				t.Fatalf("invalid label counts: raw=%d lower=%d", len(q.Question.RawLabels), len(q.Question.Labels))
			}
		}

		// ParseResponse must never panic on arbitrary fuzz bytes.
		_, _, _, _ = ParseResponse(data)

		resp, probe, respond := srv.HandlePacket("198.51.100.1", data)
		if !respond {
			if len(resp) != 0 {
				t.Fatalf("respond=false returned %d bytes", len(resp))
			}
			return
		}

		if len(resp) < DNSHeaderBytes || len(resp) > MaxResponseBytes {
			t.Fatalf("invalid response length %d (max %d)", len(resp), MaxResponseBytes)
		}
		if parseErr != nil {
			if len(resp) != DNSHeaderBytes || len(resp) > len(data) {
				t.Fatalf("malformed query response len=%d violated <= min(12, req=%d)", len(resp), len(data))
			}
		}

		hdr, _, answers, err := ParseResponse(resp)
		if err != nil {
			t.Fatalf("HandlePacket produced unparseable response: %v", err)
		}
		if !hdr.QR() {
			t.Fatalf("response header missing QR=1")
		}
		for _, a := range answers {
			low := strings.ToLower(a.Text)
			for _, bad := range forbidden {
				if strings.Contains(low, bad) {
					t.Fatalf("OpSec leak %q in AnswerRecord.Text %q", bad, a.Text)
				}
			}
		}
		if probe != nil {
			if len(probe.ExfilLabel) > maxExfilLabelBytes {
				t.Fatalf("ExfilLabel exceeded 64B: %d", len(probe.ExfilLabel))
			}
			if probe.BytesRead != len(data) || probe.BytesWritten != len(resp) {
				t.Fatalf("byte count mismatch: read=%d/%d written=%d/%d", probe.BytesRead, len(data), probe.BytesWritten, len(resp))
			}
		}
	})
}

package sshdecoy

import (
	"bytes"
	"testing"
)

func BenchmarkSSHReadPacket(b *testing.B) {
	pkt := buildSSHPacket(openSSH76Payload)
	var rdr bytes.Reader

	b.ReportAllocs()
	b.ResetTimer()
	var sink int
	for i := 0; i < b.N; i++ {
		rdr.Reset(pkt)
		payload, n, err := ReadPacket(&rdr, MaxPacketBytes)
		if err != nil || len(payload) == 0 {
			b.Fatalf("ReadPacket failed: err=%v len=%d", err, len(payload))
		}
		sink = n
	}
	_ = sink
}

func BenchmarkSSHComputeHASSH(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	var sink string
	for i := 0; i < b.N; i++ {
		hash, _, err := ComputeHASSH(openSSH76Payload)
		if err != nil || hash != openSSH76ExpectedHash {
			b.Fatalf("ComputeHASSH failed: err=%v hash=%q", err, hash)
		}
		sink = hash
	}
	_ = sink
}

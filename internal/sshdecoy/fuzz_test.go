package sshdecoy

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func buildFuzzKexInit(lists [hasshNameListCount]string) []byte {
	var buf bytes.Buffer
	buf.WriteByte(msgKexInit)
	var cookie [16]byte
	for i := range cookie {
		cookie[i] = byte(i + 1)
	}
	buf.Write(cookie[:])
	var lenBuf [4]byte
	for _, s := range lists {
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		buf.Write(lenBuf[:])
		buf.WriteString(s)
	}
	return buf.Bytes()
}

func wrapFuzzSSHPacket(payload []byte, padLen byte) []byte {
	pktLen := uint32(1 + len(payload) + int(padLen))
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], pktLen)
	buf.Write(hdr[:])
	buf.WriteByte(padLen)
	buf.Write(payload)
	buf.Write(make([]byte, int(padLen)))
	return buf.Bytes()
}

func FuzzSSHReadPacketAndHASSH(f *testing.F) {
	validKex := buildFuzzKexInit([hasshNameListCount]string{
		"curve25519-sha256,diffie-hellman-group14-sha256",
		"ssh-ed25519,rsa-sha2-512",
		"chacha20-poly1305@openssh.com,aes128-ctr",
		"chacha20-poly1305@openssh.com,aes128-ctr",
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-256-etm@openssh.com",
		"none,zlib@openssh.com",
	})
	f.Add(wrapFuzzSSHPacket(validKex, 6))
	f.Add(validKex)
	f.Add(wrapFuzzSSHPacket([]byte{21, 0, 1, 2}, 4))
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0, 0})
	f.Add([]byte{0, 0, 0, 4, 4, 0, 0, 0})
	f.Add([]byte{0, 0, 0, 2, 1, 20})
	f.Add([]byte{20, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		payload, n, err := ReadPacket(bytes.NewReader(data), MaxPacketBytes)
		if n < 0 || n > MaxPacketBytes || n > len(data) {
			t.Fatalf("ReadPacket out-of-bounds rawBytesRead=%d (len=%d max=%d)", n, len(data), MaxPacketBytes)
		}
		if err == nil {
			if len(payload) == 0 {
				t.Fatal("ReadPacket returned empty payload without error")
			}
			hash, raw, herr := ComputeHASSH(payload)
			if herr == nil {
				if len(hash) != 32 || strings.Count(raw, ";") != 3 {
					t.Fatalf("unexpected HASSH from packet: hash=%q raw=%q", hash, raw)
				}
			}
		}

		// Also exercise ComputeHASSH directly on raw fuzz bytes.
		hash, raw, herr := ComputeHASSH(data)
		if herr == nil {
			if len(hash) != 32 || strings.Count(raw, ";") != 3 {
				t.Fatalf("unexpected direct HASSH: hash=%q raw=%q", hash, raw)
			}
		}
	})
}

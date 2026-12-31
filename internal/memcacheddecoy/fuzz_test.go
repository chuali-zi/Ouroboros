package memcacheddecoy

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

func FuzzMemcachedParser(f *testing.F) {
	f.Add([]byte("version\r\n"))
	f.Add([]byte("stats\r\n"))
	f.Add([]byte("stats settings\r\n"))
	f.Add([]byte("stats items\r\n"))
	f.Add([]byte("stats slabs\r\n"))
	f.Add([]byte("stats cachedump 1 0\r\n"))
	f.Add([]byte("lru_crawler metadump all\r\n"))
	f.Add([]byte("get session:northwind-ops:admin oauth:token:primary\r\n"))
	f.Add([]byte("gets jwt:signing:meta db:pool:creds api:gateway:secret\r\n"))
	f.Add([]byte("set client:sim-mc-c0000 0 60 12\r\nhello world!\r\n"))
	f.Add([]byte("add k1 0 30 0 noreply\r\n\r\n"))
	f.Add([]byte("replace k2 1 60 4\r\n\x00\r\n\xff\r\n"))
	f.Add([]byte("append k3 0 0 3\r\nabc\r\n"))
	f.Add([]byte("prepend k4 0 0 3 noreply\r\nxyz\r\n"))
	f.Add([]byte("cas k5 0 60 5 1001\r\nvalue\r\n"))
	f.Add([]byte("cas k5 0 60 5 1001 noreply\r\nvalue\r\n"))
	f.Add([]byte("delete session:cache:admin\r\n"))
	f.Add([]byte("delete k 0 noreply\r\n"))
	f.Add([]byte("incr counter 5\r\n"))
	f.Add([]byte("decr counter 10 noreply\r\n"))
	f.Add([]byte("touch k 300\r\n"))
	f.Add([]byte("flush_all 10 noreply\r\n"))
	f.Add([]byte("quit\r\n"))
	f.Add([]byte("unknown_cmd arg1 arg2\r\n"))
	f.Add([]byte("set big 0 60 16385\r\n"))
	f.Add([]byte("set big 0 60 99999999999999999999999\r\n"))
	f.Add([]byte("set neg 0 60 -1\r\n"))
	f.Add([]byte("set trunc 0 60 10\r\nabc"))
	f.Add([]byte("set badcrlf 0 60 3\r\nabcXX"))
	f.Add([]byte("get " + strings.Repeat("k ", MaxKeysPerGet+2) + "\r\n"))
	f.Add([]byte("get " + strings.Repeat("a", MaxKeyBytes+2) + "\r\n"))
	f.Add([]byte{0x80, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, '\n'})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, '\n'})
	f.Add([]byte("get foo\x00bar\r\n"))
	f.Add([]byte("\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\nversion\r\n"))
	f.Add([]byte{})

	const maxAllowedRead = (maxEmptyLines+1)*MaxLineBytes + MaxValueBytes + 2

	f.Fuzz(func(t *testing.T, data []byte) {
		br := bufio.NewReaderSize(bytes.NewReader(data), 4096)
		cmd, n, err := ReadCommand(br)
		if n < 0 || n > len(data) {
			t.Fatalf("ReadCommand out-of-bounds bytesRead=%d (len=%d)", n, len(data))
		}
		if n > maxAllowedRead {
			t.Fatalf("ReadCommand exceeded bounded read budget: %d > %d", n, maxAllowedRead)
		}
		if err == nil {
			if cmd.Name == "" {
				t.Fatal("ReadCommand returned nil error with empty command name")
			}
			if len(cmd.Key) > MaxKeyBytes {
				t.Fatalf("ReadCommand key length=%d > %d", len(cmd.Key), MaxKeyBytes)
			}
			if len(cmd.Keys) > MaxKeysPerGet {
				t.Fatalf("ReadCommand key count=%d > %d", len(cmd.Keys), MaxKeysPerGet)
			}
			for i, k := range cmd.Keys {
				if len(k) == 0 || len(k) > MaxKeyBytes {
					t.Fatalf("ReadCommand keys[%d] invalid length=%d", i, len(k))
				}
			}
			if cmd.Bytes < 0 || cmd.Bytes > MaxValueBytes {
				t.Fatalf("ReadCommand Bytes=%d out of [0,%d]", cmd.Bytes, MaxValueBytes)
			}
			if len(cmd.Value) > MaxValueBytes {
				t.Fatalf("ReadCommand Value len=%d > %d", len(cmd.Value), MaxValueBytes)
			}
		}
	})
}

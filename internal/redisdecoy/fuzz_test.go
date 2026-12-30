package redisdecoy

import (
	"bufio"
	"bytes"
	"testing"
)

func FuzzRedisRESPParser(f *testing.F) {
	f.Add(EncodeBulkArray([]string{"PING"}))
	f.Add(EncodeBulkArray([]string{"HELLO", "3", "AUTH", "default", "znk_abc123", "SETNAME", "fuzz-client"}))
	f.Add(EncodeBulkArray([]string{"GET", "api:token:gateway"}))
	f.Add(EncodeBulkArray([]string{"SCAN", "0", "MATCH", "session:*", "COUNT", "4"}))
	f.Add([]byte("PING\r\n"))
	f.Add([]byte("ECHO \"hello \\\"world\\\"\" 'single'\r\n"))
	f.Add([]byte("\r\n\r\n\r\nPING\n"))
	f.Add([]byte("\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\n\r\nPING\r\n"))
	f.Add([]byte("*0\r\n"))
	f.Add([]byte("*-1\r\n"))
	f.Add([]byte("*65\r\n$1\r\na\r\n"))
	f.Add([]byte("*9999999999999999999999\r\n"))
	f.Add([]byte("*1\r\n$999999999\r\n"))
	f.Add([]byte("*1\r\n$-1\r\n"))
	f.Add([]byte("*1\r\n$4\r\nPI"))
	f.Add([]byte("*1\r\n$4\r\nPINGXX"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, 0x0a})
	f.Add([]byte("PING\x00evil\r\n"))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		br := bufio.NewReaderSize(bytes.NewReader(data), 4096)
		args, n, err := ReadCommand(br)
		if n < 0 || n > len(data) {
			t.Fatalf("ReadCommand out-of-bounds bytesRead=%d (len=%d)", n, len(data))
		}
		if n > MaxTotalCommandBytes {
			t.Fatalf("ReadCommand exceeded MaxTotalCommandBytes: bytesRead=%d > %d", n, MaxTotalCommandBytes)
		}
		if err == nil {
			if len(args) == 0 || len(args) > MaxArgs {
				t.Fatalf("ReadCommand invalid arg count=%d (max=%d)", len(args), MaxArgs)
			}
			for i, arg := range args {
				if len(arg) > MaxBulkBytes {
					t.Fatalf("ReadCommand arg[%d] exceeded MaxBulkBytes: %d > %d", i, len(arg), MaxBulkBytes)
				}
			}
		}
	})
}

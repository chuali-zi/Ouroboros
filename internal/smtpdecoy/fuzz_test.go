package smtpdecoy

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func FuzzSMTPWireParser(f *testing.F) {
	f.Add([]byte("EHLO client.example.internal\r\n"))
	f.Add([]byte("HELO workstation\r\n"))
	f.Add([]byte("AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00svc-clearing\x00znk_0123456789abcdefghijklmnopqrstuvwxyz")) + "\r\n"))
	f.Add([]byte("AUTH PLAIN\r\n"))
	f.Add([]byte("AUTH LOGIN\r\n"))
	f.Add([]byte("MAIL FROM:<sender@example.com> SIZE=1024 BODY=8BITMIME\r\n"))
	f.Add([]byte("MAIL FROM:<>\r\n"))
	f.Add([]byte("RCPT TO:<ops@zenith-pay.internal>\r\n"))
	f.Add([]byte("VRFY postmaster\r\n"))
	f.Add([]byte("EXPN ops-team\r\n"))
	f.Add([]byte("STARTTLS\r\n"))
	f.Add([]byte("DATA\r\n"))
	f.Add([]byte("RSET\r\n"))
	f.Add([]byte("NOOP\r\n"))
	f.Add([]byte("HELP\r\n"))
	f.Add([]byte("QUIT\r\n"))
	f.Add([]byte("\r\n"))
	f.Add([]byte("NOOP\n"))
	f.Add([]byte("NOOP\r\r\n"))
	f.Add([]byte("EHLO bad\x00host\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01, 0x00, '\n'})
	f.Add([]byte("Subject: fuzz\r\n\r\n..dot\r\n.\r\n"))
	f.Add([]byte(".\r\n"))
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte("zid\x00cid\x00pwd"))))
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte("a\x00b\x00c\x00d"))))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		// 1. Bounded ReadLine + ParseCommand + envelope parsing.
		br := bufio.NewReaderSize(bytes.NewReader(data), 4096)
		line, n, err := ReadLine(br)
		if n < 0 || n > len(data) {
			t.Fatalf("ReadLine out-of-bounds bytesRead=%d (len=%d)", n, len(data))
		}
		if n > MaxLineBytes {
			t.Fatalf("ReadLine exceeded MaxLineBytes: %d > %d", n, MaxLineBytes)
		}
		if err == nil {
			if len(line) > MaxLineBytes {
				t.Fatalf("ReadLine returned line len=%d > MaxLineBytes", len(line))
			}
			if strings.ContainsAny(line, "\r\n\x00") {
				t.Fatalf("ReadLine leaked forbidden framing byte in %q", line)
			}
			verb, arg := ParseCommand(line)
			if verb != strings.ToUpper(verb) || strings.ContainsAny(verb, " \t\r\n") {
				t.Fatalf("ParseCommand invalid verb=%q from %q", verb, line)
			}
			switch verb {
			case "MAIL":
				_, _ = parseEnvelopePath(arg, "FROM", true)
			case "RCPT":
				_, _ = parseEnvelopePath(arg, "TO", false)
			case "AUTH":
				_, initResp := splitFirstSpace(arg)
				_, _, _, _ = DecodeAuthPlain(initResp)
			}
		}

		// 2. Direct DecodeAuthPlain and ParseCommand fuzzing on bounded slice.
		rawStr := string(data)
		if len(rawStr) <= MaxLineBytes*2 {
			_, _ = ParseCommand(rawStr)
			zid, cid, pwd, ok := DecodeAuthPlain(rawStr)
			if ok {
				if cid == "" && pwd == "" {
					t.Fatalf("DecodeAuthPlain returned ok=true with empty authcid and passwd")
				}
				if strings.IndexByte(zid, 0) >= 0 || strings.IndexByte(cid, 0) >= 0 || strings.IndexByte(pwd, 0) >= 0 {
					t.Fatalf("DecodeAuthPlain returned embedded NUL byte")
				}
			}
		}

		// 3. Zero-allocation streaming DATA blackhole parser.
		dbr := bufio.NewReaderSize(bytes.NewReader(data), 4096)
		dataBytes, wireBytes, derr := readDataBlackhole(dbr, MaxDataBytes)
		if wireBytes < 0 || wireBytes > len(data) {
			t.Fatalf("readDataBlackhole out-of-bounds wireBytes=%d (len=%d)", wireBytes, len(data))
		}
		if wireBytes > MaxDataBytes+3 {
			t.Fatalf("readDataBlackhole exceeded MaxDataBytes+3: %d", wireBytes)
		}
		if derr == nil && (dataBytes < 0 || dataBytes > MaxDataBytes) {
			t.Fatalf("readDataBlackhole invalid dataBytes=%d", dataBytes)
		}
	})
}

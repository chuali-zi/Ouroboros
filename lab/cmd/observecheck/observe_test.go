package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReportComparison(t *testing.T) {
	want := report{Header: pinned[0], Footer: footer{"eof", 4, "synthetic"}, Summary: summary{Phase: "open", Plans: 1, Other: 2, Silent: 1},
		Rows: []row{{Line: 4, Event: "plan"}}, Chains: []chain{}}
	body, e := json.Marshal(want)
	if e != nil {
		t.Fatal(e)
	}
	valid := append(body, '\n')
	if e := compareReport(valid, want); e != nil {
		t.Fatal(e)
	}
	for i, bad := range [][]byte{
		nil, body, append(bytes.Clone(valid), '\n'),
		bytes.Replace(valid, []byte(`"line":4`), []byte(`"line":3`), 1),
		bytes.Replace(valid, []byte(`"plans":1`), []byte(`"plans":2`), 1),
		bytes.Replace(valid, []byte(`"event":"plan"`), []byte(`"event":"plan","extra":false`), 1),
		bytes.Replace(valid, []byte(`"chains":[]`), []byte(`"chains":[{}]`), 1),
	} {
		if compareReport(bad, want) == nil {
			t.Fatal("accepted invalid report", i)
		}
	}
}

func TestPrivacyAndFileLayout(t *testing.T) {
	for _, marker := range []string{"OBS_CLIENT_A", "OBS_ID_01", "OBS_META_RED", "OBS_ORIGIN_TEXT", "OBS_PATH_X", "clientInfo", "_meta", "矿区设备巡检台"} {
		if checkPrivacy([]byte("sample "+marker)) == nil {
			t.Fatal("missed marker", marker)
		}
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "session-test")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("events.jsonl", "{}\n")
	write("report.html", "<html>local</html>")
	_, data, _, e := outputPair(parent)
	if e != nil {
		t.Fatal(e)
	}
	if compareTrace(data, []byte("{}")) == nil || compareTrace(data, []byte("{ }\n")) == nil {
		t.Fatal("accepted changed trace bytes")
	}
	write("report.html", "<html>OBS_PRIVATE_VALUE</html>")
	if _, _, _, e = outputPair(parent); e == nil {
		t.Fatal("accepted marker in HTML")
	}
	write("report.html", "<html>local</html>")
	write("extra.txt", "extra")
	if _, _, _, e = outputPair(parent); e == nil {
		t.Fatal("accepted additional saved file")
	}
}

func TestPairChangesOnlyClientFields(t *testing.T) {
	count := 0
	for _, s := range cases() {
		if !s.varyClient {
			continue
		}
		count++
		first, e := s.input(versions[0], "PRIMARY")
		if e != nil {
			t.Fatal(e)
		}
		second, e := s.input(versions[0], "SECONDARY")
		if e != nil {
			t.Fatal(e)
		}
		if bytes.Equal(first, second) || !bytes.Equal(bytes.ReplaceAll(first, []byte("PRIMARY"), []byte("SECONDARY")), second) {
			t.Fatal("incorrect metadata control")
		}
	}
	if count != 1 {
		t.Fatal("expected one metadata control")
	}
}

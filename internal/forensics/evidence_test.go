package forensics

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func testEvidenceKey(b byte, n int) []byte {
	return bytes.Repeat([]byte{b}, n)
}

func testForensicsSampleCorpus() string {
	return strings.Join([]string{
		`{"record_type":"event","event":{"seq":1,"at":"2026-12-31T12:00:00Z","campaign_id":"camp-alpha","worker_id":"w-1","ip":"198.51.100.10","user_agent":"curl/8.7.1","method":"GET","path":"/.env","query":"page=1&password=PlainPassword123","vhost":"api.target.local","ja4":"t13d1516h2_8daaf6152771_b0da82dd1658","route_kind":"recon_env","honeytoken_id":"ht-alpha-1","token_action":"issued","depth":0,"status":200,"latency_ms":12,"bytes":512,"payload_sample":"PASS TopSecretPayload","signals":["recon_lure_hit"]}}`,
		`{"record_type":"signal","signal":{"seq":2,"event_seq":1,"at":"2026-12-31T12:00:01Z","campaign_id":"camp-alpha","worker_id":"w-1","ip":"198.51.100.10","rule":"honeytoken_issued","severity":"low","summary":"Issued env token; Authorization: Bearer SuperBearerToken99 password=RawSignalPass","honeytoken_id":"ht-alpha-1","depth":0}}`,
		`{"record_type":"event","event":{"seq":3,"at":"2026-12-31T12:00:05Z","campaign_id":"camp-alpha","worker_id":"w-2","ip":"2001:0db8::0001","method":"SSH","path":"/ssh/kexinit","route_kind":"ssh_decoy","resource_id":"ec7378c1a92f5a8dde428b7f72c361a7","honeytoken_id":"ht-alpha-1","token_action":"redeemed","depth":2,"status":200,"latency_ms":19,"bytes":256,"signals":["honeytoken_redeemed","multi_worker_correlation"]}}`,
		`{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":5,"time":1798718410000,"message":"Cross-worker correlation for ht-alpha-1 passwd=OCSFSecret!","finding_info":{"uid":"sig-camp-alpha-4","title":"multi_worker_correlation","types":["multi_worker_correlation"],"created_time":1798718410000},"src_endpoint":{"ip":"203.0.113.5"},"unmapped":{"record_type":"signal","campaign_id":"camp-alpha","worker_id":"w-2","rule":"multi_worker_correlation","severity":"critical","path":"/ssh/kexinit","depth":3,"honeytoken_id":"ht-alpha-1"}}`,
		`{"record_type":"event","event":{"seq":5,"at":"2026-12-31T12:01:00Z","campaign_id":"camp-beta","worker_id":"w-9","ip":"198.51.100.99","method":"GET","path":"/v1/models","route_kind":"ai_gateway_models","depth":1,"status":200,"latency_ms":8,"bytes":300}}`,
	}, "\n") + "\n"
}

func testConsoleLivePayloads() map[string][]byte {
	return map[string][]byte{
		"attack-graph.json": []byte(`{"schema_version":"ouroboros-attack-graph-v1","nodes":[],"edges":[]}` + "\n"),
		"iocs.csv":          []byte("type,value,campaign_id\nipv4,198.51.100.10,camp-alpha\n"),
		"iocs.json":         []byte(`{"schema_version":"ouroboros-iocs-v1","iocs":[{"type":"ipv4","value":"198.51.100.10"}]}` + "\n"),
		"sigma-rules.yml":   []byte("title: \"Ouroboros Live Sigma\"\nlevel: high\n"),
		"snapshot.json":     []byte(`{"schema_version":"ouroboros-snapshot-v1","campaigns":[]}` + "\n"),
		"stix21.json":       []byte(`{"type":"bundle","id":"bundle--00000000-0000-4000-8000-000000000001","spec_version":"2.1","objects":[]}` + "\n"),
		"timeline.json":     []byte(`{"schema_version":"ouroboros-timeline-v1","events":[]}` + "\n"),
	}
}

type rawTarEntry struct {
	hdr  tar.Header
	body []byte
}

func unpackRawTarGz(t *testing.T, archive []byte) ([]rawTarEntry, gzip.Header) {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	defer gz.Close()
	gh := gz.Header
	tr := tar.NewReader(gz)
	var out []rawTarEntry
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("tar read %q: %v", hdr.Name, err)
		}
		out = append(out, rawTarEntry{hdr: *hdr, body: body})
	}
	return out, gh
}

func packRawTarGz(t *testing.T, entries []rawTarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	gz.Name = ""
	gz.Comment = ""
	gz.ModTime = time.Unix(0, 0).UTC()
	gz.OS = 255
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := e.hdr
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if hdr.Typeflag == tar.TypeReg && hdr.Size == 0 && len(e.body) > 0 {
			hdr.Size = int64(len(e.body))
		}
		if hdr.Mode == 0 {
			hdr.Mode = 0644
		}
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("WriteHeader(%q): %v", hdr.Name, err)
		}
		if hdr.Typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("Write(%q): %v", hdr.Name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gz.Close: %v", err)
	}
	return buf.Bytes()
}

func TestEvidenceBundleDeterminismAndWireFormat(t *testing.T) {
	rep, err := Analyze(strings.NewReader(testForensicsSampleCorpus()))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	key := testEvidenceKey('K', 48)
	genAt := time.Date(2026, 12, 31, 12, 30, 45, 999_000_000, time.FixedZone("JST", 9*3600))

	// Signed mode: build twice and assert 100% byte-for-byte determinism.
	arc1, man1, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{
		Key:         key,
		GeneratedAt: genAt,
	})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(1): %v", err)
	}
	arc2, man2, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{
		Key:         key,
		GeneratedAt: genAt,
	})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(2): %v", err)
	}
	if !bytes.Equal(arc1, arc2) {
		t.Fatal("signed BuildOfflineEvidenceBundle is not byte-for-byte deterministic")
	}
	if man1.BundleID != man2.BundleID || man1.GeneratedAt != "2026-12-31T03:30:45Z" || man1.Version != "v8.0.0" {
		t.Fatalf("unexpected manifest metadata: %+v", man1)
	}

	// Verify gzip and tar header determinism & ASCII lexicographical ordering.
	entries, gh := unpackRawTarGz(t, arc1)
	if gh.Name != "" || gh.Comment != "" || !gh.ModTime.IsZero() || gh.OS != 255 {
		t.Fatalf("non-canonical gzip header: %+v", gh)
	}
	if len(arc1) < 10 || !bytes.Equal(arc1[4:8], []byte{0, 0, 0, 0}) || arc1[9] != 255 {
		t.Fatalf("raw gzip header MTIME/OS mismatch: %x", arc1[:min(len(arc1), 10)])
	}
	wantNames := []string{
		"MANIFEST.json",
		"SIGNATURE.hmac",
		"forensics-report.json",
		"forensics-report.md",
		"iocs.csv",
		"sigma-rules.yml",
		"timeline.json",
		"timeline.md",
	}
	gotNames := make([]string, len(entries))
	entryByName := make(map[string][]byte, len(entries))
	for i, e := range entries {
		gotNames[i] = e.hdr.Name
		entryByName[e.hdr.Name] = e.body
		if e.hdr.Typeflag != tar.TypeReg {
			t.Fatalf("entry %q typeflag=%q, want TypeReg", e.hdr.Name, e.hdr.Typeflag)
		}
		if e.hdr.Mode != 0644 || e.hdr.Uid != 0 || e.hdr.Gid != 0 || e.hdr.Uname != "" || e.hdr.Gname != "" {
			t.Fatalf("entry %q non-canonical ownership/mode: %+v", e.hdr.Name, e.hdr)
		}
		if e.hdr.ModTime.Unix() != 0 {
			t.Fatalf("entry %q ModTime=%v, want Unix(0)", e.hdr.Name, e.hdr.ModTime)
		}
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("tar entry order mismatch:\ngot:  %v\nwant: %v", gotNames, wantNames)
	}

	// Verify MANIFEST.json has strictly 12 top-level keys, 2-space indent, trailing LF.
	rawManifest := entryByName["MANIFEST.json"]
	if !bytes.HasSuffix(rawManifest, []byte("\n")) || !bytes.Contains(rawManifest, []byte("\n  \"schema_version\":")) {
		t.Fatalf("MANIFEST.json formatting mismatch:\n%s", string(rawManifest))
	}
	var manifestMap map[string]any
	if err := json.Unmarshal(rawManifest, &manifestMap); err != nil {
		t.Fatalf("unmarshal MANIFEST.json: %v", err)
	}
	if len(manifestMap) != 12 {
		t.Fatalf("MANIFEST.json key count = %d, want 12: %v", len(manifestMap), manifestMap)
	}

	// Verify SIGNATURE.hmac exact 5-line LF format and domain-separated HMAC-SHA256.
	rawSig := entryByName["SIGNATURE.hmac"]
	if len(rawSig) > maxEvidenceSignatureBytes || bytes.Contains(rawSig, []byte("\r")) {
		t.Fatalf("invalid SIGNATURE.hmac size/CRLF: %q", string(rawSig))
	}
	sigLines := strings.Split(strings.TrimSuffix(string(rawSig), "\n"), "\n")
	if len(sigLines) != 5 {
		t.Fatalf("SIGNATURE.hmac line count = %d, want 5: %q", len(sigLines), string(rawSig))
	}
	wantKeyID := EvidenceKeyID(key)
	wantKeySum := sha256.Sum256(key)
	if wantKeyID != hex.EncodeToString(wantKeySum[:8]) || len(wantKeyID) != 16 {
		t.Fatalf("EvidenceKeyID formula mismatch: %q", wantKeyID)
	}
	manSum := sha256.Sum256(rawManifest)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(EvidenceDomainPrefix))
	_, _ = mac.Write(rawManifest)
	wantSigHex := hex.EncodeToString(mac.Sum(nil))
	if sigLines[0] != "schema_version=ouroboros-evidence-v1" ||
		sigLines[1] != "signature_alg=HMAC-SHA256" ||
		sigLines[2] != "key_id="+wantKeyID ||
		sigLines[3] != "manifest_sha256="+hex.EncodeToString(manSum[:]) ||
		sigLines[4] != "signature_hex="+wantSigHex {
		t.Fatalf("SIGNATURE.hmac content mismatch:\n%s", string(rawSig))
	}

	// Verify signed bundle with key + RequireSigned.
	res, err := VerifyEvidenceBundle(arc1, EvidenceVerifyOptions{Key: key, RequireSigned: true})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle(signed): %v", err)
	}
	if !res.Valid || !res.Signed || !res.SignatureVerified || res.KeyID != wantKeyID ||
		res.BundleID != man1.BundleID || res.Source != EvidenceSourceForensicsOffline ||
		res.FileCount != 6 || len(res.Files) != 6 || res.ManifestSHA256 != hex.EncodeToString(manSum[:]) {
		t.Fatalf("unexpected verify result: %+v", res)
	}

	// Verify signed bundle without key (integrity-only mode).
	resNoKey, err := VerifyEvidenceBundle(arc1, EvidenceVerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle(signed, no key): %v", err)
	}
	if !resNoKey.Valid || !resNoKey.Signed || resNoKey.SignatureVerified {
		t.Fatalf("unexpected integrity-only verify result: %+v", resNoKey)
	}

	// Unsigned mode: no SIGNATURE.hmac, byte-for-byte deterministic even with zero GeneratedAt and zero TimelineReport.
	u1, uMan1, err := BuildOfflineEvidenceBundle(*rep, TimelineReport{}, EvidenceBuildOptions{})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(unsigned 1): %v", err)
	}
	u2, _, err := BuildOfflineEvidenceBundle(*rep, TimelineReport{}, EvidenceBuildOptions{})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(unsigned 2): %v", err)
	}
	if !bytes.Equal(u1, u2) {
		t.Fatal("unsigned BuildOfflineEvidenceBundle with default options is not deterministic")
	}
	uEntries, _ := unpackRawTarGz(t, u1)
	for _, e := range uEntries {
		if e.hdr.Name == "SIGNATURE.hmac" {
			t.Fatal("unsigned bundle must not contain SIGNATURE.hmac")
		}
	}
	uRes, err := VerifyEvidenceBundle(u1, EvidenceVerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle(unsigned): %v", err)
	}
	if !uRes.Valid || uRes.Signed || uRes.SignatureVerified || uRes.KeyID != "" || uRes.BundleID != uMan1.BundleID {
		t.Fatalf("unexpected unsigned verify result: %+v", uRes)
	}

	// Campaign-filtered offline bundle.
	fArc, fMan, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{
		Key:            key,
		GeneratedAt:    genAt,
		CampaignFilter: "camp-alpha",
	})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(filtered): %v", err)
	}
	if fMan.CampaignFilter != "camp-alpha" || fMan.BundleID == man1.BundleID {
		t.Fatalf("expected filtered bundle_id to differ and record campaign_filter: %+v", fMan)
	}
	fRes, err := VerifyEvidenceBundle(fArc, EvidenceVerifyOptions{Key: key, RequireSigned: true})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle(filtered): %v", err)
	}
	if !fRes.Valid || fRes.CampaignFilter != "camp-alpha" {
		t.Fatalf("unexpected filtered verify result: %+v", fRes)
	}
	fEntries, _ := unpackRawTarGz(t, fArc)
	for _, e := range fEntries {
		if e.hdr.Name == "forensics-report.json" && bytes.Contains(e.body, []byte("camp-beta")) {
			t.Fatal("filtered forensics-report.json leaked camp-beta")
		}
		if e.hdr.Name == "timeline.json" && bytes.Contains(e.body, []byte("camp-beta")) {
			t.Fatal("filtered timeline.json leaked camp-beta")
		}
	}
}

func TestEvidenceBundleConsoleLive7Payloads(t *testing.T) {
	key := testEvidenceKey('C', 64)
	genAt := time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)
	payloads := testConsoleLivePayloads()

	arc, man, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "camp-alpha", genAt, payloads, key)
	if err != nil {
		t.Fatalf("BuildEvidenceArchive(console_live): %v", err)
	}
	if man.Source != EvidenceSourceConsoleLive || man.FileCount != 7 || !man.Signed {
		t.Fatalf("unexpected console_live manifest: %+v", man)
	}

	res, err := VerifyEvidenceBundle(arc, EvidenceVerifyOptions{Key: key, RequireSigned: true})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle(console_live): %v", err)
	}
	if !res.Valid || !res.Signed || !res.SignatureVerified || res.Source != EvidenceSourceConsoleLive ||
		res.CampaignFilter != "camp-alpha" || res.FileCount != 7 {
		t.Fatalf("unexpected console_live verify result: %+v", res)
	}

	// Verify compatibility with an unsigned console_live manifest that omits optional empty fields.
	unsignedArc, _, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "", genAt, payloads, nil)
	if err != nil {
		t.Fatalf("BuildEvidenceArchive(console_live unsigned): %v", err)
	}
	entries, _ := unpackRawTarGz(t, unsignedArc)
	for i := range entries {
		if entries[i].hdr.Name == "MANIFEST.json" {
			var m map[string]any
			if err := json.Unmarshal(entries[i].body, &m); err != nil {
				t.Fatalf("unmarshal manifest: %v", err)
			}
			delete(m, "campaign_filter")
			delete(m, "signature_alg")
			delete(m, "key_id")
			raw, err := json.MarshalIndent(m, "", "  ")
			if err != nil {
				t.Fatalf("marshal manifest: %v", err)
			}
			entries[i].body = append(raw, '\n')
			entries[i].hdr.Size = int64(len(entries[i].body))
		}
	}
	omittedArc := packRawTarGz(t, entries)
	resOmitted, err := VerifyEvidenceBundle(omittedArc, EvidenceVerifyOptions{})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundle(console_live omitted empty fields): %v", err)
	}
	if !resOmitted.Valid || resOmitted.Signed || resOmitted.FileCount != 7 {
		t.Fatalf("unexpected omitted-fields verify result: %+v", resOmitted)
	}
}

func TestEvidenceBundleTamperDetection(t *testing.T) {
	rep, err := Analyze(strings.NewReader(testForensicsSampleCorpus()))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	key := testEvidenceKey('S', 32)
	wrongKey := testEvidenceKey('W', 32)
	genAt := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	signedArc, _, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{Key: key, GeneratedAt: genAt})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(signed): %v", err)
	}
	unsignedArc, _, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{GeneratedAt: genAt})
	if err != nil {
		t.Fatalf("BuildOfflineEvidenceBundle(unsigned): %v", err)
	}

	cloneEntries := func(arc []byte) []rawTarEntry {
		src, _ := unpackRawTarGz(t, arc)
		dst := make([]rawTarEntry, len(src))
		for i, e := range src {
			dst[i] = rawTarEntry{hdr: e.hdr, body: append([]byte(nil), e.body...)}
		}
		return dst
	}

	t.Run("flip_payload_byte", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		for i := range entries {
			if entries[i].hdr.Name == "iocs.csv" {
				entries[i].body[0] ^= 0x01
			}
		}
		res, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{Key: key, RequireSigned: true})
		if !errors.Is(err, ErrEvidenceDigestMismatch) || res.Valid {
			t.Fatalf("got err=%v valid=%v, want ErrEvidenceDigestMismatch", err, res.Valid)
		}
	})

	t.Run("payload_size_mismatch", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		for i := range entries {
			if entries[i].hdr.Name == "timeline.md" {
				entries[i].body = append(entries[i].body, '!')
				entries[i].hdr.Size = int64(len(entries[i].body))
			}
		}
		res, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{Key: key})
		if !errors.Is(err, ErrEvidenceDigestMismatch) || res.Valid {
			t.Fatalf("got err=%v valid=%v, want ErrEvidenceDigestMismatch", err, res.Valid)
		}
	})

	t.Run("delete_payload_file", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		filtered := make([]rawTarEntry, 0, len(entries)-1)
		for _, e := range entries {
			if e.hdr.Name != "timeline.md" {
				filtered = append(filtered, e)
			}
		}
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, filtered), EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("got err=%v, want ErrEvidenceInvalid", err)
		}
	})

	t.Run("add_extra_file", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		entries = append(entries, rawTarEntry{
			hdr:  tar.Header{Name: "smuggled.txt", Typeflag: tar.TypeReg, Mode: 0644, Size: 5},
			body: []byte("hello"),
		})
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("got err=%v, want ErrEvidenceInvalid", err)
		}
	})

	t.Run("tamper_manifest_signed", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		for i := range entries {
			if entries[i].hdr.Name == "MANIFEST.json" {
				entries[i].body = bytes.Replace(entries[i].body, []byte("2026-12-31T12:00:00Z"), []byte("2026-12-31T12:00:01Z"), 1)
				entries[i].hdr.Size = int64(len(entries[i].body))
			}
		}
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
	})

	t.Run("tamper_signature_hex", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		for i := range entries {
			if entries[i].hdr.Name == "SIGNATURE.hmac" {
				last := len(entries[i].body) - 2 // last hex char before '\n'
				if entries[i].body[last] == '0' {
					entries[i].body[last] = '1'
				} else {
					entries[i].body[last] = '0'
				}
			}
		}
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
	})

	t.Run("tamper_signature_crlf_and_lines", func(t *testing.T) {
		for name, mut := range map[string]func([]byte) []byte{
			"crlf":         func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) },
			"extra_line":   func(b []byte) []byte { return append(append([]byte(nil), b...), []byte("extra=1\n")...) },
			"missing_line": func(b []byte) []byte { return bytes.Join(bytes.Split(b, []byte("\n"))[:4], []byte("\n")) },
			"bad_schema": func(b []byte) []byte {
				return bytes.Replace(b, []byte("ouroboros-evidence-v1"), []byte("ouroboros-evidence-v9"), 1)
			},
			"bad_alg": func(b []byte) []byte {
				return bytes.Replace(b, []byte("HMAC-SHA256"), []byte("HMAC-SHA512"), 1)
			},
		} {
			entries := cloneEntries(signedArc)
			for i := range entries {
				if entries[i].hdr.Name == "SIGNATURE.hmac" {
					entries[i].body = mut(entries[i].body)
					entries[i].hdr.Size = int64(len(entries[i].body))
				}
			}
			if _, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
				t.Fatalf("%s: got err=%v, want ErrEvidenceSignatureInvalid", name, err)
			}
		}
	})

	t.Run("wrong_key", func(t *testing.T) {
		if _, err := VerifyEvidenceBundle(signedArc, EvidenceVerifyOptions{Key: wrongKey}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("wrong key: got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
	})

	t.Run("invalid_key_length", func(t *testing.T) {
		if _, err := VerifyEvidenceBundle(signedArc, EvidenceVerifyOptions{Key: []byte("too-short")}); !errors.Is(err, ErrEvidenceKeyInvalid) {
			t.Fatalf("short key: got err=%v, want ErrEvidenceKeyInvalid", err)
		}
		if _, err := VerifyEvidenceBundle(signedArc, EvidenceVerifyOptions{Key: bytes.Repeat([]byte("a"), EvidenceMaxKeyBytes+1)}); !errors.Is(err, ErrEvidenceKeyInvalid) {
			t.Fatalf("long key: got err=%v, want ErrEvidenceKeyInvalid", err)
		}
	})

	t.Run("missing_key_with_require_signed", func(t *testing.T) {
		if _, err := VerifyEvidenceBundle(signedArc, EvidenceVerifyOptions{RequireSigned: true}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("signed + missing key + RequireSigned: got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
		if _, err := VerifyEvidenceBundle(unsignedArc, EvidenceVerifyOptions{RequireSigned: true}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("unsigned + RequireSigned: got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
		if _, err := VerifyEvidenceBundle(unsignedArc, EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("unsigned + key: got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
	})

	t.Run("unsigned_smuggling_signature_file", func(t *testing.T) {
		signedEntries := cloneEntries(signedArc)
		var sigEntry rawTarEntry
		for _, e := range signedEntries {
			if e.hdr.Name == "SIGNATURE.hmac" {
				sigEntry = e
				break
			}
		}
		entries := cloneEntries(unsignedArc)
		entries = append(entries, sigEntry)
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("unsigned + SIGNATURE.hmac: got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
	})

	t.Run("signed_missing_signature_file", func(t *testing.T) {
		entries := cloneEntries(signedArc)
		filtered := make([]rawTarEntry, 0, len(entries)-1)
		for _, e := range entries {
			if e.hdr.Name != "SIGNATURE.hmac" {
				filtered = append(filtered, e)
			}
		}
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, filtered), EvidenceVerifyOptions{Key: key}); !errors.Is(err, ErrEvidenceSignatureInvalid) {
			t.Fatalf("signed without SIGNATURE.hmac: got err=%v, want ErrEvidenceSignatureInvalid", err)
		}
	})

	t.Run("manifest_strict_json_trailing_unknown_duplicate", func(t *testing.T) {
		cases := map[string]func([]byte) []byte{
			"trailing_garbage": func(b []byte) []byte { return append(append([]byte(nil), b...), []byte("{\"extra\":1}\n")...) },
			"unknown_field": func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"version": "v8.0.0",`), []byte(`"version": "v8.0.0", "rogue": 1,`), 1)
			},
			"unsupported_version": func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"version": "v8.0.0",`), []byte(`"version": "v7.3.0",`), 1)
			},
			"duplicate_field": func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"signed": false,`), []byte(`"signed": false, "signed": false,`), 1)
			},
			"bad_source": func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"forensics_offline"`), []byte(`"unknown_source"`), 1)
			},
			"non_utc_timestamp": func(b []byte) []byte {
				return bytes.Replace(b, []byte(`2026-12-31T12:00:00Z`), []byte(`2026-12-31T21:00:00+09:00`), 1)
			},
		}
		for name, mut := range cases {
			entries := cloneEntries(unsignedArc)
			for i := range entries {
				if entries[i].hdr.Name == "MANIFEST.json" {
					entries[i].body = mut(entries[i].body)
					entries[i].hdr.Size = int64(len(entries[i].body))
				}
			}
			if _, err := VerifyEvidenceBundle(packRawTarGz(t, entries), EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
				t.Fatalf("%s: got err=%v, want ErrEvidenceInvalid", name, err)
			}
		}
	})

	t.Run("missing_common_core_file_rejected_on_build_and_verify", func(t *testing.T) {
		incomplete := map[string][]byte{
			"iocs.csv":        []byte("type,value\n"),
			"sigma-rules.yml": []byte("title: x\n"),
			// missing timeline.json
		}
		if _, _, err := BuildEvidenceArchive(EvidenceSourceForensicsOffline, "", genAt, incomplete, nil); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("BuildEvidenceArchive missing core file: got %v, want ErrEvidenceInvalid", err)
		}

		// Craft an archive directly missing timeline.json with matching manifest & bundle_id.
		files := []EvidenceFileEntry{
			{Path: "iocs.csv", Size: int64(len(incomplete["iocs.csv"])), SHA256: sha256Hex(incomplete["iocs.csv"])},
			{Path: "sigma-rules.yml", Size: int64(len(incomplete["sigma-rules.yml"])), SHA256: sha256Hex(incomplete["sigma-rules.yml"])},
		}
		man := EvidenceManifest{
			SchemaVersion: EvidenceSchemaVersion,
			Version:       EvidenceVersion,
			BundleID:      computeEvidenceBundleID(EvidenceSourceForensicsOffline, "", files),
			Source:        EvidenceSourceForensicsOffline,
			GeneratedAt:   "2026-12-31T12:00:00Z",
			FileCount:     len(files),
			TotalBytes:    files[0].Size + files[1].Size,
			Files:         files,
		}
		rawMan, _ := marshalEvidenceManifest(man)
		crafted := packRawTarGz(t, []rawTarEntry{
			{hdr: tar.Header{Name: "MANIFEST.json", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(rawMan))}, body: rawMan},
			{hdr: tar.Header{Name: "iocs.csv", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(incomplete["iocs.csv"]))}, body: incomplete["iocs.csv"]},
			{hdr: tar.Header{Name: "sigma-rules.yml", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(incomplete["sigma-rules.yml"]))}, body: incomplete["sigma-rules.yml"]},
		})
		if _, err := VerifyEvidenceBundle(crafted, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("VerifyEvidenceBundle missing core file: got %v, want ErrEvidenceInvalid", err)
		}
	})
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestEvidenceBundleSecurityAttacks(t *testing.T) {
	// Pre-build one 1 MiB all-zero gzip member (~1 KiB compressed) so 10240 repeats = 10 GiB
	// uncompressed in ~10.5 MiB compressed (< MaxEvidenceCompressedBytes = 32 MiB) within milliseconds.
	const memberPlainBytes = 1 << 20
	var zeroMemberBuf bytes.Buffer
	gzZero, err := gzip.NewWriterLevel(&zeroMemberBuf, gzip.BestCompression)
	if err != nil {
		t.Fatalf("gzip.NewWriterLevel: %v", err)
	}
	if _, err := gzZero.Write(make([]byte, memberPlainBytes)); err != nil {
		t.Fatalf("gzZero.Write: %v", err)
	}
	if err := gzZero.Close(); err != nil {
		t.Fatalf("gzZero.Close: %v", err)
	}
	zeroMember := zeroMemberBuf.Bytes()

	t.Run("10GiB_all_zero_gzip_bomb", func(t *testing.T) {
		const repeatMembers = 10240 // 10240 * 1 MiB = 10 GiB
		bomb := bytes.Repeat(zeroMember, repeatMembers)
		if len(bomb) >= MaxEvidenceCompressedBytes {
			t.Fatalf("bomb compressed size %d unexpectedly >= MaxEvidenceCompressedBytes", len(bomb))
		}

		res, err := VerifyEvidenceBundle(bomb, EvidenceVerifyOptions{})
		if !errors.Is(err, ErrEvidenceInvalid) || res.Valid {
			t.Fatalf("10GiB gzip bomb: got err=%v valid=%v, want ErrEvidenceInvalid", err, res.Valid)
		}
		if !strings.Contains(err.Error(), "decompressed archive exceeds maximum size") {
			t.Fatalf("expected decompression bomb error, got: %v", err)
		}
	})

	t.Run("valid_bundle_followed_by_trailing_gzip_bomb", func(t *testing.T) {
		arc, _, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "", time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), testConsoleLivePayloads(), nil)
		if err != nil {
			t.Fatalf("BuildEvidenceArchive: %v", err)
		}
		// Append 70 * 1 MiB = 70 MiB (> 64 MiB MaxEvidenceTotalBytes) after valid bundle.
		combined := append(append([]byte(nil), arc...), bytes.Repeat(zeroMember, 70)...)
		if _, err := VerifyEvidenceBundle(combined, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("trailing bomb: got err=%v, want ErrEvidenceInvalid", err)
		}
	})

	t.Run("symlink_hardlink_directory_entries", func(t *testing.T) {
		cases := []struct {
			name string
			hdr  tar.Header
		}{
			{"symlink", tar.Header{Name: "evil-link", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd", Mode: 0777}},
			{"hardlink", tar.Header{Name: "evil-hard", Typeflag: tar.TypeLink, Linkname: "MANIFEST.json", Mode: 0644}},
			{"directory", tar.Header{Name: "subdir/", Typeflag: tar.TypeDir, Mode: 0755}},
		}
		for _, tc := range cases {
			arc := packRawTarGz(t, []rawTarEntry{{hdr: tc.hdr}})
			if _, err := VerifyEvidenceBundle(arc, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
				t.Fatalf("%s: got err=%v, want ErrEvidenceInvalid", tc.name, err)
			}
		}
	})

	t.Run("path_traversal_absolute_backslash_duplicate", func(t *testing.T) {
		badTarPaths := []string{
			"../evil.txt",
			"sub/../evil.txt",
			"/etc/passwd",
			"./MANIFEST.json",
			`dir\evil.txt`,
			"C:evil.txt",
			"bad\x01name",
			"bad\nname",
		}
		for _, p := range badTarPaths {
			arc := packRawTarGz(t, []rawTarEntry{{
				hdr:  tar.Header{Name: p, Typeflag: tar.TypeReg, Mode: 0644, Size: 1},
				body: []byte("x"),
			}})
			if _, err := VerifyEvidenceBundle(arc, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
				t.Fatalf("path %q: got err=%v, want ErrEvidenceInvalid", p, err)
			}
		}
		// Verify NUL byte and reserved metadata names are rejected by BuildEvidenceArchive too.
		for _, badName := range []string{"bad\x00name", "MANIFEST.json", "SIGNATURE.hmac", "../evil"} {
			p := testConsoleLivePayloads()
			p[badName] = []byte("x")
			if _, _, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "", time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), p, nil); !errors.Is(err, ErrEvidenceInvalid) {
				t.Fatalf("BuildEvidenceArchive(%q): got err=%v, want ErrEvidenceInvalid", badName, err)
			}
		}

		// Duplicate tar entry names.
		dupArc := packRawTarGz(t, []rawTarEntry{
			{hdr: tar.Header{Name: "iocs.csv", Typeflag: tar.TypeReg, Mode: 0644, Size: 1}, body: []byte("a")},
			{hdr: tar.Header{Name: "iocs.csv", Typeflag: tar.TypeReg, Mode: 0644, Size: 1}, body: []byte("b")},
		})
		if _, err := VerifyEvidenceBundle(dupArc, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("duplicate tar entry: got err=%v, want ErrEvidenceInvalid", err)
		}
	})

	t.Run("exceed_max_files_and_trailing_garbage", func(t *testing.T) {
		many := make([]rawTarEntry, MaxEvidenceFiles+1)
		for i := range many {
			many[i] = rawTarEntry{
				hdr:  tar.Header{Name: fmt.Sprintf("f-%03d.txt", i), Typeflag: tar.TypeReg, Mode: 0644, Size: 1},
				body: []byte("x"),
			}
		}
		if _, err := VerifyEvidenceBundle(packRawTarGz(t, many), EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("excess file count: got err=%v, want ErrEvidenceInvalid", err)
		}

		// Trailing non-gzip garbage after valid bundle.
		arc, _, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "", time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), testConsoleLivePayloads(), nil)
		if err != nil {
			t.Fatalf("BuildEvidenceArchive: %v", err)
		}
		withGarbage := append(append([]byte(nil), arc...), []byte("TRAILING_GARBAGE")...)
		if _, err := VerifyEvidenceBundle(withGarbage, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("trailing garbage: got err=%v, want ErrEvidenceInvalid", err)
		}
	})

	t.Run("compressed_size_cap", func(t *testing.T) {
		oversized := make([]byte, MaxEvidenceCompressedBytes+1)
		if _, err := VerifyEvidenceBundle(oversized, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
			t.Fatalf("oversized compressed archive: got err=%v, want ErrEvidenceInvalid", err)
		}
	})
}

func TestLoadEvidenceKeyFile(t *testing.T) {
	dir := t.TempDir()
	raw32 := testEvidenceKey(0xAB, EvidenceMinKeyBytes)
	hex64 := []byte(hex.EncodeToString(raw32)) // 64 ASCII bytes in [32..128]
	raw128 := testEvidenceKey('Z', EvidenceMaxKeyBytes)

	t.Run("valid_variants", func(t *testing.T) {
		variants := []struct {
			name    string
			content []byte
			want    []byte
			perm    os.FileMode
		}{
			{"raw32_0600", raw32, raw32, 0600},
			{"raw32_lf_0600", append(append([]byte(nil), raw32...), '\n'), raw32, 0600},
			{"hex64_crlf_0400", append(append([]byte(nil), hex64...), '\r', '\n'), hex64, 0400},
			{"raw128_outer_lf_0600", append([]byte{'\n'}, append(append([]byte(nil), raw128...), '\n')...), raw128, 0600},
		}
		for _, tc := range variants {
			p := filepath.Join(dir, tc.name+".key")
			if err := os.WriteFile(p, tc.content, 0600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			if runtime.GOOS != "windows" {
				if err := os.Chmod(p, tc.perm); err != nil {
					t.Fatalf("chmod %s: %v", tc.name, err)
				}
			}
			got, err := LoadEvidenceKeyFile(p)
			if err != nil {
				t.Fatalf("LoadEvidenceKeyFile(%s): %v", tc.name, err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("LoadEvidenceKeyFile(%s) mismatch: got len %d, want len %d", tc.name, len(got), len(tc.want))
			}
		}
	})

	t.Run("reject_wide_permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX non-root owner-only permission check skipped")
		}
		for _, mode := range []os.FileMode{0644, 0640, 0604, 0700} {
			p := filepath.Join(dir, fmt.Sprintf("perm-%04o.key", mode))
			if err := os.WriteFile(p, raw32, 0600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatalf("chmod: %v", err)
			}
			if _, err := LoadEvidenceKeyFile(p); !errors.Is(err, ErrEvidenceKeyInvalid) {
				t.Fatalf("mode %04o: got err=%v, want ErrEvidenceKeyInvalid", mode, err)
			}
		}
	})

	t.Run("reject_symlink_dir_missing_and_bad_lengths", func(t *testing.T) {
		realPath := filepath.Join(dir, "real.key")
		if err := os.WriteFile(realPath, raw32, 0600); err != nil {
			t.Fatalf("write real: %v", err)
		}
		linkPath := filepath.Join(dir, "link.key")
		if err := os.Symlink(realPath, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := LoadEvidenceKeyFile(linkPath); !errors.Is(err, ErrEvidenceKeyInvalid) {
			t.Fatalf("symlink: got %v, want ErrEvidenceKeyInvalid", err)
		}
		if _, err := LoadEvidenceKeyFile(dir); !errors.Is(err, ErrEvidenceKeyInvalid) {
			t.Fatalf("dir: got %v, want ErrEvidenceKeyInvalid", err)
		}
		if _, err := LoadEvidenceKeyFile(""); !errors.Is(err, ErrEvidenceKeyInvalid) {
			t.Fatalf("empty: got %v, want ErrEvidenceKeyInvalid", err)
		}
		if _, err := LoadEvidenceKeyFile(filepath.Join(dir, "missing.key")); !errors.Is(err, ErrEvidenceKeyInvalid) || !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing: got %v, want ErrEvidenceKeyInvalid + os.ErrNotExist", err)
		}
		for _, badLen := range []int{0, EvidenceMinKeyBytes - 1, EvidenceMaxKeyBytes + 1, 512} {
			p := filepath.Join(dir, fmt.Sprintf("len-%d.key", badLen))
			if err := os.WriteFile(p, bytes.Repeat([]byte("x"), badLen), 0600); err != nil {
				t.Fatalf("write len %d: %v", badLen, err)
			}
			if _, err := LoadEvidenceKeyFile(p); !errors.Is(err, ErrEvidenceKeyInvalid) {
				t.Fatalf("len %d: got %v, want ErrEvidenceKeyInvalid", badLen, err)
			}
		}
	})
}

func TestVerifyEvidenceBundleFile(t *testing.T) {
	dir := t.TempDir()
	key := testEvidenceKey('F', 32)
	arc, man, err := BuildEvidenceArchive(EvidenceSourceConsoleLive, "", time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), testConsoleLivePayloads(), key)
	if err != nil {
		t.Fatalf("BuildEvidenceArchive: %v", err)
	}

	bundlePath := filepath.Join(dir, "evidence.tar.gz")
	if err := os.WriteFile(bundlePath, arc, 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	res, err := VerifyEvidenceBundleFile(bundlePath, EvidenceVerifyOptions{Key: key, RequireSigned: true})
	if err != nil {
		t.Fatalf("VerifyEvidenceBundleFile: %v", err)
	}
	if !res.Valid || !res.SignatureVerified || res.BundleID != man.BundleID {
		t.Fatalf("unexpected file verify result: %+v", res)
	}

	linkPath := filepath.Join(dir, "link.tar.gz")
	if err := os.Symlink(bundlePath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := VerifyEvidenceBundleFile(linkPath, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
		t.Fatalf("symlink: got %v, want ErrEvidenceInvalid", err)
	}
	if _, err := VerifyEvidenceBundleFile(dir, EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
		t.Fatalf("dir: got %v, want ErrEvidenceInvalid", err)
	}
	if _, err := VerifyEvidenceBundleFile("", EvidenceVerifyOptions{}); !errors.Is(err, ErrEvidenceInvalid) {
		t.Fatalf("empty: got %v, want ErrEvidenceInvalid", err)
	}
	if _, err := VerifyEvidenceBundleFile(filepath.Join(dir, "missing.tar.gz"), EvidenceVerifyOptions{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: got %v, want os.ErrNotExist", err)
	}
	if _, err := VerifyEvidenceBundleFile(bundlePath, EvidenceVerifyOptions{Key: []byte("short")}); !errors.Is(err, ErrEvidenceKeyInvalid) {
		t.Fatalf("short key: got %v, want ErrEvidenceKeyInvalid", err)
	}
}

func TestParseRecordsNativeOCSFAndRedaction(t *testing.T) {
	oversized := `{"record_type":"event","event":{"path":"/` + strings.Repeat("a", MaxLineBytes+64) + `"}}`
	stream := strings.Join([]string{
		"",
		"   ",
		testForensicsSampleCorpus(),
		`{"class_uid":2004,"category_uid":2,"type_uid":200401,"activity_id":1,"severity_id":1,"time":1798718420000,"message":"GET /login -> 200 (auth_login) İ password=\"Quoted Secret!\"","finding_info":{"uid":"evt-camp-gamma-7","title":"Ouroboros Decoy Event: auth_login","types":["auth_login"],"created_time":1798718420000},"src_endpoint":{"ip":"198.51.100.77"},"unmapped":{"record_type":"event","campaign_id":"camp-gamma","worker_id":"w-7","rule":"auth_login","method":"GET","path":"/login?passwd=Hunter2!&keep=yes","depth":1,"status":200,"signals":["recon_lure_hit"]}}`,
		"not-json-at-all",
		"[1,2,3]",
		oversized,
	}, "\n") + "\n"

	var got []TelemetryRecord
	parsed, errs, err := ParseRecords(strings.NewReader(stream), func(rec TelemetryRecord) error {
		got = append(got, rec)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseRecords: %v", err)
	}
	if parsed != 6 || len(got) != 6 {
		t.Fatalf("parsed=%d len(got)=%d, want 6", parsed, len(got))
	}
	if errs != 3 {
		t.Fatalf("errs=%d, want 3 (malformed + array + oversized)", errs)
	}

	// Verify native event record fields and secret redaction.
	ev0 := got[0]
	if ev0.RecordType != "event" || ev0.EventID != "evt-camp-alpha-1" || ev0.SourceIP != "198.51.100.10" ||
		ev0.VHost != "api.target.local" || ev0.JA4 != "t13d1516h2_8daaf6152771_b0da82dd1658" ||
		ev0.Protocol != "http" || ev0.RouteKind != "recon_env" || ev0.HoneyTokenID != "ht-alpha-1" ||
		ev0.TokenAction != "issued" || ev0.Status != 200 || ev0.Bytes != 512 {
		t.Fatalf("unexpected native event record: %+v", ev0)
	}
	if ev0.Query != "page=1&password=[REDACTED]" {
		t.Fatalf("query redaction failed: got %q", ev0.Query)
	}
	if !slices.Contains(ev0.MITREIDs, "T1552.001") {
		t.Fatalf("expected T1552.001 in MITREIDs: %v", ev0.MITREIDs)
	}

	// Verify IPv6 canonicalization and L4 tier promotion on multi-worker correlation event.
	ev2 := got[2]
	if ev2.SourceIP != "2001:db8::1" || ev2.Protocol != "ssh" || ev2.ConfidenceTier != "L4" || ev2.ResourceID != "ec7378c1a92f5a8dde428b7f72c361a7" {
		t.Fatalf("unexpected ssh event record: %+v", ev2)
	}

	// Verify OCSF signal and OCSF event with embedded query in path + Unicode + quoted password.
	ocsfSig := got[3]
	if ocsfSig.RecordType != "signal" || ocsfSig.EventID != "sig-camp-alpha-4" || ocsfSig.Rule != "multi_worker_correlation" ||
		ocsfSig.Severity != "critical" || ocsfSig.ConfidenceTier != "L4" {
		t.Fatalf("unexpected OCSF signal record: %+v", ocsfSig)
	}
	ocsfEv := got[5]
	if ocsfEv.RecordType != "event" || ocsfEv.EventID != "evt-camp-gamma-7" || ocsfEv.Path != "/login" ||
		ocsfEv.Query != "passwd=[REDACTED]&keep=yes" {
		t.Fatalf("unexpected OCSF event record: %+v", ocsfEv)
	}

	// Assert ZERO plaintext secret leakage across all marshaled TelemetryRecord entries.
	allJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("json.Marshal(got): %v", err)
	}
	for _, secret := range []string{
		"PlainPassword123",
		"TopSecretPayload",
		"SuperBearerToken99",
		"RawSignalPass",
		"OCSFSecret!",
		"Hunter2!",
		"Quoted Secret!",
	} {
		if bytes.Contains(allJSON, []byte(secret)) {
			t.Fatalf("plaintext secret %q leaked in TelemetryRecord JSON: %s", secret, string(allJSON))
		}
	}

	// Verify callback abort stops streaming immediately.
	stopErr := errors.New("stop early")
	p2, _, cbErr := ParseRecords(strings.NewReader(testForensicsSampleCorpus()), func(TelemetryRecord) error {
		return stopErr
	})
	if !errors.Is(cbErr, stopErr) || p2 != 0 {
		t.Fatalf("callback abort: got parsed=%d err=%v, want 0 + stopErr", p2, cbErr)
	}

	// Nil reader rejected.
	if _, _, err := ParseRecords(nil, nil); err == nil {
		t.Fatal("expected error on nil reader")
	}

	// ParseRecordsFile file-safety checks.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "telemetry.jsonl")
	if err := os.WriteFile(logPath, []byte(testForensicsSampleCorpus()), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fp, fe, ferr := ParseRecordsFile(logPath, nil)
	if ferr != nil || fp != 5 || fe != 0 {
		t.Fatalf("ParseRecordsFile: parsed=%d errs=%d err=%v, want 5/0/nil", fp, fe, ferr)
	}
	linkPath := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(logPath, linkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, _, err := ParseRecordsFile(linkPath, nil); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("symlink: got %v, want ErrInvalidFile", err)
	}
	if _, _, err := ParseRecordsFile(dir, nil); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("dir: got %v, want ErrInvalidFile", err)
	}
	if _, _, err := ParseRecordsFile("", nil); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("empty: got %v, want ErrInvalidFile", err)
	}
	if _, _, err := ParseRecordsFile(filepath.Join(dir, "missing.jsonl"), nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing: got %v, want os.ErrNotExist", err)
	}
}

func TestEvidenceBundleConcurrentRace(t *testing.T) {
	corpus := testForensicsSampleCorpus()
	rep, err := Analyze(strings.NewReader(corpus))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	tl := BuildTimeline(rep)
	key := testEvidenceKey('R', 32)
	genAt := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	refArc, refMan, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{Key: key, GeneratedAt: genAt})
	if err != nil {
		t.Fatalf("reference BuildOfflineEvidenceBundle: %v", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 4; i++ {
				arc, man, err := BuildOfflineEvidenceBundle(*rep, tl, EvidenceBuildOptions{Key: key, GeneratedAt: genAt})
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(arc, refArc) || man.BundleID != refMan.BundleID {
					errs <- errors.New("non-deterministic archive under concurrency")
					return
				}
				res, err := VerifyEvidenceBundle(arc, EvidenceVerifyOptions{Key: key, RequireSigned: true})
				if err != nil || !res.Valid || !res.SignatureVerified {
					errs <- fmt.Errorf("verify failed under concurrency: err=%v res=%+v", err, res)
					return
				}
				if n, pe, perr := ParseRecords(strings.NewReader(corpus), nil); perr != nil || n != 5 || pe != 0 {
					errs <- fmt.Errorf("ParseRecords failed under concurrency: n=%d pe=%d err=%v", n, pe, perr)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

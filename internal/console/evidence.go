package console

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
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const (
	// EvidenceSchemaVersion identifies the ouroboros-evidence-v1 archive format
	// shared identically between live observer console exports and offline tools.
	EvidenceSchemaVersion  = "ouroboros-evidence-v1"
	EvidenceProductVersion = "v7.1.0"
	EvidenceSourceLive     = "console_live"
	EvidenceSignatureAlg   = "HMAC-SHA256"

	EvidenceMinKeyBytes = 32
	EvidenceMaxKeyBytes = 128

	evidenceBundleIDDomainPrefix = "ouroboros-evidence-id-v1\n"
	evidenceSignatureDomain      = "ouroboros-evidence-v1\n"

	defaultEvidenceRateLimit  = 30
	defaultEvidenceRateWindow = 10 * time.Second
	maxEvidenceQueryBytes     = 256
)

// ErrEvidenceKeyInvalid is returned when a non-empty evidence signing key fails
// the 32..128 byte length bounds.
var ErrEvidenceKeyInvalid = errors.New("console: evidence signing key must be 32..128 bytes")

// EvidenceFileEntry records the path, raw byte size, and SHA-256 hex digest of
// one payload artifact inside an ouroboros-evidence-v1 archive.
type EvidenceFileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// EvidenceManifest is the deterministic 12-field MANIFEST.json document stored
// inside an ouroboros-evidence-v1 .tar.gz archive.
type EvidenceManifest struct {
	SchemaVersion  string              `json:"schema_version"`
	Version        string              `json:"version"`
	BundleID       string              `json:"bundle_id"`
	Source         string              `json:"source"`
	GeneratedAt    string              `json:"generated_at"`
	CampaignFilter string              `json:"campaign_filter"`
	Signed         bool                `json:"signed"`
	SignatureAlg   string              `json:"signature_alg"`
	KeyID          string              `json:"key_id"`
	FileCount      int                 `json:"file_count"`
	TotalBytes     int64               `json:"total_bytes"`
	Files          []EvidenceFileEntry `json:"files"`
}

// EvidenceBundleOptions configures deterministic live evidence bundle generation
// from an engine.Snapshot.
type EvidenceBundleOptions struct {
	CampaignFilter string
	SigningKey     []byte
	TokenPrefix    string
	Version        string
	GeneratedAt    time.Time
}

// EvidenceBundleResult contains the deterministic .tar.gz archive bytes, its
// SHA-256 lowercase hex digest, and the parsed EvidenceManifest metadata.
type EvidenceBundleResult struct {
	Archive       []byte
	ArchiveSHA256 string
	Manifest      EvidenceManifest
}

// SetEvidenceSigningKey configures the HMAC-SHA256 signing key for live incident
// evidence bundles served by GET|HEAD /control/incident-bundle.tar.gz. Passing
// nil or an empty slice disables signing and clears any previously configured key.
// Non-empty keys must be 32..128 bytes and are deep-copied internally.
func (c *Console) SetEvidenceSigningKey(key []byte) error {
	if len(key) == 0 {
		c.ClearEvidenceSigningKey()
		return nil
	}
	if len(key) < EvidenceMinKeyBytes || len(key) > EvidenceMaxKeyBytes {
		return ErrEvidenceKeyInvalid
	}
	if c == nil {
		return errors.New("console: nil console")
	}
	cp := make([]byte, len(key))
	copy(cp, key)
	keyID := computeEvidenceKeyID(cp)

	c.evidenceMu.Lock()
	clear(c.evidenceKey)
	c.evidenceKey = cp
	c.evidenceKeyID = keyID
	c.evidenceMu.Unlock()
	return nil
}

// ClearEvidenceSigningKey removes and wipes any configured incident evidence
// signing key so subsequent exports are unsigned.
func (c *Console) ClearEvidenceSigningKey() {
	if c == nil {
		return
	}
	c.evidenceMu.Lock()
	clear(c.evidenceKey)
	c.evidenceKey = nil
	c.evidenceKeyID = ""
	c.evidenceMu.Unlock()
}

// SetEvidenceRateLimit configures the fixed-window rate limit for
// GET|HEAD /control/incident-bundle.tar.gz. Non-positive values clamp to
// defaults (30 req / 10s).
func (c *Console) SetEvidenceRateLimit(limit int, window time.Duration) {
	if c == nil {
		return
	}
	if limit <= 0 {
		limit = defaultEvidenceRateLimit
	}
	if window <= 0 {
		window = defaultEvidenceRateWindow
	}
	c.evidenceLimiter.configure(limit, window)
}

func (c *Console) snapshotEvidenceKey() ([]byte, string) {
	if c == nil {
		return nil, ""
	}
	c.evidenceMu.RLock()
	defer c.evidenceMu.RUnlock()
	if len(c.evidenceKey) == 0 {
		return nil, ""
	}
	cp := make([]byte, len(c.evidenceKey))
	copy(cp, c.evidenceKey)
	return cp, c.evidenceKeyID
}

// parseEvidenceQuery validates the query string for /control/incident-bundle.tar.gz
// using strict byte-level checks. Only an empty query or a single ?campaign=<id>
// parameter (up to 256 bytes total) is accepted.
func parseEvidenceQuery(rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", nil
	}
	if len(rawQuery) > maxEvidenceQueryBytes {
		return "", errors.New("evidence query exceeds maximum length")
	}
	for i := 0; i < len(rawQuery); i++ {
		b := rawQuery[i]
		if b <= 0x20 || b >= 0x7f || b == '?' || b == ';' || b == '%' || b == '+' || b == '&' {
			return "", errors.New("evidence query contains disallowed character")
		}
	}
	key, val, ok := strings.Cut(rawQuery, "=")
	if !ok || key != "campaign" || val == "" || strings.ContainsRune(val, '=') {
		return "", errors.New("invalid evidence query parameter")
	}
	if !isValidCampaignFilter(val) {
		return "", errors.New("invalid campaign filter")
	}
	return val, nil
}

func computeEvidenceKeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

func computeEvidenceBundleID(source, campaignFilter string, files []EvidenceFileEntry) string {
	h := sha256.New()
	_, _ = h.Write([]byte(evidenceBundleIDDomainPrefix))
	_, _ = h.Write([]byte(source))
	_, _ = h.Write([]byte{'\n'})
	_, _ = h.Write([]byte(campaignFilter))
	_, _ = h.Write([]byte{'\n'})
	for _, f := range files {
		_, _ = h.Write([]byte(f.Path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(f.SHA256))
		_, _ = h.Write([]byte{'\n'})
	}
	sum := h.Sum(nil)
	return "evid-" + hex.EncodeToString(sum[:8])
}

func buildEvidenceSignature(key []byte, keyID string, manifestRaw []byte) []byte {
	mSum := sha256.Sum256(manifestRaw)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(evidenceSignatureDomain))
	_, _ = mac.Write(manifestRaw)
	sigHex := hex.EncodeToString(mac.Sum(nil))

	var b strings.Builder
	b.Grow(256)
	b.WriteString("schema_version=")
	b.WriteString(EvidenceSchemaVersion)
	b.WriteByte('\n')
	b.WriteString("signature_alg=")
	b.WriteString(EvidenceSignatureAlg)
	b.WriteByte('\n')
	b.WriteString("key_id=")
	b.WriteString(keyID)
	b.WriteByte('\n')
	b.WriteString("manifest_sha256=")
	b.WriteString(hex.EncodeToString(mSum[:]))
	b.WriteByte('\n')
	b.WriteString("signature_hex=")
	b.WriteString(sigHex)
	b.WriteByte('\n')
	return []byte(b.String())
}

func marshalEvidenceJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func filterSnapshotForEvidence(snap engine.Snapshot, campaignID string) engine.Snapshot {
	if campaignID == "" {
		return snap
	}
	filtered := snap
	active := make([]engine.CampaignSummary, 0)
	for _, c := range snap.Active {
		if c.ID == campaignID {
			active = append(active, c)
		}
	}
	recent := make([]engine.CampaignSummary, 0)
	for _, c := range snap.Recent {
		if c.ID == campaignID {
			recent = append(recent, c)
		}
	}
	events := make([]engine.Event, 0)
	for _, ev := range snap.Events {
		if ev.CampaignID == campaignID {
			events = append(events, ev)
		}
	}
	sigItems := make([]engine.Signal, 0)
	for _, sig := range snap.Signals.Items {
		if sig.CampaignID == campaignID {
			sigItems = append(sigItems, sig)
		}
	}
	filtered.Active = active
	filtered.Recent = recent
	filtered.Events = events
	filtered.Signals.Items = sigItems
	return filtered
}

type evidenceArchiveEntry struct {
	name string
	data []byte
}

// BuildEvidenceBundleFromSnapshot deterministically packages a live observer
// snapshot into an ouroboros-evidence-v1 .tar.gz bundle containing the 7
// canonical live payload artifacts, MANIFEST.json, and optional SIGNATURE.hmac.
func BuildEvidenceBundleFromSnapshot(snap engine.Snapshot, opts EvidenceBundleOptions) (EvidenceBundleResult, error) {
	if len(opts.SigningKey) > 0 && (len(opts.SigningKey) < EvidenceMinKeyBytes || len(opts.SigningKey) > EvidenceMaxKeyBytes) {
		return EvidenceBundleResult{}, ErrEvidenceKeyInvalid
	}
	if opts.CampaignFilter != "" && !isValidCampaignFilter(opts.CampaignFilter) {
		return EvidenceBundleResult{}, errors.New("console: invalid campaign filter")
	}

	filtered := filterSnapshotForEvidence(snap, opts.CampaignFilter)

	genAt := opts.GeneratedAt
	if genAt.IsZero() {
		genAt = snap.At
	}
	if genAt.IsZero() {
		genAt = snap.Started
	}
	if genAt.IsZero() {
		genAt = time.Unix(0, 0).UTC()
	}

	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = EvidenceProductVersion
	}

	attackGraph := BuildAttackGraphFromSnapshot(filtered, AttackGraphOptions{
		CampaignID: opts.CampaignFilter,
		MaxNodes:   DefaultAttackGraphMaxNodes,
	})
	attackGraphJSON, err := marshalEvidenceJSON(attackGraph)
	if err != nil {
		return EvidenceBundleResult{}, err
	}

	iocsCSV := engine.ExportIOCsCSVFromSnapshot(filtered)
	iocsJSON := engine.ExportIOCsJSONFromSnapshot(filtered)
	sigmaYAML := engine.ExportSigmaYAMLFromSnapshot(filtered, opts.TokenPrefix)

	snapshotJSON, err := marshalEvidenceJSON(filtered)
	if err != nil {
		return EvidenceBundleResult{}, err
	}

	stixJSON, err := marshalEvidenceJSON(engine.ExportSTIX21FromSnapshot(filtered))
	if err != nil {
		return EvidenceBundleResult{}, err
	}

	timeline := BuildTimelineFromSnapshot(filtered, TimelineOptions{
		CampaignID: opts.CampaignFilter,
		Limit:      MaxTimelineLimit,
	})
	timelineJSON, err := marshalEvidenceJSON(timeline)
	if err != nil {
		return EvidenceBundleResult{}, err
	}

	payloads := []evidenceArchiveEntry{
		{name: "attack-graph.json", data: attackGraphJSON},
		{name: "iocs.csv", data: iocsCSV},
		{name: "iocs.json", data: iocsJSON},
		{name: "sigma-rules.yml", data: sigmaYAML},
		{name: "snapshot.json", data: snapshotJSON},
		{name: "stix21.json", data: stixJSON},
		{name: "timeline.json", data: timelineJSON},
	}
	slices.SortFunc(payloads, func(a, b evidenceArchiveEntry) int {
		return strings.Compare(a.name, b.name)
	})

	manifestFiles := make([]EvidenceFileEntry, 0, len(payloads))
	var totalBytes int64
	for _, p := range payloads {
		sum := sha256.Sum256(p.data)
		sz := int64(len(p.data))
		totalBytes += sz
		manifestFiles = append(manifestFiles, EvidenceFileEntry{
			Path:   p.name,
			Size:   sz,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}

	bundleID := computeEvidenceBundleID(EvidenceSourceLive, opts.CampaignFilter, manifestFiles)
	signed := len(opts.SigningKey) > 0
	sigAlg := ""
	keyID := ""
	if signed {
		sigAlg = EvidenceSignatureAlg
		keyID = computeEvidenceKeyID(opts.SigningKey)
	}

	manifest := EvidenceManifest{
		SchemaVersion:  EvidenceSchemaVersion,
		Version:        version,
		BundleID:       bundleID,
		Source:         EvidenceSourceLive,
		GeneratedAt:    genAt.UTC().Format(time.RFC3339),
		CampaignFilter: opts.CampaignFilter,
		Signed:         signed,
		SignatureAlg:   sigAlg,
		KeyID:          keyID,
		FileCount:      len(manifestFiles),
		TotalBytes:     totalBytes,
		Files:          manifestFiles,
	}

	manifestRaw, err := marshalEvidenceJSON(manifest)
	if err != nil {
		return EvidenceBundleResult{}, err
	}

	entries := make([]evidenceArchiveEntry, 0, len(payloads)+2)
	entries = append(entries, payloads...)
	entries = append(entries, evidenceArchiveEntry{name: "MANIFEST.json", data: manifestRaw})
	if signed {
		entries = append(entries, evidenceArchiveEntry{
			name: "SIGNATURE.hmac",
			data: buildEvidenceSignature(opts.SigningKey, keyID, manifestRaw),
		})
	}
	slices.SortFunc(entries, func(a, b evidenceArchiveEntry) int {
		return strings.Compare(a.name, b.name)
	})

	archiveBytes, err := writeDeterministicTarGz(entries)
	if err != nil {
		return EvidenceBundleResult{}, err
	}
	archiveSum := sha256.Sum256(archiveBytes)

	return EvidenceBundleResult{
		Archive:       archiveBytes,
		ArchiveSHA256: hex.EncodeToString(archiveSum[:]),
		Manifest:      manifest,
	}, nil
}

func writeDeterministicTarGz(entries []evidenceArchiveEntry) ([]byte, error) {
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	gw.Header.Name = ""
	gw.Header.Comment = ""
	gw.Header.ModTime = time.Unix(0, 0).UTC()
	gw.Header.OS = 255

	tw := tar.NewWriter(gw)
	epochZero := time.Unix(0, 0).UTC()
	for _, entry := range entries {
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     entry.name,
			Size:     int64(len(entry.data)),
			Mode:     0644,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			ModTime:  epochZero,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gw.Close()
			return nil, err
		}
		if len(entry.data) > 0 {
			if _, err := tw.Write(entry.data); err != nil {
				_ = tw.Close()
				_ = gw.Close()
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		_ = gw.Close()
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return gzBuf.Bytes(), nil
}

// handleIncidentBundle serves GET|HEAD /control/incident-bundle.tar.gz with a
// strict 6-stage security pipeline:
//  1. Method check: GET and HEAD only (else 405 + Allow: GET, HEAD)
//  2. Request hygiene: reject ForceQuery, IsAbs, RawPath, non-zero body/TE (400)
//  3. Pre-Auth: c.authorize(w, r) strictly before rate limit, query parse, or packaging (401/403)
//  4. Dedicated rate limiter: 30 req / 10s default (429 + Retry-After: 1)
//  5. Strict query validation: empty or single ?campaign=<id> (400)
//  6. Deterministic packaging and evidence response headers (GET writes body and increments counter; HEAD does neither)
func (c *Console) handleIncidentBundle(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	// 1. Method validation (GET | HEAD only).
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// 2. Request hygiene checks.
	if r.URL.ForceQuery || r.URL.IsAbs() || r.URL.RawPath != "" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 3. Pre-Auth: strictly precede rate limit, query parsing, and packaging with zero header leakage.
	if !c.authorize(w, r) {
		return
	}

	// 4. Dedicated zero-goroutine fixed-window rate limit.
	if !c.evidenceLimiter.allow(time.Now()) {
		h.Set("Retry-After", "1")
		h.Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, `{"error":"rate_limit_exceeded"}`+"\n")
		}
		return
	}

	// 5. Strict query validation (?campaign=<id> only).
	campaignID, err := parseEvidenceQuery(r.URL.RawQuery)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	// 6. Deterministic bundle generation & response headers.
	snap := c.store.Snapshot()
	tokenPrefix := ""
	if c.store.World() != nil {
		tokenPrefix = c.store.World().TokenPrefix()
	}
	signingKey, _ := c.snapshotEvidenceKey()
	defer clear(signingKey)

	res, err := BuildEvidenceBundleFromSnapshot(snap, EvidenceBundleOptions{
		CampaignFilter: campaignID,
		SigningKey:     signingKey,
		TokenPrefix:    tokenPrefix,
		Version:        EvidenceProductVersion,
	})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ouroboros-evidence-%s.tar.gz"`, res.Manifest.BundleID))
	h.Set("Content-Length", strconv.Itoa(len(res.Archive)))
	h.Set("X-Ouroboros-Evidence-SHA256", res.ArchiveSHA256)
	h.Set("X-Ouroboros-Evidence-Signed", strconv.FormatBool(res.Manifest.Signed))
	h.Set("X-Ouroboros-Evidence-Bundle-ID", res.Manifest.BundleID)
	h.Set("Cache-Control", "no-store")

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(res.Archive)
	c.evidenceBundlesExported.Add(1)
}

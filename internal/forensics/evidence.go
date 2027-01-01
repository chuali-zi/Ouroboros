package forensics

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// EvidenceSchemaVersion identifies the frozen Ouroboros incident evidence bundle schema.
	EvidenceSchemaVersion = "ouroboros-evidence-v1"
	// EvidenceVersion identifies the Ouroboros release version recorded in evidence manifests.
	EvidenceVersion = "v7.3.0"
	// EvidenceSignatureAlg identifies the sole supported evidence signing algorithm.
	EvidenceSignatureAlg = "HMAC-SHA256"
	// EvidenceDomainPrefix is the domain-separation prefix prepended to raw MANIFEST.json bytes before HMAC-SHA256 signing.
	EvidenceDomainPrefix = "ouroboros-evidence-v1\n"
	// EvidenceIDDomainPrefix is the domain-separation prefix used when deriving content-addressed bundle_id values.
	EvidenceIDDomainPrefix = "ouroboros-evidence-id-v1\n"

	// EvidenceSourceConsoleLive identifies an evidence bundle exported by the live observer console.
	EvidenceSourceConsoleLive = "console_live"
	// EvidenceSourceForensicsOffline identifies an evidence bundle exported by offline forensics.
	EvidenceSourceForensicsOffline = "forensics_offline"

	// MaxEvidenceCompressedBytes caps the maximum accepted compressed .tar.gz size (32 MiB).
	MaxEvidenceCompressedBytes = 32 << 20
	// MaxEvidenceFiles caps the maximum total entries permitted inside an evidence archive.
	MaxEvidenceFiles = 64
	// MaxEvidenceSingleFileBytes caps the maximum uncompressed size of any single tar entry (16 MiB).
	MaxEvidenceSingleFileBytes = 16 << 20
	// MaxEvidenceTotalBytes caps the maximum total decompressed byte stream across an archive (64 MiB).
	MaxEvidenceTotalBytes = 64 << 20
	// EvidenceMinKeyBytes is the minimum allowed HMAC key length in bytes.
	EvidenceMinKeyBytes = 32
	// EvidenceMaxKeyBytes is the maximum allowed HMAC key length in bytes.
	EvidenceMaxKeyBytes = 128

	evidenceManifestFile      = "MANIFEST.json"
	evidenceSignatureFile     = "SIGNATURE.hmac"
	evidenceBundleIDPrefix    = "evid-"
	evidenceBundleIDHexLen    = 16
	evidenceKeyIDHexLen       = 16
	evidenceSHA256HexLen      = 64
	maxEvidencePathLen        = 100
	maxEvidenceCampaignLen    = 256
	maxEvidenceSignatureBytes = 512
	maxEvidenceKeyFileBytes   = EvidenceMaxKeyBytes + 16
)

var (
	// ErrEvidenceInvalid is returned when an evidence archive fails size, bomb,
	// tar/gzip structure, path hygiene, strict JSON, schema, bijection, or bundle_id checks.
	ErrEvidenceInvalid = errors.New("forensics: invalid evidence bundle")
	// ErrEvidenceDigestMismatch is returned when a payload file size or SHA-256 digest does not match MANIFEST.json.
	ErrEvidenceDigestMismatch = errors.New("forensics: evidence file digest mismatch")
	// ErrEvidenceSignatureInvalid is returned when SIGNATURE.hmac format, policy, key_id, manifest_sha256, or HMAC verification fails.
	ErrEvidenceSignatureInvalid = errors.New("forensics: evidence signature invalid")
	// ErrEvidenceKeyInvalid is returned when an evidence signing/verification key or key file violates length or file safety rules.
	ErrEvidenceKeyInvalid = errors.New("forensics: invalid evidence signing key")
)

var errEvidenceDecompressLimit = errors.New("evidence decompression limit exceeded")

// EvidenceFileEntry records the path, byte size, and SHA-256 digest of a single
// payload artifact inside an ouroboros-evidence-v1 archive.
type EvidenceFileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// EvidenceManifest defines the exact 12-field schema of MANIFEST.json inside an
// ouroboros-evidence-v1 archive (isomorphic across console_live and forensics_offline).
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

// EvidenceBuildOptions configures offline evidence bundle generation.
type EvidenceBuildOptions struct {
	Key            []byte
	GeneratedAt    time.Time
	CampaignFilter string
}

// EvidenceVerifyOptions configures standalone evidence archive verification.
type EvidenceVerifyOptions struct {
	Key           []byte
	RequireSigned bool
}

// EvidenceVerifyResult reports the verified metadata, cryptographic status,
// digests, and inventory of an ouroboros-evidence-v1 archive.
type EvidenceVerifyResult struct {
	Valid             bool                `json:"valid"`
	SchemaVersion     string              `json:"schema_version"`
	Version           string              `json:"version"`
	BundleID          string              `json:"bundle_id"`
	Source            string              `json:"source"`
	GeneratedAt       string              `json:"generated_at"`
	CampaignFilter    string              `json:"campaign_filter"`
	Signed            bool                `json:"signed"`
	SignatureVerified bool                `json:"signature_verified"`
	KeyID             string              `json:"key_id,omitempty"`
	FileCount         int                 `json:"file_count"`
	TotalBytes        int64               `json:"total_bytes"`
	ArchiveSHA256     string              `json:"archive_sha256"`
	ManifestSHA256    string              `json:"manifest_sha256"`
	Files             []EvidenceFileEntry `json:"files"`
}

type parsedEvidenceSignature struct {
	SchemaVersion  string
	SignatureAlg   string
	KeyID          string
	ManifestSHA256 string
	SignatureHex   string
}

// EvidenceKeyID derives the deterministic, non-reversible 16-character lowercase
// hex key identifier hex(SHA-256(key)[:8]). It returns "" for an empty key.
func EvidenceKeyID(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:evidenceKeyIDHexLen/2])
}

// LoadEvidenceKeyFile loads an HMAC-SHA256 evidence signing or verification key
// from a regular, non-symlink file. On non-Windows systems it enforces owner-only
// permissions (mode&0177 == 0). It defends against TOCTOU symlink swaps using
// os.Lstat + os.SameFile, trims a single optional leading/trailing LF or CRLF,
// and enforces key lengths in [EvidenceMinKeyBytes, EvidenceMaxKeyBytes] (32..128 bytes).
func LoadEvidenceKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: key file path is empty", ErrEvidenceKeyInvalid)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvidenceKeyInvalid, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: key file must not be a symlink", ErrEvidenceKeyInvalid)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file must be a regular file", ErrEvidenceKeyInvalid)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0177 != 0 {
		return nil, fmt.Errorf("%w: key file must have owner-only permissions (0600)", ErrEvidenceKeyInvalid)
	}
	if info.Size() > maxEvidenceKeyFileBytes {
		return nil, fmt.Errorf("%w: key file exceeds maximum size (%d bytes)", ErrEvidenceKeyInvalid, maxEvidenceKeyFileBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvidenceKeyInvalid, err)
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvidenceKeyInvalid, err)
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file changed while opening", ErrEvidenceKeyInvalid)
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0177 != 0 {
		return nil, fmt.Errorf("%w: key file must have owner-only permissions (0600)", ErrEvidenceKeyInvalid)
	}
	if opened.Size() > maxEvidenceKeyFileBytes {
		return nil, fmt.Errorf("%w: key file exceeds maximum size (%d bytes)", ErrEvidenceKeyInvalid, maxEvidenceKeyFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxEvidenceKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvidenceKeyInvalid, err)
	}
	if len(raw) > maxEvidenceKeyFileBytes {
		return nil, fmt.Errorf("%w: key file exceeds maximum size (%d bytes)", ErrEvidenceKeyInvalid, maxEvidenceKeyFileBytes)
	}

	key := trimEvidenceOuterNewline(raw)
	if err := validateEvidenceKey(key); err != nil {
		return nil, err
	}
	return append([]byte(nil), key...), nil
}

// BuildOfflineEvidenceBundle renders the 6 canonical offline forensic artifacts
// (forensics-report.json, forensics-report.md, iocs.csv, sigma-rules.yml,
// timeline.json, timeline.md) and packs them into a deterministic, optionally
// HMAC-SHA256-signed ouroboros-evidence-v1 .tar.gz archive.
func BuildOfflineEvidenceBundle(rep Report, tl TimelineReport, opts EvidenceBuildOptions) ([]byte, EvidenceManifest, error) {
	if err := validateEvidenceCampaignFilter(opts.CampaignFilter); err != nil {
		return nil, EvidenceManifest{}, err
	}
	if len(opts.Key) > 0 {
		if err := validateEvidenceKey(opts.Key); err != nil {
			return nil, EvidenceManifest{}, err
		}
	}

	normRep := normalizeReport(&rep)
	if opts.CampaignFilter != "" {
		normRep = filterReportByCampaign(normRep, opts.CampaignFilter)
	}

	useTL := tl
	if useTL.SchemaVersion == "" {
		useTL = BuildTimeline(&normRep)
		if opts.CampaignFilter != "" {
			useTL = filterTimelineByCampaign(useTL, opts.CampaignFilter)
		}
	} else if opts.CampaignFilter != "" && useTL.Meta.CampaignFilter != opts.CampaignFilter {
		useTL = filterTimelineByCampaign(useTL, opts.CampaignFilter)
	}

	genAt := opts.GeneratedAt
	if genAt.IsZero() {
		if t := parseTimelineTime(normRep.GeneratedAt); !t.IsZero() {
			genAt = t
		} else if t := parseTimelineTime(useTL.GeneratedAt); !t.IsZero() {
			genAt = t
		} else {
			genAt = time.Unix(0, 0).UTC()
		}
	}

	timelineJSON, err := marshalTimelineReportJSON(useTL)
	if err != nil {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: encode timeline.json: %w", ErrEvidenceInvalid, err)
	}

	payloads := map[string][]byte{
		"forensics-report.json": RenderJSON(&normRep),
		"forensics-report.md":   RenderMarkdown(&normRep),
		"iocs.csv":              RenderIOCsCSV(&normRep),
		"sigma-rules.yml":       RenderSigmaYAML(&normRep),
		"timeline.json":         timelineJSON,
		"timeline.md":           renderTimelineReportMarkdown(useTL),
	}

	return BuildEvidenceArchive(EvidenceSourceForensicsOffline, opts.CampaignFilter, genAt, payloads, opts.Key)
}

// BuildEvidenceArchive packs payloads into a deterministic ouroboros-evidence-v1
// .tar.gz archive (USTAR regular files with zeroed timestamps/ownership, ASCII-sorted
// entry order, canonical 2-space MANIFEST.json, and optional 5-line HMAC-SHA256
// SIGNATURE.hmac when key is non-empty).
func BuildEvidenceArchive(source string, campaignFilter string, generatedAt time.Time, payloads map[string][]byte, key []byte) ([]byte, EvidenceManifest, error) {
	if !isValidEvidenceSource(source) {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: unsupported source %q", ErrEvidenceInvalid, source)
	}
	if err := validateEvidenceCampaignFilter(campaignFilter); err != nil {
		return nil, EvidenceManifest{}, err
	}
	signed := len(key) > 0
	if signed {
		if err := validateEvidenceKey(key); err != nil {
			return nil, EvidenceManifest{}, err
		}
	}
	if len(payloads) == 0 {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: payloads must not be empty", ErrEvidenceInvalid)
	}

	metaFiles := 1
	if signed {
		metaFiles = 2
	}
	if len(payloads)+metaFiles > MaxEvidenceFiles {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: file count %d exceeds limit %d", ErrEvidenceInvalid, len(payloads)+metaFiles, MaxEvidenceFiles)
	}

	names := make([]string, 0, len(payloads))
	for name, data := range payloads {
		if name == evidenceManifestFile || name == evidenceSignatureFile {
			return nil, EvidenceManifest{}, fmt.Errorf("%w: reserved metadata file %q cannot be in payloads", ErrEvidenceInvalid, name)
		}
		if !isSafeEvidencePath(name) {
			return nil, EvidenceManifest{}, fmt.Errorf("%w: invalid payload path %q", ErrEvidenceInvalid, name)
		}
		if int64(len(data)) > MaxEvidenceSingleFileBytes {
			return nil, EvidenceManifest{}, fmt.Errorf("%w: payload %q exceeds single-file limit (%d bytes)", ErrEvidenceInvalid, name, MaxEvidenceSingleFileBytes)
		}
		names = append(names, name)
	}
	slices.Sort(names)

	if err := verifyCommonCoreFilesPresent(payloads); err != nil {
		return nil, EvidenceManifest{}, err
	}

	files := make([]EvidenceFileEntry, 0, len(names))
	var totalBytes int64
	for _, name := range names {
		data := payloads[name]
		sz := int64(len(data))
		if sz > MaxEvidenceTotalBytes-totalBytes {
			return nil, EvidenceManifest{}, fmt.Errorf("%w: total payload size exceeds limit (%d bytes)", ErrEvidenceInvalid, MaxEvidenceTotalBytes)
		}
		totalBytes += sz
		sum := sha256.Sum256(data)
		files = append(files, EvidenceFileEntry{
			Path:   name,
			Size:   sz,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}

	genTime := generatedAt
	if genTime.IsZero() {
		genTime = time.Unix(0, 0).UTC()
	} else {
		genTime = genTime.UTC().Truncate(time.Second)
	}
	if y := genTime.Year(); y < 1970 || y > 9999 {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: generated_at out of supported UTC range", ErrEvidenceInvalid)
	}
	genStr := genTime.Format(time.RFC3339)

	manifest := EvidenceManifest{
		SchemaVersion:  EvidenceSchemaVersion,
		Version:        EvidenceVersion,
		BundleID:       computeEvidenceBundleID(source, campaignFilter, files),
		Source:         source,
		GeneratedAt:    genStr,
		CampaignFilter: campaignFilter,
		Signed:         signed,
		FileCount:      len(files),
		TotalBytes:     totalBytes,
		Files:          files,
	}
	if signed {
		manifest.SignatureAlg = EvidenceSignatureAlg
		manifest.KeyID = EvidenceKeyID(key)
	}

	rawManifest, err := marshalEvidenceManifest(manifest)
	if err != nil {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: encode MANIFEST.json: %w", ErrEvidenceInvalid, err)
	}
	if int64(len(rawManifest)) > MaxEvidenceSingleFileBytes {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: MANIFEST.json exceeds single-file limit", ErrEvidenceInvalid)
	}

	allEntries := make(map[string][]byte, len(payloads)+metaFiles)
	for _, name := range names {
		allEntries[name] = payloads[name]
	}
	allEntries[evidenceManifestFile] = rawManifest

	if signed {
		rawSig := formatEvidenceSignature(manifest.KeyID, rawManifest, key)
		allEntries[evidenceSignatureFile] = rawSig
	}

	allNames := make([]string, 0, len(allEntries))
	for name := range allEntries {
		allNames = append(allNames, name)
	}
	slices.Sort(allNames)

	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	gz.Name = ""
	gz.Comment = ""
	gz.ModTime = time.Unix(0, 0).UTC()
	gz.OS = 255

	cw := &evidenceCountingWriter{w: gz, max: MaxEvidenceTotalBytes}
	tw := tar.NewWriter(cw)
	epochZero := time.Unix(0, 0).UTC()

	for _, name := range allNames {
		data := allEntries[name]
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     name,
			Size:     int64(len(data)),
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
			_ = gz.Close()
			return nil, EvidenceManifest{}, fmt.Errorf("%w: write tar header %q: %w", ErrEvidenceInvalid, name, err)
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				_ = tw.Close()
				_ = gz.Close()
				return nil, EvidenceManifest{}, fmt.Errorf("%w: write tar payload %q: %w", ErrEvidenceInvalid, name, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return nil, EvidenceManifest{}, fmt.Errorf("%w: finalize tar stream: %w", ErrEvidenceInvalid, err)
	}
	if err := gz.Close(); err != nil {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: finalize gzip stream: %w", ErrEvidenceInvalid, err)
	}

	archive := out.Bytes()
	if len(archive) > MaxEvidenceCompressedBytes {
		return nil, EvidenceManifest{}, fmt.Errorf("%w: compressed archive size %d exceeds limit %d", ErrEvidenceInvalid, len(archive), MaxEvidenceCompressedBytes)
	}
	return archive, manifest, nil
}

// VerifyEvidenceBundle performs standalone anti-bomb, anti-tamper, schema,
// bijection, bundle_id, constant-time HMAC-SHA256 signature, and per-file
// constant-time SHA-256 verification on an ouroboros-evidence-v1 .tar.gz archive.
func VerifyEvidenceBundle(archive []byte, opts EvidenceVerifyOptions) (EvidenceVerifyResult, error) {
	var res EvidenceVerifyResult

	if len(opts.Key) > 0 {
		if err := validateEvidenceKey(opts.Key); err != nil {
			return res, err
		}
	}
	if len(archive) == 0 {
		return res, fmt.Errorf("%w: archive is empty", ErrEvidenceInvalid)
	}
	if len(archive) > MaxEvidenceCompressedBytes {
		return res, fmt.Errorf("%w: compressed archive exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceCompressedBytes)
	}

	archiveSum := sha256.Sum256(archive)
	res.ArchiveSHA256 = hex.EncodeToString(archiveSum[:])

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return res, fmt.Errorf("%w: invalid gzip header: %w", ErrEvidenceInvalid, err)
	}
	defer gz.Close()

	lr := &evidenceLimitReader{
		r:   io.LimitReader(gz, MaxEvidenceTotalBytes+1),
		max: MaxEvidenceTotalBytes,
	}
	tr := tar.NewReader(lr)

	seen := make(map[string]bool)
	payloads := make(map[string][]byte)
	var rawManifest []byte
	var hasManifest bool
	var rawSig []byte
	var hasSig bool
	var entryCount int
	var totalExtracted int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, errEvidenceDecompressLimit) {
				return res, fmt.Errorf("%w: decompressed archive exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceTotalBytes)
			}
			return res, fmt.Errorf("%w: invalid tar stream: %w", ErrEvidenceInvalid, err)
		}

		entryCount++
		if entryCount > MaxEvidenceFiles {
			return res, fmt.Errorf("%w: archive exceeds maximum file count (%d)", ErrEvidenceInvalid, MaxEvidenceFiles)
		}
		if hdr.Typeflag != tar.TypeReg {
			return res, fmt.Errorf("%w: unsupported non-regular tar entry type %q for %q", ErrEvidenceInvalid, hdr.Typeflag, hdr.Name)
		}
		if hdr.Linkname != "" {
			return res, fmt.Errorf("%w: tar entry %q must not contain link target", ErrEvidenceInvalid, hdr.Name)
		}
		if !isSafeEvidencePath(hdr.Name) {
			return res, fmt.Errorf("%w: unsafe archive entry path %q", ErrEvidenceInvalid, hdr.Name)
		}
		if seen[hdr.Name] {
			return res, fmt.Errorf("%w: duplicate archive entry %q", ErrEvidenceInvalid, hdr.Name)
		}
		seen[hdr.Name] = true

		if hdr.Size < 0 || hdr.Size > MaxEvidenceSingleFileBytes {
			return res, fmt.Errorf("%w: entry %q size %d out of bounds", ErrEvidenceInvalid, hdr.Name, hdr.Size)
		}
		if hdr.Size > MaxEvidenceTotalBytes-totalExtracted {
			return res, fmt.Errorf("%w: archive exceeds maximum total uncompressed size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceTotalBytes)
		}

		readCap := int64(MaxEvidenceSingleFileBytes)
		if hdr.Name == evidenceSignatureFile {
			if hdr.Size > maxEvidenceSignatureBytes {
				return res, fmt.Errorf("%w: SIGNATURE.hmac exceeds maximum size (%d bytes)", ErrEvidenceSignatureInvalid, maxEvidenceSignatureBytes)
			}
			readCap = maxEvidenceSignatureBytes
		}

		data, err := io.ReadAll(io.LimitReader(tr, readCap+1))
		if err != nil {
			if errors.Is(err, errEvidenceDecompressLimit) {
				return res, fmt.Errorf("%w: decompressed archive exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceTotalBytes)
			}
			return res, fmt.Errorf("%w: read entry %q: %w", ErrEvidenceInvalid, hdr.Name, err)
		}
		if int64(len(data)) > readCap || int64(len(data)) != hdr.Size {
			return res, fmt.Errorf("%w: entry %q byte count mismatch", ErrEvidenceInvalid, hdr.Name)
		}
		totalExtracted += int64(len(data))

		switch hdr.Name {
		case evidenceManifestFile:
			rawManifest = data
			hasManifest = true
		case evidenceSignatureFile:
			rawSig = data
			hasSig = true
		default:
			payloads[hdr.Name] = data
		}
	}

	// Drain remaining decompressed bytes through the bounded reader to defeat
	// trailing decompression bombs, smuggled tar streams, and corrupted gzip trailers.
	var drainBuf [4096]byte
	for {
		n, rerr := lr.Read(drainBuf[:])
		for i := 0; i < n; i++ {
			if drainBuf[i] != 0 {
				return res, fmt.Errorf("%w: unexpected non-zero trailing data after tar EOF", ErrEvidenceInvalid)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			if errors.Is(rerr, errEvidenceDecompressLimit) {
				return res, fmt.Errorf("%w: decompressed archive exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceTotalBytes)
			}
			return res, fmt.Errorf("%w: invalid gzip trailing stream: %w", ErrEvidenceInvalid, rerr)
		}
	}
	if err := gz.Close(); err != nil {
		return res, fmt.Errorf("%w: invalid gzip trailer: %w", ErrEvidenceInvalid, err)
	}

	if !hasManifest {
		return res, fmt.Errorf("%w: missing %s", ErrEvidenceInvalid, evidenceManifestFile)
	}
	if !utf8.Valid(rawManifest) {
		return res, fmt.Errorf("%w: %s is not valid UTF-8", ErrEvidenceInvalid, evidenceManifestFile)
	}
	manifestSum := sha256.Sum256(rawManifest)
	res.ManifestSHA256 = hex.EncodeToString(manifestSum[:])

	manifest, err := decodeEvidenceManifestStrict(rawManifest)
	if err != nil {
		return res, err
	}

	res.SchemaVersion = manifest.SchemaVersion
	res.Version = manifest.Version
	res.BundleID = manifest.BundleID
	res.Source = manifest.Source
	res.GeneratedAt = manifest.GeneratedAt
	res.CampaignFilter = manifest.CampaignFilter
	res.Signed = manifest.Signed
	res.KeyID = manifest.KeyID
	res.FileCount = manifest.FileCount
	res.TotalBytes = manifest.TotalBytes

	if err := validateEvidenceManifest(&manifest, payloads); err != nil {
		return res, err
	}

	// Verify content-addressed bundle_id in constant time.
	expectedBundleID := computeEvidenceBundleID(manifest.Source, manifest.CampaignFilter, manifest.Files)
	if len(manifest.BundleID) != len(expectedBundleID) ||
		subtle.ConstantTimeCompare([]byte(manifest.BundleID), []byte(expectedBundleID)) != 1 {
		return res, fmt.Errorf("%w: bundle_id mismatch", ErrEvidenceInvalid)
	}

	// Constant-time SIGNATURE.hmac verification and signing policy enforcement.
	if !manifest.Signed {
		if hasSig {
			return res, fmt.Errorf("%w: unsigned bundle must not contain %s", ErrEvidenceSignatureInvalid, evidenceSignatureFile)
		}
		if len(opts.Key) > 0 {
			return res, fmt.Errorf("%w: verification key supplied for unsigned bundle", ErrEvidenceSignatureInvalid)
		}
		if opts.RequireSigned {
			return res, fmt.Errorf("%w: bundle is not signed", ErrEvidenceSignatureInvalid)
		}
	} else {
		if !hasSig {
			return res, fmt.Errorf("%w: signed bundle missing %s", ErrEvidenceSignatureInvalid, evidenceSignatureFile)
		}
		parsedSig, err := parseEvidenceSignature(rawSig)
		if err != nil {
			return res, err
		}
		if parsedSig.SchemaVersion != EvidenceSchemaVersion {
			return res, fmt.Errorf("%w: signature schema_version mismatch", ErrEvidenceSignatureInvalid)
		}
		if parsedSig.SignatureAlg != EvidenceSignatureAlg {
			return res, fmt.Errorf("%w: unsupported signature_alg", ErrEvidenceSignatureInvalid)
		}
		if subtle.ConstantTimeCompare([]byte(parsedSig.KeyID), []byte(manifest.KeyID)) != 1 {
			return res, fmt.Errorf("%w: signature key_id does not match manifest", ErrEvidenceSignatureInvalid)
		}
		if subtle.ConstantTimeCompare([]byte(parsedSig.ManifestSHA256), []byte(res.ManifestSHA256)) != 1 {
			return res, fmt.Errorf("%w: signature manifest_sha256 mismatch", ErrEvidenceSignatureInvalid)
		}

		var gotMAC [sha256.Size]byte
		if _, err := hex.Decode(gotMAC[:], []byte(parsedSig.SignatureHex)); err != nil {
			return res, fmt.Errorf("%w: malformed signature_hex", ErrEvidenceSignatureInvalid)
		}

		if len(opts.Key) > 0 {
			expectedKeyID := EvidenceKeyID(opts.Key)
			expectedMAC := computeEvidenceSignature(opts.Key, rawManifest)
			macOK := hmac.Equal(gotMAC[:], expectedMAC[:])
			kidOK := len(parsedSig.KeyID) == len(expectedKeyID) &&
				subtle.ConstantTimeCompare([]byte(parsedSig.KeyID), []byte(expectedKeyID)) == 1
			if !macOK || !kidOK {
				return res, fmt.Errorf("%w: HMAC-SHA256 signature verification failed", ErrEvidenceSignatureInvalid)
			}
			res.SignatureVerified = true
		} else if opts.RequireSigned {
			return res, fmt.Errorf("%w: verification key required to validate signed bundle", ErrEvidenceSignatureInvalid)
		}
	}

	// Constant-time per-file size and SHA-256 verification.
	for _, entry := range manifest.Files {
		data, ok := payloads[entry.Path]
		if !ok {
			return res, fmt.Errorf("%w: missing payload file %q", ErrEvidenceInvalid, entry.Path)
		}
		if int64(len(data)) != entry.Size {
			return res, fmt.Errorf("%w: file %q size mismatch (got %d, manifest %d)", ErrEvidenceDigestMismatch, entry.Path, len(data), entry.Size)
		}
		var expectedSum [sha256.Size]byte
		if _, err := hex.Decode(expectedSum[:], []byte(entry.SHA256)); err != nil {
			return res, fmt.Errorf("%w: malformed sha256 for %q", ErrEvidenceInvalid, entry.Path)
		}
		gotSum := sha256.Sum256(data)
		if subtle.ConstantTimeCompare(gotSum[:], expectedSum[:]) != 1 {
			return res, fmt.Errorf("%w: file %q sha256 mismatch", ErrEvidenceDigestMismatch, entry.Path)
		}
	}

	res.Valid = true
	res.Files = slices.Clone(manifest.Files)
	return res, nil
}

// VerifyEvidenceBundleFile safely reads a regular, non-symlink .tar.gz file
// within MaxEvidenceCompressedBytes (using Lstat + SameFile TOCTOU verification)
// and verifies it via VerifyEvidenceBundle.
func VerifyEvidenceBundleFile(path string, opts EvidenceVerifyOptions) (EvidenceVerifyResult, error) {
	if len(opts.Key) > 0 {
		if err := validateEvidenceKey(opts.Key); err != nil {
			return EvidenceVerifyResult{}, err
		}
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file path is empty", ErrEvidenceInvalid)
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return EvidenceVerifyResult{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file must not be a symlink", ErrEvidenceInvalid)
	}
	if !info.Mode().IsRegular() {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file must be a regular file", ErrEvidenceInvalid)
	}
	if info.Size() > MaxEvidenceCompressedBytes {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceCompressedBytes)
	}

	f, err := os.Open(trimmed)
	if err != nil {
		return EvidenceVerifyResult{}, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return EvidenceVerifyResult{}, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file changed while opening", ErrEvidenceInvalid)
	}
	if opened.Size() > MaxEvidenceCompressedBytes {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceCompressedBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxEvidenceCompressedBytes+1))
	if err != nil {
		return EvidenceVerifyResult{}, err
	}
	if len(raw) > MaxEvidenceCompressedBytes {
		return EvidenceVerifyResult{}, fmt.Errorf("%w: bundle file exceeds maximum size (%d bytes)", ErrEvidenceInvalid, MaxEvidenceCompressedBytes)
	}
	return VerifyEvidenceBundle(raw, opts)
}

type evidenceCountingWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (c *evidenceCountingWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.max-c.n {
		return 0, errEvidenceDecompressLimit
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type evidenceLimitReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (l *evidenceLimitReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return n, errEvidenceDecompressLimit
	}
	return n, err
}

func validateEvidenceKey(key []byte) error {
	if len(key) < EvidenceMinKeyBytes || len(key) > EvidenceMaxKeyBytes {
		return fmt.Errorf("%w: key length must be %d..%d bytes, got %d", ErrEvidenceKeyInvalid, EvidenceMinKeyBytes, EvidenceMaxKeyBytes, len(key))
	}
	return nil
}

func trimEvidenceOuterNewline(b []byte) []byte {
	if bytes.HasPrefix(b, []byte("\r\n")) {
		b = b[2:]
	} else if bytes.HasPrefix(b, []byte("\n")) || bytes.HasPrefix(b, []byte("\r")) {
		b = b[1:]
	}
	if bytes.HasSuffix(b, []byte("\r\n")) {
		b = b[:len(b)-2]
	} else if bytes.HasSuffix(b, []byte("\n")) || bytes.HasSuffix(b, []byte("\r")) {
		b = b[:len(b)-1]
	}
	return b
}

func isValidEvidenceSource(source string) bool {
	return source == EvidenceSourceConsoleLive || source == EvidenceSourceForensicsOffline
}

func validateEvidenceCampaignFilter(cf string) error {
	if len(cf) > maxEvidenceCampaignLen {
		return fmt.Errorf("%w: campaign_filter exceeds %d bytes", ErrEvidenceInvalid, maxEvidenceCampaignLen)
	}
	if !utf8.ValidString(cf) || hasEvidenceControl(cf) {
		return fmt.Errorf("%w: campaign_filter contains invalid characters", ErrEvidenceInvalid)
	}
	return nil
}

func hasEvidenceControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func isSafeEvidencePath(name string) bool {
	if len(name) == 0 || len(name) > maxEvidencePathLen {
		return false
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 0x21 || c > 0x7e || c == '\\' || c == ':' {
			return false
		}
	}
	if strings.Contains(name, "..") {
		return false
	}
	if path.Clean(name) != name {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func verifyCommonCoreFilesPresent(payloads map[string][]byte) error {
	for _, req := range []string{"iocs.csv", "sigma-rules.yml", "timeline.json"} {
		if _, ok := payloads[req]; !ok {
			return fmt.Errorf("%w: missing required core artifact %q", ErrEvidenceInvalid, req)
		}
	}
	return nil
}

func computeEvidenceBundleID(source, campaignFilter string, files []EvidenceFileEntry) string {
	h := sha256.New()
	_, _ = h.Write([]byte(EvidenceIDDomainPrefix))
	_, _ = h.Write([]byte(source))
	_, _ = h.Write([]byte("\n"))
	_, _ = h.Write([]byte(campaignFilter))
	_, _ = h.Write([]byte("\n"))
	for _, f := range files {
		_, _ = h.Write([]byte(f.Path))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(f.SHA256))
		_, _ = h.Write([]byte("\n"))
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return evidenceBundleIDPrefix + hex.EncodeToString(sum[:evidenceBundleIDHexLen/2])
}

func computeEvidenceSignature(key, rawManifest []byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(EvidenceDomainPrefix))
	_, _ = mac.Write(rawManifest)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	return sum
}

func marshalEvidenceManifest(m EvidenceManifest) ([]byte, error) {
	if m.Files == nil {
		m.Files = []EvidenceFileEntry{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func formatEvidenceSignature(keyID string, rawManifest, key []byte) []byte {
	manifestSum := sha256.Sum256(rawManifest)
	sigSum := computeEvidenceSignature(key, rawManifest)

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
	b.WriteString(hex.EncodeToString(manifestSum[:]))
	b.WriteByte('\n')
	b.WriteString("signature_hex=")
	b.WriteString(hex.EncodeToString(sigSum[:]))
	b.WriteByte('\n')
	return []byte(b.String())
}

func parseEvidenceSignature(raw []byte) (parsedEvidenceSignature, error) {
	if len(raw) == 0 || len(raw) > maxEvidenceSignatureBytes {
		return parsedEvidenceSignature{}, fmt.Errorf("%w: SIGNATURE.hmac length out of bounds", ErrEvidenceSignatureInvalid)
	}
	if !utf8.Valid(raw) {
		return parsedEvidenceSignature{}, fmt.Errorf("%w: SIGNATURE.hmac is not valid UTF-8", ErrEvidenceSignatureInvalid)
	}
	for _, c := range raw {
		if c == '\r' || c == 0 {
			return parsedEvidenceSignature{}, fmt.Errorf("%w: SIGNATURE.hmac contains forbidden byte", ErrEvidenceSignatureInvalid)
		}
	}

	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	lines := strings.Split(string(trimmed), "\n")
	if len(lines) != 5 {
		return parsedEvidenceSignature{}, fmt.Errorf("%w: SIGNATURE.hmac must contain exactly 5 LF lines", ErrEvidenceSignatureInvalid)
	}

	parseKV := func(line, wantKey string) (string, error) {
		prefix := wantKey + "="
		if !strings.HasPrefix(line, prefix) {
			return "", fmt.Errorf("%w: expected %s line in SIGNATURE.hmac", ErrEvidenceSignatureInvalid, wantKey)
		}
		val := line[len(prefix):]
		if val == "" || hasEvidenceControl(val) {
			return "", fmt.Errorf("%w: invalid %s value in SIGNATURE.hmac", ErrEvidenceSignatureInvalid, wantKey)
		}
		return val, nil
	}

	var out parsedEvidenceSignature
	var err error
	if out.SchemaVersion, err = parseKV(lines[0], "schema_version"); err != nil {
		return parsedEvidenceSignature{}, err
	}
	if out.SignatureAlg, err = parseKV(lines[1], "signature_alg"); err != nil {
		return parsedEvidenceSignature{}, err
	}
	if out.KeyID, err = parseKV(lines[2], "key_id"); err != nil {
		return parsedEvidenceSignature{}, err
	}
	if out.ManifestSHA256, err = parseKV(lines[3], "manifest_sha256"); err != nil {
		return parsedEvidenceSignature{}, err
	}
	if out.SignatureHex, err = parseKV(lines[4], "signature_hex"); err != nil {
		return parsedEvidenceSignature{}, err
	}

	if !isEvidenceLowerHex(out.KeyID, evidenceKeyIDHexLen) {
		return parsedEvidenceSignature{}, fmt.Errorf("%w: invalid key_id format in SIGNATURE.hmac", ErrEvidenceSignatureInvalid)
	}
	if !isEvidenceLowerHex(out.ManifestSHA256, evidenceSHA256HexLen) {
		return parsedEvidenceSignature{}, fmt.Errorf("%w: invalid manifest_sha256 format in SIGNATURE.hmac", ErrEvidenceSignatureInvalid)
	}
	if !isEvidenceLowerHex(out.SignatureHex, evidenceSHA256HexLen) {
		return parsedEvidenceSignature{}, fmt.Errorf("%w: invalid signature_hex format in SIGNATURE.hmac", ErrEvidenceSignatureInvalid)
	}
	return out, nil
}

// decodeEvidenceManifestStrict parses MANIFEST.json token-by-token, rejecting
// unknown fields, duplicate fields, non-integer numbers, missing required fields,
// and any trailing data after the top-level JSON object.
func decodeEvidenceManifestStrict(raw []byte) (EvidenceManifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return EvidenceManifest{}, fmt.Errorf("%w: invalid MANIFEST.json", ErrEvidenceInvalid)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return EvidenceManifest{}, fmt.Errorf("%w: MANIFEST.json must be a JSON object", ErrEvidenceInvalid)
	}

	var m EvidenceManifest
	var seen uint16

	const (
		bitSchemaVersion uint16 = 1 << iota
		bitVersion
		bitBundleID
		bitSource
		bitGeneratedAt
		bitCampaignFilter
		bitSigned
		bitSignatureAlg
		bitKeyID
		bitFileCount
		bitTotalBytes
		bitFiles
	)

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return EvidenceManifest{}, fmt.Errorf("%w: invalid MANIFEST.json field key", ErrEvidenceInvalid)
		}
		key, ok := keyTok.(string)
		if !ok {
			return EvidenceManifest{}, fmt.Errorf("%w: expected string key in MANIFEST.json", ErrEvidenceInvalid)
		}

		var bit uint16
		switch key {
		case "schema_version":
			bit = bitSchemaVersion
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.SchemaVersion = s
		case "version":
			bit = bitVersion
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.Version = s
		case "bundle_id":
			bit = bitBundleID
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.BundleID = s
		case "source":
			bit = bitSource
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.Source = s
		case "generated_at":
			bit = bitGeneratedAt
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.GeneratedAt = s
		case "campaign_filter":
			bit = bitCampaignFilter
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.CampaignFilter = s
		case "signed":
			bit = bitSigned
			valTok, err := dec.Token()
			if err != nil {
				return EvidenceManifest{}, fmt.Errorf("%w: invalid signed value", ErrEvidenceInvalid)
			}
			b, ok := valTok.(bool)
			if !ok {
				return EvidenceManifest{}, fmt.Errorf("%w: signed must be a boolean", ErrEvidenceInvalid)
			}
			m.Signed = b
		case "signature_alg":
			bit = bitSignatureAlg
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.SignatureAlg = s
		case "key_id":
			bit = bitKeyID
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.KeyID = s
		case "file_count":
			bit = bitFileCount
			n, err := readStrictJSONInt64(dec, key)
			if err != nil || n > MaxEvidenceFiles {
				return EvidenceManifest{}, fmt.Errorf("%w: invalid file_count", ErrEvidenceInvalid)
			}
			m.FileCount = int(n)
		case "total_bytes":
			bit = bitTotalBytes
			n, err := readStrictJSONInt64(dec, key)
			if err != nil {
				return EvidenceManifest{}, fmt.Errorf("%w: invalid total_bytes", ErrEvidenceInvalid)
			}
			m.TotalBytes = n
		case "files":
			bit = bitFiles
			entries, err := decodeEvidenceFilesArrayStrict(dec)
			if err != nil {
				return EvidenceManifest{}, err
			}
			m.Files = entries
		default:
			return EvidenceManifest{}, fmt.Errorf("%w: unknown field %q in MANIFEST.json", ErrEvidenceInvalid, key)
		}

		if seen&bit != 0 {
			return EvidenceManifest{}, fmt.Errorf("%w: duplicate field %q in MANIFEST.json", ErrEvidenceInvalid, key)
		}
		seen |= bit
	}

	endTok, err := dec.Token()
	if err != nil {
		return EvidenceManifest{}, fmt.Errorf("%w: invalid MANIFEST.json object termination", ErrEvidenceInvalid)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return EvidenceManifest{}, fmt.Errorf("%w: expected closing brace in MANIFEST.json", ErrEvidenceInvalid)
	}
	if _, err := dec.Token(); err != io.EOF {
		return EvidenceManifest{}, fmt.Errorf("%w: trailing data after MANIFEST.json", ErrEvidenceInvalid)
	}

	const requiredMask = bitSchemaVersion | bitVersion | bitBundleID | bitSource |
		bitGeneratedAt | bitSigned | bitFileCount | bitTotalBytes | bitFiles
	if seen&requiredMask != requiredMask {
		return EvidenceManifest{}, fmt.Errorf("%w: MANIFEST.json missing required fields", ErrEvidenceInvalid)
	}
	return m, nil
}

func decodeEvidenceFilesArrayStrict(dec *json.Decoder) ([]EvidenceFileEntry, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid files array", ErrEvidenceInvalid)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, fmt.Errorf("%w: files must be a JSON array", ErrEvidenceInvalid)
	}

	entries := make([]EvidenceFileEntry, 0, 8)
	for dec.More() {
		if len(entries) >= MaxEvidenceFiles {
			return nil, fmt.Errorf("%w: manifest files array exceeds limit (%d)", ErrEvidenceInvalid, MaxEvidenceFiles)
		}
		entry, err := decodeEvidenceFileEntryStrict(dec)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}

	endTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid files array termination", ErrEvidenceInvalid)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return nil, fmt.Errorf("%w: expected closing bracket for files", ErrEvidenceInvalid)
	}
	return entries, nil
}

func decodeEvidenceFileEntryStrict(dec *json.Decoder) (EvidenceFileEntry, error) {
	tok, err := dec.Token()
	if err != nil {
		return EvidenceFileEntry{}, fmt.Errorf("%w: invalid file entry object", ErrEvidenceInvalid)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return EvidenceFileEntry{}, fmt.Errorf("%w: file entry must be a JSON object", ErrEvidenceInvalid)
	}

	var e EvidenceFileEntry
	var seen uint8
	const (
		bitPath uint8 = 1 << iota
		bitSize
		bitSHA256
	)

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return EvidenceFileEntry{}, fmt.Errorf("%w: invalid file entry field key", ErrEvidenceInvalid)
		}
		key, ok := keyTok.(string)
		if !ok {
			return EvidenceFileEntry{}, fmt.Errorf("%w: expected string key in file entry", ErrEvidenceInvalid)
		}

		var bit uint8
		switch key {
		case "path":
			bit = bitPath
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceFileEntry{}, err
			}
			e.Path = s
		case "size":
			bit = bitSize
			n, err := readStrictJSONInt64(dec, key)
			if err != nil {
				return EvidenceFileEntry{}, err
			}
			e.Size = n
		case "sha256":
			bit = bitSHA256
			s, err := readStrictJSONString(dec, key)
			if err != nil {
				return EvidenceFileEntry{}, err
			}
			e.SHA256 = s
		default:
			return EvidenceFileEntry{}, fmt.Errorf("%w: unknown field %q in manifest file entry", ErrEvidenceInvalid, key)
		}

		if seen&bit != 0 {
			return EvidenceFileEntry{}, fmt.Errorf("%w: duplicate field %q in manifest file entry", ErrEvidenceInvalid, key)
		}
		seen |= bit
	}

	endTok, err := dec.Token()
	if err != nil {
		return EvidenceFileEntry{}, fmt.Errorf("%w: invalid file entry termination", ErrEvidenceInvalid)
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return EvidenceFileEntry{}, fmt.Errorf("%w: expected closing brace in file entry", ErrEvidenceInvalid)
	}
	if seen != (bitPath | bitSize | bitSHA256) {
		return EvidenceFileEntry{}, fmt.Errorf("%w: file entry missing required fields", ErrEvidenceInvalid)
	}
	return e, nil
}

func readStrictJSONString(dec *json.Decoder, field string) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("%w: invalid %s value", ErrEvidenceInvalid, field)
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("%w: %s must be a string", ErrEvidenceInvalid, field)
	}
	return s, nil
}

func readStrictJSONInt64(dec *json.Decoder, field string) (int64, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, fmt.Errorf("%w: invalid %s value", ErrEvidenceInvalid, field)
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%w: %s must be an integer", ErrEvidenceInvalid, field)
	}
	s := string(num)
	if len(s) == 0 {
		return 0, fmt.Errorf("%w: empty %s", ErrEvidenceInvalid, field)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("%w: %s must be a non-negative integer", ErrEvidenceInvalid, field)
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("%w: invalid %s integer", ErrEvidenceInvalid, field)
	}
	return v, nil
}

func validateEvidenceManifest(m *EvidenceManifest, payloads map[string][]byte) error {
	if hasEvidenceControl(m.SchemaVersion) ||
		hasEvidenceControl(m.Version) ||
		hasEvidenceControl(m.BundleID) ||
		hasEvidenceControl(m.Source) ||
		hasEvidenceControl(m.GeneratedAt) ||
		hasEvidenceControl(m.CampaignFilter) ||
		hasEvidenceControl(m.SignatureAlg) ||
		hasEvidenceControl(m.KeyID) {
		return fmt.Errorf("%w: manifest contains forbidden control character", ErrEvidenceInvalid)
	}
	if m.SchemaVersion != EvidenceSchemaVersion {
		return fmt.Errorf("%w: unsupported schema_version %q", ErrEvidenceInvalid, m.SchemaVersion)
	}
	if m.Version != EvidenceVersion {
		return fmt.Errorf("%w: unsupported version %q", ErrEvidenceInvalid, m.Version)
	}
	if !isValidEvidenceSource(m.Source) {
		return fmt.Errorf("%w: unsupported source %q", ErrEvidenceInvalid, m.Source)
	}
	if err := validateEvidenceTimestampUTC(m.GeneratedAt); err != nil {
		return fmt.Errorf("%w: invalid generated_at: %w", ErrEvidenceInvalid, err)
	}
	if err := validateEvidenceCampaignFilter(m.CampaignFilter); err != nil {
		return err
	}
	if !strings.HasPrefix(m.BundleID, evidenceBundleIDPrefix) ||
		!isEvidenceLowerHex(m.BundleID[len(evidenceBundleIDPrefix):], evidenceBundleIDHexLen) {
		return fmt.Errorf("%w: invalid bundle_id format", ErrEvidenceInvalid)
	}

	if m.Signed {
		if m.SignatureAlg != EvidenceSignatureAlg {
			return fmt.Errorf("%w: unsupported signature_alg %q", ErrEvidenceInvalid, m.SignatureAlg)
		}
		if !isEvidenceLowerHex(m.KeyID, evidenceKeyIDHexLen) {
			return fmt.Errorf("%w: invalid key_id format", ErrEvidenceInvalid)
		}
	} else {
		if m.SignatureAlg != "" || m.KeyID != "" {
			return fmt.Errorf("%w: unsigned manifest must not declare signature_alg or key_id", ErrEvidenceInvalid)
		}
	}

	if len(m.Files) == 0 || m.FileCount != len(m.Files) || len(m.Files) > MaxEvidenceFiles-1 {
		return fmt.Errorf("%w: file_count mismatch or out of bounds", ErrEvidenceInvalid)
	}

	var sumBytes int64
	manifestSet := make(map[string]bool, len(m.Files))
	for i, entry := range m.Files {
		if !isSafeEvidencePath(entry.Path) || entry.Path == evidenceManifestFile || entry.Path == evidenceSignatureFile {
			return fmt.Errorf("%w: invalid manifest file path %q", ErrEvidenceInvalid, entry.Path)
		}
		if i > 0 && m.Files[i-1].Path >= entry.Path {
			return fmt.Errorf("%w: manifest files must be strictly sorted ascending without duplicates", ErrEvidenceInvalid)
		}
		if entry.Size < 0 || entry.Size > MaxEvidenceSingleFileBytes {
			return fmt.Errorf("%w: manifest file %q size out of bounds", ErrEvidenceInvalid, entry.Path)
		}
		if entry.Size > MaxEvidenceTotalBytes-sumBytes {
			return fmt.Errorf("%w: manifest total size exceeds limit", ErrEvidenceInvalid)
		}
		if !isEvidenceLowerHex(entry.SHA256, evidenceSHA256HexLen) {
			return fmt.Errorf("%w: invalid sha256 for %q", ErrEvidenceInvalid, entry.Path)
		}
		sumBytes += entry.Size
		manifestSet[entry.Path] = true
	}
	if sumBytes != m.TotalBytes {
		return fmt.Errorf("%w: total_bytes mismatch (got %d, sum %d)", ErrEvidenceInvalid, m.TotalBytes, sumBytes)
	}

	for _, req := range []string{"iocs.csv", "sigma-rules.yml", "timeline.json"} {
		if !manifestSet[req] {
			return fmt.Errorf("%w: missing required core artifact %q in manifest", ErrEvidenceInvalid, req)
		}
	}

	if len(payloads) != len(m.Files) {
		return fmt.Errorf("%w: archive payload set does not match MANIFEST.json (archive=%d, manifest=%d)", ErrEvidenceInvalid, len(payloads), len(m.Files))
	}
	for _, entry := range m.Files {
		if _, ok := payloads[entry.Path]; !ok {
			return fmt.Errorf("%w: manifest file %q missing from archive", ErrEvidenceInvalid, entry.Path)
		}
	}
	return nil
}

func validateEvidenceTimestampUTC(s string) error {
	if len(s) < 20 || !strings.HasSuffix(s, "Z") {
		return errors.New("timestamp must be RFC3339 UTC ending in Z")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || c == '-' || c == ':' || c == 'T' || c == 'Z' || c == '.') {
			return errors.New("invalid character in timestamp")
		}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return err
	}
	u := t.UTC()
	if y := u.Year(); y < 1970 || y > 9999 {
		return errors.New("timestamp out of range")
	}
	return nil
}

func isEvidenceLowerHex(s string, expectedLen int) bool {
	if len(s) != expectedLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func marshalTimelineReportJSON(tl TimelineReport) ([]byte, error) {
	norm := normalizeTimelineReport(tl)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(norm); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func normalizeTimelineReport(tl TimelineReport) TimelineReport {
	if tl.SchemaVersion == "" {
		tl.SchemaVersion = TimelineSchemaVersion
	}
	if tl.GeneratedAt == "" {
		tl.GeneratedAt = epochZeroRFC3339
	}
	if tl.Meta.Limit <= 0 {
		tl.Meta.Limit = MaxOfflineTimelineEvents
	}
	if tl.Campaigns == nil {
		tl.Campaigns = []string{}
	}
	if tl.Events == nil {
		tl.Events = []KillChainEvent{}
	}
	if tl.TokenLineages == nil {
		tl.TokenLineages = []TokenLineage{}
	}
	if tl.PhaseSummary == nil {
		tl.PhaseSummary = []PhaseSummaryEntry{}
	}
	return tl
}

func renderTimelineReportMarkdown(tl TimelineReport) []byte {
	tl = normalizeTimelineReport(tl)
	m := tl.Meta

	var b strings.Builder
	b.Grow(4096)

	b.WriteString("# Ouroboros 攻击杀伤链与 HoneyToken 血缘时间线报告\n\n")
	b.WriteString("- **Schema 版本**：`" + sanitizeMarkdownInline(tl.SchemaVersion) + "`\n")
	b.WriteString("- **生成时间 (UTC)**：`" + sanitizeMarkdownInline(tl.GeneratedAt) + "`\n")
	b.WriteString("- **修订版本 (Revision)**：`" + sanitizeMarkdownInline(nonEmptyOrDash(m.Revision)) + "`\n")
	campList := "-"
	if len(tl.Campaigns) > 0 {
		shown := limitStrings(tl.Campaigns, 8)
		campList = strings.Join(shown, ", ")
		if len(tl.Campaigns) > 8 {
			campList += fmt.Sprintf(" (+%d)", len(tl.Campaigns)-8)
		}
	}
	fmt.Fprintf(&b, "- **涉及战役 (%d)**：`%s`\n", m.CampaignCount, sanitizeMarkdownInline(campList))
	fmt.Fprintf(&b, "- **时间线统计**：事件 %d（匹配 %d / 上限 %d / 截断=%t）/ 令牌血缘 %d / 跨 Worker 跳变 %d / 跨协议跳变 %d / 总耗时 %d ms\n\n",
		m.EventCount, m.TotalMatchedEvents, m.Limit, m.Truncated, m.LineageCount, m.CrossWorkerHops, m.CrossProtocolHops, m.TotalDurationMS)

	b.WriteString("## 1. 杀伤链阶段耗时分布\n\n")
	if len(tl.PhaseSummary) == 0 {
		b.WriteString("当前输入日志中未观测到有效杀伤链阶段事件。\n\n")
	} else {
		b.WriteString("| 阶段 (Phase) | MITRE 战术 (Tactic) | 事件数 | 首次观测 (UTC) | 末次观测 (UTC) | 耗时 (ms) | 涉及协议 | MITRE 技术 |\n")
		b.WriteString("| :--- | :--- | ---: | :--- | :--- | ---: | :--- | :--- |\n")
		for _, ps := range tl.PhaseSummary {
			fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %d | %s | %s |\n",
				escapeMarkdownCell(ps.Phase),
				escapeMarkdownCell(ps.Tactic),
				ps.EventCount,
				escapeMarkdownCell(nonEmptyOrDash(ps.FirstSeen)),
				escapeMarkdownCell(nonEmptyOrDash(ps.LastSeen)),
				ps.DurationMS,
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ps.Protocols, ", "))),
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ps.MITREIDs, ", "))),
			)
		}
		b.WriteString("\n")
	}

	b.WriteString("## 2. HoneyToken 血缘与跨协议跳链\n\n")
	if len(tl.TokenLineages) == 0 {
		b.WriteString("当前输入日志中未观测到 HoneyToken 签发或兑现血缘记录。\n\n")
	} else {
		b.WriteString("| Token ID | 战役 ID | 通道 | 签发者 / 协议 | 兑现者 / 协议 | 中继耗时 (ms) | 跨 Worker | 跨协议 | 血缘跳链轨迹 |\n")
		b.WriteString("| :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- |\n")
		for _, lin := range tl.TokenLineages {
			mintCol := formatActorProto(lin.MintedBy, lin.MintedProtocol)
			redeemCol := formatActorProto(lin.RedeemedBy, lin.RedeemedProtocol)
			hopParts := make([]string, 0, len(lin.Hops))
			for _, h := range lin.Hops {
				hopParts = append(hopParts, fmt.Sprintf("#%d %s(%s, +%dms)",
					h.Step, h.Action, formatActorProto(h.WorkerID, h.Protocol), h.DeltaMS))
			}
			hopChain := "-"
			if len(hopParts) > 0 {
				hopChain = strings.Join(hopParts, " -> ")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %t | %t | %s |\n",
				escapeMarkdownCell(nonEmptyOrDash(lin.TokenID)),
				escapeMarkdownCell(nonEmptyOrDash(lin.CampaignID)),
				escapeMarkdownCell(nonEmptyOrDash(lin.Channel)),
				escapeMarkdownCell(mintCol),
				escapeMarkdownCell(redeemCol),
				lin.RelayMS,
				lin.CrossWorker,
				lin.CrossProtocol,
				escapeMarkdownCell(hopChain),
			)
		}
		b.WriteString("\n")
	}

	b.WriteString("## 3. 杀伤链事件时间轴\n\n")
	if len(tl.Events) == 0 {
		b.WriteString("当前输入日志中未观测到杀伤链事件记录。\n")
	} else {
		b.WriteString("| 步骤 | 时间 (UTC) | 相对耗时 (ms) | 战役 | Worker | 来源 IP | 协议 | 阶段 | 动作 | 严重度 | 深度 | 令牌 (通道) | 跨 Worker / 协议 | MITRE | 摘要 |\n")
		b.WriteString("| ---: | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- |\n")
		for _, ev := range tl.Events {
			tokCol := "-"
			if ev.TokenID != "" {
				if ev.TokenChannel != "" {
					tokCol = ev.TokenID + " (" + ev.TokenChannel + ")"
				} else {
					tokCol = ev.TokenID
				}
			}
			crossCol := fmt.Sprintf("%t / %t", ev.CrossWorker, ev.CrossProtocol)
			fmt.Fprintf(&b, "| %d | %s | +%d | %s | %s | %s | %s | %s | %s | %s | %d | %s | %s | %s | %s |\n",
				ev.Step,
				escapeMarkdownCell(nonEmptyOrDash(ev.Timestamp)),
				ev.DeltaMS,
				escapeMarkdownCell(nonEmptyOrDash(ev.CampaignID)),
				escapeMarkdownCell(nonEmptyOrDash(ev.WorkerID)),
				escapeMarkdownCell(nonEmptyOrDash(ev.IP)),
				escapeMarkdownCell(nonEmptyOrDash(ev.Protocol)),
				escapeMarkdownCell(ev.Phase),
				escapeMarkdownCell(nonEmptyOrDash(ev.Action)),
				escapeMarkdownCell(nonEmptyOrDash(ev.Severity)),
				ev.Depth,
				escapeMarkdownCell(tokCol),
				escapeMarkdownCell(crossCol),
				escapeMarkdownCell(nonEmptyOrDash(strings.Join(ev.MITREIDs, ", "))),
				escapeMarkdownCell(nonEmptyOrDash(ev.Summary)),
			)
		}
		if m.Truncated {
			fmt.Fprintf(&b, "\n> 注：离线杀伤链时间线已达上限 %d 条（总匹配 %d 条记录）。\n", m.Limit, m.TotalMatchedEvents)
		}
	}

	return []byte(b.String())
}

func filterReportByCampaign(rep Report, campID string) Report {
	filteredCamps := make([]CampaignReport, 0, 1)
	protoSet := make(map[string]bool)
	ipSet := make(map[string]bool)
	tokSet := make(map[string]bool)
	sevCounts := make(map[string]int)

	var (
		eventsParsed   int
		signalsParsed  int
		workersTotal   int
		tokensRedeemed int
		correlations   int
		maxDepth       int
		totalBytes     uint64
		totalLatencyMS uint64
		estTokens      uint64
		firstSeen      time.Time
		lastSeen       time.Time
		maxTier        = "L1"
	)

	for _, c := range rep.Campaigns {
		if c.CampaignID != campID {
			continue
		}
		filteredCamps = append(filteredCamps, c)
		eventsParsed += c.EventCount
		signalsParsed += c.SignalCount
		workersTotal += len(c.Workers)
		tokensRedeemed += c.TokensRedeemed
		correlations += c.Correlations
		if c.MaxDepth > maxDepth {
			maxDepth = c.MaxDepth
		}
		totalBytes += c.OutboundBytes
		totalLatencyMS += c.TotalLatencyMS
		estTokens += c.EstClientTokens
		if tierRank(c.RecommendedTier) > tierRank(maxTier) {
			maxTier = c.RecommendedTier
		}
		for _, p := range c.Protocols {
			if p != "" {
				protoSet[p] = true
			}
		}
		for _, w := range c.Workers {
			for _, ip := range w.IPs {
				if ip != "" {
					ipSet[ip] = true
				}
			}
		}
		for _, tok := range c.HoneyTokens {
			if tok != "" {
				tokSet[tok] = true
			}
		}
		for _, te := range c.Timeline {
			if te.Severity != "" {
				sevCounts[te.Severity]++
			}
		}
		if t := parseTimelineTime(c.FirstSeen); !t.IsZero() {
			if firstSeen.IsZero() || t.Before(firstSeen) {
				firstSeen = t
			}
		}
		if t := parseTimelineTime(c.LastSeen); !t.IsZero() {
			if lastSeen.IsZero() || t.After(lastSeen) {
				lastSeen = t
			}
		}
	}

	filteredIOCs := make([]IOCEntry, 0)
	for _, ioc := range rep.IOCs {
		if ioc.CampaignID == campID {
			filteredIOCs = append(filteredIOCs, ioc)
		}
	}

	filteredMITRE := make([]MITREMatch, 0)
	for _, m := range rep.MITRE {
		if slices.Contains(m.CampaignIDs, campID) {
			cp := m
			cp.CampaignIDs = []string{campID}
			filteredMITRE = append(filteredMITRE, cp)
		}
	}

	var filteredRecs []timelineSourceRecord
	if len(rep.timelineRecords) > 0 {
		filteredRecs = make([]timelineSourceRecord, 0, len(rep.timelineRecords))
		for _, r := range rep.timelineRecords {
			if r.campaignID == campID {
				filteredRecs = append(filteredRecs, r)
			}
		}
	}

	out := rep
	out.Campaigns = filteredCamps
	out.IOCs = filteredIOCs
	out.MITRE = filteredMITRE
	out.timelineRecords = filteredRecs
	out.timelineTotal = len(filteredRecs)
	out.Summary = Summary{
		TotalLines:         rep.Summary.TotalLines,
		EventsParsed:       eventsParsed,
		SignalsParsed:      signalsParsed,
		NativeRecords:      rep.Summary.NativeRecords,
		OCSFRecords:        rep.Summary.OCSFRecords,
		ParseErrors:        rep.Summary.ParseErrors,
		CampaignsTotal:     len(filteredCamps),
		CampaignsDropped:   0,
		WorkersTotal:       workersTotal,
		UniqueIPs:          len(ipSet),
		TokensObserved:     len(tokSet),
		TokensRedeemed:     tokensRedeemed,
		Correlations:       correlations,
		MaxDepth:           maxDepth,
		TotalBytes:         totalBytes,
		TotalLatencyMS:     totalLatencyMS,
		EstClientTokens:    estTokens,
		EstADCR:            computeOfflineADCR(estTokens, uint64(eventsParsed), totalBytes),
		MITRECount:         len(filteredMITRE),
		IOCCount:           len(filteredIOCs),
		IOCsDropped:        0,
		FirstSeen:          formatTimeOrEmpty(firstSeen),
		LastSeen:           formatTimeOrEmpty(lastSeen),
		Protocols:          nonNilStrings(sortedKeys(protoSet)),
		SeverityCounts:     sevCounts,
		RecommendedMaxTier: maxTier,
		RecommendedAction:  actionForTier(maxTier),
	}
	return out
}

func filterTimelineByCampaign(tl TimelineReport, campID string) TimelineReport {
	tl = normalizeTimelineReport(tl)
	camps := make([]string, 0, 1)
	for _, c := range tl.Campaigns {
		if c == campID {
			camps = append(camps, c)
		}
	}

	events := make([]KillChainEvent, 0, len(tl.Events))
	eventTimes := make([]time.Time, 0, len(tl.Events))
	var baseTime time.Time
	for _, ev := range tl.Events {
		if ev.CampaignID != campID {
			continue
		}
		t := parseTimelineTime(ev.Timestamp)
		if baseTime.IsZero() && !t.IsZero() {
			baseTime = t
		}
		cp := ev
		cp.Step = len(events) + 1
		if !baseTime.IsZero() && !t.IsZero() && t.After(baseTime) {
			cp.DeltaMS = t.Sub(baseTime).Milliseconds()
		} else {
			cp.DeltaMS = 0
		}
		events = append(events, cp)
		eventTimes = append(eventTimes, t)
	}

	lineages := make([]TokenLineage, 0, len(tl.TokenLineages))
	for _, lin := range tl.TokenLineages {
		if lin.CampaignID == campID {
			lineages = append(lineages, lin)
		}
	}

	type phaseAcc struct {
		count     int
		first     time.Time
		last      time.Time
		protocols map[string]bool
		mitre     map[string]bool
	}
	buckets := make(map[string]*phaseAcc, len(canonicalKillChainPhases))
	crossWorker := 0
	crossProto := 0
	var firstNZ, lastNZ time.Time

	for i, ev := range events {
		if ev.CrossWorker {
			crossWorker++
		}
		if ev.CrossProtocol {
			crossProto++
		}
		et := eventTimes[i]
		if !et.IsZero() {
			if firstNZ.IsZero() || et.Before(firstNZ) {
				firstNZ = et
			}
			if lastNZ.IsZero() || et.After(lastNZ) {
				lastNZ = et
			}
		}
		acc, ok := buckets[ev.Phase]
		if !ok {
			acc = &phaseAcc{
				protocols: make(map[string]bool),
				mitre:     make(map[string]bool),
			}
			buckets[ev.Phase] = acc
		}
		acc.count++
		if !et.IsZero() {
			if acc.first.IsZero() || et.Before(acc.first) {
				acc.first = et
			}
			if acc.last.IsZero() || et.After(acc.last) {
				acc.last = et
			}
		}
		if ev.Protocol != "" {
			acc.protocols[ev.Protocol] = true
		}
		for _, id := range ev.MITREIDs {
			if id != "" {
				acc.mitre[id] = true
			}
		}
	}

	phaseSummary := make([]PhaseSummaryEntry, 0, len(canonicalKillChainPhases))
	for _, spec := range canonicalKillChainPhases {
		acc, ok := buckets[spec.phase]
		if !ok || acc.count == 0 {
			continue
		}
		var dur int64
		if !acc.first.IsZero() && !acc.last.IsZero() && acc.last.After(acc.first) {
			dur = acc.last.Sub(acc.first).Milliseconds()
		}
		phaseSummary = append(phaseSummary, PhaseSummaryEntry{
			Phase:      spec.phase,
			Tactic:     spec.tactic,
			EventCount: acc.count,
			FirstSeen:  formatTimelineTime(acc.first),
			LastSeen:   formatTimelineTime(acc.last),
			DurationMS: dur,
			Protocols:  nonNilStrings(sortedKeys(acc.protocols)),
			MITREIDs:   nonNilStrings(sortedKeys(acc.mitre)),
		})
	}

	var totalDur int64
	if !firstNZ.IsZero() && !lastNZ.IsZero() && lastNZ.After(firstNZ) {
		totalDur = lastNZ.Sub(firstNZ).Milliseconds()
	}

	rev := computeOfflineTimelineRevision(tl.GeneratedAt, camps, len(events), len(lineages), false)
	return TimelineReport{
		SchemaVersion: tl.SchemaVersion,
		GeneratedAt:   tl.GeneratedAt,
		Meta: TimelineMeta{
			EventCount:         len(events),
			TotalMatchedEvents: len(events),
			Limit:              tl.Meta.Limit,
			Truncated:          false,
			CampaignCount:      len(camps),
			LineageCount:       len(lineages),
			CrossWorkerHops:    crossWorker,
			CrossProtocolHops:  crossProto,
			TotalDurationMS:    totalDur,
			CampaignFilter:     campID,
			Revision:           rev,
		},
		Campaigns:     camps,
		Events:        events,
		TokenLineages: lineages,
		PhaseSummary:  phaseSummary,
	}
}

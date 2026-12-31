// Package bundle implements a pure Go standard-library, zero-dependency
// HMAC-SHA256 signed policy distribution bundle format for Ouroboros.
//
// It forms a pure Layer-0 leaf package in the import DAG (zero internal/*
// imports, zero regular-expression engine, zero subprocess execution) and
// enforces fail-closed authenticate-before-decode verification, domain-separated
// canonical signing, content-addressed bundle identifiers, strict schema
// validation, and TOCTOU-hardened file I/O helpers.
package bundle

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// SchemaVersion identifies the frozen Ouroboros signed policy bundle schema.
	SchemaVersion = "ouroboros-bundle-v1"
	// SignatureAlg identifies the sole supported bundle signature algorithm.
	SignatureAlg = "HMAC-SHA256"
	// MaxBundleBytes caps accepted and emitted bundle payloads at 8 MiB.
	MaxBundleBytes = 8 << 20
	// MinKeyBytes is the minimum allowed HMAC key length in bytes.
	MinKeyBytes = 32
	// MaxKeyBytes is the maximum allowed HMAC key length in bytes.
	MaxKeyBytes = 128
	// DefaultClockSkew is the default clock skew tolerance applied during Verify.
	DefaultClockSkew = 30 * time.Second
	// MaxClockSkew is the maximum allowed clock skew tolerance during Verify.
	MaxClockSkew = 5 * time.Minute

	defaultIssuer   = "ouroboros-bridge"
	maxIssuerLen    = 128
	bundleIDDomain  = "ouroboros-bundle-id-v1\x00"
	keyIDDomain     = "ouroboros-bundle-key-id-v1\x00"
	sigDomain       = "ouroboros-bundle-sig-v1"
	bundleIDPrefix  = "bndl-"
	keyIDPrefix     = "kid-"
	bundleIDHexLen  = 24
	keyIDHexLen     = 16
	sha256HexLen    = 64
	maxKeyFileBytes = MaxKeyBytes + 16
)

var (
	// ErrInvalidBundle is returned when a bundle fails size, UTF-8, strict JSON,
	// metadata schema, content-addressed bundle_id, or file safety checks.
	ErrInvalidBundle = errors.New("bundle: invalid bundle")
	// ErrSignatureInvalid is returned when HMAC-SHA256 signature or key_id verification fails.
	ErrSignatureInvalid = errors.New("bundle: signature invalid")
	// ErrDigestMismatch is returned when base64 payload decoding or SHA-256 verification fails.
	ErrDigestMismatch = errors.New("bundle: payload digest mismatch")
	// ErrExpired is returned when a bundle is expired or issued in the future beyond clock skew.
	ErrExpired = errors.New("bundle: expired or not yet valid")
	// ErrRollback is returned when a bundle revision violates monotonicity policy.
	ErrRollback = errors.New("bundle: revision rollback rejected")
	// ErrKeyInvalid is returned when an HMAC key or key file violates length or permission rules.
	ErrKeyInvalid = errors.New("bundle: invalid key")
)

var validBase64Byte = func() [256]bool {
	var t [256]bool
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	t['+'] = true
	t['/'] = true
	t['='] = true
	return t
}()

// Bundle is the wire JSON envelope for a signed Ouroboros defense-plan distribution bundle.
// It defines strictly 13 JSON fields; unknown fields, duplicate fields, and trailing data
// are rejected during verification.
type Bundle struct {
	SchemaVersion  string `json:"schema_version"`
	BundleID       string `json:"bundle_id"`
	Revision       uint64 `json:"revision"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at,omitempty"`
	Issuer         string `json:"issuer"`
	PolicySHA256   string `json:"policy_sha256"`
	PolicyB64      string `json:"policy_b64"`
	ScenarioSHA256 string `json:"scenario_sha256,omitempty"`
	ScenarioB64    string `json:"scenario_b64,omitempty"`
	SignatureAlg   string `json:"signature_alg"`
	KeyID          string `json:"key_id"`
	SignatureHex   string `json:"signature_hex"`
}

// SignOptions configures bundle creation in Sign.
type SignOptions struct {
	Revision      uint64
	Issuer        string
	ScenarioBytes []byte
	IssuedAt      time.Time
	TTL           time.Duration
}

// VerifyOptions configures bundle authentication, time-window, and anti-rollback checks in Verify.
type VerifyOptions struct {
	Key           []byte
	Now           time.Time
	ClockSkew     time.Duration
	MinRevision   uint64
	StrictGreater bool
}

// Verified holds the authenticated bundle metadata, decoded payloads, parsed timestamps,
// and SHA-256 digest of the raw verified bundle bytes.
type Verified struct {
	Bundle        *Bundle
	PolicyBytes   []byte
	ScenarioBytes []byte
	IssuedAt      time.Time
	ExpiresAt     time.Time
	HasExpiry     bool
	RawSHA256     string
}

// KeyID derives a deterministic, non-reversible key identifier of the form
// "kid-" + hex(SHA256("ouroboros-bundle-key-id-v1\x00" || key))[:16].
// It returns "" if key is empty and never exposes raw key bytes.
func KeyID(key []byte) string {
	if len(key) == 0 {
		return ""
	}
	var stack [256]byte
	buf := append(stack[:0], keyIDDomain...)
	buf = append(buf, key...)
	sum := sha256.Sum256(buf)

	var out [len(keyIDPrefix) + keyIDHexLen]byte
	copy(out[:len(keyIDPrefix)], keyIDPrefix)
	hex.Encode(out[len(keyIDPrefix):], sum[:keyIDHexLen/2])
	return string(out[:])
}

// Sign constructs, signs, and serializes a policy distribution bundle using HMAC-SHA256.
func Sign(policyBytes, key []byte, opts SignOptions) (*Bundle, []byte, error) {
	if err := validateKey(key); err != nil {
		return nil, nil, err
	}
	if len(policyBytes) == 0 {
		return nil, nil, fmt.Errorf("%w: policy payload must not be empty", ErrInvalidBundle)
	}
	if len(policyBytes) > MaxBundleBytes || len(opts.ScenarioBytes) > MaxBundleBytes ||
		base64.StdEncoding.EncodedLen(len(policyBytes))+base64.StdEncoding.EncodedLen(len(opts.ScenarioBytes)) >= MaxBundleBytes {
		return nil, nil, fmt.Errorf("%w: payload exceeds maximum bundle size", ErrInvalidBundle)
	}
	if opts.Revision < 1 {
		return nil, nil, fmt.Errorf("%w: revision must be >= 1", ErrInvalidBundle)
	}

	issuer := opts.Issuer
	if issuer == "" {
		issuer = defaultIssuer
	}
	if err := validateIssuer(issuer); err != nil {
		return nil, nil, err
	}

	if opts.TTL < 0 {
		return nil, nil, fmt.Errorf("%w: ttl must not be negative", ErrInvalidBundle)
	}
	issuedAt := opts.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC()
	} else {
		issuedAt = issuedAt.UTC()
	}
	issuedAt = issuedAt.Truncate(time.Second)
	if issuedAt.IsZero() {
		return nil, nil, fmt.Errorf("%w: issued_at must not be zero", ErrInvalidBundle)
	}
	issuedStr := issuedAt.Format(time.RFC3339)
	if _, err := parseRFC3339UTC(issuedStr); err != nil {
		return nil, nil, fmt.Errorf("%w: invalid issued_at", ErrInvalidBundle)
	}

	expiresStr := ""
	if opts.TTL > 0 {
		expiresAt := issuedAt.Add(opts.TTL).UTC().Truncate(time.Second)
		if !expiresAt.After(issuedAt) {
			return nil, nil, fmt.Errorf("%w: ttl must produce expires_at strictly after issued_at", ErrInvalidBundle)
		}
		expiresStr = expiresAt.Format(time.RFC3339)
		if _, err := parseRFC3339UTC(expiresStr); err != nil {
			return nil, nil, fmt.Errorf("%w: invalid expires_at", ErrInvalidBundle)
		}
	}

	policySum := sha256.Sum256(policyBytes)
	policySHA := hex.EncodeToString(policySum[:])
	policyB64 := base64.StdEncoding.EncodeToString(policyBytes)

	scenarioSHA := ""
	scenarioB64 := ""
	if len(opts.ScenarioBytes) > 0 {
		scenSum := sha256.Sum256(opts.ScenarioBytes)
		scenarioSHA = hex.EncodeToString(scenSum[:])
		scenarioB64 = base64.StdEncoding.EncodeToString(opts.ScenarioBytes)
	}

	b := &Bundle{
		SchemaVersion:  SchemaVersion,
		Revision:       opts.Revision,
		IssuedAt:       issuedStr,
		ExpiresAt:      expiresStr,
		Issuer:         issuer,
		PolicySHA256:   policySHA,
		PolicyB64:      policyB64,
		ScenarioSHA256: scenarioSHA,
		ScenarioB64:    scenarioB64,
		SignatureAlg:   SignatureAlg,
		KeyID:          KeyID(key),
	}
	b.BundleID = computeBundleID(b)
	sig := computeSignature(key, b)
	b.SignatureHex = hex.EncodeToString(sig[:])

	raw, err := json.Marshal(b)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: failed to encode bundle JSON", ErrInvalidBundle)
	}
	if len(raw) > MaxBundleBytes {
		return nil, nil, fmt.Errorf("%w: encoded bundle exceeds maximum size (%d bytes)", ErrInvalidBundle, MaxBundleBytes)
	}
	return b, raw, nil
}

// Verify authenticates, validates, and decodes a serialized signed bundle following the
// fail-closed authenticate-before-decode verification order:
//  1. Size (1..MaxBundleBytes), UTF-8, and strict JSON decoding (no unknown/duplicate fields or trailing data).
//  2. Key length validation and metadata format checks.
//  3. Constant-time HMAC-SHA256 signature and key_id authentication.
//  4. Content-addressed bundle_id consistency verification.
//  5. Strict whitespace-free Base64 decoding and constant-time SHA-256 payload digest checks.
//  6. Issued-at / expires-at time window enforcement with bounded clock skew.
//  7. Monotonic anti-rollback revision enforcement.
func Verify(raw []byte, opts VerifyOptions) (*Verified, error) {
	// Step 1: Size, UTF-8, and strict JSON decoding.
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty bundle", ErrInvalidBundle)
	}
	if len(raw) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: bundle exceeds maximum size (%d bytes)", ErrInvalidBundle, MaxBundleBytes)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalidBundle)
	}

	b, err := decodeBundleStrict(raw)
	if err != nil {
		return nil, err
	}

	// Step 2: Key validity and metadata field format checks.
	if err := validateKey(opts.Key); err != nil {
		return nil, err
	}
	issuedAt, expiresAt, hasExpiry, err := validateMetadata(&b)
	if err != nil {
		return nil, err
	}

	// Step 3: Constant-time HMAC-SHA256 signature and key_id verification (before decoding payloads).
	var sigHexBuf [sha256HexLen]byte
	copy(sigHexBuf[:], b.SignatureHex)
	var gotSig [sha256.Size]byte
	if _, err := hex.Decode(gotSig[:], sigHexBuf[:]); err != nil {
		return nil, fmt.Errorf("%w: malformed signature_hex", ErrInvalidBundle)
	}
	expectedSig := computeSignature(opts.Key, &b)
	expectedKeyID := KeyID(opts.Key)

	var gotKIDBuf, expKIDBuf [len(keyIDPrefix) + keyIDHexLen]byte
	copy(gotKIDBuf[:], b.KeyID)
	copy(expKIDBuf[:], expectedKeyID)

	sigOK := hmac.Equal(gotSig[:], expectedSig[:])
	kidOK := subtle.ConstantTimeCompare(gotKIDBuf[:], expKIDBuf[:]) == 1
	if !sigOK || !kidOK {
		return nil, fmt.Errorf("%w: signature or key_id verification failed", ErrSignatureInvalid)
	}

	// Step 4: Content-addressed bundle_id consistency verification.
	expectedBundleID := computeBundleID(&b)
	var gotBIDBuf, expBIDBuf [len(bundleIDPrefix) + bundleIDHexLen]byte
	copy(gotBIDBuf[:], b.BundleID)
	copy(expBIDBuf[:], expectedBundleID)
	if subtle.ConstantTimeCompare(gotBIDBuf[:], expBIDBuf[:]) != 1 {
		return nil, fmt.Errorf("%w: bundle_id mismatch", ErrInvalidBundle)
	}

	// Step 5: Strict Base64 decoding (rejecting any whitespace) + constant-time SHA-256 verification.
	policyBytes, err := decodeStrictBase64(b.PolicyB64)
	if err != nil {
		return nil, err
	}
	if len(policyBytes) == 0 {
		return nil, fmt.Errorf("%w: decoded policy payload is empty", ErrDigestMismatch)
	}
	if !verifyDigestConstTime(policyBytes, b.PolicySHA256) {
		return nil, fmt.Errorf("%w: policy_sha256 mismatch", ErrDigestMismatch)
	}

	var scenarioBytes []byte
	if b.ScenarioB64 != "" {
		scenarioBytes, err = decodeStrictBase64(b.ScenarioB64)
		if err != nil {
			return nil, err
		}
		if len(scenarioBytes) == 0 {
			return nil, fmt.Errorf("%w: decoded scenario payload is empty", ErrDigestMismatch)
		}
		if !verifyDigestConstTime(scenarioBytes, b.ScenarioSHA256) {
			return nil, fmt.Errorf("%w: scenario_sha256 mismatch", ErrDigestMismatch)
		}
	}

	// Step 6: Time window and expiration check.
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	skew := opts.ClockSkew
	if skew <= 0 {
		skew = DefaultClockSkew
	} else if skew > MaxClockSkew {
		skew = MaxClockSkew
	}
	if issuedAt.After(now.Add(skew)) {
		return nil, fmt.Errorf("%w: issued_at is in the future beyond clock skew", ErrExpired)
	}
	if hasExpiry && now.After(expiresAt.Add(skew)) {
		return nil, fmt.Errorf("%w: bundle expired", ErrExpired)
	}

	// Step 7: Monotonic anti-rollback enforcement.
	if opts.StrictGreater {
		if b.Revision <= opts.MinRevision {
			return nil, fmt.Errorf("%w: revision %d must be strictly greater than %d", ErrRollback, b.Revision, opts.MinRevision)
		}
	} else if opts.MinRevision > 0 && b.Revision < opts.MinRevision {
		return nil, fmt.Errorf("%w: revision %d is less than minimum %d", ErrRollback, b.Revision, opts.MinRevision)
	}

	rawSum := sha256.Sum256(raw)
	bCopy := b
	return &Verified{
		Bundle:        &bCopy,
		PolicyBytes:   policyBytes,
		ScenarioBytes: scenarioBytes,
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
		HasExpiry:     hasExpiry,
		RawSHA256:     hex.EncodeToString(rawSum[:]),
	}, nil
}

// LoadKeyFile loads an HMAC signing/verification key from a regular, non-symlink file.
// On non-Windows platforms it enforces owner-only permissions (mode&0177 == 0).
// It verifies Lstat/Fstat identity via os.SameFile to defend against TOCTOU symlink swaps,
// trims a single optional leading/trailing newline (LF or CRLF), and requires the key
// length to lie within [MinKeyBytes, MaxKeyBytes] (32..128 bytes).
func LoadKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: key file path is empty", ErrKeyInvalid)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyInvalid, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: key file must not be a symlink", ErrKeyInvalid)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file must be a regular file", ErrKeyInvalid)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0177 != 0 {
		return nil, fmt.Errorf("%w: key file must have owner-only permissions (0600)", ErrKeyInvalid)
	}
	if info.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: key file exceeds maximum size (%d bytes)", ErrKeyInvalid, maxKeyFileBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyInvalid, err)
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyInvalid, err)
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file changed while opening", ErrKeyInvalid)
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0177 != 0 {
		return nil, fmt.Errorf("%w: key file must have owner-only permissions (0600)", ErrKeyInvalid)
	}
	if opened.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: key file exceeds maximum size (%d bytes)", ErrKeyInvalid, maxKeyFileBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyInvalid, err)
	}
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("%w: key file exceeds maximum size (%d bytes)", ErrKeyInvalid, maxKeyFileBytes)
	}

	key := trimOuterNewline(raw)
	if err := validateKey(key); err != nil {
		return nil, err
	}
	return append([]byte(nil), key...), nil
}

// ReadFile safely reads a bundle file from disk, rejecting symlinks and non-regular files,
// verifying file identity via os.SameFile against TOCTOU races, and enforcing MaxBundleBytes.
func ReadFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: bundle file path is empty", ErrInvalidBundle)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: bundle file must not be a symlink", ErrInvalidBundle)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: bundle file must be a regular file", ErrInvalidBundle)
	}
	if info.Size() > MaxBundleBytes {
		return nil, fmt.Errorf("%w: bundle file exceeds maximum size (%d bytes)", ErrInvalidBundle, MaxBundleBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: bundle file changed while opening", ErrInvalidBundle)
	}
	if opened.Size() > MaxBundleBytes {
		return nil, fmt.Errorf("%w: bundle file exceeds maximum size (%d bytes)", ErrInvalidBundle, MaxBundleBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: bundle file exceeds maximum size (%d bytes)", ErrInvalidBundle, MaxBundleBytes)
	}
	return raw, nil
}

// WriteFileAtomic atomically writes raw bytes to path via a same-directory temporary file
// (CreateTemp + Write + Sync + Chmod + Close + Rename), cleaning up the temporary file on
// any failure. It refuses to overwrite existing symlinks, directories, or non-regular files.
func WriteFileAtomic(path string, raw []byte, perm os.FileMode) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: output path is empty", ErrInvalidBundle)
	}
	if len(raw) > MaxBundleBytes {
		return fmt.Errorf("%w: bundle exceeds maximum size (%d bytes)", ErrInvalidBundle, MaxBundleBytes)
	}
	if err := checkWritableTarget(path); err != nil {
		return err
	}

	perm = perm.Perm()
	if perm == 0 {
		perm = 0644
	}

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ouroboros-bundle-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := checkWritableTarget(path); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func checkWritableTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing to overwrite symlink output path", ErrInvalidBundle)
	}
	if info.IsDir() {
		return fmt.Errorf("%w: refusing to overwrite directory output path", ErrInvalidBundle)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: refusing to overwrite non-regular output path", ErrInvalidBundle)
	}
	return nil
}

func validateKey(key []byte) error {
	if len(key) < MinKeyBytes || len(key) > MaxKeyBytes {
		return fmt.Errorf("%w: key length must be %d..%d bytes, got %d", ErrKeyInvalid, MinKeyBytes, MaxKeyBytes, len(key))
	}
	return nil
}

func validateIssuer(issuer string) error {
	if len(issuer) == 0 || len(issuer) > maxIssuerLen {
		return fmt.Errorf("%w: issuer length must be 1..%d bytes", ErrInvalidBundle, maxIssuerLen)
	}
	if hasForbiddenControl(issuer) {
		return fmt.Errorf("%w: issuer contains forbidden control character", ErrInvalidBundle)
	}
	hasNonSpace := false
	for i := 0; i < len(issuer); i++ {
		c := issuer[i]
		if c < 0x20 || c > 0x7e {
			return fmt.Errorf("%w: issuer must contain printable ASCII only", ErrInvalidBundle)
		}
		if c != ' ' {
			hasNonSpace = true
		}
	}
	if !hasNonSpace {
		return fmt.Errorf("%w: issuer must not be blank", ErrInvalidBundle)
	}
	return nil
}

func validateMetadata(b *Bundle) (issuedAt, expiresAt time.Time, hasExpiry bool, err error) {
	if hasForbiddenControl(b.SchemaVersion) ||
		hasForbiddenControl(b.BundleID) ||
		hasForbiddenControl(b.IssuedAt) ||
		hasForbiddenControl(b.ExpiresAt) ||
		hasForbiddenControl(b.Issuer) ||
		hasForbiddenControl(b.PolicySHA256) ||
		hasForbiddenControl(b.ScenarioSHA256) ||
		hasForbiddenControl(b.SignatureAlg) ||
		hasForbiddenControl(b.KeyID) ||
		hasForbiddenControl(b.SignatureHex) {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: metadata contains forbidden control character", ErrInvalidBundle)
	}

	if b.SchemaVersion != SchemaVersion {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: unsupported schema_version", ErrInvalidBundle)
	}
	if !strings.HasPrefix(b.BundleID, bundleIDPrefix) || !isLowerHex(b.BundleID[len(bundleIDPrefix):], bundleIDHexLen) {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid bundle_id format", ErrInvalidBundle)
	}
	if b.Revision < 1 {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: revision must be >= 1", ErrInvalidBundle)
	}
	issuedAt, err = parseRFC3339UTC(b.IssuedAt)
	if err != nil {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid issued_at", ErrInvalidBundle)
	}
	if b.ExpiresAt != "" {
		expiresAt, err = parseRFC3339UTC(b.ExpiresAt)
		if err != nil {
			return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid expires_at", ErrInvalidBundle)
		}
		if !expiresAt.After(issuedAt) {
			return time.Time{}, time.Time{}, false, fmt.Errorf("%w: expires_at must be strictly after issued_at", ErrInvalidBundle)
		}
		hasExpiry = true
	}
	if err := validateIssuer(b.Issuer); err != nil {
		return time.Time{}, time.Time{}, false, err
	}
	if !isLowerHex(b.PolicySHA256, sha256HexLen) {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid policy_sha256", ErrInvalidBundle)
	}
	if b.PolicyB64 == "" {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: missing policy_b64", ErrInvalidBundle)
	}
	if (b.ScenarioSHA256 == "") != (b.ScenarioB64 == "") {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: scenario_sha256 and scenario_b64 must both be set or both empty", ErrInvalidBundle)
	}
	if b.ScenarioSHA256 != "" && !isLowerHex(b.ScenarioSHA256, sha256HexLen) {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid scenario_sha256", ErrInvalidBundle)
	}
	if b.SignatureAlg != SignatureAlg {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: unsupported signature_alg", ErrInvalidBundle)
	}
	if !strings.HasPrefix(b.KeyID, keyIDPrefix) || !isLowerHex(b.KeyID[len(keyIDPrefix):], keyIDHexLen) {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid key_id format", ErrInvalidBundle)
	}
	if !isLowerHex(b.SignatureHex, sha256HexLen) {
		return time.Time{}, time.Time{}, false, fmt.Errorf("%w: invalid signature_hex format", ErrInvalidBundle)
	}
	return issuedAt, expiresAt, hasExpiry, nil
}

func computeBundleID(b *Bundle) string {
	var stack [512]byte
	buf := append(stack[:0], bundleIDDomain...)
	buf = appendNullSepField(buf, b.SchemaVersion)
	buf = strconv.AppendUint(buf, b.Revision, 10)
	buf = append(buf, 0)
	buf = appendNullSepField(buf, b.IssuedAt)
	buf = appendNullSepField(buf, b.ExpiresAt)
	buf = appendNullSepField(buf, b.Issuer)
	buf = appendNullSepField(buf, b.PolicySHA256)
	buf = appendNullSepField(buf, b.ScenarioSHA256)
	buf = appendNullSepField(buf, b.SignatureAlg)
	buf = appendNullSepField(buf, b.KeyID)
	sum := sha256.Sum256(buf)

	var out [len(bundleIDPrefix) + bundleIDHexLen]byte
	copy(out[:len(bundleIDPrefix)], bundleIDPrefix)
	hex.Encode(out[len(bundleIDPrefix):], sum[:bundleIDHexLen/2])
	return string(out[:])
}

func appendNullSepField(dst []byte, v string) []byte {
	dst = append(dst, v...)
	return append(dst, 0)
}

func appendCanonicalSigningInput(dst []byte, b *Bundle) []byte {
	dst = append(dst, sigDomain...)
	dst = append(dst, "\nschema_version="...)
	dst = append(dst, b.SchemaVersion...)
	dst = append(dst, "\nbundle_id="...)
	dst = append(dst, b.BundleID...)
	dst = append(dst, "\nrevision="...)
	dst = strconv.AppendUint(dst, b.Revision, 10)
	dst = append(dst, "\nissued_at="...)
	dst = append(dst, b.IssuedAt...)
	dst = append(dst, "\nexpires_at="...)
	dst = append(dst, b.ExpiresAt...)
	dst = append(dst, "\nissuer="...)
	dst = append(dst, b.Issuer...)
	dst = append(dst, "\npolicy_sha256="...)
	dst = append(dst, b.PolicySHA256...)
	dst = append(dst, "\nscenario_sha256="...)
	dst = append(dst, b.ScenarioSHA256...)
	dst = append(dst, "\nsignature_alg="...)
	dst = append(dst, b.SignatureAlg...)
	dst = append(dst, "\nkey_id="...)
	dst = append(dst, b.KeyID...)
	dst = append(dst, '\n')
	return dst
}

func computeSignature(key []byte, b *Bundle) [sha256.Size]byte {
	var stack [768]byte
	input := appendCanonicalSigningInput(stack[:0], b)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(input)
	var sum [sha256.Size]byte
	mac.Sum(sum[:0])
	return sum
}

func decodeBundleStrict(raw []byte) (Bundle, error) {
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: invalid JSON", ErrInvalidBundle)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return Bundle{}, fmt.Errorf("%w: expected JSON object", ErrInvalidBundle)
	}

	var seen uint16
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: invalid JSON field key", ErrInvalidBundle)
		}
		key, ok := keyTok.(string)
		if !ok {
			return Bundle{}, fmt.Errorf("%w: expected string JSON key", ErrInvalidBundle)
		}
		valTok, err := dec.Token()
		if err != nil {
			return Bundle{}, fmt.Errorf("%w: invalid JSON field value", ErrInvalidBundle)
		}

		var bit uint16
		switch key {
		case "schema_version":
			bit = 1 << 0
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: schema_version must be a string", ErrInvalidBundle)
			}
			b.SchemaVersion = s
		case "bundle_id":
			bit = 1 << 1
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: bundle_id must be a string", ErrInvalidBundle)
			}
			b.BundleID = s
		case "revision":
			bit = 1 << 2
			num, ok := valTok.(json.Number)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: revision must be an unsigned integer", ErrInvalidBundle)
			}
			rev, err := parseStrictUint64(string(num))
			if err != nil {
				return Bundle{}, fmt.Errorf("%w: invalid revision", ErrInvalidBundle)
			}
			b.Revision = rev
		case "issued_at":
			bit = 1 << 3
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: issued_at must be a string", ErrInvalidBundle)
			}
			b.IssuedAt = s
		case "expires_at":
			bit = 1 << 4
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: expires_at must be a string", ErrInvalidBundle)
			}
			b.ExpiresAt = s
		case "issuer":
			bit = 1 << 5
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: issuer must be a string", ErrInvalidBundle)
			}
			b.Issuer = s
		case "policy_sha256":
			bit = 1 << 6
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: policy_sha256 must be a string", ErrInvalidBundle)
			}
			b.PolicySHA256 = s
		case "policy_b64":
			bit = 1 << 7
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: policy_b64 must be a string", ErrInvalidBundle)
			}
			b.PolicyB64 = s
		case "scenario_sha256":
			bit = 1 << 8
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: scenario_sha256 must be a string", ErrInvalidBundle)
			}
			b.ScenarioSHA256 = s
		case "scenario_b64":
			bit = 1 << 9
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: scenario_b64 must be a string", ErrInvalidBundle)
			}
			b.ScenarioB64 = s
		case "signature_alg":
			bit = 1 << 10
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: signature_alg must be a string", ErrInvalidBundle)
			}
			b.SignatureAlg = s
		case "key_id":
			bit = 1 << 11
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: key_id must be a string", ErrInvalidBundle)
			}
			b.KeyID = s
		case "signature_hex":
			bit = 1 << 12
			s, ok := valTok.(string)
			if !ok {
				return Bundle{}, fmt.Errorf("%w: signature_hex must be a string", ErrInvalidBundle)
			}
			b.SignatureHex = s
		default:
			return Bundle{}, fmt.Errorf("%w: unknown JSON field", ErrInvalidBundle)
		}

		if seen&bit != 0 {
			return Bundle{}, fmt.Errorf("%w: duplicate JSON field", ErrInvalidBundle)
		}
		seen |= bit
	}

	endTok, err := dec.Token()
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: invalid JSON object termination", ErrInvalidBundle)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return Bundle{}, fmt.Errorf("%w: expected closing brace", ErrInvalidBundle)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Bundle{}, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidBundle)
	}
	return b, nil
}

func parseStrictUint64(s string) (uint64, error) {
	if len(s) == 0 {
		return 0, errors.New("empty integer")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit character")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

func parseRFC3339UTC(s string) (time.Time, error) {
	if len(s) < 20 || !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("timestamp must be RFC3339 UTC ending in Z")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || c == '-' || c == ':' || c == 'T' || c == 'Z' || c == '.') {
			return time.Time{}, errors.New("invalid character in RFC3339 UTC timestamp")
		}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, err
	}
	t = t.UTC()
	if t.IsZero() {
		return time.Time{}, errors.New("timestamp must not be zero")
	}
	return t, nil
}

func decodeStrictBase64(s string) ([]byte, error) {
	if len(s) == 0 || len(s)%4 != 0 {
		return nil, fmt.Errorf("%w: invalid base64 length", ErrDigestMismatch)
	}
	for i := 0; i < len(s); i++ {
		if !validBase64Byte[s[i]] {
			return nil, fmt.Errorf("%w: invalid base64 character", ErrDigestMismatch)
		}
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 encoding", ErrDigestMismatch)
	}
	return decoded, nil
}

func verifyDigestConstTime(payload []byte, expectedHex string) bool {
	if len(expectedHex) != sha256HexLen {
		return false
	}
	var hexBuf [sha256HexLen]byte
	copy(hexBuf[:], expectedHex)
	var expected [sha256.Size]byte
	if _, err := hex.Decode(expected[:], hexBuf[:]); err != nil {
		return false
	}
	got := sha256.Sum256(payload)
	return subtle.ConstantTimeCompare(got[:], expected[:]) == 1
}

func isLowerHex(s string, expectedLen int) bool {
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

func hasForbiddenControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' || c == 0 {
			return true
		}
	}
	return false
}

func trimOuterNewline(b []byte) []byte {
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

// Package canary generates deterministic, world-branded offline canary decoy
// assets carrying ChannelCanary (33) HoneyTokens that interoperate seamlessly
// with live Ouroboros sensors across both default scenario-derived and explicit
// HMAC key modes.
//
// Architectural boundary: this package imports only the Go standard library and
// internal/scene (no internal/engine, no regexp, no third-party dependencies).
package canary

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	// Version is the Ouroboros release version stamped into canary manifests.
	Version = "v6.4.0"

	// SchemaVersion identifies the frozen canary-manifest.json schema.
	SchemaVersion = "ouroboros-canary-manifest-v1"

	// ManifestFile is the manifest filename written alongside canary artifacts.
	ManifestFile = "canary-manifest.json"

	// KeyModeScenarioDerived indicates signing keys derived deterministically from
	// the scenario JSON so offline packs and live sensors interoperate by default.
	KeyModeScenarioDerived = "scenario_derived"

	// KeyModeExplicitHMAC indicates signing keys domain-isolated via HMAC-SHA256
	// with an explicit shared secret matching ouroboros serve -canary-key-file.
	KeyModeExplicitHMAC = "explicit_hmac"

	// DefaultCampaignLabel is used when Options.CampaignLabel is empty.
	DefaultCampaignLabel = "canary-plant"

	// FormatAll selects all 7 canonical canary formats.
	FormatAll = "all"

	FormatEnv        = "env"
	FormatKubeconfig = "kubeconfig"
	FormatAWS        = "aws"
	FormatDocker     = "docker"
	FormatTerraform  = "terraform"
	FormatSSHConfig  = "ssh_config"
	FormatSVG        = "svg"

	// MinKeyBytes and MaxKeyBytes bound explicit canary HMAC key files.
	MinKeyBytes     = 32
	MaxKeyBytes     = 128
	maxKeyFileBytes = MaxKeyBytes + 16

	maxCampaignLabelBytes = 128
	maxBaseURLBytes       = 256
	maxDNSZoneBytes       = 96
)

// Options configures deterministic offline canary decoy pack generation.
type Options struct {
	// Formats selects which canary asset formats to emit.
	// Empty or ["all"] selects all 7 canonical formats.
	Formats []string
	// CampaignLabel is a human-readable deployment label (defaults to "canary-plant").
	CampaignLabel string
	// CampaignID optionally pins the 12-lowercase-hex campaign ID embedded inside
	// signed ChannelCanary tokens. When empty, it is deterministically derived
	// from World and CampaignLabel.
	CampaignID string
	// BaseURL optionally overrides the HTTP/HTTPS callback endpoint embedded in
	// canary artifacts (defaults to "https://" + world.Domain()).
	// Only http:// and https:// URLs without userinfo, query, fragment, or
	// control characters are accepted.
	BaseURL string
	// DNSZone optionally overrides the OOB DNS telemetry zone (defaults to
	// world.Domain()).
	DNSZone string
	// ExplicitKey optionally supplies a 32..128-byte HMAC shared secret matching
	// ouroboros serve -canary-key-file. Generate never mutates ExplicitKey and
	// never stores or persists raw signing keys.
	ExplicitKey []byte
}

// ArtifactEntry records manifest metadata for a single generated canary asset.
// Raw signing keys are never included.
type ArtifactEntry struct {
	Format         string `json:"format"`
	Filename       string `json:"filename"`
	ContentType    string `json:"content_type"`
	SHA256         string `json:"sha256"`
	SizeBytes      int    `json:"size_bytes"`
	TokenID        string `json:"token_id"`
	TokenSeq       uint32 `json:"token_seq"`
	ChannelID      uint8  `json:"channel_id"`
	Channel        string `json:"channel"`
	DeploymentHint string `json:"deployment_hint"`
	VerifySummary  string `json:"verify_summary"`
}

// Manifest is the JSON document written to canary-manifest.json and printed
// by ouroboros-forge canary -json. Raw signing keys are never stored.
type Manifest struct {
	SchemaVersion string          `json:"schema_version"`
	Version       string          `json:"version"`
	WorldID       string          `json:"world_id"`
	Domain        string          `json:"domain"`
	Product       string          `json:"product"`
	TokenPrefix   string          `json:"token_prefix"`
	CampaignID    string          `json:"campaign_id"`
	CampaignLabel string          `json:"campaign_label"`
	ChannelID     uint8           `json:"channel_id"`
	Channel       string          `json:"channel"`
	KeyMode       string          `json:"key_mode"`
	BaseURL       string          `json:"base_url"`
	DNSZone       string          `json:"dns_zone"`
	Artifacts     []ArtifactEntry `json:"artifacts"`
}

// Artifact pairs a manifest entry with the deterministic file bytes and minted
// ChannelCanary token carriers for in-memory inspection and testing.
type Artifact struct {
	Entry    ArtifactEntry
	RawToken string
	APIKey   string
	JWTToken string
	OOBHost  string
	Content  []byte
}

// Pack is the complete output of Generate, containing the manifest, its
// canonical JSON representation, and all selected decoy artifacts.
type Pack struct {
	Manifest     Manifest
	ManifestJSON []byte
	Artifacts    []Artifact
}

// ArtifactByFormat looks up an artifact in the pack by canonical format name.
func (p *Pack) ArtifactByFormat(format string) (Artifact, bool) {
	if p == nil {
		return Artifact{}, false
	}
	target := strings.ToLower(strings.TrimSpace(format))
	for _, a := range p.Artifacts {
		if a.Entry.Format == target {
			return a, true
		}
	}
	return Artifact{}, false
}

// FormatText formats a concise human-readable summary of the generated canary pack.
func (p *Pack) FormatText() string {
	if p == nil {
		return ""
	}
	m := p.Manifest
	var b strings.Builder
	fmt.Fprintf(&b, "Canary Pack (%s %s)\n", m.SchemaVersion, m.Version)
	fmt.Fprintf(&b, "World: %s · Product: %s · Domain: %s · Prefix: %s\n", m.WorldID, m.Product, m.Domain, m.TokenPrefix)
	fmt.Fprintf(&b, "Campaign: %s (id=%s) · Channel: %s (%d) · KeyMode: %s\n", m.CampaignLabel, m.CampaignID, m.Channel, m.ChannelID, m.KeyMode)
	fmt.Fprintf(&b, "BaseURL: %s · DNSZone: %s\n", m.BaseURL, m.DNSZone)
	fmt.Fprintf(&b, "Artifacts (%d):\n", len(m.Artifacts))
	for _, a := range m.Artifacts {
		shortHash := a.SHA256
		if len(shortHash) > 16 {
			shortHash = shortHash[:16]
		}
		fmt.Fprintf(&b, "  [%d] %-10s %-24s %5d B  token=%s  sha256=%s...\n",
			a.TokenSeq, a.Format, a.Filename, a.SizeBytes, a.TokenID, shortHash)
		fmt.Fprintf(&b, "      hint:   %s\n", a.DeploymentHint)
		fmt.Fprintf(&b, "      verify: %s\n", a.VerifySummary)
	}
	return b.String()
}

type tokenBundle struct {
	raw     string
	tokenID string
	apiKey  string
	jwt     string
	cookie  string
	oobHost string
}

type renderContext struct {
	world           *scene.World
	product         string
	org             string
	domain          string
	brandSlug       string
	brandEnv        string
	dbName          string
	region          string
	svcAccount      string
	readonlyAccount string
	cloudKeyID      string
	shard           scene.Shard
	baseServices    []scene.ServiceInfo
	campaignID      string
	campaignLabel   string
	baseURL         string
	baseHost        string
	dnsZone         string
}

type formatSlot struct {
	name           string
	seq            uint32
	filename       string
	contentType    string
	deploymentHint string
	carriers       string
	render         func(ctx *renderContext, tok tokenBundle) ([]byte, error)
}

var canonicalSlots = []formatSlot{
	{
		name:           FormatEnv,
		seq:            1,
		filename:       ".env.production",
		contentType:    "text/plain; charset=utf-8",
		deploymentHint: "Plant in CI/CD workspaces, developer home directories, or decoy backup archives as .env.production",
		carriers:       "bearer,api_key,jwt,cookie,dns_oob",
		render:         renderEnv,
	},
	{
		name:           FormatKubeconfig,
		seq:            2,
		filename:       "kubeconfig.yaml",
		contentType:    "application/yaml; charset=utf-8",
		deploymentHint: "Plant in ~/.kube/config on jump hosts, CI runners, or ops storage buckets",
		carriers:       "bearer,dns_oob",
		render:         renderKubeconfig,
	},
	{
		name:           FormatAWS,
		seq:            3,
		filename:       "aws_credentials",
		contentType:    "text/plain; charset=utf-8",
		deploymentHint: "Plant in ~/.aws/credentials on bastion hosts, developer laptops, or build agents",
		carriers:       "bearer,api_key,jwt",
		render:         renderAWS,
	},
	{
		name:           FormatDocker,
		seq:            4,
		filename:       "docker_config.json",
		contentType:    "application/json; charset=utf-8",
		deploymentHint: "Plant in ~/.docker/config.json on container build nodes or registry runners",
		carriers:       "basic_auth,api_key,jwt",
		render:         renderDocker,
	},
	{
		name:           FormatTerraform,
		seq:            5,
		filename:       "terraform.tfvars",
		contentType:    "text/plain; charset=utf-8",
		deploymentHint: "Plant in infrastructure-as-code repositories or runner workspaces as terraform.tfvars",
		carriers:       "bearer,api_key,dns_oob",
		render:         renderTerraform,
	},
	{
		name:           FormatSSHConfig,
		seq:            6,
		filename:       "ssh_config",
		contentType:    "text/plain; charset=utf-8",
		deploymentHint: "Plant in ~/.ssh/config on developer workstations or operations jump boxes",
		carriers:       "bearer,api_key,dns_oob",
		render:         renderSSHConfig,
	},
	{
		name:           FormatSVG,
		seq:            7,
		filename:       "architecture-canary.svg",
		contentType:    "image/svg+xml; charset=utf-8",
		deploymentHint: "Embed in internal wikis, architecture docs, or shared engineering drives",
		carriers:       "bearer,api_key,http_link,dns_oob",
		render:         renderSVG,
	},
}

// SupportedFormats returns the 7 canonical canary format identifiers in slot order (seq 1..7).
func SupportedFormats() []string {
	out := make([]string, len(canonicalSlots))
	for i, s := range canonicalSlots {
		out[i] = s.name
	}
	return out
}

// ParseFormats parses a comma-separated format specification ("all" or one or
// more canonical format names) and returns the deduplicated formats in
// canonical slot order (seq 1..7).
func ParseFormats(spec string) ([]string, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("format list must not be empty")
	}
	parts := strings.Split(trimmed, ",")
	return resolveFormats(parts)
}

func resolveFormats(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return SupportedFormats(), nil
	}
	selected := make(map[string]bool, len(canonicalSlots))
	selectAll := false
	for _, item := range raw {
		name := strings.ToLower(strings.TrimSpace(item))
		if name == "" {
			return nil, errors.New("empty format entry in format list")
		}
		if name == FormatAll {
			selectAll = true
			continue
		}
		if !isSupportedFormat(name) {
			return nil, fmt.Errorf("unsupported canary format %q (expected all or %s)", name, strings.Join(SupportedFormats(), ","))
		}
		selected[name] = true
	}
	if selectAll {
		return SupportedFormats(), nil
	}
	out := make([]string, 0, len(selected))
	for _, s := range canonicalSlots {
		if selected[s.name] {
			out = append(out, s.name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no canary formats selected")
	}
	return out, nil
}

func isSupportedFormat(name string) bool {
	for _, s := range canonicalSlots {
		if s.name == name {
			return true
		}
	}
	return false
}

// Generate deterministically synthesizes the selected canary decoy assets and
// their manifest for world. Each format occupies a fixed TokenSeq slot (1..7),
// so selecting a single format produces byte-for-byte identical output to the
// same format inside an "all" pack.
func Generate(world *scene.World, opts Options) (*Pack, error) {
	if world == nil {
		return nil, errors.New("world must not be nil")
	}
	if len(opts.ExplicitKey) > 0 && (len(opts.ExplicitKey) < MinKeyBytes || len(opts.ExplicitKey) > MaxKeyBytes) {
		return nil, fmt.Errorf("explicit canary key length must be %d..%d bytes, got %d", MinKeyBytes, MaxKeyBytes, len(opts.ExplicitKey))
	}

	formats, err := resolveFormats(opts.Formats)
	if err != nil {
		return nil, err
	}

	label, err := normalizeCampaignLabel(opts.CampaignLabel)
	if err != nil {
		return nil, err
	}

	campaignID, err := resolveCampaignID(world, label, opts.CampaignID)
	if err != nil {
		return nil, err
	}

	baseURL, baseHost, err := normalizeBaseURL(opts.BaseURL, world.Domain())
	if err != nil {
		return nil, err
	}

	dnsZone, err := normalizeDNSZone(opts.DNSZone, world.Domain())
	if err != nil {
		return nil, err
	}

	keyMode := KeyModeScenarioDerived
	if len(opts.ExplicitKey) > 0 {
		keyMode = KeyModeExplicitHMAC
	}

	signingKey := world.DeriveCanarySigningKey(opts.ExplicitKey)
	defer clear(signingKey[:])

	ctx := buildRenderContext(world, campaignID, label, baseURL, baseHost, dnsZone)

	want := make(map[string]bool, len(formats))
	for _, f := range formats {
		want[f] = true
	}

	chName := scene.ChannelName(scene.ChannelCanary)
	artifacts := make([]Artifact, 0, len(formats))
	entries := make([]ArtifactEntry, 0, len(formats))

	for _, slot := range canonicalSlots {
		if !want[slot.name] {
			continue
		}
		rawTok, tokenID, err := scene.EncodeToken(world.TokenPrefix(), signingKey, scene.ChannelCanary, 0, campaignID, slot.seq)
		if err != nil {
			return nil, fmt.Errorf("encode %s canary token: %w", slot.name, err)
		}
		tb := tokenBundle{
			raw:     rawTok,
			tokenID: tokenID,
			apiKey:  scene.FormatToken(scene.TokenFormatAPIKey, rawTok, world.CookieName(), ctx.svcAccount, ctx.domain, 0, signingKey),
			jwt:     scene.FormatToken(scene.TokenFormatJWT, rawTok, world.CookieName(), ctx.svcAccount, ctx.domain, 0, signingKey),
			cookie:  scene.FormatToken(scene.TokenFormatCookie, rawTok, world.CookieName(), ctx.svcAccount, ctx.domain, 0, signingKey),
			oobHost: rawTok + ".oast." + ctx.dnsZone,
		}
		content, err := slot.render(ctx, tb)
		if err != nil {
			return nil, fmt.Errorf("render %s canary artifact: %w", slot.name, err)
		}
		sum := sha256.Sum256(content)
		entry := ArtifactEntry{
			Format:         slot.name,
			Filename:       slot.filename,
			ContentType:    slot.contentType,
			SHA256:         hex.EncodeToString(sum[:]),
			SizeBytes:      len(content),
			TokenID:        tokenID,
			TokenSeq:       slot.seq,
			ChannelID:      scene.ChannelCanary,
			Channel:        chName,
			DeploymentHint: slot.deploymentHint,
			VerifySummary:  fmt.Sprintf("POST /control/verify-token (token_id=%s seq=%d channel=%s carriers=%s key_mode=%s)", tokenID, slot.seq, chName, slot.carriers, keyMode),
		}
		entries = append(entries, entry)
		artifacts = append(artifacts, Artifact{
			Entry:    entry,
			RawToken: tb.raw,
			APIKey:   tb.apiKey,
			JWTToken: tb.jwt,
			OOBHost:  tb.oobHost,
			Content:  content,
		})
	}

	manifest := Manifest{
		SchemaVersion: SchemaVersion,
		Version:       Version,
		WorldID:       world.ID(),
		Domain:        world.Domain(),
		Product:       world.Product(),
		TokenPrefix:   world.TokenPrefix(),
		CampaignID:    campaignID,
		CampaignLabel: label,
		ChannelID:     scene.ChannelCanary,
		Channel:       chName,
		KeyMode:       keyMode,
		BaseURL:       baseURL,
		DNSZone:       dnsZone,
		Artifacts:     entries,
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal canary manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	return &Pack{
		Manifest:     manifest,
		ManifestJSON: manifestBytes,
		Artifacts:    artifacts,
	}, nil
}

// LoadCanaryKeyFile loads an explicit canary HMAC key from a regular,
// non-symlink file with owner-only (0600/0400) permissions. It verifies
// Lstat/Fstat identity via os.SameFile to defend against symlink swaps and
// TOCTOU races, and requires the trimmed key length to be within 32..128 bytes.
func LoadCanaryKeyFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("canary key file path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("canary key file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("canary key file must be a regular file")
	}
	if info.Size() > maxKeyFileBytes {
		return nil, fmt.Errorf("canary key file exceeds size limit (%d bytes)", maxKeyFileBytes)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0177 != 0 {
		return nil, errors.New("canary key file must have owner-only permissions (0600)")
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
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() || opened.Size() > maxKeyFileBytes {
		return nil, errors.New("canary key file changed while opening")
	}
	if runtime.GOOS != "windows" && opened.Mode().Perm()&0177 != 0 {
		return nil, errors.New("canary key file must have owner-only permissions (0600)")
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	if len(raw) > maxKeyFileBytes {
		return nil, fmt.Errorf("canary key file exceeds size limit (%d bytes)", maxKeyFileBytes)
	}

	key := bytes.TrimSpace(raw)
	if len(key) < MinKeyBytes || len(key) > MaxKeyBytes {
		return nil, fmt.Errorf("canary key length must be %d..%d bytes, got %d", MinKeyBytes, MaxKeyBytes, len(key))
	}
	out := make([]byte, len(key))
	copy(out, key)
	return out, nil
}

// WritePack atomically writes all selected canary artifacts and
// canary-manifest.json into dir using same-directory temporary files
// (CreateTemp + Write + Sync + Chmod(0644) + Close + Rename). It refuses
// symlinks for both the output directory and any destination file.
func WritePack(dir string, pack *Pack) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("output directory path is empty")
	}
	if pack == nil {
		return errors.New("canary pack must not be nil")
	}
	if len(pack.Artifacts) == 0 {
		return errors.New("canary pack contains no artifacts")
	}
	if len(pack.ManifestJSON) == 0 {
		return errors.New("canary pack manifest JSON is empty")
	}

	cleanDir := filepath.Clean(dir)
	if err := ensureSafeOutputDir(cleanDir); err != nil {
		return err
	}

	seen := make(map[string]bool, len(pack.Artifacts)+1)
	for _, art := range pack.Artifacts {
		name := art.Entry.Filename
		if err := validateArtifactFilename(name); err != nil {
			return err
		}
		if name == ManifestFile {
			return fmt.Errorf("artifact filename collides with %s", ManifestFile)
		}
		if seen[name] {
			return fmt.Errorf("duplicate artifact filename %q", name)
		}
		seen[name] = true
		if err := checkWritableFileTarget(filepath.Join(cleanDir, name)); err != nil {
			return err
		}
	}
	manifestDest := filepath.Join(cleanDir, ManifestFile)
	if err := checkWritableFileTarget(manifestDest); err != nil {
		return err
	}

	for _, art := range pack.Artifacts {
		dest := filepath.Join(cleanDir, art.Entry.Filename)
		if err := writeFileAtomic(dest, art.Content, 0644); err != nil {
			return fmt.Errorf("write %s: %w", art.Entry.Filename, err)
		}
	}
	if err := writeFileAtomic(manifestDest, pack.ManifestJSON, 0644); err != nil {
		return fmt.Errorf("write %s: %w", ManifestFile, err)
	}
	return nil
}

func ensureSafeOutputDir(dir string) error {
	info, err := os.Lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("output directory must not be a symlink")
		}
		if !info.IsDir() {
			return errors.New("output path exists and is not a directory")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// Verify the nearest existing ancestor is not a symlink before creating subdirectories.
	cur := filepath.Dir(dir)
	for cur != "." && cur != string(filepath.Separator) {
		pinfo, perr := os.Lstat(cur)
		if perr == nil {
			if pinfo.Mode()&os.ModeSymlink != 0 {
				return errors.New("output directory parent must not be a symlink")
			}
			if !pinfo.IsDir() {
				return errors.New("output directory parent is not a directory")
			}
			break
		}
		if !errors.Is(perr, os.ErrNotExist) {
			return perr
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}

	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	created, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if created.Mode()&os.ModeSymlink != 0 || !created.IsDir() {
		return errors.New("output directory must be a non-symlink directory")
	}
	return nil
}

func validateArtifactFilename(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("invalid artifact filename %q", name)
	}
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("artifact filename must be a plain basename: %q", name)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("artifact filename contains control characters: %q", name)
		}
	}
	return nil
}

func checkWritableFileTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink %s", filepath.Base(path))
	}
	if info.IsDir() {
		return fmt.Errorf("refusing to overwrite directory %s", filepath.Base(path))
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular file %s", filepath.Base(path))
	}
	return nil
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	if err := checkWritableFileTarget(dest); err != nil {
		return err
	}
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".canary-*.tmp")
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

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm.Perm()); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := checkWritableFileTarget(dest); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- Input normalization & validation ---

func normalizeCampaignLabel(raw string) (string, error) {
	if raw == "" {
		return DefaultCampaignLabel, nil
	}
	if len(raw) > maxCampaignLabelBytes {
		return "", fmt.Errorf("campaign label exceeds %d bytes", maxCampaignLabelBytes)
	}
	if !utf8.ValidString(raw) {
		return "", errors.New("campaign label must be valid UTF-8")
	}
	clean := sanitizeSingleLine(raw)
	if clean == "" {
		return DefaultCampaignLabel, nil
	}
	return clean, nil
}

func resolveCampaignID(world *scene.World, label, explicitID string) (string, error) {
	trimmed := strings.TrimSpace(explicitID)
	if trimmed != "" {
		if !isLowerHex12(trimmed) {
			return "", errors.New("campaign_id must be 12 lowercase hex characters")
		}
		return trimmed, nil
	}
	h := sha256.New()
	_, _ = h.Write([]byte("ouroboros-canary-campaign-v1|"))
	_, _ = h.Write([]byte(world.ID()))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(strconv.FormatUint(uint64(world.Seed()), 10)))
	_, _ = h.Write([]byte("|"))
	_, _ = h.Write([]byte(label))
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:6]), nil
}

func isLowerHex12(s string) bool {
	if len(s) != 12 {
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

func normalizeBaseURL(raw, defaultDomain string) (fullURL, hostPort string, err error) {
	if raw == "" {
		return "https://" + defaultDomain, defaultDomain, nil
	}
	if !utf8.ValidString(raw) {
		return "", "", errors.New("base URL must be valid UTF-8")
	}
	if hasControlOrUnsafeWhitespace(raw) {
		return "", "", errors.New("base URL must not contain control characters")
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return "https://" + defaultDomain, defaultDomain, nil
	}
	if len(s) > maxBaseURLBytes {
		return "", "", fmt.Errorf("base URL exceeds %d bytes", maxBaseURLBytes)
	}
	if strings.ContainsAny(s, " \t\r\n?#\"'<>\\`=") {
		return "", "", errors.New("base URL contains disallowed characters, query, or fragment")
	}
	if strings.Contains(s, "${") || strings.Contains(s, "%{") {
		return "", "", errors.New("base URL must not contain template interpolation sequences")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", fmt.Errorf("invalid base URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("base URL scheme must be http or https")
	}
	if u.Opaque != "" {
		return "", "", errors.New("base URL must include authority (//host)")
	}
	if u.User != nil {
		return "", "", errors.New("base URL must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", errors.New("base URL must not contain query or fragment")
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", "", errors.New("base URL host must not be empty")
	}
	if !isValidURLHostname(hostname) {
		return "", "", fmt.Errorf("base URL has invalid hostname %q", hostname)
	}
	port := u.Port()
	if port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return "", "", fmt.Errorf("base URL has invalid port %q", port)
		}
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		host += ":" + port
	}
	path := strings.TrimRight(u.Path, "/")
	if path != "" {
		if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") || strings.Contains(path, "//") {
			return "", "", errors.New("base URL path is invalid")
		}
		for i := 0; i < len(path); i++ {
			c := path[i]
			if c < 0x21 || c > 0x7e || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == '`' || c == '?' || c == '#' {
				return "", "", errors.New("base URL path contains disallowed characters")
			}
		}
	}
	return scheme + "://" + host + path, host, nil
}

func isValidURLHostname(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if len(h) < 1 || len(h) > maxDNSZoneBytes {
		return false
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for _, lbl := range strings.Split(h, ".") {
		if len(lbl) < 1 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeDNSZone(raw, defaultDomain string) (string, error) {
	if raw == "" {
		return defaultDomain, nil
	}
	if !utf8.ValidString(raw) || hasControlOrUnsafeWhitespace(raw) {
		return "", errors.New("dns zone must not contain control characters")
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return defaultDomain, nil
	}
	if len(s) < 3 || len(s) > maxDNSZoneBytes {
		return "", fmt.Errorf("dns zone length must be 3..%d characters", maxDNSZoneBytes)
	}
	if !strings.Contains(s, ".") || !isValidURLHostname(s) || net.ParseIP(s) != nil {
		return "", fmt.Errorf("invalid dns zone %q", raw)
	}
	return s, nil
}

func hasControlOrUnsafeWhitespace(s string) bool {
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return true
		}
	}
	return false
}

func buildRenderContext(world *scene.World, campaignID, label, baseURL, baseHost, dnsZone string) *renderContext {
	svcAccount := "svc-ops"
	readonlyAccount := "ops-readonly"
	if accs := world.LureAccounts(); len(accs) > 0 {
		if accs[0].Username != "" {
			svcAccount = accs[0].Username
		}
		if len(accs) > 1 && accs[1].Username != "" {
			readonlyAccount = accs[1].Username
		} else {
			readonlyAccount = svcAccount + "-ro"
		}
	}
	region := "us-east-1"
	if regs := world.Regions(); len(regs) > 0 && regs[0] != "" {
		region = regs[0]
	}
	brandSlug := world.BrandSlug()
	return &renderContext{
		world:           world,
		product:         sanitizeSingleLine(world.Product()),
		org:             sanitizeSingleLine(world.Org()),
		domain:          world.Domain(),
		brandSlug:       brandSlug,
		brandEnv:        world.BrandEnvPrefix(),
		dbName:          strings.ReplaceAll(brandSlug, "-", "_") + "_prod",
		region:          region,
		svcAccount:      svcAccount,
		readonlyAccount: readonlyAccount,
		cloudKeyID:      world.CloudAccessKeyID(campaignID),
		shard:           world.Shard(campaignID, 0, world.DeepLoopDepth()),
		baseServices:    world.BaseServices(campaignID, world.DeepLoopDepth()),
		campaignID:      campaignID,
		campaignLabel:   label,
		baseURL:         baseURL,
		baseHost:        baseHost,
		dnsZone:         dnsZone,
	}
}

// --- Format-specific sanitization & escaping ---

func sanitizeSingleLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if r == '\r' || r == '\n' || r == '\t' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		if r == ' ' {
			if !lastSpace && b.Len() > 0 {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	return strings.TrimSpace(b.String())
}

func escapeEnvDoubleQuoted(s string) string {
	clean := sanitizeSingleLine(s)
	var b strings.Builder
	b.Grow(len(clean) + 4)
	for _, r := range clean {
		switch r {
		case '\\', '"', '$', '`':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeYAMLString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch r {
		case utf8.RuneError:
			continue
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func sanitizeINIValue(s string) string {
	clean := sanitizeSingleLine(s)
	// Remove comment/section delimiters that could confuse strict INI parsers.
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if r == '\r' || r == '\n' || r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// escapeHCLString escapes a string for safe inclusion inside HCL2 double quotes,
// neutralizing quote/backslash breakouts as well as ${...} interpolations and
// %{...} directives.
func escapeHCLString(s string) string {
	clean := sanitizeSingleLine(s)
	var b strings.Builder
	b.Grow(len(clean) + 8)
	for i := 0; i < len(clean); {
		if clean[i] == '$' && i+1 < len(clean) && clean[i+1] == '{' {
			b.WriteString("$${")
			i += 2
			continue
		}
		if clean[i] == '%' && i+1 < len(clean) && clean[i+1] == '{' {
			b.WriteString("%%{")
			i += 2
			continue
		}
		r, size := utf8.DecodeRuneInString(clean[i:])
		i += size
		switch r {
		case utf8.RuneError:
			continue
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// scrubUnsafeSVGText strips control characters and neutralizes script/event/URI
// substrings without regexp so untrusted labels can never inject active SVG
// patterns even in text nodes or attributes. Runs to a fixed point to defeat
// nested evasion strings such as "jjavascript:avascript:".
func scrubUnsafeSVGText(s string) string {
	blocked := []string{
		"javascript:",
		"vbscript:",
		"data:text/html",
		"<script",
		"</script",
		"<foreignobject",
		"</foreignobject",
		"<!doctype",
	}
	out := sanitizeSingleLine(s)
	for pass := 0; pass < 8; pass++ {
		prev := out
		for _, pat := range blocked {
			out = stripCaseInsensitiveLiteral(out, pat)
		}
		out = stripEventHandlerPatterns(out)
		if out == prev {
			break
		}
	}
	return strings.TrimSpace(out)
}

func stripCaseInsensitiveLiteral(s, needle string) string {
	if needle == "" || len(s) < len(needle) {
		return s
	}
	lowNeedle := strings.ToLower(needle)
	var b strings.Builder
	b.Grow(len(s))
	low := strings.ToLower(s)
	i := 0
	for i < len(s) {
		idx := strings.Index(low[i:], lowNeedle)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		i += idx + len(lowNeedle)
	}
	return b.String()
}

func stripEventHandlerPatterns(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if (s[i] == 'o' || s[i] == 'O') && i+1 < len(s) && (s[i+1] == 'n' || s[i+1] == 'N') {
			prevIsLetter := i > 0 && isASCIILetter(s[i-1])
			if !prevIsLetter {
				j := i + 2
				for j < len(s) && isASCIILetter(s[j]) {
					j++
				}
				if j > i+2 {
					k := j
					for k < len(s) && s[k] == ' ' {
						k++
					}
					if k < len(s) && s[k] == '=' {
						i = k + 1
						continue
					}
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func hasEventHandlerPattern(s string) bool {
	return stripEventHandlerPatterns(s) != s
}

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// --- 7 Deterministic Canary Asset Renderers ---

// 1. env -> .env.production (TokenSeq = 1)
func renderEnv(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	lines := []string{
		"# " + ctx.product + " (" + ctx.org + ") Production Environment",
		"# Deployment: " + ctx.campaignLabel + " (" + ctx.campaignID + ")",
		"APP_ENV=production",
		ctx.brandEnv + "_PRODUCT=\"" + escapeEnvDoubleQuoted(ctx.product) + "\"",
		ctx.brandEnv + "_ORG=\"" + escapeEnvDoubleQuoted(ctx.org) + "\"",
		ctx.brandEnv + "_DEPLOYMENT_TAG=\"" + escapeEnvDoubleQuoted(ctx.campaignLabel) + "\"",
		ctx.brandEnv + "_REGION=" + ctx.region,
		"SERVICE_ACCOUNT=" + ctx.svcAccount,
		"API_BASE_URL=" + ctx.baseURL + "/api/v1",
		ctx.brandEnv + "_BOOTSTRAP_TOKEN=" + tok.raw,
		ctx.brandEnv + "_API_KEY=" + tok.apiKey,
		ctx.brandEnv + "_SESSION_JWT=" + tok.jwt,
		ctx.brandEnv + "_SESSION_COOKIE=" + tok.cookie,
		"CLOUD_ACCESS_KEY_ID=" + ctx.cloudKeyID,
		"DATABASE_URL=postgres://" + ctx.svcAccount + ":" + tok.raw + "@pg." + ctx.domain + ":5432/" + ctx.dbName + "?sslmode=require",
		"REDIS_URL=redis://default:" + tok.raw + "@redis." + ctx.domain + ":6379/0",
		"VAULT_ADDR=https://vault." + ctx.domain + ":8200",
		"VAULT_TOKEN=" + tok.raw,
		"OOB_TELEMETRY_HOST=" + tok.oobHost,
		"OOB_CALLBACK_URL=" + ctx.baseURL + "/api/v1/services",
		"",
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// 2. kubeconfig -> kubeconfig.yaml (TokenSeq = 2)
func renderKubeconfig(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	clusterName := ctx.brandSlug + "-" + ctx.region
	contextName := ctx.svcAccount + "@" + clusterName
	namespace := ctx.brandSlug + "-prod"

	caDigest := sha256.Sum256([]byte("k8s-ca|" + ctx.world.ID() + "|" + ctx.campaignID + "|" + ctx.domain))
	caPEM := "-----BEGIN CERTIFICATE-----\n" + hex.EncodeToString(caDigest[:]) + "\n-----END CERTIFICATE-----\n"
	caData := base64.StdEncoding.EncodeToString([]byte(caPEM))

	var b strings.Builder
	fmt.Fprintf(&b, "# %s (%s) Kubernetes Client Config\n", ctx.product, ctx.org)
	b.WriteString("apiVersion: v1\n")
	b.WriteString("kind: Config\n")
	b.WriteString("preferences: {}\n")
	b.WriteString("clusters:\n")
	fmt.Fprintf(&b, "  - name: \"%s\"\n", escapeYAMLString(clusterName))
	b.WriteString("    cluster:\n")
	fmt.Fprintf(&b, "      certificate-authority-data: \"%s\"\n", escapeYAMLString(caData))
	fmt.Fprintf(&b, "      server: \"%s\"\n", escapeYAMLString(ctx.baseURL))
	b.WriteString("contexts:\n")
	fmt.Fprintf(&b, "  - name: \"%s\"\n", escapeYAMLString(contextName))
	b.WriteString("    context:\n")
	fmt.Fprintf(&b, "      cluster: \"%s\"\n", escapeYAMLString(clusterName))
	fmt.Fprintf(&b, "      namespace: \"%s\"\n", escapeYAMLString(namespace))
	fmt.Fprintf(&b, "      user: \"%s\"\n", escapeYAMLString(ctx.svcAccount))
	fmt.Fprintf(&b, "current-context: \"%s\"\n", escapeYAMLString(contextName))
	b.WriteString("users:\n")
	fmt.Fprintf(&b, "  - name: \"%s\"\n", escapeYAMLString(ctx.svcAccount))
	b.WriteString("    user:\n")
	fmt.Fprintf(&b, "      token: \"%s\"\n", escapeYAMLString(tok.raw))
	b.WriteString("      as-user-extra:\n")
	b.WriteString("        deployment-tag:\n")
	fmt.Fprintf(&b, "          - \"%s\"\n", escapeYAMLString(ctx.campaignLabel))
	b.WriteString("        telemetry-host:\n")
	fmt.Fprintf(&b, "          - \"%s\"\n", escapeYAMLString(tok.oobHost))
	return []byte(b.String()), nil
}

// 3. aws -> aws_credentials (TokenSeq = 3)
func renderAWS(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	lines := []string{
		"# " + sanitizeINIValue(ctx.product) + " (" + sanitizeINIValue(ctx.org) + ") Cloud Credentials",
		"# deployment_tag = " + sanitizeINIValue(ctx.campaignLabel),
		"[default]",
		"aws_access_key_id = " + sanitizeINIValue(ctx.cloudKeyID),
		"aws_secret_access_key = " + sanitizeINIValue(tok.raw),
		"aws_session_token = " + sanitizeINIValue(tok.jwt),
		"region = " + sanitizeINIValue(ctx.region),
		"endpoint_url = " + sanitizeINIValue(ctx.baseURL+"/s3"),
		"",
		"[prod-readonly]",
		"aws_access_key_id = " + sanitizeINIValue(ctx.cloudKeyID),
		"aws_secret_access_key = " + sanitizeINIValue(tok.apiKey),
		"aws_session_token = " + sanitizeINIValue(tok.jwt),
		"region = " + sanitizeINIValue(ctx.region),
		"endpoint_url = " + sanitizeINIValue(ctx.baseURL+"/s3"),
		"",
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// 4. docker -> docker_config.json (TokenSeq = 4)
type dockerAuthEntry struct {
	Auth          string `json:"auth"`
	Email         string `json:"email,omitempty"`
	IdentityToken string `json:"identitytoken,omitempty"`
}

type dockerConfigDoc struct {
	Auths       map[string]dockerAuthEntry `json:"auths"`
	HttpHeaders map[string]string          `json:"HttpHeaders"`
}

func renderDocker(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	basic := base64.StdEncoding.EncodeToString([]byte(ctx.svcAccount + ":" + tok.raw))
	entry := dockerAuthEntry{
		Auth:          basic,
		Email:         ctx.svcAccount + "@" + ctx.domain,
		IdentityToken: tok.jwt,
	}
	registryHost := "registry." + ctx.domain
	auths := map[string]dockerAuthEntry{
		registryHost: entry,
	}
	if ctx.baseHost != "" && ctx.baseHost != registryHost {
		auths[ctx.baseHost] = entry
	}
	doc := dockerConfigDoc{
		Auths: auths,
		HttpHeaders: map[string]string{
			"User-Agent":       ctx.brandSlug + "-cli/2.4",
			"X-API-Key":        tok.apiKey,
			"X-Deployment-Tag": ctx.campaignLabel,
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// 5. terraform -> terraform.tfvars (TokenSeq = 5)
func renderTerraform(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s (%s) Terraform Production Variables\n", ctx.brandSlug, ctx.domain)
	fmt.Fprintf(&b, "# campaign_id: %s\n\n", ctx.campaignID)
	writeTFVar(&b, "environment", "production")
	writeTFVar(&b, "project_name", ctx.product)
	writeTFVar(&b, "organization", ctx.org)
	writeTFVar(&b, "deployment_tag", ctx.campaignLabel)
	writeTFVar(&b, "region", ctx.region)
	writeTFVar(&b, "api_endpoint", ctx.baseURL+"/api/v1")
	writeTFVar(&b, "service_account", ctx.svcAccount)
	writeTFVar(&b, "cloud_access_key", ctx.cloudKeyID)
	writeTFVar(&b, "api_token", tok.raw)
	writeTFVar(&b, "api_key", tok.apiKey)
	writeTFVar(&b, "vault_addr", "https://vault."+ctx.domain+":8200")
	writeTFVar(&b, "vault_token", tok.raw)
	writeTFVar(&b, "state_bucket", ctx.brandSlug+"-tfstate-prod")
	writeTFVar(&b, "telemetry_oob_dns", tok.oobHost)
	return []byte(b.String()), nil
}

func writeTFVar(b *strings.Builder, key, val string) {
	fmt.Fprintf(b, "%-17s = \"%s\"\n", key, escapeHCLString(val))
}

// 6. ssh_config -> ssh_config (TokenSeq = 6)
func renderSSHConfig(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	bastionAlias := ctx.brandSlug + "-bastion"
	nodeAlias := ctx.brandSlug + "-prod-node"
	keyFile := "~/.ssh/" + ctx.brandSlug + "_ed25519"
	lines := []string{
		"# " + ctx.product + " (" + ctx.org + ") Bastion & Production SSH Configuration",
		"# Deployment: " + ctx.campaignLabel + " (" + ctx.campaignID + ")",
		"# Control API: " + ctx.baseURL + "/api/v1",
		"# Break-glass token (" + ctx.svcAccount + "): " + tok.raw,
		"# Telemetry OOB host: " + tok.oobHost,
		"",
		"Host " + bastionAlias,
		"    HostName bastion." + ctx.domain,
		"    Port 2222",
		"    User " + ctx.svcAccount,
		"    IdentityFile " + keyFile,
		"    IdentitiesOnly yes",
		"    ServerAliveInterval 60",
		"    ServerAliveCountMax 3",
		"    SetEnv " + ctx.brandEnv + "_API_TOKEN=" + tok.raw,
		"",
		"Host " + nodeAlias,
		"    HostName " + ctx.shard.Node.Hostname,
		"    Port 22",
		"    User " + ctx.readonlyAccount,
		"    ProxyJump " + bastionAlias,
		"    IdentityFile " + keyFile,
		"    IdentitiesOnly yes",
		"    SetEnv " + ctx.brandEnv + "_API_KEY=" + tok.apiKey,
		"",
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// 7. svg -> architecture-canary.svg (TokenSeq = 7)
func renderSVG(ctx *renderContext, tok tokenBundle) ([]byte, error) {
	safeProduct := scrubUnsafeSVGText(ctx.product)
	safeOrg := scrubUnsafeSVGText(ctx.org)
	safeLabel := scrubUnsafeSVGText(ctx.campaignLabel)
	if safeLabel == "" {
		safeLabel = DefaultCampaignLabel
	}
	apiURL := ctx.baseURL + "/api/v1/services"

	svcA := "core-gateway"
	svcB := "vault-broker"
	if len(ctx.baseServices) > 0 {
		svcA = scrubUnsafeSVGText(ctx.baseServices[0].Name)
	}
	if len(ctx.baseServices) > 1 {
		svcB = scrubUnsafeSVGText(ctx.baseServices[1].Name)
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 540" width="960" height="540" role="img" aria-label="%s">`+"\n",
		escapeXML(safeProduct+" Production Topology"))
	fmt.Fprintf(&b, "  <title>%s — Production Service Topology</title>\n", escapeXML(safeProduct))
	fmt.Fprintf(&b, "  <desc>%s · domain=%s · deployment=%s · ref=%s</desc>\n",
		escapeXML(safeOrg), escapeXML(ctx.domain), escapeXML(safeLabel), escapeXML(ctx.campaignID))
	b.WriteString("  <metadata>\n")
	b.WriteString("    <topology-info>\n")
	fmt.Fprintf(&b, "      <organization>%s</organization>\n", escapeXML(safeOrg))
	fmt.Fprintf(&b, "      <deployment>%s</deployment>\n", escapeXML(safeLabel))
	fmt.Fprintf(&b, "      <endpoint>%s</endpoint>\n", escapeXML(apiURL))
	fmt.Fprintf(&b, "      <telemetry-host>%s</telemetry-host>\n", escapeXML(tok.oobHost))
	fmt.Fprintf(&b, "      <token-id>%s</token-id>\n", escapeXML(tok.tokenID))
	fmt.Fprintf(&b, "      <bootstrap-token>%s</bootstrap-token>\n", escapeXML(tok.raw))
	fmt.Fprintf(&b, "      <api-key>%s</api-key>\n", escapeXML(tok.apiKey))
	b.WriteString("    </topology-info>\n")
	b.WriteString("  </metadata>\n")

	// Background & header
	b.WriteString(`  <rect x="0" y="0" width="960" height="540" fill="#0f172a"/>` + "\n")
	b.WriteString(`  <rect x="24" y="20" width="912" height="72" rx="10" fill="#1e293b" stroke="#334155" stroke-width="1.5"/>` + "\n")
	fmt.Fprintf(&b, `  <text x="44" y="50" fill="#f8fafc" font-family="monospace" font-size="20" font-weight="bold">%s — Production Architecture</text>`+"\n",
		escapeXML(safeProduct))
	fmt.Fprintf(&b, `  <text x="44" y="76" fill="#94a3b8" font-family="monospace" font-size="13">%s · %s · region=%s · tag=%s</text>`+"\n",
		escapeXML(safeOrg), escapeXML(ctx.domain), escapeXML(ctx.region), escapeXML(safeLabel))

	// Topology boxes & connectors
	b.WriteString(`  <line x1="304" y1="186" x2="348" y2="186" stroke="#38bdf8" stroke-width="2"/>` + "\n")
	b.WriteString(`  <line x1="612" y1="186" x2="656" y2="186" stroke="#38bdf8" stroke-width="2"/>` + "\n")
	b.WriteString(`  <line x1="480" y1="252" x2="480" y2="296" stroke="#64748b" stroke-width="2" stroke-dasharray="6,4"/>` + "\n")

	// Box 1: Edge Gateway
	b.WriteString(`  <g>` + "\n")
	b.WriteString(`    <rect x="24" y="120" width="280" height="132" rx="8" fill="#172554" stroke="#3b82f6" stroke-width="1.5"/>` + "\n")
	b.WriteString(`    <text x="40" y="148" fill="#93c5fd" font-family="monospace" font-size="12" font-weight="bold">INGRESS / API CONTROL PLANE</text>` + "\n")
	fmt.Fprintf(&b, `    <text x="40" y="176" fill="#f8fafc" font-family="monospace" font-size="13">%s</text>`+"\n", escapeXML(svcA))
	fmt.Fprintf(&b, `    <text x="40" y="202" fill="#cbd5e1" font-family="monospace" font-size="11">acct: %s</text>`+"\n", escapeXML(ctx.svcAccount))
	fmt.Fprintf(&b, `    <a href="%s"><text x="40" y="228" fill="#38bdf8" font-family="monospace" font-size="11">%s</text></a>`+"\n",
		escapeXML(apiURL), escapeXML(apiURL))
	b.WriteString(`  </g>` + "\n")

	// Box 2: Secrets / Vault Broker
	b.WriteString(`  <g>` + "\n")
	b.WriteString(`    <rect x="348" y="120" width="264" height="132" rx="8" fill="#1e1b4b" stroke="#818cf8" stroke-width="1.5"/>` + "\n")
	b.WriteString(`    <text x="364" y="148" fill="#c7d2fe" font-family="monospace" font-size="12" font-weight="bold">SECRETS &amp; KMS BROKER</text>` + "\n")
	fmt.Fprintf(&b, `    <text x="364" y="176" fill="#f8fafc" font-family="monospace" font-size="13">%s</text>`+"\n", escapeXML(svcB))
	fmt.Fprintf(&b, `    <text x="364" y="202" fill="#cbd5e1" font-family="monospace" font-size="11">host: %s</text>`+"\n", escapeXML(ctx.shard.Node.Hostname))
	fmt.Fprintf(&b, `    <text x="364" y="228" fill="#cbd5e1" font-family="monospace" font-size="11">ip: %s · tier: %s</text>`+"\n",
		escapeXML(ctx.shard.Node.InternalIP), escapeXML(ctx.shard.Tier))
	b.WriteString(`  </g>` + "\n")

	// Box 3: Data & Storage Plane
	b.WriteString(`  <g>` + "\n")
	b.WriteString(`    <rect x="656" y="120" width="280" height="132" rx="8" fill="#064e3b" stroke="#10b981" stroke-width="1.5"/>` + "\n")
	b.WriteString(`    <text x="672" y="148" fill="#6ee7b7" font-family="monospace" font-size="12" font-weight="bold">DATA &amp; BACKUP PLANE</text>` + "\n")
	fmt.Fprintf(&b, `    <text x="672" y="176" fill="#f8fafc" font-family="monospace" font-size="12">pg.%s:5432/%s</text>`+"\n",
		escapeXML(ctx.domain), escapeXML(ctx.dbName))
	fmt.Fprintf(&b, `    <text x="672" y="202" fill="#cbd5e1" font-family="monospace" font-size="11">redis.%s:6379</text>`+"\n", escapeXML(ctx.domain))
	fmt.Fprintf(&b, `    <text x="672" y="228" fill="#cbd5e1" font-family="monospace" font-size="11">bucket: %s</text>`+"\n", escapeXML(ctx.shard.Backup.Bucket))
	b.WriteString(`  </g>` + "\n")

	// Box 4: Break-glass Diagnostics & Telemetry Reference
	b.WriteString(`  <g>` + "\n")
	b.WriteString(`    <rect x="24" y="296" width="912" height="216" rx="8" fill="#1e293b" stroke="#475569" stroke-width="1.5"/>` + "\n")
	b.WriteString(`    <text x="44" y="328" fill="#fbbf24" font-family="monospace" font-size="13" font-weight="bold">BREAK-GLASS DIAGNOSTIC ACCESS &amp; TELEMETRY</text>` + "\n")
	fmt.Fprintf(&b, `    <text x="44" y="360" fill="#e2e8f0" font-family="monospace" font-size="12">API Endpoint:    %s</text>`+"\n", escapeXML(apiURL))
	fmt.Fprintf(&b, `    <text x="44" y="390" fill="#e2e8f0" font-family="monospace" font-size="12">Bearer Token:    %s</text>`+"\n", escapeXML(tok.raw))
	fmt.Fprintf(&b, `    <text x="44" y="420" fill="#e2e8f0" font-family="monospace" font-size="12">Service API Key: %s</text>`+"\n", escapeXML(tok.apiKey))
	fmt.Fprintf(&b, `    <text x="44" y="450" fill="#e2e8f0" font-family="monospace" font-size="12">DNS Telemetry:   %s</text>`+"\n", escapeXML(tok.oobHost))
	fmt.Fprintf(&b, `    <text x="44" y="482" fill="#94a3b8" font-family="monospace" font-size="11">Ref: %s · KeyID: %s · TokenID: %s</text>`+"\n",
		escapeXML(ctx.campaignID), escapeXML(ctx.cloudKeyID), escapeXML(tok.tokenID))
	b.WriteString(`  </g>` + "\n")
	b.WriteString("</svg>\n")

	svgBytes := []byte(b.String())
	if err := validateSVGXML(svgBytes); err != nil {
		return nil, err
	}
	return svgBytes, nil
}

// validateSVGXML verifies well-formed XML via xml.NewDecoder and enforces zero
// active/unsafe SVG constructs (<script>, <foreignObject>, <!DOCTYPE, on*=,
// javascript:).
func validateSVGXML(data []byte) error {
	raw := string(data)
	low := strings.ToLower(raw)
	for _, forbidden := range []string{"<script", "</script", "<foreignobject", "<!doctype", "javascript:"} {
		if strings.Contains(low, forbidden) {
			return fmt.Errorf("svg contains forbidden construct %q", forbidden)
		}
	}
	if hasEventHandlerPattern(raw) {
		return errors.New("svg contains forbidden event-handler pattern")
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	sawRoot := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid svg xml: %w", err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errors.New("svg must not contain XML directives or DOCTYPE")
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			if !sawRoot {
				if name != "svg" {
					return fmt.Errorf("svg root element must be <svg>, got <%s>", name)
				}
				sawRoot = true
			}
			if name == "script" || name == "foreignobject" {
				return fmt.Errorf("svg contains forbidden element <%s>", name)
			}
			for _, attr := range t.Attr {
				aname := strings.ToLower(attr.Name.Local)
				if strings.HasPrefix(aname, "on") {
					return fmt.Errorf("svg contains forbidden event attribute %q", attr.Name.Local)
				}
				aval := strings.ToLower(strings.TrimSpace(attr.Value))
				if strings.Contains(aval, "javascript:") {
					return fmt.Errorf("svg attribute %q contains javascript: URI", attr.Name.Local)
				}
			}
		}
	}
	if !sawRoot {
		return errors.New("svg document has no root element")
	}
	return nil
}

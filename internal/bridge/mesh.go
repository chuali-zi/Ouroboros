package bridge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	// MeshSchemaVersion identifies the canonical schema for federation-mesh.json.
	MeshSchemaVersion = "ouroboros-mesh-v1"

	// MaxMeshNodes caps the number of nodes in a federation mesh topology,
	// aligned with the 16-node decoy pool upper bound.
	MaxMeshNodes = 16

	// FederationMeshArtifactName is the canonical filename for the optional
	// 5th bridge output artifact.
	FederationMeshArtifactName = "federation-mesh.json"

	defaultFedBasePort = 8444
	fedIngestPath      = "/federation/ingest"
)

var meshOpSecForbiddenTerms = []string{"helios", "hl_sid", "hlia", "ouroboros", "hlk"}

var forbiddenManifestSecretKeys = map[string]bool{
	"shared_key":    true,
	"raw_key":       true,
	"secret":        true,
	"secret_key":    true,
	"hmac_key":      true,
	"key_bytes":     true,
	"key_value":     true,
	"key_material":  true,
	"private_key":   true,
	"key_hex":       true,
	"key_base64":    true,
	"shared_secret": true,
	"bearer_token":  true,
}

// FederationMeshSpec is the deterministic topology schema emitted to
// federation-mesh.json when CompileOptions.Nodes is non-empty.
type FederationMeshSpec struct {
	SchemaVersion     string               `json:"schema_version"`
	RunID             string               `json:"run_id"`
	GeneratedAt       string               `json:"generated_at"`
	WorldID           string               `json:"world_id"`
	Domain            string               `json:"domain"`
	EdgeDecoyPool     string               `json:"edge_decoy_pool"`
	SharedKeyManifest SharedKeyManifest    `json:"shared_key_manifest"`
	Nodes             []FederationNodeSpec `json:"nodes"`
}

// SharedKeyManifest specifies out-of-band HMAC key provisioning and rotation
// policy without ever embedding real key bytes.
type SharedKeyManifest struct {
	KeyID                 string `json:"key_id"`
	Algorithm             string `json:"algorithm"`
	KeyFileMode           string `json:"key_file_mode"`
	MinKeyBytes           int    `json:"min_key_bytes"`
	MaxKeyBytes           int    `json:"max_key_bytes"`
	DefaultKeyFile        string `json:"default_key_file"`
	RotationIntervalHours int    `json:"rotation_interval_hours"`
	ProvisioningNote      string `json:"provisioning_note"`
}

// FederationNodeSpec defines one Ouroboros decoy+federation member node in a
// full-mesh topology with zero self-loops.
type FederationNodeSpec struct {
	NodeID       string   `json:"node_id"`
	DecoyListen  string   `json:"decoy_listen"`
	DecoyURL     string   `json:"decoy_url"`
	FedListen    string   `json:"fed_listen"`
	FedIngestURL string   `json:"fed_ingest_url"`
	FedPeers     []string `json:"fed_peers"`
}

// ParseMeshNodes parses a comma-separated -nodes CLI list and validates every
// node ID against [a-z0-9][a-z0-9._-]{0,63}, uniqueness, <=16 cap, and OpSec hygiene.
func ParseMeshNodes(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	parts := strings.Split(trimmed, ",")
	nodes := make([]string, 0, len(parts))
	for _, p := range parts {
		id := strings.TrimSpace(p)
		if id == "" {
			return nil, errors.New("mesh nodes list contains an empty entry")
		}
		nodes = append(nodes, id)
	}
	return ValidateMeshNodes(nodes)
}

// ValidateMeshNodes verifies node IDs against [a-z0-9][a-z0-9._-]{0,63},
// uniqueness (no duplicate names), MaxMeshNodes (16) limit, and OpSec zero-leak.
func ValidateMeshNodes(nodes []string) ([]string, error) {
	if len(nodes) == 0 {
		return nil, nil
	}
	if len(nodes) > MaxMeshNodes {
		return nil, fmt.Errorf("mesh node count %d exceeds maximum %d", len(nodes), MaxMeshNodes)
	}
	clean := make([]string, 0, len(nodes))
	seen := make(map[string]bool, len(nodes))
	for _, rawID := range nodes {
		id := strings.TrimSpace(rawID)
		if !isValidMeshNodeID(id) {
			return nil, fmt.Errorf("invalid mesh node ID %q (expected [a-z0-9][a-z0-9._-]{0,63})", rawID)
		}
		if containsMeshOpSecTerm(id) {
			return nil, fmt.Errorf("mesh node ID %q contains forbidden OpSec marker", id)
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate mesh node ID %q", id)
		}
		seen[id] = true
		clean = append(clean, id)
	}
	return clean, nil
}

// BuildFederationMesh generates a deterministic full-mesh federation-mesh.json
// artifact for opts.Nodes. Returns (nil, nil, nil) when opts.Nodes is empty.
func BuildFederationMesh(doc Document, world *scene.World, opts CompileOptions) (*FederationMeshSpec, []byte, error) {
	nodes, err := ValidateMeshNodes(opts.Nodes)
	if err != nil {
		return nil, nil, err
	}
	if len(nodes) == 0 {
		return nil, nil, nil
	}

	listenHost, baseDecoyPort, err := parseUpstreamHostPort(opts.UpstreamAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid upstream address %q for federation mesh: %w", opts.UpstreamAddr, err)
	}
	n := len(nodes)
	if baseDecoyPort+n-1 > 65535 {
		return nil, nil, fmt.Errorf("decoy port range %d..%d exceeds 65535", baseDecoyPort, baseDecoyPort+n-1)
	}

	baseFedPort := chooseNonOverlappingFedBasePort(baseDecoyPort, n)
	if baseFedPort < 1 || baseFedPort+n-1 > 65535 {
		return nil, nil, fmt.Errorf("cannot allocate %d non-overlapping federation ports alongside decoy base %d", n, baseDecoyPort)
	}

	urlHost := listenHost
	switch urlHost {
	case "", "0.0.0.0":
		urlHost = "127.0.0.1"
	case "::":
		urlHost = "::1"
	}

	nodeSpecs := make([]FederationNodeSpec, n)
	decoyURLs := make([]string, n)
	for i, id := range nodes {
		decoyPort := strconv.Itoa(baseDecoyPort + i)
		fedPort := strconv.Itoa(baseFedPort + i)
		decoyListen := net.JoinHostPort(listenHost, decoyPort)
		decoyURL := "http://" + net.JoinHostPort(urlHost, decoyPort)
		fedListen := net.JoinHostPort(listenHost, fedPort)
		fedIngestURL := "http://" + net.JoinHostPort(urlHost, fedPort) + fedIngestPath

		nodeSpecs[i] = FederationNodeSpec{
			NodeID:       id,
			DecoyListen:  decoyListen,
			DecoyURL:     decoyURL,
			FedListen:    fedListen,
			FedIngestURL: fedIngestURL,
		}
		decoyURLs[i] = decoyURL
	}

	// Build full-mesh peer lists with strictly zero self-loops.
	for i := range nodeSpecs {
		peers := make([]string, 0, n-1)
		for j := range nodeSpecs {
			if i == j {
				continue
			}
			peers = append(peers, nodeSpecs[j].FedIngestURL)
		}
		nodeSpecs[i].FedPeers = peers
	}

	worldID := "unknown"
	domain := "edge-ops.internal"
	if world != nil {
		worldID = world.ID()
		domain = world.Domain()
	}

	spec := &FederationMeshSpec{
		SchemaVersion: MeshSchemaVersion,
		RunID:         doc.RunID,
		GeneratedAt:   doc.GeneratedAt,
		WorldID:       worldID,
		Domain:        domain,
		EdgeDecoyPool: strings.Join(decoyURLs, ","),
		SharedKeyManifest: SharedKeyManifest{
			KeyID:                 fmt.Sprintf("fed-key-%s-v1", worldID),
			Algorithm:             "HMAC-SHA256",
			KeyFileMode:           "0600",
			MinKeyBytes:           32,
			MaxKeyBytes:           128,
			DefaultKeyFile:        "/etc/ouroboros/fed-shared.key",
			RotationIntervalHours: 168,
			ProvisioningNote:      "Provision 32..128 random bytes out-of-band into an owner-only (0600) key file on every node; never embed real key bytes in this manifest.",
		},
		Nodes: nodeSpecs,
	}

	raw, err := marshalJSONPretty(spec)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal %s: %w", FederationMeshArtifactName, err)
	}
	return spec, raw, nil
}

// ValidateFederationMeshBytes verifies schema version, key manifest safety
// (zero embedded secret fields), unique node IDs and non-colliding listen ports,
// zero self-loops, closed full-mesh peer graph, and edge_decoy_pool consistency.
func ValidateFederationMeshBytes(raw []byte) (*FederationMeshSpec, error) {
	if len(raw) == 0 {
		return nil, errors.New("federation-mesh.json is empty")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("federation-mesh.json is not valid UTF-8")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("federation-mesh.json must be a JSON object")
	}

	// Guard against accidentally embedded raw key fields inside shared_key_manifest.
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err != nil {
		return nil, fmt.Errorf("decode federation-mesh.json: %w", err)
	}
	if kmRaw, ok := rawObj["shared_key_manifest"]; ok && len(bytes.TrimSpace(kmRaw)) > 0 {
		var kmMap map[string]any
		if err := json.Unmarshal(kmRaw, &kmMap); err != nil {
			return nil, fmt.Errorf("decode shared_key_manifest: %w", err)
		}
		for k, v := range kmMap {
			if forbiddenManifestSecretKeys[strings.ToLower(strings.TrimSpace(k))] {
				if v != nil && fmt.Sprintf("%v", v) != "" {
					return nil, fmt.Errorf("shared_key_manifest must not embed secret field %q", k)
				}
			}
		}
	}

	var spec FederationMeshSpec
	if err := json.Unmarshal(trimmed, &spec); err != nil {
		return nil, fmt.Errorf("decode federation-mesh.json: %w", err)
	}
	if spec.SchemaVersion != MeshSchemaVersion {
		return nil, fmt.Errorf("unsupported schema_version %q (expected %q)", spec.SchemaVersion, MeshSchemaVersion)
	}
	if len(spec.Nodes) == 0 {
		return nil, errors.New("federation-mesh.json must define at least 1 node")
	}
	if len(spec.Nodes) > MaxMeshNodes {
		return nil, fmt.Errorf("federation-mesh.json defines %d nodes (max %d)", len(spec.Nodes), MaxMeshNodes)
	}

	// Validate SharedKeyManifest metadata.
	km := spec.SharedKeyManifest
	if strings.TrimSpace(km.Algorithm) == "" {
		return nil, errors.New("shared_key_manifest.algorithm is required")
	}
	if strings.TrimSpace(km.KeyFileMode) != "0600" {
		return nil, fmt.Errorf("shared_key_manifest.key_file_mode must be \"0600\" (got %q)", km.KeyFileMode)
	}
	if km.MinKeyBytes < 32 || km.MaxKeyBytes < km.MinKeyBytes || km.MaxKeyBytes > 128 {
		return nil, fmt.Errorf("shared_key_manifest key bounds invalid (%d..%d, expected within 32..128)", km.MinKeyBytes, km.MaxKeyBytes)
	}
	if km.RotationIntervalHours <= 0 {
		return nil, fmt.Errorf("shared_key_manifest.rotation_interval_hours must be > 0 (got %d)", km.RotationIntervalHours)
	}
	if strings.TrimSpace(km.DefaultKeyFile) == "" {
		return nil, errors.New("shared_key_manifest.default_key_file is required")
	}

	seenNodes := make(map[string]bool, len(spec.Nodes))
	seenDecoyURLs := make(map[string]bool, len(spec.Nodes))
	knownIngest := make(map[string]string, len(spec.Nodes))
	usedPortsByHost := make(map[int]map[string]string) // port -> normHost -> owner description
	expectedPool := make([]string, len(spec.Nodes))

	claimListen := func(addr, owner string) (host string, port int, err error) {
		h, p, err := parseStrictHostPort(addr)
		if err != nil {
			return "", 0, fmt.Errorf("%s invalid listen address %q: %w", owner, addr, err)
		}
		norm := normalizeBindHost(h)
		holders := usedPortsByHost[p]
		if holders == nil {
			holders = make(map[string]string)
			usedPortsByHost[p] = holders
		}
		if prev, exists := holders[norm]; exists {
			return "", 0, fmt.Errorf("duplicate listen port %d on host %q (%s conflicts with %s)", p, h, owner, prev)
		}
		if norm == "*" && len(holders) > 0 {
			for _, prev := range holders {
				return "", 0, fmt.Errorf("wildcard listen port %d (%s) conflicts with %s", p, owner, prev)
			}
		}
		if prev, hasWild := holders["*"]; hasWild {
			return "", 0, fmt.Errorf("listen port %d (%s) conflicts with wildcard %s", p, owner, prev)
		}
		holders[norm] = owner
		return h, p, nil
	}

	for i, node := range spec.Nodes {
		id := strings.TrimSpace(node.NodeID)
		if !isValidMeshNodeID(id) {
			return nil, fmt.Errorf("node[%d] has invalid node_id %q", i, node.NodeID)
		}
		if containsMeshOpSecTerm(id) {
			return nil, fmt.Errorf("node[%d] (%s) contains forbidden OpSec marker", i, id)
		}
		if seenNodes[id] {
			return nil, fmt.Errorf("duplicate node_id %q", id)
		}
		seenNodes[id] = true

		decoyHost, decoyPort, err := claimListen(node.DecoyListen, id+".decoy_listen")
		if err != nil {
			return nil, err
		}
		fedHost, fedPort, err := claimListen(node.FedListen, id+".fed_listen")
		if err != nil {
			return nil, err
		}
		if decoyPort == fedPort {
			return nil, fmt.Errorf("node %q reuses port %d for both decoy_listen and fed_listen", id, decoyPort)
		}

		decoyURL, err := validateMeshHTTPURL(node.DecoyURL, decoyHost, decoyPort, "")
		if err != nil {
			return nil, fmt.Errorf("node %q decoy_url: %w", id, err)
		}
		if seenDecoyURLs[decoyURL] {
			return nil, fmt.Errorf("duplicate decoy_url %q", decoyURL)
		}
		seenDecoyURLs[decoyURL] = true
		expectedPool[i] = decoyURL

		fedIngestURL, err := validateMeshHTTPURL(node.FedIngestURL, fedHost, fedPort, fedIngestPath)
		if err != nil {
			return nil, fmt.Errorf("node %q fed_ingest_url: %w", id, err)
		}
		if prev, dup := knownIngest[fedIngestURL]; dup {
			return nil, fmt.Errorf("duplicate fed_ingest_url %q (shared by %s and %s)", fedIngestURL, prev, id)
		}
		knownIngest[fedIngestURL] = id
	}

	// Verify closed full-mesh peer graph with strictly zero self-loops.
	for _, node := range spec.Nodes {
		seenPeers := make(map[string]bool, len(node.FedPeers))
		for _, peer := range node.FedPeers {
			p := strings.TrimSpace(peer)
			if p == "" {
				return nil, fmt.Errorf("node %q contains empty fed_peers entry", node.NodeID)
			}
			if p == node.FedIngestURL {
				return nil, fmt.Errorf("node %q has self-loop peer %q", node.NodeID, p)
			}
			if seenPeers[p] {
				return nil, fmt.Errorf("node %q has duplicate peer %q", node.NodeID, p)
			}
			if _, ok := knownIngest[p]; !ok {
				return nil, fmt.Errorf("node %q references unknown peer %q (mesh peer graph is not closed)", node.NodeID, p)
			}
			seenPeers[p] = true
		}
		for _, other := range spec.Nodes {
			if other.NodeID == node.NodeID {
				continue
			}
			if !seenPeers[other.FedIngestURL] {
				return nil, fmt.Errorf("node %q missing peer link to %q (%s)", node.NodeID, other.NodeID, other.FedIngestURL)
			}
		}
	}

	// Verify edge_decoy_pool matches node decoy_urls exactly.
	wantPool := strings.Join(expectedPool, ",")
	if strings.TrimSpace(spec.EdgeDecoyPool) != wantPool {
		return nil, fmt.Errorf("edge_decoy_pool %q does not match node decoy_url list %q", spec.EdgeDecoyPool, wantPool)
	}

	return &spec, nil
}

func isValidMeshNodeID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	first := s[0]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func containsMeshOpSecTerm(s string) bool {
	lower := strings.ToLower(s)
	for _, term := range meshOpSecForbiddenTerms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func parseUpstreamHostPort(addr string) (string, int, error) {
	s := strings.TrimSpace(addr)
	if s == "" {
		return "127.0.0.1", 8080, nil
	}
	h, p, err := parseStrictHostPort(s)
	if err != nil {
		return "", 0, err
	}
	if h == "" {
		h = "127.0.0.1"
	}
	return h, p, nil
}

func parseStrictHostPort(addr string) (string, int, error) {
	h, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return strings.TrimSpace(h), p, nil
}

func chooseNonOverlappingFedBasePort(baseDecoyPort, n int) int {
	decoyEnd := baseDecoyPort + n - 1
	overlaps := func(start int) bool {
		if start < 1 || start+n-1 > 65535 {
			return true
		}
		end := start + n - 1
		return !(end < baseDecoyPort || start > decoyEnd)
	}
	if !overlaps(defaultFedBasePort) {
		return defaultFedBasePort
	}
	if cand := decoyEnd + 100; !overlaps(cand) {
		return cand
	}
	if cand := baseDecoyPort - n - 100; !overlaps(cand) {
		return cand
	}
	if cand := decoyEnd + 1; !overlaps(cand) {
		return cand
	}
	return baseDecoyPort - n
}

func normalizeBindHost(h string) string {
	low := strings.ToLower(strings.TrimSpace(h))
	switch low {
	case "", "0.0.0.0", "::":
		return "*"
	case "127.0.0.1", "::1", "localhost":
		return "loopback"
	default:
		return low
	}
}

func validateMeshHTTPURL(rawURL, listenHost string, listenPort int, requiredPath string) (string, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "", errors.New("URL is empty")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("scheme must be http or https (got %q)", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("missing host")
	}
	if u.User != nil {
		return "", errors.New("must not contain userinfo")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("must not contain query or fragment")
	}
	urlPortStr := u.Port()
	if urlPortStr == "" {
		return "", errors.New("must specify explicit port")
	}
	urlPort, err := strconv.Atoi(urlPortStr)
	if err != nil || urlPort != listenPort {
		return "", fmt.Errorf("port %q does not match listen port %d", urlPortStr, listenPort)
	}
	urlHost := u.Hostname()
	if listenNorm := normalizeBindHost(listenHost); listenNorm != "*" && normalizeBindHost(urlHost) != listenNorm {
		return "", fmt.Errorf("host %q does not match listen host %q", urlHost, listenHost)
	}
	if requiredPath != "" {
		if u.Path != requiredPath {
			return "", fmt.Errorf("path must be %q (got %q)", requiredPath, u.Path)
		}
	} else if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("decoy_url must not contain path %q", u.Path)
	}
	return s, nil
}

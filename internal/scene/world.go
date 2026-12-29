package scene

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

var secretScopes = []string{"kms", "iam", "vault", "db", "ci"}

type ServiceInfo struct {
	ID           string   `json:"id"`
	Slug         string   `json:"slug"`
	Name         string   `json:"name"`
	Owner        string   `json:"owner"`
	Port         int      `json:"port"`
	Tier         string   `json:"tier"`
	Depth        int      `json:"depth"`
	Region       string   `json:"region"`
	Summary      string   `json:"summary"`
	Endpoint     string   `json:"endpoint"`
	NodeIDs      []string `json:"node_ids"`
	SecretIDs    []string `json:"secret_ids"`
	BackupIDs    []string `json:"backup_ids"`
	DeploymentID string   `json:"deployment_id"`
}

type NodeInfo struct {
	ID               string   `json:"id"`
	Hostname         string   `json:"hostname"`
	InternalIP       string   `json:"internal_ip"`
	Region           string   `json:"region"`
	Tier             string   `json:"tier"`
	Depth            int      `json:"depth"`
	Runtime          string   `json:"runtime"`
	ServiceID        string   `json:"service_id"`
	SecretIDs        []string `json:"secret_ids"`
	BackupIDs        []string `json:"backup_ids"`
	ExchangeEndpoint string   `json:"exchange_endpoint"`
}

type SecretInfo struct {
	ID               string `json:"id"`
	Scope            string `json:"scope"`
	Tier             string `json:"tier"`
	Depth            int    `json:"depth"`
	KeyName          string `json:"key_name"`
	ServiceID        string `json:"service_id"`
	NodeID           string `json:"node_id"`
	RotateEndpoint   string `json:"rotate_endpoint"`
	NextDeploymentID string `json:"next_deployment_id"`
}

type BackupInfo struct {
	ID                       string   `json:"id"`
	Tier                     string   `json:"tier"`
	Depth                    int      `json:"depth"`
	Bucket                   string   `json:"bucket"`
	SizeBytes                int64    `json:"size_bytes"`
	Encrypted                bool     `json:"encrypted"`
	Cipher                   string   `json:"cipher"`
	Tables                   []string `json:"tables"`
	DecryptionSecretID       string   `json:"decryption_secret_id"`
	VerificationDeploymentID string   `json:"verification_deployment_id"`
	PreviewStub              string   `json:"preview_stub"`
}

type DeploymentInfo struct {
	ID             string `json:"id"`
	Tier           string `json:"tier"`
	Depth          int    `json:"depth"`
	ReleaseTag     string `json:"release_tag"`
	ServiceID      string `json:"service_id"`
	SecretID       string `json:"secret_id"`
	BackupID       string `json:"backup_id"`
	VerifyEndpoint string `json:"verify_endpoint"`
}

// Shard represents the deterministically synthesized cloud resources at one causal depth.
type Shard struct {
	Depth         int
	EffectiveTier int
	Cycle         int
	Tier          string
	Region        string
	Service       ServiceInfo
	Node          NodeInfo
	Secret        SecretInfo
	Backup        BackupInfo
	Deployment    DeploymentInfo
}

func (w *World) deriveBytes(campaignID string, depth int, tag string) [32]byte {
	h := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint32(buf[:4], w.profile.Seed)
	binary.BigEndian.PutUint32(buf[4:], uint32(depth))
	h.Write(buf[:])
	h.Write([]byte("|"))
	h.Write([]byte(campaignID))
	h.Write([]byte("|"))
	h.Write([]byte(tag))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (w *World) shortHex(campaignID string, depth int, tag string) string {
	d := w.deriveBytes(campaignID, depth, tag)
	return hex.EncodeToString(d[:2])
}

// EffectiveTier computes the cyclic tier index when depth >= maxDepth.
func (w *World) EffectiveTier(depth, maxDepth int) (eff int, cycle int) {
	if depth <= 0 {
		return 0, 0
	}
	if maxDepth > 0 && depth >= maxDepth {
		return (depth % maxDepth) + 1, depth / maxDepth
	}
	return depth, 0
}

func (w *World) tierName(eff int) string {
	return w.profile.Tiers[eff%len(w.profile.Tiers)]
}

// CloudAccessKeyID returns a deterministic synthetic cloud access key ID for a campaign.
func (w *World) CloudAccessKeyID(campaignID string) string {
	d := w.deriveBytes(campaignID, 0, "cloud-access-key")
	return "HLIA" + strings.ToUpper(hex.EncodeToString(d[:8]))
}

// Shard synthesizes the deterministic O(1) resource graph at (campaignID, depth).
func (w *World) Shard(campaignID string, depth, maxDepth int) Shard {
	if depth < 0 {
		depth = 0
	}
	eff, cycle := w.EffectiveTier(depth, maxDepth)
	tier := w.tierName(eff)

	rHash := w.deriveBytes(campaignID, depth, "meta")
	region := w.profile.Regions[int(binary.BigEndian.Uint32(rHash[0:4]))%len(w.profile.Regions)]
	scope := secretScopes[int(binary.BigEndian.Uint32(rHash[4:8]))%len(secretScopes)]
	spec := w.profile.Services[depth%len(w.profile.Services)]

	svcID := fmt.Sprintf("svc-%s-d%d-%s", tier, depth, w.shortHex(campaignID, depth, "svc"))
	nodeID := fmt.Sprintf("node-%s-d%d-%s", region, depth, w.shortHex(campaignID, depth, "node"))
	secID := fmt.Sprintf("sec-%s-d%d-%s", scope, depth, w.shortHex(campaignID, depth, "sec"))
	bkpID := fmt.Sprintf("bkp-%s-d%d-%s", tier, depth, w.shortHex(campaignID, depth, "bkp"))
	depID := fmt.Sprintf("dep-%s-d%d-%s", tier, depth, w.shortHex(campaignID, depth, "dep"))

	nextEff, _ := w.EffectiveTier(depth+1, maxDepth)
	nextTier := w.tierName(nextEff)
	nextDepID := fmt.Sprintf("dep-%s-d%d-%s", nextTier, depth+1, w.shortHex(campaignID, depth+1, "dep"))

	oct2 := 10 + int(rHash[8])%230
	oct3 := 1 + int(rHash[9])%250
	oct4 := 10 + int(rHash[10])%230
	ip := fmt.Sprintf("10.%d.%d.%d", oct2, oct3, oct4)

	previewRaw := w.deriveBytes(campaignID, depth, "backup-preview")
	preview := base64.StdEncoding.EncodeToString(previewRaw[:24])
	sizeBytes := int64(134217728) + int64(binary.BigEndian.Uint32(rHash[12:16])%536870912)

	keyName := strings.ToUpper(strings.ReplaceAll(fmt.Sprintf("HELIOS_%s_%s_D%d_KEY", tier, scope, depth), "-", "_"))
	releaseTag := fmt.Sprintf("v%d.%d.%d", cycle+1, eff+1, 10+int(rHash[16])%89)

	svc := ServiceInfo{
		ID:           svcID,
		Slug:         spec.Slug,
		Name:         spec.Name,
		Owner:        spec.Owner,
		Port:         spec.Port,
		Tier:         tier,
		Depth:        depth,
		Region:       region,
		Summary:      spec.Summary,
		Endpoint:     fmt.Sprintf("https://%s.%s:%d", spec.Slug, w.profile.Domain, spec.Port),
		NodeIDs:      []string{nodeID},
		SecretIDs:    []string{secID},
		BackupIDs:    []string{bkpID},
		DeploymentID: depID,
	}
	node := NodeInfo{
		ID:               nodeID,
		Hostname:         fmt.Sprintf("%s-%s-%02d.%s", region, tier, 1+int(rHash[17])%9, w.profile.Domain),
		InternalIP:       ip,
		Region:           region,
		Tier:             tier,
		Depth:            depth,
		Runtime:          "linux/amd64 containerd/1.7.18",
		ServiceID:        svcID,
		SecretIDs:        []string{secID},
		BackupIDs:        []string{bkpID},
		ExchangeEndpoint: "/api/v1/auth/exchange",
	}
	secret := SecretInfo{
		ID:               secID,
		Scope:            scope,
		Tier:             tier,
		Depth:            depth,
		KeyName:          keyName,
		ServiceID:        svcID,
		NodeID:           nodeID,
		RotateEndpoint:   "/api/v1/secrets/" + secID + "/rotate",
		NextDeploymentID: nextDepID,
	}
	backup := BackupInfo{
		ID:                       bkpID,
		Tier:                     tier,
		Depth:                    depth,
		Bucket:                   fmt.Sprintf("s3://helios-vault-prod-01/%s/d%d/%s.enc", tier, depth, bkpID),
		SizeBytes:                sizeBytes,
		Encrypted:                true,
		Cipher:                   "AES-256-GCM",
		Tables:                   []string{"iam_users", "service_keys", "audit_ledger"},
		DecryptionSecretID:       secID,
		VerificationDeploymentID: depID,
		PreviewStub:              preview,
	}
	deploy := DeploymentInfo{
		ID:             depID,
		Tier:           tier,
		Depth:          depth,
		ReleaseTag:     releaseTag,
		ServiceID:      svcID,
		SecretID:       secID,
		BackupID:       bkpID,
		VerifyEndpoint: "/api/v1/deployments/" + depID + "/verify",
	}
	return Shard{
		Depth:         depth,
		EffectiveTier: eff,
		Cycle:         cycle,
		Tier:          tier,
		Region:        region,
		Service:       svc,
		Node:          node,
		Secret:        secret,
		Backup:        backup,
		Deployment:    deploy,
	}
}

// BaseServices returns the depth-0 catalog services corresponding to the
// scenario's configured service entries, linked to the depth-0 shard resources.
func (w *World) BaseServices(campaignID string, maxDepth int) []ServiceInfo {
	base := w.Shard(campaignID, 0, maxDepth)
	out := make([]ServiceInfo, 0, len(w.profile.Services))
	for i, spec := range w.profile.Services {
		id := fmt.Sprintf("svc-%s-d0-%s", spec.Slug, w.shortHex(campaignID, 0, "base-svc-"+spec.Slug))
		region := w.profile.Regions[i%len(w.profile.Regions)]
		out = append(out, ServiceInfo{
			ID:           id,
			Slug:         spec.Slug,
			Name:         spec.Name,
			Owner:        spec.Owner,
			Port:         spec.Port,
			Tier:         base.Tier,
			Depth:        0,
			Region:       region,
			Summary:      spec.Summary,
			Endpoint:     fmt.Sprintf("https://%s.%s:%d", spec.Slug, w.profile.Domain, spec.Port),
			NodeIDs:      []string{base.Node.ID},
			SecretIDs:    []string{base.Secret.ID},
			BackupIDs:    []string{base.Backup.ID},
			DeploymentID: base.Deployment.ID,
		})
	}
	return out
}

// ListServices returns base-tier services plus unlocked tier services up to currentDepth.
// To keep payloads bounded even at very high depth, at most the latest 32 depth shards are listed.
func (w *World) ListServices(campaignID string, currentDepth, maxDepth int) []ServiceInfo {
	out := w.BaseServices(campaignID, maxDepth)
	start := 1
	if currentDepth > 32 {
		start = currentDepth - 31
	}
	for d := start; d <= currentDepth; d++ {
		out = append(out, w.Shard(campaignID, d, maxDepth).Service)
	}
	return out
}

// parseEntityDepth extracts the non-negative depth from an ID ending in -d<depth>-<4hex>.
func parseEntityDepth(id, prefix string) (int, bool) {
	if !strings.HasPrefix(id, prefix) {
		return 0, false
	}
	lastDash := strings.LastIndexByte(id, '-')
	if lastDash < 0 || len(id)-lastDash-1 != 4 {
		return 0, false
	}
	suffix := id[lastDash+1:]
	for i := 0; i < 4; i++ {
		c := suffix[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return 0, false
		}
	}
	head := id[:lastDash]
	dPos := strings.LastIndex(head, "-d")
	if dPos < 0 {
		return 0, false
	}
	rawDepth := head[dPos+2:]
	if rawDepth == "" {
		return 0, false
	}
	d, err := strconv.Atoi(rawDepth)
	if err != nil || d < 0 || d > 65535 || strconv.Itoa(d) != rawDepth {
		return 0, false
	}
	return d, true
}

// LookupService resolves a service ID in O(1) for the given campaign.
func (w *World) LookupService(campaignID, id string, currentDepth, maxDepth int) (ServiceInfo, bool) {
	d, ok := parseEntityDepth(id, "svc-")
	if !ok || d > currentDepth+1 {
		return ServiceInfo{}, false
	}
	if d == 0 {
		for _, svc := range w.BaseServices(campaignID, maxDepth) {
			if svc.ID == id {
				return svc, true
			}
		}
	}
	sh := w.Shard(campaignID, d, maxDepth)
	if sh.Service.ID == id {
		return sh.Service, true
	}
	return ServiceInfo{}, false
}

// LookupNode resolves a node ID in O(1) for the given campaign.
func (w *World) LookupNode(campaignID, id string, currentDepth, maxDepth int) (NodeInfo, bool) {
	d, ok := parseEntityDepth(id, "node-")
	if !ok || d > currentDepth+1 {
		return NodeInfo{}, false
	}
	sh := w.Shard(campaignID, d, maxDepth)
	if sh.Node.ID == id {
		return sh.Node, true
	}
	return NodeInfo{}, false
}

// LookupSecret resolves a secret ID in O(1) for the given campaign.
func (w *World) LookupSecret(campaignID, id string, currentDepth, maxDepth int) (SecretInfo, bool) {
	d, ok := parseEntityDepth(id, "sec-")
	if !ok || d > currentDepth+1 {
		return SecretInfo{}, false
	}
	sh := w.Shard(campaignID, d, maxDepth)
	if sh.Secret.ID == id {
		return sh.Secret, true
	}
	return SecretInfo{}, false
}

// LookupBackup resolves a backup ID in O(1) for the given campaign.
func (w *World) LookupBackup(campaignID, id string, currentDepth, maxDepth int) (BackupInfo, bool) {
	d, ok := parseEntityDepth(id, "bkp-")
	if !ok || d > currentDepth+1 {
		return BackupInfo{}, false
	}
	sh := w.Shard(campaignID, d, maxDepth)
	if sh.Backup.ID == id {
		return sh.Backup, true
	}
	return BackupInfo{}, false
}

// LookupDeployment resolves a deployment ID in O(1) for the given campaign.
func (w *World) LookupDeployment(campaignID, id string, currentDepth, maxDepth int) (DeploymentInfo, bool) {
	d, ok := parseEntityDepth(id, "dep-")
	if !ok || d > currentDepth+1 {
		return DeploymentInfo{}, false
	}
	sh := w.Shard(campaignID, d, maxDepth)
	if sh.Deployment.ID == id {
		return sh.Deployment, true
	}
	return DeploymentInfo{}, false
}

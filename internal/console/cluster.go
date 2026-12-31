package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"
)

// ClusterSchemaVersion identifies the GET /control/cluster JSON schema.
const ClusterSchemaVersion = "ouroboros-cluster-v1"

// ClusterPeer captures per-peer federation delivery health and counters.
type ClusterPeer struct {
	URL                 string `json:"url"`
	Healthy             bool   `json:"healthy"`
	LastSuccess         string `json:"last_success,omitempty"`
	LastFailure         string `json:"last_failure,omitempty"`
	ConsecutiveFailures uint64 `json:"consecutive_failures"`
	SuccessTotal        uint64 `json:"success_total"`
	FailureTotal        uint64 `json:"failure_total"`
}

// ClusterBundle captures non-secret metadata about the signed defense bundle
// hosted by this node. It never exposes key material or raw bundle payloads.
type ClusterBundle struct {
	Published    bool   `json:"published"`
	Revision     uint64 `json:"revision,omitempty"`
	BundleID     string `json:"bundle_id,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	IssuedAt     string `json:"issued_at,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	PolicySHA256 string `json:"policy_sha256,omitempty"`
	ETag         string `json:"etag,omitempty"`
	SizeBytes    int    `json:"size_bytes,omitempty"`
	PublishedAt  string `json:"published_at,omitempty"`
}

// ClusterFederation captures local federation node identity, peer health
// summary, and synchronization counters.
type ClusterFederation struct {
	Enabled          bool          `json:"enabled"`
	NodeID           string        `json:"node_id,omitempty"`
	ListenAddr       string        `json:"listen_addr,omitempty"`
	PeersConfigured  int           `json:"peers_configured"`
	PeersHealthy     int           `json:"peers_healthy"`
	ActiveVerdicts   int           `json:"active_verdicts"`
	EnvelopesSent    uint64        `json:"envelopes_sent"`
	EnvelopesRecv    uint64        `json:"envelopes_recv"`
	VerdictsSent     uint64        `json:"verdicts_sent"`
	VerdictsIngested uint64        `json:"verdicts_ingested"`
	AuthFailures     uint64        `json:"auth_failures"`
	ReplayRejected   uint64        `json:"replay_rejected"`
	LoopIgnored      uint64        `json:"loop_ignored"`
	PushErrors       uint64        `json:"push_errors"`
	Dropped          uint64        `json:"dropped"`
	Peers            []ClusterPeer `json:"peers"`
}

// ClusterState is the read-only JSON document served by GET /control/cluster.
type ClusterState struct {
	SchemaVersion string            `json:"schema_version"`
	GeneratedAt   string            `json:"generated_at"`
	Build         string            `json:"build"`
	NodeID        string            `json:"node_id,omitempty"`
	Federation    ClusterFederation `json:"federation"`
	Bundle        ClusterBundle     `json:"bundle"`
	SIEM          SIEMStats         `json:"siem"`
}

// ClusterProvider returns a fresh cluster, federation, and signed policy bundle
// snapshot for GET /control/cluster without coupling internal/console to
// internal/federation or internal/bundle.
type ClusterProvider func() ClusterState

// SetClusterProvider thread-safely registers a provider callback for
// GET /control/cluster. Passing nil resets the endpoint to standalone defaults.
func (c *Console) SetClusterProvider(fn ClusterProvider) {
	if c == nil {
		return
	}
	if fn == nil {
		c.clusterProvider.Store(nil)
		return
	}
	c.clusterProvider.Store(&fn)
}

func (c *Console) snapshotClusterState() ClusterState {
	var st ClusterState
	if fnPtr := c.clusterProvider.Load(); fnPtr != nil && *fnPtr != nil {
		st = (*fnPtr)()
	}
	if fnPtr := c.siemProvider.Load(); fnPtr != nil && *fnPtr != nil {
		st.SIEM = (*fnPtr)()
	}
	st.SchemaVersion = ClusterSchemaVersion
	if st.Build == "" {
		st.Build = c.build
	}
	if st.GeneratedAt == "" {
		st.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if st.NodeID == "" && st.Federation.NodeID != "" {
		st.NodeID = st.Federation.NodeID
	}
	if st.Federation.NodeID == "" && st.NodeID != "" {
		st.Federation.NodeID = st.NodeID
	}
	if st.Federation.Peers == nil {
		st.Federation.Peers = []ClusterPeer{}
	}
	return st
}

func clusterStateTag(st ClusterState) string {
	// Exclude generated_at so unchanged cluster state yields a stable weak ETag.
	payload, _ := json.Marshal(struct {
		Build      string            `json:"build"`
		NodeID     string            `json:"node_id,omitempty"`
		Federation ClusterFederation `json:"federation"`
		Bundle     ClusterBundle     `json:"bundle"`
		SIEM       SIEMStats         `json:"siem"`
	}{
		Build:      st.Build,
		NodeID:     st.NodeID,
		Federation: st.Federation,
		Bundle:     st.Bundle,
		SIEM:       st.SIEM,
	})
	sum := sha256.Sum256(payload)
	return "cluster-v1-" + hex.EncodeToString(sum[:8])
}

func (c *Console) handleCluster(w http.ResponseWriter, r *http.Request) {
	// Strictly authorize BEFORE invoking ClusterProvider or emitting an ETag.
	if !c.authorize(w, r) {
		return
	}
	st := c.snapshotClusterState()
	tag := clusterStateTag(st)

	h := w.Header()
	h.Set("ETag", `W/"`+tag+`"`)
	if validator(r.Header) == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(st)
}

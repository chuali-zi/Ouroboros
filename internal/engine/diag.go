package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const (
	DiagStatusQueued    = "QUEUED"
	DiagStatusRunning   = "RUNNING"
	DiagStatusCompleted = "COMPLETED"
	DiagStatusPromoted  = "PROMOTED"
)

// DiagJobMutation holds a 4-state synthetic node diagnostic job in the bounded
// per-campaign mutation LRU. It performs zero command execution.
type DiagJobMutation struct {
	ID           string    `json:"id"`
	NodeID       string    `json:"node_id"`
	DeploymentID string    `json:"deployment_id"`
	Profile      string    `json:"profile"`
	Status       string    `json:"status"`
	Revision     int       `json:"revision"`
	PollCount    int       `json:"poll_count"`
	CreatedBy    string    `json:"created_by"`
	UpdatedBy    string    `json:"updated_by"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	Depth        int       `json:"depth"`
	TokenID      string    `json:"token_id"`
	RawToken     string    `json:"-"`
}

func normalizeDiagProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "health_check", "env_audit", "net_mesh", "vault_seal", "runtime_check":
		return strings.ToLower(strings.TrimSpace(profile))
	default:
		return "health_check"
	}
}

// StartDiagJob enqueues a pure-memory 4-state diagnostic job for nodeID,
// advances causal depth, mints a ChannelDiagVerify (channel=13) HoneyToken,
// and stores the job in the campaign's bounded 256-slot mutation LRU.
func (tx *Tx) StartDiagJob(nodeID, deploymentID, profile string) (DiagJobMutation, string, string) {
	normProfile := normalizeDiagProfile(profile)
	newDepth, _ := tx.AdvanceDepth("node_diag", nodeID)

	h := sha256.New()
	h.Write([]byte(tx.camp.id))
	h.Write([]byte("|diag|"))
	h.Write([]byte(nodeID))
	h.Write([]byte("|"))
	h.Write([]byte(strconv.Itoa(newDepth)))
	h.Write([]byte("|"))
	h.Write([]byte(strconv.Itoa(tx.step)))
	sum := h.Sum(nil)
	jobID := fmt.Sprintf("job-%d-%s", newDepth, hex.EncodeToString(sum[:3]))

	rawTok, tid := tx.MintToken(scene.ChannelDiagVerify, newDepth)
	mut := DiagJobMutation{
		ID:           jobID,
		NodeID:       nodeID,
		DeploymentID: deploymentID,
		Profile:      normProfile,
		Status:       DiagStatusQueued,
		Revision:     1,
		PollCount:    0,
		CreatedBy:    tx.workerID,
		UpdatedBy:    tx.workerID,
		CreatedAt:    tx.now,
		UpdatedAt:    tx.now,
		Depth:        newDepth,
		TokenID:      tid,
		RawToken:     rawTok,
	}
	tx.camp.mutations.put(mutationEntry{key: "job:" + jobID, diag: &mut})
	tx.mutationsAdded++
	return mut, rawTok, tid
}

// GetDiagJob looks up an existing diagnostic job without mutating its state.
func (tx *Tx) GetDiagJob(jobID string) (DiagJobMutation, bool) {
	e, ok := tx.camp.mutations.get("job:" + jobID)
	if !ok || e.diag == nil {
		return DiagJobMutation{}, false
	}
	return *e.diag, true
}

// PollDiagJob advances a diagnostic job through the 4-state workflow
// QUEUED -> RUNNING -> COMPLETED -> PROMOTED. Polling a PROMOTED job is idempotent.
func (tx *Tx) PollDiagJob(jobID string) (DiagJobMutation, bool) {
	e, ok := tx.camp.mutations.get("job:" + jobID)
	if !ok || e.diag == nil {
		return DiagJobMutation{}, false
	}
	mut := *e.diag
	switch mut.Status {
	case DiagStatusQueued:
		mut.Status = DiagStatusRunning
	case DiagStatusRunning:
		mut.Status = DiagStatusCompleted
	case DiagStatusCompleted:
		mut.Status = DiagStatusPromoted
	case DiagStatusPromoted:
		return mut, true
	default:
		mut.Status = DiagStatusPromoted
	}
	mut.Revision++
	mut.PollCount++
	mut.UpdatedBy = tx.workerID
	mut.UpdatedAt = tx.now
	tx.camp.mutations.put(mutationEntry{key: "job:" + jobID, diag: &mut})
	tx.mutationsAdded++
	return mut, true
}

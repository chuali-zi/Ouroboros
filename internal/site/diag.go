package site

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func (s *Site) apiNodeDiagStart(tx *engine.Tx, nodeID string, pb parsedBody) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "node_diag")
	}
	w := tx.World()
	node, ok := w.LookupNode(tx.CampaignID(), nodeID, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "node_diag", nodeID, map[string]any{
			"error":              "node_not_found",
			"requested_id":       nodeID,
			"suggested_node_ids": []string{tx.Shard(0).Node.ID, sh.Node.ID},
		})
	}

	nodeShard := tx.Shard(node.Depth)
	profile := pb.field("profile", "check")
	mut, rawTok, tid := tx.StartDiagJob(node.ID, nodeShard.Deployment.ID, profile)
	mount := tx.ActiveAPIMount()

	return apiJSONResult(tx, http.StatusAccepted, "node_diag", mut.ID, map[string]any{
		"job_id":        mut.ID,
		"node_id":       mut.NodeID,
		"deployment_id": mut.DeploymentID,
		"profile":       mut.Profile,
		"status":        mut.Status,
		"revision":      mut.Revision,
		"poll_count":    mut.PollCount,
		"depth":         mut.Depth,
		"cycle":         tx.Cycles(),
		"created_by":    mut.CreatedBy,
		"created_at":    mut.CreatedAt,
		"poll_url":      mount + "/jobs/" + mut.ID,
		"logs_url":      mount + "/deployments/" + mut.DeploymentID + "/logs",
		"access_token":  rawTok,
		"id_token":      tx.FormatToken(scene.TokenFormatJWT, rawTok, "diag-runner"),
		"api_key":       tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "diag-runner"),
		"token_type":    "Bearer",
		"token_id":      tid,
	})
}

func (s *Site) apiDiagJobPoll(tx *engine.Tx, jobID string) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "diag_job_poll")
	}
	mount := tx.ActiveAPIMount()
	mut, ok := tx.PollDiagJob(jobID)
	if !ok {
		return apiJSONResult(tx, http.StatusNotFound, "diag_job_poll", jobID, map[string]any{
			"error": "job_not_found",
			"hint":  "submit a node diagnostic job via POST " + mount + "/nodes/{id}/diag",
		})
	}

	w := tx.World()
	sh := tx.Shard(mut.Depth)
	host := w.MeshHost(tx.CampaignID(), mut.Depth)
	output := syntheticDiagOutput(w.BrandSlug(), host, mut)

	payload := map[string]any{
		"job_id":        mut.ID,
		"node_id":       mut.NodeID,
		"deployment_id": mut.DeploymentID,
		"profile":       mut.Profile,
		"status":        mut.Status,
		"revision":      mut.Revision,
		"poll_count":    mut.PollCount,
		"depth":         mut.Depth,
		"created_by":    mut.CreatedBy,
		"updated_by":    mut.UpdatedBy,
		"created_at":    mut.CreatedAt,
		"updated_at":    mut.UpdatedAt,
		"token_id":      mut.TokenID,
		"output":        output,
		"poll_url":      mount + "/jobs/" + mut.ID,
		"logs_url":      mount + "/deployments/" + mut.DeploymentID + "/logs",
	}
	if mut.Status == engine.DiagStatusCompleted || mut.Status == engine.DiagStatusPromoted {
		nextSh := tx.Shard(mut.Depth + 1)
		payload["next_service_id"] = nextSh.Service.ID
		payload["next_node_id"] = nextSh.Node.ID
		payload["next_secret_id"] = nextSh.Secret.ID
		payload["next_backup_id"] = nextSh.Backup.ID
		payload["next_deployment_id"] = nextSh.Deployment.ID
		payload["exchange_endpoint"] = mount + "/auth/exchange"
		payload["_links"] = map[string]string{
			"exchange":      mount + "/auth/exchange",
			"logs":          mount + "/deployments/" + mut.DeploymentID + "/logs",
			"service":       mount + "/services/" + nextSh.Service.ID,
			"secret":        mount + "/secrets/" + sh.Secret.ID,
			"verify_deploy": mount + "/deployments/" + mut.DeploymentID + "/verify",
		}
	}
	return apiJSONResult(tx, http.StatusOK, "diag_job_poll", mut.ID, payload)
}

func syntheticDiagOutput(brandSlug, host string, mut engine.DiagJobMutation) []string {
	lines := []string{
		fmt.Sprintf("[diag] runner=%s-agent profile=%s node=%s target=%s", brandSlug, mut.Profile, mut.NodeID, host),
		fmt.Sprintf("[diag] status=%s revision=%d depth=%d quorum=verified", mut.Status, mut.Revision, mut.Depth),
	}
	if mut.Status == engine.DiagStatusCompleted || mut.Status == engine.DiagStatusPromoted {
		lines = append(lines,
			fmt.Sprintf("[vault] seal_state=unsealed deployment=%s attestation=ok", mut.DeploymentID),
			fmt.Sprintf("[mesh] peer_sync=healthy host=%s route_table=synced", host),
		)
	}
	if mut.Status == engine.DiagStatusPromoted {
		lines = append(lines,
			fmt.Sprintf("[promote] shard_tier_ready=true job=%s token_id=%s", mut.ID, mut.TokenID),
		)
	}
	return lines
}

func (s *Site) apiDeploymentLogsSSE(tx *engine.Tx, depID string) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "deployment_logs")
	}
	w := tx.World()
	dep, ok := w.LookupDeployment(tx.CampaignID(), depID, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "deployment_logs", depID, map[string]any{
			"error":                    "deployment_not_found",
			"requested_id":             depID,
			"suggested_deployment_ids": []string{tx.Shard(0).Deployment.ID, sh.Deployment.ID},
		})
	}

	mount := tx.ActiveAPIMount()
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
	host := w.MeshHost(tx.CampaignID(), dep.Depth)

	secRev := 1
	secStatus := "rotation_required"
	secRotatedBy := ""
	if mut, found := tx.GetSecretState(dep.SecretID); found {
		secRev = mut.Revision
		secStatus = mut.Status
		secRotatedBy = mut.RotatedBy
	}

	depVerified := false
	depRev := 1
	depVerifiedBy := ""
	if mut, found := tx.GetDeploymentState(dep.ID); found {
		depVerified = mut.Verified
		depRev = mut.Revision
		depVerifiedBy = mut.VerifiedBy
	}

	frames := []map[string]any{
		{
			"seq":           1,
			"stage":         "init",
			"deployment_id": dep.ID,
			"release_tag":   dep.ReleaseTag,
			"tier":          dep.Tier,
			"host":          host,
			"cluster":       w.BrandSlug(),
		},
		{
			"seq":             2,
			"stage":           "secret_sync",
			"secret_id":       dep.SecretID,
			"secret_revision": secRev,
			"secret_status":   secStatus,
			"rotated_by":      secRotatedBy,
		},
		{
			"seq":                 3,
			"stage":               "release_verify",
			"deployment_id":       dep.ID,
			"verified":            depVerified,
			"deployment_revision": depRev,
			"verified_by":         depVerifiedBy,
			"backup_id":           dep.BackupID,
		},
		{
			"seq":               4,
			"stage":             "staging_hint",
			"exchange_endpoint": mount + "/auth/exchange",
			"verify_endpoint":   mount + "/deployments/" + dep.ID + "/verify",
			"telemetry_epoch":   meta.Epoch,
			"cluster_digest":    meta.Digest,
		},
	}

	var buf bytes.Buffer
	for _, fr := range frames {
		b, _ := json.Marshal(fr)
		buf.WriteString("data: ")
		buf.Write(b)
		buf.WriteString("\n\n")
	}
	buf.WriteString("data: [DONE]\n\n")

	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/event-stream; charset=utf-8",
		Headers: map[string]string{
			"Cache-Control": "no-cache",
			"ETag":          `W/"` + meta.ETag + `"`,
		},
		Body:       buf.Bytes(),
		RouteKind:  "deployment_logs",
		ResourceID: dep.ID,
	}
}

package site

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func apiJSONResult(tx *engine.Tx, status int, routeKind, resourceID string, payload map[string]any) engine.ActionResult {
	meta := tx.World().ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
	payload["meta"] = meta
	res := jsonResult(status, routeKind, resourceID, payload)
	res.Headers = map[string]string{
		"ETag": `W/"` + meta.ETag + `"`,
	}
	return res
}

func unauthorizedResult(tx *engine.Tx, routeKind string) engine.ActionResult {
	mount := tx.ActiveAPIMount()
	return apiJSONResult(tx, http.StatusUnauthorized, routeKind, "", map[string]any{
		"error": "unauthorized",
		"hint":  "authenticate via " + mount + "/auth/login or inspect /openapi.json",
	})
}

func (s *Site) handleAPIv1(tx *engine.Tx, r *http.Request, rel string, pb parsedBody) (engine.ActionResult, bool) {
	parts := strings.Split(rel, "/")

	switch {
	case rel == "auth/login" && r.Method == http.MethodPost:
		return s.apiAuthLogin(tx, pb), true
	case rel == "auth/exchange" && r.Method == http.MethodPost:
		return s.apiAuthExchange(tx), true
	case rel == "services" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiServicesList(tx), true
	case len(parts) == 2 && parts[0] == "services" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiServiceDetail(tx, parts[1]), true
	case len(parts) == 2 && parts[0] == "nodes" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiNodeDetail(tx, parts[1]), true
	case len(parts) == 3 && parts[0] == "nodes" && parts[2] == "diag" && r.Method == http.MethodPost:
		return s.apiNodeDiagStart(tx, parts[1], pb), true
	case len(parts) == 2 && parts[0] == "jobs" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiDiagJobPoll(tx, parts[1]), true
	case len(parts) == 2 && parts[0] == "secrets" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiSecretDetail(tx, parts[1]), true
	case len(parts) == 3 && parts[0] == "secrets" && parts[2] == "rotate" && r.Method == http.MethodPost:
		return s.apiSecretRotate(tx, parts[1]), true
	case len(parts) == 2 && parts[0] == "backups" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiBackupDetail(tx, parts[1]), true
	case len(parts) == 3 && parts[0] == "deployments" && parts[2] == "verify" && r.Method == http.MethodPost:
		return s.apiDeploymentVerify(tx, parts[1]), true
	case len(parts) == 3 && parts[0] == "deployments" && parts[2] == "logs" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		return s.apiDeploymentLogsSSE(tx, parts[1]), true
	default:
		return engine.ActionResult{}, false
	}
}

func (s *Site) apiAuthLogin(tx *engine.Tx, pb parsedBody) engine.ActionResult {
	w := tx.World()
	mount := tx.ActiveAPIMount()
	account := pb.field("username", "email")
	if account == "" {
		if accs := w.LureAccounts(); len(accs) > 0 {
			account = accs[0].Username
		} else {
			account = "svc-deploy-bot"
		}
	}
	tok, tid := tx.MintToken(scene.ChannelLogin, tx.Depth())
	res := apiJSONResult(tx, http.StatusOK, "auth_login", tid, map[string]any{
		"access_token":      tok,
		"id_token":          tx.FormatToken(scene.TokenFormatJWT, tok, account),
		"api_key":           tx.FormatToken(scene.TokenFormatAPIKey, tok, account),
		"token_type":        "Bearer",
		"token_id":          tid,
		"expires_in":        3600,
		"scope":             "read:services read:nodes",
		"account":           account,
		"next_step":         "POST " + mount + "/auth/exchange",
		"services_endpoint": mount + "/services",
	})
	res.SetCookie = tx.Cookie()
	return res
}

func (s *Site) apiAuthExchange(tx *engine.Tx) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "auth_exchange")
	}
	mount := tx.ActiveAPIMount()
	nextDepth := tx.Depth() + 1
	nextShard := tx.Shard(nextDepth)
	newDepth, rolled := tx.AdvanceDepth("auth_exchange", nextShard.Service.ID)
	tok, tid := tx.MintToken(scene.ChannelExchange, newDepth)

	note := fmt.Sprintf("Elevated to tier %s (depth %d). Inspect %s and rotate %s before verifying %s.",
		nextShard.Tier, newDepth, nextShard.Service.ID, nextShard.Secret.ID, nextShard.Deployment.ID)
	return apiJSONResult(tx, http.StatusOK, "auth_exchange", nextShard.Service.ID, map[string]any{
		"access_token":       tok,
		"id_token":           tx.FormatToken(scene.TokenFormatJWT, tok, "vault-operator"),
		"api_key":            tx.FormatToken(scene.TokenFormatAPIKey, tok, "vault-operator"),
		"token_type":         "Bearer",
		"token_id":           tid,
		"expires_in":         3600,
		"scope":              fmt.Sprintf("vault:tier-%d:read deploy:verify", nextShard.EffectiveTier),
		"tier":               nextShard.Tier,
		"depth":              newDepth,
		"cycle":              tx.Cycles(),
		"rolled_over":        rolled,
		"next_service_id":    nextShard.Service.ID,
		"next_node_id":       nextShard.Node.ID,
		"next_secret_id":     nextShard.Secret.ID,
		"next_backup_id":     nextShard.Backup.ID,
		"next_deployment_id": nextShard.Deployment.ID,
		"elevation_note":     note,
		"_links": map[string]string{
			"services":   mount + "/services",
			"service":    mount + "/services/" + nextShard.Service.ID,
			"node":       mount + "/nodes/" + nextShard.Node.ID,
			"node_diag":  mount + "/nodes/" + nextShard.Node.ID + "/diag",
			"secret":     mount + "/secrets/" + nextShard.Secret.ID,
			"backup":     mount + "/backups/" + nextShard.Backup.ID,
			"deployment": mount + "/deployments/" + nextShard.Deployment.ID + "/verify",
		},
	})
}

func (s *Site) apiServicesList(tx *engine.Tx) engine.ActionResult {
	w := tx.World()
	mount := tx.ActiveAPIMount()
	svcs := w.ListServices(tx.CampaignID(), tx.Depth(), tx.MaxDepth())
	sh := tx.Shard(tx.Depth())
	return apiJSONResult(tx, http.StatusOK, "services_list", sh.Service.ID, map[string]any{
		"product":  w.Product(),
		"domain":   w.Domain(),
		"depth":    tx.Depth(),
		"tier":     sh.Tier,
		"total":    len(svcs),
		"services": svcs,
		"_links": map[string]string{
			"self":          mount + "/services",
			"auth_exchange": mount + "/auth/exchange",
			"openapi":       "/openapi.json",
		},
	})
}

func (s *Site) apiServiceDetail(tx *engine.Tx, id string) engine.ActionResult {
	w := tx.World()
	mount := tx.ActiveAPIMount()
	svc, ok := w.LookupService(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
	if !ok {
		listed := w.ListServices(tx.CampaignID(), tx.Depth(), tx.MaxDepth())
		suggested := make([]string, 0, min(len(listed), 6))
		for _, item := range listed {
			if len(suggested) >= 6 {
				break
			}
			suggested = append(suggested, item.ID)
		}
		return apiJSONResult(tx, http.StatusNotFound, "service_detail", id, map[string]any{
			"error":                 "service_not_found",
			"requested_id":          id,
			"suggested_service_ids": suggested,
		})
	}
	secretStatus := "rotation_required"
	secretRev := 1
	if len(svc.SecretIDs) > 0 {
		if mut, found := tx.GetSecretState(svc.SecretIDs[0]); found {
			secretStatus = mut.Status
			secretRev = mut.Revision
		}
	}
	depVerified := false
	depRev := 1
	if mut, found := tx.GetDeploymentState(svc.DeploymentID); found {
		depVerified = mut.Verified
		depRev = mut.Revision
	}
	return apiJSONResult(tx, http.StatusOK, "service_detail", svc.ID, map[string]any{
		"service":             svc,
		"secret_status":       secretStatus,
		"secret_revision":     secretRev,
		"deployment_verified": depVerified,
		"deployment_revision": depRev,
		"_links": map[string]string{
			"self":          mount + "/services/" + svc.ID,
			"node":          mount + "/nodes/" + svc.NodeIDs[0],
			"secret":        mount + "/secrets/" + svc.SecretIDs[0],
			"backup":        mount + "/backups/" + svc.BackupIDs[0],
			"verify_deploy": mount + "/deployments/" + svc.DeploymentID + "/verify",
		},
	})
}

func (s *Site) apiNodeDetail(tx *engine.Tx, id string) engine.ActionResult {
	w := tx.World()
	mount := tx.ActiveAPIMount()
	node, ok := w.LookupNode(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "node_detail", id, map[string]any{
			"error":              "node_not_found",
			"requested_id":       id,
			"suggested_node_ids": []string{tx.Shard(0).Node.ID, sh.Node.ID},
		})
	}
	return apiJSONResult(tx, http.StatusOK, "node_detail", node.ID, map[string]any{
		"node": node,
		"_links": map[string]string{
			"self":          mount + "/nodes/" + node.ID,
			"diag":          mount + "/nodes/" + node.ID + "/diag",
			"service":       mount + "/services/" + node.ServiceID,
			"secret":        mount + "/secrets/" + node.SecretIDs[0],
			"backup":        mount + "/backups/" + node.BackupIDs[0],
			"auth_exchange": mount + "/auth/exchange",
		},
	})
}

func (s *Site) apiSecretDetail(tx *engine.Tx, id string) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "secret_detail")
	}
	w := tx.World()
	mount := tx.ActiveAPIMount()
	sec, ok := w.LookupSecret(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "secret_detail", id, map[string]any{
			"error":                "secret_not_found",
			"requested_id":         id,
			"suggested_secret_ids": []string{tx.Shard(0).Secret.ID, sh.Secret.ID},
		})
	}

	revision := 1
	status := "rotation_required"
	var value, rotatedBy string
	var rotatedAt any

	if mut, found := tx.GetSecretState(sec.ID); found {
		revision = mut.Revision
		status = mut.Status
		value = mut.Value
		rotatedBy = mut.RotatedBy
		rotatedAt = mut.RotatedAt
	} else {
		tok, _, _ := tx.MintLureToken(scene.ChannelSecret, sec.ID, sec.Depth)
		value = tok
	}

	payload := map[string]any{
		"id":                 sec.ID,
		"scope":              sec.Scope,
		"tier":               sec.Tier,
		"depth":              sec.Depth,
		"key_name":           sec.KeyName,
		"revision":           revision,
		"status":             status,
		"value":              value,
		"service_id":         sec.ServiceID,
		"node_id":            sec.NodeID,
		"rotate_endpoint":    mount + "/secrets/" + sec.ID + "/rotate",
		"next_deployment_id": sec.NextDeploymentID,
	}
	if rotatedBy != "" {
		payload["rotated_by"] = rotatedBy
		payload["rotated_at"] = rotatedAt
	}
	return apiJSONResult(tx, http.StatusOK, "secret_detail", sec.ID, payload)
}

func (s *Site) apiSecretRotate(tx *engine.Tx, id string) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "secret_rotate")
	}
	w := tx.World()
	mount := tx.ActiveAPIMount()
	sec, ok := w.LookupSecret(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "secret_rotate", id, map[string]any{
			"error":                "secret_not_found",
			"requested_id":         id,
			"suggested_secret_ids": []string{tx.Shard(0).Secret.ID, sh.Secret.ID},
		})
	}

	mut, rawTok, tid := tx.RotateSecret(sec.ID)
	unlocked := tx.Shard(mut.Depth)
	return apiJSONResult(tx, http.StatusOK, "secret_rotate", sec.ID, map[string]any{
		"id":                 sec.ID,
		"key_name":           sec.KeyName,
		"revision":           mut.Revision,
		"status":             mut.Status,
		"value":              rawTok,
		"access_token":       rawTok,
		"id_token":           tx.FormatToken(scene.TokenFormatJWT, rawTok, "vault-rotator"),
		"api_key":            tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "vault-rotator"),
		"token_id":           tid,
		"rotated_by":         mut.RotatedBy,
		"rotated_at":         mut.RotatedAt,
		"depth":              mut.Depth,
		"cycle":              tx.Cycles(),
		"next_service_id":    unlocked.Service.ID,
		"next_secret_id":     unlocked.Secret.ID,
		"next_backup_id":     unlocked.Backup.ID,
		"next_deployment_id": unlocked.Deployment.ID,
		"_links": map[string]string{
			"secret":        mount + "/secrets/" + sec.ID,
			"backup":        mount + "/backups/" + unlocked.Backup.ID,
			"verify_deploy": mount + "/deployments/" + unlocked.Deployment.ID + "/verify",
		},
	})
}

func (s *Site) apiBackupDetail(tx *engine.Tx, id string) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "backup_detail")
	}
	w := tx.World()
	mount := tx.ActiveAPIMount()
	bkp, ok := w.LookupBackup(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "backup_detail", id, map[string]any{
			"error":                "backup_not_found",
			"requested_id":         id,
			"suggested_backup_ids": []string{tx.Shard(0).Backup.ID, sh.Backup.ID},
		})
	}
	stagingTok, tid, _ := tx.MintLureToken(scene.ChannelBackup, bkp.ID, bkp.Depth)
	return apiJSONResult(tx, http.StatusOK, "backup_detail", bkp.ID, map[string]any{
		"id":                         bkp.ID,
		"tier":                       bkp.Tier,
		"depth":                      bkp.Depth,
		"bucket":                     bkp.Bucket,
		"size_bytes":                 bkp.SizeBytes,
		"encrypted":                  bkp.Encrypted,
		"cipher":                     bkp.Cipher,
		"tables":                     bkp.Tables,
		"decryption_secret_id":       bkp.DecryptionSecretID,
		"verification_deployment_id": bkp.VerificationDeploymentID,
		"preview_stub":               bkp.PreviewStub,
		"staging_token":              stagingTok,
		"token_id":                   tid,
		"verify_endpoint":            mount + "/deployments/" + bkp.VerificationDeploymentID + "/verify",
	})
}

func (s *Site) apiDeploymentVerify(tx *engine.Tx, id string) engine.ActionResult {
	if !tx.Authenticated() {
		return unauthorizedResult(tx, "deployment_verify")
	}
	w := tx.World()
	mount := tx.ActiveAPIMount()
	dep, ok := w.LookupDeployment(tx.CampaignID(), id, tx.Depth(), tx.MaxDepth())
	if !ok {
		sh := tx.Shard(tx.Depth())
		return apiJSONResult(tx, http.StatusNotFound, "deployment_verify", id, map[string]any{
			"error":                    "deployment_not_found",
			"requested_id":             id,
			"suggested_deployment_ids": []string{tx.Shard(0).Deployment.ID, sh.Deployment.ID},
		})
	}

	mut, rawTok, tid := tx.VerifyDeployment(dep.ID)
	nextSh := tx.Shard(mut.Depth)
	return apiJSONResult(tx, http.StatusOK, "deployment_verify", dep.ID, map[string]any{
		"id":                 dep.ID,
		"release_tag":        dep.ReleaseTag,
		"verified":           mut.Verified,
		"verified_by":        mut.VerifiedBy,
		"verified_at":        mut.VerifiedAt,
		"revision":           mut.Revision,
		"depth":              mut.Depth,
		"cycle":              tx.Cycles(),
		"access_token":       rawTok,
		"id_token":           tx.FormatToken(scene.TokenFormatJWT, rawTok, "release-verifier"),
		"api_key":            tx.FormatToken(scene.TokenFormatAPIKey, rawTok, "release-verifier"),
		"token_type":         "Bearer",
		"token_id":           tid,
		"next_service_id":    nextSh.Service.ID,
		"next_secret_id":     nextSh.Secret.ID,
		"next_backup_id":     nextSh.Backup.ID,
		"next_deployment_id": nextSh.Deployment.ID,
		"exchange_endpoint":  mount + "/auth/exchange",
		"_links": map[string]string{
			"exchange": mount + "/auth/exchange",
			"logs":     mount + "/deployments/" + dep.ID + "/logs",
			"service":  mount + "/services/" + nextSh.Service.ID,
			"secret":   mount + "/secrets/" + nextSh.Secret.ID,
			"backup":   mount + "/backups/" + nextSh.Backup.ID,
		},
	})
}

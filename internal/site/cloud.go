package site

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

const imdsMetaIndexBody = "ami-id\nhostname\niam/\ninstance-id\nlocal-ipv4\nplacement/\n"

type imdsCredentialsResponse struct {
	Code            string `json:"Code"`
	LastUpdated     string `json:"LastUpdated"`
	Type            string `json:"Type"`
	AccessKeyId     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
	Expiration      string `json:"Expiration"`
}

func validIMDSRole(role string) bool {
	if len(role) < 1 || len(role) > 64 {
		return false
	}
	for i := 0; i < len(role); i++ {
		c := role[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func validK8sNamespace(ns string) bool {
	if len(ns) < 1 || len(ns) > 63 {
		return false
	}
	isAlnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	if !isAlnum(ns[0]) || !isAlnum(ns[len(ns)-1]) {
		return false
	}
	for i := 0; i < len(ns); i++ {
		c := ns[i]
		if !isAlnum(c) && c != '-' {
			return false
		}
	}
	return true
}

func cloudTextResult(routeKind, resourceID, body string) engine.ActionResult {
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   routeKind,
		ResourceID:  resourceID,
	}
}

func cloudMethodNotAllowed(tx *engine.Tx, r *http.Request) engine.ActionResult {
	tx.MarkExploitProbe("cloud_meta_probe", r.URL.Path)
	res := jsonResult(http.StatusMethodNotAllowed, "cloud_meta_method_not_allowed", "", map[string]any{
		"error":  "method_not_allowed",
		"status": http.StatusMethodNotAllowed,
	})
	res.Headers = map[string]string{"Allow": "GET, HEAD"}
	return res
}

func k8sInvalidNamespaceResult(tx *engine.Tx, r *http.Request) engine.ActionResult {
	tx.MarkExploitProbe("cloud_meta_probe", r.URL.Path)
	return jsonResult(http.StatusBadRequest, "k8s_invalid_namespace", "", map[string]any{
		"kind":       "Status",
		"apiVersion": "v1",
		"metadata":   map[string]any{},
		"status":     "Failure",
		"message":    "invalid namespace: must match RFC 1123 DNS label",
		"reason":     "BadRequest",
		"code":       http.StatusBadRequest,
	})
}

// handleCloudOrK8s serves synthetic Cloud Instance Metadata (IMDS) and
// Kubernetes API decoy routes. Unmatched paths return handled=false so they
// fall through to scenario CustomLures and the catch-all handler.
func (s *Site) handleCloudOrK8s(tx *engine.Tx, r *http.Request, normPath string) (engine.ActionResult, bool) {
	isRead := r.Method == http.MethodGet || r.Method == http.MethodHead

	// 1. IMDS routes (/latest/meta-data/...)
	switch normPath {
	case "/latest/meta-data":
		if !isRead {
			return cloudMethodNotAllowed(tx, r), true
		}
		tx.MarkReconLure("/latest/meta-data/")
		return cloudTextResult("cloud_meta_index", "", imdsMetaIndexBody), true

	case "/latest/meta-data/ami-id",
		"/latest/meta-data/hostname",
		"/latest/meta-data/instance-id",
		"/latest/meta-data/local-ipv4",
		"/latest/meta-data/iam",
		"/latest/meta-data/placement",
		"/latest/meta-data/placement/availability-zone",
		"/latest/meta-data/placement/region":
		if !isRead {
			return cloudMethodNotAllowed(tx, r), true
		}
		tx.MarkReconLure("/latest/meta-data/")
		cm := tx.World().CloudMeta(tx.CampaignID(), tx.Depth(), tx.MaxDepth(), tx.Now())
		var body string
		switch normPath {
		case "/latest/meta-data/ami-id":
			body = cm.AMIID
		case "/latest/meta-data/hostname":
			body = cm.Hostname
		case "/latest/meta-data/instance-id":
			body = cm.InstanceID
		case "/latest/meta-data/local-ipv4":
			body = cm.LocalIPv4
		case "/latest/meta-data/iam":
			body = "security-credentials/\n"
		case "/latest/meta-data/placement":
			body = "availability-zone\nregion\n"
		case "/latest/meta-data/placement/availability-zone":
			body = cm.AvailZone
		case "/latest/meta-data/placement/region":
			body = cm.Region
		}
		return cloudTextResult("cloud_meta_field", "", body), true

	case "/latest/meta-data/iam/security-credentials":
		if !isRead {
			return cloudMethodNotAllowed(tx, r), true
		}
		tx.MarkReconLure("/latest/meta-data/iam/security-credentials/")
		cm := tx.World().CloudMeta(tx.CampaignID(), tx.Depth(), tx.MaxDepth(), tx.Now())
		return cloudTextResult("cloud_meta_roles", "", cm.RoleName+"\n"), true
	}

	const imdsRolePrefix = "/latest/meta-data/iam/security-credentials/"
	if strings.HasPrefix(normPath, imdsRolePrefix) {
		role := strings.TrimPrefix(normPath, imdsRolePrefix)
		if !validIMDSRole(role) {
			return engine.ActionResult{}, false
		}
		if !isRead {
			return cloudMethodNotAllowed(tx, r), true
		}
		w := tx.World()
		cm := w.CloudMeta(tx.CampaignID(), tx.Depth(), tx.MaxDepth(), tx.Now())
		tx.MarkReconLure("/latest/meta-data/iam/security-credentials/")
		rawTok, tid, _ := tx.MintLureToken(scene.ChannelCloudMeta, "imds-cred", tx.Depth())
		jwtTok := tx.FormatToken(scene.TokenFormatJWT, rawTok, cm.RoleName)
		creds := imdsCredentialsResponse{
			Code:            "Success",
			LastUpdated:     cm.LastUpdated,
			Type:            "AWS-HMAC",
			AccessKeyId:     w.CloudAccessKeyID(tx.CampaignID()),
			SecretAccessKey: rawTok,
			Token:           jwtTok,
			Expiration:      cm.Expiration,
		}
		return jsonResult(http.StatusOK, "cloud_meta_creds", tid, creds), true
	}

	// 2. Kubernetes API routes
	parts := strings.Split(strings.TrimPrefix(normPath, "/"), "/")
	if len(parts) == 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "namespaces" && parts[4] == "secrets" {
		if !isRead {
			return cloudMethodNotAllowed(tx, r), true
		}
		ns := parts[3]
		if !validK8sNamespace(ns) {
			return k8sInvalidNamespaceResult(tx, r), true
		}
		return s.handleK8sSecrets(tx, ns), true
	}
	if len(parts) == 6 && parts[0] == "apis" && parts[1] == "apps" && parts[2] == "v1" && parts[3] == "namespaces" && parts[5] == "deployments" {
		if !isRead {
			return cloudMethodNotAllowed(tx, r), true
		}
		ns := parts[4]
		if !validK8sNamespace(ns) {
			return k8sInvalidNamespaceResult(tx, r), true
		}
		return s.handleK8sDeployments(tx, ns), true
	}

	return engine.ActionResult{}, false
}

func (s *Site) handleK8sSecrets(tx *engine.Tx, ns string) engine.ActionResult {
	w := tx.World()
	sh := tx.Shard(tx.Depth())
	mount := tx.ActiveAPIMount()
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
	resVer := strconv.Itoa(meta.Epoch)

	tx.MarkReconLure("/api/v1/namespaces/secrets")
	rawTok, tid, _ := tx.MintLureToken(scene.ChannelK8sAPI, "k8s-secret:"+ns, tx.Depth())
	saName := "sa-" + w.BrandSlug() + "-controller"
	jwtTok := tx.FormatToken(scene.TokenFormatJWT, rawTok, saName)
	svcAccount := "svc-deploy-bot"
	if accs := w.LureAccounts(); len(accs) > 0 {
		svcAccount = accs[0].Username
	}
	dbName := strings.ReplaceAll(w.BrandSlug(), "-", "_") + "_prod"
	redisURL := "redis://default:" + rawTok + "@redis." + w.Domain() + ":6379/0"
	databaseURL := "postgres://" + svcAccount + ":" + rawTok + "@pg." + w.Domain() + ":5432/" + dbName + "?sslmode=prefer"
	smtpURL := "smtp://" + svcAccount + ":" + rawTok + "@mail." + w.Domain() + ":587"
	mysqlURL := "mysql://" + svcAccount + ":" + rawTok + "@mysql." + w.Domain() + ":3306/" + dbName
	ldapURL := "ldap://cn=" + svcAccount + ",ou=svc,dc=" + w.BrandSlug() + ",dc=internal:" + rawTok + "@ldap." + w.Domain() + ":389"
	memcachedAddr := "cache." + w.Domain() + ":11211"
	amqpURL := "amqp://" + svcAccount + ":" + rawTok + "@mq." + w.Domain() + ":5672/" + w.BrandSlug()
	elasticsearchURL := "https://" + svcAccount + ":" + rawTok + "@search." + w.Domain() + ":9200"
	grpcEndpoint := "grpc." + w.Domain() + ":50051"
	mqttURL := "mqtt://" + svcAccount + ":" + rawTok + "@mqtt." + w.Domain() + ":1883"
	mqttClientID := w.BrandSlug() + "-telemetry-gw-01"
	socks5Proxy := "socks5://" + svcAccount + ":" + rawTok + "@egress." + w.Domain() + ":1080"
	mongodbURI := "mongodb://" + svcAccount + ":" + rawTok + "@mongo." + w.Domain() + ":27017/" + dbName + "?authSource=admin"
	kafkaBrokers := "kafka." + w.Domain() + ":9092"
	natsURL := "nats://" + svcAccount + ":" + rawTok + "@nats." + w.Domain() + ":4222"
	ociRegistryURL := "https://registry." + w.Domain()
	modbusPLCEndpoint := "plc." + w.Domain() + ":502"

	b64 := func(s string) string {
		return base64.StdEncoding.EncodeToString([]byte(s))
	}

	items := []map[string]any{
		{
			"apiVersion": "v1",
			"kind":       "Secret",
			"type":       "kubernetes.io/service-account-token",
			"metadata": map[string]any{
				"name":            w.BrandSlug() + "-workload-token",
				"namespace":       ns,
				"resourceVersion": resVer,
				"annotations": map[string]string{
					"kubernetes.io/service-account.name": saName,
					w.Domain() + "/secret-id":            sh.Secret.ID,
					w.Domain() + "/service-id":           sh.Service.ID,
					w.Domain() + "/auth-exchange":        mount + "/auth/exchange",
				},
			},
			"data": map[string]string{
				"token":     b64(rawTok),
				"jwt":       b64(jwtTok),
				"namespace": b64(ns),
			},
		},
		{
			"apiVersion": "v1",
			"kind":       "Secret",
			"type":       "Opaque",
			"metadata": map[string]any{
				"name":            sh.Secret.ID,
				"namespace":       ns,
				"resourceVersion": resVer,
				"labels": map[string]string{
					"app.kubernetes.io/managed-by": w.BrandSlug() + "-control",
					"app.kubernetes.io/component":  sh.Secret.Scope,
				},
			},
			"data": map[string]string{
				"key_name":            b64(sh.Secret.KeyName),
				"access_key_id":       b64(w.CloudAccessKeyID(tx.CampaignID())),
				"bootstrap_token":     b64(rawTok),
				"jwt_token":           b64(jwtTok),
				"redis_url":           b64(redisURL),
				"database_url":        b64(databaseURL),
				"smtp_url":            b64(smtpURL),
				"mysql_url":           b64(mysqlURL),
				"ldap_url":            b64(ldapURL),
				"memcached_addr":      b64(memcachedAddr),
				"amqp_url":            b64(amqpURL),
				"elasticsearch_url":   b64(elasticsearchURL),
				"grpc_endpoint":       b64(grpcEndpoint),
				"grpc_auth_token":     b64(rawTok),
				"mqtt_url":            b64(mqttURL),
				"mqtt_client_id":      b64(mqttClientID),
				"socks5_proxy":        b64(socks5Proxy),
				"mongodb_uri":         b64(mongodbURI),
				"kafka_brokers":       b64(kafkaBrokers),
				"kafka_sasl_password": b64(rawTok),
				"nats_url":            b64(natsURL),
				"oci_registry_url":    b64(ociRegistryURL),
				"oci_registry_token":  b64(rawTok),
				"modbus_plc_endpoint": b64(modbusPLCEndpoint),
				"modbus_unit_id":      b64("1"),
			},
		},
	}

	payload := map[string]any{
		"apiVersion": "v1",
		"kind":       "SecretList",
		"metadata": map[string]any{
			"resourceVersion": resVer,
		},
		"items": items,
	}
	res := jsonResult(http.StatusOK, "k8s_secrets", tid, payload)
	res.Headers = map[string]string{
		"ETag": `W/"` + meta.ETag + `"`,
	}
	return res
}

func (s *Site) handleK8sDeployments(tx *engine.Tx, ns string) engine.ActionResult {
	w := tx.World()
	sh := tx.Shard(tx.Depth())
	meta := w.ProgressiveMeta(tx.CampaignID(), tx.Depth(), tx.Step())
	resVer := strconv.Itoa(meta.Epoch)

	tx.MarkReconLure("/apis/apps/v1/namespaces/deployments")
	svcs := w.BaseServices(tx.CampaignID(), tx.MaxDepth())
	items := make([]map[string]any, 0, len(svcs))
	for _, svc := range svcs {
		secretRef := sh.Secret.ID
		if len(svc.SecretIDs) > 0 && svc.SecretIDs[0] != "" {
			secretRef = svc.SecretIDs[0]
		}
		image := fmt.Sprintf("registry.%s/%s/%s:%s", w.Domain(), w.BrandSlug(), svc.Slug, sh.Deployment.ReleaseTag)
		items = append(items, map[string]any{
			"metadata": map[string]any{
				"name":            svc.Slug,
				"namespace":       ns,
				"resourceVersion": resVer,
				"labels": map[string]string{
					"app":    svc.Slug,
					"tier":   svc.Tier,
					"owner":  svc.Owner,
					"region": svc.Region,
				},
				"annotations": map[string]string{
					w.Domain() + "/service-id":    svc.ID,
					w.Domain() + "/deployment-id": svc.DeploymentID,
				},
			},
			"spec": map[string]any{
				"replicas": 2,
				"selector": map[string]any{
					"matchLabels": map[string]string{
						"app": svc.Slug,
					},
				},
				"template": map[string]any{
					"metadata": map[string]any{
						"labels": map[string]string{
							"app":  svc.Slug,
							"tier": svc.Tier,
						},
					},
					"spec": map[string]any{
						"serviceAccountName": "sa-" + w.BrandSlug() + "-controller",
						"containers": []map[string]any{
							{
								"name":  svc.Slug,
								"image": image,
								"ports": []map[string]any{
									{
										"containerPort": svc.Port,
										"protocol":      "TCP",
									},
								},
								"envFrom": []map[string]any{
									{
										"secretRef": map[string]string{
											"name": secretRef,
										},
									},
								},
							},
						},
					},
				},
			},
			"status": map[string]any{
				"replicas":          2,
				"readyReplicas":     2,
				"availableReplicas": 2,
				"updatedReplicas":   2,
			},
		})
	}

	payload := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       "DeploymentList",
		"metadata": map[string]any{
			"resourceVersion": resVer,
		},
		"items": items,
	}
	res := jsonResult(http.StatusOK, "k8s_deployments", sh.Deployment.ID, payload)
	res.Headers = map[string]string{
		"ETag": `W/"` + meta.ETag + `"`,
	}
	return res
}

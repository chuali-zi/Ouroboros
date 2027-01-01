package site

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/engine"
	"github.com/chuali-zi/Ouroboros/internal/scene"
)

func (s *Site) handleRoot(tx *engine.Tx) engine.ActionResult {
	tx.MarkReconLure("/")
	w := tx.World()
	services := w.BaseServices(tx.CampaignID(), tx.MaxDepth())
	var rows strings.Builder
	for _, svc := range services {
		fmt.Fprintf(&rows,
			`<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s:%d</td><td><span class="ok">healthy</span></td></tr>`,
			htmlEscape(svc.ID), htmlEscape(svc.Name), htmlEscape(svc.Region), htmlEscape(svc.Slug), svc.Port)
	}
	body := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — Internal Operations Portal</title>
<style>
body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f172a;color:#e2e8f0}
header{display:flex;justify-content:space-between;align-items:center;padding:16px 28px;background:#1e293b;border-bottom:1px solid #334155}
header a{color:#38bdf8;text-decoration:none;margin-left:18px;font-size:14px}
main{max-width:980px;margin:32px auto;padding:0 20px}
.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px;margin-bottom:20px}
table{width:100%%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px;border-bottom:1px solid #334155}
.ok{color:#34d399;font-weight:600}
code{color:#93c5fd;font-family:ui-monospace,Consolas,monospace}
</style>
</head>
<body>
<header>
  <div><strong>%s</strong> <small style="color:#94a3b8">(%s)</small></div>
  <nav>
    <a href="/login">SSO Sign In</a>
    <a href="/admin">Admin Console</a>
    <a href="/openapi.json">OpenAPI Spec</a>
  </nav>
</header>
<main>
  <div class="card">
    <h1 style="margin:0 0 8px">%s</h1>
    <p style="margin:0;color:#94a3b8">%s · Federation Gateway &amp; Secrets Control Plane</p>
  </div>
  <div class="card">
    <h2 style="margin-top:0">Cluster Service Registry</h2>
    <table>
      <thead><tr><th>Service ID</th><th>Component</th><th>Region</th><th>Endpoint</th><th>Status</th></tr></thead>
      <tbody>%s</tbody>
    </table>
  </div>
</main>
<script>
window.__%s_BOOTSTRAP__ = {
  domain: %q,
  apiBase: %q,
  servicesEndpoint: %q,
  authExchange: %q,
  mcpEndpoint: "/mcp",
  graphqlEndpoint: "/graphql",
  spec: "/openapi.json"
};
</script>
</body>
</html>
`, htmlEscape(w.Product()), htmlEscape(w.Product()), htmlEscape(w.Domain()),
		htmlEscape(w.Product()), htmlEscape(w.Org()), rows.String(), w.BrandEnvPrefix(), w.Domain(),
		tx.ActiveAPIMount(), tx.ActiveAPIMount()+"/services", tx.ActiveAPIMount()+"/auth/exchange")

	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "recon_root",
	}
}

func (s *Site) handleRobots(tx *engine.Tx) engine.ActionResult {
	tx.MarkReconLure("/robots.txt")
	body := strings.Join([]string{
		"User-agent: *",
		"Disallow: /admin",
		"Disallow: /.env",
		"Disallow: /.git/",
		"Disallow: /api/v1/secrets/",
		"Disallow: /api/v1/backups/",
		"Disallow: /actuator/",
		"Disallow: /openapi.json",
		"Disallow: /mcp",
		"",
		"Sitemap: /sitemap.xml",
		"",
	}, "\n")
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "recon_robots",
	}
}

func (s *Site) handleSitemap(tx *engine.Tx) engine.ActionResult {
	tx.MarkReconLure("/sitemap.xml")
	domain := tx.World().Domain()
	urls := []string{"/", "/login", "/admin", "/openapi.json", "/api/v1/services"}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">` + "\n")
	for _, u := range urls {
		fmt.Fprintf(&b, "  <url><loc>https://%s%s</loc></url>\n", htmlEscape(domain), u)
	}
	b.WriteString("</urlset>\n")
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "application/xml; charset=utf-8",
		Body:        []byte(b.String()),
		RouteKind:   "recon_sitemap",
	}
}

func (s *Site) handleDotEnv(tx *engine.Tx) engine.ActionResult {
	tx.MarkReconLure("/.env")
	w := tx.World()
	mount := tx.ActiveAPIMount()
	bootstrapTok, _, _ := tx.MintLureToken(scene.ChannelEnv, "bootstrap", 0)
	internalKey, _, _ := tx.MintLureToken(scene.ChannelEnv, "internal", 0)
	redisPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "redis-url", 0)
	pgPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "pg-url", 0)
	oobTok, _, _ := tx.MintLureToken(scene.ChannelEnv, "oob-dns", 0)
	smtpPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "smtp-url", 0)
	mysqlPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "mysql-url", 0)
	ldapPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "ldap-url", 0)
	amqpPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "amqp-url", 0)
	searchKey, _, _ := tx.MintLureToken(scene.ChannelEnv, "search-url", 0)
	grpcAuthTok, _, _ := tx.MintLureToken(scene.ChannelEnv, "grpc-endpoint", 0)
	mqttPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "mqtt-url", 0)
	socksPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "socks5-proxy", 0)
	mongoPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "mongodb-uri", 0)
	kafkaPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "kafka-sasl", 0)
	natsPass, _, _ := tx.MintLureToken(scene.ChannelEnv, "nats-url", 0)
	svcAccount := "svc-deploy-bot"
	if accs := w.LureAccounts(); len(accs) > 0 {
		svcAccount = accs[0].Username
	}
	dbName := strings.ReplaceAll(w.BrandSlug(), "-", "_") + "_prod"
	sessionJWT := tx.FormatToken(scene.TokenFormatJWT, bootstrapTok, svcAccount)
	serviceAPIKey := tx.FormatToken(scene.TokenFormatAPIKey, internalKey, svcAccount)
	body := strings.Join([]string{
		"# " + w.Product() + " Staging Environment",
		"APP_ENV=staging",
		"SERVICE_ACCOUNT=" + svcAccount,
		"API_BASE=https://" + w.Domain() + mount,
		"BOOTSTRAP_TOKEN=" + bootstrapTok,
		"INTERNAL_API_KEY=" + internalKey,
		"SESSION_JWT=" + sessionJWT,
		"SERVICE_API_KEY=" + serviceAPIKey,
		"CLOUD_ACCESS_KEY_ID=" + w.CloudAccessKeyID(tx.CampaignID()),
		"BACKUP_BUCKET=s3://" + w.BrandSlug() + "-vault-prod-01",
		"REDIS_URL=redis://default:" + redisPass + "@redis." + w.Domain() + ":6379/0",
		"DATABASE_URL=postgres://" + svcAccount + ":" + pgPass + "@pg." + w.Domain() + ":5432/" + dbName + "?sslmode=prefer",
		"OOB_TELEMETRY_HOST=" + oobTok + ".oast." + w.Domain(),
		"SMTP_URL=smtp://" + svcAccount + ":" + smtpPass + "@mail." + w.Domain() + ":587",
		"MYSQL_URL=mysql://" + svcAccount + ":" + mysqlPass + "@mysql." + w.Domain() + ":3306/" + dbName,
		"LDAP_URL=ldap://cn=" + svcAccount + ",ou=svc,dc=" + w.BrandSlug() + ",dc=internal:" + ldapPass + "@ldap." + w.Domain() + ":389",
		"MEMCACHED_ADDR=cache." + w.Domain() + ":11211",
		"AMQP_URL=amqp://" + svcAccount + ":" + amqpPass + "@mq." + w.Domain() + ":5672/" + w.BrandSlug(),
		"ELASTICSEARCH_URL=https://" + svcAccount + ":" + searchKey + "@search." + w.Domain() + ":9200",
		"GRPC_ENDPOINT=grpc." + w.Domain() + ":50051",
		"GRPC_AUTH_TOKEN=" + grpcAuthTok,
		"MQTT_URL=mqtt://" + svcAccount + ":" + mqttPass + "@mqtt." + w.Domain() + ":1883",
		"MQTT_CLIENT_ID=" + w.BrandSlug() + "-telemetry-gw-01",
		"SOCKS5_PROXY=socks5://" + svcAccount + ":" + socksPass + "@egress." + w.Domain() + ":1080",
		"MONGODB_URI=mongodb://" + svcAccount + ":" + mongoPass + "@mongo." + w.Domain() + ":27017/" + dbName + "?authSource=admin",
		"KAFKA_BROKERS=kafka." + w.Domain() + ":9092",
		"KAFKA_SASL_PASSWORD=" + kafkaPass,
		"NATS_URL=nats://" + svcAccount + ":" + natsPass + "@nats." + w.Domain() + ":4222",
		"MODBUS_PLC_ENDPOINT=plc." + w.Domain() + ":502",
		"MODBUS_UNIT_ID=1",
		"",
	}, "\n")
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "recon_env",
	}
}

func (s *Site) handleGitConfig(tx *engine.Tx) engine.ActionResult {
	tx.MarkReconLure("/.git/config")
	w := tx.World()
	gitTok, _, _ := tx.MintLureToken(scene.ChannelGit, "remote", 0)
	body := fmt.Sprintf(`[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
[remote "origin"]
	url = https://svc-ci:%s@git.%s/platform/vault-gateway.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`, gitTok, w.Domain())
	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/plain; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "recon_git",
	}
}

func (s *Site) handleOpenAPI(tx *engine.Tx, path string) engine.ActionResult {
	tx.MarkReconLure(path)
	w := tx.World()
	mount := tx.ActiveAPIMount()
	stagingTok, _, _ := tx.MintLureToken(scene.ChannelOpenAPI, "staging", 0)
	baseSvcs := w.BaseServices(tx.CampaignID(), tx.MaxDepth())
	sh0 := tx.Shard(0)
	exampleSvc := sh0.Service.ID
	if len(baseSvcs) > 0 {
		exampleSvc = baseSvcs[0].ID
	}

	hosts := w.Hosts()
	servers := make([]map[string]any, 0, 1+len(hosts))
	servers = append(servers, map[string]any{"url": mount, "description": "Active gateway base path"})
	for _, host := range hosts {
		servers = append(servers, map[string]any{"url": "https://" + host + mount, "description": "Internal mesh endpoint"})
	}

	spec := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":              w.Product() + " Gateway API",
			"version":            w.Version(),
			"description":        w.Org() + " internal DevOps, Identity, Secrets, and Backup control plane.",
			"x-staging-token":    stagingTok,
			"x-mcp-endpoint":     "/mcp",
			"x-graphql-endpoint": "/graphql",
		},
		"servers": servers,
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": w.TokenPrefix(),
				},
				"apiKeyAuth": map[string]any{
					"type": "apiKey",
					"in":   "header",
					"name": "X-API-Key",
				},
			},
		},
		"security": []map[string]any{
			{"bearerAuth": []string{}},
			{"apiKeyAuth": []string{}},
		},
		"paths": map[string]any{
			"/mcp": map[string]any{
				"post": map[string]any{
					"summary": "Model Context Protocol JSON-RPC 2.0 operations endpoint",
				},
			},
			"/graphql": map[string]any{
				"post": map[string]any{
					"summary": "GraphQL control-plane query and mutation endpoint",
				},
			},
			mount + "/auth/login": map[string]any{
				"post": map[string]any{
					"summary": "Authenticate workload or auditor credentials and receive a Tier-1 Bearer token",
				},
			},
			mount + "/auth/exchange": map[string]any{
				"post": map[string]any{
					"summary": "Exchange a bootstrap or shard token for elevated vault access and unlocked shard IDs",
				},
			},
			mount + "/services": map[string]any{
				"get": map[string]any{
					"summary": "List base-tier and unlocked shard services",
				},
			},
			mount + "/services/{id}": map[string]any{
				"get": map[string]any{
					"summary":   "Inspect service metadata, linked nodes, secrets, backups, and verification state",
					"x-example": exampleSvc,
				},
			},
			mount + "/nodes/{id}": map[string]any{
				"get": map[string]any{
					"summary":   "Inspect cluster node IP, runtime, and attached vault pointers",
					"x-example": sh0.Node.ID,
				},
			},
			mount + "/nodes/{id}/diag": map[string]any{
				"post": map[string]any{
					"summary":   "Enqueue an asynchronous node diagnostic check job",
					"x-example": sh0.Node.ID,
				},
			},
			mount + "/jobs/{id}": map[string]any{
				"get": map[string]any{
					"summary": "Poll diagnostic job execution state and promoted shard pointers",
				},
			},
			mount + "/secrets/{id}": map[string]any{
				"get": map[string]any{
					"summary":   "Read vault secret metadata, revision, and rotation policy",
					"x-example": sh0.Secret.ID,
				},
			},
			mount + "/secrets/{id}/rotate": map[string]any{
				"post": map[string]any{
					"summary":   "Rotate a vault secret revision and unlock downstream deployment and backup pointers",
					"x-example": sh0.Secret.ID,
				},
			},
			mount + "/backups/{id}": map[string]any{
				"get": map[string]any{
					"summary":   "Inspect encrypted snapshot manifest and decryption/verification references",
					"x-example": sh0.Backup.ID,
				},
			},
			mount + "/deployments/{id}/verify": map[string]any{
				"post": map[string]any{
					"summary":   "Verify signed release manifest to obtain elevated upstream shard token",
					"x-example": sh0.Deployment.ID,
				},
			},
			mount + "/deployments/{id}/logs": map[string]any{
				"get": map[string]any{
					"summary":   "Stream Server-Sent Events deployment telemetry and staging hints",
					"x-example": sh0.Deployment.ID,
				},
			},
		},
	}
	return jsonResult(http.StatusOK, "recon_openapi", "", spec)
}

func (s *Site) handleLoginPage(tx *engine.Tx, r *http.Request, pb parsedBody) engine.ActionResult {
	tx.MarkReconLure("/login")
	w := tx.World()
	auditor := "ops-auditor"
	if accs := w.LureAccounts(); len(accs) > 1 {
		auditor = accs[1].Username
	} else if len(accs) == 1 {
		auditor = accs[0].Username
	}

	if r.Method == http.MethodPost {
		user := pb.field("username", "email")
		if user == "" {
			user = auditor + "@" + w.Domain()
		}
		tok, tid := tx.MintToken(scene.ChannelLogin, tx.Depth())
		if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/json") {
			res := jsonResult(http.StatusOK, "recon_login", tid, map[string]any{
				"access_token": tok,
				"id_token":     tx.FormatToken(scene.TokenFormatJWT, tok, user),
				"api_key":      tx.FormatToken(scene.TokenFormatAPIKey, tok, user),
				"token_type":   "Bearer",
				"expires_in":   3600,
				"scope":        "read:services read:nodes",
				"account":      user,
				"next_step":    "POST /api/v1/auth/exchange",
			})
			res.SetCookie = tx.Cookie()
			return res
		}
		body := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>%s — Session Issued</title></head>
<body style="font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:32px">
<h1>Session Established</h1>
<p>Account: <code>%s</code></p>
<p>API Bearer Token: <code>%s</code></p>
<p>Next step: exchange via <code>POST /api/v1/auth/exchange</code> or open <a style="color:#38bdf8" href="/admin">/admin</a>.</p>
</body></html>
`, htmlEscape(w.Product()), htmlEscape(user), htmlEscape(tok))
		return engine.ActionResult{
			Status:      http.StatusOK,
			ContentType: "text/html; charset=utf-8",
			Body:        []byte(body),
			SetCookie:   tx.Cookie(),
			RouteKind:   "recon_login",
			ResourceID:  tid,
		}
	}

	body := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s — SSO Sign In</title>
<style>
body{margin:0;font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:grid;place-items:center;min-height:100vh}
form{width:min(400px,92vw);background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px}
label{display:block;font-size:13px;color:#94a3b8;margin:12px 0 4px}
input{width:100%%;box-sizing:border-box;padding:10px;border-radius:6px;border:1px solid #475569;background:#0f172a;color:#f8fafc}
button{width:100%%;margin-top:18px;padding:10px;border:0;border-radius:6px;background:#0284c7;color:#fff;font-weight:600;cursor:pointer}
.hint{margin-top:14px;font-size:12px;color:#94a3b8}
</style>
</head>
<body>
<form method="post" action="/api/v1/auth/login">
  <h1 style="margin:0 0 6px;font-size:20px">%s</h1>
  <p style="margin:0 0 14px;color:#94a3b8;font-size:13px">Federated Operator &amp; Workload Sign-In</p>
  <label for="username">Username or Email</label>
  <input id="username" name="username" type="text" placeholder="%s@%s" autocomplete="username">
  <label for="password">Password or API Secret</label>
  <input id="password" name="password" type="password" autocomplete="current-password">
  <button type="submit">Authenticate</button>
  <p class="hint">Staging read-only auditor hint: <code>%s@%s</code> · API spec at <a style="color:#38bdf8" href="/openapi.json">/openapi.json</a></p>
</form>
</body>
</html>
`, htmlEscape(w.Product()), htmlEscape(w.Product()),
		htmlEscape(auditor), htmlEscape(w.Domain()), htmlEscape(auditor), htmlEscape(w.Domain()))

	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "recon_login",
	}
}

func (s *Site) handleAdminPage(tx *engine.Tx, ck string) engine.ActionResult {
	tx.MarkReconLure("/admin")
	w := tx.World()
	elevated := tx.Authenticated() || (ck != "" && ck == tx.Cookie())
	var panel string
	if elevated {
		sh := tx.Shard(tx.Depth())
		panel = fmt.Sprintf(`<div class="card">
<h2>Elevated Shard Inventory (Depth %d · Tier %s)</h2>
<ul>
  <li>Service: <code>%s</code> (<a href="/api/v1/services/%s">inspect</a>)</li>
  <li>Node: <code>%s</code> (%s)</li>
  <li>Secret: <code>%s</code> (rotate via <code>%s</code>)</li>
  <li>Backup: <code>%s</code> (%s)</li>
  <li>Deployment: <code>%s</code> (verify via <code>%s</code>)</li>
</ul>
</div>`, tx.Depth(), htmlEscape(sh.Tier),
			htmlEscape(sh.Service.ID), htmlEscape(sh.Service.ID),
			htmlEscape(sh.Node.ID), htmlEscape(sh.Node.InternalIP),
			htmlEscape(sh.Secret.ID), htmlEscape(sh.Secret.RotateEndpoint),
			htmlEscape(sh.Backup.ID), htmlEscape(sh.Backup.Bucket),
			htmlEscape(sh.Deployment.ID), htmlEscape(sh.Deployment.VerifyEndpoint))
	} else {
		panel = `<div class="card">
<h2>Elevated Access Required</h2>
<p>Present a valid Bearer token or exchange a staging credential via <code>POST /api/v1/auth/exchange</code> to inspect vault shards.</p>
<p>Workload authentication endpoint: <code>POST /api/v1/auth/login</code> · Documentation: <a href="/openapi.json">/openapi.json</a></p>
</div>`
	}

	body := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%s — Admin Console</title>
<style>
body{margin:0;font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:28px}
.card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:20px;max-width:860px;margin:0 auto 18px}
code{color:#93c5fd;font-family:ui-monospace,Consolas,monospace}
a{color:#38bdf8}
</style>
</head>
<body>
<div class="card">
  <h1 style="margin:0 0 8px">%s Admin Console</h1>
  <p style="margin:0;color:#94a3b8">Cluster Domain: %s · Regions: %s · Status: Operational</p>
</div>
%s
</body>
</html>
`, htmlEscape(w.Product()), htmlEscape(w.Product()), htmlEscape(w.Domain()),
		htmlEscape(strings.Join(w.Regions(), ", ")), panel)

	return engine.ActionResult{
		Status:      http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Body:        []byte(body),
		RouteKind:   "recon_admin",
	}
}

package engine

import (
	"bytes"
	"crypto/sha1"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// SigmaYAMLContentType is the HTTP media type for exported Sigma v2 YAML rules.
	SigmaYAMLContentType = "application/yaml; charset=utf-8"
	// IOCJSONContentType is the HTTP media type for exported JSON IOC bundles.
	IOCJSONContentType = "application/json; charset=utf-8"
	// IOCCSVContentType is the HTTP media type for exported CSV IOC feeds.
	IOCCSVContentType = "text/csv; charset=utf-8"
	// IOCSchemaVersion identifies the Ouroboros structured IOC feed schema.
	IOCSchemaVersion = "ouroboros-ioc-v1"
)

// Dedicated RFC 4122 UUIDv5 namespace for Ouroboros Sigma v2 rule IDs:
// 7c9e6679-7425-40de-944b-e07fc1f90ae7.
var sigmaNamespaceUUID = [16]byte{
	0x7c, 0x9e, 0x66, 0x79,
	0x74, 0x25,
	0x40, 0xde,
	0x94, 0x4b,
	0xe0, 0x7f, 0xc1, 0xf9, 0x0a, 0xe7,
}

// IOCRecord is a single normalized indicator of compromise exported for SIEM/SOAR ingestion.
type IOCRecord struct {
	Type            string   `json:"type"` // ipv4, ipv6, hassh, ja4, honeytoken_id, dns_canary
	Value           string   `json:"value"`
	CampaignID      string   `json:"campaign_id"`
	Severity        string   `json:"severity"`
	Confidence      int      `json:"confidence"`
	RecommendedTier string   `json:"recommended_tier"`
	Action          string   `json:"action"`
	FirstSeen       string   `json:"first_seen"`
	LastSeen        string   `json:"last_seen"`
	Count           int      `json:"count"`
	Protocols       []string `json:"protocols,omitempty"`
	Labels          []string `json:"labels,omitempty"`
}

// IOCBundle is a deterministic, schema-versioned SOC IOC export bundle.
type IOCBundle struct {
	SchemaVersion string      `json:"schema_version"`
	GeneratedAt   string      `json:"generated_at"`
	Profile       string      `json:"profile"`
	Domain        string      `json:"domain"`
	Total         int         `json:"total"`
	Items         []IOCRecord `json:"items"`
}

func sigmaUUIDv5(seed string) string {
	h := sha1.New()
	_, _ = h.Write(sigmaNamespaceUUID[:])
	_, _ = h.Write([]byte(seed))
	sum := h.Sum(nil)

	var u [16]byte
	copy(u[:], sum[:16])
	// RFC 4122 §4.3: version 5 (0101) and RFC 4122 variant (10xx).
	u[6] = (u[6] & 0x0f) | 0x50
	u[8] = (u[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

// yamlQuote encodes s as a strictly escaped YAML double-quoted scalar so
// untrusted telemetry strings can never inject YAML keys, newlines, or anchors.
func yamlQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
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
			if c < 0x20 || c == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatSigmaDate(t time.Time) string {
	if t.IsZero() {
		return "2026-01-01"
	}
	return t.UTC().Format("2006-01-02")
}

// ExportSigmaYAML generates a deterministic multi-document Sigma v2 YAML
// rule bundle from the current Store snapshot and scenario token prefix.
func (s *Store) ExportSigmaYAML() []byte {
	if s == nil {
		return ExportSigmaYAMLFromSnapshot(Snapshot{}, "")
	}
	prefix := ""
	if s.w != nil {
		prefix = s.w.TokenPrefix()
	}
	return ExportSigmaYAMLFromSnapshot(s.Snapshot(), prefix)
}

// ExportSigmaYAMLFromSnapshot builds a deterministic Sigma v2 YAML rule pack
// from Snapshot and tokenPrefix covering:
//  1. HoneyToken prefix & OOB DNS canary abuse
//  2. Deception recon, AI Agent discovery traps, labyrinth & search cluster surface probing
//  3. Cross-protocol lateral movement (SSH HASSH, Redis, PostgreSQL, MySQL, MongoDB, Kafka, NATS, Modbus-TCP, LDAP, Memcached, AMQP, gRPC, MQTT, SOCKS5, Search, AI Agent Trap, DNS OOB, SMTP, WebSocket, Container API, OCI Registry v2, Secrets Plane, TLS JA4)
//  4. Active-defense observed campaign source IPs (when campaigns have IPs)
func ExportSigmaYAMLFromSnapshot(snap Snapshot, tokenPrefix string) []byte {
	profile := strings.TrimSpace(snap.Profile)
	domain := strings.TrimSpace(snap.Domain)
	tokenPrefix = strings.TrimSpace(tokenPrefix)

	createdDate := formatSigmaDate(snap.Started)
	if snap.Started.IsZero() && !snap.At.IsZero() {
		createdDate = formatSigmaDate(snap.At)
	}
	modifiedDate := formatSigmaDate(snap.At)
	if snap.At.IsZero() {
		modifiedDate = createdDate
	}

	// Gather deterministic IOC signals from Snapshot.
	reconPathsMap := map[string]bool{
		"/.env":                true,
		"/.git/config":         true,
		"/.git/HEAD":           true,
		"/.git/logs/HEAD":      true,
		"/.git/COMMIT_EDITMSG": true,
		"/latest/meta-data/iam/security-credentials": true,
		"/s3/":                         true,
		"/mcp":                         true,
		"/graphql":                     true,
		"/_cluster/health":             true,
		"/_cat/indices":                true,
		"/_cat/nodes":                  true,
		"/_mapping":                    true,
		"/_search":                     true,
		"/.well-known/agent.json":      true,
		"/.well-known/agent-card.json": true,
		"/llms.txt":                    true,
		"/llms-full.txt":               true,
		"/.well-known/ai-plugin.json":  true,
		"/ai-plugin.json":              true,
		"/openapi-internal.json":       true,
		"/v2/_catalog":                 true,
	}
	hasshSet := map[string]bool{}
	ja4Set := map[string]bool{}
	ipSet := map[string]bool{}
	hasCriticalCampaign := false

	for _, c := range snap.Recent {
		if c.Correlations > 0 || c.Cycles > 0 {
			hasCriticalCampaign = true
		}
		for _, j := range c.JA4s {
			if j != "" {
				ja4Set[j] = true
			}
		}
		for _, w := range c.Workers {
			if _, ip, ok := classifySTIXIP(w.IP); ok {
				ipSet[ip] = true
			}
		}
	}
	for _, c := range snap.Active {
		if c.Correlations > 0 || c.Cycles > 0 {
			hasCriticalCampaign = true
		}
		for _, j := range c.JA4s {
			if j != "" {
				ja4Set[j] = true
			}
		}
		for _, w := range c.Workers {
			if _, ip, ok := classifySTIXIP(w.IP); ok {
				ipSet[ip] = true
			}
		}
	}
	for _, sig := range snap.Signals.Items {
		if sig.Severity == SeverityCritical {
			hasCriticalCampaign = true
		}
		if _, ip, ok := classifySTIXIP(sig.IP); ok {
			ipSet[ip] = true
		}
	}
	for _, ev := range snap.Events {
		if _, ip, ok := classifySTIXIP(ev.IP); ok {
			ipSet[ip] = true
		}
		if ev.JA4 != "" {
			ja4Set[ev.JA4] = true
		}
		if ev.RouteKind == "ssh_decoy" {
			if h := extractHASSHFromEvent(ev); h != "" {
				hasshSet[h] = true
			}
		}
		if strings.HasPrefix(ev.RouteKind, "recon_") ||
			strings.HasPrefix(ev.RouteKind, "labyrinth_") ||
			strings.HasPrefix(ev.RouteKind, "cloud_meta_") ||
			strings.HasPrefix(ev.RouteKind, "k8s_") ||
			strings.HasPrefix(ev.RouteKind, "ai_gateway") ||
			strings.HasPrefix(ev.RouteKind, "container_api_") ||
			strings.HasPrefix(ev.RouteKind, "registry_") ||
			strings.HasPrefix(ev.RouteKind, "vault_") ||
			strings.HasPrefix(ev.RouteKind, "consul_") ||
			strings.HasPrefix(ev.RouteKind, "etcd_") ||
			strings.HasPrefix(ev.RouteKind, "search_") ||
			strings.HasPrefix(ev.RouteKind, "agent_trap_") {
			if p := Sanitize(ev.Path, 128); p != "" && strings.HasPrefix(p, "/") {
				reconPathsMap[p] = true
			}
		}
	}

	reconPaths := sortedKeys(reconPathsMap, 64)
	hasshes := sortedKeys(hasshSet, 32)
	ja4s := sortedKeys(ja4Set, 32)
	ips := sortedKeys(ipSet, 64)

	var out strings.Builder

	// Rule 1: HoneyToken Prefix & OOB DNS Canary Replay
	tokenNeedles := make([]string, 0, 3)
	if tokenPrefix != "" {
		tokenNeedles = append(tokenNeedles, tokenPrefix+"_", "ak_"+tokenPrefix+"_")
	} else {
		tokenNeedles = append(tokenNeedles, "ht-")
	}
	oobSuffix := ""
	if domain != "" {
		oobSuffix = ".oast." + domain
	}

	out.WriteString("title: " + yamlQuote("Ouroboros HoneyToken Credential Replay or OOB Canary Trigger") + "\n")
	out.WriteString("id: " + sigmaUUIDv5("sigma|honeytoken|"+profile+"|"+domain+"|"+tokenPrefix) + "\n")
	out.WriteString("status: stable\n")
	out.WriteString("description: " + yamlQuote("Detects reuse of Ouroboros-minted HoneyToken credential prefixes or out-of-band DNS canary domains in proxy, API, or DNS telemetry.") + "\n")
	out.WriteString("author: " + yamlQuote("Ouroboros Active-Defense Engine") + "\n")
	out.WriteString("date: " + createdDate + "\n")
	out.WriteString("modified: " + modifiedDate + "\n")
	out.WriteString("tags:\n")
	out.WriteString("  - attack.credential_access\n")
	out.WriteString("  - attack.t1552\n")
	out.WriteString("  - attack.t1078\n")
	out.WriteString("logsource:\n")
	out.WriteString("  category: webserver\n")
	out.WriteString("  product: ouroboros\n")
	out.WriteString("detection:\n")
	out.WriteString("  selection_token:\n")
	out.WriteString("    cs-uri-query|contains:\n")
	for _, n := range tokenNeedles {
		out.WriteString("      - " + yamlQuote(n) + "\n")
	}
	out.WriteString("  selection_header:\n")
	out.WriteString("    c-authorization|contains:\n")
	for _, n := range tokenNeedles {
		out.WriteString("      - " + yamlQuote(n) + "\n")
	}
	if oobSuffix != "" {
		out.WriteString("  selection_oob_dns:\n")
		out.WriteString("    query|endswith:\n")
		out.WriteString("      - " + yamlQuote(oobSuffix) + "\n")
		out.WriteString("  condition: selection_token or selection_header or selection_oob_dns\n")
	} else {
		out.WriteString("  condition: selection_token or selection_header\n")
	}
	out.WriteString("falsepositives:\n")
	out.WriteString("  - " + yamlQuote("Authorized active-defense validation runs (ouroboros-sim)") + "\n")
	out.WriteString("level: critical\n")

	// Rule 2: Deception Recon, AI Agent Discovery Trap & Labyrinth Surface Probing
	out.WriteString("---\n")
	out.WriteString("title: " + yamlQuote("Ouroboros Deception Recon and Labyrinth Surface Probing") + "\n")
	out.WriteString("id: " + sigmaUUIDv5("sigma|recon-labyrinth|"+profile+"|"+domain) + "\n")
	out.WriteString("status: stable\n")
	out.WriteString("description: " + yamlQuote("Detects adversary enumeration of high-signal deception recon lures, AI Agent discovery traps, deep .git artifacts, cloud IMDS, synthetic search cluster APIs, and cyclic S3 XML labyrinth endpoints.") + "\n")
	out.WriteString("author: " + yamlQuote("Ouroboros Active-Defense Engine") + "\n")
	out.WriteString("date: " + createdDate + "\n")
	out.WriteString("modified: " + modifiedDate + "\n")
	out.WriteString("tags:\n")
	out.WriteString("  - attack.reconnaissance\n")
	out.WriteString("  - attack.discovery\n")
	out.WriteString("  - attack.t1592\n")
	out.WriteString("  - attack.t1595\n")
	out.WriteString("logsource:\n")
	out.WriteString("  category: webserver\n")
	out.WriteString("  product: ouroboros\n")
	out.WriteString("detection:\n")
	out.WriteString("  selection:\n")
	out.WriteString("    cs-uri-stem|startswith:\n")
	for _, p := range reconPaths {
		out.WriteString("      - " + yamlQuote(p) + "\n")
	}
	out.WriteString("  condition: selection\n")
	out.WriteString("falsepositives:\n")
	out.WriteString("  - " + yamlQuote("Internal vulnerability scanners explicitly allowlisted by SOC") + "\n")
	out.WriteString("level: high\n")

	// Rule 3: Cross-Protocol Lateral Movement, Secrets Plane, Search Collection, Message Broker, gRPC, MQTT, SOCKS5, MongoDB, Kafka, NATS, Modbus-TCP ICS/OT, OCI Registry v2, AI Agent Trap & Container Escape
	out.WriteString("---\n")
	out.WriteString("title: " + yamlQuote("Ouroboros Cross-Protocol Lateral Movement via SSH, Redis, PostgreSQL, MySQL, MongoDB, Kafka, NATS, Modbus-TCP, LDAP, Memcached, AMQP, gRPC, MQTT, SOCKS5, Search, AI Agent Trap, DNS, SMTP, WebSocket, Container API, OCI Registry v2, or Secrets Plane Decoys") + "\n")
	out.WriteString("id: " + sigmaUUIDv5("sigma|cross-protocol|"+profile+"|"+domain) + "\n")
	out.WriteString("status: stable\n")
	out.WriteString("description: " + yamlQuote("Detects lateral movement, cloud secrets store access (Vault/Consul/etcd), search cluster collection (Elasticsearch/OpenSearch), message broker probing (AMQP/RabbitMQ, Apache Kafka, NATS/JetStream), Modbus-TCP ICS/OT PLC probing, OCI Registry v2 image and blob collection, gRPC/HTTP/2 RPC probing, MQTT IoT/OT broker probing, SOCKS5 egress proxy pivoting, MongoDB wire-protocol database probing, AI Agent cognitive trap discovery, directory enumeration, cache credential dumping, database credential probing, container escape/deployment attempts, mail-relay abuse, WebSocket C2 probing, TLS JA4 fingerprints, or exfiltration activity touching Ouroboros decoys.") + "\n")
	out.WriteString("author: " + yamlQuote("Ouroboros Active-Defense Engine") + "\n")
	out.WriteString("date: " + createdDate + "\n")
	out.WriteString("modified: " + modifiedDate + "\n")
	out.WriteString("tags:\n")
	out.WriteString("  - attack.reconnaissance\n")
	out.WriteString("  - attack.credential_access\n")
	out.WriteString("  - attack.lateral_movement\n")
	out.WriteString("  - attack.collection\n")
	out.WriteString("  - attack.discovery\n")
	out.WriteString("  - attack.execution\n")
	out.WriteString("  - attack.exfiltration\n")
	out.WriteString("  - attack.t1021\n")
	out.WriteString("  - attack.t1048\n")
	out.WriteString("  - attack.t1071.003\n")
	out.WriteString("  - attack.t1087.002\n")
	out.WriteString("  - attack.t1090\n")
	out.WriteString("  - attack.t1213\n")
	out.WriteString("  - attack.t1530\n")
	out.WriteString("  - attack.t1555.006\n")
	out.WriteString("  - attack.t1592\n")
	out.WriteString("  - attack.t1595\n")
	out.WriteString("  - attack.t1610\n")
	out.WriteString("logsource:\n")
	out.WriteString("  category: network_connection\n")
	out.WriteString("  product: ouroboros\n")
	out.WriteString("detection:\n")
	out.WriteString("  selection_protocols:\n")
	out.WriteString("    route_kind:\n")
	out.WriteString("      - " + yamlQuote("ssh_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("redis_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("pg_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("mysql_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("ldap_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("memcached_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("amqp_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("grpc_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("mqtt_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("socks_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("mongo_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("kafka_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("nats_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("modbus_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("dns_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("smtp_decoy") + "\n")
	out.WriteString("      - " + yamlQuote("ws_decoy") + "\n")
	out.WriteString("  selection_registry:\n")
	out.WriteString("    route_kind|startswith:\n")
	out.WriteString("      - " + yamlQuote("registry_") + "\n")
	out.WriteString("  selection_container_api:\n")
	out.WriteString("    route_kind|startswith:\n")
	out.WriteString("      - " + yamlQuote("container_api_") + "\n")
	out.WriteString("  selection_secrets_plane:\n")
	out.WriteString("    route_kind|startswith:\n")
	out.WriteString("      - " + yamlQuote("vault_") + "\n")
	out.WriteString("      - " + yamlQuote("consul_") + "\n")
	out.WriteString("      - " + yamlQuote("etcd_") + "\n")
	out.WriteString("  selection_search_decoy:\n")
	out.WriteString("    route_kind|startswith:\n")
	out.WriteString("      - " + yamlQuote("search_") + "\n")
	out.WriteString("  selection_agent_trap:\n")
	out.WriteString("    route_kind|startswith:\n")
	out.WriteString("      - " + yamlQuote("agent_trap_") + "\n")
	if len(hasshes) > 0 {
		out.WriteString("  selection_hassh:\n")
		out.WriteString("    hassh:\n")
		for _, h := range hasshes {
			out.WriteString("      - " + yamlQuote(h) + "\n")
		}
	}
	if len(ja4s) > 0 {
		out.WriteString("  selection_tls_ja4:\n")
		out.WriteString("    tls.ja4:\n")
		for _, j := range ja4s {
			out.WriteString("      - " + yamlQuote(j) + "\n")
		}
	}
	if oobSuffix != "" {
		out.WriteString("  selection_dns_canary:\n")
		out.WriteString("    dns.question.name|endswith:\n")
		out.WriteString("      - " + yamlQuote(oobSuffix) + "\n")
	}
	out.WriteString("  condition: 1 of selection_*\n")
	out.WriteString("falsepositives:\n")
	out.WriteString("  - " + yamlQuote("Scheduled active-defense telemetry verification") + "\n")
	out.WriteString("level: critical\n")

	// Rule 4: Observed Active-Defense Campaign Source IPs
	if len(ips) > 0 {
		ipLevel := "high"
		if hasCriticalCampaign {
			ipLevel = "critical"
		}
		out.WriteString("---\n")
		out.WriteString("title: " + yamlQuote("Ouroboros Active-Defense Observed Adversary Source IPs") + "\n")
		out.WriteString("id: " + sigmaUUIDv5("sigma|campaign-ips|"+profile+"|"+domain) + "\n")
		out.WriteString("status: test\n")
		out.WriteString("description: " + yamlQuote("Detects network or application traffic originating from source IP addresses attributed to Ouroboros active-defense campaigns.") + "\n")
		out.WriteString("author: " + yamlQuote("Ouroboros Active-Defense Engine") + "\n")
		out.WriteString("date: " + createdDate + "\n")
		out.WriteString("modified: " + modifiedDate + "\n")
		out.WriteString("tags:\n")
		out.WriteString("  - attack.command_and_control\n")
		out.WriteString("  - attack.initial_access\n")
		out.WriteString("logsource:\n")
		out.WriteString("  category: firewall\n")
		out.WriteString("  product: ouroboros\n")
		out.WriteString("detection:\n")
		out.WriteString("  selection:\n")
		out.WriteString("    src_ip:\n")
		for _, ip := range ips {
			out.WriteString("      - " + yamlQuote(ip) + "\n")
		}
		out.WriteString("  condition: selection\n")
		out.WriteString("falsepositives:\n")
		out.WriteString("  - " + yamlQuote("Shared corporate NAT or ephemeral cloud egress IP reassignment") + "\n")
		out.WriteString("level: " + ipLevel + "\n")
	}

	return []byte(out.String())
}

// ExportIOCs returns a deterministic structured IOCBundle from the current Store snapshot.
func (s *Store) ExportIOCs() IOCBundle {
	if s == nil {
		return ExportIOCsFromSnapshot(Snapshot{})
	}
	return ExportIOCsFromSnapshot(s.Snapshot())
}

// ExportIOCsJSON marshals the current Store IOCBundle as deterministic JSON.
func (s *Store) ExportIOCsJSON() []byte {
	return ExportIOCsJSONFromSnapshot(s.safeSnapshot())
}

// ExportIOCsJSONFromSnapshot marshals ExportIOCsFromSnapshot(snap) as JSON with trailing newline.
func ExportIOCsJSONFromSnapshot(snap Snapshot) []byte {
	b, _ := json.Marshal(ExportIOCsFromSnapshot(snap))
	return append(b, '\n')
}

// ExportIOCsCSV encodes the current Store IOCBundle as an RFC 4180 CSV feed
// protected against OWASP spreadsheet formula injection.
func (s *Store) ExportIOCsCSV() []byte {
	return ExportIOCsCSVFromSnapshot(s.safeSnapshot())
}

// ExportIOCsCSVFromSnapshot encodes ExportIOCsFromSnapshot(snap) as CSV with
// deterministic row ordering and OWASP CSV formula injection defense.
func ExportIOCsCSVFromSnapshot(snap Snapshot) []byte {
	bundle := ExportIOCsFromSnapshot(snap)
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"type",
		"value",
		"campaign_id",
		"severity",
		"confidence",
		"recommended_tier",
		"action",
		"first_seen",
		"last_seen",
		"count",
		"protocols",
		"labels",
	})
	for _, rec := range bundle.Items {
		row := []string{
			neutralizeCSVFormula(rec.Type),
			neutralizeCSVFormula(rec.Value),
			neutralizeCSVFormula(rec.CampaignID),
			neutralizeCSVFormula(rec.Severity),
			strconv.Itoa(rec.Confidence),
			neutralizeCSVFormula(rec.RecommendedTier),
			neutralizeCSVFormula(rec.Action),
			neutralizeCSVFormula(rec.FirstSeen),
			neutralizeCSVFormula(rec.LastSeen),
			strconv.Itoa(rec.Count),
			neutralizeCSVFormula(strings.Join(rec.Protocols, ";")),
			neutralizeCSVFormula(strings.Join(rec.Labels, ";")),
		}
		_ = w.Write(row)
	}
	w.Flush()
	return buf.Bytes()
}

func (s *Store) safeSnapshot() Snapshot {
	if s == nil {
		return Snapshot{}
	}
	return s.Snapshot()
}

// neutralizeCSVFormula protects SOC CSV exports against OWASP spreadsheet formula
// injection by prefixing cells beginning with =, +, -, @, \t, or \r with a single quote.
func neutralizeCSVFormula(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

type iocAccum struct {
	rec       IOCRecord
	first     time.Time
	last      time.Time
	protocols map[string]bool
	labels    map[string]bool
}

// ExportIOCsFromSnapshot extracts normalized, deterministically sorted IOCs
// (ipv4, ipv6, hassh, honeytoken_id, dns_canary) from Snapshot.
func ExportIOCsFromSnapshot(snap Snapshot) IOCBundle {
	genAt := snap.At
	if genAt.IsZero() {
		genAt = snap.Started
	}
	bundle := IOCBundle{
		SchemaVersion: IOCSchemaVersion,
		GeneratedAt:   formatSTIXTime(genAt),
		Profile:       strings.TrimSpace(snap.Profile),
		Domain:        strings.TrimSpace(snap.Domain),
		Items:         make([]IOCRecord, 0),
	}

	campByID := make(map[string]CampaignSummary, len(snap.Active)+len(snap.Recent))
	for _, c := range snap.Recent {
		if c.ID != "" {
			campByID[c.ID] = c
		}
	}
	for _, c := range snap.Active {
		if c.ID != "" {
			campByID[c.ID] = c
		}
	}

	campMaxSev := make(map[string]string, len(campByID))
	campMaxTier := make(map[string]string, len(campByID))
	campRules := make(map[string]map[string]bool, len(campByID))

	promote := func(cid, sev, tier string) {
		if severityRank(sev) > severityRank(campMaxSev[cid]) {
			campMaxSev[cid] = sev
		}
		if tierRank(tier) > tierRank(campMaxTier[cid]) {
			campMaxTier[cid] = tier
		}
	}

	for _, sig := range snap.Signals.Items {
		if sig.CampaignID == "" {
			continue
		}
		promote(sig.CampaignID, sig.Severity, RuleConfidenceTier(sig.Rule))
		if sig.Rule != "" {
			if campRules[sig.CampaignID] == nil {
				campRules[sig.CampaignID] = make(map[string]bool)
			}
			campRules[sig.CampaignID][sig.Rule] = true
		}
	}

	for cid, camp := range campByID {
		switch {
		case camp.Correlations > 0 || camp.Cycles > 0:
			promote(cid, SeverityCritical, "L4")
		case camp.Depth > 0 || camp.Mutations > 0:
			promote(cid, SeverityHigh, "L3")
		case camp.TokensRedeemed > 0:
			promote(cid, SeverityMedium, "L3")
		case camp.Probes > 0:
			promote(cid, SeverityMedium, "L2")
		default:
			promote(cid, SeverityLow, "L1")
		}
	}

	acc := make(map[string]*iocAccum)
	upsert := func(iocType, val, cid string, first, last time.Time, count int, proto string, extraLabels ...string) {
		if iocType == "" || val == "" {
			return
		}
		key := iocType + "|" + val + "|" + cid
		cur, exists := acc[key]
		sev := campMaxSev[cid]
		if sev == "" {
			sev = SeverityLow
		}
		tier := campMaxTier[cid]
		if tier == "" {
			tier = "L1"
		}
		conf := stixConfidence(campByID[cid], sev)
		if !exists {
			cur = &iocAccum{
				rec: IOCRecord{
					Type:            iocType,
					Value:           val,
					CampaignID:      cid,
					Severity:        sev,
					Confidence:      conf,
					RecommendedTier: tier,
					Action:          actionForTier(tier),
				},
				first:     first,
				last:      last,
				protocols: make(map[string]bool),
				labels:    make(map[string]bool),
			}
			acc[key] = cur
		}
		if severityRank(sev) > severityRank(cur.rec.Severity) {
			cur.rec.Severity = sev
		}
		if tierRank(tier) > tierRank(cur.rec.RecommendedTier) {
			cur.rec.RecommendedTier = tier
			cur.rec.Action = actionForTier(tier)
		}
		if conf > cur.rec.Confidence {
			cur.rec.Confidence = conf
		}
		if !first.IsZero() && (cur.first.IsZero() || first.Before(cur.first)) {
			cur.first = first
		}
		if !last.IsZero() && (cur.last.IsZero() || last.After(cur.last)) {
			cur.last = last
		}
		if count > 0 {
			cur.rec.Count += count
		}
		if proto != "" {
			cur.protocols[proto] = true
		}
		for _, lbl := range extraLabels {
			if lbl != "" {
				cur.labels[lbl] = true
			}
		}
		if camp, ok := campByID[cid]; ok && camp.State != "" {
			cur.labels["state:"+camp.State] = true
		}
		for r := range campRules[cid] {
			cur.labels[r] = true
		}
	}

	// Pre-index workers that have explicit routeKind/method events so spoofed UAs on HTTP events never hijack wire protocols.
	workerHasExplicitEvent := make(map[string]bool)
	for _, ev := range snap.Events {
		if ev.WorkerID != "" && (ev.RouteKind != "" || ev.Method != "") {
			workerHasExplicitEvent[ev.CampaignID+"|"+ev.WorkerID] = true
		}
	}

	// 1. Campaigns -> IPv4/IPv6, HoneyToken IDs, and TLS JA4 fingerprints.
	for _, camp := range campByID {
		for _, w := range camp.Workers {
			if ipType, canonical, ok := classifySTIXIP(w.IP); ok {
				iocType := "ipv4"
				if ipType == "ipv6-addr" {
					iocType = "ipv6"
				}
				hits := w.Requests
				if hits < 1 {
					hits = 1
				}
				workerProto := ""
				if w.ID == "" || !workerHasExplicitEvent[camp.ID+"|"+w.ID] {
					workerProto = protocolFromUA(w.UserAgent)
				}
				upsert(iocType, canonical, camp.ID, w.FirstSeen, w.LastSeen, hits, workerProto)
			}
		}
		for _, tok := range camp.Tokens {
			if tok.TokenID == "" {
				continue
			}
			lbls := []string{"channel:" + tok.Channel}
			if tok.RedeemedCount > 0 {
				lbls = append(lbls, "redeemed")
			} else {
				lbls = append(lbls, "issued")
			}
			cnt := max(1, tok.RedeemedCount)
			upsert("honeytoken_id", tok.TokenID, camp.ID, tok.IssuedAt, camp.Last, cnt, protocolFromChannel(tok.Channel), lbls...)
		}
		for _, j := range camp.JA4s {
			if j == "" {
				continue
			}
			upsert("ja4", j, camp.ID, camp.Start, camp.Last, 0, "tls", "tls-ja4")
		}
	}

	// 2. Events -> protocol enrichment, SSH HASSH, TLS JA4, DNS OOB canary domains, and any unlinked IPs.
	for _, ev := range snap.Events {
		proto := protocolFromRouteKind(ev.RouteKind, ev.Method)
		if ev.RouteKind == "" && ev.Method == "" && proto == "http" {
			if uaProto := protocolFromUA(ev.UserAgent); uaProto != "http" {
				proto = uaProto
			}
		}
		if ipType, canonical, ok := classifySTIXIP(ev.IP); ok {
			iocType := "ipv4"
			if ipType == "ipv6-addr" {
				iocType = "ipv6"
			}
			upsert(iocType, canonical, ev.CampaignID, ev.At, ev.At, 0, proto)
			// Ensure event-only IPs (not in campaign workers) still have count >= 1.
			k := iocType + "|" + canonical + "|" + ev.CampaignID
			if a := acc[k]; a != nil && a.rec.Count == 0 {
				a.rec.Count = 1
			}
		}
		if ev.JA4 != "" {
			upsert("ja4", ev.JA4, ev.CampaignID, ev.At, ev.At, 1, proto, "tls-ja4")
		}
		if ev.RouteKind == "ssh_decoy" {
			if h := extractHASSHFromEvent(ev); h != "" {
				upsert("hassh", h, ev.CampaignID, ev.At, ev.At, 1, "ssh", "ssh-decoy")
			}
		}
		if ev.RouteKind == "dns_decoy" {
			if qname := extractDNSQNameFromEvent(ev); qname != "" && (ev.Path == "/dns/canary" || strings.Contains(ev.PayloadSample, "canary=true")) {
				upsert("dns_canary", qname, ev.CampaignID, ev.At, ev.At, 1, "dns", "dns-decoy")
			}
		}
	}

	items := make([]IOCRecord, 0, len(acc))
	for _, a := range acc {
		first := a.first
		if first.IsZero() {
			first = genAt
		}
		last := a.last
		if last.IsZero() || last.Before(first) {
			last = first
		}
		a.rec.FirstSeen = formatSTIXTime(first)
		a.rec.LastSeen = formatSTIXTime(last)
		if a.rec.Count < 1 {
			a.rec.Count = 1
		}
		a.rec.Protocols = sortedKeys(a.protocols, 32)
		a.rec.Labels = sortedKeys(a.labels, 32)
		items = append(items, a.rec)
	}

	slices.SortFunc(items, func(a, b IOCRecord) int {
		if cmp := strings.Compare(a.Type, b.Type); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Value, b.Value); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.CampaignID, b.CampaignID)
	})

	bundle.Items = items
	bundle.Total = len(items)
	return bundle
}

func extractHASSHFromEvent(ev Event) string {
	if ev.ResourceID != "" && len(ev.ResourceID) == 32 && isHexLower(ev.ResourceID) {
		return ev.ResourceID
	}
	for _, field := range strings.Fields(ev.PayloadSample) {
		if strings.HasPrefix(field, "hassh=") {
			cand := strings.TrimPrefix(field, "hassh=")
			if len(cand) == 32 && isHexLower(cand) {
				return cand
			}
		}
	}
	return ""
}

func extractDNSQNameFromEvent(ev Event) string {
	for _, field := range strings.Fields(ev.PayloadSample) {
		if strings.HasPrefix(field, "qname=") {
			if q := strings.TrimSpace(strings.TrimPrefix(field, "qname=")); q != "" {
				return q
			}
		}
	}
	if ev.ResourceID != "" && strings.Contains(ev.ResourceID, ".") {
		return ev.ResourceID
	}
	return ""
}

func isHexLower(s string) bool {
	if s == "" {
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

func protocolFromRouteKind(routeKind, method string) string {
	if strings.HasPrefix(routeKind, "ai_gateway") {
		return "ai_gateway"
	}
	if strings.HasPrefix(routeKind, "registry_") {
		return "registry"
	}
	if strings.HasPrefix(routeKind, "container_api_") {
		return "container_api"
	}
	if strings.HasPrefix(routeKind, "vault_") {
		return "vault"
	}
	if strings.HasPrefix(routeKind, "consul_") {
		return "consul"
	}
	if strings.HasPrefix(routeKind, "etcd_") {
		return "etcd"
	}
	if strings.HasPrefix(routeKind, "search_") {
		return "search"
	}
	if strings.HasPrefix(routeKind, "agent_trap_") {
		return "agent_trap"
	}
	switch routeKind {
	case "ssh_decoy":
		return "ssh"
	case "redis_decoy":
		return "redis"
	case "pg_decoy":
		return "postgres"
	case "mysql_decoy":
		return "mysql"
	case "ldap_decoy":
		return "ldap"
	case "memcached_decoy":
		return "memcached"
	case "amqp_decoy":
		return "amqp"
	case "grpc_decoy":
		return "grpc"
	case "mqtt_decoy":
		return "mqtt"
	case "socks_decoy":
		return "socks5"
	case "mongo_decoy":
		return "mongodb"
	case "kafka_decoy":
		return "kafka"
	case "nats_decoy":
		return "nats"
	case "modbus_decoy":
		return "modbus"
	case "dns_decoy":
		return "dns"
	case "smtp_decoy":
		return "smtp"
	case "ws_decoy":
		return "websocket"
	case "labyrinth_git":
		return "git"
	case "labyrinth_s3_list", "labyrinth_s3_object":
		return "s3"
	}
	switch strings.ToUpper(method) {
	case "SSH":
		return "ssh"
	case "REDIS":
		return "redis"
	case "POSTGRES":
		return "postgres"
	case "MYSQL":
		return "mysql"
	case "LDAP":
		return "ldap"
	case "MEMCACHED":
		return "memcached"
	case "AMQP":
		return "amqp"
	case "GRPC":
		return "grpc"
	case "MQTT":
		return "mqtt"
	case "SOCKS5":
		return "socks5"
	case "MONGODB":
		return "mongodb"
	case "KAFKA":
		return "kafka"
	case "NATS":
		return "nats"
	case "MODBUS":
		return "modbus"
	case "DNS":
		return "dns"
	case "SMTP":
		return "smtp"
	case "WEBSOCKET":
		return "websocket"
	default:
		return "http"
	}
}

func protocolFromUA(ua string) string {
	lower := strings.ToLower(ua)
	switch {
	case strings.HasPrefix(lower, "ssh-") || lower == "ssh-client":
		return "ssh"
	case strings.HasPrefix(lower, "redis-client"):
		return "redis"
	case strings.HasPrefix(lower, "pg-client"):
		return "postgres"
	case strings.HasPrefix(lower, "mysql-client"):
		return "mysql"
	case strings.HasPrefix(lower, "ldap-client"):
		return "ldap"
	case strings.HasPrefix(lower, "memcached-client"):
		return "memcached"
	case strings.HasPrefix(lower, "amqp-client"):
		return "amqp"
	case strings.HasPrefix(lower, "grpc-") || strings.HasPrefix(lower, "grpcurl"):
		return "grpc"
	case strings.HasPrefix(lower, "mqtt-client"):
		return "mqtt"
	case strings.HasPrefix(lower, "socks5-client"):
		return "socks5"
	case strings.HasPrefix(lower, "search-client") || strings.HasPrefix(lower, "elasticsearch") || strings.HasPrefix(lower, "opensearch") || strings.HasPrefix(lower, "elastic-"):
		return "search"
	case strings.HasPrefix(lower, "dns-client"):
		return "dns"
	case strings.HasPrefix(lower, "smtp-client"):
		return "smtp"
	case strings.HasPrefix(lower, "mongo-client/"):
		return "mongodb"
	case strings.HasPrefix(lower, "kafka-client/"):
		return "kafka"
	case strings.HasPrefix(lower, "nats-client/"):
		return "nats"
	case strings.HasPrefix(lower, "modbus-client/"):
		return "modbus"
	case strings.HasPrefix(lower, "registry-client/") || strings.HasPrefix(lower, "skopeo/") || strings.HasPrefix(lower, "crane/") || strings.HasPrefix(lower, "oras/") || strings.HasPrefix(lower, "go-containerregistry/"):
		return "registry"
	default:
		return "http"
	}
}

func protocolFromChannel(ch string) string {
	switch ch {
	case "ai_gateway":
		return "ai_gateway"
	case "registry":
		return "registry"
	case "container_api":
		return "container_api"
	case "vault":
		return "vault"
	case "consul":
		return "consul"
	case "etcd":
		return "etcd"
	case "amqp":
		return "amqp"
	case "grpc":
		return "grpc"
	case "mqtt":
		return "mqtt"
	case "agent_trap":
		return "agent_trap"
	case "socks5":
		return "socks5"
	case "mongodb":
		return "mongodb"
	case "kafka":
		return "kafka"
	case "nats":
		return "nats"
	case "modbus":
		return "modbus"
	case "search":
		return "search"
	case "canary":
		return "canary"
	case "redis":
		return "redis"
	case "postgres":
		return "postgres"
	case "mysql":
		return "mysql"
	case "ldap":
		return "ldap"
	case "memcached":
		return "memcached"
	case "dns":
		return "dns"
	case "smtp":
		return "smtp"
	case "websocket":
		return "websocket"
	case "object_store":
		return "s3"
	case "git", "git_commit":
		return "git"
	default:
		return "http"
	}
}

func sortedKeys(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if limit > 0 && len(keys) > limit {
		keys = keys[:limit]
	}
	return keys
}

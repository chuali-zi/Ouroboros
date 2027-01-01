package console

import (
	"math"
	"net/http"
	"strconv"

	"github.com/chuali-zi/Ouroboros/internal/engine"
)

const metricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// SIEMStats captures non-secret telemetry delivery counters and queue health
// for the optional async SIEM/SOAR exporter without coupling internal/console
// to the exporter package.
type SIEMStats struct {
	Enabled        bool   `json:"enabled"`
	Format         string `json:"format,omitempty"`
	TargetRedacted string `json:"target_redacted,omitempty"`
	QueueDepth     int    `json:"queue_depth"`
	QueueCapacity  int    `json:"queue_capacity"`
	Delivered      uint64 `json:"delivered"`
	Dropped        uint64 `json:"dropped"`
	Errors         uint64 `json:"errors"`
}

// SIEMStatsProvider returns a fresh SIEM/SOAR exporter statistics snapshot.
type SIEMStatsProvider func() SIEMStats

// SetSIEMStatsProvider thread-safely registers a provider callback for async
// SIEM/SOAR exporter telemetry stats exposed via /control/metrics and
// /control/cluster. Passing nil resets stats to disabled defaults.
func (c *Console) SetSIEMStatsProvider(fn SIEMStatsProvider) {
	if c == nil {
		return
	}
	if fn == nil {
		c.siemProvider.Store(nil)
		return
	}
	c.siemProvider.Store(&fn)
}

func (c *Console) snapshotSIEMStats() SIEMStats {
	if c == nil {
		return SIEMStats{}
	}
	if fnPtr := c.siemProvider.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)()
	}
	return SIEMStats{}
}

type consoleMetrics struct {
	SIEMDelivered           uint64
	SIEMDropped             uint64
	EvidenceBundlesExported uint64
	MitigationExports       uint64
	SARIFExports            uint64
}

func (c *Console) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !c.authorize(w, r) {
		return
	}
	snap := c.store.MetricsSnapshot()
	siemStats := c.snapshotSIEMStats()
	extras := consoleMetrics{
		SIEMDelivered:           siemStats.Delivered,
		SIEMDropped:             siemStats.Dropped,
		EvidenceBundlesExported: c.evidenceBundlesExported.Load(),
		MitigationExports:       c.mitigationExports.Load(),
		SARIFExports:            c.sarifExports.Load(),
	}
	body := renderMetricsWithExtras(snap, c.build, extras)
	w.Header().Set("Content-Type", metricsContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// appendEscapedLabel appends s escaped per Prometheus text exposition format 0.0.4:
// backslash -> \\, double quote -> \", newline -> \n, carriage return stripped.
func appendEscapedLabel(buf []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			buf = append(buf, '\\', '\\')
		case '"':
			buf = append(buf, '\\', '"')
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			// Strip carriage returns.
		default:
			buf = append(buf, s[i])
		}
	}
	return buf
}

func appendMetricHeader(buf []byte, name, help, typ string) []byte {
	buf = append(buf, "# HELP "...)
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = append(buf, help...)
	buf = append(buf, "\n# TYPE "...)
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = append(buf, typ...)
	buf = append(buf, '\n')
	return buf
}

func appendUintMetric(buf []byte, name, help, typ string, val uint64) []byte {
	buf = appendMetricHeader(buf, name, help, typ)
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = strconv.AppendUint(buf, val, 10)
	buf = append(buf, '\n')
	return buf
}

func appendIntMetric(buf []byte, name, help, typ string, val int64) []byte {
	buf = appendMetricHeader(buf, name, help, typ)
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = strconv.AppendInt(buf, val, 10)
	buf = append(buf, '\n')
	return buf
}

// renderMetrics renders the frozen 78 metric families (84 fixed time series)
// in Prometheus 0.0.4 text exposition format with strictly low-cardinality labels.
// It delegates to renderMetricsWithExtras with zeroed console-local extras for
// backward compatibility.
func renderMetrics(m engine.MetricsSnapshot, build string) []byte {
	return renderMetricsWithExtras(m, build, consoleMetrics{})
}

func renderMetricsWithExtras(m engine.MetricsSnapshot, build string, extras consoleMetrics) []byte {
	buf := make([]byte, 0, 8192)

	// 1. ouroboros_info
	buf = appendMetricHeader(buf, "ouroboros_info", "Static build and scenario profile metadata.", "gauge")
	buf = append(buf, `ouroboros_info{version="`...)
	buf = appendEscapedLabel(buf, build)
	buf = append(buf, `",profile="`...)
	buf = appendEscapedLabel(buf, m.Profile)
	buf = append(buf, `",scenario_version="`...)
	buf = appendEscapedLabel(buf, m.ScenarioVersion)
	buf = append(buf, `"} 1`+"\n"...)

	// 2. ouroboros_start_time_seconds
	buf = appendIntMetric(buf, "ouroboros_start_time_seconds", "Unix timestamp when the Ouroboros engine started.", "gauge", m.Started.Unix())

	// 3. ouroboros_requests_total
	buf = appendUintMetric(buf, "ouroboros_requests_total", "Total decoy requests processed across HTTP, WebSocket, Container API, OCI Registry, Vault, Consul, etcd, Search, gRPC, MQTT, SOCKS5, MongoDB, Kafka, NATS, Modbus-TCP, Agent Trap, SSH, Redis, PostgreSQL, MySQL, LDAP, Memcached, AMQP, DNS, and SMTP surfaces.", "counter", m.Total.Requests)

	// 4. ouroboros_outbound_bytes_total
	buf = appendUintMetric(buf, "ouroboros_outbound_bytes_total", "Total synthetic response bytes delivered to adversaries.", "counter", m.Total.Bytes)

	// 5. ouroboros_events_total
	buf = appendUintMetric(buf, "ouroboros_events_total", "Total telemetry events recorded by the engine.", "counter", m.EventsTotal)

	// 6. ouroboros_events_retained
	buf = appendUintMetric(buf, "ouroboros_events_retained", "Current number of events retained in the in-memory ring buffer.", "gauge", m.EventsRetained)

	// 7. ouroboros_events_overwritten_total
	buf = appendUintMetric(buf, "ouroboros_events_overwritten_total", "Total telemetry events overwritten in the bounded in-memory ring buffer.", "counter", m.EventsOverwritten)

	// 8. ouroboros_campaigns_total
	buf = appendUintMetric(buf, "ouroboros_campaigns_total", "Total adversarial campaigns created since engine start.", "counter", m.Total.Campaigns)

	// 9. ouroboros_campaigns_active
	buf = appendIntMetric(buf, "ouroboros_campaigns_active", "Current number of live active campaigns after expiry sweep.", "gauge", int64(m.ActiveCampaigns))

	// 10. ouroboros_campaigns_expired_total
	buf = appendUintMetric(buf, "ouroboros_campaigns_expired_total", "Total campaigns retired due to idle or hard lifetime expiration.", "counter", m.Total.Expired)

	// 11. ouroboros_campaigns_evicted_total
	buf = appendUintMetric(buf, "ouroboros_campaigns_evicted_total", "Total campaigns evicted due to active campaign capacity limits.", "counter", m.Total.Evicted)

	// 12. ouroboros_workers_total
	buf = appendUintMetric(buf, "ouroboros_workers_total", "Total distinct adversarial worker fingerprints observed.", "counter", m.Total.Workers)

	// 13. ouroboros_workers_active
	buf = appendIntMetric(buf, "ouroboros_workers_active", "Current number of workers tracked across live active campaigns.", "gauge", int64(m.ActiveWorkers))

	// 14. ouroboros_honeytokens_issued_total
	buf = appendUintMetric(buf, "ouroboros_honeytokens_issued_total", "Total signed HoneyTokens issued across decoy channels.", "counter", m.Total.TokensIssued)

	// 15. ouroboros_honeytokens_redeemed_total
	buf = appendUintMetric(buf, "ouroboros_honeytokens_redeemed_total", "Total signed HoneyTokens redeemed by adversaries.", "counter", m.Total.TokensRedeemed)

	// 16. ouroboros_correlations_total
	buf = appendUintMetric(buf, "ouroboros_correlations_total", "Total cross-worker HoneyToken correlations detected.", "counter", m.Total.Correlations)

	// 17. ouroboros_pivots_total
	buf = appendUintMetric(buf, "ouroboros_pivots_total", "Total stateful causal chain pivot milestones reached.", "counter", m.Total.Pivots)

	// 18. ouroboros_deep_loops_total
	buf = appendUintMetric(buf, "ouroboros_deep_loops_total", "Total deep-loop engagement and cyclic rollover milestones triggered.", "counter", m.Total.DeepLoops)

	// 19. ouroboros_cycles_total
	buf = appendUintMetric(buf, "ouroboros_cycles_total", "Total full causal-depth cyclic rollovers completed.", "counter", m.Total.Cycles)

	// 20. ouroboros_probes_total
	buf = appendUintMetric(buf, "ouroboros_probes_total", "Total exploit, encoding, credential, Container API, OCI Registry, Vault, Consul, etcd, Search, gRPC, MQTT, SOCKS5, MongoDB, Kafka, NATS, Modbus-TCP, Agent Trap, SSH, Redis, PostgreSQL, MySQL, LDAP, Memcached, AMQP, DNS, and SMTP probes captured.", "counter", m.Total.Probes)

	// 21. ouroboros_lure_hits_total
	buf = appendUintMetric(buf, "ouroboros_lure_hits_total", "Total hits against reconnaissance lure endpoints.", "counter", m.Total.LureHits)

	// 22. ouroboros_mutations_total
	buf = appendUintMetric(buf, "ouroboros_mutations_total", "Total stateful decoy mutations recorded (secret rotations, verifications, diag jobs).", "counter", m.Total.Mutations)

	// 23. ouroboros_ssh_probes_total
	buf = appendUintMetric(buf, "ouroboros_ssh_probes_total", "Total SSH banner and HASSH decoy probes recorded.", "counter", m.TotalSSHProbes)

	// 24. ouroboros_signals_total (fixed 7 canonical rules in order)
	buf = appendMetricHeader(buf, "ouroboros_signals_total", "Total active-defense signals emitted, partitioned by canonical rule.", "counter")
	for _, rule := range engine.CanonicalSignalRules() {
		buf = append(buf, `ouroboros_signals_total{rule="`...)
		buf = appendEscapedLabel(buf, rule)
		buf = append(buf, `"} `...)
		buf = strconv.AppendUint(buf, m.SignalsByRule[rule], 10)
		buf = append(buf, '\n')
	}

	// 25. ouroboros_signals_retained
	buf = appendUintMetric(buf, "ouroboros_signals_retained", "Current number of signals retained in the in-memory signal window.", "gauge", m.SignalsRetained)

	// 26. ouroboros_campaign_max_depth
	buf = appendIntMetric(buf, "ouroboros_campaign_max_depth", "Maximum causal pivot depth reached by any campaign since start.", "gauge", int64(m.Total.MaxDepthSeen))

	// 27. ouroboros_meter_tokens_burned_total
	buf = appendUintMetric(buf, "ouroboros_meter_tokens_burned_total", "Estimated cumulative adversarial LLM client tokens consumed.", "counter", m.TotalEstClientTokens)

	// 28. ouroboros_meter_tarpit_ms_total
	buf = appendUintMetric(buf, "ouroboros_meter_tarpit_ms_total", "Cumulative tarpit stall duration imposed on adversaries in milliseconds.", "counter", m.Total.StallMS)

	// 29. ouroboros_meter_defender_exec_us_total
	buf = appendUintMetric(buf, "ouroboros_meter_defender_exec_us_total", "Cumulative defender execution time in microseconds.", "counter", m.Total.DefenderExecUS)

	// 30. ouroboros_meter_client_aborts_total
	buf = appendUintMetric(buf, "ouroboros_meter_client_aborts_total", "Total adversarial client disconnects observed during tarpit stall.", "counter", m.Total.ClientAborts)

	// 31. ouroboros_meter_avg_adcr
	avgADCR := m.AvgEstADCR
	if math.IsNaN(avgADCR) || math.IsInf(avgADCR, 0) || avgADCR < 0 {
		avgADCR = 0
	}
	buf = appendMetricHeader(buf, "ouroboros_meter_avg_adcr", "Arithmetic mean estimated Attacker-to-Defender Cost Ratio across active campaigns.", "gauge")
	buf = append(buf, "ouroboros_meter_avg_adcr "...)
	buf = strconv.AppendFloat(buf, avgADCR, 'f', 2, 64)
	buf = append(buf, '\n')

	// 32. ouroboros_verdict_stream_subscribers
	buf = appendIntMetric(buf, "ouroboros_verdict_stream_subscribers", "Current number of connected SSE verdict stream subscribers.", "gauge", int64(m.VerdictSubscribers))

	// 33. ouroboros_verdict_stream_capacity
	buf = appendIntMetric(buf, "ouroboros_verdict_stream_capacity", "Maximum concurrent SSE verdict stream subscribers permitted.", "gauge", int64(m.VerdictCapacity))

	// 34. ouroboros_verdict_stream_dropped_total
	buf = appendUintMetric(buf, "ouroboros_verdict_stream_dropped_total", "Total verdict updates dropped due to full subscriber channel buffers.", "counter", m.VerdictDropped)

	// 35. ouroboros_sink_log_written_total
	buf = appendUintMetric(buf, "ouroboros_sink_log_written_total", "Total telemetry records written to the async log sink.", "counter", m.Total.LogWritten)

	// 36. ouroboros_sink_log_dropped_total
	buf = appendUintMetric(buf, "ouroboros_sink_log_dropped_total", "Total telemetry records dropped by the async log sink.", "counter", m.Total.LogDropped)

	// 37. ouroboros_sink_webhook_sent_total
	buf = appendUintMetric(buf, "ouroboros_sink_webhook_sent_total", "Total alert payloads delivered by the async webhook sink.", "counter", m.Total.WebhookSent)

	// 38. ouroboros_sink_webhook_errors_total
	buf = appendUintMetric(buf, "ouroboros_sink_webhook_errors_total", "Total delivery errors encountered by the async webhook sink.", "counter", m.Total.WebhookErrors)

	// 39. ouroboros_sink_webhook_dropped_total
	buf = appendUintMetric(buf, "ouroboros_sink_webhook_dropped_total", "Total alert payloads dropped by the async webhook sink queue.", "counter", m.Total.WebhookDropped)

	// 40. ouroboros_epoch_enabled
	var epochEnabled int64
	if m.EpochEnabled {
		epochEnabled = 1
	}
	buf = appendIntMetric(buf, "ouroboros_epoch_enabled", "Whether moving-target epoch rotation is enabled (1=enabled, 0=disabled).", "gauge", epochEnabled)

	// 41. ouroboros_epoch_current_index
	buf = appendIntMetric(buf, "ouroboros_epoch_current_index", "Current moving-target epoch index (0 when disabled).", "gauge", m.EpochCurrentIndex)

	// 42. ouroboros_epoch_grace_slots
	buf = appendIntMetric(buf, "ouroboros_epoch_grace_slots", "Number of grace epoch slots retained for zero-drop rotation (0 when disabled).", "gauge", int64(m.EpochGraceSlots))

	// 43. ouroboros_redis_probes_total
	buf = appendUintMetric(buf, "ouroboros_redis_probes_total", "Total Redis RESP2/RESP3 decoy probes recorded.", "counter", m.TotalRedisProbes)

	// 44. ouroboros_pg_probes_total
	buf = appendUintMetric(buf, "ouroboros_pg_probes_total", "Total PostgreSQL v3.0 wire-protocol decoy probes recorded.", "counter", m.TotalPGProbes)

	// 45. ouroboros_dns_probes_total
	buf = appendUintMetric(buf, "ouroboros_dns_probes_total", "Total RFC 1035 UDP DNS out-of-band canary decoy probes recorded.", "counter", m.TotalDNSProbes)

	// 46. ouroboros_ai_gateway_probes_total
	buf = appendUintMetric(buf, "ouroboros_ai_gateway_probes_total", "Total synthetic AI gateway and RAG decoy probes recorded.", "counter", m.TotalAIGatewayProbes)

	// 47. ouroboros_friction_tokens_inflated_total
	buf = appendUintMetric(buf, "ouroboros_friction_tokens_inflated_total", "Cumulative synthetic context tokens inflated by adaptive cognitive friction.", "counter", m.TotalFrictionTokensInflated)

	// 48. ouroboros_federation_verdicts_ingested_total
	buf = appendUintMetric(buf, "ouroboros_federation_verdicts_ingested_total", "Total peer federation verdicts ingested across cluster nodes.", "counter", m.TotalFedVerdictsIngested)

	// 49. ouroboros_federation_verdicts_active
	buf = appendIntMetric(buf, "ouroboros_federation_verdicts_active", "Current number of active non-expired federated peer verdicts.", "gauge", int64(m.ActiveFedVerdicts))

	// 50. ouroboros_smtp_probes_total
	buf = appendUintMetric(buf, "ouroboros_smtp_probes_total", "Total ESMTP/SMTP credential and mail-relay decoy probes recorded.", "counter", m.TotalSMTPProbes)

	// 51. ouroboros_tls_fingerprints_total
	buf = appendUintMetric(buf, "ouroboros_tls_fingerprints_total", "Total TLS ClientHello JA4 fingerprints captured across decoy listeners.", "counter", m.TotalTLSFingerprints)

	// 52. ouroboros_websocket_sessions_total
	buf = appendUintMetric(buf, "ouroboros_websocket_sessions_total", "Total RFC 6455 WebSocket decoy sessions upgraded.", "counter", m.TotalWebSocketSessions)

	// 53. ouroboros_sink_log_rotations_total
	buf = appendUintMetric(buf, "ouroboros_sink_log_rotations_total", "Total bounded telemetry log file rotations completed by the async log sink.", "counter", m.LogRotations)

	// 54. ouroboros_mysql_probes_total
	buf = appendUintMetric(buf, "ouroboros_mysql_probes_total", "Total MySQL Protocol v10 wire-protocol decoy probes recorded.", "counter", m.TotalMySQLProbes)

	// 55. ouroboros_container_api_probes_total
	buf = appendUintMetric(buf, "ouroboros_container_api_probes_total", "Total synthetic Docker Engine and OCI Registry v2 container API decoy probes recorded.", "counter", m.TotalContainerAPIProbes)

	// 56. ouroboros_ldap_probes_total
	buf = appendUintMetric(buf, "ouroboros_ldap_probes_total", "Total RFC 4511 LDAPv3 ASN.1 BER directory decoy probes recorded.", "counter", m.TotalLDAPProbes)

	// 57. ouroboros_memcached_probes_total
	buf = appendUintMetric(buf, "ouroboros_memcached_probes_total", "Total Memcached ASCII cache protocol decoy probes recorded.", "counter", m.TotalMemcachedProbes)

	// 58. ouroboros_vault_probes_total
	buf = appendUintMetric(buf, "ouroboros_vault_probes_total", "Total synthetic HashiCorp Vault secrets plane decoy probes recorded.", "counter", m.TotalVaultProbes)

	// 59. ouroboros_consul_probes_total
	buf = appendUintMetric(buf, "ouroboros_consul_probes_total", "Total synthetic HashiCorp Consul control-plane decoy probes recorded.", "counter", m.TotalConsulProbes)

	// 60. ouroboros_etcd_probes_total
	buf = appendUintMetric(buf, "ouroboros_etcd_probes_total", "Total synthetic etcd v3 HTTP/JSON gateway decoy probes recorded.", "counter", m.TotalEtcdProbes)

	// 61. ouroboros_amqp_probes_total
	buf = appendUintMetric(buf, "ouroboros_amqp_probes_total", "Total AMQP 0-9-1 / RabbitMQ message broker wire-protocol decoy probes recorded.", "counter", m.TotalAMQPProbes)

	// 62. ouroboros_search_probes_total
	buf = appendUintMetric(buf, "ouroboros_search_probes_total", "Total synthetic Elasticsearch/OpenSearch cluster decoy probes recorded.", "counter", m.TotalSearchProbes)

	// 63. ouroboros_grpc_probes_total
	buf = appendUintMetric(buf, "ouroboros_grpc_probes_total", "Total gRPC / HTTP/2 cleartext (h2c) wire-protocol decoy probes recorded.", "counter", m.TotalGRPCProbes)

	// 64. ouroboros_mqtt_probes_total
	buf = appendUintMetric(buf, "ouroboros_mqtt_probes_total", "Total MQTT 3.1.1 IoT/OT broker wire-protocol decoy probes recorded.", "counter", m.TotalMQTTProbes)

	// 65. ouroboros_agent_trap_probes_total
	buf = appendUintMetric(buf, "ouroboros_agent_trap_probes_total", "Total AI Agent cognitive trap and A2A/LLMs discovery honeypot probes recorded.", "counter", m.TotalAgentTrapProbes)

	// 66. ouroboros_siem_events_delivered_total
	buf = appendUintMetric(buf, "ouroboros_siem_events_delivered_total", "Total telemetry events and alerts delivered by the async SIEM/SOAR exporter.", "counter", extras.SIEMDelivered)

	// 67. ouroboros_siem_events_dropped_total
	buf = appendUintMetric(buf, "ouroboros_siem_events_dropped_total", "Total telemetry events dropped by the async SIEM/SOAR exporter.", "counter", extras.SIEMDropped)

	// 68. ouroboros_evidence_bundles_exported_total
	buf = appendUintMetric(buf, "ouroboros_evidence_bundles_exported_total", "Total cryptographically-hashed incident evidence bundles exported via the observer console.", "counter", extras.EvidenceBundlesExported)

	// 69. ouroboros_socks_probes_total
	buf = appendUintMetric(buf, "ouroboros_socks_probes_total", "Total SOCKS5 egress-pivot proxy wire-protocol decoy probes recorded.", "counter", m.TotalSOCKSProbes)

	// 70. ouroboros_mitigation_exports_total
	buf = appendUintMetric(buf, "ouroboros_mitigation_exports_total", "Total zero-rebuild virtual-patch and containment mitigation rule exports generated via the observer console.", "counter", extras.MitigationExports)

	// 71. ouroboros_mongo_probes_total
	buf = appendUintMetric(buf, "ouroboros_mongo_probes_total", "Total MongoDB Wire Protocol (OP_MSG/OP_QUERY) document-database decoy probes recorded.", "counter", m.TotalMongoProbes)

	// 72. ouroboros_autonomous_agents_detected
	autonomousAgents := int64(m.AutonomousAgentsDetected)
	if autonomousAgents < 0 {
		autonomousAgents = 0
	}
	buf = appendIntMetric(buf, "ouroboros_autonomous_agents_detected", "Current number of active campaigns classified as autonomous offensive AI agents (autonomy_score >= 60).", "gauge", autonomousAgents)

	// 73. ouroboros_kafka_probes_total
	buf = appendUintMetric(buf, "ouroboros_kafka_probes_total", "Total Apache Kafka binary wire-protocol decoy probes recorded.", "counter", m.TotalKafkaProbes)

	// 74. ouroboros_sarif_exports_total
	buf = appendUintMetric(buf, "ouroboros_sarif_exports_total", "Total OASIS SARIF 2.1.0 active-defense security reports exported via the observer console.", "counter", extras.SARIFExports)

	// 75. ouroboros_nats_probes_total
	buf = appendUintMetric(buf, "ouroboros_nats_probes_total", "Total NATS/JetStream messaging wire-protocol decoy probes recorded.", "counter", m.TotalNATSProbes)

	// 76. ouroboros_registry_probes_total
	buf = appendUintMetric(buf, "ouroboros_registry_probes_total", "Total OCI Container Registry v2 distribution decoy probes recorded.", "counter", m.TotalRegistryProbes)

	// 77. ouroboros_modbus_probes_total
	buf = appendUintMetric(buf, "ouroboros_modbus_probes_total", "Total Modbus-TCP ICS/OT PLC wire-protocol decoy probes recorded.", "counter", m.TotalModbusProbes)

	// 78. ouroboros_navigator_exports_total
	buf = appendUintMetric(buf, "ouroboros_navigator_exports_total", "Total MITRE ATT&CK Navigator Layer v4.5 coverage layers exported via the observer console.", "counter", m.TotalNavigatorExports)

	return buf
}

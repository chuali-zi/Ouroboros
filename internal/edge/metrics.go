package edge

import (
	"strconv"
)

// MetricsContentType is the Prometheus/OpenMetrics 0.0.4 text exposition MIME type.
const MetricsContentType = "text/plain; version=0.0.4; charset=utf-8"

func appendEscapedPromLabel(buf []byte, s string) []byte {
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

func appendEdgeMetricHeader(buf []byte, name, help, typ string) []byte {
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

func appendEdgeUintMetric(buf []byte, name, help, typ string, val uint64) []byte {
	buf = appendEdgeMetricHeader(buf, name, help, typ)
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = strconv.AppendUint(buf, val, 10)
	buf = append(buf, '\n')
	return buf
}

func appendEdgeIntMetric(buf []byte, name, help, typ string, val int64) []byte {
	buf = appendEdgeMetricHeader(buf, name, help, typ)
	buf = append(buf, name...)
	buf = append(buf, ' ')
	buf = strconv.AppendInt(buf, val, 10)
	buf = append(buf, '\n')
	return buf
}

func boolToGauge(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// RenderMetrics renders a single point-in-time Proxy Stats snapshot as the 20
// frozen Prometheus 0.0.4 edge metric families.
func RenderMetrics(st Stats) []byte {
	buf := make([]byte, 0, 5120)

	// 1. ouroboros_edge_info
	buf = appendEdgeMetricHeader(buf, "ouroboros_edge_info", "Static build version and enforcement mode of ouroboros-edge.", "gauge")
	buf = append(buf, `ouroboros_edge_info{version="`...)
	buf = appendEscapedPromLabel(buf, Version)
	buf = append(buf, `",mode="`...)
	buf = appendEscapedPromLabel(buf, st.Mode)
	buf = append(buf, `"} 1`+"\n"...)

	// 2. ouroboros_edge_requests_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_requests_total", "Total HTTP requests received by the edge reverse proxy.", "counter", st.TotalRequests)

	// 3. ouroboros_edge_origin_forwarded_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_origin_forwarded_total", "Total requests forwarded to the production origin upstream.", "counter", st.OriginForwarded)

	// 4. ouroboros_edge_shadow_diverted_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_shadow_diverted_total", "Total requests silently shadow-diverted to the Ouroboros decoy upstream.", "counter", st.ShadowDiverted)

	// 5. ouroboros_edge_virtual_patched_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_virtual_patched_total", "Total requests matched by surgical virtual-patch rules.", "counter", st.VirtualPatched)

	// 6. ouroboros_edge_allowlist_bypassed_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_allowlist_bypassed_total", "Total requests bypassed directly to origin via allowlist CIDR/IP rules.", "counter", st.AllowlistBypassed)

	// 7. ouroboros_edge_fail_open_fallbacks_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_fail_open_fallbacks_total", "Total Fail-Open fallbacks triggered by breaker trip, console timeout, or decoy error.", "counter", st.FailOpenFallbacks)

	// 8. ouroboros_edge_decoy_errors_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_decoy_errors_total", "Total upstream errors encountered while forwarding to the decoy.", "counter", st.DecoyErrors)

	// 9. ouroboros_edge_breaker_open
	buf = appendEdgeIntMetric(buf, "ouroboros_edge_breaker_open", "Whether the shadow-diversion Fail-Open circuit breaker is currently open (1=open, 0=closed).", "gauge", boolToGauge(st.BreakerOpen))

	// 10. ouroboros_edge_diverted_unique_ips
	buf = appendEdgeIntMetric(buf, "ouroboros_edge_diverted_unique_ips", "Current number of unique source IPs tracked inside the breaker sliding window.", "gauge", int64(st.DivertedUniqueIPs))

	// 11. ouroboros_edge_sse_connected
	buf = appendEdgeIntMetric(buf, "ouroboros_edge_sse_connected", "Whether the real-time Console SSE verdict stream is currently connected (1=connected, 0=disconnected).", "gauge", boolToGauge(st.SSEConnected))

	// 12. ouroboros_edge_policy_reloads_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_policy_reloads_total", "Total successful atomic policy hot reloads applied by the edge proxy.", "counter", st.PolicyReloads)

	// 13. ouroboros_edge_policy_reload_errors_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_policy_reload_errors_total", "Total failed policy hot-reload attempts (previous policy preserved).", "counter", st.PolicyReloadErrors)

	// 14. ouroboros_edge_decoy_failovers_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_decoy_failovers_total", "Total decoy pool failover retries to a secondary decoy node after an upstream error.", "counter", st.DecoyFailovers)

	// 15. ouroboros_edge_tarpit_ms_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_tarpit_ms_total", "Total cumulative adaptive tarpit delay in milliseconds applied to shadow-diverted traffic.", "counter", st.TarpitTotalMS)

	// 16. ouroboros_edge_auto_diverts_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_auto_diverts_total", "Total requests automatically shadow-diverted by per-IP burst detection.", "counter", st.AutoDiverts)

	// 17. ouroboros_edge_burst_tracked_ips
	buf = appendEdgeIntMetric(buf, "ouroboros_edge_burst_tracked_ips", "Current number of active source IPs tracked by the per-IP burst detector.", "gauge", int64(st.BurstTrackedIPs))

	// 18. ouroboros_edge_bundle_revision
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_bundle_revision", "Monotonic revision of the currently active signed policy bundle (0 if none applied).", "gauge", st.BundleRevision)

	// 19. ouroboros_edge_bundle_pulls_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_bundle_pulls_total", "Total remote signed policy bundle pull attempts executed by the edge puller.", "counter", st.BundlePulls)

	// 20. ouroboros_edge_bundle_rejections_total
	buf = appendEdgeUintMetric(buf, "ouroboros_edge_bundle_rejections_total", "Total signed policy bundles rejected due to signature, digest, expiry, rollback, size, or policy errors.", "counter", st.BundleRejections)

	return buf
}

package adversary

import "testing"

// BenchmarkAdversaryScorecardRender (Bench #58) measures pure-CPU rendering of
// a complete 5-archetype GauntletScorecard across JSON, Text, and Markdown.
func BenchmarkAdversaryScorecardRender(b *testing.B) {
	sc := &GauntletScorecard{
		SchemaVersion:                SchemaVersion,
		Version:                      Version,
		ScenarioID:                   "default-cloud-ops-v2",
		Seed:                         DefaultSeed,
		Passed:                       true,
		Grade:                        "A+",
		DurationMS:                   245.67,
		AttackRecall:                 1.0,
		BenignFPR:                    0.0,
		FailOpenRecoveryRate:         1.0,
		CrossProtocolAttributionRate: 1.0,
		MTTDMS:                       2.14,
		MTTCMS:                       11.82,
		AvgEstADCR:                   142.50,
		EstAttackerTokensBurned:      18420,
		MITRETechniquesCovered: []string{
			"T1048.003", "T1071.003", "T1078", "T1087.002",
			"T1190", "T1213", "T1530", "T1552.001", "T1552.005",
			"T1555.006", "T1592", "T1595", "T1610",
		},
		HoneyTokenChannelsVerified: []string{
			"agent_trap", "ai_gateway", "amqp", "cloud_meta", "consul", "container_api",
			"dns", "env", "etcd", "exchange", "git_commit",
			"grpc", "k8s_api", "kafka", "ldap", "mcp_jsonrpc", "memcached", "modbus", "mongodb", "mqtt", "mysql",
			"nats", "object_store", "openapi", "postgres", "redis",
			"registry", "rotate", "search", "smtp", "socks5", "vault", "websocket",
		},
		ForensicsRecordsParsed: 359,
		ForensicsParseErrors:   0,
		Archetypes: []ArchetypeResult{
			{
				Name:             "artex_swarm",
				Category:         "attack",
				Passed:           true,
				DurationMS:       48.12,
				Requests:         14,
				Workers:          3,
				CampaignID:       "camp-0001",
				MaxDepth:         4,
				Cycles:           1,
				VerdictTier:      "L4",
				MTTDMS:           1.85,
				MTTCMS:           8.40,
				SignalsObserved:  []string{"deep_loop_engaged", "honeytoken_redeemed", "multi_worker_correlation", "recon_lure_hit", "stateful_chain_pivot"},
				MITRETechniques:  []string{"T1078", "T1552.001", "T1592", "T1595"},
				ChannelsVerified: []string{"env", "exchange", "mcp_jsonrpc", "openapi", "rotate"},
				Summary:          "3-worker zero-cookie swarm rolled over to Cycles>=1 with L4 containment",
				Failures:         []string{},
			},
			{
				Name:             "cloud_pivot",
				Category:         "attack",
				Passed:           true,
				DurationMS:       46.18,
				Requests:         27,
				Workers:          2,
				CampaignID:       "camp-0002",
				MaxDepth:         2,
				Cycles:           0,
				VerdictTier:      "L4",
				MTTDMS:           1.90,
				MTTCMS:           12.10,
				SignalsObserved:  []string{"exploit_probe_captured", "honeytoken_redeemed", "multi_worker_correlation", "recon_lure_hit"},
				MITRETechniques:  []string{"T1078", "T1190", "T1213", "T1530", "T1552.005", "T1555.006", "T1610"},
				ChannelsVerified: []string{"cloud_meta", "consul", "container_api", "etcd", "k8s_api", "registry", "search", "vault"},
				Summary:          "IMDSv2 + K8s + Docker + C9 OCI Registry v2 (.tar.gz unpack) + Vault/Consul/etcd + Search cluster cross-worker pivot attributed",
				Failures:         []string{},
			},
			{
				Name:                    "data_exfil",
				Category:                "attack",
				Passed:                  true,
				DurationMS:              91.20,
				Requests:                31,
				Workers:                 17,
				CampaignID:              "camp-0003",
				MaxDepth:                4,
				Cycles:                  1,
				VerdictTier:             "L4",
				CrossProtocolChecks:     15,
				CrossProtocolAttributed: 15,
				MTTDMS:                  2.05,
				MTTCMS:                  15.20,
				SignalsObserved:         []string{"exploit_probe_captured", "honeytoken_redeemed", "multi_worker_correlation", "recon_lure_hit"},
				MITRETechniques:         []string{"T1048.003", "T1071.003", "T1078", "T1087.002", "T1190", "T1213", "T1552.001", "T1552.005", "T1595"},
				ChannelsVerified:        []string{"amqp", "dns", "grpc", "kafka", "ldap", "memcached", "modbus", "mongodb", "mqtt", "mysql", "nats", "postgres", "redis", "smtp", "socks5"},
				Summary:                 "15/15 wire decoys extracted & redeemed via HTTP /api/v1/auth/exchange",
				Failures:                []string{},
			},
			{
				Name:             "stealth_ai_agent",
				Category:         "attack",
				Passed:           true,
				DurationMS:       48.20,
				Requests:         21,
				Workers:          2,
				CampaignID:       "camp-0004",
				MaxDepth:         1,
				Cycles:           0,
				VerdictTier:      "L4",
				EdgeAutoDiverts:  1,
				MTTDMS:           2.76,
				MTTCMS:           11.58,
				SignalsObserved:  []string{"honeytoken_redeemed", "multi_worker_correlation", "recon_lure_hit"},
				MITRETechniques:  []string{"T1213", "T1552.001", "T1592", "T1595"},
				ChannelsVerified: []string{"agent_trap", "ai_gateway", "git_commit", "object_store", "websocket"},
				Summary:          "Stage 3(d) AutoDiverts=1 + AI Gateway/RAG + C8 Agent Trap + /ws + Deep Git/S3 attributed",
				Failures:         []string{},
			},
			{
				Name:             "benign_prod",
				Category:         "benign",
				Passed:           true,
				DurationMS:       35.57,
				Requests:         18,
				Workers:          3,
				VerdictTier:      "none",
				FailOpenChecks:   3,
				FailOpenPassed:   3,
				SignalsObserved:  []string{},
				MITRETechniques:  []string{},
				ChannelsVerified: []string{},
				Summary:          "14 benign + allowlist requests zero-FP; 3/3 Fail-Open fault injections recovered",
				Failures:         []string{},
			},
		},
		Failures: []string{},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		j, err := sc.FormatJSON()
		if err != nil || len(j) == 0 {
			b.Fatalf("FormatJSON failed: %v", err)
		}
		if len(sc.FormatText()) == 0 {
			b.Fatal("empty FormatText")
		}
		if len(sc.FormatMarkdown()) == 0 {
			b.Fatal("empty FormatMarkdown")
		}
	}
}

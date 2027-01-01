package engine

import (
	"encoding/binary"
	"encoding/json"
	"math"
	"testing"
	"time"
)

func FuzzEngineAgentProfileClassifier(f *testing.F) {
	f.Add([]byte{}, "")
	f.Add([]byte{1, 3, 2, 4, 0, 2, 5, 1, 0, 50, 0, 100, 150, 200}, "")
	f.Add([]byte{2, 1, 0, 0, 0, 0, 0, 1, 7, 11, 255, 128, 0, 1, 2, 3}, "camp-0")
	f.Add([]byte{4, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0}, "camp-1")
	f.Add([]byte{3, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}, "")

	routeKinds := []string{
		"", "recon_env", "recon_git", "recon_robots", "auth_exchange",
		"mcp_tools_call", "agent_trap_card", "ai_gateway_chat", "graphql_query",
		"cloud_meta_iam", "k8s_secrets", "vault_secret_data", "consul_kv", "etcd_kv_range",
		"container_api_create", "labyrinth_s3_object", "mongo_decoy", "kafka_decoy", "socks_decoy",
		"redis_decoy", "pg_decoy", "mysql_decoy", "ssh_decoy", "grpc_decoy", "mqtt_decoy",
		"amqp_decoy", "dns_decoy", "smtp_decoy", "ws_decoy", "search_query", "decoy_404",
	}
	methods := []string{"", "GET", "POST", "MONGODB", "KAFKA", "SOCKS5", "REDIS", "SSH", "GRPC", "MQTT", "DNS"}
	paths := []string{
		"", "/", "/.env", "/.git/config", "/mcp", "/graphql", "/.well-known/agent.json",
		"/v1/chat/completions", "/latest/meta-data/iam/security-credentials/", "/v1/secret/data/x",
		"/mongodb/write", "/mongodb/find", "/mongodb/auth", "/mongodb",
		"/kafka/produce", "/kafka/fetch", "/kafka/auth", "/kafka/metadata", "/kafka",
		"/socks5/imds", "/redis/keys",
	}
	uas := []string{
		"", "curl/8.7.1", "mongo-client/spoof", "kafka-client/spoof", "socks5-client/imds", "mqtt-client/dev", "redis-client/a",
	}
	channels := []string{
		"", "env", "git", "mcp_jsonrpc", "agent_trap", "ai_gateway", "cloud_meta",
		"k8s_api", "vault", "mongodb", "kafka", "socks5", "redis", "postgres", "canary",
	}
	rules := CanonicalSignalRules()

	validArchetypes := map[string]bool{
		ArchetypeAutonomousAISwarm:    true,
		ArchetypeCloudLateralMover:    true,
		ArchetypeDataExfilWireScanner: true,
		ArchetypeAutomatedScanner:     true,
		ArchetypeOpportunisticProbe:   true,
	}

	f.Fuzz(func(t *testing.T, data []byte, filter string) {
		pos := 0
		nextByte := func() byte {
			if pos >= len(data) {
				return 0
			}
			b := data[pos]
			pos++
			return b
		}
		nextInt64 := func() int64 {
			if pos+8 > len(data) {
				v := int64(nextByte())
				return v
			}
			u := binary.LittleEndian.Uint64(data[pos : pos+8])
			pos += 8
			return int64(u)
		}

		numCamps := int(nextByte() % 6)
		base := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
		snap := Snapshot{
			At:      base,
			Started: base.Add(-time.Hour),
		}

		cids := make([]string, 0, numCamps)
		for i := 0; i < numCamps; i++ {
			cid := "camp-" + string(rune('0'+i))
			cids = append(cids, cid)
			var adcr float64
			switch nextByte() % 5 {
			case 0:
				adcr = 0
			case 1:
				adcr = float64(nextByte()) * 12.34
			case 2:
				adcr = math.NaN()
			case 3:
				adcr = math.Inf(1)
			case 4:
				adcr = math.Inf(-1)
			}
			// Exercise both negative and huge signed counter values.
			toCounter := func(b byte) int {
				switch b {
				case 255:
					return math.MaxInt
				case 254:
					return math.MinInt
				case 253:
					return -10
				default:
					return int(b)
				}
			}
			cs := CampaignSummary{
				ID:             cid,
				Start:          base.Add(-time.Duration(nextByte()) * time.Second),
				Last:           base.Add(time.Duration(nextByte()) * time.Second),
				State:          "active",
				Steps:          toCounter(nextByte()),
				Depth:          toCounter(nextByte()),
				Cycles:         toCounter(nextByte()),
				WorkerCount:    toCounter(nextByte()),
				Correlations:   toCounter(nextByte()),
				TokensIssued:   toCounter(nextByte()),
				TokensRedeemed: toCounter(nextByte()),
				Mutations:      toCounter(nextByte()),
				Probes:         toCounter(nextByte()),
				LastPath:       paths[int(nextByte())%len(paths)],
				Meter: CampaignMeter{
					EstClientTokens: uint64(nextByte()) * 1024,
					EstADCR:         adcr,
				},
				Tokens: []TokenSummary{
					{
						TokenID:       "ht-fuzz-0001",
						Channel:       channels[int(nextByte())%len(channels)],
						RedeemedCount: int(int8(nextByte())),
					},
				},
			}
			if nextByte()%2 == 0 {
				snap.Active = append(snap.Active, cs)
			} else {
				snap.Recent = append(snap.Recent, cs)
			}
		}

		numEvents := int(nextByte() % 24)
		for i := 0; i < numEvents; i++ {
			cid := ""
			if len(cids) > 0 && nextByte()%7 != 0 {
				cid = cids[int(nextByte())%len(cids)]
			} else if nextByte()%2 == 0 {
				cid = "orphan-camp"
			}
			var at time.Time
			switch nextByte() % 6 {
			case 0:
				at = time.Time{}
			case 1:
				at = base.Add(time.Duration(int8(nextByte())) * 100 * time.Millisecond)
			case 2:
				at = base.Add(time.Duration(int8(nextByte())) * 10 * time.Second)
			case 3:
				at = time.Unix(nextInt64(), 0).UTC()
			case 4:
				at = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
			case 5:
				at = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
			}
			ev := Event{
				Seq:        uint64(i + 1),
				At:         at,
				CampaignID: cid,
				WorkerID:   "wk-" + string(rune('a'+(nextByte()%4))),
				UserAgent:  uas[int(nextByte())%len(uas)],
				Method:     methods[int(nextByte())%len(methods)],
				Path:       paths[int(nextByte())%len(paths)],
				RouteKind:  routeKinds[int(nextByte())%len(routeKinds)],
				Depth:      int(int8(nextByte())),
			}
			if nextByte()%3 == 0 {
				ev.Signals = []string{rules[int(nextByte())%len(rules)]}
			}
			snap.Events = append(snap.Events, ev)
		}

		numSigs := int(nextByte() % 8)
		for i := 0; i < numSigs; i++ {
			cid := "orphan-camp"
			if len(cids) > 0 {
				cid = cids[int(nextByte())%len(cids)]
			}
			snap.Signals.Items = append(snap.Signals.Items, Signal{
				Seq:        uint64(i + 1),
				CampaignID: cid,
				Rule:       rules[int(nextByte())%len(rules)],
				Depth:      int(int8(nextByte())),
			})
		}

		rep := ClassifyAgentProfiles(snap, filter)

		if rep.SchemaVersion != AgentProfileSchemaVersion || rep.Version != OCSFProductVersion {
			t.Fatalf("invalid header: schema=%q ver=%q", rep.SchemaVersion, rep.Version)
		}
		if rep.Profiles == nil {
			t.Fatal("Profiles must never be nil")
		}
		if rep.Summary.TotalCampaigns != len(rep.Profiles) {
			t.Fatalf("TotalCampaigns=%d != len(Profiles)=%d", rep.Summary.TotalCampaigns, len(rep.Profiles))
		}
		if len(rep.Summary.ArchetypeCounts) != 5 {
			t.Fatalf("ArchetypeCounts len=%d, want 5", len(rep.Summary.ArchetypeCounts))
		}
		for k := range validArchetypes {
			if _, ok := rep.Summary.ArchetypeCounts[k]; !ok {
				t.Fatalf("missing archetype count key %q", k)
			}
		}

		autoCount := 0
		for i, p := range rep.Profiles {
			if !validArchetypes[p.Archetype] {
				t.Fatalf("invalid archetype %q", p.Archetype)
			}
			if p.AutonomyScore < 0 || p.AutonomyScore > 100 {
				t.Fatalf("AutonomyScore out of bounds: %d", p.AutonomyScore)
			}
			if p.ThreatScore < 0 || p.ThreatScore > 100 {
				t.Fatalf("ThreatScore out of bounds: %d", p.ThreatScore)
			}
			if p.Autonomous != (p.AutonomyScore >= AutonomousAgentThreshold) {
				t.Fatalf("Autonomous=%v inconsistent with AutonomyScore=%d", p.Autonomous, p.AutonomyScore)
			}
			if p.Autonomous {
				autoCount++
			}
			if p.Protocols == nil || p.EvidenceTags == nil {
				t.Fatalf("nil slices in profile %s", p.CampaignID)
			}
			for _, v := range []float64{p.CadenceMS, p.CadenceJitterMS, p.CadenceCV, p.EstADCR} {
				if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
					t.Fatalf("non-finite/negative float %v in profile %+v", v, p)
				}
			}
			if i > 0 {
				prev := rep.Profiles[i-1]
				if prev.AutonomyScore < p.AutonomyScore ||
					(prev.AutonomyScore == p.AutonomyScore && prev.ThreatScore < p.ThreatScore) ||
					(prev.AutonomyScore == p.AutonomyScore && prev.ThreatScore == p.ThreatScore && prev.CampaignID > p.CampaignID) {
					t.Fatalf("unsorted profiles at %d: %+v vs %+v", i, prev, p)
				}
			}
		}
		if autoCount != rep.Summary.AutonomousAgents {
			t.Fatalf("AutonomousAgents=%d != counted %d", rep.Summary.AutonomousAgents, autoCount)
		}
		if _, err := json.Marshal(rep); err != nil {
			t.Fatalf("json.Marshal failed (possible NaN/Inf): %v", err)
		}
	})
}

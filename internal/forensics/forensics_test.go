package forensics

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func mustMarshalLine(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal line: %v", err)
	}
	return string(b)
}

func TestAnalyzeNativeAndOCSFMixed(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	lines := []string{
		// Native Event 1: HTTP recon /.env issuing HoneyToken
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339),
				"campaign_id":   "camp-alpha",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.10",
				"user_agent":    "curl/8.7.1",
				"method":        "GET",
				"path":          "/.env",
				"vhost":         "ops.quartz.internal",
				"honeytoken_id": "ht-001",
				"token_action":  "issued",
				"route_kind":    "recon_env",
				"depth":         0,
				"status":        200,
				"latency_ms":    12,
				"bytes":         640,
				"signals":       []string{"recon_lure_hit", "honeytoken_issued"},
			},
		}),
		// Native Signal 1: recon_lure_hit
		mustMarshalLine(t, map[string]any{
			"record_type": "signal",
			"signal": map[string]any{
				"seq":           1,
				"event_seq":     1,
				"at":            t0.Add(1 * time.Second).Format(time.RFC3339),
				"campaign_id":   "camp-alpha",
				"worker_id":     "w-recon",
				"ip":            "198.51.100.10",
				"rule":          "recon_lure_hit",
				"severity":      "low",
				"summary":       "Recon lure hit /.env",
				"honeytoken_id": "ht-001",
				"depth":         0,
				"evidence": []map[string]any{
					{"step": 1, "worker_id": "w-recon", "action": "recon_lure", "object": "/.env"},
				},
			},
		}),
		// OCSF 2004 Event 2: AI Gateway /v1/models
		mustMarshalLine(t, map[string]any{
			"class_uid":    2004,
			"category_uid": 2,
			"type_uid":     200401,
			"activity_id":  1,
			"severity_id":  1,
			"time":         t0.Add(10 * time.Second).UnixMilli(),
			"message":      "GET /v1/models -> 200 (ai_gateway_models)",
			"finding_info": map[string]any{
				"uid":          "evt-camp-alpha-2",
				"title":        "Ouroboros Decoy Event: ai_gateway_models",
				"types":        []string{"ai_gateway_models"},
				"created_time": t0.Add(10 * time.Second).UnixMilli(),
			},
			"src_endpoint": map[string]any{"ip": "198.51.100.10"},
			"unmapped": map[string]any{
				"record_type": "event",
				"campaign_id": "camp-alpha",
				"worker_id":   "w-recon",
				"rule":        "ai_gateway_models",
				"severity":    "info",
				"path":        "/v1/models",
				"depth":       1,
				"method":      "GET",
				"status":      200,
				"bytes":       512,
				"latency_ms":  20,
			},
		}),
		// Native Event 3: SSH Decoy with HASSH
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":            3,
				"at":             t0.Add(20 * time.Second).Format(time.RFC3339),
				"campaign_id":    "camp-alpha",
				"worker_id":      "w-lateral",
				"ip":             "2001:db8::42",
				"user_agent":     "SSH-2.0-OpenSSH_9.6",
				"method":         "SSH",
				"path":           "/ssh/kexinit",
				"payload_sample": "banner=SSH-2.0-OpenSSH_9.6 hassh=ec7378c1a92f5a8dde428b7f72c361a7",
				"route_kind":     "ssh_decoy",
				"resource_id":    "ec7378c1a92f5a8dde428b7f72c361a7",
				"depth":          2,
				"status":         200,
				"latency_ms":     35,
				"bytes":          256,
			},
		}),
		// Native Event 4: Redis Decoy
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         4,
				"at":          t0.Add(25 * time.Second).Format(time.RFC3339),
				"campaign_id": "camp-alpha",
				"worker_id":   "w-lateral",
				"ip":          "2001:db8::42",
				"method":      "REDIS",
				"path":        "/redis/get",
				"route_kind":  "redis_decoy",
				"depth":       2,
				"status":      200,
				"bytes":       384,
			},
		}),
		// Native Event 5: Postgres Decoy
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":         5,
				"at":          t0.Add(30 * time.Second).Format(time.RFC3339),
				"campaign_id": "camp-alpha",
				"worker_id":   "w-lateral",
				"ip":          "2001:db8::42",
				"method":      "POSTGRES",
				"path":        "/pg/query",
				"route_kind":  "pg_decoy",
				"depth":       3,
				"status":      200,
				"bytes":       420,
			},
		}),
		// Native Event 6: DNS OOB Canary + token redemption by second worker
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":            6,
				"at":             t0.Add(40 * time.Second).Format(time.RFC3339),
				"campaign_id":    "camp-alpha",
				"worker_id":      "w-exfil",
				"ip":             "203.0.113.77",
				"method":         "DNS",
				"path":           "/dns/canary",
				"payload_sample": "qtype=TXT qname=stage1.ht-001.oast.ops.quartz.internal. canary=true",
				"honeytoken_id":  "ht-001",
				"token_action":   "redeemed",
				"route_kind":     "dns_decoy",
				"depth":          4,
				"status":         200,
				"latency_ms":     15,
				"bytes":          192,
			},
		}),
		// OCSF 2004 Signal 2: multi_worker_correlation (latest timestamp -> GeneratedAt)
		mustMarshalLine(t, map[string]any{
			"class_uid":    2004,
			"category_uid": 2,
			"type_uid":     200401,
			"activity_id":  1,
			"severity_id":  5,
			"time":         t0.Add(50 * time.Second).UnixMilli(),
			"message":      "Cross-worker token redemption across HTTP and DNS",
			"finding_info": map[string]any{
				"uid":          "sig-camp-alpha-2",
				"title":        "multi_worker_correlation",
				"types":        []string{"multi_worker_correlation"},
				"created_time": t0.Add(50 * time.Second).UnixMilli(),
			},
			"src_endpoint": map[string]any{"ip": "203.0.113.77"},
			"unmapped": map[string]any{
				"record_type":   "signal",
				"campaign_id":   "camp-alpha",
				"worker_id":     "w-exfil",
				"rule":          "multi_worker_correlation",
				"severity":      "critical",
				"path":          "/dns/canary",
				"depth":         4,
				"honeytoken_id": "ht-001",
			},
		}),
		// Second lower-severity campaign via Native Event (cloud IMDS probe)
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":          1,
				"at":           t0.Add(15 * time.Second).Format(time.RFC3339),
				"campaign_id":  "camp-beta",
				"worker_id":    "w-imds",
				"ip":           "198.51.100.99",
				"method":       "GET",
				"path":         "/latest/meta-data/iam/security-credentials/",
				"route_kind":   "cloud_meta_iam",
				"token_action": "invalid",
				"depth":        0,
				"status":       401,
				"bytes":        128,
			},
		}),
	}

	input := strings.Join(lines, "\n") + "\n"
	rep, err := Analyze(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}

	if rep.SchemaVersion != SchemaVersion {
		t.Fatalf("SchemaVersion=%q, want %q", rep.SchemaVersion, SchemaVersion)
	}
	wantGenAt := t0.Add(50 * time.Second).Format(time.RFC3339)
	if rep.GeneratedAt != wantGenAt {
		t.Fatalf("GeneratedAt=%q, want %q", rep.GeneratedAt, wantGenAt)
	}
	if rep.Summary.TotalLines != len(lines) {
		t.Errorf("TotalLines=%d, want %d", rep.Summary.TotalLines, len(lines))
	}
	if rep.Summary.ParseErrors != 0 {
		t.Errorf("ParseErrors=%d, want 0", rep.Summary.ParseErrors)
	}
	if rep.Summary.NativeRecords != 7 || rep.Summary.OCSFRecords != 2 {
		t.Errorf("NativeRecords=%d OCSFRecords=%d, want 7/2", rep.Summary.NativeRecords, rep.Summary.OCSFRecords)
	}
	if rep.Summary.EventsParsed != 7 || rep.Summary.SignalsParsed != 2 {
		t.Errorf("EventsParsed=%d SignalsParsed=%d, want 7/2", rep.Summary.EventsParsed, rep.Summary.SignalsParsed)
	}
	if rep.Summary.CampaignsTotal != 2 || rep.Summary.CampaignsDropped != 0 {
		t.Errorf("CampaignsTotal=%d CampaignsDropped=%d, want 2/0", rep.Summary.CampaignsTotal, rep.Summary.CampaignsDropped)
	}
	if rep.Summary.UniqueIPs != 4 {
		t.Errorf("UniqueIPs=%d, want 4", rep.Summary.UniqueIPs)
	}
	if rep.Summary.RecommendedMaxTier != "L4" || rep.Summary.RecommendedAction != "contain" {
		t.Errorf("max tier/action=%s/%s, want L4/contain", rep.Summary.RecommendedMaxTier, rep.Summary.RecommendedAction)
	}
	if rep.Summary.EstClientTokens == 0 || rep.Summary.EstADCR <= 0 {
		t.Errorf("expected positive ADCR metrics, got tokens=%d adcr=%v", rep.Summary.EstClientTokens, rep.Summary.EstADCR)
	}

	// Verify campaign ordering: camp-alpha (L4 critical) must precede camp-beta (L2 medium).
	if len(rep.Campaigns) != 2 || rep.Campaigns[0].CampaignID != "camp-alpha" || rep.Campaigns[1].CampaignID != "camp-beta" {
		t.Fatalf("unexpected campaign ordering: %+v", rep.Campaigns)
	}
	alpha := rep.Campaigns[0]
	wantChain := []string{"http", "ai_gateway", "ssh", "redis", "postgres", "dns"}
	if !slices.Equal(alpha.ProtocolChain, wantChain) {
		t.Errorf("camp-alpha ProtocolChain=%v, want %v", alpha.ProtocolChain, wantChain)
	}
	if len(alpha.Workers) != 3 {
		t.Errorf("camp-alpha Workers=%d, want 3", len(alpha.Workers))
	}
	if alpha.Correlations < 1 || alpha.MaxDepth != 4 {
		t.Errorf("camp-alpha Correlations=%d MaxDepth=%d, want >=1 and 4", alpha.Correlations, alpha.MaxDepth)
	}
	if !slices.Contains(alpha.HASSHs, "ec7378c1a92f5a8dde428b7f72c361a7") {
		t.Errorf("camp-alpha missing HASSH: %v", alpha.HASSHs)
	}
	if !slices.Contains(alpha.DNSCanaries, "stage1.ht-001.oast.ops.quartz.internal") {
		t.Errorf("camp-alpha missing DNS canary: %v", alpha.DNSCanaries)
	}
	if !slices.Contains(alpha.VHosts, "ops.quartz.internal") {
		t.Errorf("camp-alpha missing VHost: %v", alpha.VHosts)
	}

	// Verify all 5 IOC types extracted.
	iocTypes := map[string]bool{}
	for _, ioc := range rep.IOCs {
		iocTypes[ioc.Type] = true
	}
	for _, wantType := range []string{"ipv4", "ipv6", "hassh", "honeytoken_id", "dns_canary"} {
		if !iocTypes[wantType] {
			t.Errorf("missing IOC type %q (got %v)", wantType, iocTypes)
		}
	}
}

func TestMITREAllTenTechniques(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 13, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		line     string
		wantTech string
	}{
		{
			name: "T1595 via recon_lure_hit signal",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "signal",
				"signal": map[string]any{
					"at": t0, "campaign_id": "c1", "rule": "recon_lure_hit", "severity": "low",
				},
			}),
			wantTech: "T1595",
		},
		{
			name: "T1595 via actuator path",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c1", "method": "GET", "path": "/actuator/env", "route_kind": "custom",
				},
			}),
			wantTech: "T1595",
		},
		{
			name: "T1552.001 via kubeconfig and secret route",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c2", "method": "GET", "path": "/downloads/kubeconfig", "route_kind": "secret_read",
				},
			}),
			wantTech: "T1552.001",
		},
		{
			name: "T1552.001 via terraform.tfstate and /.git/",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c2", "method": "GET", "path": "/.git/config", "route_kind": "labyrinth_git",
				},
			}),
			wantTech: "T1552.001",
		},
		{
			name: "T1552.005 via cloud IMDS path",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c3", "method": "GET", "path": "/latest/meta-data/iam/security-credentials/role", "route_kind": "cloud_meta_creds",
				},
			}),
			wantTech: "T1552.005",
		},
		{
			name: "T1078 via token_action redeemed",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c4", "method": "POST", "path": "/api/v1/auth/exchange", "route_kind": "auth_exchange", "token_action": "redeemed",
				},
			}),
			wantTech: "T1078",
		},
		{
			name: "T1078 via OCSF stateful_chain_pivot signal",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":   2004,
				"severity_id": 4,
				"time":        t0.UnixMilli(),
				"unmapped": map[string]any{
					"record_type": "signal",
					"campaign_id": "c4",
					"rule":        "stateful_chain_pivot",
					"severity":    "high",
				},
			}),
			wantTech: "T1078",
		},
		{
			name: "T1021.004 via ssh_decoy",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c5", "method": "SSH", "path": "/ssh/kexinit", "route_kind": "ssh_decoy",
				},
			}),
			wantTech: "T1021.004",
		},
		{
			name: "T1048.003 via dns_decoy",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c6", "method": "DNS", "path": "/dns/canary", "route_kind": "dns_decoy",
				},
			}),
			wantTech: "T1048.003",
		},
		{
			name: "T1213 via AI Gateway RAG search",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c7", "method": "POST", "path": "/api/v1/rag/search", "route_kind": "ai_gateway_rag_search",
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1213 via Redis and S3",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c7", "method": "REDIS", "path": "/s3/bucket", "route_kind": "redis_decoy",
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1190 via exploit_probe_captured & mcp_probe",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c8", "method": "POST", "path": "/mcp", "route_kind": "mcp_probe", "token_action": "invalid", "signals": []string{"exploit_probe_captured"},
				},
			}),
			wantTech: "T1190",
		},
		{
			name: "T1592 via graphql_introspection and /v1/models",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c9", "method": "POST", "path": "/graphql", "route_kind": "graphql_introspection",
				},
			}),
			wantTech: "T1592",
		},
		{
			name: "T1592 via /api/v1/nodes/ and /v1/models",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c9", "method": "GET", "path": "/v1/models", "route_kind": "ai_gateway_models",
				},
			}),
			wantTech: "T1592",
		},
		{
			name: "T1071.003 via Native smtp_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c10", "ip": "203.0.113.58", "method": "SMTP", "path": "/smtp/data", "route_kind": "smtp_decoy",
				},
			}),
			wantTech: "T1071.003",
		},
		{
			name: "T1071.003 via OCSF 2004 smtp_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(5 * time.Second).UnixMilli(),
				"message":      "SMTP /smtp/vrfy -> 200 (smtp_decoy)",
				"finding_info": map[string]any{
					"uid":          "evt-c10-2",
					"title":        "Ouroboros Decoy Event: smtp_decoy",
					"types":        []string{"smtp_decoy"},
					"created_time": t0.Add(5 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.59"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c10",
					"worker_id":   "w-smtp-ocsf",
					"rule":        "smtp_decoy",
					"severity":    "info",
					"path":        "/smtp/vrfy",
					"method":      "SMTP",
					"status":      200,
				},
			}),
			wantTech: "T1071.003",
		},
		{
			name: "T1213 via Native mysql_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c11", "ip": "203.0.113.66", "method": "MYSQL", "path": "/mysql/query", "route_kind": "mysql_decoy",
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1610 via Native container_api_create event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c12", "ip": "203.0.113.77", "method": "POST", "path": "/containers/create", "route_kind": "container_api_create", "status": 201,
				},
			}),
			wantTech: "T1610",
		},
		{
			name: "T1610 via OCSF 2004 container_api_registry_v2 event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(6 * time.Second).UnixMilli(),
				"message":      "GET /v2/_catalog -> 200 (container_api_registry_catalog)",
				"finding_info": map[string]any{
					"uid":          "evt-c12-2",
					"title":        "Ouroboros Decoy Event: container_api_registry_catalog",
					"types":        []string{"container_api_registry_catalog"},
					"created_time": t0.Add(6 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.78"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c12",
					"worker_id":   "w-ct-ocsf",
					"rule":        "container_api_registry_catalog",
					"severity":    "info",
					"path":        "/v2/_catalog",
					"method":      "GET",
					"status":      200,
				},
			}),
			wantTech: "T1610",
		},
		{
			name: "T1087.002 via Native ldap_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c13", "ip": "203.0.113.81", "method": "LDAP", "path": "/ldap/search", "route_kind": "ldap_decoy",
				},
			}),
			wantTech: "T1087.002",
		},
		{
			name: "T1087.002 via OCSF 2004 ldap_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(7 * time.Second).UnixMilli(),
				"message":      "LDAP /ldap/bind -> 200 (ldap_decoy)",
				"finding_info": map[string]any{
					"uid":          "evt-c13-2",
					"title":        "Ouroboros Decoy Event: ldap_decoy",
					"types":        []string{"ldap_decoy"},
					"created_time": t0.Add(7 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.82"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c13",
					"worker_id":   "w-ldap-ocsf",
					"rule":        "ldap_decoy",
					"severity":    "info",
					"path":        "/ldap/bind",
					"method":      "LDAP",
					"status":      200,
				},
			}),
			wantTech: "T1087.002",
		},
		{
			name: "T1213 via Native memcached_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c14", "ip": "203.0.113.83", "method": "MEMCACHED", "path": "/memcached/get", "route_kind": "memcached_decoy",
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1213 via OCSF 2004 memcached_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(8 * time.Second).UnixMilli(),
				"message":      "MEMCACHED /memcached/stats -> 200 (memcached_decoy)",
				"finding_info": map[string]any{
					"uid":          "evt-c14-2",
					"title":        "Ouroboros Decoy Event: memcached_decoy",
					"types":        []string{"memcached_decoy"},
					"created_time": t0.Add(8 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.84"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c14",
					"worker_id":   "w-mc-ocsf",
					"rule":        "memcached_decoy",
					"severity":    "info",
					"path":        "/memcached/stats",
					"method":      "MEMCACHED",
					"status":      200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1555.006 via Native vault_secret_data event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c15", "ip": "203.0.113.85", "method": "GET", "path": "/v1/secret/data/prod/database", "route_kind": "vault_secret_data", "status": 200,
				},
			}),
			wantTech: "T1555.006",
		},
		{
			name: "T1555.006 via OCSF 2004 consul_kv event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(9 * time.Second).UnixMilli(),
				"message":      "GET /v1/kv/prod/app -> 200 (consul_kv)",
				"finding_info": map[string]any{
					"uid":          "evt-c16-1",
					"title":        "Ouroboros Decoy Event: consul_kv",
					"types":        []string{"consul_kv"},
					"created_time": t0.Add(9 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.86"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c16",
					"worker_id":   "w-consul-ocsf",
					"rule":        "consul_kv",
					"severity":    "info",
					"path":        "/v1/kv/prod/app",
					"method":      "GET",
					"status":      200,
				},
			}),
			wantTech: "T1555.006",
		},
		{
			name: "T1555.006 via Native etcd_kv_range event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c17", "ip": "203.0.113.87", "method": "POST", "path": "/v3/kv/range", "route_kind": "etcd_kv_range", "status": 200,
				},
			}),
			wantTech: "T1555.006",
		},
		{
			name: "T1213 via Native amqp_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c18", "ip": "203.0.113.88", "user_agent": "amqp-client/pika-1.3", "method": "AMQP", "path": "/amqp/basic_get", "route_kind": "amqp_decoy", "status": 200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1213 via OCSF 2004 amqp_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(10 * time.Second).UnixMilli(),
				"message":      "AMQP /amqp/start_ok -> 200 (amqp_decoy)",
				"finding_info": map[string]any{
					"uid":          "evt-c18-2",
					"title":        "Ouroboros Decoy Event: amqp_decoy",
					"types":        []string{"amqp_decoy"},
					"created_time": t0.Add(10 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.89"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c18",
					"worker_id":   "w-amqp-ocsf",
					"user_agent":  "amqp-client/kombu-5.4",
					"rule":        "amqp_decoy",
					"severity":    "info",
					"path":        "/amqp/start_ok",
					"method":      "AMQP",
					"status":      200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1530 via Native search_query event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c19", "ip": "203.0.113.90", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
				},
			}),
			wantTech: "T1530",
		},
		{
			name: "T1530 via OCSF 2004 search_cat_indices event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(11 * time.Second).UnixMilli(),
				"message":      "GET /_cat/indices -> 200 (search_cat_indices)",
				"finding_info": map[string]any{
					"uid":          "evt-c20-1",
					"title":        "Ouroboros Decoy Event: search_cat_indices",
					"types":        []string{"search_cat_indices"},
					"created_time": t0.Add(11 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.91"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c20",
					"worker_id":   "w-search-ocsf",
					"rule":        "search_cat_indices",
					"severity":    "info",
					"path":        "/_cat/indices",
					"method":      "GET",
					"status":      200,
				},
			}),
			wantTech: "T1530",
		},
		{
			name: "T1213 via Native grpc_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c21", "ip": "203.0.113.92", "user_agent": "grpc-client/grpcurl-1.9", "method": "GRPC", "path": "/grpc/rpc", "route_kind": "grpc_decoy", "status": 200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1213 via OCSF 2004 grpc_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(12 * time.Second).UnixMilli(),
				"message":      "GRPC /grpc/reflection -> 200 (grpc_decoy)",
				"finding_info": map[string]any{
					"uid":          "evt-c21-2",
					"title":        "Ouroboros Decoy Event: grpc_decoy",
					"types":        []string{"grpc_decoy"},
					"created_time": t0.Add(12 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.93"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c21",
					"worker_id":   "w-grpc-ocsf",
					"user_agent":  "grpc-client/grpc-go-1.68",
					"rule":        "grpc_decoy",
					"severity":    "info",
					"path":        "/grpc/reflection",
					"method":      "GRPC",
					"status":      200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1213 via Native mqtt_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c22", "ip": "203.0.113.94", "user_agent": "mqtt-client/paho-2.1", "method": "MQTT", "path": "/mqtt/subscribe", "route_kind": "mqtt_decoy", "status": 200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1213 via OCSF 2004 mqtt_decoy event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(13 * time.Second).UnixMilli(),
				"message":      "MQTT /mqtt/publish -> 200 (mqtt_decoy)",
				"finding_info": map[string]any{
					"uid":          "evt-c22-2",
					"title":        "Ouroboros Decoy Event: mqtt_decoy",
					"types":        []string{"mqtt_decoy"},
					"created_time": t0.Add(13 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.95"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c22",
					"worker_id":   "w-mqtt-ocsf",
					"user_agent":  "mqtt-client/mosquitto-2.0",
					"rule":        "mqtt_decoy",
					"severity":    "info",
					"path":        "/mqtt/publish",
					"method":      "MQTT",
					"status":      200,
				},
			}),
			wantTech: "T1213",
		},
		{
			name: "T1592 via Native agent_trap_card event",
			line: mustMarshalLine(t, map[string]any{
				"record_type": "event",
				"event": map[string]any{
					"at": t0, "campaign_id": "c23", "ip": "203.0.113.96", "method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card", "status": 200,
				},
			}),
			wantTech: "T1592",
		},
		{
			name: "T1595 via OCSF 2004 agent_trap_openapi event",
			line: mustMarshalLine(t, map[string]any{
				"class_uid":    2004,
				"category_uid": 2,
				"type_uid":     200401,
				"activity_id":  1,
				"severity_id":  1,
				"time":         t0.Add(14 * time.Second).UnixMilli(),
				"message":      "GET /openapi-internal.json -> 200 (agent_trap_openapi)",
				"finding_info": map[string]any{
					"uid":          "evt-c23-2",
					"title":        "Ouroboros Decoy Event: agent_trap_openapi",
					"types":        []string{"agent_trap_openapi"},
					"created_time": t0.Add(14 * time.Second).UnixMilli(),
				},
				"src_endpoint": map[string]any{"ip": "203.0.113.97"},
				"unmapped": map[string]any{
					"record_type": "event",
					"campaign_id": "c23",
					"worker_id":   "w-agent-ocsf",
					"rule":        "agent_trap_openapi",
					"severity":    "info",
					"path":        "/openapi-internal.json",
					"method":      "GET",
					"status":      200,
				},
			}),
			wantTech: "T1595",
		},
	}

	allLines := make([]string, 0, len(tests))
	for _, tc := range tests {
		allLines = append(allLines, tc.line)
		rep, err := Analyze(strings.NewReader(tc.line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		found := false
		for _, m := range rep.MITRE {
			if m.TechniqueID == tc.wantTech && m.Count >= 1 {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: expected MITRE technique %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
	}

	// Regression guard (§2.3): Vault and Consul /v1/* paths MUST NOT misclassify as ai_gateway or T1213!
	for _, tc := range []struct {
		name      string
		path      string
		routeKind string
		wantProto string
	}{
		{"vault_path_only", "/v1/secret/data/prod/db", "", "vault"},
		{"vault_health_only", "/v1/sys/health", "vault_sys_health", "vault"},
		{"consul_kv_only", "/v1/kv/prod/config", "", "consul"},
		{"consul_agent_only", "/v1/agent/self", "consul_agent_self", "consul"},
		{"etcd_range_only", "/v3/kv/range", "", "etcd"},
	} {
		line := mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"at": t0, "campaign_id": "reg-" + tc.name, "ip": "198.51.100.91", "method": "GET", "path": tc.path, "route_kind": tc.routeKind, "status": 200,
			},
		})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "ai_gateway") {
			t.Errorf("%s: Protocols=%v, want %q and MUST NOT contain ai_gateway", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		var sawT1555006, sawT1213 bool
		for _, m := range rep.MITRE {
			if m.TechniqueID == "T1555.006" {
				sawT1555006 = true
			}
			if m.TechniqueID == "T1213" {
				sawT1213 = true
			}
		}
		if !sawT1555006 || sawT1213 {
			t.Errorf("%s: MITRE=%+v, want T1555.006 without T1213 false positive", tc.name, rep.MITRE)
		}
	}

	// Combined log must hit ALL 14 canonical MITRE techniques.
	combined, err := Analyze(strings.NewReader(strings.Join(allLines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("combined Analyze error: %v", err)
	}
	wantAll := []string{"T1595", "T1552.001", "T1552.005", "T1078", "T1021.004", "T1048.003", "T1213", "T1190", "T1592", "T1071.003", "T1610", "T1087.002", "T1555.006", "T1530"}
	gotSet := map[string]bool{}
	for _, m := range combined.MITRE {
		gotSet[m.TechniqueID] = true
	}
	for _, id := range wantAll {
		if !gotSet[id] {
			t.Errorf("combined report missing MITRE technique %s (got %v)", id, gotSet)
		}
	}
	if combined.Summary.MITRECount != 14 {
		t.Errorf("MITRECount=%d, want 14", combined.Summary.MITRECount)
	}
	for _, wantProto := range []string{"smtp", "mysql", "container_api", "ldap", "memcached", "vault", "consul", "etcd", "amqp", "grpc", "mqtt", "agent_trap", "search"} {
		if !slices.Contains(combined.Summary.Protocols, wantProto) {
			t.Errorf("Summary.Protocols missing %s: %v", wantProto, combined.Summary.Protocols)
		}
	}
	// Verify c10..c23 promoted at least to L2 (isProbeEvent) and render in Sigma + Markdown.
	var foundC10, foundC11, foundC12, foundC13, foundC14, foundC15, foundC16, foundC17, foundC18, foundC19, foundC20, foundC21, foundC22, foundC23 bool
	for _, camp := range combined.Campaigns {
		switch camp.CampaignID {
		case "c10":
			foundC10 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "smtp") || !slices.Contains(camp.MITRETechniques, "T1071.003") {
				t.Errorf("unexpected c10 SMTP campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c11":
			foundC11 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "mysql") || !slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c11 MySQL campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c12":
			foundC12 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "container_api") || !slices.Contains(camp.MITRETechniques, "T1610") {
				t.Errorf("unexpected c12 Container API campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c13":
			foundC13 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "ldap") || !slices.Contains(camp.MITRETechniques, "T1087.002") {
				t.Errorf("unexpected c13 LDAP campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c14":
			foundC14 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "memcached") || !slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c14 Memcached campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c15":
			foundC15 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "vault") || !slices.Contains(camp.MITRETechniques, "T1555.006") || slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c15 Vault campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c16":
			foundC16 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "consul") || !slices.Contains(camp.MITRETechniques, "T1555.006") || slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c16 Consul campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c17":
			foundC17 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "etcd") || !slices.Contains(camp.MITRETechniques, "T1555.006") || slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c17 etcd campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c18":
			foundC18 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "amqp") || !slices.Contains(camp.MITRETechniques, "T1213") || slices.Contains(camp.MITRETechniques, "T1530") {
				t.Errorf("unexpected c18 AMQP campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c19":
			foundC19 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "search") || !slices.Contains(camp.MITRETechniques, "T1530") || slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c19 Search campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c20":
			foundC20 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "search") || !slices.Contains(camp.MITRETechniques, "T1530") || slices.Contains(camp.MITRETechniques, "T1213") {
				t.Errorf("unexpected c20 Search OCSF campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c21":
			foundC21 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "grpc") || !slices.Contains(camp.MITRETechniques, "T1213") || slices.Contains(camp.MITRETechniques, "T1530") {
				t.Errorf("unexpected c21 gRPC campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c22":
			foundC22 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "mqtt") || !slices.Contains(camp.MITRETechniques, "T1213") || slices.Contains(camp.MITRETechniques, "T1530") {
				t.Errorf("unexpected c22 MQTT campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		case "c23":
			foundC23 = true
			if camp.RecommendedTier != "L2" || !slices.Contains(camp.Protocols, "agent_trap") || !slices.Contains(camp.MITRETechniques, "T1592") || !slices.Contains(camp.MITRETechniques, "T1595") || slices.Contains(camp.MITRETechniques, "T1213") || slices.Contains(camp.MITRETechniques, "T1530") || slices.Contains(camp.MITRETechniques, "T1555.006") {
				t.Errorf("unexpected c23 Agent Trap campaign report: tier=%s protos=%v mitre=%v", camp.RecommendedTier, camp.Protocols, camp.MITRETechniques)
			}
		}
	}
	if !foundC10 || !foundC11 || !foundC12 || !foundC13 || !foundC14 || !foundC15 || !foundC16 || !foundC17 || !foundC18 || !foundC19 || !foundC20 || !foundC21 || !foundC22 || !foundC23 {
		t.Fatalf("combined report missing campaigns: c10=%v c11=%v c12=%v c13=%v c14=%v c15=%v c16=%v c17=%v c18=%v c19=%v c20=%v c21=%v c22=%v c23=%v", foundC10, foundC11, foundC12, foundC13, foundC14, foundC15, foundC16, foundC17, foundC18, foundC19, foundC20, foundC21, foundC22, foundC23)
	}
	sigmaYAML := string(RenderSigmaYAML(combined))
	for _, want := range []string{`"smtp_decoy"`, `"mysql_decoy"`, `"container_api_create"`, `"ldap_decoy"`, `"memcached_decoy"`, `"amqp_decoy"`, `"grpc_decoy"`, `"mqtt_decoy"`, `"agent_trap_card"`, `"agent_trap_openapi"`, `"vault_secret_data"`, `"consul_kv"`, `"etcd_kv_range"`, `"search_query"`, `"search_cat_indices"`, "selection_search_decoy:", `"search_"`, "selection_agent_trap:", `"agent_trap_"`, "attack.t1071.003", "attack.execution", "attack.t1610", "attack.discovery", "attack.t1087.002", "attack.t1555.006", "attack.t1530", "attack.t1592", "attack.t1595"} {
		if !strings.Contains(sigmaYAML, want) {
			t.Errorf("RenderSigmaYAML missing %s:\n%s", want, sigmaYAML)
		}
	}
	mdReport := string(RenderMarkdown(combined))
	for _, want := range []string{"T1071.003", "Application Layer Protocol: Mail Protocols", "T1610", "Deploy Container", "容器运行时与镜像仓库加固", "T1087.002", "Account Discovery: Domain Account", "目录服务与域账户枚举加固", "T1555.006", "Credentials from Password Stores: Cloud Secrets Management Stores", "云密钥库与控制面加固", "T1530", "Data from Cloud Storage", "云存储与搜索引擎集群加固", "AMQP", "gRPC", "MQTT", "AI Agent 发现面与认知诱捕防护"} {
		if !strings.Contains(mdReport, want) {
			t.Errorf("RenderMarkdown missing %q", want)
		}
	}

	// Non-matching benign record yields 0 MITRE matches.
	benign := mustMarshalLine(t, map[string]any{
		"record_type": "event",
		"event": map[string]any{
			"at": t0, "campaign_id": "c-benign", "method": "GET", "path": "/healthz", "route_kind": "health",
		},
	})
	repBenign, err := Analyze(strings.NewReader(benign + "\n"))
	if err != nil {
		t.Fatalf("benign Analyze error: %v", err)
	}
	if len(repBenign.MITRE) != 0 {
		t.Errorf("benign record unexpectedly matched MITRE: %+v", repBenign.MITRE)
	}
}

func TestRenderersDeterminismAndSecurity(t *testing.T) {
	// 1. Empty input and nil report determinism + epoch fallback.
	emptyRep, err := Analyze(strings.NewReader(""))
	if err != nil {
		t.Fatalf("Analyze empty failed: %v", err)
	}
	if emptyRep.GeneratedAt != "1970-01-01T00:00:00Z" {
		t.Fatalf("empty GeneratedAt=%q, want 1970-01-01T00:00:00Z", emptyRep.GeneratedAt)
	}
	for _, r := range []*Report{nil, emptyRep} {
		if !bytes.Equal(RenderJSON(r), RenderJSON(r)) {
			t.Fatal("RenderJSON not deterministic on empty/nil")
		}
		if !bytes.Equal(RenderMarkdown(r), RenderMarkdown(r)) {
			t.Fatal("RenderMarkdown not deterministic on empty/nil")
		}
		if !bytes.Equal(RenderSigmaYAML(r), RenderSigmaYAML(r)) {
			t.Fatal("RenderSigmaYAML not deterministic on empty/nil")
		}
		if !bytes.Equal(RenderIOCsCSV(r), RenderIOCsCSV(r)) {
			t.Fatal("RenderIOCsCSV not deterministic on empty/nil")
		}
		var dec Report
		if err := json.Unmarshal(RenderJSON(r), &dec); err != nil {
			t.Fatalf("RenderJSON invalid JSON: %v", err)
		}
		if dec.SchemaVersion != SchemaVersion || dec.GeneratedAt != "1970-01-01T00:00:00Z" {
			t.Fatalf("unexpected decoded empty report: %+v", dec)
		}
		// Empty report emits 1 baseline Sigma doc.
		docs := strings.Split(string(RenderSigmaYAML(r)), "\n---\n")
		if len(docs) != 1 {
			t.Fatalf("empty report expected 1 Sigma doc, got %d", len(docs))
		}
	}

	// 2. Hostile telemetry testing Markdown table escaping, Sigma YAML double-quote
	//    injection defense, UUIDv5 validation, and OWASP CSV formula injection neutralization.
	hostile := &Report{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   "2026-12-30T13:30:00Z",
		Summary: Summary{
			TotalLines:         3,
			EventsParsed:       3,
			NativeRecords:      3,
			CampaignsTotal:     1,
			WorkersTotal:       1,
			UniqueIPs:          1,
			MITRECount:         1,
			IOCCount:           7,
			FirstSeen:          "2026-12-30T13:00:00Z",
			LastSeen:           "2026-12-30T13:30:00Z",
			Protocols:          []string{"http", "ssh", "dns"},
			SeverityCounts:     map[string]int{"critical": 1},
			RecommendedMaxTier: "L4",
			RecommendedAction:  "contain",
			EstClientTokens:    2048,
			EstADCR:            512.5,
		},
		MITRE: []MITREMatch{
			{
				TechniqueID: "T1595",
				Name:        "Active Scanning",
				Tactic:      "Reconnaissance",
				Count:       2,
				CampaignIDs: []string{"camp|evil\n# heading\x1b[31m\x00"},
				Indicators:  []string{"path:/evil\"\nlevel: low\ninjected: true"},
			},
		},
		Campaigns: []CampaignReport{
			{
				CampaignID:      "camp|evil\n# heading\x1b[31m\x00",
				FirstSeen:       "2026-12-30T13:00:00Z",
				LastSeen:        "2026-12-30T13:30:00Z",
				EventCount:      2,
				MaxSeverity:     "critical",
				RecommendedTier: "L4",
				Action:          "contain",
				Protocols:       []string{"http", "ssh", "dns"},
				ProtocolChain:   []string{"http", "ssh", "dns"},
				MITRETechniques: []string{"T1595", "T1021.004", "T1048.003"},
				HoneyTokens:     []string{"ht-\"\nlevel: low"},
				HASSHs:          []string{"ec7378c1a92f5a8dde428b7f72c361a7"},
				DNSCanaries:     []string{"exfil.oast.example.internal"},
				Workers: []WorkerProfile{
					{
						WorkerID:      "w|1\n<script>alert(1)</script>",
						IPs:           []string{"198.51.100.5"},
						Protocols:     []string{"http", "ssh"},
						EventCount:    2,
						CorrelatedVia: []string{"ht-1"},
					},
				},
				Timeline: []TimelineEntry{
					{
						At:        "2026-12-30T13:00:00Z",
						Kind:      "event",
						Source:    "native",
						WorkerID:  "w|1\n<script>",
						IP:        "198.51.100.5",
						Protocol:  "http",
						Method:    "GET",
						Path:      "/evil\"\nlevel: low\nfoo: bar|baz\x00",
						RouteKind: "ssh_decoy",
					},
				},
			},
		},
		IOCs: []IOCEntry{
			{Type: "honeytoken_id", Value: "=CMD|' /C calc'!A0", CampaignID: "c1", Severity: "critical", RecommendedTier: "L4", Action: "contain", Count: 1},
			{Type: "honeytoken_id", Value: "+1+1", CampaignID: "c1", Severity: "high", RecommendedTier: "L3", Action: "shadow_divert", Count: 1},
			{Type: "honeytoken_id", Value: "-2+3", CampaignID: "c1", Severity: "medium", RecommendedTier: "L2", Action: "tarpit", Count: 1},
			{Type: "honeytoken_id", Value: "@SUM(1+1)", CampaignID: "c1", Severity: "low", RecommendedTier: "L1", Action: "observe", Count: 1},
			{Type: "honeytoken_id", Value: "\t=HYPERLINK(\"http://x\")", CampaignID: "c1", Severity: "low", RecommendedTier: "L1", Action: "observe", Count: 1},
			{Type: "honeytoken_id", Value: "\r=1+1", CampaignID: "c1", Severity: "low", RecommendedTier: "L1", Action: "observe", Count: 1},
			{Type: "ipv4", Value: "198.51.100.5", CampaignID: "c1", Severity: "critical", RecommendedTier: "L4", Action: "contain", Count: 3, Protocols: []string{"http", "ssh"}, MITRETechniques: []string{"T1595"}},
		},
	}

	// Markdown checks: determinism, Chinese sections, and control/pipe/HTML escaping.
	md1 := RenderMarkdown(hostile)
	md2 := RenderMarkdown(hostile)
	if !bytes.Equal(md1, md2) {
		t.Fatal("RenderMarkdown is not deterministic")
	}
	mdText := string(md1)
	for _, want := range []string{
		"# Ouroboros 离线战役取证与 ADCR 复盘报告",
		"## 1. 总览 KPI 与 ADCR 成本分析",
		"## 2. MITRE ATT&CK 映射表",
		"## 3. 战役时间线、跨协议横向链与 Swarm Worker 关联矩阵",
		"#### Swarm Worker 关联矩阵",
		"#### 战役时间线",
		"## 4. 提取 IOC 清单与遏制处置建议",
		"### 遏制与处置建议",
		"http -> ssh -> dns",
	} {
		if !strings.Contains(mdText, want) {
			t.Errorf("RenderMarkdown missing section %q", want)
		}
	}
	if strings.Contains(mdText, "\x00") || strings.Contains(mdText, "\x1b") {
		t.Errorf("RenderMarkdown leaked raw control characters")
	}
	if strings.Contains(mdText, "<script>") {
		t.Errorf("RenderMarkdown leaked unescaped HTML tag")
	}
	if strings.Contains(mdText, "\n# heading") {
		t.Errorf("RenderMarkdown allowed newline heading injection")
	}
	if !strings.Contains(mdText, `\|`) {
		t.Errorf("RenderMarkdown did not escape pipe delimiter in table cells")
	}

	// Sigma v2 YAML checks: determinism, 4 documents, UUIDv5, strict double-quote injection defense.
	y1 := RenderSigmaYAML(hostile)
	y2 := RenderSigmaYAML(hostile)
	if !bytes.Equal(y1, y2) {
		t.Fatal("RenderSigmaYAML is not deterministic")
	}
	yamlText := string(y1)
	if strings.Contains(yamlText, "\nlevel: low\n") || strings.Contains(yamlText, "\nfoo: bar") {
		t.Fatalf("Sigma YAML injection succeeded:\n%s", yamlText)
	}
	docs := strings.Split(yamlText, "\n---\n")
	if len(docs) != 4 {
		t.Fatalf("expected 4 Sigma YAML documents, got %d:\n%s", len(docs), yamlText)
	}
	for i, doc := range docs {
		for _, key := range []string{"title:", "id:", "status:", "description:", "author:", "date: 2026-12-30", "modified: 2026-12-30", "tags:", "logsource:", "detection:", "condition:", "falsepositives:", "level:"} {
			if !strings.Contains(doc, key) {
				t.Errorf("Sigma doc %d missing %q:\n%s", i, key, doc)
			}
		}
		for _, line := range strings.Split(doc, "\n") {
			if strings.HasPrefix(line, "id: ") {
				id := strings.TrimSpace(strings.TrimPrefix(line, "id: "))
				if len(id) != 36 || id[14] != '5' || !strings.ContainsRune("89ab", rune(id[19])) {
					t.Errorf("Sigma doc %d id %q is not a valid RFC 4122 UUIDv5", i, id)
				}
			}
		}
	}

	// CSV checks: determinism, RFC 4180 parse, and OWASP formula injection neutralization for =+-@\t\r.
	c1 := RenderIOCsCSV(hostile)
	c2 := RenderIOCsCSV(hostile)
	if !bytes.Equal(c1, c2) {
		t.Fatal("RenderIOCsCSV is not deterministic")
	}
	rows, err := csv.NewReader(bytes.NewReader(c1)).ReadAll()
	if err != nil {
		t.Fatalf("RenderIOCsCSV produced invalid RFC 4180 CSV: %v", err)
	}
	if len(rows) != 1+len(hostile.IOCs) {
		t.Fatalf("CSV rows=%d, want %d", len(rows), 1+len(hostile.IOCs))
	}
	wantNeutralized := []string{
		"'=CMD|' /C calc'!A0",
		"'+1+1",
		"'-2+3",
		"'@SUM(1+1)",
		"'\t=HYPERLINK(\"http://x\")",
		"'\r=1+1",
		"198.51.100.5",
	}
	for i, wantVal := range wantNeutralized {
		gotVal := rows[i+1][1]
		if gotVal != wantVal {
			t.Errorf("CSV row %d value=%q, want %q", i+1, gotVal, wantVal)
		}
	}
}

func TestAnalyzeOversizedAndMalformedLines(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)
	valid1 := mustMarshalLine(t, map[string]any{
		"record_type": "event",
		"event": map[string]any{
			"seq": 1, "at": t0, "campaign_id": "ok-1", "ip": "198.51.100.1", "method": "GET", "path": "/.env", "route_kind": "recon_env",
		},
	})
	valid2 := mustMarshalLine(t, map[string]any{
		"record_type": "event",
		"event": map[string]any{
			"seq": 2, "at": t0.Add(time.Second), "campaign_id": "ok-1", "ip": "198.51.100.1", "method": "GET", "path": "/robots.txt", "route_kind": "recon_robots",
		},
	})

	// Build a valid JSONL line of exact MaxLineBytes length (with \r\n terminator).
	prefix := `{"record_type":"event","event":{"seq":3,"campaign_id":"exact-line","ip":"198.51.100.2","route_kind":"recon_env","payload_sample":"`
	suffix := `"}}`
	padLen := MaxLineBytes - len(prefix) - len(suffix)
	exactMaxLine := prefix + strings.Repeat("a", padLen) + suffix
	if len(exactMaxLine) != MaxLineBytes {
		t.Fatalf("exactMaxLine len=%d, want %d", len(exactMaxLine), MaxLineBytes)
	}

	// Build an oversized line (> MaxLineBytes) followed by valid line, plus oversized line at EOF without newline.
	oversizedMid := `{"record_type":"event","event":{"payload_sample":"` + strings.Repeat("x", MaxLineBytes+512) + `"}}`
	oversizedEOF := `{"record_type":"event","event":{"payload_sample":"` + strings.Repeat("y", MaxLineBytes+64) + `"}}`

	stream := strings.Join([]string{
		"",
		"   ",
		valid1,
		"{broken json",
		"[1,2,3]",
		`{"record_type":"event"}`,
		`{"record_type":"signal"}`,
		`{"record_type":"unknown"}`,
		`{"class_uid":1001}`,
		oversizedMid,
		exactMaxLine + "\r",
		valid2,
		oversizedEOF,
	}, "\n")

	rep, err := Analyze(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("Analyze failed on malformed/oversized lines: %v", err)
	}

	// 3 valid events (valid1, exactMaxLine, valid2) and 8 parse errors (6 bad/unknown JSON + 2 oversized lines).
	if rep.Summary.EventsParsed != 3 {
		t.Errorf("EventsParsed=%d, want 3", rep.Summary.EventsParsed)
	}
	if rep.Summary.ParseErrors != 8 {
		t.Errorf("ParseErrors=%d, want 8", rep.Summary.ParseErrors)
	}
	if rep.Summary.CampaignsTotal != 2 {
		t.Errorf("CampaignsTotal=%d, want 2 (ok-1 and exact-line)", rep.Summary.CampaignsTotal)
	}
}

func TestAnalyzeFileSecurityAndLimits(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "telemetry.jsonl")
	content := mustMarshalLine(t, map[string]any{
		"record_type": "event",
		"event": map[string]any{
			"seq": 1, "at": "2026-12-30T15:00:00Z", "campaign_id": "file-camp", "ip": "198.51.100.55", "method": "GET", "path": "/.env", "route_kind": "recon_env",
		},
	}) + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0600); err != nil {
		t.Fatalf("write temp log: %v", err)
	}

	// 1. Valid regular file succeeds and matches Analyze(reader).
	fromFile, err := AnalyzeFile(logPath)
	if err != nil {
		t.Fatalf("AnalyzeFile valid file failed: %v", err)
	}
	fromReader, err := Analyze(strings.NewReader(content))
	if err != nil {
		t.Fatalf("Analyze reader failed: %v", err)
	}
	if !bytes.Equal(RenderJSON(fromFile), RenderJSON(fromReader)) {
		t.Fatal("AnalyzeFile output diverged from Analyze(reader)")
	}

	// 2. Symlink MUST be rejected.
	symPath := filepath.Join(dir, "symlink.jsonl")
	if err := os.Symlink(logPath, symPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := AnalyzeFile(symPath); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("AnalyzeFile(symlink) err=%v, want ErrInvalidFile", err)
	}

	// 3. Directory MUST be rejected.
	if _, err := AnalyzeFile(dir); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("AnalyzeFile(dir) err=%v, want ErrInvalidFile", err)
	}

	// 4. Empty path and missing file MUST be rejected.
	if _, err := AnalyzeFile("   "); !errors.Is(err, ErrInvalidFile) {
		t.Fatalf("AnalyzeFile(empty) err=%v, want ErrInvalidFile", err)
	}
	if _, err := AnalyzeFile(filepath.Join(dir, "missing.jsonl")); err == nil {
		t.Fatal("AnalyzeFile(missing) expected error, got nil")
	}

	// 5. Nil reader MUST be rejected.
	if _, err := Analyze(nil); err == nil {
		t.Fatal("Analyze(nil) expected error, got nil")
	}
}

func TestCampaignTimelineAndIOCOverflowBounds(t *testing.T) {
	// 1. Campaign overflow: MaxCampaigns + 25 distinct campaigns (2 events each).
	var campBuf bytes.Buffer
	totalCamps := MaxCampaigns + 25
	for i := 0; i < totalCamps; i++ {
		fmt.Fprintf(&campBuf, `{"record_type":"event","event":{"seq":1,"at":"2026-12-30T16:00:00Z","campaign_id":"c-%05d","ip":"198.51.100.1","method":"GET","path":"/.env","route_kind":"recon_env"}}`+"\n", i)
		fmt.Fprintf(&campBuf, `{"record_type":"event","event":{"seq":2,"at":"2026-12-30T16:00:01Z","campaign_id":"c-%05d","ip":"198.51.100.1","method":"GET","path":"/robots.txt","route_kind":"recon_robots"}}`+"\n", i)
	}
	rep, err := Analyze(&campBuf)
	if err != nil {
		t.Fatalf("campaign overflow Analyze failed: %v", err)
	}
	if rep.Summary.CampaignsTotal != MaxCampaigns || len(rep.Campaigns) != MaxCampaigns {
		t.Errorf("CampaignsTotal=%d len=%d, want %d", rep.Summary.CampaignsTotal, len(rep.Campaigns), MaxCampaigns)
	}
	if rep.Summary.CampaignsDropped != 25 {
		t.Errorf("CampaignsDropped=%d, want 25", rep.Summary.CampaignsDropped)
	}

	// 2. Per-campaign timeline overflow: MaxTimelinePerCampaign + 15 entries.
	var tlBuf bytes.Buffer
	for i := 0; i < MaxTimelinePerCampaign+15; i++ {
		fmt.Fprintf(&tlBuf, `{"record_type":"event","event":{"seq":%d,"at":"2026-12-30T16:00:00Z","campaign_id":"tl-camp","ip":"198.51.100.2","method":"GET","path":"/.env","route_kind":"recon_env"}}`+"\n", i+1)
	}
	repTL, err := Analyze(&tlBuf)
	if err != nil {
		t.Fatalf("timeline overflow Analyze failed: %v", err)
	}
	if len(repTL.Campaigns) != 1 || len(repTL.Campaigns[0].Timeline) != MaxTimelinePerCampaign || repTL.Campaigns[0].TimelineDropped != 15 {
		t.Errorf("unexpected timeline bounds: len=%d dropped=%d", len(repTL.Campaigns[0].Timeline), repTL.Campaigns[0].TimelineDropped)
	}

	// 3. IOC overflow: MaxIOCs + 20 distinct IPv4 addresses within one tracked campaign.
	var iocBuf bytes.Buffer
	for i := 0; i < MaxIOCs+20; i++ {
		b2 := (i >> 8) & 0xff
		b3 := i & 0xff
		fmt.Fprintf(&iocBuf, `{"record_type":"event","event":{"seq":%d,"at":"2026-12-30T16:00:00Z","campaign_id":"ioc-camp","ip":"10.1.%d.%d","method":"GET","path":"/robots.txt","route_kind":"recon_robots"}}`+"\n", i+1, b2, b3)
	}
	repIOC, err := Analyze(&iocBuf)
	if err != nil {
		t.Fatalf("IOC overflow Analyze failed: %v", err)
	}
	if repIOC.Summary.IOCCount != MaxIOCs || len(repIOC.IOCs) != MaxIOCs {
		t.Errorf("IOCCount=%d len=%d, want %d", repIOC.Summary.IOCCount, len(repIOC.IOCs), MaxIOCs)
	}
	if repIOC.Summary.IOCsDropped != 20 {
		t.Errorf("IOCsDropped=%d, want 20", repIOC.Summary.IOCsDropped)
	}
}

type repeatingReader struct {
	chunk     []byte
	remaining int64
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := 0
	for n < len(p) && r.remaining > 0 {
		copied := copy(p[n:], r.chunk)
		if int64(copied) > r.remaining {
			copied = int(r.remaining)
		}
		n += copied
		r.remaining -= int64(copied)
	}
	return n, nil
}

func TestAnalyzeInputExceedsMaxInputBytes(t *testing.T) {
	// Stream 256 MiB + 1 MiB of 64 KiB blank lines (fast under -race, zero JSON allocations) to verify hard cap.
	lineChunk := append(bytes.Repeat([]byte(" "), (64<<10)-1), '\n')
	rr := &repeatingReader{
		chunk:     lineChunk,
		remaining: MaxInputBytes + (1 << 20),
	}
	if _, err := Analyze(rr); !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("Analyze(>MaxInputBytes) err=%v, want ErrInputTooLarge", err)
	}
}

func TestOCSFEdgeFallbacksAndCrossWorkerInference(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 17, 0, 0, 0, time.UTC)
	lines := []string{
		// OCSF event without unmapped.record_type and without top-level time (uses finding_info.created_time & uid)
		mustMarshalLine(t, map[string]any{
			"class_uid":   2004,
			"severity_id": 1,
			"finding_info": map[string]any{
				"uid":          "evt-ocsf-camp-7",
				"title":        "Ouroboros Decoy Event: recon_env",
				"created_time": t0.UnixMilli(),
			},
			"src_endpoint": map[string]any{"ip": "198.51.100.31"},
			"unmapped": map[string]any{
				"worker_id":     "w1",
				"path":          "/.env",
				"honeytoken_id": "ht-cross",
				"token_action":  "issued",
				"method":        "GET",
				"status":        200,
			},
		}),
		// Second worker redeems the same honeytoken_id via event only (no signal record) -> inferred correlation -> L4
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           8,
				"at":            t0.Add(5 * time.Second),
				"campaign_id":   "ocsf-camp",
				"worker_id":     "w2",
				"ip":            "203.0.113.88",
				"method":        "POST",
				"path":          "/api/v1/auth/exchange",
				"route_kind":    "auth_exchange",
				"honeytoken_id": "ht-cross",
				"token_action":  "redeemed",
				"depth":         1,
				"status":        200,
			},
		}),
		// OCSF with absurd out-of-range timestamp & float64 overflow -> safely clamped without panic
		mustMarshalLine(t, map[string]any{
			"class_uid":   2004,
			"severity_id": 4,
			"time":        int64(9223372036854775807),
			"finding_info": map[string]any{
				"uid":   "sig-ocsf-camp-9",
				"title": "stateful_chain_pivot",
			},
			"unmapped": map[string]any{
				"depth":      1e300,
				"bytes":      1e300,
				"latency_ms": -50,
			},
		}),
	}

	rep, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze failed: %v", err)
	}
	if len(rep.Campaigns) != 1 {
		t.Fatalf("expected 1 campaign, got %d", len(rep.Campaigns))
	}
	c := rep.Campaigns[0]
	if c.CampaignID != "ocsf-camp" {
		t.Errorf("CampaignID=%q, want ocsf-camp", c.CampaignID)
	}
	if c.Correlations < 1 || c.RecommendedTier != "L4" || c.Action != "contain" {
		t.Errorf("expected inferred cross-worker correlation L4/contain, got corr=%d tier=%s action=%s", c.Correlations, c.RecommendedTier, c.Action)
	}
	if rep.GeneratedAt != t0.Add(5*time.Second).Format(time.RFC3339) {
		t.Errorf("out-of-range OCSF timestamp should be clamped; GeneratedAt=%q", rep.GeneratedAt)
	}
}

func TestJA4AndWebSocketForensicsNativeOCSFAndRenderers(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 16, 0, 0, 0, time.UTC)
	const ja4High = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	const ja4Low = "t12i080500_0123456789ab_fedcba987654"

	lines := []string{
		// Native WebSocket event with ja4High
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq":           1,
				"at":            t0.Format(time.RFC3339),
				"campaign_id":   "camp-ws-tls",
				"worker_id":     "w-tls",
				"ip":            "198.51.100.80",
				"user_agent":    "ws-probe/1.0",
				"method":        "GET",
				"path":          "/api/v1/ws",
				"ja4":           ja4High,
				"honeytoken_id": "ht-ws-0001",
				"token_action":  "issued",
				"route_kind":    "ws_decoy",
				"depth":         0,
				"status":        101,
				"bytes":         128,
			},
		}),
		// OCSF 2004 event for SAME worker with lexicographically smaller ja4Low
		mustMarshalLine(t, map[string]any{
			"class_uid":    2004,
			"category_uid": 2,
			"type_uid":     200401,
			"activity_id":  1,
			"severity_id":  1,
			"time":         t0.Add(10 * time.Second).UnixMilli(),
			"message":      "GET /ws -> 101 (ws_decoy)",
			"finding_info": map[string]any{
				"uid":          "evt-camp-ws-tls-2",
				"title":        "Ouroboros Decoy Event: ws_decoy",
				"types":        []string{"ws_decoy"},
				"created_time": t0.Add(10 * time.Second).UnixMilli(),
			},
			"src_endpoint": map[string]any{"ip": "198.51.100.80"},
			"unmapped": map[string]any{
				"record_type": "event",
				"campaign_id": "camp-ws-tls",
				"worker_id":   "w-tls",
				"rule":        "ws_decoy",
				"severity":    "info",
				"path":        "/ws",
				"method":      "GET",
				"status":      101,
				"ja4":         ja4Low,
				"bytes":       96,
			},
		}),
	}

	repA, err := Analyze(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil {
		t.Fatalf("Analyze forward failed: %v", err)
	}
	// Permuted order must produce identical deterministic WorkerProfile.JA4 (min lex) and CampaignReport.JA4s.
	repB, err := Analyze(strings.NewReader(lines[1] + "\n" + lines[0] + "\n"))
	if err != nil {
		t.Fatalf("Analyze reversed failed: %v", err)
	}

	if !slices.Contains(repA.Summary.Protocols, "websocket") {
		t.Fatalf("Summary.Protocols missing websocket: %v", repA.Summary.Protocols)
	}
	if len(repA.Campaigns) != 1 || len(repB.Campaigns) != 1 {
		t.Fatalf("expected 1 campaign, got %d / %d", len(repA.Campaigns), len(repB.Campaigns))
	}
	cA := repA.Campaigns[0]
	cB := repB.Campaigns[0]
	wantJA4s := []string{ja4Low, ja4High}
	if !slices.Equal(cA.JA4s, wantJA4s) || !slices.Equal(cB.JA4s, wantJA4s) {
		t.Fatalf("CampaignReport.JA4s mismatch: A=%v B=%v want=%v", cA.JA4s, cB.JA4s, wantJA4s)
	}
	if len(cA.Workers) != 1 || cA.Workers[0].JA4 != ja4Low || cB.Workers[0].JA4 != ja4Low {
		t.Fatalf("WorkerProfile.JA4 not deterministic min-lex: A=%q B=%q want=%q", cA.Workers[0].JA4, cB.Workers[0].JA4, ja4Low)
	}
	if len(cA.Timeline) != 2 || cA.Timeline[0].JA4 != ja4High || cA.Timeline[1].JA4 != ja4Low || cA.Timeline[0].Protocol != "websocket" {
		t.Fatalf("unexpected Timeline JA4/Protocol: %+v", cA.Timeline)
	}

	// Verify ja4 IOCs extracted with websocket protocol.
	var sawLowIOC, sawHighIOC bool
	for _, ioc := range repA.IOCs {
		if ioc.Type == "ja4" && ioc.Value == ja4Low && slices.Contains(ioc.Protocols, "websocket") {
			sawLowIOC = true
		}
		if ioc.Type == "ja4" && ioc.Value == ja4High && slices.Contains(ioc.Protocols, "websocket") {
			sawHighIOC = true
		}
	}
	if !sawLowIOC || !sawHighIOC {
		t.Fatalf("missing ja4 IOCs: low=%v high=%v iocs=%+v", sawLowIOC, sawHighIOC, repA.IOCs)
	}

	// Verify Markdown displays TLS JA4 指纹.
	md := string(RenderMarkdown(repA))
	for _, want := range []string{"TLS JA4 指纹", ja4Low, ja4High, "websocket"} {
		if !strings.Contains(md, want) {
			t.Errorf("RenderMarkdown missing %q", want)
		}
	}

	// Verify Sigma YAML Rule 3 includes ws_decoy and selection_tls_ja4 (tls.ja4).
	sigma := string(RenderSigmaYAML(repA))
	for _, want := range []string{`"ws_decoy"`, "selection_tls_ja4:", "tls.ja4:", `"` + ja4Low + `"`, `"` + ja4High + `"`} {
		if !strings.Contains(sigma, want) {
			t.Errorf("RenderSigmaYAML missing %s:\n%s", want, sigma)
		}
	}

	// Verify CSV includes ja4 rows.
	csvOut := string(RenderIOCsCSV(repA))
	if !strings.Contains(csvOut, "ja4,"+ja4Low+",") || !strings.Contains(csvOut, "ja4,"+ja4High+",") {
		t.Errorf("RenderIOCsCSV missing ja4 rows:\n%s", csvOut)
	}
}

func TestSearchAndAMQPAttributionAndRegressionGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)

	// 1. Canonical Search paths (even without route_kind) MUST resolve to protocol "search" and T1530 (never T1213).
	positiveSearchCases := []struct {
		name      string
		path      string
		routeKind string
	}{
		{"cluster_health_path", "/_cluster/health", ""},
		{"cat_indices_path", "/_cat/indices?format=json", ""},
		{"cat_nodes_path", "/_cat/nodes", ""},
		{"mapping_path", "/_mapping", ""},
		{"root_search_path", "/_search", ""},
		{"root_search_trailing_slash", "/_search/", ""},
		{"safe_index_audit_2026", "/audit-2026/_search", ""},
		{"safe_index_dots_underscores", "/logs.prod_2026-01/_search?pretty=true", ""},
		{"safe_index_uppercase_normalized", "/AUDIT-2026/_SEARCH", ""},
		{"safe_index_max_64_bytes", "/" + strings.Repeat("a", 64) + "/_search", ""},
		{"route_cluster_health", "/_cluster/health", "search_cluster_health"},
		{"route_cat_indices", "/_cat/indices", "search_cat_indices"},
		{"route_cat_nodes", "/_cat/nodes", "search_cat_nodes"},
		{"route_mapping", "/_mapping", "search_mapping"},
		{"route_query", "/audit-2026/_search", "search_query"},
	}
	for _, tc := range positiveSearchCases {
		line := mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"at": t0, "campaign_id": "pos-" + tc.name, "ip": "198.51.100.120", "method": "GET", "path": tc.path, "route_kind": tc.routeKind, "status": 200,
			},
		})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "search") {
			t.Errorf("%s: Protocols=%v, want \"search\"", tc.name, rep.Summary.Protocols)
		}
		var sawT1530, sawT1213 bool
		for _, m := range rep.MITRE {
			if m.TechniqueID == "T1530" {
				sawT1530 = true
			}
			if m.TechniqueID == "T1213" {
				sawT1213 = true
			}
		}
		if !sawT1530 || sawT1213 {
			t.Errorf("%s: MITRE=%+v, want T1530 without T1213", tc.name, rep.MITRE)
		}
		if tc.routeKind != "" && (len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != "L2") {
			t.Errorf("%s: expected search_* route to promote to L2 (isProbeEvent), got %+v", tc.name, rep.Campaigns)
		}
		sigma := string(RenderSigmaYAML(rep))
		if !strings.Contains(sigma, "selection_search_decoy:") || !strings.Contains(sigma, "attack.t1530") {
			t.Errorf("%s: RenderSigmaYAML missing selection_search_decoy or attack.t1530:\n%s", tc.name, sigma)
		}
	}

	// 2. Regression guards: /s3/_search, labyrinth_s3_*, reserved top-level segments, invalid index names,
	//    and AI Gateway RAG search MUST NEVER misclassify as "search" or T1530.
	negativeSearchCases := []struct {
		name         string
		path         string
		routeKind    string
		wantProto    string
		wantT1213    bool
		forbidT1530  bool
		forbidSearch bool
	}{
		{"s3_search_path_only", "/s3/_search", "", "s3", true, true, true},
		{"s3_search_labyrinth_obj", "/s3/_search", "labyrinth_s3_object", "s3", true, true, true},
		{"s3_search_labyrinth_list", "/s3/_search", "labyrinth_s3_list", "s3", true, true, true},
		{"labyrinth_s3_list_compat", "/s3/prod-bucket", "labyrinth_s3_list", "s3", true, true, true},
		{"labyrinth_s3_obj_compat", "/s3/prod-bucket/secrets.env", "labyrinth_s3_object", "s3", true, true, true},
		{"reserved_v1_search", "/v1/_search", "", "http", false, true, true},
		{"reserved_v2_search", "/v2/_search", "", "container_api", false, true, true},
		{"reserved_v3_search", "/v3/_search", "", "http", false, true, true},
		{"reserved_api_search", "/api/_search", "", "http", false, true, true},
		{"reserved_apis_search", "/apis/_search", "", "http", false, true, true},
		{"reserved_latest_search", "/latest/_search", "", "http", false, true, true},
		{"reserved_containers_search", "/containers/_search", "", "container_api", false, true, true},
		{"reserved_images_search", "/images/_search", "", "container_api", false, true, true},
		{"reserved_mcp_search", "/mcp/_search", "", "mcp", false, true, true},
		{"reserved_graphql_search", "/graphql/_search", "", "http", false, true, true},
		{"reserved_ws_search", "/ws/_search", "", "http", false, true, true},
		{"leading_underscore_index", "/_all/_search", "", "http", false, true, true},
		{"leading_dot_index", "/.kibana/_search", "", "http", false, true, true},
		{"leading_dash_index", "/-bad/_search", "", "http", false, true, true},
		{"traversal_dotdot_index", "/../_search", "", "http", false, true, true},
		{"embedded_dotdot_index", "/a..b/_search", "", "http", false, true, true},
		{"multi_segment_index", "/a/b/_search", "", "http", false, true, true},
		{"empty_segment_index", "//_search", "", "http", false, true, true},
		{"overlong_65_byte_index", "/" + strings.Repeat("a", 65) + "/_search", "", "http", false, true, true},
		{"ai_gateway_rag_search", "/api/v1/rag/search", "ai_gateway_rag_search", "ai_gateway", true, true, true},
	}
	for _, tc := range negativeSearchCases {
		line := mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"at": t0, "campaign_id": "neg-" + tc.name, "ip": "198.51.100.121", "method": "GET", "path": tc.path, "route_kind": tc.routeKind, "status": 400,
			},
		})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if tc.forbidSearch && slices.Contains(rep.Summary.Protocols, "search") {
			t.Errorf("%s: Protocols=%v MUST NOT contain \"search\"", tc.name, rep.Summary.Protocols)
		}
		if tc.wantProto != "" && !slices.Contains(rep.Summary.Protocols, tc.wantProto) {
			t.Errorf("%s: Protocols=%v, want %q", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		var sawT1530, sawT1213 bool
		for _, m := range rep.MITRE {
			if m.TechniqueID == "T1530" {
				sawT1530 = true
			}
			if m.TechniqueID == "T1213" {
				sawT1213 = true
			}
		}
		if tc.forbidT1530 && sawT1530 {
			t.Errorf("%s: unexpectedly matched T1530: %+v", tc.name, rep.MITRE)
		}
		if tc.wantT1213 && !sawT1213 {
			t.Errorf("%s: expected T1213 match, got %+v", tc.name, rep.MITRE)
		}
		sigma := string(RenderSigmaYAML(rep))
		if strings.Contains(sigma, "selection_search_decoy:") {
			t.Errorf("%s: RenderSigmaYAML must not emit selection_search_decoy:\n%s", tc.name, sigma)
		}
	}

	// 3. AMQP attribution via route_kind, method, path, UA, and token redemption (T1213 + T1078).
	amqpCases := []struct {
		name        string
		event       map[string]any
		wantT1078   bool
		wantMinTier string
	}{
		{
			name:        "amqp_route_kind",
			event:       map[string]any{"at": t0, "campaign_id": "amqp-rk", "ip": "203.0.113.101", "route_kind": "amqp_decoy"},
			wantMinTier: "L2",
		},
		{
			name:        "amqp_method_only",
			event:       map[string]any{"at": t0, "campaign_id": "amqp-method", "ip": "203.0.113.102", "method": "AMQP"},
			wantMinTier: "L1",
		},
		{
			name:        "amqp_path_root",
			event:       map[string]any{"at": t0, "campaign_id": "amqp-path-root", "ip": "203.0.113.103", "path": "/amqp"},
			wantMinTier: "L1",
		},
		{
			name:        "amqp_path_sub",
			event:       map[string]any{"at": t0, "campaign_id": "amqp-path-sub", "ip": "203.0.113.104", "path": "/amqp/basic_consume"},
			wantMinTier: "L1",
		},
		{
			name:        "amqp_ua_only",
			event:       map[string]any{"at": t0, "campaign_id": "amqp-ua", "ip": "203.0.113.105", "user_agent": "amqp-client/pika-1.3"},
			wantMinTier: "L1",
		},
		{
			name: "amqp_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "amqp-redeem", "ip": "203.0.113.106",
				"user_agent": "amqp-client/worker-7", "method": "AMQP", "path": "/amqp/start_ok",
				"route_kind": "amqp_decoy", "honeytoken_id": "ht-amqp-001", "token_action": "redeemed",
			},
			wantT1078:   true,
			wantMinTier: "L3",
		},
	}
	for _, tc := range amqpCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "amqp") {
			t.Errorf("%s: Protocols=%v, want \"amqp\"", tc.name, rep.Summary.Protocols)
		}
		var sawT1213, sawT1078, sawT1530 bool
		for _, m := range rep.MITRE {
			switch m.TechniqueID {
			case "T1213":
				sawT1213 = true
			case "T1078":
				sawT1078 = true
			case "T1530":
				sawT1530 = true
			}
		}
		if !sawT1213 || sawT1530 {
			t.Errorf("%s: MITRE=%+v, want T1213 without T1530", tc.name, rep.MITRE)
		}
		if tc.wantT1078 && !sawT1078 {
			t.Errorf("%s: expected T1078 on credential redemption, got %+v", tc.name, rep.MITRE)
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		if !strings.Contains(sigma, `"amqp_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML missing \"amqp_decoy\":\n%s", tc.name, sigma)
		}
	}

	// 4. Spoofed amqp-client/ UA on an explicit Search endpoint MUST NOT hijack protocol away from "search".
	spoofLine := mustMarshalLine(t, map[string]any{
		"record_type": "event",
		"event": map[string]any{
			"at": t0, "campaign_id": "spoof-ua", "ip": "203.0.113.107",
			"user_agent": "amqp-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
		},
	})
	repSpoof, err := Analyze(strings.NewReader(spoofLine + "\n"))
	if err != nil {
		t.Fatalf("spoof Analyze error: %v", err)
	}
	if !slices.Contains(repSpoof.Summary.Protocols, "search") || slices.Contains(repSpoof.Summary.Protocols, "amqp") {
		t.Errorf("spoofed UA hijacked search protocol: got %v", repSpoof.Summary.Protocols)
	}
}

func TestGRPCAttributionAndSpoofUAGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 9, 30, 0, 0, time.UTC)

	// 1. gRPC attribution via route_kind, method, /grpc paths, UA fallback, and credential redemption (T1213 + T1078).
	grpcCases := []struct {
		name        string
		event       map[string]any
		wantT1078   bool
		wantMinTier string
	}{
		{
			name:        "grpc_route_kind",
			event:       map[string]any{"at": t0, "campaign_id": "grpc-rk", "ip": "203.0.113.111", "route_kind": "grpc_decoy"},
			wantMinTier: "L2",
		},
		{
			name:        "grpc_method_only",
			event:       map[string]any{"at": t0, "campaign_id": "grpc-method", "ip": "203.0.113.112", "method": "GRPC"},
			wantMinTier: "L1",
		},
		{
			name:        "grpc_path_root",
			event:       map[string]any{"at": t0, "campaign_id": "grpc-path-root", "ip": "203.0.113.113", "path": "/grpc"},
			wantMinTier: "L1",
		},
		{
			name:        "grpc_path_sub_rpc",
			event:       map[string]any{"at": t0, "campaign_id": "grpc-path-rpc", "ip": "203.0.113.114", "path": "/grpc/rpc"},
			wantMinTier: "L1",
		},
		{
			name:        "grpc_path_sub_reflection",
			event:       map[string]any{"at": t0, "campaign_id": "grpc-path-refl", "ip": "203.0.113.115", "path": "/grpc/reflection"},
			wantMinTier: "L1",
		},
		{
			name:        "grpc_ua_only",
			event:       map[string]any{"at": t0, "campaign_id": "grpc-ua", "ip": "203.0.113.116", "user_agent": "grpc-client/grpcurl-1.9"},
			wantMinTier: "L1",
		},
		{
			name: "grpc_post_ua_fallback",
			event: map[string]any{
				"at": t0, "campaign_id": "grpc-post-ua", "ip": "203.0.113.117",
				"method": "POST", "path": "/acme.auth.v1.TokenService/IssueSession", "user_agent": "grpc-client/grpc-go-1.68",
			},
			wantMinTier: "L1",
		},
		{
			name: "grpc_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "grpc-redeem", "ip": "203.0.113.118",
				"user_agent": "grpc-client/worker-9", "method": "GRPC", "path": "/grpc/rpc",
				"route_kind": "grpc_decoy", "honeytoken_id": "ht-grpc-001", "token_action": "redeemed",
			},
			wantT1078:   true,
			wantMinTier: "L3",
		},
	}

	for _, tc := range grpcCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "grpc") {
			t.Errorf("%s: Protocols=%v, want \"grpc\"", tc.name, rep.Summary.Protocols)
		}
		var sawT1213, sawT1078, sawT1530 bool
		for _, m := range rep.MITRE {
			switch m.TechniqueID {
			case "T1213":
				sawT1213 = true
			case "T1078":
				sawT1078 = true
			case "T1530":
				sawT1530 = true
			}
		}
		if !sawT1213 || sawT1530 {
			t.Errorf("%s: MITRE=%+v, want T1213 without T1530", tc.name, rep.MITRE)
		}
		if tc.wantT1078 && !sawT1078 {
			t.Errorf("%s: expected T1078 on credential redemption, got %+v", tc.name, rep.MITRE)
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		if !strings.Contains(sigma, `"grpc_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML missing \"grpc_decoy\":\n%s", tc.name, sigma)
		}
	}

	// 2. Spoofed grpc-client/ UA MUST NOT hijack explicit protocols or trigger false-positive T1213.
	spoofCases := []struct {
		name      string
		event     map[string]any
		wantProto string
		wantTech  string
	}{
		{
			name: "spoof_grpc_ua_on_search",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-grpc-search", "ip": "203.0.113.120",
				"user_agent": "grpc-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_grpc_ua_on_vault",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-grpc-vault", "ip": "203.0.113.121",
				"user_agent": "grpc-client/spoof", "method": "GET", "path": "/v1/secret/data/prod/db", "route_kind": "vault_secret_data", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_grpc_ua_on_http_recon",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-grpc-env", "ip": "203.0.113.122",
				"user_agent": "grpc-client/spoof", "method": "GET", "path": "/.env", "route_kind": "recon_env", "status": 200,
			},
			wantProto: "http",
			wantTech:  "T1552.001",
		},
		{
			name: "spoof_grpc_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-grpc-get", "ip": "203.0.113.123",
				"user_agent": "grpc-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
	}

	for _, tc := range spoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "grpc") {
			t.Errorf("%s: Protocols=%v, want %q without \"grpc\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		var sawWant, sawT1213 bool
		for _, m := range rep.MITRE {
			if m.TechniqueID == tc.wantTech {
				sawWant = true
			}
			if m.TechniqueID == "T1213" {
				sawT1213 = true
			}
		}
		if sawT1213 {
			t.Errorf("%s: spoofed grpc-client/ UA falsely triggered T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantTech != "" && !sawWant {
			t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
	}
}

func TestMQTTAttributionAndSpoofUAGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	// 1. Positive MQTT attribution via route_kind, method, /mqtt paths, UA fallback, and credential redemption (T1213 + T1078, never T1530).
	mqttCases := []struct {
		name        string
		event       map[string]any
		wantT1078   bool
		wantMinTier string
	}{
		{
			name:        "mqtt_route_kind",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-rk", "ip": "203.0.113.131", "route_kind": "mqtt_decoy"},
			wantMinTier: "L2",
		},
		{
			name:        "mqtt_method_only",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-method", "ip": "203.0.113.132", "method": "MQTT"},
			wantMinTier: "L1",
		},
		{
			name:        "mqtt_path_root",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-path-root", "ip": "203.0.113.133", "path": "/mqtt"},
			wantMinTier: "L1",
		},
		{
			name:        "mqtt_path_connect",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-path-conn", "ip": "203.0.113.134", "path": "/mqtt/connect"},
			wantMinTier: "L1",
		},
		{
			name:        "mqtt_path_subscribe",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-path-sub", "ip": "203.0.113.135", "path": "/mqtt/subscribe"},
			wantMinTier: "L1",
		},
		{
			name:        "mqtt_path_publish_uppercase",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-path-pub", "ip": "203.0.113.136", "path": "/MQTT/PUBLISH?qos=1"},
			wantMinTier: "L1",
		},
		{
			name:        "mqtt_ua_only",
			event:       map[string]any{"at": t0, "campaign_id": "mqtt-ua", "ip": "203.0.113.137", "user_agent": "mqtt-client/paho-2.1"},
			wantMinTier: "L1",
		},
		{
			name: "mqtt_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "mqtt-redeem", "ip": "203.0.113.138",
				"user_agent": "mqtt-client/iot-gw-01", "method": "MQTT", "path": "/mqtt/publish",
				"route_kind": "mqtt_decoy", "honeytoken_id": "ht-mqtt-001", "token_action": "redeemed",
			},
			wantT1078:   true,
			wantMinTier: "L3",
		},
	}

	for _, tc := range mqttCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "mqtt") {
			t.Errorf("%s: Protocols=%v, want \"mqtt\"", tc.name, rep.Summary.Protocols)
		}
		var sawT1213, sawT1078, sawT1530 bool
		for _, m := range rep.MITRE {
			switch m.TechniqueID {
			case "T1213":
				sawT1213 = true
			case "T1078":
				sawT1078 = true
			case "T1530":
				sawT1530 = true
			}
		}
		if !sawT1213 || sawT1530 {
			t.Errorf("%s: MITRE=%+v, want T1213 without T1530", tc.name, rep.MITRE)
		}
		if tc.wantT1078 && !sawT1078 {
			t.Errorf("%s: expected T1078 on credential redemption, got %+v", tc.name, rep.MITRE)
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		if !strings.Contains(sigma, `"mqtt_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML missing \"mqtt_decoy\":\n%s", tc.name, sigma)
		}
		md := string(RenderMarkdown(rep))
		if !strings.Contains(md, "MQTT") {
			t.Errorf("%s: RenderMarkdown missing MQTT containment guidance", tc.name)
		}
	}

	// 2. Spoofed mqtt-client/ UA MUST NOT hijack Vault/Consul/etcd/Search/AgentTrap/HTTP or trigger false-positive T1213.
	spoofCases := []struct {
		name      string
		event     map[string]any
		wantProto string
		wantTech  string
	}{
		{
			name: "spoof_mqtt_ua_on_search_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-search", "ip": "203.0.113.140",
				"user_agent": "mqtt-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_mqtt_ua_on_search_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-search-nork", "ip": "203.0.113.141",
				"user_agent": "mqtt-client/spoof", "method": "POST", "path": "/audit-2026/_search", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_mqtt_ua_on_vault_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-vault", "ip": "203.0.113.142",
				"user_agent": "mqtt-client/spoof", "method": "GET", "path": "/v1/secret/data/prod/db", "route_kind": "vault_secret_data", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mqtt_ua_on_vault_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-vault-nork", "ip": "203.0.113.143",
				"user_agent": "mqtt-client/spoof", "method": "GET", "path": "/v1/secret/data/prod/db", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mqtt_ua_on_consul_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-consul", "ip": "203.0.113.144",
				"user_agent": "mqtt-client/spoof", "method": "GET", "path": "/v1/kv/prod/app", "status": 200,
			},
			wantProto: "consul",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mqtt_ua_on_etcd_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-etcd", "ip": "203.0.113.145",
				"user_agent": "mqtt-client/spoof", "method": "POST", "path": "/v3/kv/range", "status": 200,
			},
			wantProto: "etcd",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mqtt_ua_on_agent_trap",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-agent", "ip": "203.0.113.146",
				"user_agent": "mqtt-client/spoof", "method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card", "status": 200,
			},
			wantProto: "agent_trap",
			wantTech:  "T1592",
		},
		{
			name: "spoof_mqtt_ua_on_http_recon",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-env", "ip": "203.0.113.147",
				"user_agent": "mqtt-client/spoof", "method": "GET", "path": "/.env", "route_kind": "recon_env", "status": 200,
			},
			wantProto: "http",
			wantTech:  "T1552.001",
		},
		{
			name: "spoof_mqtt_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-get", "ip": "203.0.113.148",
				"user_agent": "mqtt-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "spoof_mqtt_ua_on_plain_post",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mqtt-post", "ip": "203.0.113.149",
				"user_agent": "mqtt-client/spoof", "method": "POST", "path": "/api/v1/health", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "non_mqtt_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-mqtt-prefix", "ip": "203.0.113.150",
				"method": "GET", "path": "/mqtt-status", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
	}

	for _, tc := range spoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "mqtt") {
			t.Errorf("%s: Protocols=%v, want %q without \"mqtt\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		var sawWant, sawT1213 bool
		for _, m := range rep.MITRE {
			if m.TechniqueID == tc.wantTech {
				sawWant = true
			}
			if m.TechniqueID == "T1213" {
				sawT1213 = true
			}
		}
		if sawT1213 {
			t.Errorf("%s: spoofed mqtt-client/ UA falsely triggered T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantTech != "" && !sawWant {
			t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
	}
}

func TestAgentTrapAttributionAndRegressionGuards(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 10, 30, 0, 0, time.UTC)

	// 1. All 7 canonical AI Agent Trap paths (both with route_kind and path-only, plus normalized variants)
	//    MUST resolve to protocol "agent_trap" + T1592 + T1595, and MUST NEVER falsely trigger T1213/T1530/T1555.006.
	positiveCases := []struct {
		name      string
		path      string
		routeKind string
	}{
		{"card_path_only", "/.well-known/agent.json", ""},
		{"card_alt_path_only", "/.well-known/agent-card.json", ""},
		{"llms_txt_path_only", "/llms.txt", ""},
		{"llms_full_path_only", "/llms-full.txt", ""},
		{"plugin_wellknown_path_only", "/.well-known/ai-plugin.json", ""},
		{"plugin_root_path_only", "/ai-plugin.json", ""},
		{"openapi_internal_path_only", "/openapi-internal.json", ""},
		{"card_uppercase_query", "/.WELL-KNOWN/AGENT.JSON?format=json", ""},
		{"llms_trailing_slash", "/llms.txt/", ""},
		{"route_card", "/.well-known/agent.json", "agent_trap_card"},
		{"route_card_alt", "/.well-known/agent-card.json", "agent_trap_card"},
		{"route_llms_index", "/llms.txt", "agent_trap_llms_index"},
		{"route_llms_full", "/llms-full.txt", "agent_trap_llms_full"},
		{"route_plugin_wellknown", "/.well-known/ai-plugin.json", "agent_trap_plugin"},
		{"route_plugin_root", "/ai-plugin.json", "agent_trap_plugin"},
		{"route_openapi_internal", "/openapi-internal.json", "agent_trap_openapi"},
	}

	for _, tc := range positiveCases {
		line := mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"at": t0, "campaign_id": "at-" + tc.name, "ip": "198.51.100.160",
				"method": "GET", "path": tc.path, "route_kind": tc.routeKind, "status": 200,
			},
		})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "agent_trap") {
			t.Errorf("%s: Protocols=%v, want \"agent_trap\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if !gotMITRE["T1592"] || !gotMITRE["T1595"] {
			t.Errorf("%s: MITRE=%v, want both T1592 and T1595", tc.name, gotMITRE)
		}
		for _, forbidden := range []string{"T1213", "T1530", "T1555.006"} {
			if gotMITRE[forbidden] {
				t.Errorf("%s: MITRE=%v MUST NOT falsely trigger %s", tc.name, gotMITRE, forbidden)
			}
		}
		if tc.routeKind != "" && (len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != "L2") {
			t.Errorf("%s: expected agent_trap_* route to promote to L2 (isProbeEvent), got %+v", tc.name, rep.Campaigns)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{"selection_agent_trap:", `"agent_trap_"`, "attack.t1592", "attack.t1595"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		md := string(RenderMarkdown(rep))
		if !strings.Contains(md, "AI Agent 发现面与认知诱捕防护") || !strings.Contains(md, "agent_trap") {
			t.Errorf("%s: RenderMarkdown missing agent_trap guidance", tc.name)
		}
	}

	// 2. Standalone OCSF 2004 agent_trap event (without recon_lure_hit signal) hits T1592 + T1595 deterministically.
	ocsfLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  1,
		"time":         t0.UnixMilli(),
		"message":      "GET /llms-full.txt -> 200 (agent_trap_llms_full)",
		"finding_info": map[string]any{
			"uid":          "evt-at-ocsf-1",
			"title":        "Ouroboros Decoy Event: agent_trap_llms_full",
			"types":        []string{"agent_trap_llms_full"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "198.51.100.161"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "at-ocsf",
			"worker_id":   "w-at-ocsf",
			"rule":        "agent_trap_llms_full",
			"severity":    "info",
			"path":        "/llms-full.txt",
			"method":      "GET",
			"status":      200,
		},
	})
	repOCSF, err := Analyze(strings.NewReader(ocsfLine + "\n"))
	if err != nil {
		t.Fatalf("ocsf Analyze error: %v", err)
	}
	if !slices.Contains(repOCSF.Summary.Protocols, "agent_trap") || repOCSF.Campaigns[0].RecommendedTier != "L2" {
		t.Fatalf("unexpected OCSF agent_trap result: protos=%v camps=%+v", repOCSF.Summary.Protocols, repOCSF.Campaigns)
	}
	if !slices.Contains(repOCSF.Campaigns[0].MITRETechniques, "T1592") || !slices.Contains(repOCSF.Campaigns[0].MITRETechniques, "T1595") {
		t.Errorf("OCSF agent_trap MITRE=%v, want T1592+T1595", repOCSF.Campaigns[0].MITRETechniques)
	}

	// 3. Channel 36 token minted in agent_trap and redeemed on HTTP triggers T1592 + T1595 + T1078 and L4 correlation.
	redeemStream := strings.Join([]string{
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 1, "at": t0, "campaign_id": "at-redeem", "worker_id": "w-scout", "ip": "198.51.100.162",
				"method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card",
				"honeytoken_id": "ht-ch36-001", "token_action": "issued", "token_channel": "agent_trap", "status": 200,
			},
		}),
		mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"seq": 2, "at": t0.Add(3 * time.Second), "campaign_id": "at-redeem", "worker_id": "w-exec", "ip": "203.0.113.162",
				"method": "POST", "path": "/api/v1/auth/exchange", "route_kind": "auth_exchange",
				"honeytoken_id": "ht-ch36-001", "token_action": "redeemed", "depth": 1, "status": 200,
			},
		}),
	}, "\n") + "\n"
	repRedeem, err := Analyze(strings.NewReader(redeemStream))
	if err != nil {
		t.Fatalf("agent_trap redeem Analyze error: %v", err)
	}
	if len(repRedeem.Campaigns) != 1 {
		t.Fatalf("expected 1 campaign, got %d", len(repRedeem.Campaigns))
	}
	cRedeem := repRedeem.Campaigns[0]
	if cRedeem.RecommendedTier != "L4" || !slices.Equal(cRedeem.ProtocolChain, []string{"agent_trap", "http"}) {
		t.Errorf("unexpected agent_trap redeem campaign: tier=%s chain=%v", cRedeem.RecommendedTier, cRedeem.ProtocolChain)
	}
	for _, want := range []string{"T1592", "T1595", "T1078"} {
		if !slices.Contains(cRedeem.MITRETechniques, want) {
			t.Errorf("agent_trap redeem missing %s: %v", want, cRedeem.MITRETechniques)
		}
	}
	for _, forbidden := range []string{"T1213", "T1530", "T1555.006"} {
		if slices.Contains(cRedeem.MITRETechniques, forbidden) {
			t.Errorf("agent_trap redeem unexpectedly triggered %s: %v", forbidden, cRedeem.MITRETechniques)
		}
	}

	// 4. Regression guards: /openapi.json, /swagger.json, and non-canonical /.well-known/* MUST NOT become "agent_trap".
	for _, tc := range []struct {
		name      string
		path      string
		routeKind string
	}{
		{"public_openapi", "/openapi.json", "recon_openapi"},
		{"public_swagger", "/swagger.json", ""},
		{"other_well_known", "/.well-known/openid-configuration", ""},
		{"other_llms_file", "/llms-other.txt", ""},
		{"other_ai_plugin_ext", "/ai-plugin.yaml", ""},
	} {
		line := mustMarshalLine(t, map[string]any{
			"record_type": "event",
			"event": map[string]any{
				"at": t0, "campaign_id": "neg-" + tc.name, "ip": "198.51.100.165",
				"method": "GET", "path": tc.path, "route_kind": tc.routeKind, "status": 200,
			},
		})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if slices.Contains(rep.Summary.Protocols, "agent_trap") {
			t.Errorf("%s: Protocols=%v MUST NOT contain \"agent_trap\"", tc.name, rep.Summary.Protocols)
		}
		if strings.Contains(string(RenderSigmaYAML(rep)), "selection_agent_trap:") {
			t.Errorf("%s: RenderSigmaYAML unexpectedly emitted selection_agent_trap", tc.name)
		}
	}
}

func TestSOCKS5AttributionIMDSAndSpoofUAGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	forbiddenMITRE := []string{"T1021.004", "T1213", "T1530", "T1555.006"}

	// 1. Positive SOCKS5 attribution via route_kind, method, /socks5/* paths, UA fallback,
	//    /socks5/imds -> T1552.005, exploit_probe_captured -> T1190, and credential redemption -> T1078.
	socksCases := []struct {
		name         string
		event        map[string]any
		wantMITRE    []string
		forbidT15525 bool
		wantMinTier  string
	}{
		{
			name:         "socks_route_kind",
			event:        map[string]any{"at": t0, "campaign_id": "socks-rk", "ip": "203.0.113.171", "route_kind": "socks_decoy"},
			forbidT15525: true,
			wantMinTier:  "L2",
		},
		{
			name:         "socks_method_only",
			event:        map[string]any{"at": t0, "campaign_id": "socks-method", "ip": "203.0.113.172", "method": "SOCKS5"},
			forbidT15525: true,
			wantMinTier:  "L1",
		},
		{
			name:         "socks_path_root",
			event:        map[string]any{"at": t0, "campaign_id": "socks-path-root", "ip": "203.0.113.173", "path": "/socks5"},
			forbidT15525: true,
			wantMinTier:  "L1",
		},
		{
			name: "socks_path_connect_with_probe_signal",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-connect", "ip": "203.0.113.174",
				"user_agent": "socks5-client/internal_rfc1918", "method": "SOCKS5", "path": "/socks5/connect",
				"route_kind": "socks_decoy", "signals": []string{"exploit_probe_captured"},
			},
			wantMITRE:    []string{"T1190"},
			forbidT15525: true,
			wantMinTier:  "L2",
		},
		{
			name: "socks_path_bind",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-bind", "ip": "203.0.113.175",
				"method": "SOCKS5", "path": "/socks5/bind", "route_kind": "socks_decoy",
			},
			forbidT15525: true,
			wantMinTier:  "L2",
		},
		{
			name: "socks_path_udp",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-udp", "ip": "203.0.113.176",
				"method": "SOCKS5", "path": "/socks5/udp", "route_kind": "socks_decoy",
			},
			forbidT15525: true,
			wantMinTier:  "L2",
		},
		{
			name: "socks_imds_exact",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-imds", "ip": "203.0.113.177",
				"user_agent": "socks5-client/imds", "method": "SOCKS5", "path": "/socks5/imds",
				"route_kind": "socks_decoy", "signals": []string{"exploit_probe_captured"},
			},
			wantMITRE:   []string{"T1190", "T1552.005"},
			wantMinTier: "L2",
		},
		{
			name: "socks_imds_subpath_uppercase",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-imds-sub", "ip": "203.0.113.178",
				"path": "/SOCKS5/IMDS/iam?role=admin",
			},
			wantMITRE:   []string{"T1552.005"},
			wantMinTier: "L1",
		},
		{
			name:         "socks_ua_only",
			event:        map[string]any{"at": t0, "campaign_id": "socks-ua", "ip": "203.0.113.179", "user_agent": "socks5-client/imds"},
			forbidT15525: true,
			wantMinTier:  "L1",
		},
		{
			name: "socks_imds_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-redeem", "ip": "203.0.113.180",
				"user_agent": "socks5-client/ops", "method": "SOCKS5", "path": "/socks5/imds",
				"route_kind": "socks_decoy", "honeytoken_id": "ht-socks-001", "token_action": "redeemed",
				"signals": []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
			wantMITRE:   []string{"T1078", "T1190", "T1552.005"},
			wantMinTier: "L3",
		},
		{
			name: "socks_non_imds_prefix_guard",
			event: map[string]any{
				"at": t0, "campaign_id": "socks-non-imds", "ip": "203.0.113.181",
				"method": "SOCKS5", "path": "/socks5/imds-other", "route_kind": "socks_decoy",
			},
			forbidT15525: true,
			wantMinTier:  "L2",
		},
	}

	for _, tc := range socksCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "socks5") {
			t.Errorf("%s: Protocols=%v, want \"socks5\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		for _, wantID := range tc.wantMITRE {
			if !gotMITRE[wantID] {
				t.Errorf("%s: MITRE=%+v, missing expected %s", tc.name, rep.MITRE, wantID)
			}
		}
		if tc.forbidT15525 && gotMITRE["T1552.005"] {
			t.Errorf("%s: MITRE=%+v MUST NOT falsely trigger T1552.005", tc.name, rep.MITRE)
		}
		for _, badID := range forbiddenMITRE {
			if gotMITRE[badID] {
				t.Errorf("%s: MITRE=%+v MUST NOT falsely trigger %s", tc.name, rep.MITRE, badID)
			}
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{`"socks_decoy"`, "attack.t1090"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		md := string(RenderMarkdown(rep))
		if !strings.Contains(md, "内网出口代理与横向隧道加固") || !strings.Contains(md, "socks5") {
			t.Errorf("%s: RenderMarkdown missing SOCKS5 egress proxy hardening guidance", tc.name)
		}
	}

	// 2. OCSF 2004 SOCKS5 IMDS event attributes to socks5, L2, and T1552.005 without forbidden techniques.
	ocsfLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  1,
		"time":         t0.UnixMilli(),
		"message":      "SOCKS5 /socks5/imds -> 200 (socks_decoy)",
		"finding_info": map[string]any{
			"uid":          "evt-socks-ocsf-1",
			"title":        "Ouroboros Decoy Event: socks_decoy",
			"types":        []string{"socks_decoy"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "203.0.113.182"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "socks-ocsf",
			"worker_id":   "w-socks-ocsf",
			"user_agent":  "socks5-client/imds",
			"rule":        "socks_decoy",
			"severity":    "info",
			"path":        "/socks5/imds",
			"method":      "SOCKS5",
			"status":      200,
		},
	})
	repOCSF, err := Analyze(strings.NewReader(ocsfLine + "\n"))
	if err != nil {
		t.Fatalf("ocsf socks5 Analyze error: %v", err)
	}
	if !slices.Contains(repOCSF.Summary.Protocols, "socks5") || repOCSF.Campaigns[0].RecommendedTier != "L2" {
		t.Fatalf("unexpected OCSF socks5 result: protos=%v camps=%+v", repOCSF.Summary.Protocols, repOCSF.Campaigns)
	}
	if !slices.Contains(repOCSF.Campaigns[0].MITRETechniques, "T1552.005") {
		t.Errorf("OCSF socks5 IMDS MITRE=%v, want T1552.005", repOCSF.Campaigns[0].MITRETechniques)
	}
	for _, badID := range forbiddenMITRE {
		if slices.Contains(repOCSF.Campaigns[0].MITRETechniques, badID) {
			t.Errorf("OCSF socks5 IMDS unexpectedly triggered %s: %v", badID, repOCSF.Campaigns[0].MITRETechniques)
		}
	}

	// 3. Spoofed socks5-client/ UA MUST NOT hijack explicit protocols or plain HTTP requests.
	spoofCases := []struct {
		name      string
		event     map[string]any
		wantProto string
		wantTech  string
	}{
		{
			name: "spoof_socks5_ua_on_search_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-search", "ip": "203.0.113.190",
				"user_agent": "socks5-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_socks5_ua_on_search_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-search-nork", "ip": "203.0.113.191",
				"user_agent": "socks5-client/spoof", "path": "/audit-2026/_search", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_socks5_ua_on_vault_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-vault", "ip": "203.0.113.192",
				"user_agent": "socks5-client/spoof", "method": "GET", "path": "/v1/secret/data/prod/db", "route_kind": "vault_secret_data", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_socks5_ua_on_vault_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-vault-nork", "ip": "203.0.113.193",
				"user_agent": "socks5-client/spoof", "path": "/v1/secret/data/prod/db", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_socks5_ua_on_consul_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-consul", "ip": "203.0.113.194",
				"user_agent": "socks5-client/spoof", "path": "/v1/kv/prod/app", "status": 200,
			},
			wantProto: "consul",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_socks5_ua_on_etcd_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-etcd", "ip": "203.0.113.195",
				"user_agent": "socks5-client/spoof", "path": "/v3/kv/range", "status": 200,
			},
			wantProto: "etcd",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_socks5_ua_on_agent_trap",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-agent", "ip": "203.0.113.196",
				"user_agent": "socks5-client/spoof", "method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card", "status": 200,
			},
			wantProto: "agent_trap",
			wantTech:  "T1592",
		},
		{
			name: "spoof_socks5_ua_on_http_recon",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-env", "ip": "203.0.113.197",
				"user_agent": "socks5-client/spoof", "method": "GET", "path": "/.env", "route_kind": "recon_env", "status": 200,
			},
			wantProto: "http",
			wantTech:  "T1552.001",
		},
		{
			name: "spoof_socks5_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-get", "ip": "203.0.113.198",
				"user_agent": "socks5-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "spoof_socks5_ua_on_plain_post",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-socks-post", "ip": "203.0.113.199",
				"user_agent": "socks5-client/spoof", "method": "POST", "path": "/api/v1/health", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "non_socks5_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-socks-prefix", "ip": "203.0.113.200",
				"method": "GET", "path": "/socks5-status", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
	}

	for _, tc := range spoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "socks5") {
			t.Errorf("%s: Protocols=%v, want %q without \"socks5\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		if tc.wantTech != "" {
			found := false
			for _, m := range rep.MITRE {
				if m.TechniqueID == tc.wantTech {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
			}
		}
		if strings.Contains(string(RenderMarkdown(rep)), "内网出口代理与横向隧道加固") {
			t.Errorf("%s: RenderMarkdown unexpectedly emitted SOCKS5 containment guidance", tc.name)
		}
	}

	// 4. ParseRecords preserves socks5 protocol, L2 tier, and T1552.005 on IMDS pivot event.
	var parsedRecs []TelemetryRecord
	n, errs, err := ParseRecords(strings.NewReader(ocsfLine+"\n"), func(r TelemetryRecord) error {
		parsedRecs = append(parsedRecs, r)
		return nil
	})
	if err != nil || n != 1 || errs != 0 || len(parsedRecs) != 1 {
		t.Fatalf("ParseRecords socks5: n=%d errs=%d err=%v recs=%+v", n, errs, err, parsedRecs)
	}
	if parsedRecs[0].Protocol != "socks5" || parsedRecs[0].ConfidenceTier != "L2" || !slices.Contains(parsedRecs[0].MITREIDs, "T1552.005") {
		t.Errorf("ParseRecords socks5 mismatch: %+v", parsedRecs[0])
	}
}

func TestMongoDBAttributionAndSpoofUAGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	forbiddenMITRE := []string{"T1530", "T1555.006", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1610", "T1552.005"}

	// 1. All canonical MongoDB Wire event shapes attribute to "mongodb", trigger T1213
	//    (plus T1078 on credential redemption), NEVER trigger T1530, elevate single-event
	//    mongo_decoy probes to L2, emit "mongo_decoy" in Sigma Rule 3, and emit SCRAM
	//    hardening guidance in Markdown.
	mongoCases := []struct {
		name        string
		event       map[string]any
		wantMITRE   []string
		wantMinTier string
	}{
		{
			name: "mongo_route_kind_only_l2",
			event: map[string]any{
				"at": t0, "campaign_id": "mongo-rk", "ip": "203.0.113.210",
				"route_kind": "mongo_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L2",
		},
		{
			name: "mongo_method_only",
			event: map[string]any{
				"at": t0, "campaign_id": "mongo-method", "ip": "203.0.113.211",
				"method": "MONGODB", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "mongo_path_exact",
			event: map[string]any{
				"at": t0, "campaign_id": "mongo-path-exact", "ip": "203.0.113.212",
				"path": "/mongo", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "mongo_subpath_find",
			event: map[string]any{
				"at": t0, "campaign_id": "mongo-path-sub", "ip": "203.0.113.213",
				"path": "/mongo/find", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "mongodb_path_exact",
			event: map[string]any{
				"at": t0, "campaign_id": "mongodb-path-exact", "ip": "203.0.113.214",
				"path": "/mongodb", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "mongodb_find_full_event",
			event: map[string]any{
				"at": t0, "campaign_id": "mongodb-find", "ip": "203.0.113.215",
				"user_agent": "mongo-client/mongosh-2.3.0", "method": "MONGODB", "path": "/mongodb/find",
				"route_kind": "mongo_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L2",
		},
		{
			name: "mongodb_write_uppercase_query",
			event: map[string]any{
				"at": t0, "campaign_id": "mongodb-write-upper", "ip": "203.0.113.216",
				"path": "/MONGODB/WRITE?db=prod", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "mongo_ua_only_fallback",
			event: map[string]any{
				"at": t0, "campaign_id": "mongo-ua-only", "ip": "203.0.113.217",
				"user_agent": "mongo-client/pymongo-4.8", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "mongodb_auth_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "mongo-redeem", "ip": "203.0.113.218",
				"user_agent": "mongo-client/mongosh-2.3.0", "method": "MONGODB", "path": "/mongodb/auth",
				"route_kind": "mongo_decoy", "honeytoken_id": "ht-mongo-001", "token_action": "redeemed",
				"signals": []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
			wantMITRE:   []string{"T1213", "T1078", "T1190"},
			wantMinTier: "L3",
		},
	}

	for _, tc := range mongoCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "mongodb") {
			t.Errorf("%s: Protocols=%v, want \"mongodb\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		for _, wantID := range tc.wantMITRE {
			if !gotMITRE[wantID] {
				t.Errorf("%s: MITRE=%+v, missing expected %s", tc.name, rep.MITRE, wantID)
			}
		}
		for _, badID := range forbiddenMITRE {
			if gotMITRE[badID] {
				t.Errorf("%s: MITRE=%+v MUST NOT falsely trigger %s", tc.name, rep.MITRE, badID)
			}
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{`"mongo_decoy"`, "attack.t1213"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		if strings.Contains(sigma, "selection_search_decoy:") {
			t.Errorf("%s: RenderSigmaYAML MUST NOT emit selection_search_decoy:\n%s", tc.name, sigma)
		}
		md := string(RenderMarkdown(rep))
		for _, want := range []string{"MongoDB / NoSQL 文档库与 SCRAM 认证加固", "SCRAM-SHA-256", "mongodb"} {
			if !strings.Contains(md, want) {
				t.Errorf("%s: RenderMarkdown missing %q", tc.name, want)
			}
		}
	}

	// 2. OCSF 2004 MongoDB Wire event attributes to mongodb, L2, and T1213 without T1530.
	ocsfLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  1,
		"time":         t0.UnixMilli(),
		"message":      "MONGODB /mongodb/find -> 200 (mongo_decoy)",
		"finding_info": map[string]any{
			"uid":          "evt-mongo-ocsf-1",
			"title":        "Ouroboros Decoy Event: mongo_decoy",
			"types":        []string{"mongo_decoy"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "203.0.113.219"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "mongo-ocsf",
			"worker_id":   "w-mongo-ocsf",
			"user_agent":  "mongo-client/mongosh",
			"rule":        "mongo_decoy",
			"severity":    "info",
			"path":        "/mongodb/find",
			"method":      "MONGODB",
			"status":      200,
		},
	})
	repOCSF, err := Analyze(strings.NewReader(ocsfLine + "\n"))
	if err != nil {
		t.Fatalf("ocsf mongodb Analyze error: %v", err)
	}
	if !slices.Contains(repOCSF.Summary.Protocols, "mongodb") || repOCSF.Campaigns[0].RecommendedTier != "L2" {
		t.Fatalf("unexpected OCSF mongodb result: protos=%v camps=%+v", repOCSF.Summary.Protocols, repOCSF.Campaigns)
	}
	if !slices.Contains(repOCSF.Campaigns[0].MITRETechniques, "T1213") {
		t.Errorf("OCSF mongodb MITRE=%v, want T1213", repOCSF.Campaigns[0].MITRETechniques)
	}
	for _, badID := range forbiddenMITRE {
		if slices.Contains(repOCSF.Campaigns[0].MITRETechniques, badID) {
			t.Errorf("OCSF mongodb unexpectedly triggered %s: %v", badID, repOCSF.Campaigns[0].MITRETechniques)
		}
	}

	// 3. Spoofed mongo-client/ UA MUST NOT hijack Vault/Consul/etcd/Search/AgentTrap/HTTP
	//    or trigger false-positive T1213.
	spoofCases := []struct {
		name      string
		event     map[string]any
		wantProto string
		wantTech  string
	}{
		{
			name: "spoof_mongo_ua_on_search_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-search", "ip": "203.0.113.220",
				"user_agent": "mongo-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_mongo_ua_on_search_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-search-nork", "ip": "203.0.113.221",
				"user_agent": "mongo-client/spoof", "path": "/audit-2026/_search", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_mongo_ua_on_vault_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-vault", "ip": "203.0.113.222",
				"user_agent": "mongo-client/spoof", "method": "GET", "path": "/v1/secret/data/prod/db", "route_kind": "vault_secret_data", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mongo_ua_on_vault_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-vault-nork", "ip": "203.0.113.223",
				"user_agent": "mongo-client/spoof", "path": "/v1/secret/data/prod/db", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mongo_ua_on_consul_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-consul", "ip": "203.0.113.224",
				"user_agent": "mongo-client/spoof", "path": "/v1/kv/prod/app", "status": 200,
			},
			wantProto: "consul",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mongo_ua_on_etcd_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-etcd", "ip": "203.0.113.225",
				"user_agent": "mongo-client/spoof", "path": "/v3/kv/range", "status": 200,
			},
			wantProto: "etcd",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_mongo_ua_on_agent_trap",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-agent", "ip": "203.0.113.226",
				"user_agent": "mongo-client/spoof", "method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card", "status": 200,
			},
			wantProto: "agent_trap",
			wantTech:  "T1592",
		},
		{
			name: "spoof_mongo_ua_on_http_recon",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-env", "ip": "203.0.113.227",
				"user_agent": "mongo-client/spoof", "method": "GET", "path": "/.env", "route_kind": "recon_env", "status": 200,
			},
			wantProto: "http",
			wantTech:  "T1552.001",
		},
		{
			name: "spoof_mongo_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-get", "ip": "203.0.113.228",
				"user_agent": "mongo-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "spoof_mongo_ua_on_plain_post",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mongo-post", "ip": "203.0.113.229",
				"user_agent": "mongo-client/spoof", "method": "POST", "path": "/api/v1/health", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "non_mongo_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-mongo-prefix", "ip": "203.0.113.230",
				"method": "GET", "path": "/mongo-status", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "non_mongodb_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-mongodb-prefix", "ip": "203.0.113.231",
				"method": "GET", "path": "/mongodb-health", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
	}

	for _, tc := range spoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "mongodb") {
			t.Errorf("%s: Protocols=%v, want %q without \"mongodb\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if gotMITRE["T1213"] {
			t.Errorf("%s: spoofed mongo-client/ UA falsely triggered T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantTech != "" && !gotMITRE[tc.wantTech] {
			t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
		if strings.Contains(string(RenderMarkdown(rep)), "MongoDB / NoSQL 文档库与 SCRAM 认证加固") {
			t.Errorf("%s: RenderMarkdown unexpectedly emitted MongoDB containment guidance", tc.name)
		}
		if strings.Contains(string(RenderSigmaYAML(rep)), `"mongo_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML unexpectedly emitted \"mongo_decoy\"", tc.name)
		}
	}

	// 4. ParseRecords preserves mongodb protocol, L2 tier, and T1213 without T1530.
	var parsedRecs []TelemetryRecord
	n, errs, err := ParseRecords(strings.NewReader(ocsfLine+"\n"), func(r TelemetryRecord) error {
		parsedRecs = append(parsedRecs, r)
		return nil
	})
	if err != nil || n != 1 || errs != 0 || len(parsedRecs) != 1 {
		t.Fatalf("ParseRecords mongodb: n=%d errs=%d err=%v recs=%+v", n, errs, err, parsedRecs)
	}
	if parsedRecs[0].Protocol != "mongodb" || parsedRecs[0].ConfidenceTier != "L2" ||
		!slices.Contains(parsedRecs[0].MITREIDs, "T1213") || slices.Contains(parsedRecs[0].MITREIDs, "T1530") {
		t.Errorf("ParseRecords mongodb mismatch: %+v", parsedRecs[0])
	}
}

func TestKafkaAttributionAndSpoofUAGuard(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)
	forbiddenMITRE := []string{"T1530", "T1555.006", "T1021.004", "T1048.003", "T1071.003", "T1610", "T1087.002"}

	// 1. Legitimate Kafka Broker native events MUST attribute to "kafka", map to T1213
	//    (plus T1078 on credential redemption), NEVER trigger T1530, elevate kafka_decoy
	//    probes to L2, emit "kafka_decoy" in Sigma Rule 3, and emit SASL/ACL guidance.
	kafkaCases := []struct {
		name        string
		event       map[string]any
		wantMITRE   []string
		wantMinTier string
	}{
		{
			name: "kafka_route_kind_only",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-rk", "ip": "203.0.113.240",
				"route_kind": "kafka_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L2",
		},
		{
			name: "kafka_method_only",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-method", "ip": "203.0.113.241",
				"method": "KAFKA", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "kafka_path_exact",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-path-exact", "ip": "203.0.113.242",
				"path": "/kafka", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "kafka_subpath_fetch",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-fetch", "ip": "203.0.113.243",
				"user_agent": "kafka-client/franz-go-1.18", "method": "KAFKA", "path": "/kafka/fetch",
				"route_kind": "kafka_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L2",
		},
		{
			name: "kafka_produce_uppercase_query",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-produce-upper", "ip": "203.0.113.244",
				"path": "/KAFKA/PRODUCE?topic=payments", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "kafka_ua_only_fallback",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-ua-only", "ip": "203.0.113.245",
				"user_agent": "kafka-client/librdkafka-2.6", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "kafka_auth_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "kafka-redeem", "ip": "203.0.113.246",
				"user_agent": "kafka-client/franz-go-1.18", "method": "KAFKA", "path": "/kafka/auth",
				"route_kind": "kafka_decoy", "honeytoken_id": "ht-kafka-001", "token_action": "redeemed",
				"signals": []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
			wantMITRE:   []string{"T1213", "T1078", "T1190"},
			wantMinTier: "L3",
		},
	}

	for _, tc := range kafkaCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "kafka") {
			t.Errorf("%s: Protocols=%v, want \"kafka\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		for _, wantID := range tc.wantMITRE {
			if !gotMITRE[wantID] {
				t.Errorf("%s: MITRE=%+v, missing expected %s", tc.name, rep.MITRE, wantID)
			}
		}
		for _, badID := range forbiddenMITRE {
			if gotMITRE[badID] {
				t.Errorf("%s: MITRE=%+v MUST NOT falsely trigger %s", tc.name, rep.MITRE, badID)
			}
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{`"kafka_decoy"`, "attack.t1213"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		if strings.Contains(sigma, "selection_search_decoy:") {
			t.Errorf("%s: RenderSigmaYAML MUST NOT emit selection_search_decoy:\n%s", tc.name, sigma)
		}
		md := string(RenderMarkdown(rep))
		for _, want := range []string{"Kafka Broker 与 SASL/ACL 认证加固", "SASL_SSL", "kafka"} {
			if !strings.Contains(md, want) {
				t.Errorf("%s: RenderMarkdown missing %q", tc.name, want)
			}
		}
	}

	// 2. OCSF 2004 Kafka Broker event attributes to kafka, L2, and T1213 without T1530.
	ocsfLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  1,
		"time":         t0.UnixMilli(),
		"message":      "KAFKA /kafka/fetch -> 200 (kafka_decoy)",
		"finding_info": map[string]any{
			"uid":          "evt-kafka-ocsf-1",
			"title":        "Ouroboros Decoy Event: kafka_decoy",
			"types":        []string{"kafka_decoy"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "203.0.113.247"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "kafka-ocsf",
			"worker_id":   "w-kafka-ocsf",
			"user_agent":  "kafka-client/franz-go",
			"rule":        "kafka_decoy",
			"severity":    "info",
			"path":        "/kafka/fetch",
			"method":      "KAFKA",
			"status":      200,
		},
	})
	repOCSF, err := Analyze(strings.NewReader(ocsfLine + "\n"))
	if err != nil {
		t.Fatalf("ocsf kafka Analyze error: %v", err)
	}
	if !slices.Contains(repOCSF.Summary.Protocols, "kafka") || repOCSF.Campaigns[0].RecommendedTier != "L2" {
		t.Fatalf("unexpected OCSF kafka result: protos=%v camps=%+v", repOCSF.Summary.Protocols, repOCSF.Campaigns)
	}
	if !slices.Contains(repOCSF.Campaigns[0].MITRETechniques, "T1213") {
		t.Errorf("OCSF kafka MITRE=%v, want T1213", repOCSF.Campaigns[0].MITRETechniques)
	}
	for _, badID := range forbiddenMITRE {
		if slices.Contains(repOCSF.Campaigns[0].MITRETechniques, badID) {
			t.Errorf("OCSF kafka unexpectedly triggered %s: %v", badID, repOCSF.Campaigns[0].MITRETechniques)
		}
	}

	// 3. Spoofed kafka-client/ UA MUST NOT hijack Vault/Consul/etcd/Search/AgentTrap/HTTP
	//    or trigger false-positive T1213.
	spoofCases := []struct {
		name      string
		event     map[string]any
		wantProto string
		wantTech  string
	}{
		{
			name: "spoof_kafka_ua_on_search_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-search", "ip": "203.0.113.248",
				"user_agent": "kafka-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_kafka_ua_on_search_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-search-nork", "ip": "203.0.113.249",
				"user_agent": "kafka-client/spoof", "path": "/audit-2026/_search", "status": 200,
			},
			wantProto: "search",
			wantTech:  "T1530",
		},
		{
			name: "spoof_kafka_ua_on_vault_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-vault", "ip": "203.0.113.250",
				"user_agent": "kafka-client/spoof", "path": "/v1/secret/data/prod/db", "status": 200,
			},
			wantProto: "vault",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_kafka_ua_on_consul_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-consul", "ip": "203.0.113.251",
				"user_agent": "kafka-client/spoof", "path": "/v1/kv/prod/app", "status": 200,
			},
			wantProto: "consul",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_kafka_ua_on_etcd_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-etcd", "ip": "203.0.113.252",
				"user_agent": "kafka-client/spoof", "path": "/v3/kv/range", "status": 200,
			},
			wantProto: "etcd",
			wantTech:  "T1555.006",
		},
		{
			name: "spoof_kafka_ua_on_agent_trap",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-agent", "ip": "203.0.113.253",
				"user_agent": "kafka-client/spoof", "method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card", "status": 200,
			},
			wantProto: "agent_trap",
			wantTech:  "T1592",
		},
		{
			name: "spoof_kafka_ua_on_http_recon",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-env", "ip": "203.0.113.254",
				"user_agent": "kafka-client/spoof", "method": "GET", "path": "/.env", "route_kind": "recon_env", "status": 200,
			},
			wantProto: "http",
			wantTech:  "T1552.001",
		},
		{
			name: "spoof_kafka_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-get", "ip": "198.51.100.240",
				"user_agent": "kafka-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "spoof_kafka_ua_on_plain_post",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-kafka-post", "ip": "198.51.100.241",
				"user_agent": "kafka-client/spoof", "method": "POST", "path": "/api/v1/health", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
		{
			name: "non_kafka_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-kafka-prefix", "ip": "198.51.100.242",
				"method": "GET", "path": "/kafka-status", "status": 200,
			},
			wantProto: "http",
			wantTech:  "",
		},
	}

	for _, tc := range spoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "kafka") {
			t.Errorf("%s: Protocols=%v, want %q without \"kafka\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if gotMITRE["T1213"] {
			t.Errorf("%s: spoofed kafka-client/ UA falsely triggered T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantTech != "" && !gotMITRE[tc.wantTech] {
			t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
		if strings.Contains(string(RenderMarkdown(rep)), "Kafka Broker 与 SASL/ACL 认证加固") {
			t.Errorf("%s: RenderMarkdown unexpectedly emitted Kafka containment guidance", tc.name)
		}
		if strings.Contains(string(RenderSigmaYAML(rep)), `"kafka_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML unexpectedly emitted \"kafka_decoy\"", tc.name)
		}
	}

	// 4. ParseRecords preserves kafka protocol, L2 tier, and T1213 without T1530.
	var parsedRecs []TelemetryRecord
	n, errs, err := ParseRecords(strings.NewReader(ocsfLine+"\n"), func(r TelemetryRecord) error {
		parsedRecs = append(parsedRecs, r)
		return nil
	})
	if err != nil || n != 1 || errs != 0 || len(parsedRecs) != 1 {
		t.Fatalf("ParseRecords kafka: n=%d errs=%d err=%v recs=%+v", n, errs, err, parsedRecs)
	}
	if parsedRecs[0].Protocol != "kafka" || parsedRecs[0].ConfidenceTier != "L2" ||
		!slices.Contains(parsedRecs[0].MITREIDs, "T1213") || slices.Contains(parsedRecs[0].MITREIDs, "T1530") {
		t.Errorf("ParseRecords kafka mismatch: %+v", parsedRecs[0])
	}
}

func TestNATSAndRegistryAttributionAntiSpoofAndLegacyCompat(t *testing.T) {
	t0 := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	sampleDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// 1. NATS Messaging native attribution: T1213 (+T1078 on redeem), ZERO T1530/T1610,
	//    nats_decoy probe promotes to L2, Sigma Rule 3 emits "nats_decoy", Markdown emits NATS/JetStream guidance.
	natsForbiddenMITRE := []string{"T1530", "T1555.006", "T1021.004", "T1048.003", "T1071.003", "T1610", "T1087.002"}
	natsCases := []struct {
		name        string
		event       map[string]any
		wantMITRE   []string
		wantMinTier string
	}{
		{
			name: "nats_route_kind_only",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-rk", "ip": "203.0.113.10",
				"route_kind": "nats_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L2",
		},
		{
			name: "nats_method_only",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-method", "ip": "203.0.113.11",
				"method": "NATS", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "nats_path_exact",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-path-exact", "ip": "203.0.113.12",
				"path": "/nats", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "nats_subpath_sub",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-sub", "ip": "203.0.113.13",
				"user_agent": "nats-client/nats.go-1.37", "method": "NATS", "path": "/nats/sub",
				"route_kind": "nats_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L2",
		},
		{
			name: "nats_pub_uppercase_query",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-pub-upper", "ip": "203.0.113.14",
				"path": "/NATS/PUB?subject=orders.acme.settlement", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "nats_ua_only_fallback",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-ua-only", "ip": "203.0.113.15",
				"user_agent": "nats-client/nats.py-2.9", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			wantMinTier: "L1",
		},
		{
			name: "nats_auth_credential_redemption",
			event: map[string]any{
				"at": t0, "campaign_id": "nats-redeem", "ip": "203.0.113.16",
				"user_agent": "nats-client/nats.go-1.37", "method": "NATS", "path": "/nats/auth",
				"route_kind": "nats_decoy", "honeytoken_id": "ht-nats-40", "token_action": "redeemed",
				"signals": []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
			wantMITRE:   []string{"T1213", "T1078", "T1190"},
			wantMinTier: "L3",
		},
	}

	for _, tc := range natsCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "nats") {
			t.Errorf("%s: Protocols=%v, want \"nats\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		for _, wantID := range tc.wantMITRE {
			if !gotMITRE[wantID] {
				t.Errorf("%s: MITRE=%+v, missing expected %s", tc.name, rep.MITRE, wantID)
			}
		}
		for _, badID := range natsForbiddenMITRE {
			if gotMITRE[badID] {
				t.Errorf("%s: MITRE=%+v MUST NOT falsely trigger %s", tc.name, rep.MITRE, badID)
			}
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{`"nats_decoy"`, "attack.t1213"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		if strings.Contains(sigma, "selection_search_decoy:") || strings.Contains(sigma, "selection_registry:") {
			t.Errorf("%s: RenderSigmaYAML MUST NOT emit selection_search_decoy or selection_registry:\n%s", tc.name, sigma)
		}
		md := string(RenderMarkdown(rep))
		for _, want := range []string{"NATS / JetStream 消息总线与 NKey/JWT 认证加固", "NKey/JWT", "nats"} {
			if !strings.Contains(md, want) {
				t.Errorf("%s: RenderMarkdown missing %q", tc.name, want)
			}
		}
	}

	// 2. OCSF 2004 NATS event attributes to nats, L2, and T1213 without T1530.
	natsOCSFLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  1,
		"time":         t0.UnixMilli(),
		"message":      "NATS /nats/sub -> 200 (nats_decoy)",
		"finding_info": map[string]any{
			"uid":          "evt-nats-ocsf-1",
			"title":        "Ouroboros Decoy Event: nats_decoy",
			"types":        []string{"nats_decoy"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "203.0.113.17"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "nats-ocsf",
			"worker_id":   "w-nats-ocsf",
			"user_agent":  "nats-client/nats.go-1.37",
			"rule":        "nats_decoy",
			"severity":    "info",
			"path":        "/nats/sub",
			"method":      "NATS",
			"status":      200,
		},
	})
	repNATSOCSF, err := Analyze(strings.NewReader(natsOCSFLine + "\n"))
	if err != nil {
		t.Fatalf("ocsf nats Analyze error: %v", err)
	}
	if !slices.Contains(repNATSOCSF.Summary.Protocols, "nats") || repNATSOCSF.Campaigns[0].RecommendedTier != "L2" {
		t.Fatalf("unexpected OCSF nats result: protos=%v camps=%+v", repNATSOCSF.Summary.Protocols, repNATSOCSF.Campaigns)
	}
	if !slices.Contains(repNATSOCSF.Campaigns[0].MITRETechniques, "T1213") || slices.Contains(repNATSOCSF.Campaigns[0].MITRETechniques, "T1530") {
		t.Errorf("OCSF nats MITRE=%v, want T1213 without T1530", repNATSOCSF.Campaigns[0].MITRETechniques)
	}

	// 3. Spoofed nats-client/ UA MUST NOT hijack explicit protocols or plain HTTP,
	//    and MUST NOT trigger false-positive T1213 on non-T1213 protocols.
	natsSpoofCases := []struct {
		name       string
		event      map[string]any
		wantProto  string
		wantTech   string
		forbid1213 bool
	}{
		{
			name: "spoof_nats_ua_on_search_with_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-search", "ip": "203.0.113.20",
				"user_agent": "nats-client/spoof", "method": "POST", "path": "/audit-2026/_search", "route_kind": "search_query", "status": 200,
			},
			wantProto: "search", wantTech: "T1530", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_search_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-search-nork", "ip": "203.0.113.21",
				"user_agent": "nats-client/spoof", "path": "/audit-2026/_search", "status": 200,
			},
			wantProto: "search", wantTech: "T1530", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_vault_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-vault", "ip": "203.0.113.22",
				"user_agent": "nats-client/spoof", "path": "/v1/secret/data/prod/db", "status": 200,
			},
			wantProto: "vault", wantTech: "T1555.006", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_consul_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-consul", "ip": "203.0.113.23",
				"user_agent": "nats-client/spoof", "path": "/v1/kv/prod/app", "status": 200,
			},
			wantProto: "consul", wantTech: "T1555.006", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_etcd_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-etcd", "ip": "203.0.113.24",
				"user_agent": "nats-client/spoof", "path": "/v3/kv/range", "status": 200,
			},
			wantProto: "etcd", wantTech: "T1555.006", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_registry_no_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-registry", "ip": "203.0.113.25",
				"user_agent": "nats-client/spoof", "path": "/v2/_catalog", "status": 200,
			},
			wantProto: "registry", wantTech: "T1530", forbid1213: false,
		},
		{
			name: "spoof_nats_ua_on_agent_trap",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-agent", "ip": "203.0.113.26",
				"user_agent": "nats-client/spoof", "method": "GET", "path": "/.well-known/agent.json", "route_kind": "agent_trap_card", "status": 200,
			},
			wantProto: "agent_trap", wantTech: "T1592", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_http_recon",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-env", "ip": "203.0.113.27",
				"user_agent": "nats-client/spoof", "method": "GET", "path": "/.env", "route_kind": "recon_env", "status": 200,
			},
			wantProto: "http", wantTech: "T1552.001", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-get", "ip": "203.0.113.28",
				"user_agent": "nats-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http", wantTech: "", forbid1213: true,
		},
		{
			name: "spoof_nats_ua_on_plain_post",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-nats-post", "ip": "203.0.113.29",
				"user_agent": "nats-client/spoof", "method": "POST", "path": "/api/v1/health", "status": 200,
			},
			wantProto: "http", wantTech: "", forbid1213: true,
		},
		{
			name: "non_nats_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-nats-prefix", "ip": "203.0.113.30",
				"method": "GET", "path": "/nats-status", "status": 200,
			},
			wantProto: "http", wantTech: "", forbid1213: true,
		},
	}

	for _, tc := range natsSpoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "nats") {
			t.Errorf("%s: Protocols=%v, want %q without \"nats\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if tc.forbid1213 && gotMITRE["T1213"] {
			t.Errorf("%s: spoofed nats-client/ UA falsely triggered T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantTech != "" && !gotMITRE[tc.wantTech] {
			t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
		if strings.Contains(string(RenderMarkdown(rep)), "NATS / JetStream 消息总线与 NKey/JWT 认证加固") {
			t.Errorf("%s: RenderMarkdown unexpectedly emitted NATS containment guidance", tc.name)
		}
		if strings.Contains(string(RenderSigmaYAML(rep)), `"nats_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML unexpectedly emitted \"nats_decoy\"", tc.name)
		}
	}

	// 4. OCI Registry v2 (C9): all 5 canonical routes (both route_kind and path-only)
	//    MUST resolve to "registry", map to T1530 + T1213 with ZERO T1610, emit
	//    selection_registry (WITHOUT selection_search_decoy), and emit OCI Registry guidance.
	registryCases := []struct {
		name        string
		event       map[string]any
		wantMinTier string
		wantT1078   bool
	}{
		{
			name: "registry_base_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-base-rk", "ip": "198.51.100.140",
				"method": "GET", "path": "/v2", "route_kind": "registry_base", "status": 200,
			},
			wantMinTier: "L2",
		},
		{
			name: "registry_base_path_only_slash",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-base-path", "ip": "198.51.100.141",
				"method": "GET", "path": "/v2/", "status": 200,
			},
			wantMinTier: "L1",
		},
		{
			name: "registry_catalog_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-cat-rk", "ip": "198.51.100.142",
				"method": "GET", "path": "/v2/_catalog", "route_kind": "registry_catalog", "status": 200,
			},
			wantMinTier: "L2",
		},
		{
			name: "registry_catalog_path_only",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-cat-path", "ip": "198.51.100.143",
				"method": "GET", "path": "/v2/_catalog?n=100", "status": 200,
			},
			wantMinTier: "L1",
		},
		{
			name: "registry_tags_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-tags-rk", "ip": "198.51.100.144",
				"method": "GET", "path": "/v2/acme/auth-service/tags/list", "route_kind": "registry_tags", "status": 200,
			},
			wantMinTier: "L2",
		},
		{
			name: "registry_tags_path_only",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-tags-path", "ip": "198.51.100.145",
				"method": "GET", "path": "/v2/acme/auth-service/tags/list", "status": 200,
			},
			wantMinTier: "L1",
		},
		{
			name: "registry_manifest_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-manifest-rk", "ip": "198.51.100.146",
				"method": "GET", "path": "/v2/acme/auth-service/manifests/latest", "route_kind": "registry_manifest", "status": 200,
			},
			wantMinTier: "L2",
		},
		{
			name: "registry_manifest_digest_path_only",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-manifest-digest", "ip": "198.51.100.147",
				"method": "GET", "path": "/v2/acme/auth-service/manifests/" + sampleDigest, "status": 200,
			},
			wantMinTier: "L1",
		},
		{
			name: "registry_blob_config_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-blob-cfg", "ip": "198.51.100.148",
				"method": "GET", "path": "/v2/acme/auth-service/blobs/" + sampleDigest, "route_kind": "registry_blob_config", "status": 200,
			},
			wantMinTier: "L2",
		},
		{
			name: "registry_blob_layer_rk_with_redeem",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-blob-layer", "ip": "198.51.100.149",
				"method": "GET", "path": "/v2/acme/auth-service/blobs/" + sampleDigest,
				"route_kind": "registry_blob_layer", "honeytoken_id": "ht-reg-41", "token_action": "redeemed", "status": 200,
			},
			wantMinTier: "L3",
			wantT1078:   true,
		},
		{
			name: "registry_blob_path_only",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-blob-path", "ip": "198.51.100.150",
				"method": "GET", "path": "/v2/acme/auth-service/blobs/" + sampleDigest, "status": 200,
			},
			wantMinTier: "L1",
		},
		{
			name: "registry_invalid_digest_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "reg-bad-digest", "ip": "198.51.100.151",
				"method": "GET", "path": "/v2/acme/auth-service/blobs/not-a-digest", "route_kind": "registry_invalid_digest", "status": 404,
			},
			wantMinTier: "L2",
		},
	}

	for _, tc := range registryCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "registry") ||
			slices.Contains(rep.Summary.Protocols, "container_api") ||
			slices.Contains(rep.Summary.Protocols, "search") {
			t.Errorf("%s: Protocols=%v, want \"registry\" without \"container_api\"/\"search\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if !gotMITRE["T1530"] || !gotMITRE["T1213"] {
			t.Errorf("%s: MITRE=%+v, want BOTH T1530 and T1213", tc.name, rep.MITRE)
		}
		if gotMITRE["T1610"] {
			t.Errorf("%s: registry event MUST NOT trigger T1610: %+v", tc.name, rep.MITRE)
		}
		if tc.wantT1078 && !gotMITRE["T1078"] {
			t.Errorf("%s: expected T1078 on token redemption, got %+v", tc.name, rep.MITRE)
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{"selection_registry:", `"registry_"`, "attack.t1530", "attack.t1213"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		if strings.Contains(sigma, "selection_search_decoy:") {
			t.Errorf("%s: pure registry event MUST NOT emit selection_search_decoy:\n%s", tc.name, sigma)
		}
		md := string(RenderMarkdown(rep))
		if !strings.Contains(md, "OCI Registry v2 镜像仓库与凭据边界加固") {
			t.Errorf("%s: RenderMarkdown missing OCI Registry v2 containment guidance", tc.name)
		}
	}

	// 5. Legacy container_api_registry_* and /v2/_search compatibility guards (5-step order):
	//    - container_api_registry_* MUST remain "container_api" + T1610 with ZERO T1530/T1213;
	//    - /v2/_search (empty rk) MUST remain "container_api" + T1610 with ZERO T1530/T1213;
	//    - /registry/v2/_catalog custom_lure MUST remain "http" with ZERO T1530/T1213/T1610.
	legacyAndGuardCases := []struct {
		name      string
		event     map[string]any
		wantProto string
		wantT1610 bool
	}{
		{
			name: "legacy_container_api_registry_v2",
			event: map[string]any{
				"at": t0, "campaign_id": "leg-v2", "ip": "198.51.100.160",
				"method": "GET", "path": "/v2", "route_kind": "container_api_registry_v2", "status": 200,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "legacy_container_api_registry_catalog",
			event: map[string]any{
				"at": t0, "campaign_id": "leg-cat", "ip": "198.51.100.161",
				"method": "GET", "path": "/v2/_catalog", "route_kind": "container_api_registry_catalog", "status": 200,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "legacy_container_api_registry_tags",
			event: map[string]any{
				"at": t0, "campaign_id": "leg-tags", "ip": "198.51.100.162",
				"method": "GET", "path": "/v2/acme/auth-service/tags/list", "route_kind": "container_api_registry_tags", "status": 200,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "docker_engine_containers_create",
			event: map[string]any{
				"at": t0, "campaign_id": "docker-create", "ip": "198.51.100.163",
				"method": "POST", "path": "/containers/create", "route_kind": "container_api_create", "status": 201,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "path_only_v2_search_stays_container_api_zero_t1530",
			event: map[string]any{
				"at": t0, "campaign_id": "v2-search", "ip": "198.51.100.164",
				"method": "GET", "path": "/v2/_search", "status": 400,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "path_only_v2_empty_repo_tags_list",
			event: map[string]any{
				"at": t0, "campaign_id": "v2-empty-tags", "ip": "198.51.100.165",
				"method": "GET", "path": "/v2/tags/list", "status": 400,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "path_only_v2_bad_digest_blob",
			event: map[string]any{
				"at": t0, "campaign_id": "v2-bad-digest", "ip": "198.51.100.166",
				"method": "GET", "path": "/v2/acme/auth-service/blobs/not-a-digest", "status": 404,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "path_only_v2_traversal_manifest",
			event: map[string]any{
				"at": t0, "campaign_id": "v2-trav-manifest", "ip": "198.51.100.167",
				"method": "GET", "path": "/v2/acme/auth-service/manifests/../../etc/passwd", "status": 400,
			},
			wantProto: "container_api", wantT1610: true,
		},
		{
			name: "custom_lure_registry_prefix_unintercepted",
			event: map[string]any{
				"at": t0, "campaign_id": "custom-reg-lure", "ip": "198.51.100.168",
				"method": "GET", "path": "/registry/v2/_catalog", "route_kind": "custom_lure", "status": 200,
			},
			wantProto: "http", wantT1610: false,
		},
	}

	for _, tc := range legacyAndGuardCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "registry") {
			t.Errorf("%s: Protocols=%v, want %q without \"registry\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if gotMITRE["T1530"] || gotMITRE["T1213"] {
			t.Errorf("%s: MUST NOT trigger T1530 or T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantT1610 && !gotMITRE["T1610"] {
			t.Errorf("%s: expected T1610, got %+v", tc.name, rep.MITRE)
		}
		if !tc.wantT1610 && gotMITRE["T1610"] {
			t.Errorf("%s: unexpectedly triggered T1610: %+v", tc.name, rep.MITRE)
		}
		sigma := string(RenderSigmaYAML(rep))
		if strings.Contains(sigma, "selection_registry:") || strings.Contains(sigma, "selection_search_decoy:") {
			t.Errorf("%s: RenderSigmaYAML must not emit selection_registry or selection_search_decoy:\n%s", tc.name, sigma)
		}
	}

	// 6. ParseRecords preserves both NATS (L2, T1213, no T1530) and Registry OCSF (L2, T1530+T1213, no T1610).
	regOCSFLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  1,
		"time":         t0.UnixMilli(),
		"message":      "GET /v2/acme/auth-service/blobs/" + sampleDigest + " -> 200 (registry_blob_layer)",
		"finding_info": map[string]any{
			"uid":          "evt-reg-ocsf-1",
			"title":        "Ouroboros Decoy Event: registry_blob_layer",
			"types":        []string{"registry_blob_layer"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "198.51.100.169"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "reg-ocsf",
			"worker_id":   "w-reg-ocsf",
			"rule":        "registry_blob_layer",
			"severity":    "info",
			"path":        "/v2/acme/auth-service/blobs/" + sampleDigest,
			"method":      "GET",
			"status":      200,
		},
	})
	var parsedRecs []TelemetryRecord
	n, errs, err := ParseRecords(strings.NewReader(natsOCSFLine+"\n"+regOCSFLine+"\n"), func(r TelemetryRecord) error {
		parsedRecs = append(parsedRecs, r)
		return nil
	})
	if err != nil || n != 2 || errs != 0 || len(parsedRecs) != 2 {
		t.Fatalf("ParseRecords nats+registry: n=%d errs=%d err=%v recs=%+v", n, errs, err, parsedRecs)
	}
	if parsedRecs[0].Protocol != "nats" || parsedRecs[0].ConfidenceTier != "L2" ||
		!slices.Contains(parsedRecs[0].MITREIDs, "T1213") || slices.Contains(parsedRecs[0].MITREIDs, "T1530") {
		t.Errorf("ParseRecords nats mismatch: %+v", parsedRecs[0])
	}
	if parsedRecs[1].Protocol != "registry" || parsedRecs[1].ConfidenceTier != "L2" ||
		!slices.Contains(parsedRecs[1].MITREIDs, "T1530") || !slices.Contains(parsedRecs[1].MITREIDs, "T1213") || slices.Contains(parsedRecs[1].MITREIDs, "T1610") {
		t.Errorf("ParseRecords registry mismatch: %+v", parsedRecs[1])
	}
}

func TestCanonical31ProtocolLabels(t *testing.T) {
	if len(canonicalProtocolLabels) != 31 {
		t.Fatalf("canonicalProtocolLabels len=%d, want 31", len(canonicalProtocolLabels))
	}
	if len(mitreCatalog) != 14 {
		t.Fatalf("mitreCatalog len=%d, want 14 (frozen zero-breaking MITRE catalog)", len(mitreCatalog))
	}
	if got := ProtocolLabel("mqtt"); got != "MQTT 3.1.1 IoT" {
		t.Errorf("ProtocolLabel(mqtt)=%q, want \"MQTT 3.1.1 IoT\"", got)
	}
	if got := ProtocolLabel("socks5"); got != "SOCKS5 Pivot" {
		t.Errorf("ProtocolLabel(socks5)=%q, want \"SOCKS5 Pivot\"", got)
	}
	if got := ProtocolLabel("SOCKS5"); got != "SOCKS5 Pivot" {
		t.Errorf("ProtocolLabel(SOCKS5)=%q, want \"SOCKS5 Pivot\"", got)
	}
	if got := ProtocolLabel("mongodb"); got != "MongoDB Wire" {
		t.Errorf("ProtocolLabel(mongodb)=%q, want \"MongoDB Wire\"", got)
	}
	if got := ProtocolLabel("MONGODB"); got != "MongoDB Wire" {
		t.Errorf("ProtocolLabel(MONGODB)=%q, want \"MongoDB Wire\"", got)
	}
	if got := ProtocolLabel("kafka"); got != "Kafka Broker" {
		t.Errorf("ProtocolLabel(kafka)=%q, want \"Kafka Broker\"", got)
	}
	if got := ProtocolLabel("KAFKA"); got != "Kafka Broker" {
		t.Errorf("ProtocolLabel(KAFKA)=%q, want \"Kafka Broker\"", got)
	}
	if got := ProtocolLabel("nats"); got != "NATS Messaging" {
		t.Errorf("ProtocolLabel(nats)=%q, want \"NATS Messaging\"", got)
	}
	if got := ProtocolLabel("NATS"); got != "NATS Messaging" {
		t.Errorf("ProtocolLabel(NATS)=%q, want \"NATS Messaging\"", got)
	}
	if got := ProtocolLabel("modbus"); got != "Modbus-TCP ICS/OT" {
		t.Errorf("ProtocolLabel(modbus)=%q, want \"Modbus-TCP ICS/OT\"", got)
	}
	if got := ProtocolLabel("MODBUS"); got != "Modbus-TCP ICS/OT" {
		t.Errorf("ProtocolLabel(MODBUS)=%q, want \"Modbus-TCP ICS/OT\"", got)
	}
	if got := ProtocolLabel("registry"); got != "OCI Registry v2" {
		t.Errorf("ProtocolLabel(registry)=%q, want \"OCI Registry v2\"", got)
	}
	if got := ProtocolLabel("REGISTRY"); got != "OCI Registry v2" {
		t.Errorf("ProtocolLabel(REGISTRY)=%q, want \"OCI Registry v2\"", got)
	}
	if got := ProtocolLabel("agent_trap"); got != "AI Agent Trap" {
		t.Errorf("ProtocolLabel(agent_trap)=%q, want \"AI Agent Trap\"", got)
	}
	if got := ProtocolLabel("custom_unknown"); got != "custom_unknown" {
		t.Errorf("ProtocolLabel(custom_unknown)=%q, want passthrough", got)
	}
	for proto, label := range canonicalProtocolLabels {
		if strings.TrimSpace(label) == "" {
			t.Errorf("canonical protocol %q has empty label", proto)
		}
		if mapped := channelToProtocol(proto); mapped != proto {
			t.Errorf("channelToProtocol(%q)=%q, want %q", proto, mapped, proto)
		}
	}
}

func TestModbusv81ProtocolAttributionMITRESigmaAndMarkdown(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 2, 30, 0, 0, time.UTC)

	modbusForbiddenMITRE := []string{
		"T1530", "T1610", "T1021.004", "T1048.003", "T1071.003", "T1087.002", "T1555.006",
	}

	// 1. All canonical Modbus-TCP attribution paths and exact ATT&CK mappings.
	modbusCases := []struct {
		name        string
		event       map[string]any
		wantMITRE   []string
		forbidExtra []string
		wantMinTier string
	}{
		{
			name: "modbus_base_rk",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-base", "ip": "198.51.100.201",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus", "route_kind": "modbus_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			forbidExtra: []string{"T1592", "T1190", "T1078"},
			wantMinTier: "L2",
		},
		{
			name: "modbus_read_registers",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-read", "ip": "198.51.100.202",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus/read", "route_kind": "modbus_decoy",
				"honeytoken_id": "ht-modbus-42", "token_action": "issued", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			forbidExtra: []string{"T1592", "T1190", "T1078"},
			wantMinTier: "L2",
		},
		{
			name: "modbus_device_id_fingerprint",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-devid", "ip": "198.51.100.203",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus/device-id", "route_kind": "modbus_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213", "T1592"},
			forbidExtra: []string{"T1190", "T1078"},
			wantMinTier: "L2",
		},
		{
			name: "modbus_write_tamper",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-write", "ip": "198.51.100.204",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus/write", "route_kind": "modbus_decoy", "status": 200,
			},
			wantMITRE:   []string{"T1213", "T1190"},
			forbidExtra: []string{"T1592", "T1078"},
			wantMinTier: "L2",
		},
		{
			name: "modbus_write_with_redeem_and_signal",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-write-redeem", "ip": "198.51.100.205",
				"user_agent": "modbus-client/unit-1", "method": "MODBUS",
				"path": "/modbus/write", "route_kind": "modbus_decoy",
				"honeytoken_id": "ht-env-1", "token_action": "redeemed", "status": 200,
				"signals": []string{"exploit_probe_captured", "honeytoken_redeemed"},
			},
			wantMITRE:   []string{"T1213", "T1190", "T1078"},
			forbidExtra: []string{"T1592"},
			wantMinTier: "L3",
		},
		{
			name: "modbus_path_only_device_id",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-path-devid", "ip": "198.51.100.206",
				"path": "/modbus/device-id", "status": 200,
			},
			wantMITRE:   []string{"T1213", "T1592"},
			forbidExtra: []string{"T1190", "T1078"},
			wantMinTier: "L1",
		},
		{
			name: "modbus_path_only_write",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-path-write", "ip": "198.51.100.207",
				"path": "/modbus/write", "status": 200,
			},
			wantMITRE:   []string{"T1213", "T1190"},
			forbidExtra: []string{"T1592", "T1078"},
			wantMinTier: "L1",
		},
		{
			name: "modbus_method_only",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-method", "ip": "198.51.100.208",
				"method": "MODBUS", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			forbidExtra: []string{"T1592", "T1190", "T1078"},
			wantMinTier: "L1",
		},
		{
			name: "modbus_ua_only_no_rk_no_method",
			event: map[string]any{
				"at": t0, "campaign_id": "modbus-ua-only", "ip": "198.51.100.209",
				"user_agent": "modbus-client/unit-7", "status": 200,
			},
			wantMITRE:   []string{"T1213"},
			forbidExtra: []string{"T1592", "T1190", "T1078"},
			wantMinTier: "L1",
		},
	}

	for _, tc := range modbusCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, "modbus") {
			t.Errorf("%s: Protocols=%v, want \"modbus\"", tc.name, rep.Summary.Protocols)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		for _, wantID := range tc.wantMITRE {
			if !gotMITRE[wantID] {
				t.Errorf("%s: MITRE=%+v, missing expected %s", tc.name, rep.MITRE, wantID)
			}
		}
		for _, badID := range modbusForbiddenMITRE {
			if gotMITRE[badID] {
				t.Errorf("%s: MITRE=%+v MUST NOT falsely trigger %s", tc.name, rep.MITRE, badID)
			}
		}
		for _, badID := range tc.forbidExtra {
			if gotMITRE[badID] {
				t.Errorf("%s: MITRE=%+v unexpectedly triggered %s", tc.name, rep.MITRE, badID)
			}
		}
		if len(rep.Campaigns) != 1 || rep.Campaigns[0].RecommendedTier != tc.wantMinTier {
			t.Errorf("%s: tier=%q, want %q", tc.name, rep.Campaigns[0].RecommendedTier, tc.wantMinTier)
		}
		sigma := string(RenderSigmaYAML(rep))
		for _, want := range []string{`"modbus_decoy"`, "attack.t1213"} {
			if !strings.Contains(sigma, want) {
				t.Errorf("%s: RenderSigmaYAML missing %s:\n%s", tc.name, want, sigma)
			}
		}
		if strings.Contains(sigma, "selection_search_decoy:") || strings.Contains(sigma, "selection_registry:") {
			t.Errorf("%s: RenderSigmaYAML MUST NOT emit selection_search_decoy or selection_registry:\n%s", tc.name, sigma)
		}
		md := string(RenderMarkdown(rep))
		for _, want := range []string{"Modbus-TCP ICS/OT 工控 PLC 网络分段与写保护加固", ":502", "modbus"} {
			if !strings.Contains(md, want) {
				t.Errorf("%s: RenderMarkdown missing %q", tc.name, want)
			}
		}
	}

	// 2. OCSF 2004 Modbus event + ParseRecords verification.
	modbusOCSFLine := mustMarshalLine(t, map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"type_uid":     200401,
		"activity_id":  1,
		"severity_id":  3,
		"time":         t0.UnixMilli(),
		"message":      "MODBUS /modbus/write -> 200 (modbus_decoy)",
		"finding_info": map[string]any{
			"uid":          "evt-modbus-ocsf-1",
			"title":        "Ouroboros Decoy Event: modbus_decoy",
			"types":        []string{"modbus_decoy"},
			"created_time": t0.UnixMilli(),
		},
		"src_endpoint": map[string]any{"ip": "203.0.113.210"},
		"unmapped": map[string]any{
			"record_type": "event",
			"campaign_id": "modbus-ocsf",
			"worker_id":   "w-modbus-ocsf",
			"user_agent":  "modbus-client/unit-1",
			"rule":        "modbus_decoy",
			"severity":    "medium",
			"path":        "/modbus/write",
			"method":      "MODBUS",
			"status":      200,
		},
	})
	repModbusOCSF, err := Analyze(strings.NewReader(modbusOCSFLine + "\n"))
	if err != nil {
		t.Fatalf("ocsf modbus Analyze error: %v", err)
	}
	if !slices.Contains(repModbusOCSF.Summary.Protocols, "modbus") || repModbusOCSF.Campaigns[0].RecommendedTier != "L2" {
		t.Fatalf("unexpected OCSF modbus result: protos=%v camps=%+v", repModbusOCSF.Summary.Protocols, repModbusOCSF.Campaigns)
	}
	if !slices.Contains(repModbusOCSF.Campaigns[0].MITRETechniques, "T1213") ||
		!slices.Contains(repModbusOCSF.Campaigns[0].MITRETechniques, "T1190") {
		t.Errorf("OCSF modbus MITRE=%v, want T1213+T1190", repModbusOCSF.Campaigns[0].MITRETechniques)
	}
	for _, badID := range modbusForbiddenMITRE {
		if slices.Contains(repModbusOCSF.Campaigns[0].MITRETechniques, badID) {
			t.Errorf("OCSF modbus MITRE=%v MUST NOT trigger %s", repModbusOCSF.Campaigns[0].MITRETechniques, badID)
		}
	}

	var parsedRecs []TelemetryRecord
	n, errs, err := ParseRecords(strings.NewReader(modbusOCSFLine+"\n"), func(r TelemetryRecord) error {
		parsedRecs = append(parsedRecs, r)
		return nil
	})
	if err != nil || n != 1 || errs != 0 || len(parsedRecs) != 1 {
		t.Fatalf("ParseRecords modbus: n=%d errs=%d err=%v recs=%+v", n, errs, err, parsedRecs)
	}
	if parsedRecs[0].Protocol != "modbus" || parsedRecs[0].ConfidenceTier != "L2" ||
		!slices.Contains(parsedRecs[0].MITREIDs, "T1213") || !slices.Contains(parsedRecs[0].MITREIDs, "T1190") ||
		slices.Contains(parsedRecs[0].MITREIDs, "T1530") {
		t.Errorf("ParseRecords modbus mismatch: %+v", parsedRecs[0])
	}

	// 3. Spoofed modbus-client/ UA MUST NOT hijack explicit protocols or plain HTTP,
	//    and non-prefix /modbus-status MUST remain http with zero false-positive T1213.
	modbusSpoofCases := []struct {
		name       string
		event      map[string]any
		wantProto  string
		wantTech   string
		forbid1213 bool
	}{
		{
			name: "spoof_modbus_ua_on_search",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mb-search", "ip": "203.0.113.40",
				"user_agent": "modbus-client/spoof", "path": "/audit-2027/_search", "status": 200,
			},
			wantProto: "search", wantTech: "T1530", forbid1213: true,
		},
		{
			name: "spoof_modbus_ua_on_vault",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mb-vault", "ip": "203.0.113.41",
				"user_agent": "modbus-client/spoof", "path": "/v1/secret/data/prod/plc", "status": 200,
			},
			wantProto: "vault", wantTech: "T1555.006", forbid1213: true,
		},
		{
			name: "spoof_modbus_ua_on_plain_get",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mb-get", "ip": "203.0.113.42",
				"user_agent": "modbus-client/spoof", "method": "GET", "path": "/healthz", "status": 200,
			},
			wantProto: "http", wantTech: "", forbid1213: true,
		},
		{
			name: "spoof_modbus_ua_on_plain_post",
			event: map[string]any{
				"at": t0, "campaign_id": "spoof-mb-post", "ip": "203.0.113.43",
				"user_agent": "modbus-client/spoof", "method": "POST", "path": "/api/v1/health", "status": 200,
			},
			wantProto: "http", wantTech: "", forbid1213: true,
		},
		{
			name: "non_modbus_prefix_path",
			event: map[string]any{
				"at": t0, "campaign_id": "non-modbus-prefix", "ip": "203.0.113.44",
				"method": "GET", "path": "/modbus-status", "status": 200,
			},
			wantProto: "http", wantTech: "", forbid1213: true,
		},
	}

	for _, tc := range modbusSpoofCases {
		line := mustMarshalLine(t, map[string]any{"record_type": "event", "event": tc.event})
		rep, err := Analyze(strings.NewReader(line + "\n"))
		if err != nil {
			t.Fatalf("%s: Analyze error: %v", tc.name, err)
		}
		if !slices.Contains(rep.Summary.Protocols, tc.wantProto) || slices.Contains(rep.Summary.Protocols, "modbus") {
			t.Errorf("%s: Protocols=%v, want %q without \"modbus\"", tc.name, rep.Summary.Protocols, tc.wantProto)
		}
		gotMITRE := map[string]bool{}
		for _, m := range rep.MITRE {
			gotMITRE[m.TechniqueID] = true
		}
		if tc.forbid1213 && gotMITRE["T1213"] {
			t.Errorf("%s: spoofed modbus-client/ UA falsely triggered T1213: %+v", tc.name, rep.MITRE)
		}
		if tc.wantTech != "" && !gotMITRE[tc.wantTech] {
			t.Errorf("%s: expected MITRE %s, got %+v", tc.name, tc.wantTech, rep.MITRE)
		}
		if strings.Contains(string(RenderMarkdown(rep)), "Modbus-TCP ICS/OT 工控 PLC 网络分段与写保护加固") {
			t.Errorf("%s: RenderMarkdown unexpectedly emitted Modbus containment guidance", tc.name)
		}
		if strings.Contains(string(RenderSigmaYAML(rep)), `"modbus_decoy"`) {
			t.Errorf("%s: RenderSigmaYAML unexpectedly emitted \"modbus_decoy\"", tc.name)
		}
	}
}

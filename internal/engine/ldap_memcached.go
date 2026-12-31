package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// LDAPProbe carries sanitized RFC 4511 LDAPv3 ASN.1 BER directory decoy
// session telemetry captured by internal/ldapdecoy.
type LDAPProbe struct {
	IP                string
	BindDN            string
	AuthMethod        string
	AuthAttempted     bool
	TokenValid        bool
	TokenFormat       string
	TokenEpochLag     int
	TokenClaims       scene.TokenClaims
	ForgedToken       bool
	StartTLSRequested bool
	Operations        []string
	OpCount           int
	SearchBases       []string
	SearchFilters     []string
	WriteAttempted    bool
	IssuedTokens      []DataDecoyIssuedToken
	BytesRead         int
	BytesWritten      int
	StallMS           int64
}

// MemcachedProbe carries sanitized Memcached ASCII cache protocol decoy
// session telemetry captured by internal/memcacheddecoy.
type MemcachedProbe struct {
	IP              string
	ClientTag       string
	TokenValid      bool
	TokenFormat     string
	TokenEpochLag   int
	TokenClaims     scene.TokenClaims
	ForgedToken     bool
	Commands        []string
	CommandCount    int
	SensitiveKeys   []string
	WrittenKeys     []string
	WritesAttempted int
	StatsEnumerated bool
	IssuedTokens    []DataDecoyIssuedToken
	BytesRead       int
	BytesWritten    int
	StallMS         int64
}

func hasOpWithPrefix(ops []string, prefix string) bool {
	for _, op := range ops {
		lo := strings.ToLower(strings.TrimSpace(op))
		if lo == prefix || strings.HasPrefix(lo, prefix+"_") || strings.HasPrefix(lo, prefix+" ") {
			return true
		}
	}
	return false
}

// RecordLDAPProbe attributes an RFC 4511 LDAPv3 directory decoy session to a
// campaign (TokenClaims > source IP > byWorker > new), records cross-protocol
// HoneyToken redemption & multi_worker_correlation (immediately promoting to
// L4/contain), registers LDAP-minted HoneyTokens (ChannelLDAP=26), updates
// CampaignMeter & TotalLDAPProbes, and fans out telemetry sinks and SSE
// verdicts outside locks.
func (s *Store) RecordLDAPProbe(probe LDAPProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	bindDN := Sanitize(probe.BindDN, MaxFieldBytes)
	authMethod := Sanitize(probe.AuthMethod, 64)

	// Per-session BindDN isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	ua := "ldap-client"
	if bindDN != "" {
		ua = Sanitize("ldap-client/"+bindDN, MaxFieldBytes)
	}

	ops := sanitizeList(probe.Operations, 32, 64)
	searchBases := sanitizeList(probe.SearchBases, 16, 128)
	searchFilters := sanitizeList(probe.SearchFilters, 16, 128)

	hasSearch := len(searchBases) > 0 || len(searchFilters) > 0 || hasOpWithPrefix(ops, "search")

	path := "/ldap"
	switch {
	case probe.WriteAttempted:
		path = "/ldap/write"
	case hasSearch:
		path = "/ldap/search"
	case probe.AuthAttempted || bindDN != "":
		path = "/ldap/bind"
	}

	hasToken := probe.TokenValid && isValidHexCampaignID(probe.TokenClaims.CampaignID)

	resourceID := ""
	switch {
	case len(searchBases) > 0:
		resourceID = searchBases[0]
	case hasToken && probe.TokenClaims.TokenID != "":
		resourceID = Sanitize(probe.TokenClaims.TokenID, 64)
	case bindDN != "":
		resourceID = Sanitize(bindDN, 96)
	case len(searchFilters) > 0:
		resourceID = searchFilters[0]
	case len(ops) > 0:
		resourceID = ops[0]
	}

	opCount := max(probe.OpCount, len(ops))
	var sb strings.Builder
	if authMethod != "" {
		fmt.Fprintf(&sb, "auth_method=%s", authMethod)
	} else {
		sb.WriteString("auth_method=none")
	}
	if bindDN != "" {
		fmt.Fprintf(&sb, " bind_dn=%s", Sanitize(bindDN, 128))
	}
	if probe.AuthAttempted {
		switch {
		case hasToken:
			sb.WriteString(" auth=token_valid")
		case probe.ForgedToken:
			sb.WriteString(" auth=forged")
		default:
			sb.WriteString(" auth=attempted")
		}
	}
	if probe.StartTLSRequested {
		sb.WriteString(" starttls=true")
	}
	if probe.WriteAttempted {
		sb.WriteString(" write=true")
	}
	fmt.Fprintf(&sb, " ops=%d", opCount)
	if len(searchBases) > 0 {
		fmt.Fprintf(&sb, " bases=%s", strings.Join(searchBases[:min(len(searchBases), 3)], ";"))
	}
	if len(searchFilters) > 0 {
		fmt.Fprintf(&sb, " filters=%s", strings.Join(searchFilters[:min(len(searchFilters), 3)], ";"))
	}
	if len(ops) > 0 {
		fmt.Fprintf(&sb, " op=%s", ops[0])
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [ldap_probe] %s (ops=%d)", path, opCount)
	switch {
	case probe.WriteAttempted:
		dedupDetail = "write"
		extraAction = "ldap_write_attempt"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [ldap_probe] %s (目录写尝试, bind=%s, ops=%d)", path, Sanitize(bindDN, 64), opCount)
	case len(searchBases) > 0:
		dedupDetail = searchBases[0]
		extraAction = "ldap_directory_search"
		extraObject = searchBases[0]
		summary = fmt.Sprintf("捕获异常探测 [ldap_probe] %s (目录枚举 %s, ops=%d)", path, searchBases[0], opCount)
	case hasSearch:
		dedupDetail = "search"
		if len(searchFilters) > 0 {
			dedupDetail = searchFilters[0]
		}
		extraAction = "ldap_directory_search"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [ldap_probe] %s (目录检索 %s, ops=%d)", path, dedupDetail, opCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "ldap_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [ldap_probe] %s (伪造凭据, bind=%s)", path, Sanitize(bindDN, 64))
	case bindDN != "":
		dedupDetail = Sanitize(bindDN, 64)
		summary = fmt.Sprintf("捕获异常探测 [ldap_probe] %s (bind=%s, ops=%d)", path, dedupDetail, opCount)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "LDAP",
		path:          path,
		routeKind:     "ldap_decoy",
		probeCategory: "ldap_probe",
		protoLabel:    "LDAP",
		ownChannel:    scene.ChannelLDAP,
		resourceID:    resourceID,
		sample:        sample,
		dedupDetail:   dedupDetail,
		extraAction:   extraAction,
		extraObject:   extraObject,
		probeSummary:  summary,
		hasToken:      hasToken,
		forgedToken:   probe.ForgedToken,
		tokenEpochLag: max(0, probe.TokenEpochLag),
		tokenClaims:   probe.TokenClaims,
		issuedTokens:  probe.IssuedTokens,
		eventBytes:    eventBytes,
		stallMS:       max(int64(0), probe.StallMS),
		protoKind:     protoLDAP,
	})
}

// RecordMemcachedProbe attributes a Memcached ASCII cache decoy session to a
// campaign (TokenClaims > source IP > byWorker > new), records cross-protocol
// HoneyToken redemption & multi_worker_correlation (immediately promoting to
// L4/contain), registers Memcached-minted HoneyTokens (ChannelMemcached=27),
// updates CampaignMeter & TotalMemcachedProbes, and fans out telemetry sinks
// and SSE verdicts outside locks.
func (s *Store) RecordMemcachedProbe(probe MemcachedProbe) (Outcome, error) {
	ip := Sanitize(probe.IP, 64)
	clientTag := Sanitize(probe.ClientTag, 128)

	// Per-session ClientTag isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	ua := "memcached-client"
	if clientTag != "" {
		ua = Sanitize("memcached-client/"+clientTag, MaxFieldBytes)
	}

	cmds := sanitizeList(probe.Commands, 32, 64)
	sensKeys := sanitizeList(probe.SensitiveKeys, 16, 128)
	writtenKeys := sanitizeList(probe.WrittenKeys, 16, 128)

	hasWrite := probe.WritesAttempted > 0 || len(writtenKeys) > 0
	hasGet := len(sensKeys) > 0 || hasOpWithPrefix(cmds, "get") || hasOpWithPrefix(cmds, "gets")
	hasStats := probe.StatsEnumerated || hasOpWithPrefix(cmds, "stats") || hasOpWithPrefix(cmds, "lru_crawler")

	path := "/memcached"
	switch {
	case hasWrite:
		path = "/memcached/set"
	case hasGet:
		path = "/memcached/get"
	case hasStats:
		path = "/memcached/stats"
	}

	hasToken := probe.TokenValid && isValidHexCampaignID(probe.TokenClaims.CampaignID)

	resourceID := ""
	switch {
	case len(sensKeys) > 0:
		resourceID = sensKeys[0]
	case len(writtenKeys) > 0:
		resourceID = writtenKeys[0]
	case hasToken && probe.TokenClaims.TokenID != "":
		resourceID = Sanitize(probe.TokenClaims.TokenID, 64)
	case clientTag != "":
		resourceID = clientTag
	case hasStats:
		resourceID = "stats"
	}

	cmdCount := max(probe.CommandCount, len(cmds))
	writes := max(probe.WritesAttempted, len(writtenKeys))
	var sb strings.Builder
	if clientTag != "" {
		fmt.Fprintf(&sb, "client=%s", clientTag)
	} else {
		sb.WriteString("client=default")
	}
	switch {
	case hasToken:
		sb.WriteString(" auth=token_valid")
	case probe.ForgedToken:
		sb.WriteString(" auth=forged")
	}
	fmt.Fprintf(&sb, " cmds=%d", cmdCount)
	if hasStats {
		sb.WriteString(" stats=true")
	}
	if writes > 0 {
		fmt.Fprintf(&sb, " writes=%d", writes)
	}
	if len(sensKeys) > 0 {
		fmt.Fprintf(&sb, " sensitive=%s", strings.Join(sensKeys[:min(len(sensKeys), 4)], ","))
	}
	if len(writtenKeys) > 0 {
		fmt.Fprintf(&sb, " written=%s", strings.Join(writtenKeys[:min(len(writtenKeys), 4)], ","))
	}
	if len(cmds) > 0 {
		fmt.Fprintf(&sb, " cmd=%s", cmds[0])
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [memcached_probe] %s (cmds=%d)", path, cmdCount)
	switch {
	case len(sensKeys) > 0:
		dedupDetail = sensKeys[0]
		extraAction = "memcached_sensitive_key"
		extraObject = sensKeys[0]
		summary = fmt.Sprintf("捕获异常探测 [memcached_probe] %s (敏感缓存键 %s, cmds=%d)", path, sensKeys[0], cmdCount)
	case hasWrite:
		dedupDetail = "write"
		if len(writtenKeys) > 0 {
			dedupDetail = writtenKeys[0]
		}
		extraAction = "memcached_cache_write"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [memcached_probe] %s (缓存写入 %s, writes=%d, cmds=%d)", path, dedupDetail, writes, cmdCount)
	case hasStats:
		dedupDetail = "stats"
		extraAction = "memcached_stats_enum"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [memcached_probe] %s (缓存统计枚举, cmds=%d)", path, cmdCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "memcached_token_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [memcached_probe] %s (伪造凭据, cmds=%d)", path, cmdCount)
	case clientTag != "":
		dedupDetail = clientTag
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "MEMCACHED",
		path:          path,
		routeKind:     "memcached_decoy",
		probeCategory: "memcached_probe",
		protoLabel:    "Memcached",
		ownChannel:    scene.ChannelMemcached,
		resourceID:    resourceID,
		sample:        sample,
		dedupDetail:   dedupDetail,
		extraAction:   extraAction,
		extraObject:   extraObject,
		probeSummary:  summary,
		hasToken:      hasToken,
		forgedToken:   probe.ForgedToken,
		tokenEpochLag: max(0, probe.TokenEpochLag),
		tokenClaims:   probe.TokenClaims,
		issuedTokens:  probe.IssuedTokens,
		eventBytes:    eventBytes,
		stallMS:       max(int64(0), probe.StallMS),
		protoKind:     protoMemcached,
	})
}

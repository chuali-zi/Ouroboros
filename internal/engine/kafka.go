package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// KafkaIssuedToken describes a HoneyToken minted during an Apache Kafka binary
// wire-protocol decoy session and reported back to Store on close. It aliases
// DataDecoyIssuedToken so adapters can pass either type seamlessly.
type KafkaIssuedToken = DataDecoyIssuedToken

// KafkaProbe carries sanitized Apache Kafka binary wire-protocol decoy session
// telemetry. Plaintext credentials and SASL/SCRAM proofs are strictly never
// accepted or stored; only AuthPayloadLen and sanitized metadata are recorded.
type KafkaProbe struct {
	RemoteIP        string
	ClientID        string
	ClientSoftware  string
	AuthMechanism   string
	Username        string
	AuthAttempted   bool
	AuthPayloadLen  int
	WriteAttempted  bool
	APIKeys         []string
	RequestCount    int
	Topics          []string
	TokenIssued     string
	IssuedTokens    []KafkaIssuedToken
	TokenRedeemed   bool
	TokenFormat     string
	TokenEpochLag   int
	RedeemedClaims  scene.TokenClaims
	RedeemedChannel string
	RedeemedWorker  string
	ForgedToken     bool
	BytesRead       int
	BytesWritten    int
	StallMS         int64
}

func hasKafkaFetchAPI(apiKeys []string) bool {
	for _, k := range apiKeys {
		if strings.EqualFold(strings.TrimSpace(k), "fetch") {
			return true
		}
	}
	return false
}

func hasKafkaAuthAPI(apiKeys []string) bool {
	for _, k := range apiKeys {
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "saslauthenticate", "saslhandshake":
			return true
		}
	}
	return false
}

func hasKafkaMetadataAPI(apiKeys []string) bool {
	for _, k := range apiKeys {
		if strings.EqualFold(strings.TrimSpace(k), "metadata") {
			return true
		}
	}
	return false
}

// RecordKafkaProbe attributes an Apache Kafka binary wire-protocol decoy
// session to a campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers Kafka-minted HoneyTokens
// (ChannelKafka=39), updates CampaignMeter & TotalKafkaProbes, and fans out
// telemetry sinks and SSE verdicts strictly outside all locks.
func (s *Store) RecordKafkaProbe(probe KafkaProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	clientID := Sanitize(probe.ClientID, 128)
	clientSoftware := Sanitize(probe.ClientSoftware, 128)
	authMech := Sanitize(strings.ToUpper(strings.TrimSpace(probe.AuthMechanism)), 32)
	username := Sanitize(probe.Username, 64)
	authPayloadLen := max(0, probe.AuthPayloadLen)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	apiKeys := sanitizeList(probe.APIKeys, 32, 64)
	topics := sanitizeList(probe.Topics, 16, 128)
	reqCount := max(probe.RequestCount, len(apiKeys))

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	// Fallback priority: Username > ClientID > ClientSoftware > "unknown".
	clientTag := username
	if clientTag == "" {
		clientTag = clientID
	}
	if clientTag == "" {
		clientTag = clientSoftware
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("kafka-client/"+clientTag, MaxFieldBytes)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)
	authAttempted := probe.AuthAttempted || authPayloadLen > 0 || authMech != "" || hasToken || probe.ForgedToken || hasKafkaAuthAPI(apiKeys)

	isWrite := probe.WriteAttempted
	isFetch := hasKafkaFetchAPI(apiKeys)
	isMetadata := hasKafkaMetadataAPI(apiKeys)

	// Path priority: /kafka/produce > /kafka/fetch > /kafka/auth > /kafka/metadata > /kafka.
	path := "/kafka"
	switch {
	case isWrite:
		path = "/kafka/produce"
	case isFetch:
		path = "/kafka/fetch"
	case authAttempted:
		path = "/kafka/auth"
	case isMetadata:
		path = "/kafka/metadata"
	}

	primaryTopic := ""
	if len(topics) > 0 {
		primaryTopic = topics[0]
	}

	resourceID := ""
	switch {
	case primaryTopic != "":
		resourceID = primaryTopic
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case username != "":
		resourceID = username
	case clientID != "":
		resourceID = clientID
	case clientSoftware != "":
		resourceID = clientSoftware
	case len(apiKeys) > 0:
		resourceID = apiKeys[0]
	}

	// Merge explicit IssuedTokens and primary TokenIssued (supporting either
	// a formatted TokenID "ht-..." or a raw signed HoneyToken).
	issued := make([]DataDecoyIssuedToken, 0, len(probe.IssuedTokens)+1)
	seenTID := make(map[string]bool, len(probe.IssuedTokens)+1)
	for i := 0; i < len(probe.IssuedTokens) && len(issued) < maxDataDecoyIssuedItems; i++ {
		it := probe.IssuedTokens[i]
		tid := Sanitize(it.TokenID, 64)
		if tid == "" || seenTID[tid] {
			continue
		}
		seenTID[tid] = true
		it.TokenID = tid
		if it.Channel == 0 {
			it.Channel = scene.ChannelKafka
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelKafka
		depth := 0
		if hasToken {
			depth = int(claims.Depth)
		}
		if cl, _, _, ok := scene.VerifyAnyTokenWindow(s.EpochWindow(), rawIssued); ok {
			tid = cl.TokenID
			if cl.Channel != 0 {
				ch = cl.Channel
			}
			depth = int(cl.Depth)
		} else {
			tid = Sanitize(rawIssued, 64)
		}
		if tid != "" && !seenTID[tid] {
			slot := "kafka:session"
			if primaryTopic != "" {
				slot = Sanitize("kafka:"+primaryTopic, 64)
			} else if isFetch {
				slot = "kafka:fetch"
			}
			issued = append(issued, DataDecoyIssuedToken{
				TokenID: tid,
				Slot:    slot,
				Channel: ch,
				Depth:   depth,
			})
		}
	}

	var sb strings.Builder
	writeField := func(format string, args ...any) {
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, format, args...)
	}
	if clientID != "" {
		writeField("client_id=%s", clientID)
	}
	if clientSoftware != "" {
		writeField("software=%s", clientSoftware)
	}
	if authMech != "" {
		writeField("mech=%s", authMech)
	}
	if username != "" {
		writeField("user=%s", username)
	}
	if authPayloadLen > 0 {
		writeField("auth_len=%d", authPayloadLen)
	}
	if authAttempted {
		switch {
		case hasToken:
			writeField("auth=token_valid")
		case probe.ForgedToken:
			writeField("auth=forged")
		default:
			writeField("auth=attempted")
		}
	}
	if hasToken && redeemedCh == "" && claims.Channel != 0 {
		redeemedCh = scene.ChannelName(claims.Channel)
	}
	if redeemedCh != "" {
		writeField("redeemed_ch=%s", redeemedCh)
	}
	if redeemedWorker != "" {
		writeField("redeemed_worker=%s", redeemedWorker)
	}
	if reqCount > 0 {
		if len(apiKeys) > 0 {
			writeField("apis=%d[%s]", reqCount, strings.Join(apiKeys[:min(len(apiKeys), 8)], ","))
		} else {
			writeField("apis=%d", reqCount)
		}
	}
	if len(topics) > 0 {
		writeField("topics=%s", strings.Join(topics[:min(len(topics), 4)], ","))
	}
	if isWrite {
		writeField("write=true")
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [kafka_probe] %s (client=%s, reqs=%d)", path, clientTag, reqCount)
	switch {
	case isWrite:
		dedupDetail = primaryTopic
		if dedupDetail == "" {
			dedupDetail = "produce"
		}
		extraAction = "kafka_produce_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [kafka_probe] %s (Kafka写入尝试 %s, client=%s, reqs=%d)", path, dedupDetail, clientTag, reqCount)
	case isFetch:
		dedupDetail = primaryTopic
		if dedupDetail == "" {
			dedupDetail = "fetch"
		}
		extraAction = "kafka_topic_fetch"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [kafka_probe] %s (敏感主题拉取 %s, client=%s, reqs=%d)", path, dedupDetail, clientTag, reqCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "kafka_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [kafka_probe] %s (伪造凭据, client=%s)", path, clientTag)
	case authAttempted:
		dedupDetail = username
		if dedupDetail == "" {
			dedupDetail = authMech
		}
		if dedupDetail == "" {
			dedupDetail = "auth"
		}
		extraAction = "kafka_auth_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [kafka_probe] %s (SASL认证尝试 %s, client=%s)", path, dedupDetail, clientTag)
	case isMetadata:
		dedupDetail = primaryTopic
		if dedupDetail == "" {
			dedupDetail = "metadata"
		}
		extraAction = "kafka_metadata_enum"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [kafka_probe] %s (集群元数据枚举 %s, client=%s, reqs=%d)", path, dedupDetail, clientTag, reqCount)
	default:
		dedupDetail = clientTag
		extraAction = "kafka_handshake"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [kafka_probe] %s (Kafka线缆握手探测 client=%s, reqs=%d)", path, clientTag, reqCount)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "KAFKA",
		path:          path,
		routeKind:     "kafka_decoy",
		probeCategory: "kafka_probe",
		protoLabel:    "Kafka",
		ownChannel:    scene.ChannelKafka,
		resourceID:    resourceID,
		sample:        sample,
		dedupDetail:   dedupDetail,
		extraAction:   extraAction,
		extraObject:   extraObject,
		probeSummary:  summary,
		hasToken:      hasToken,
		forgedToken:   probe.ForgedToken,
		tokenEpochLag: max(0, probe.TokenEpochLag),
		tokenClaims:   claims,
		issuedTokens:  issued,
		eventBytes:    eventBytes,
		stallMS:       max(int64(0), probe.StallMS),
		protoKind:     protoKafka,
	})
}

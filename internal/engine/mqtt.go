package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// MQTTIssuedToken describes a HoneyToken minted during an MQTT 3.1.1 IoT/OT
// broker wire-protocol decoy session and reported back to Store on close.
// It aliases DataDecoyIssuedToken so adapters can pass either type seamlessly.
type MQTTIssuedToken = DataDecoyIssuedToken

// MQTTProbe carries sanitized MQTT 3.1.1 / 3.1 wire-protocol decoy session
// telemetry captured by internal/mqttdecoy. Plaintext passwords are never
// accepted or logged; only PasswordLen and sanitized metadata are recorded.
type MQTTProbe struct {
	RemoteIP          string
	ProtocolName      string
	ProtocolLevel     uint8
	ClientID          string
	Username          string
	PasswordLen       int
	CleanSession      bool
	KeepAlive         uint16
	WillTopic         string
	AuthAttempted     bool
	Subscriptions     []string
	PublishedTopics   []string
	PublishedSnippets []string
	Operations        []string
	PacketsSeen       int
	RetainedPushed    int
	WriteAttempted    bool
	CleanDisconnect   bool
	TokenIssued       string
	IssuedTokens      []MQTTIssuedToken
	TokenRedeemed     bool
	TokenFormat       string
	TokenEpochLag     int
	RedeemedClaims    scene.TokenClaims
	RedeemedChannel   string
	RedeemedWorker    string
	ForgedToken       bool
	BytesRead         int
	BytesWritten      int
	StallMS           int64
}

// RecordMQTTProbe attributes an MQTT 3.1.1 / 3.1 wire-protocol decoy session to
// a campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers MQTT-minted HoneyTokens
// (ChannelMQTT=35), updates CampaignMeter & TotalMQTTProbes, and fans out
// telemetry sinks and SSE verdicts strictly outside all locks.
func (s *Store) RecordMQTTProbe(probe MQTTProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	protoName := Sanitize(probe.ProtocolName, 16)
	clientID := Sanitize(probe.ClientID, 128)
	username := Sanitize(probe.Username, 64)
	willTopic := Sanitize(probe.WillTopic, 128)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)
	pwLen := max(0, probe.PasswordLen)

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	// Fallback priority: ClientID > Username > "unknown".
	clientTag := clientID
	if clientTag == "" {
		clientTag = username
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("mqtt-client/"+clientTag, MaxFieldBytes)

	subs := sanitizeList(probe.Subscriptions, 32, 128)
	pubTopics := sanitizeList(probe.PublishedTopics, 16, 128)
	pubSnippets := sanitizeList(probe.PublishedSnippets, 8, 128)
	ops := sanitizeList(probe.Operations, 32, 64)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)
	authAttempted := probe.AuthAttempted || username != "" || pwLen > 0 || hasToken || probe.ForgedToken

	hasPublish := probe.WriteAttempted || len(pubTopics) > 0 || hasOpWithPrefix(ops, "publish") || hasOpWithPrefix(ops, "pubrel")
	hasSubscribe := len(subs) > 0 || probe.RetainedPushed > 0 || hasOpWithPrefix(ops, "subscribe")
	hasConnect := protoName != "" || probe.ProtocolLevel != 0 || clientID != "" || authAttempted || willTopic != "" || hasOpWithPrefix(ops, "connect")

	// Path priority: /mqtt/publish > /mqtt/subscribe > /mqtt/connect > /mqtt.
	path := "/mqtt"
	switch {
	case hasPublish:
		path = "/mqtt/publish"
	case hasSubscribe:
		path = "/mqtt/subscribe"
	case hasConnect:
		path = "/mqtt/connect"
	}

	resourceID := ""
	switch {
	case len(pubTopics) > 0:
		resourceID = pubTopics[0]
	case len(subs) > 0:
		resourceID = subs[0]
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case clientID != "":
		resourceID = clientID
	case username != "":
		resourceID = username
	case willTopic != "":
		resourceID = willTopic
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
			it.Channel = scene.ChannelMQTT
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelMQTT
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
			slot := "mqtt:retained"
			if len(subs) > 0 {
				slot = "mqtt:" + subs[0]
			} else if len(pubTopics) > 0 {
				slot = "mqtt:" + pubTopics[0]
			}
			issued = append(issued, DataDecoyIssuedToken{
				TokenID: tid,
				Slot:    slot,
				Channel: ch,
				Depth:   depth,
			})
		}
	}

	packetsSeen := max(probe.PacketsSeen, len(ops))
	retainedPushed := max(0, probe.RetainedPushed)

	var sb strings.Builder
	writeField := func(format string, args ...any) {
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, format, args...)
	}
	if protoName != "" || probe.ProtocolLevel != 0 {
		if protoName == "" {
			protoName = "MQTT"
		}
		writeField("proto=%s/%d", protoName, probe.ProtocolLevel)
	}
	if clientID != "" {
		writeField("client_id=%s", clientID)
	}
	if username != "" {
		writeField("user=%s", username)
	}
	if pwLen > 0 {
		writeField("pass_len=%d", pwLen)
	}
	if probe.CleanSession {
		writeField("clean=true")
	}
	if probe.KeepAlive > 0 {
		writeField("keepalive=%d", probe.KeepAlive)
	}
	if willTopic != "" {
		writeField("will=%s", willTopic)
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
	if probe.WriteAttempted || len(pubTopics) > 0 {
		writeField("write=true")
	}
	if probe.CleanDisconnect {
		writeField("clean_disc=true")
	}
	writeField("packets=%d", packetsSeen)
	if retainedPushed > 0 {
		writeField("retained=%d", retainedPushed)
	}
	if len(subs) > 0 {
		writeField("subs=%s", strings.Join(subs[:min(len(subs), 4)], ","))
	}
	if len(pubTopics) > 0 {
		writeField("pubs=%s", strings.Join(pubTopics[:min(len(pubTopics), 4)], ","))
	}
	if len(ops) > 0 {
		writeField("ops=%s", strings.Join(ops[:min(len(ops), 6)], ","))
	}
	if len(pubSnippets) > 0 {
		writeField("snippet=%s", Sanitize(pubSnippets[0], 96))
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [mqtt_probe] %s (client=%s, packets=%d)", path, clientTag, packetsSeen)
	switch {
	case hasPublish:
		dedupDetail = "publish"
		if len(pubTopics) > 0 {
			dedupDetail = pubTopics[0]
		}
		extraAction = "mqtt_topic_publish"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [mqtt_probe] %s (主题发布尝试 %s, packets=%d)", path, dedupDetail, packetsSeen)
	case hasSubscribe:
		dedupDetail = "subscribe"
		if len(subs) > 0 {
			dedupDetail = subs[0]
		}
		extraAction = "mqtt_topic_subscribe"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [mqtt_probe] %s (主题订阅枚举 %s, retained=%d, packets=%d)", path, dedupDetail, retainedPushed, packetsSeen)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "mqtt_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [mqtt_probe] %s (伪造凭据, client=%s)", path, clientTag)
	case hasConnect:
		dedupDetail = clientTag
		extraAction = "mqtt_broker_connect"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [mqtt_probe] %s (Broker连接探测 client=%s, packets=%d)", path, clientTag, packetsSeen)
	default:
		dedupDetail = clientTag
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "MQTT",
		path:          path,
		routeKind:     "mqtt_decoy",
		probeCategory: "mqtt_probe",
		protoLabel:    "MQTT",
		ownChannel:    scene.ChannelMQTT,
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
		protoKind:     protoMQTT,
	})
}

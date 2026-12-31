package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// AMQPProbe carries sanitized AMQP 0-9-1 / RabbitMQ wire-protocol decoy
// session telemetry captured by internal/amqpdecoy.
type AMQPProbe struct {
	RemoteIP        string
	ClientProduct   string
	ClientPlatform  string
	ConnectionName  string
	Mechanism       string
	Username        string
	VHost           string
	AuthAttempted   bool
	Operations      []string
	QueuesAccessed  []string
	FramesSeen      int
	WriteAttempted  bool
	TokenIssued     string
	IssuedTokens    []DataDecoyIssuedToken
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

func normalizeProbeIP(raw string) string {
	s := Sanitize(raw, 64)
	if s == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().String()
	}
	return s
}

// RecordAMQPProbe attributes an AMQP 0-9-1 / RabbitMQ wire-protocol decoy
// session to a campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers AMQP-minted HoneyTokens (ChannelAMQP=31),
// updates CampaignMeter & TotalAMQPProbes, and fans out telemetry sinks and
// SSE verdicts outside all locks.
func (s *Store) RecordAMQPProbe(probe AMQPProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	connName := Sanitize(probe.ConnectionName, 128)
	clientProduct := Sanitize(probe.ClientProduct, 128)
	clientPlatform := Sanitize(probe.ClientPlatform, 64)
	mechanism := Sanitize(strings.ToUpper(strings.TrimSpace(probe.Mechanism)), 32)
	username := Sanitize(probe.Username, 64)
	vhost := Sanitize(probe.VHost, 64)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	clientTag := connName
	if clientTag == "" {
		clientTag = clientProduct
	}
	if clientTag == "" {
		clientTag = username
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("amqp-client/"+clientTag, MaxFieldBytes)

	ops := sanitizeList(probe.Operations, 32, 64)
	queues := sanitizeList(probe.QueuesAccessed, 16, 128)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)
	authAttempted := probe.AuthAttempted || mechanism != "" || username != "" || hasToken || probe.ForgedToken

	hasConsume := hasOpWithPrefix(ops, "basic.consume") || hasOpWithPrefix(ops, "consume")
	hasGet := len(queues) > 0 || hasOpWithPrefix(ops, "basic.get") || hasOpWithPrefix(ops, "queue.declare") || hasOpWithPrefix(ops, "get")

	path := "/amqp"
	switch {
	case probe.WriteAttempted:
		path = "/amqp/publish"
	case hasConsume:
		path = "/amqp/consume"
	case hasGet:
		path = "/amqp/get"
	case authAttempted:
		path = "/amqp/auth"
	}

	resourceID := ""
	switch {
	case len(queues) > 0:
		resourceID = queues[0]
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case vhost != "":
		resourceID = vhost
	case connName != "":
		resourceID = connName
	case clientProduct != "":
		resourceID = clientProduct
	case username != "":
		resourceID = username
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
			it.Channel = scene.ChannelAMQP
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelAMQP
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
			slot := "amqp:queue"
			if len(queues) > 0 {
				slot = "amqp:" + queues[0]
			}
			issued = append(issued, DataDecoyIssuedToken{
				TokenID: tid,
				Slot:    slot,
				Channel: ch,
				Depth:   depth,
			})
		}
	}

	framesSeen := max(probe.FramesSeen, len(ops))
	var sb strings.Builder
	if mechanism != "" {
		fmt.Fprintf(&sb, "mech=%s", mechanism)
	} else {
		sb.WriteString("mech=none")
	}
	if username != "" {
		fmt.Fprintf(&sb, " user=%s", username)
	}
	if vhost != "" {
		fmt.Fprintf(&sb, " vhost=%s", vhost)
	}
	if connName != "" {
		fmt.Fprintf(&sb, " conn=%s", connName)
	}
	if clientProduct != "" {
		fmt.Fprintf(&sb, " product=%s", clientProduct)
	}
	if clientPlatform != "" {
		fmt.Fprintf(&sb, " platform=%s", clientPlatform)
	}
	if authAttempted {
		switch {
		case hasToken:
			sb.WriteString(" auth=token_valid")
		case probe.ForgedToken:
			sb.WriteString(" auth=forged")
		default:
			sb.WriteString(" auth=attempted")
		}
	}
	if hasToken && redeemedCh == "" && claims.Channel != 0 {
		redeemedCh = scene.ChannelName(claims.Channel)
	}
	if redeemedCh != "" {
		fmt.Fprintf(&sb, " redeemed_ch=%s", redeemedCh)
	}
	if redeemedWorker != "" {
		fmt.Fprintf(&sb, " redeemed_worker=%s", redeemedWorker)
	}
	if probe.WriteAttempted {
		sb.WriteString(" write=true")
	}
	fmt.Fprintf(&sb, " frames=%d", framesSeen)
	if len(queues) > 0 {
		fmt.Fprintf(&sb, " queues=%s", strings.Join(queues[:min(len(queues), 4)], ","))
	}
	if len(ops) > 0 {
		fmt.Fprintf(&sb, " ops=%s", strings.Join(ops[:min(len(ops), 4)], ","))
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [amqp_probe] %s (vhost=%s, frames=%d)", path, vhost, framesSeen)
	switch {
	case probe.WriteAttempted:
		dedupDetail = "publish"
		if len(queues) > 0 {
			dedupDetail = queues[0]
		}
		extraAction = "amqp_queue_publish"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [amqp_probe] %s (消息发布尝试 %s, vhost=%s, frames=%d)", path, dedupDetail, vhost, framesSeen)
	case len(queues) > 0:
		dedupDetail = queues[0]
		extraAction = "amqp_queue_access"
		extraObject = queues[0]
		summary = fmt.Sprintf("捕获异常探测 [amqp_probe] %s (队列访问 %s, vhost=%s, frames=%d)", path, queues[0], vhost, framesSeen)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "amqp_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [amqp_probe] %s (伪造凭据, user=%s)", path, username)
	case vhost != "":
		dedupDetail = vhost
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
		method:        "AMQP",
		path:          path,
		routeKind:     "amqp_decoy",
		probeCategory: "amqp_probe",
		protoLabel:    "AMQP",
		ownChannel:    scene.ChannelAMQP,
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
		protoKind:     protoAMQP,
	})
}

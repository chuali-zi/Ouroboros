package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// NATSIssuedToken describes a HoneyToken minted during a NATS/JetStream
// wire-protocol decoy session and reported back to Store on close. It aliases
// DataDecoyIssuedToken so adapters can pass either type seamlessly.
type NATSIssuedToken = DataDecoyIssuedToken

// NATSProbe carries sanitized NATS/JetStream wire-protocol decoy session
// telemetry. Plaintext credentials, auth tokens, JWTs, NKeys, and signatures
// are strictly never accepted or stored; only AuthPayloadLen and sanitized
// metadata are recorded.
type NATSProbe struct {
	RemoteIP          string
	ClientName        string
	ClientLang        string
	Username          string
	AuthAttempted     bool
	AuthPayloadLen    int
	WriteAttempted    bool
	Commands          []string
	CommandCount      int
	Subscriptions     []string
	PublishedSubjects []string
	TokenIssued       string
	IssuedTokens      []NATSIssuedToken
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

// RecordNATSProbe attributes a NATS/JetStream wire-protocol decoy session to a
// campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers NATS-minted HoneyTokens
// (ChannelNATS=40), updates CampaignMeter & TotalNATSProbes, and fans out
// telemetry sinks and SSE verdicts strictly outside all locks.
func (s *Store) RecordNATSProbe(probe NATSProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	clientName := Sanitize(probe.ClientName, 64)
	clientLang := Sanitize(probe.ClientLang, 64)
	username := Sanitize(probe.Username, 64)
	authPayloadLen := max(0, probe.AuthPayloadLen)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	cmds := sanitizeList(probe.Commands, 32, 32)
	subs := sanitizeList(probe.Subscriptions, 32, 128)
	pubs := sanitizeList(probe.PublishedSubjects, 16, 128)
	cmdCount := max(probe.CommandCount, len(cmds))

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	// Fallback priority: Username > ClientName > ClientLang > "unknown".
	clientTag := username
	if clientTag == "" {
		clientTag = clientName
	}
	if clientTag == "" {
		clientTag = clientLang
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("nats-client/"+clientTag, MaxFieldBytes)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)
	authAttempted := probe.AuthAttempted || authPayloadLen > 0 || hasToken || probe.ForgedToken

	isWrite := probe.WriteAttempted
	isSub := len(subs) > 0

	// Path priority: /nats/pub > /nats/sub > /nats/auth > /nats.
	path := "/nats"
	switch {
	case isWrite:
		path = "/nats/pub"
	case isSub:
		path = "/nats/sub"
	case authAttempted:
		path = "/nats/auth"
	}

	primarySubject := ""
	switch {
	case isWrite && len(pubs) > 0:
		primarySubject = pubs[0]
	case len(subs) > 0:
		primarySubject = subs[0]
	case len(pubs) > 0:
		primarySubject = pubs[0]
	}

	resourceID := ""
	switch {
	case primarySubject != "":
		resourceID = primarySubject
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case username != "":
		resourceID = username
	case clientName != "":
		resourceID = clientName
	case clientLang != "":
		resourceID = clientLang
	case len(cmds) > 0:
		resourceID = cmds[0]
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
			it.Channel = scene.ChannelNATS
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelNATS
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
			slot := "nats:session"
			if primarySubject != "" {
				slot = Sanitize("nats:"+primarySubject, 64)
			} else if isSub {
				slot = "nats:sub"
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
	if clientName != "" {
		writeField("client=%s", clientName)
	}
	if clientLang != "" {
		writeField("lang=%s", clientLang)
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
	if cmdCount > 0 {
		if len(cmds) > 0 {
			writeField("cmds=%d[%s]", cmdCount, strings.Join(cmds[:min(len(cmds), 8)], ","))
		} else {
			writeField("cmds=%d", cmdCount)
		}
	}
	if len(subs) > 0 {
		writeField("subs=%s", strings.Join(subs[:min(len(subs), 4)], ","))
	}
	if len(pubs) > 0 {
		writeField("pubs=%s", strings.Join(pubs[:min(len(pubs), 4)], ","))
	}
	if isWrite {
		writeField("write=true")
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [nats_probe] %s (client=%s, cmds=%d)", path, clientTag, cmdCount)
	switch {
	case isWrite:
		dedupDetail = primarySubject
		if dedupDetail == "" {
			dedupDetail = "pub"
		}
		extraAction = "nats_pub_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [nats_probe] %s (NATS写入尝试 %s, client=%s, cmds=%d)", path, dedupDetail, clientTag, cmdCount)
	case isSub:
		dedupDetail = subs[0]
		extraAction = "nats_subject_sub"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [nats_probe] %s (敏感主题订阅 %s, client=%s, cmds=%d)", path, dedupDetail, clientTag, cmdCount)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "nats_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [nats_probe] %s (伪造凭据, client=%s)", path, clientTag)
	case authAttempted:
		dedupDetail = username
		if dedupDetail == "" {
			dedupDetail = "auth"
		}
		extraAction = "nats_auth_attempt"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [nats_probe] %s (NATS认证尝试 %s, client=%s)", path, dedupDetail, clientTag)
	default:
		dedupDetail = clientTag
		extraAction = "nats_handshake"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [nats_probe] %s (NATS线缆握手探测 client=%s, cmds=%d)", path, clientTag, cmdCount)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "NATS",
		path:          path,
		routeKind:     "nats_decoy",
		probeCategory: "nats_probe",
		protoLabel:    "NATS",
		ownChannel:    scene.ChannelNATS,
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
		protoKind:     protoNATS,
	})
}

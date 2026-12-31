package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// SOCKSIssuedToken describes a HoneyToken minted during a SOCKS5
// (RFC 1928/1929) proxy pivot decoy session and reported back to Store on
// close. It aliases DataDecoyIssuedToken so adapters can pass either type
// seamlessly.
type SOCKSIssuedToken = DataDecoyIssuedToken

// SOCKSProbe carries sanitized SOCKS5 (RFC 1928/1929) wire-protocol proxy decoy
// session telemetry captured by internal/socksdecoy. Plaintext passwords are
// never accepted or logged; only PasswordLen and sanitized metadata are
// recorded.
type SOCKSProbe struct {
	RemoteIP        string
	ProtocolVersion uint8
	AuthMethods     []uint8
	SelectedMethod  uint8
	AuthAttempted   bool
	Username        string
	PasswordLen     int
	Command         uint8
	CommandName     string
	AddressType     uint8
	TargetHost      string
	TargetPort      uint16
	TargetClass     string
	TunnelProtocol  string
	TunnelMethod    string
	TunnelPath      string
	TunnelSnippet   string
	TokenIssued     string
	IssuedTokens    []SOCKSIssuedToken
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

func formatSOCKSAuthMethods(methods []uint8) string {
	if len(methods) == 0 {
		return ""
	}
	n := min(len(methods), 16)
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "0x%02x", methods[i])
	}
	return b.String()
}

// RecordSOCKSProbe attributes a SOCKS5 (RFC 1928/1929) proxy decoy session to a
// campaign (RedeemedClaims > source IP > byWorker > new), records
// cross-protocol HoneyToken redemption & multi_worker_correlation (immediately
// promoting to L4/contain), registers SOCKS5-minted HoneyTokens
// (ChannelSOCKS=37), updates CampaignMeter & TotalSOCKSProbes, and fans out
// telemetry sinks and SSE verdicts strictly outside all locks.
func (s *Store) RecordSOCKSProbe(probe SOCKSProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	username := Sanitize(probe.Username, 64)
	pwLen := max(0, probe.PasswordLen)
	cmdName := Sanitize(strings.ToUpper(strings.TrimSpace(probe.CommandName)), 32)
	if cmdName == "" && probe.Command != 0 {
		switch probe.Command {
		case 0x01:
			cmdName = "CONNECT"
		case 0x02:
			cmdName = "BIND"
		case 0x03:
			cmdName = "UDP_ASSOCIATE"
		default:
			cmdName = "UNKNOWN"
		}
	}
	targetHost := Sanitize(probe.TargetHost, 255)
	targetClass := Sanitize(strings.ToLower(strings.TrimSpace(probe.TargetClass)), 32)
	tunnelProto := Sanitize(strings.ToLower(strings.TrimSpace(probe.TunnelProtocol)), 16)
	tunnelMethod := Sanitize(strings.ToUpper(strings.TrimSpace(probe.TunnelMethod)), 16)
	tunnelPath := Sanitize(probe.TunnelPath, 128)
	tunnelSnippet := Sanitize(probe.TunnelSnippet, 128)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	// Fallback priority: Username > TargetClass > "unknown".
	clientTag := username
	if clientTag == "" {
		clientTag = targetClass
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("socks5-client/"+clientTag, MaxFieldBytes)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)
	authAttempted := probe.AuthAttempted || username != "" || pwLen > 0 || hasToken || probe.ForgedToken

	isIMDS := targetClass == "imds"
	isConnect := probe.Command == 0x01 || cmdName == "CONNECT"
	isBind := probe.Command == 0x02 || cmdName == "BIND"
	isUDP := probe.Command == 0x03 || cmdName == "UDP_ASSOCIATE" || cmdName == "UDP"

	// Path priority: /socks5/imds > /socks5/connect > /socks5/bind > /socks5/udp > /socks5.
	path := "/socks5"
	switch {
	case isIMDS:
		path = "/socks5/imds"
	case isConnect:
		path = "/socks5/connect"
	case isBind:
		path = "/socks5/bind"
	case isUDP:
		path = "/socks5/udp"
	}

	targetAddr := ""
	if targetHost != "" {
		if probe.TargetPort > 0 {
			if strings.Contains(targetHost, ":") {
				targetAddr = fmt.Sprintf("[%s]:%d", targetHost, probe.TargetPort)
			} else {
				targetAddr = fmt.Sprintf("%s:%d", targetHost, probe.TargetPort)
			}
		} else {
			targetAddr = targetHost
		}
		targetAddr = Sanitize(targetAddr, 128)
	}

	resourceID := ""
	switch {
	case targetAddr != "":
		resourceID = targetAddr
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case username != "":
		resourceID = username
	case targetClass != "":
		resourceID = targetClass
	case cmdName != "":
		resourceID = cmdName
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
			it.Channel = scene.ChannelSOCKS
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelSOCKS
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
			slot := "socks5:pivot"
			if targetClass != "" {
				slot = "socks5:" + targetClass
			} else if cmdName != "" {
				slot = "socks5:" + strings.ToLower(cmdName)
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
	if probe.ProtocolVersion != 0 {
		writeField("ver=%d", probe.ProtocolVersion)
	}
	if mList := formatSOCKSAuthMethods(probe.AuthMethods); mList != "" {
		writeField("methods=%s", mList)
	}
	if len(probe.AuthMethods) > 0 || probe.SelectedMethod != 0 || authAttempted {
		writeField("sel=0x%02x", probe.SelectedMethod)
	}
	if username != "" {
		writeField("user=%s", username)
	}
	if pwLen > 0 {
		writeField("pass_len=%d", pwLen)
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
	if cmdName != "" {
		writeField("cmd=%s", cmdName)
	}
	if probe.AddressType != 0 {
		writeField("atyp=0x%02x", probe.AddressType)
	}
	if targetAddr != "" {
		writeField("target=%s", targetAddr)
	}
	if targetClass != "" {
		writeField("class=%s", targetClass)
	}
	if tunnelProto != "" {
		writeField("tunnel=%s", tunnelProto)
	}
	if tunnelMethod != "" {
		writeField("tmethod=%s", tunnelMethod)
	}
	if tunnelPath != "" {
		writeField("tpath=%s", tunnelPath)
	}
	if tunnelSnippet != "" {
		writeField("snippet=%s", Sanitize(tunnelSnippet, 96))
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [socks_probe] %s (user=%s)", path, clientTag)
	switch {
	case isIMDS:
		dedupDetail = targetAddr
		if dedupDetail == "" {
			dedupDetail = "imds"
		}
		extraAction = "socks5_imds_pivot"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [socks_probe] %s (云元数据内网穿透 %s, user=%s)", path, dedupDetail, clientTag)
	case isConnect:
		dedupDetail = targetAddr
		if dedupDetail == "" {
			dedupDetail = "connect"
		}
		cls := targetClass
		if cls == "" {
			cls = "unknown"
		}
		extraAction = "socks5_tcp_connect"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [socks_probe] %s (代理横向连接 %s [%s], user=%s)", path, dedupDetail, cls, clientTag)
	case isBind:
		dedupDetail = targetAddr
		if dedupDetail == "" {
			dedupDetail = "bind"
		}
		extraAction = "socks5_tcp_bind"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [socks_probe] %s (代理端口绑定尝试 %s, user=%s)", path, dedupDetail, clientTag)
	case isUDP:
		dedupDetail = targetAddr
		if dedupDetail == "" {
			dedupDetail = "udp"
		}
		extraAction = "socks5_udp_associate"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [socks_probe] %s (UDP中继尝试 %s, user=%s)", path, dedupDetail, clientTag)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "socks5_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [socks_probe] %s (伪造凭据, user=%s)", path, clientTag)
	default:
		dedupDetail = clientTag
		extraAction = "socks5_handshake"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [socks_probe] %s (SOCKS5代理握手探测 user=%s)", path, clientTag)
	}

	eventBytes := max(0, probe.BytesWritten)
	if eventBytes == 0 {
		eventBytes = max(0, probe.BytesRead)
	}

	return s.recordDataDecoyProbe(dataDecoyInput{
		ip:            ip,
		ua:            ua,
		method:        "SOCKS5",
		path:          path,
		routeKind:     "socks_decoy",
		probeCategory: "socks_probe",
		protoLabel:    "SOCKS5",
		ownChannel:    scene.ChannelSOCKS,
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
		protoKind:     protoSOCKS,
	})
}

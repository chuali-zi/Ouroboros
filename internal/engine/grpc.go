package engine

import (
	"fmt"
	"strings"

	"github.com/chuali-zi/Ouroboros/internal/scene"
)

// GRPCProbe carries sanitized gRPC / HTTP/2 cleartext (h2c) wire-protocol decoy
// session telemetry captured by internal/grpcdecoy.
type GRPCProbe struct {
	RemoteIP          string
	Authority         string
	UserAgent         string
	ClientTag         string
	Methods           []string
	Services          []string
	ReflectionQueried bool
	HealthChecked     bool
	CompressedFrame   bool
	FramesSeen        int
	StreamsSeen       int
	TokenIssued       string
	IssuedTokens      []DataDecoyIssuedToken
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

func isGRPCHealthTarget(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(lower, "/grpc.health.") || strings.HasPrefix(lower, "grpc.health.")
}

func isGRPCReflectionTarget(target string) bool {
	lower := strings.ToLower(strings.TrimSpace(target))
	return strings.HasPrefix(lower, "/grpc.reflection.") || strings.HasPrefix(lower, "grpc.reflection.")
}

// RecordGRPCProbe attributes a gRPC / HTTP/2 wire-protocol decoy session to a
// campaign (RedeemedClaims > source IP > byWorker > new), records cross-protocol
// HoneyToken redemption & multi_worker_correlation (immediately promoting to
// L4/contain), registers gRPC-minted HoneyTokens (ChannelGRPC=34), updates
// CampaignMeter & TotalGRPCProbes, and fans out telemetry sinks and SSE
// verdicts outside all locks.
func (s *Store) RecordGRPCProbe(probe GRPCProbe) (Outcome, error) {
	ip := normalizeProbeIP(probe.RemoteIP)
	authority := Sanitize(probe.Authority, 128)
	userAgent := Sanitize(probe.UserAgent, 128)
	clientTagRaw := Sanitize(probe.ClientTag, 128)
	redeemedCh := Sanitize(probe.RedeemedChannel, 32)
	redeemedWorker := Sanitize(probe.RedeemedWorker, 64)

	// Per-session Worker isolation ensures concurrent clients sharing an IP
	// (e.g. NAT or loopback simulation) receive distinct WorkerIDs.
	// Fallback priority: ClientTag > UserAgent > Authority > "unknown".
	clientTag := clientTagRaw
	if clientTag == "" {
		clientTag = userAgent
	}
	if clientTag == "" {
		clientTag = authority
	}
	if clientTag == "" {
		clientTag = "unknown"
	}
	ua := Sanitize("grpc-client/"+clientTag, MaxFieldBytes)

	methods := sanitizeList(probe.Methods, 32, 128)
	services := sanitizeList(probe.Services, 16, 128)

	claims := probe.RedeemedClaims
	hasToken := probe.TokenRedeemed && isValidHexCampaignID(claims.CampaignID)

	healthChecked := probe.HealthChecked
	reflectionQueried := probe.ReflectionQueried
	hasRPC := false
	primaryRPCMethod := ""
	primaryReflectionMethod := ""
	for _, m := range methods {
		switch {
		case isGRPCHealthTarget(m):
			healthChecked = true
		case isGRPCReflectionTarget(m):
			reflectionQueried = true
			if primaryReflectionMethod == "" {
				primaryReflectionMethod = m
			}
		default:
			hasRPC = true
			if primaryRPCMethod == "" {
				primaryRPCMethod = m
			}
		}
	}

	primaryRPCService := ""
	for _, svc := range services {
		switch {
		case isGRPCHealthTarget(svc):
			if len(methods) == 0 {
				healthChecked = true
			}
		case isGRPCReflectionTarget(svc):
			if len(methods) == 0 {
				reflectionQueried = true
			}
		default:
			if primaryRPCService == "" {
				primaryRPCService = svc
			}
			if len(methods) == 0 {
				hasRPC = true
			}
		}
	}

	path := "/grpc"
	switch {
	case hasRPC:
		path = "/grpc/rpc"
	case reflectionQueried:
		path = "/grpc/reflection"
	case healthChecked:
		path = "/grpc/health"
	}

	primaryMethod := primaryRPCMethod
	if primaryMethod == "" {
		primaryMethod = primaryReflectionMethod
	}
	if primaryMethod == "" && len(methods) > 0 {
		primaryMethod = methods[0]
	}
	primaryService := primaryRPCService
	if primaryService == "" && len(services) > 0 {
		primaryService = services[0]
	}

	resourceID := ""
	switch {
	case primaryMethod != "":
		resourceID = primaryMethod
	case primaryService != "":
		resourceID = primaryService
	case hasToken && claims.TokenID != "":
		resourceID = Sanitize(claims.TokenID, 64)
	case authority != "":
		resourceID = authority
	case clientTagRaw != "":
		resourceID = clientTagRaw
	case userAgent != "":
		resourceID = userAgent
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
			it.Channel = scene.ChannelGRPC
		}
		issued = append(issued, it)
	}
	if rawIssued := strings.TrimSpace(probe.TokenIssued); rawIssued != "" && len(issued) < maxDataDecoyIssuedItems {
		tid := ""
		ch := scene.ChannelGRPC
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
			slot := "grpc:rpc"
			if primaryMethod != "" {
				slot = "grpc:" + primaryMethod
			} else if primaryService != "" {
				slot = "grpc:" + primaryService
			}
			issued = append(issued, DataDecoyIssuedToken{
				TokenID: tid,
				Slot:    slot,
				Channel: ch,
				Depth:   depth,
			})
		}
	}

	streamsSeen := max(probe.StreamsSeen, len(methods))
	framesSeen := max(probe.FramesSeen, streamsSeen)

	var sb strings.Builder
	writeField := func(format string, args ...any) {
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		fmt.Fprintf(&sb, format, args...)
	}
	if authority != "" {
		writeField("authority=%s", authority)
	}
	if userAgent != "" {
		writeField("ua=%s", userAgent)
	}
	if clientTagRaw != "" {
		writeField("tag=%s", clientTagRaw)
	}
	if hasToken {
		writeField("auth=token_valid")
	} else if probe.ForgedToken {
		writeField("auth=forged")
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
	if reflectionQueried {
		writeField("reflection=true")
	}
	if healthChecked {
		writeField("health=true")
	}
	if probe.CompressedFrame {
		writeField("compressed=true")
	}
	writeField("streams=%d", streamsSeen)
	writeField("frames=%d", framesSeen)
	if len(services) > 0 {
		writeField("services=%s", strings.Join(services[:min(len(services), 4)], ","))
	}
	if len(methods) > 0 {
		writeField("methods=%s", strings.Join(methods[:min(len(methods), 4)], ","))
	}
	sample := Sanitize(sb.String(), MaxPayloadSampleBytes)

	dedupDetail := ""
	extraAction := ""
	extraObject := ""
	summary := fmt.Sprintf("捕获异常探测 [grpc_probe] %s (streams=%d, frames=%d)", path, streamsSeen, framesSeen)
	switch {
	case hasRPC:
		dedupDetail = primaryRPCMethod
		if dedupDetail == "" {
			dedupDetail = primaryRPCService
		}
		if dedupDetail == "" {
			dedupDetail = "rpc"
		}
		extraAction = "grpc_rpc_invoke"
		extraObject = dedupDetail
		summary = fmt.Sprintf("捕获异常探测 [grpc_probe] %s (RPC调用 %s, streams=%d, frames=%d)", path, dedupDetail, streamsSeen, framesSeen)
	case reflectionQueried:
		dedupDetail = "reflection"
		extraAction = "grpc_reflection_enum"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [grpc_probe] %s (服务反射枚举, streams=%d, frames=%d)", path, streamsSeen, framesSeen)
	case healthChecked:
		dedupDetail = "health"
		extraAction = "grpc_health_check"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [grpc_probe] %s (健康检查探测, streams=%d, frames=%d)", path, streamsSeen, framesSeen)
	case probe.ForgedToken:
		dedupDetail = "forged"
		extraAction = "grpc_auth_forged"
		extraObject = path
		summary = fmt.Sprintf("捕获异常探测 [grpc_probe] %s (伪造凭据, authority=%s)", path, authority)
	case authority != "":
		dedupDetail = authority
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
		method:        "GRPC",
		path:          path,
		routeKind:     "grpc_decoy",
		probeCategory: "grpc_probe",
		protoLabel:    "gRPC",
		ownChannel:    scene.ChannelGRPC,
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
		protoKind:     protoGRPC,
	})
}

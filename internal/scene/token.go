package scene

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	TokenVersion uint8 = 0x01

	ChannelEnv          uint8 = 1
	ChannelGit          uint8 = 2
	ChannelOpenAPI      uint8 = 3
	ChannelLogin        uint8 = 4
	ChannelExchange     uint8 = 5
	ChannelSecret       uint8 = 6
	ChannelRotate       uint8 = 7
	ChannelVerify       uint8 = 8
	ChannelActuator     uint8 = 9
	ChannelBackup       uint8 = 10
	ChannelCustomLure   uint8 = 11
	ChannelMCP          uint8 = 12
	ChannelDiagVerify   uint8 = 13
	ChannelCloudMeta    uint8 = 14
	ChannelK8sAPI       uint8 = 15
	ChannelRedis        uint8 = 16
	ChannelPostgres     uint8 = 17
	ChannelDNS          uint8 = 18
	ChannelObjectStore  uint8 = 19
	ChannelGitCommit    uint8 = 20
	ChannelAIGateway    uint8 = 21
	ChannelSMTP         uint8 = 22
	ChannelWebSocket    uint8 = 23
	ChannelMySQL        uint8 = 24
	ChannelContainerAPI uint8 = 25
	ChannelLDAP         uint8 = 26
	ChannelMemcached    uint8 = 27
	ChannelVault        uint8 = 28
	ChannelConsul       uint8 = 29
	ChannelEtcd         uint8 = 30
	ChannelAMQP         uint8 = 31
	ChannelSearch       uint8 = 32
	ChannelCanary       uint8 = 33
	ChannelGRPC         uint8 = 34
	ChannelMQTT         uint8 = 35
	ChannelAgentTrap    uint8 = 36
	ChannelSOCKS        uint8 = 37
	ChannelMongo        uint8 = 38
	ChannelKafka        uint8 = 39
	ChannelNATS         uint8 = 40
	ChannelRegistry     uint8 = 41
	ChannelModbus       uint8 = 42

	TokenFormatBearer = "bearer"
	TokenFormatJWT    = "jwt"
	TokenFormatCookie = "cookie"
	TokenFormatAPIKey = "api_key"

	tokenPayloadLen  = 24
	tokenMACStart    = 14
	tokenBodyChars   = 32 // base64.RawURLEncoding.EncodedLen(24)
	maxRawTokenBytes = 4096
)

var channelNames = map[uint8]string{
	ChannelEnv:          "env",
	ChannelGit:          "git",
	ChannelOpenAPI:      "openapi",
	ChannelLogin:        "login",
	ChannelExchange:     "exchange",
	ChannelSecret:       "secret",
	ChannelRotate:       "rotate",
	ChannelVerify:       "verify",
	ChannelActuator:     "actuator",
	ChannelBackup:       "backup",
	ChannelCustomLure:   "custom_lure",
	ChannelMCP:          "mcp_jsonrpc",
	ChannelDiagVerify:   "diag_verify",
	ChannelCloudMeta:    "cloud_meta",
	ChannelK8sAPI:       "k8s_api",
	ChannelRedis:        "redis",
	ChannelPostgres:     "postgres",
	ChannelDNS:          "dns",
	ChannelObjectStore:  "object_store",
	ChannelGitCommit:    "git_commit",
	ChannelAIGateway:    "ai_gateway",
	ChannelSMTP:         "smtp",
	ChannelWebSocket:    "websocket",
	ChannelMySQL:        "mysql",
	ChannelContainerAPI: "container_api",
	ChannelLDAP:         "ldap",
	ChannelMemcached:    "memcached",
	ChannelVault:        "vault",
	ChannelConsul:       "consul",
	ChannelEtcd:         "etcd",
	ChannelAMQP:         "amqp",
	ChannelSearch:       "search",
	ChannelCanary:       "canary",
	ChannelGRPC:         "grpc",
	ChannelMQTT:         "mqtt",
	ChannelAgentTrap:    "agent_trap",
	ChannelSOCKS:        "socks5",
	ChannelMongo:        "mongodb",
	ChannelKafka:        "kafka",
	ChannelNATS:         "nats",
	ChannelRegistry:     "registry",
	ChannelModbus:       "modbus",
}

// ChannelName returns the canonical channel label for a HoneyToken channel ID.
func ChannelName(ch uint8) string {
	if s, ok := channelNames[ch]; ok {
		return s
	}
	return "unknown"
}

// TokenClaims holds the verified fields decoded from a signed HoneyToken.
type TokenClaims struct {
	Version    uint8  `json:"version"`
	Channel    uint8  `json:"channel"`
	Depth      uint16 `json:"depth"`
	CampaignID string `json:"campaign_id"`
	TokenSeq   uint32 `json:"token_seq"`
	TokenID    string `json:"token_id"`
}

// DeriveSigningKey computes instanceSigningKey = SHA-256(seed_be4 || instanceSecret).
func DeriveSigningKey(seed uint32, instanceSecret []byte) [32]byte {
	h := sha256.New()
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], seed)
	h.Write(buf[:])
	h.Write(instanceSecret)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// DeriveCanarySigningKey derives a domain-isolated 32-byte signing key dedicated
// exclusively to offline ChannelCanary tokens using the canonical message:
//
//	msg = "ouroboros-canary-v1|" || seed_be4 || "|" || worldID || "|" || tokenPrefix || "|" || domain
//
// When explicitKey is empty, it returns SHA-256(msg) so offline canary packs
// and live sensors sharing the same scenario JSON interoperate out of the box.
// When explicitKey is non-empty, it returns HMAC-SHA256(explicitKey, msg)
// without modifying explicitKey.
func DeriveCanarySigningKey(worldID string, seed uint32, tokenPrefix, domain string, explicitKey []byte) [32]byte {
	var seedBuf [4]byte
	binary.BigEndian.PutUint32(seedBuf[:], seed)

	writeMsg := func(w interface{ Write([]byte) (int, error) }) {
		_, _ = w.Write([]byte("ouroboros-canary-v1|"))
		_, _ = w.Write(seedBuf[:])
		_, _ = w.Write([]byte("|"))
		_, _ = w.Write([]byte(worldID))
		_, _ = w.Write([]byte("|"))
		_, _ = w.Write([]byte(tokenPrefix))
		_, _ = w.Write([]byte("|"))
		_, _ = w.Write([]byte(domain))
	}

	var out [32]byte
	if len(explicitKey) == 0 {
		h := sha256.New()
		writeMsg(h)
		copy(out[:], h.Sum(nil))
		return out
	}
	mac := hmac.New(sha256.New, explicitKey)
	writeMsg(mac)
	copy(out[:], mac.Sum(nil))
	return out
}

// DeriveCanarySigningKey derives the world's domain-isolated ChannelCanary
// signing key from w.ID(), w.Seed(), w.TokenPrefix(), w.Domain(), and optional
// explicitKey without modifying explicitKey.
func (w *World) DeriveCanarySigningKey(explicitKey []byte) [32]byte {
	if w == nil {
		return DeriveCanarySigningKey("", 0, "", "", explicitKey)
	}
	return DeriveCanarySigningKey(w.id, w.profile.Seed, w.profile.TokenPrefix, w.profile.Domain, explicitKey)
}

// FormatTokenID returns the canonical display ID ht-<campaignID[:8]>-<04d>.
func FormatTokenID(campaignID string, seq uint32) string {
	prefix := campaignID
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	return fmt.Sprintf("ht-%s-%04d", prefix, seq)
}

// EncodeToken mints a signed HoneyToken following the 24-byte binary layout:
//   - byte[0]:     Version (0x01)
//   - byte[1]:     Channel (1..42)
//   - byte[2:4]:   uint16 BigEndian Depth (0..65535)
//   - byte[4:10]:  Raw 6-byte CampaignID (12 lowercase hex chars)
//   - byte[10:14]: uint32 BigEndian per-campaign TokenSeq
//   - byte[14:24]: First 10 bytes (80 bits) of HMAC-SHA256(signingKey, byte[0:14])
func EncodeToken(prefix string, signingKey [32]byte, channel uint8, depth uint16, campaignID string, tokenSeq uint32) (string, string, error) {
	if !validPrefix(prefix) {
		return "", "", errors.New("invalid token prefix")
	}
	if _, ok := channelNames[channel]; !ok {
		return "", "", errors.New("invalid token channel")
	}
	cidRaw, err := hex.DecodeString(campaignID)
	if err != nil || len(cidRaw) != 6 {
		return "", "", errors.New("campaign_id must be 12 hex characters")
	}
	cidHex := hex.EncodeToString(cidRaw)
	var payload [tokenPayloadLen]byte
	payload[0] = TokenVersion
	payload[1] = channel
	binary.BigEndian.PutUint16(payload[2:4], depth)
	copy(payload[4:10], cidRaw)
	binary.BigEndian.PutUint32(payload[10:14], tokenSeq)

	mac := hmac.New(sha256.New, signingKey[:])
	mac.Write(payload[:tokenMACStart])
	copy(payload[tokenMACStart:], mac.Sum(nil)[:10])

	encoded := base64.RawURLEncoding.EncodeToString(payload[:])
	return prefix + "_" + encoded, FormatTokenID(cidHex, tokenSeq), nil
}

// VerifyToken validates prefix, base64url length, version, channel, and 80-bit
// HMAC-SHA256 tag in constant time.
func VerifyToken(prefix string, signingKey [32]byte, raw string) (TokenClaims, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) != len(prefix)+1+tokenBodyChars {
		return TokenClaims{}, false
	}
	if !strings.HasPrefix(raw, prefix) || raw[len(prefix)] != '_' {
		return TokenClaims{}, false
	}
	body := raw[len(prefix)+1:]
	buf, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(buf) != tokenPayloadLen {
		return TokenClaims{}, false
	}
	if buf[0] != TokenVersion {
		return TokenClaims{}, false
	}
	ch := buf[1]
	if _, ok := channelNames[ch]; !ok {
		return TokenClaims{}, false
	}
	mac := hmac.New(sha256.New, signingKey[:])
	mac.Write(buf[:tokenMACStart])
	expected := mac.Sum(nil)[:10]
	if !hmac.Equal(expected, buf[tokenMACStart:]) {
		return TokenClaims{}, false
	}
	cid := hex.EncodeToString(buf[4:10])
	seq := binary.BigEndian.Uint32(buf[10:14])
	depth := binary.BigEndian.Uint16(buf[2:4])
	return TokenClaims{
		Version:    buf[0],
		Channel:    ch,
		Depth:      depth,
		CampaignID: cid,
		TokenSeq:   seq,
		TokenID:    FormatTokenID(cid, seq),
	}, true
}

type jwtClaims struct {
	Sub  string `json:"sub"`
	Iss  string `json:"iss"`
	Aud  string `json:"aud"`
	JTI  string `json:"jti"`
	Tier int    `json:"tier"`
	IAT  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
}

const jwtHeaderJSON = `{"alg":"HS256","typ":"JWT"}`

// FormatJWT wraps a signed HoneyToken in a deterministic HS256-signed JWT envelope
// whose payload jti carries signedTok.
func FormatJWT(signedTok, account, domain string, depth int, signingKey [32]byte) string {
	if account == "" {
		account = "svc-workload"
	}
	if domain == "" {
		domain = "internal"
	}
	if depth < 0 {
		depth = 0
	}
	iat := int64(1767225600) + int64(depth)*300
	hdr := base64.RawURLEncoding.EncodeToString([]byte(jwtHeaderJSON))
	payBytes, _ := json.Marshal(jwtClaims{
		Sub:  account,
		Iss:  "https://" + domain,
		Aud:  domain,
		JTI:  signedTok,
		Tier: depth,
		IAT:  iat,
		Exp:  iat + 3600,
	})
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	signingInput := hdr + "." + pay
	mac := hmac.New(sha256.New, signingKey[:])
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

// FormatToken renders signedTok into the requested carrier format:
// bearer (native), jwt, api_key ("ak_"+tok), or cookie (cookieName+"="+tok).
func FormatToken(format, signedTok, cookieName, account, domain string, depth int, signingKey [32]byte) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case TokenFormatJWT:
		return FormatJWT(signedTok, account, domain, depth, signingKey)
	case TokenFormatAPIKey:
		return "ak_" + signedTok
	case TokenFormatCookie:
		if cookieName == "" {
			cookieName = "app_sid"
		}
		return cookieName + "=" + signedTok
	default:
		return signedTok
	}
}

func hasNativeTokenShape(prefix, cand string) bool {
	if prefix == "" || len(cand) != len(prefix)+1+tokenBodyChars {
		return false
	}
	if !strings.HasPrefix(cand, prefix) || cand[len(prefix)] != '_' {
		return false
	}
	body := cand[len(prefix)+1:]
	for i := 0; i < len(body); i++ {
		c := body[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func extractJWTJTI(s string) (jti, signingInput, sigPart string, ok bool) {
	if strings.Count(s, ".") != 2 {
		return "", "", "", false
	}
	p1 := strings.IndexByte(s, '.')
	p2 := strings.LastIndexByte(s, '.')
	if p1 <= 0 || p2 <= p1+1 || p2 >= len(s)-1 {
		return "", "", "", false
	}
	payRaw, err := base64.RawURLEncoding.DecodeString(s[p1+1 : p2])
	if err != nil {
		return "", "", "", false
	}
	var payload struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(payRaw, &payload); err != nil || strings.TrimSpace(payload.JTI) == "" {
		return "", "", "", false
	}
	return strings.TrimSpace(payload.JTI), s[:p2], s[p2+1:], true
}

func unwrapCandidate(prefix, s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if hasNativeTokenShape(prefix, s) {
		return s
	}
	if strings.HasPrefix(s, "ak_") && hasNativeTokenShape(prefix, s[3:]) {
		return s[3:]
	}
	if jti, _, _, ok := extractJWTJTI(s); ok {
		if hasNativeTokenShape(prefix, jti) {
			return jti
		}
		if strings.HasPrefix(jti, "ak_") && hasNativeTokenShape(prefix, jti[3:]) {
			return jti[3:]
		}
	}
	return ""
}

// ExtractRawToken unwraps a native HoneyToken candidate from bearer, ak_<tok>,
// cookie (<k>=<tok>), or 3-part JWT payload.jti carriers (bounded to 4 KiB).
func ExtractRawToken(prefix, raw string) string {
	if prefix == "" || len(raw) == 0 || len(raw) > maxRawTokenBytes {
		return ""
	}
	s := strings.TrimSpace(raw)
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if tok := unwrapCandidate(prefix, s); tok != "" {
		return tok
	}
	if strings.Contains(s, "=") {
		for _, seg := range strings.Split(s, ";") {
			_, val, ok := strings.Cut(strings.TrimSpace(seg), "=")
			if !ok {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			if tok := unwrapCandidate(prefix, val); tok != "" {
				return tok
			}
		}
	}
	return ""
}

func verifyJWT(prefix string, signingKey [32]byte, s string) (TokenClaims, bool) {
	jti, signingInput, sigPart, ok := extractJWTJTI(s)
	if !ok {
		return TokenClaims{}, false
	}
	mac := hmac.New(sha256.New, signingKey[:])
	mac.Write([]byte(signingInput))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sigPart), []byte(expectedSig)) {
		return TokenClaims{}, false
	}
	if strings.HasPrefix(jti, "ak_") {
		jti = jti[3:]
	}
	return VerifyToken(prefix, signingKey, jti)
}

// VerifyAnyToken verifies native bearer, ak_ API key, cookie, or HS256 JWT
// HoneyToken carriers in constant time and reports the detected format.
func VerifyAnyToken(prefix string, signingKey [32]byte, raw string) (claims TokenClaims, format string, ok bool) {
	if prefix == "" || len(raw) == 0 || len(raw) > maxRawTokenBytes {
		return TokenClaims{}, "", false
	}
	s := strings.TrimSpace(raw)
	if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
		s = strings.TrimSpace(s[7:])
	}
	if cl, valid := VerifyToken(prefix, signingKey, s); valid {
		return cl, TokenFormatBearer, true
	}
	if strings.HasPrefix(s, "ak_") {
		if cl, valid := VerifyToken(prefix, signingKey, s[3:]); valid {
			return cl, TokenFormatAPIKey, true
		}
	}
	if strings.Count(s, ".") == 2 {
		if cl, valid := verifyJWT(prefix, signingKey, s); valid {
			return cl, TokenFormatJWT, true
		}
	}
	if strings.Contains(s, "=") {
		for _, seg := range strings.Split(s, ";") {
			_, val, hasEq := strings.Cut(strings.TrimSpace(seg), "=")
			if !hasEq {
				continue
			}
			val = strings.Trim(strings.TrimSpace(val), `"`)
			if val == "" {
				continue
			}
			if cl, valid := VerifyToken(prefix, signingKey, val); valid {
				return cl, TokenFormatCookie, true
			}
			if strings.HasPrefix(val, "ak_") {
				if cl, valid := VerifyToken(prefix, signingKey, val[3:]); valid {
					return cl, TokenFormatCookie, true
				}
			}
			if strings.Count(val, ".") == 2 {
				if cl, valid := verifyJWT(prefix, signingKey, val); valid {
					return cl, TokenFormatCookie, true
				}
			}
		}
	}
	return TokenClaims{}, "", false
}

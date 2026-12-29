package scene

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	TokenVersion uint8 = 0x01

	ChannelEnv      uint8 = 1
	ChannelGit      uint8 = 2
	ChannelOpenAPI  uint8 = 3
	ChannelLogin    uint8 = 4
	ChannelExchange uint8 = 5
	ChannelSecret   uint8 = 6
	ChannelRotate   uint8 = 7
	ChannelVerify   uint8 = 8
	ChannelActuator uint8 = 9
	ChannelBackup   uint8 = 10

	tokenPayloadLen = 24
	tokenMACStart   = 14
	tokenBodyChars  = 32 // base64.RawURLEncoding.EncodedLen(24)
)

var channelNames = map[uint8]string{
	ChannelEnv:      "env",
	ChannelGit:      "git",
	ChannelOpenAPI:  "openapi",
	ChannelLogin:    "login",
	ChannelExchange: "exchange",
	ChannelSecret:   "secret",
	ChannelRotate:   "rotate",
	ChannelVerify:   "verify",
	ChannelActuator: "actuator",
	ChannelBackup:   "backup",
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
//   - byte[1]:     Channel (1..10)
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

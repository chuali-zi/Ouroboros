// Package sshdecoy implements a pure-Go RFC 4253 SSH banner and HASSH
// fingerprinting tarpit decoy with zero authentication, zero shell, and zero
// external process execution.
package sshdecoy

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

const (
	// msgKexInit is the RFC 4253 §7.1 SSH_MSG_KEXINIT message type.
	msgKexInit byte = 20

	// kexInitHeaderBytes is 1 byte message type + 16 bytes random cookie.
	kexInitHeaderBytes = 17

	// hasshNameListCount is the first 7 RFC 4253 name-lists needed for HASSH:
	//   0: kex_algorithms
	//   1: server_host_key_algorithms
	//   2: encryption_algorithms_client_to_server
	//   3: encryption_algorithms_server_to_client
	//   4: mac_algorithms_client_to_server
	//   5: mac_algorithms_server_to_client
	//   6: compression_algorithms_client_to_server
	hasshNameListCount = 7
)

var (
	// ErrInvalidPacket indicates a malformed or truncated RFC 4253 binary packet.
	ErrInvalidPacket = errors.New("sshdecoy: invalid ssh binary packet")

	// ErrPacketTooLarge indicates an RFC 4253 binary packet exceeding maxBytes.
	ErrPacketTooLarge = errors.New("sshdecoy: ssh binary packet exceeds max size")

	// ErrInvalidKexInit indicates a malformed or non-KEXINIT payload.
	ErrInvalidKexInit = errors.New("sshdecoy: invalid SSH_MSG_KEXINIT payload")
)

// ReadPacket reads a single unencrypted RFC 4253 §6 binary packet from r
// without exceeding maxBytes total wire bytes (4-byte packet_length + body).
// It enforces strict bounds checks before allocating to prevent OOM or panics
// on malformed, truncated, or oversized input.
func ReadPacket(r io.Reader, maxBytes int) (payload []byte, rawBytesRead int, err error) {
	if r == nil {
		return nil, 0, errors.New("sshdecoy: nil reader")
	}
	if maxBytes <= 0 {
		maxBytes = MaxPacketBytes
	}

	var hdr [4]byte
	n, err := io.ReadFull(r, hdr[:])
	rawBytesRead = n
	if err != nil {
		return nil, rawBytesRead, fmt.Errorf("%w: header: %w", ErrInvalidPacket, err)
	}

	pktLen := binary.BigEndian.Uint32(hdr[:])
	if pktLen == 0 {
		return nil, rawBytesRead, fmt.Errorf("%w: zero packet_length", ErrInvalidPacket)
	}
	if uint64(pktLen)+4 > uint64(maxBytes) {
		return nil, rawBytesRead, fmt.Errorf("%w: wire size %d > %d", ErrPacketTooLarge, uint64(pktLen)+4, maxBytes)
	}

	buf := make([]byte, int(pktLen))
	n, err = io.ReadFull(r, buf)
	rawBytesRead += n
	if err != nil {
		return nil, rawBytesRead, fmt.Errorf("%w: body: %w", ErrInvalidPacket, err)
	}

	padLen := int(buf[0])
	if 1+padLen > int(pktLen) {
		return nil, rawBytesRead, fmt.Errorf("%w: padding_length %d exceeds packet_length %d", ErrInvalidPacket, padLen, pktLen)
	}

	payloadLen := int(pktLen) - 1 - padLen
	if payloadLen == 0 {
		return nil, rawBytesRead, fmt.Errorf("%w: empty payload", ErrInvalidPacket)
	}

	payload = make([]byte, payloadLen)
	copy(payload, buf[1:1+payloadLen])
	return payload, rawBytesRead, nil
}

// ComputeHASSH parses an RFC 4253 §7.1 SSH_MSG_KEXINIT payload and computes the
// Salesforce HASSH client fingerprint:
//
//	raw  = kex_algorithms + ";" + enc_c2s + ";" + mac_c2s + ";" + comp_c2s
//	hash = hex(md5(raw))
//
// It strictly bounds-checks every field length and rejects non-printable bytes.
func ComputeHASSH(kexInitPayload []byte) (hash string, raw string, err error) {
	if len(kexInitPayload) < kexInitHeaderBytes {
		return "", "", fmt.Errorf("%w: payload too short (%d < %d)", ErrInvalidKexInit, len(kexInitPayload), kexInitHeaderBytes)
	}
	if kexInitPayload[0] != msgKexInit {
		return "", "", fmt.Errorf("%w: unexpected message type %d (want %d)", ErrInvalidKexInit, kexInitPayload[0], msgKexInit)
	}

	var lists [hasshNameListCount]string
	offset := kexInitHeaderBytes
	for i := 0; i < hasshNameListCount; i++ {
		if len(kexInitPayload)-offset < 4 {
			return "", "", fmt.Errorf("%w: truncated name-list %d length", ErrInvalidKexInit, i)
		}
		fieldLen := binary.BigEndian.Uint32(kexInitPayload[offset : offset+4])
		offset += 4
		if uint64(fieldLen) > uint64(len(kexInitPayload)-offset) {
			return "", "", fmt.Errorf("%w: name-list %d length %d exceeds remaining %d bytes", ErrInvalidKexInit, i, fieldLen, len(kexInitPayload)-offset)
		}
		field := kexInitPayload[offset : offset+int(fieldLen)]
		for _, b := range field {
			if b < 0x20 || b > 0x7e || b == ';' {
				return "", "", fmt.Errorf("%w: invalid byte 0x%02x in name-list %d", ErrInvalidKexInit, b, i)
			}
		}
		lists[i] = string(field)
		offset += int(fieldLen)
	}

	raw = lists[0] + ";" + lists[2] + ";" + lists[4] + ";" + lists[6]
	sum := md5.Sum([]byte(raw))
	hash = hex.EncodeToString(sum[:])
	return hash, raw, nil
}

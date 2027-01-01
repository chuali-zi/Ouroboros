// Package modbusdecoy implements a pure-Go Modbus-TCP ICS/OT PLC wire-protocol
// decoy listener using only the Go standard library and internal/scene.
// It performs zero persistence, zero outbound network connections, zero real
// PLC side effects, and zero cross-connection state contamination.
package modbusdecoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	DefaultListenPort      = 502
	DefaultTokenChannel    = uint8(42) // scene.ChannelModbus
	DefaultMaxConns        = 64
	MaxConnsUpperBound     = 64
	DefaultMaxCommands     = 128
	MaxCommandsUpperBound  = 128
	DefaultIdleTimeout     = 15 * time.Second
	DefaultConnMaxDuration = 60 * time.Second

	// MBAP and PDU wire bounds per Modbus Messaging on TCP/IP Implementation Guide v1.0b.
	MBAPHeaderLen = 7   // 2B TransactionID + 2B ProtocolID + 2B Length + 1B UnitID
	MinMBAPLength = 2   // 1B UnitID + 1B FunctionCode
	MaxPDULen     = 253 // 1B FunctionCode + 252B Data
	MaxMBAPLength = 254 // 1B UnitID + 253B PDU (6 + Length <= MaxADULen)
	MaxADULen     = 260 // 6B MBAP prefix + 254B max Length

	// Synthetic PLC address space and high-region maintenance token block.
	MaxCoils            = 256 // addresses 0..255
	MaxDiscreteInputs   = 256 // addresses 0..255
	MaxInputRegisters   = 256 // addresses 0..255
	MaxHoldingRegisters = 512 // addresses 0..511
	TokenRegisterBase   = 400 // registers 400..447 (96B big-endian ASCII "MAINT:" + tok + NUL pad)
	TokenRegisterCount  = 48

	// Supported Modbus Function Codes (9 FCs).
	FCReadCoils              uint8 = 0x01
	FCReadDiscreteInputs     uint8 = 0x02
	FCReadHoldingRegisters   uint8 = 0x03
	FCReadInputRegisters     uint8 = 0x04
	FCWriteSingleCoil        uint8 = 0x05
	FCWriteSingleRegister    uint8 = 0x06
	FCWriteMultipleCoils     uint8 = 0x0F
	FCWriteMultipleRegisters uint8 = 0x10
	FCReadDeviceID           uint8 = 0x2B
	MEITypeReadDeviceID      uint8 = 0x0E

	// Modbus Exception Codes.
	ExIllegalFunction    uint8 = 0x01
	ExIllegalDataAddress uint8 = 0x02
	ExIllegalDataValue   uint8 = 0x03

	// Read Device Identification (FC 0x2B / MEI 0x0E) codes.
	DevIDCodeBasic         uint8 = 0x01
	DevIDCodeRegular       uint8 = 0x02
	DevIDCodeExtended      uint8 = 0x03
	DevIDCodeIndividual    uint8 = 0x04
	ConformityLevelRegular uint8 = 0x82
)

var (
	ErrFrameTooLarge     = errors.New("modbusdecoy: frame exceeds maximum MBAP/ADU length")
	ErrInvalidProtocolID = errors.New("modbusdecoy: invalid MBAP protocol identifier")
	ErrInvalidFrame      = errors.New("modbusdecoy: invalid Modbus frame")
	ErrTruncatedFrame    = errors.New("modbusdecoy: truncated Modbus frame")
)

// MBAPHeader represents the 7-byte Modbus Application Protocol header.
type MBAPHeader struct {
	TransactionID uint16
	ProtocolID    uint16
	Length        uint16
	UnitID        uint8
}

// Frame represents a decoded Modbus-TCP ADU (MBAP header + Function Code + PDU Data).
type Frame struct {
	Header       MBAPHeader
	FunctionCode uint8
	Data         []byte
}

// ReadFrame reads a single Modbus-TCP ADU from r. It strictly reads the 7-byte
// MBAP header first and validates ProtocolID == 0 and
// MinMBAPLength <= Length <= MaxMBAPLength (ADU <= 260B) BEFORE allocating any
// PDU data slice, preventing unbounded allocation / OOM on hostile streams.
func ReadFrame(r io.Reader) (Frame, int, error) {
	if r == nil {
		return Frame{}, 0, ErrInvalidFrame
	}

	var hdr [MBAPHeaderLen]byte
	n, err := io.ReadFull(r, hdr[:])
	totalRead := n
	if err != nil {
		if errors.Is(err, io.EOF) && n == 0 {
			return Frame{}, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, totalRead, ErrTruncatedFrame
		}
		return Frame{}, totalRead, err
	}

	txID := binary.BigEndian.Uint16(hdr[0:2])
	protoID := binary.BigEndian.Uint16(hdr[2:4])
	length := binary.BigEndian.Uint16(hdr[4:6])
	unitID := hdr[6]

	if protoID != 0 {
		return Frame{}, totalRead, ErrInvalidProtocolID
	}
	if length > MaxMBAPLength {
		return Frame{}, totalRead, ErrFrameTooLarge
	}
	if length < MinMBAPLength {
		return Frame{}, totalRead, ErrInvalidFrame
	}

	pduLen := int(length) - 1 // 1..253 bytes (1B FunctionCode + 0..252B Data)
	var pduStack [MaxPDULen]byte
	defer clear(pduStack[:])

	n, err = io.ReadFull(r, pduStack[:pduLen])
	totalRead += n
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Frame{}, totalRead, ErrTruncatedFrame
		}
		return Frame{}, totalRead, err
	}

	var data []byte
	if pduLen > 1 {
		data = make([]byte, pduLen-1)
		copy(data, pduStack[1:pduLen])
	}

	return Frame{
		Header: MBAPHeader{
			TransactionID: txID,
			ProtocolID:    protoID,
			Length:        length,
			UnitID:        unitID,
		},
		FunctionCode: pduStack[0],
		Data:         data,
	}, totalRead, nil
}

// EncodeFrame serializes a Modbus-TCP ADU with ProtocolID=0. It returns
// ErrFrameTooLarge if 1+len(data) exceeds MaxPDULen (253B).
func EncodeFrame(txID uint16, unitID uint8, fc uint8, data []byte) ([]byte, error) {
	if len(data) > MaxPDULen-1 {
		return nil, ErrFrameTooLarge
	}
	mbapLen := uint16(2 + len(data))
	out := make([]byte, MBAPHeaderLen+1+len(data))
	binary.BigEndian.PutUint16(out[0:2], txID)
	binary.BigEndian.PutUint16(out[2:4], 0)
	binary.BigEndian.PutUint16(out[4:6], mbapLen)
	out[6] = unitID
	out[7] = fc
	copy(out[8:], data)
	return out, nil
}

// EncodeException serializes a 9-byte Modbus-TCP exception ADU with
// FunctionCode = fc|0x80 and the specified exception code.
func EncodeException(txID uint16, unitID uint8, fc uint8, exCode uint8) []byte {
	out := make([]byte, MBAPHeaderLen+2)
	binary.BigEndian.PutUint16(out[0:2], txID)
	binary.BigEndian.PutUint16(out[2:4], 0)
	binary.BigEndian.PutUint16(out[4:6], 3) // 1B UnitID + 1B (FC|0x80) + 1B ExCode
	out[6] = unitID
	out[7] = fc | 0x80
	out[8] = exCode
	return out
}

// FunctionName returns the canonical name for the 9 supported Modbus Function
// Codes, or "FC_0xXX" for any unknown function code.
func FunctionName(fc uint8) string {
	switch fc {
	case FCReadCoils:
		return "READ_COILS"
	case FCReadDiscreteInputs:
		return "READ_DISCRETE_INPUTS"
	case FCReadHoldingRegisters:
		return "READ_HOLDING_REGISTERS"
	case FCReadInputRegisters:
		return "READ_INPUT_REGISTERS"
	case FCWriteSingleCoil:
		return "WRITE_SINGLE_COIL"
	case FCWriteSingleRegister:
		return "WRITE_SINGLE_REGISTER"
	case FCWriteMultipleCoils:
		return "WRITE_MULTIPLE_COILS"
	case FCWriteMultipleRegisters:
		return "WRITE_MULTIPLE_REGISTERS"
	case FCReadDeviceID:
		return "READ_DEVICE_ID"
	default:
		return fmt.Sprintf("FC_0x%02X", fc)
	}
}

// PackTokenRegisters packs "MAINT:" + token into 48 big-endian 16-bit holding
// registers (96 bytes total, NUL-padded). An empty token returns all zeros.
func PackTokenRegisters(token string) [TokenRegisterCount]uint16 {
	var regs [TokenRegisterCount]uint16
	if token == "" {
		return regs
	}
	var raw [TokenRegisterCount * 2]byte
	defer clear(raw[:])

	payload := token
	if !strings.HasPrefix(payload, "MAINT:") {
		payload = "MAINT:" + payload
	}
	copy(raw[:], payload)
	for i := 0; i < TokenRegisterCount; i++ {
		regs[i] = binary.BigEndian.Uint16(raw[i*2 : i*2+2])
	}
	return regs
}

// UnpackASCIIFromRegisters decodes big-endian 2-bytes-per-register ASCII text,
// terminating at the first NUL byte (0x00) and omitting non-printable control
// bytes.
func UnpackASCIIFromRegisters(regs []uint16) string {
	if len(regs) == 0 {
		return ""
	}
	buf := make([]byte, 0, len(regs)*2)
	for _, r := range regs {
		hi := byte(r >> 8)
		if hi == 0 {
			break
		}
		if hi >= 0x20 && hi <= 0x7e {
			buf = append(buf, hi)
		}
		lo := byte(r)
		if lo == 0 {
			break
		}
		if lo >= 0x20 && lo <= 0x7e {
			buf = append(buf, lo)
		}
	}
	return string(buf)
}

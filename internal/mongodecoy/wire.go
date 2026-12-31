package mongodecoy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// MongoDB Wire Protocol framing bounds (length validated BEFORE allocation).
	MsgHeaderLen         = 16
	MinMessageBytes      = 16
	MaxMessageBytes      = 64 << 10
	MaxMsgSections       = 8
	MaxFullCollNameBytes = 256

	// Supported MongoDB Wire Protocol opcodes.
	OpReply int32 = 1
	OpQuery int32 = 2004
	OpMsg   int32 = 2013

	// OP_MSG flag bits.
	FlagChecksumPresent uint32 = 1 << 0
	FlagMoreToCome      uint32 = 1 << 1

	// OP_MSG section payload kinds.
	SectionKindBody        byte = 0
	SectionKindDocSequence byte = 1

	maxSequenceDocsPerMessage = MaxBSONFields
)

var (
	// ErrInvalidMessage indicates a structurally malformed MongoDB wire message.
	ErrInvalidMessage = errors.New("mongodecoy: invalid wire message")

	// ErrMessageTooLarge indicates a wire message exceeding MaxMessageBytes (64 KiB).
	ErrMessageTooLarge = errors.New("mongodecoy: wire message exceeds max size")

	// ErrUnsupportedOpCode indicates a MongoDB wire opcode outside OP_MSG/OP_QUERY/OP_REPLY.
	ErrUnsupportedOpCode = errors.New("mongodecoy: unsupported wire opcode")

	// ErrTruncatedMessage indicates an unexpected EOF while reading a wire header or payload.
	ErrTruncatedMessage = errors.New("mongodecoy: truncated wire message")
)

// DocSequence represents an OP_MSG Section Kind 1 document sequence.
type DocSequence struct {
	Identifier string
	Docs       []BSONDoc
}

// WireMessage holds a decoded MongoDB Wire Protocol message (OP_MSG, OP_QUERY, or OP_REPLY).
type WireMessage struct {
	MessageLength      int32
	RequestID          int32
	ResponseTo         int32
	OpCode             int32
	Flags              uint32
	FullCollectionName string
	NumberToSkip       int32
	NumberToReturn     int32
	CursorID           int64
	StartingFrom       int32
	NumberReturned     int32
	Body               BSONDoc
	Projection         BSONDoc
	Sequences          []DocSequence
	ChecksumPresent    bool
}

// ReadMessage reads and decodes one MongoDB Wire Protocol message from r.
//
// The 16-byte MsgHeader is read first and messageLength is strictly validated
// against [MinMessageBytes, MaxMessageBytes] (16..65536) and supported opcodes
// BEFORE any payload buffer is allocated. The temporary read buffer is zeroed
// with clear() before returning.
func ReadMessage(r io.Reader) (WireMessage, int, error) {
	if r == nil {
		return WireMessage{}, 0, io.EOF
	}

	var hdr [MsgHeaderLen]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return WireMessage{}, 0, io.EOF
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return WireMessage{}, n, fmt.Errorf("%w: truncated header (%d/%d bytes)", ErrTruncatedMessage, n, MsgHeaderLen)
		}
		return WireMessage{}, n, err
	}

	msgLen := int32(binary.LittleEndian.Uint32(hdr[0:4]))
	reqID := int32(binary.LittleEndian.Uint32(hdr[4:8]))
	respTo := int32(binary.LittleEndian.Uint32(hdr[8:12]))
	opCode := int32(binary.LittleEndian.Uint32(hdr[12:16]))

	msg := WireMessage{
		MessageLength: msgLen,
		RequestID:     reqID,
		ResponseTo:    respTo,
		OpCode:        opCode,
	}

	if int(msgLen) < MinMessageBytes {
		return msg, MsgHeaderLen, fmt.Errorf("%w: messageLength %d < %d", ErrInvalidMessage, msgLen, MinMessageBytes)
	}
	if int(msgLen) > MaxMessageBytes {
		return msg, MsgHeaderLen, fmt.Errorf("%w: messageLength %d > %d", ErrMessageTooLarge, msgLen, MaxMessageBytes)
	}
	if opCode != OpMsg && opCode != OpQuery && opCode != OpReply {
		return msg, MsgHeaderLen, fmt.Errorf("%w: opcode %d", ErrUnsupportedOpCode, opCode)
	}

	bodyLen := int(msgLen) - MsgHeaderLen
	if bodyLen == 0 {
		return msg, MsgHeaderLen, fmt.Errorf("%w: empty message body for opcode %d", ErrInvalidMessage, opCode)
	}

	payload := make([]byte, bodyLen)
	defer clear(payload)

	pn, perr := io.ReadFull(r, payload)
	totalRead := MsgHeaderLen + pn
	if perr != nil {
		if errors.Is(perr, io.EOF) || errors.Is(perr, io.ErrUnexpectedEOF) {
			return msg, totalRead, fmt.Errorf("%w: truncated payload (%d/%d bytes)", ErrTruncatedMessage, pn, bodyLen)
		}
		return msg, totalRead, perr
	}

	switch opCode {
	case OpMsg:
		if err := parseOpMsg(payload, &msg); err != nil {
			clearWireMessageBinary(&msg)
			return msg, totalRead, err
		}
	case OpQuery:
		if err := parseOpQuery(payload, &msg); err != nil {
			clearWireMessageBinary(&msg)
			return msg, totalRead, err
		}
	case OpReply:
		if err := parseOpReply(payload, &msg); err != nil {
			clearWireMessageBinary(&msg)
			return msg, totalRead, err
		}
	}

	return msg, totalRead, nil
}

func parseOpMsg(payload []byte, msg *WireMessage) error {
	if len(payload) < 4 {
		return fmt.Errorf("%w: OP_MSG shorter than flagBits", ErrInvalidMessage)
	}
	flags := binary.LittleEndian.Uint32(payload[0:4])
	msg.Flags = flags

	sectionEnd := len(payload)
	if flags&FlagChecksumPresent != 0 {
		if sectionEnd < 8 {
			return fmt.Errorf("%w: OP_MSG checksumPresent without trailing 4-byte checksum", ErrInvalidMessage)
		}
		sectionEnd -= 4
		msg.ChecksumPresent = true
	}

	pos := 4
	sectionCount := 0
	hasBody := false
	totalSeqDocs := 0

	for pos < sectionEnd {
		sectionCount++
		if sectionCount > MaxMsgSections {
			return fmt.Errorf("%w: OP_MSG exceeds %d sections", ErrInvalidMessage, MaxMsgSections)
		}

		kind := payload[pos]
		pos++

		switch kind {
		case SectionKindBody:
			if hasBody {
				return fmt.Errorf("%w: duplicate OP_MSG section kind 0 body", ErrInvalidMessage)
			}
			doc, consumed, err := DecodeBSON(payload[pos:sectionEnd])
			if err != nil {
				return err
			}
			pos += consumed
			msg.Body = doc
			hasBody = true

		case SectionKindDocSequence:
			if sectionEnd-pos < 4 {
				return fmt.Errorf("%w: truncated OP_MSG section kind 1 length", ErrInvalidMessage)
			}
			seqSize := int(int32(binary.LittleEndian.Uint32(payload[pos : pos+4])))
			if seqSize < 5 || seqSize > sectionEnd-pos {
				return fmt.Errorf("%w: invalid OP_MSG section kind 1 size %d", ErrInvalidMessage, seqSize)
			}
			seqSlice := payload[pos+4 : pos+seqSize]
			nulIdx := bytes.IndexByte(seqSlice, 0x00)
			if nulIdx < 0 {
				return fmt.Errorf("%w: unterminated OP_MSG section kind 1 identifier", ErrInvalidMessage)
			}
			if nulIdx > MaxBSONKeyBytes {
				return fmt.Errorf("%w: OP_MSG section kind 1 identifier length %d > %d", ErrInvalidMessage, nulIdx, MaxBSONKeyBytes)
			}
			ident := string(seqSlice[:nulIdx])
			docPos := nulIdx + 1
			docs := make([]BSONDoc, 0, 2)
			for docPos < len(seqSlice) {
				totalSeqDocs++
				if totalSeqDocs > maxSequenceDocsPerMessage {
					return fmt.Errorf("%w: OP_MSG document sequences exceed %d docs", ErrBSONElementLimit, maxSequenceDocsPerMessage)
				}
				d, consumed, err := DecodeBSON(seqSlice[docPos:])
				if err != nil {
					return err
				}
				docs = append(docs, d)
				docPos += consumed
			}
			msg.Sequences = append(msg.Sequences, DocSequence{
				Identifier: ident,
				Docs:       docs,
			})
			pos += seqSize

		default:
			return fmt.Errorf("%w: unsupported OP_MSG section kind %d", ErrInvalidMessage, kind)
		}
	}

	if !hasBody {
		return fmt.Errorf("%w: OP_MSG missing section kind 0 body", ErrInvalidMessage)
	}
	return nil
}

func parseOpQuery(payload []byte, msg *WireMessage) error {
	// Minimum OP_QUERY body: 4B flags + 1B cstring NUL + 4B skip + 4B return + 5B min BSON doc.
	if len(payload) < 18 {
		return fmt.Errorf("%w: OP_QUERY payload too short (%d bytes)", ErrInvalidMessage, len(payload))
	}
	msg.Flags = binary.LittleEndian.Uint32(payload[0:4])
	pos := 4

	nulIdx := bytes.IndexByte(payload[pos:], 0x00)
	if nulIdx < 0 {
		return fmt.Errorf("%w: OP_QUERY unterminated fullCollectionName", ErrInvalidMessage)
	}
	if nulIdx > MaxFullCollNameBytes {
		return fmt.Errorf("%w: OP_QUERY fullCollectionName exceeds %d bytes", ErrInvalidMessage, MaxFullCollNameBytes)
	}
	msg.FullCollectionName = string(payload[pos : pos+nulIdx])
	pos += nulIdx + 1

	if len(payload)-pos < 8 {
		return fmt.Errorf("%w: OP_QUERY truncated skip/return fields", ErrInvalidMessage)
	}
	msg.NumberToSkip = int32(binary.LittleEndian.Uint32(payload[pos : pos+4]))
	msg.NumberToReturn = int32(binary.LittleEndian.Uint32(payload[pos+4 : pos+8]))
	pos += 8

	queryDoc, consumed, err := DecodeBSON(payload[pos:])
	if err != nil {
		return err
	}
	msg.Body = queryDoc
	pos += consumed

	if pos < len(payload) {
		projDoc, pConsumed, perr := DecodeBSON(payload[pos:])
		if perr != nil {
			return perr
		}
		msg.Projection = projDoc
		pos += pConsumed
	}
	if pos != len(payload) {
		return fmt.Errorf("%w: OP_QUERY trailing bytes (%d remaining)", ErrInvalidMessage, len(payload)-pos)
	}
	return nil
}

func parseOpReply(payload []byte, msg *WireMessage) error {
	if len(payload) < 20 {
		return fmt.Errorf("%w: OP_REPLY payload too short (%d bytes)", ErrInvalidMessage, len(payload))
	}
	msg.Flags = binary.LittleEndian.Uint32(payload[0:4])
	msg.CursorID = int64(binary.LittleEndian.Uint64(payload[4:12]))
	msg.StartingFrom = int32(binary.LittleEndian.Uint32(payload[12:16]))
	msg.NumberReturned = int32(binary.LittleEndian.Uint32(payload[16:20]))
	if msg.NumberReturned < 0 || int(msg.NumberReturned) > maxSequenceDocsPerMessage {
		return fmt.Errorf("%w: OP_REPLY invalid numberReturned %d", ErrInvalidMessage, msg.NumberReturned)
	}

	pos := 20
	var extra []BSONDoc
	for i := int32(0); i < msg.NumberReturned; i++ {
		d, consumed, err := DecodeBSON(payload[pos:])
		if err != nil {
			return err
		}
		if i == 0 {
			msg.Body = d
		} else {
			extra = append(extra, d)
		}
		pos += consumed
	}
	if len(extra) > 0 {
		msg.Sequences = append(msg.Sequences, DocSequence{
			Identifier: "documents",
			Docs:       extra,
		})
	}
	if pos != len(payload) {
		return fmt.Errorf("%w: OP_REPLY trailing bytes (%d remaining)", ErrInvalidMessage, len(payload)-pos)
	}
	return nil
}

// EncodeOpMsg encodes doc into a MongoDB OP_MSG (2013) Section Kind 0 wire frame.
func EncodeOpMsg(reqID, respTo int32, doc BSONDoc) ([]byte, error) {
	docBytes, err := EncodeBSON(doc)
	if err != nil {
		return nil, err
	}
	totalLen := MsgHeaderLen + 4 + 1 + len(docBytes)
	if totalLen > MaxMessageBytes {
		return nil, fmt.Errorf("%w: OP_MSG encoded size %d > %d", ErrMessageTooLarge, totalLen, MaxMessageBytes)
	}

	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(out[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(out[8:12], uint32(respTo))
	binary.LittleEndian.PutUint32(out[12:16], uint32(OpMsg))
	// flagBits = 0 (out[16:20])
	out[20] = SectionKindBody
	copy(out[21:], docBytes)
	return out, nil
}

// EncodeOpReply encodes doc into a MongoDB OP_REPLY (1) wire frame with numberReturned=1.
func EncodeOpReply(reqID, respTo int32, doc BSONDoc) ([]byte, error) {
	docBytes, err := EncodeBSON(doc)
	if err != nil {
		return nil, err
	}
	totalLen := MsgHeaderLen + 20 + len(docBytes)
	if totalLen > MaxMessageBytes {
		return nil, fmt.Errorf("%w: OP_REPLY encoded size %d > %d", ErrMessageTooLarge, totalLen, MaxMessageBytes)
	}

	out := make([]byte, totalLen)
	binary.LittleEndian.PutUint32(out[0:4], uint32(totalLen))
	binary.LittleEndian.PutUint32(out[4:8], uint32(reqID))
	binary.LittleEndian.PutUint32(out[8:12], uint32(respTo))
	binary.LittleEndian.PutUint32(out[12:16], uint32(OpReply))
	// responseFlags = 0 (out[16:20]), cursorID = 0 (out[20:28]), startingFrom = 0 (out[28:32])
	binary.LittleEndian.PutUint32(out[32:36], 1) // numberReturned = 1
	copy(out[36:], docBytes)
	return out, nil
}

// clearWireMessageBinary zeroes all BSONTypeBinary byte slices inside msg.
func clearWireMessageBinary(msg *WireMessage) {
	if msg == nil {
		return
	}
	clearBSONDocBinary(msg.Body)
	clearBSONDocBinary(msg.Projection)
	for i := range msg.Sequences {
		for j := range msg.Sequences[i].Docs {
			clearBSONDocBinary(msg.Sequences[i].Docs[j])
		}
	}
}

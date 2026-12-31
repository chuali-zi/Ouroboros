// Package ldapdecoy implements a zero-dependency pure-Go RFC 4511 LDAPv3
// ASN.1 BER wire-protocol directory decoy server with strict pre-allocation
// framing bounds, HoneyToken attribution, and deterministic world-branded
// directory entries.
package ldapdecoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

const (
	// MaxPacketBytes bounds the maximum size of a single LDAPMessage on the wire (32 KiB).
	MaxPacketBytes = 32 << 10

	// MaxBERDepth bounds maximum recursive ASN.1 BER nesting depth.
	MaxBERDepth = 8

	// MaxBERElements bounds maximum total BER TLV nodes decoded in a single LDAPMessage.
	MaxBERElements = 256

	// MaxDNBytes bounds LDAP Distinguished Name length in parsed requests.
	MaxDNBytes = 512

	// MaxPasswordBytes bounds BindRequest credentials length in parsed requests.
	MaxPasswordBytes = 4096

	// OIDStartTLS is the RFC 4511 StartTLS Extended Operation OID.
	OIDStartTLS = "1.3.6.1.4.1.1466.20037"

	// OIDNoticeOfDisconnection is the RFC 4511 §4.4.1 unsolicited disconnect OID.
	OIDNoticeOfDisconnection = "1.3.6.1.4.1.1466.20036"

	// RFC 4511 LDAPResult resultCode constants.
	ResultSuccess                  = 0
	ResultProtocolError            = 2
	ResultAuthMethodNotSupported   = 7
	ResultInsufficientAccessRights = 50
	ResultUnavailable              = 52

	// Universal ASN.1 BER tag identifiers.
	TagBoolean     byte = 0x01
	TagInteger     byte = 0x02
	TagOctetString byte = 0x04
	TagNull        byte = 0x05
	TagEnumerated  byte = 0x0A
	TagSequence    byte = 0x30
	TagSet         byte = 0x31

	// RFC 4511 LDAPv3 Application protocolOp tags.
	AppBindRequest           byte = 0x60 // [APPLICATION 0] SEQUENCE
	AppBindResponse          byte = 0x61 // [APPLICATION 1] SEQUENCE
	AppUnbindRequest         byte = 0x42 // [APPLICATION 2] NULL
	AppSearchRequest         byte = 0x63 // [APPLICATION 3] SEQUENCE
	AppSearchResultEntry     byte = 0x64 // [APPLICATION 4] SEQUENCE
	AppSearchResultDone      byte = 0x65 // [APPLICATION 5] SEQUENCE
	AppModifyRequest         byte = 0x66 // [APPLICATION 6] SEQUENCE
	AppModifyResponse        byte = 0x67 // [APPLICATION 7] SEQUENCE
	AppAddRequest            byte = 0x68 // [APPLICATION 8] SEQUENCE
	AppAddResponse           byte = 0x69 // [APPLICATION 9] SEQUENCE
	AppDelRequest            byte = 0x4A // [APPLICATION 10] LDAPDN (RFC 4511 primitive)
	AppDelRequestConstructed byte = 0x6A // [APPLICATION 10] constructed tolerance alias
	AppDelResponse           byte = 0x6B // [APPLICATION 11] SEQUENCE
	AppModifyDNRequest       byte = 0x6C // [APPLICATION 12] SEQUENCE
	AppModifyDNResponse      byte = 0x6D // [APPLICATION 13] SEQUENCE
	AppAbandonRequest        byte = 0x50 // [APPLICATION 16] MessageID
	AppExtendedRequest       byte = 0x77 // [APPLICATION 23] SEQUENCE
	AppExtendedResponse      byte = 0x78 // [APPLICATION 24] SEQUENCE

	// BindRequest AuthenticationChoice context-specific tags.
	AuthTagSimple byte = 0x80 // [0] OCTET STRING
	AuthTagSASL   byte = 0xA3 // [3] SaslCredentials SEQUENCE

	// SearchRequest Scope ENUMERATED values (RFC 4511 §4.5.1).
	ScopeBaseObject   = 0
	ScopeSingleLevel  = 1
	ScopeWholeSubtree = 2

	// Context-specific tags inside LDAPMessage, ExtendedRequest/Response, and Filters.
	ctxTagControls      byte = 0xA0 // LDAPMessage [0] Controls
	ctxTagExtReqName    byte = 0x80 // ExtendedRequest [0] requestName
	ctxTagExtReqValue   byte = 0x81 // ExtendedRequest [1] requestValue
	ctxTagExtRespName   byte = 0x8A // ExtendedResponse [10] responseName
	ctxTagExtRespValue  byte = 0x8B // ExtendedResponse [11] responseValue
	filterTagAnd        byte = 0xA0 // [0] SET OF Filter
	filterTagOr         byte = 0xA1 // [1] SET OF Filter
	filterTagNot        byte = 0xA2 // [2] Filter
	filterTagEquality   byte = 0xA3 // [3] AttributeValueAssertion
	filterTagSubstrings byte = 0xA4 // [4] SubstringFilter
	filterTagGreaterEq  byte = 0xA5 // [5] AttributeValueAssertion
	filterTagLessEq     byte = 0xA6 // [6] AttributeValueAssertion
	filterTagPresent    byte = 0x87 // [7] AttributeDescription (primitive)
	filterTagApprox     byte = 0xA8 // [8] AttributeValueAssertion
	filterTagExtensible byte = 0xA9 // [9] MatchingRuleAssertion

	maxFilterStringBytes = 512
	maxOIDBytes          = 256
	maxSASLMechBytes     = 128
	maxSearchAttrs       = 64
)

var (
	// ErrProtocol indicates a malformed, truncated, or structurally invalid LDAP BER message.
	ErrProtocol = errors.New("ldapdecoy: invalid ldap ber protocol message")

	// ErrPacketTooLarge indicates an LDAP message exceeding maxBytes before payload allocation.
	ErrPacketTooLarge = errors.New("ldapdecoy: ldap message exceeds max size")

	// ErrBERDepthExceeded indicates ASN.1 BER nesting deeper than MaxBERDepth.
	ErrBERDepthExceeded = errors.New("ldapdecoy: asn.1 ber nesting depth exceeded")

	// ErrIndefiniteLength indicates an unsupported BER indefinite-length (0x80) encoding.
	ErrIndefiniteLength = errors.New("ldapdecoy: indefinite ber length not supported")
)

// BERElement represents a decoded definite-length ASN.1 BER TLV node.
type BERElement struct {
	Tag      byte
	Value    []byte
	Children []BERElement
}

// PartialAttribute represents an RFC 4511 PartialAttribute (type + SET OF values).
type PartialAttribute struct {
	Type   string
	Values []string
}

// BindRequest holds decoded fields from an RFC 4511 BindRequest (0x60).
type BindRequest struct {
	Version       int
	Name          string
	AuthTag       byte
	SimplePass    []byte
	SASLMechanism string
	SASLCreds     []byte
}

// SearchRequest holds decoded fields from an RFC 4511 SearchRequest (0x63).
type SearchRequest struct {
	BaseObject   string
	Scope        int
	DerefAliases int
	SizeLimit    int
	TimeLimit    int
	TypesOnly    bool
	Filter       string
	Attributes   []string
}

// ExtendedRequest holds decoded fields from an RFC 4511 ExtendedRequest (0x77).
type ExtendedRequest struct {
	Name  string
	Value []byte
}

// LDAPResult holds decoded fields from RFC 4511 LDAPResult responses.
type LDAPResult struct {
	ResultCode        int
	MatchedDN         string
	DiagnosticMessage string
	ResponseName      string
	ResponseValue     []byte
}

// SearchResultEntry holds a decoded RFC 4511 SearchResultEntry (0x64).
type SearchResultEntry struct {
	ObjectName string
	Attributes []PartialAttribute
}

// LDAPMessage represents a decoded RFC 4511 LDAPMessage envelope.
type LDAPMessage struct {
	MessageID int32
	OpTag     byte
	Op        BERElement
	Bind      *BindRequest
	Search    *SearchRequest
	Extended  *ExtendedRequest
	TargetDN  string
	Result    *LDAPResult
	Entry     *SearchResultEntry
	AbandonID int32
}

// ReadMessage reads and parses a single definite-length RFC 4511 LDAPMessage from r.
// Indefinite lengths (0x80), >4-octet lengths, and messages whose total wire length
// (headerBytes + valLen) exceeds maxBytes are rejected before payload allocation.
func ReadMessage(r io.Reader, maxBytes int) (LDAPMessage, int, error) {
	if r == nil {
		return LDAPMessage{}, 0, fmt.Errorf("%w: nil reader", ErrProtocol)
	}
	if maxBytes <= 0 || maxBytes > MaxPacketBytes {
		maxBytes = MaxPacketBytes
	}
	if maxBytes < 2 {
		return LDAPMessage{}, 0, fmt.Errorf("%w: maxBytes %d below minimum BER header", ErrPacketTooLarge, maxBytes)
	}

	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	bytesRead := n
	if err != nil {
		if n == 0 && errors.Is(err, io.EOF) {
			return LDAPMessage{}, 0, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return LDAPMessage{}, bytesRead, fmt.Errorf("%w: truncated message header: %w", ErrProtocol, err)
		}
		return LDAPMessage{}, bytesRead, err
	}

	if hdr[0] != TagSequence {
		return LDAPMessage{}, bytesRead, fmt.Errorf("%w: expected LDAPMessage SEQUENCE (0x30), got 0x%02x", ErrProtocol, hdr[0])
	}

	lenByte0 := hdr[1]
	if lenByte0 == 0x80 {
		return LDAPMessage{}, bytesRead, ErrIndefiniteLength
	}
	if lenByte0 == 0xFF {
		return LDAPMessage{}, bytesRead, fmt.Errorf("%w: reserved length byte 0xff", ErrProtocol)
	}

	var (
		headerBytes uint64 = 2
		valLen      uint64
	)

	if lenByte0&0x80 == 0 {
		valLen = uint64(lenByte0)
	} else {
		numOctets := int(lenByte0 & 0x7F)
		if numOctets > 4 {
			return LDAPMessage{}, bytesRead, fmt.Errorf("%w: length-of-length %d exceeds 4 octets", ErrProtocol, numOctets)
		}
		headerBytes = 2 + uint64(numOctets)
		if headerBytes > uint64(maxBytes) {
			return LDAPMessage{}, bytesRead, fmt.Errorf("%w: header size %d exceeds max %d", ErrPacketTooLarge, headerBytes, maxBytes)
		}
		var lenBuf [4]byte
		ln, lerr := io.ReadFull(r, lenBuf[:numOctets])
		bytesRead += ln
		if lerr != nil {
			if errors.Is(lerr, io.EOF) || errors.Is(lerr, io.ErrUnexpectedEOF) {
				return LDAPMessage{}, bytesRead, fmt.Errorf("%w: truncated length octets: %w", ErrProtocol, lerr)
			}
			return LDAPMessage{}, bytesRead, lerr
		}
		for i := 0; i < numOctets; i++ {
			valLen = (valLen << 8) | uint64(lenBuf[i])
		}
	}

	if headerBytes+valLen > uint64(maxBytes) {
		return LDAPMessage{}, bytesRead, fmt.Errorf("%w: message size %d exceeds max %d", ErrPacketTooLarge, headerBytes+valLen, maxBytes)
	}
	if valLen == 0 {
		return LDAPMessage{}, bytesRead, fmt.Errorf("%w: empty LDAPMessage SEQUENCE", ErrProtocol)
	}

	body := make([]byte, int(valLen))
	bn, berr := io.ReadFull(r, body)
	bytesRead += bn
	if berr != nil {
		if errors.Is(berr, io.EOF) || errors.Is(berr, io.ErrUnexpectedEOF) {
			return LDAPMessage{}, bytesRead, fmt.Errorf("%w: truncated message body: %w", ErrProtocol, berr)
		}
		return LDAPMessage{}, bytesRead, berr
	}

	msg, perr := parseLDAPMessageBody(body)
	if perr != nil {
		return LDAPMessage{}, bytesRead, perr
	}
	return msg, bytesRead, nil
}

type berDecodeState struct {
	elements int
}

// DecodeBER decodes a single definite-length ASN.1 BER element from raw while
// strictly enforcing MaxBERDepth, MaxBERElements, definite lengths, and <=4 length octets.
func DecodeBER(raw []byte) (BERElement, error) {
	if len(raw) == 0 {
		return BERElement{}, fmt.Errorf("%w: empty BER buffer", ErrProtocol)
	}
	if len(raw) > MaxPacketBytes {
		return BERElement{}, fmt.Errorf("%w: buffer size %d exceeds %d", ErrPacketTooLarge, len(raw), MaxPacketBytes)
	}
	st := &berDecodeState{}
	elem, nextPos, err := decodeOneBER(raw, 0, 1, st)
	if err != nil {
		return BERElement{}, err
	}
	if nextPos != len(raw) {
		return BERElement{}, fmt.Errorf("%w: trailing bytes after BER element", ErrProtocol)
	}
	return elem, nil
}

func decodeBERElements(data []byte, depth int, st *berDecodeState) ([]BERElement, error) {
	if depth > MaxBERDepth {
		return nil, ErrBERDepthExceeded
	}
	var out []BERElement
	pos := 0
	for pos < len(data) {
		elem, nextPos, err := decodeOneBER(data, pos, depth, st)
		if err != nil {
			return nil, err
		}
		out = append(out, elem)
		pos = nextPos
	}
	return out, nil
}

func decodeOneBER(data []byte, pos int, depth int, st *berDecodeState) (BERElement, int, error) {
	if depth > MaxBERDepth {
		return BERElement{}, pos, ErrBERDepthExceeded
	}
	st.elements++
	if st.elements > MaxBERElements {
		return BERElement{}, pos, fmt.Errorf("%w: element count exceeds %d", ErrProtocol, MaxBERElements)
	}
	if pos+2 > len(data) {
		return BERElement{}, pos, fmt.Errorf("%w: truncated BER TLV header", ErrProtocol)
	}

	tag := data[pos]
	if tag&0x1F == 0x1F {
		return BERElement{}, pos, fmt.Errorf("%w: multi-byte BER tag 0x%02x unsupported", ErrProtocol, tag)
	}
	lenByte := data[pos+1]
	if lenByte == 0x80 {
		return BERElement{}, pos, ErrIndefiniteLength
	}
	if lenByte == 0xFF {
		return BERElement{}, pos, fmt.Errorf("%w: reserved BER length byte 0xff", ErrProtocol)
	}
	pos += 2

	var valLen uint64
	if lenByte&0x80 == 0 {
		valLen = uint64(lenByte)
	} else {
		numOctets := int(lenByte & 0x7F)
		if numOctets > 4 {
			return BERElement{}, pos, fmt.Errorf("%w: length-of-length %d exceeds 4 octets", ErrProtocol, numOctets)
		}
		if pos+numOctets > len(data) {
			return BERElement{}, pos, fmt.Errorf("%w: truncated BER length octets", ErrProtocol)
		}
		for i := 0; i < numOctets; i++ {
			valLen = (valLen << 8) | uint64(data[pos+i])
		}
		pos += numOctets
	}

	if valLen > uint64(len(data)-pos) {
		return BERElement{}, pos, fmt.Errorf("%w: BER value length %d exceeds remaining %d bytes", ErrProtocol, valLen, len(data)-pos)
	}

	end := pos + int(valLen)
	val := data[pos:end]
	elem := BERElement{
		Tag:   tag,
		Value: val,
	}

	if tag&0x20 != 0 && len(val) > 0 {
		children, err := decodeBERElements(val, depth+1, st)
		if err != nil {
			// Tolerance for constructed DelRequest (0x6A) carrying raw printable ASCII DN bytes.
			if tag == AppDelRequestConstructed && depth == 2 && errors.Is(err, ErrProtocol) &&
				!errors.Is(err, ErrIndefiniteLength) && !errors.Is(err, ErrBERDepthExceeded) &&
				isPrintableASCIIBytes(val) {
				return elem, end, nil
			}
			return BERElement{}, pos, err
		}
		elem.Children = children
	}

	return elem, end, nil
}

func isPrintableASCIIBytes(b []byte) bool {
	if len(b) == 0 || len(b) > MaxDNBytes {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

func parseLDAPMessageBody(body []byte) (LDAPMessage, error) {
	// Outer LDAPMessage SEQUENCE is depth 1, element 1; children start at depth 2.
	st := &berDecodeState{elements: 1}
	children, err := decodeBERElements(body, 2, st)
	if err != nil {
		return LDAPMessage{}, err
	}
	if len(children) < 2 || len(children) > 3 {
		return LDAPMessage{}, fmt.Errorf("%w: LDAPMessage expects 2..3 elements, got %d", ErrProtocol, len(children))
	}
	if len(children) == 3 && children[2].Tag != ctxTagControls {
		return LDAPMessage{}, fmt.Errorf("%w: unexpected trailing LDAPMessage tag 0x%02x", ErrProtocol, children[2].Tag)
	}

	if children[0].Tag != TagInteger {
		return LDAPMessage{}, fmt.Errorf("%w: expected INTEGER messageID, got tag 0x%02x", ErrProtocol, children[0].Tag)
	}
	msgID64, err := decodeBERInt(children[0].Value)
	if err != nil || msgID64 < 0 || msgID64 > math.MaxInt32 {
		return LDAPMessage{}, fmt.Errorf("%w: invalid messageID", ErrProtocol)
	}

	op := children[1]
	msg := LDAPMessage{
		MessageID: int32(msgID64),
		OpTag:     op.Tag,
		Op:        op,
	}

	switch op.Tag {
	case AppBindRequest:
		req, err := parseBindRequest(op)
		if err != nil {
			return LDAPMessage{}, err
		}
		msg.Bind = req

	case AppSearchRequest:
		req, err := parseSearchRequest(op)
		if err != nil {
			return LDAPMessage{}, err
		}
		msg.Search = req

	case AppUnbindRequest:
		if len(op.Value) != 0 {
			return LDAPMessage{}, fmt.Errorf("%w: UnbindRequest must be empty NULL", ErrProtocol)
		}

	case AppAbandonRequest:
		abandonID, err := decodeBERInt(op.Value)
		if err != nil || abandonID < 0 || abandonID > math.MaxInt32 {
			return LDAPMessage{}, fmt.Errorf("%w: invalid AbandonRequest messageID", ErrProtocol)
		}
		msg.AbandonID = int32(abandonID)

	case AppModifyRequest:
		dn, err := parseFirstDN(op, 1)
		if err != nil {
			return LDAPMessage{}, err
		}
		if len(op.Children) >= 2 && op.Children[1].Tag != TagSequence {
			return LDAPMessage{}, fmt.Errorf("%w: ModifyRequest changes must be SEQUENCE", ErrProtocol)
		}
		msg.TargetDN = dn

	case AppAddRequest:
		dn, err := parseFirstDN(op, 1)
		if err != nil {
			return LDAPMessage{}, err
		}
		if len(op.Children) >= 2 && op.Children[1].Tag != TagSequence {
			return LDAPMessage{}, fmt.Errorf("%w: AddRequest attributes must be SEQUENCE", ErrProtocol)
		}
		msg.TargetDN = dn

	case AppDelRequest:
		if len(op.Value) > MaxDNBytes {
			return LDAPMessage{}, fmt.Errorf("%w: DelRequest DN exceeds %d bytes", ErrProtocol, MaxDNBytes)
		}
		msg.TargetDN = string(op.Value)

	case AppDelRequestConstructed:
		if len(op.Children) > 0 {
			if op.Children[0].Tag != TagOctetString || len(op.Children[0].Value) > MaxDNBytes {
				return LDAPMessage{}, fmt.Errorf("%w: invalid constructed DelRequest DN", ErrProtocol)
			}
			msg.TargetDN = string(op.Children[0].Value)
		} else {
			if len(op.Value) > MaxDNBytes {
				return LDAPMessage{}, fmt.Errorf("%w: DelRequest DN exceeds %d bytes", ErrProtocol, MaxDNBytes)
			}
			msg.TargetDN = string(op.Value)
		}

	case AppModifyDNRequest:
		dn, err := parseFirstDN(op, 3)
		if err != nil {
			return LDAPMessage{}, err
		}
		if op.Children[1].Tag != TagOctetString || op.Children[2].Tag != TagBoolean {
			return LDAPMessage{}, fmt.Errorf("%w: invalid ModifyDNRequest fields", ErrProtocol)
		}
		if _, err := decodeBERBool(op.Children[2].Value); err != nil {
			return LDAPMessage{}, err
		}
		msg.TargetDN = dn

	case AppExtendedRequest:
		req, err := parseExtendedRequest(op)
		if err != nil {
			return LDAPMessage{}, err
		}
		msg.Extended = req

	case AppBindResponse, AppSearchResultDone, AppModifyResponse, AppAddResponse,
		AppDelResponse, AppModifyDNResponse, AppExtendedResponse:
		res, err := parseLDAPResult(op)
		if err != nil {
			return LDAPMessage{}, err
		}
		msg.Result = res

	case AppSearchResultEntry:
		entry, err := parseSearchResultEntry(op)
		if err != nil {
			return LDAPMessage{}, err
		}
		msg.Entry = entry
	}

	return msg, nil
}

func parseFirstDN(op BERElement, minChildren int) (string, error) {
	if len(op.Children) < minChildren {
		return "", fmt.Errorf("%w: operation 0x%02x expects at least %d children, got %d", ErrProtocol, op.Tag, minChildren, len(op.Children))
	}
	if op.Children[0].Tag != TagOctetString {
		return "", fmt.Errorf("%w: expected OCTET STRING DN, got tag 0x%02x", ErrProtocol, op.Children[0].Tag)
	}
	if len(op.Children[0].Value) > MaxDNBytes {
		return "", fmt.Errorf("%w: DN length %d exceeds %d bytes", ErrProtocol, len(op.Children[0].Value), MaxDNBytes)
	}
	return string(op.Children[0].Value), nil
}

func parseBindRequest(op BERElement) (*BindRequest, error) {
	if len(op.Children) != 3 {
		return nil, fmt.Errorf("%w: BindRequest expects 3 children, got %d", ErrProtocol, len(op.Children))
	}
	if op.Children[0].Tag != TagInteger {
		return nil, fmt.Errorf("%w: BindRequest version must be INTEGER", ErrProtocol)
	}
	ver, err := decodeBERInt(op.Children[0].Value)
	if err != nil || ver < 1 || ver > 127 {
		return nil, fmt.Errorf("%w: invalid BindRequest version", ErrProtocol)
	}
	if op.Children[1].Tag != TagOctetString {
		return nil, fmt.Errorf("%w: BindRequest name must be OCTET STRING", ErrProtocol)
	}
	if len(op.Children[1].Value) > MaxDNBytes {
		return nil, fmt.Errorf("%w: BindRequest DN exceeds %d bytes", ErrProtocol, MaxDNBytes)
	}

	auth := op.Children[2]
	req := &BindRequest{
		Version: int(ver),
		Name:    string(op.Children[1].Value),
		AuthTag: auth.Tag,
	}

	switch auth.Tag {
	case AuthTagSimple:
		if len(auth.Value) > MaxPasswordBytes {
			return nil, fmt.Errorf("%w: BindRequest simple credentials exceed %d bytes", ErrProtocol, MaxPasswordBytes)
		}
		req.SimplePass = auth.Value

	case AuthTagSASL:
		if len(auth.Children) < 1 || len(auth.Children) > 2 {
			return nil, fmt.Errorf("%w: SASL credentials expect 1..2 children, got %d", ErrProtocol, len(auth.Children))
		}
		if auth.Children[0].Tag != TagOctetString || len(auth.Children[0].Value) > maxSASLMechBytes {
			return nil, fmt.Errorf("%w: invalid SASL mechanism", ErrProtocol)
		}
		req.SASLMechanism = string(auth.Children[0].Value)
		if len(auth.Children) == 2 {
			if auth.Children[1].Tag != TagOctetString {
				return nil, fmt.Errorf("%w: SASL credentials must be OCTET STRING", ErrProtocol)
			}
			if len(auth.Children[1].Value) > MaxPasswordBytes {
				return nil, fmt.Errorf("%w: SASL credentials exceed %d bytes", ErrProtocol, MaxPasswordBytes)
			}
			req.SASLCreds = auth.Children[1].Value
		}

	default:
		return nil, fmt.Errorf("%w: unsupported BindRequest authentication tag 0x%02x", ErrProtocol, auth.Tag)
	}

	return req, nil
}

func parseSearchRequest(op BERElement) (*SearchRequest, error) {
	if len(op.Children) != 8 {
		return nil, fmt.Errorf("%w: SearchRequest expects 8 children, got %d", ErrProtocol, len(op.Children))
	}
	if op.Children[0].Tag != TagOctetString {
		return nil, fmt.Errorf("%w: SearchRequest baseObject must be OCTET STRING", ErrProtocol)
	}
	if len(op.Children[0].Value) > MaxDNBytes {
		return nil, fmt.Errorf("%w: SearchRequest baseObject exceeds %d bytes", ErrProtocol, MaxDNBytes)
	}
	if op.Children[1].Tag != TagEnumerated {
		return nil, fmt.Errorf("%w: SearchRequest scope must be ENUMERATED", ErrProtocol)
	}
	scope, err := decodeBERInt(op.Children[1].Value)
	if err != nil || scope < ScopeBaseObject || scope > ScopeWholeSubtree {
		return nil, fmt.Errorf("%w: invalid SearchRequest scope", ErrProtocol)
	}
	if op.Children[2].Tag != TagEnumerated {
		return nil, fmt.Errorf("%w: SearchRequest derefAliases must be ENUMERATED", ErrProtocol)
	}
	deref, err := decodeBERInt(op.Children[2].Value)
	if err != nil || deref < 0 || deref > 3 {
		return nil, fmt.Errorf("%w: invalid SearchRequest derefAliases", ErrProtocol)
	}
	if op.Children[3].Tag != TagInteger {
		return nil, fmt.Errorf("%w: SearchRequest sizeLimit must be INTEGER", ErrProtocol)
	}
	sizeLimit, err := decodeBERInt(op.Children[3].Value)
	if err != nil || sizeLimit < 0 || sizeLimit > math.MaxInt32 {
		return nil, fmt.Errorf("%w: invalid SearchRequest sizeLimit", ErrProtocol)
	}
	if op.Children[4].Tag != TagInteger {
		return nil, fmt.Errorf("%w: SearchRequest timeLimit must be INTEGER", ErrProtocol)
	}
	timeLimit, err := decodeBERInt(op.Children[4].Value)
	if err != nil || timeLimit < 0 || timeLimit > math.MaxInt32 {
		return nil, fmt.Errorf("%w: invalid SearchRequest timeLimit", ErrProtocol)
	}
	if op.Children[5].Tag != TagBoolean {
		return nil, fmt.Errorf("%w: SearchRequest typesOnly must be BOOLEAN", ErrProtocol)
	}
	typesOnly, err := decodeBERBool(op.Children[5].Value)
	if err != nil {
		return nil, err
	}

	var fb strings.Builder
	if err := renderFilter(&fb, op.Children[6], 1); err != nil {
		return nil, err
	}

	attrSeq := op.Children[7]
	if attrSeq.Tag != TagSequence {
		return nil, fmt.Errorf("%w: SearchRequest attributes must be SEQUENCE", ErrProtocol)
	}
	var attrs []string
	if len(attrSeq.Children) > 0 {
		limit := len(attrSeq.Children)
		if limit > maxSearchAttrs {
			limit = maxSearchAttrs
		}
		attrs = make([]string, 0, limit)
		for i := 0; i < limit; i++ {
			c := attrSeq.Children[i]
			if c.Tag != TagOctetString {
				return nil, fmt.Errorf("%w: SearchRequest attribute must be OCTET STRING", ErrProtocol)
			}
			attrs = append(attrs, string(c.Value))
		}
	}

	return &SearchRequest{
		BaseObject:   string(op.Children[0].Value),
		Scope:        int(scope),
		DerefAliases: int(deref),
		SizeLimit:    int(sizeLimit),
		TimeLimit:    int(timeLimit),
		TypesOnly:    typesOnly,
		Filter:       fb.String(),
		Attributes:   attrs,
	}, nil
}

func renderFilter(b *strings.Builder, elem BERElement, depth int) error {
	if depth > MaxBERDepth {
		return ErrBERDepthExceeded
	}
	writeBounded := func(s string) {
		if b.Len() >= maxFilterStringBytes {
			return
		}
		rem := maxFilterStringBytes - b.Len()
		if len(s) > rem {
			b.WriteString(s[:rem])
			return
		}
		b.WriteString(s)
	}

	switch elem.Tag {
	case filterTagAnd, filterTagOr:
		if len(elem.Children) == 0 {
			return fmt.Errorf("%w: empty composite filter", ErrProtocol)
		}
		if elem.Tag == filterTagAnd {
			writeBounded("(&")
		} else {
			writeBounded("(|")
		}
		for _, ch := range elem.Children {
			if err := renderFilter(b, ch, depth+1); err != nil {
				return err
			}
		}
		writeBounded(")")
		return nil

	case filterTagNot:
		if len(elem.Children) != 1 {
			return fmt.Errorf("%w: NOT filter expects 1 child", ErrProtocol)
		}
		writeBounded("(!")
		if err := renderFilter(b, elem.Children[0], depth+1); err != nil {
			return err
		}
		writeBounded(")")
		return nil

	case filterTagEquality, filterTagGreaterEq, filterTagLessEq, filterTagApprox:
		if len(elem.Children) != 2 ||
			elem.Children[0].Tag != TagOctetString ||
			elem.Children[1].Tag != TagOctetString {
			return fmt.Errorf("%w: invalid AVA filter", ErrProtocol)
		}
		opStr := "="
		switch elem.Tag {
		case filterTagGreaterEq:
			opStr = ">="
		case filterTagLessEq:
			opStr = "<="
		case filterTagApprox:
			opStr = "~="
		}
		writeBounded("(")
		writeBounded(string(elem.Children[0].Value))
		writeBounded(opStr)
		writeBounded(string(elem.Children[1].Value))
		writeBounded(")")
		return nil

	case filterTagPresent:
		if len(elem.Value) == 0 {
			return fmt.Errorf("%w: empty present filter attribute", ErrProtocol)
		}
		writeBounded("(")
		writeBounded(string(elem.Value))
		writeBounded("=*)")
		return nil

	case filterTagSubstrings:
		if len(elem.Children) != 2 ||
			elem.Children[0].Tag != TagOctetString ||
			elem.Children[1].Tag != TagSequence ||
			len(elem.Children[1].Children) == 0 {
			return fmt.Errorf("%w: invalid substrings filter", ErrProtocol)
		}
		writeBounded("(")
		writeBounded(string(elem.Children[0].Value))
		writeBounded("=")
		hasInitial := false
		hasFinal := false
		for i, part := range elem.Children[1].Children {
			switch part.Tag {
			case 0x80: // initial
				if i == 0 {
					hasInitial = true
				}
				writeBounded(string(part.Value))
				writeBounded("*")
			case 0x81: // any
				if i == 0 && !hasInitial {
					writeBounded("*")
				}
				writeBounded(string(part.Value))
				writeBounded("*")
			case 0x82: // final
				if i == 0 && !hasInitial {
					writeBounded("*")
				}
				hasFinal = true
				writeBounded(string(part.Value))
			default:
				return fmt.Errorf("%w: invalid substring part tag 0x%02x", ErrProtocol, part.Tag)
			}
		}
		_ = hasFinal
		writeBounded(")")
		return nil

	case filterTagExtensible:
		if len(elem.Children) == 0 {
			return fmt.Errorf("%w: empty extensibleMatch filter", ErrProtocol)
		}
		var rule, attrType, matchVal string
		var dnAttrs bool
		hasMatchVal := false
		for _, ch := range elem.Children {
			switch ch.Tag {
			case 0x81:
				rule = string(ch.Value)
			case 0x82:
				attrType = string(ch.Value)
			case 0x83:
				matchVal = string(ch.Value)
				hasMatchVal = true
			case 0x84:
				v, err := decodeBERBool(ch.Value)
				if err != nil {
					return err
				}
				dnAttrs = v
			default:
				return fmt.Errorf("%w: invalid extensibleMatch tag 0x%02x", ErrProtocol, ch.Tag)
			}
		}
		if !hasMatchVal {
			return fmt.Errorf("%w: extensibleMatch missing matchValue", ErrProtocol)
		}
		writeBounded("(")
		writeBounded(attrType)
		if dnAttrs {
			writeBounded(":dn")
		}
		if rule != "" {
			writeBounded(":")
			writeBounded(rule)
		}
		writeBounded(":=")
		writeBounded(matchVal)
		writeBounded(")")
		return nil

	default:
		return fmt.Errorf("%w: unsupported SearchRequest filter tag 0x%02x", ErrProtocol, elem.Tag)
	}
}

func parseExtendedRequest(op BERElement) (*ExtendedRequest, error) {
	if len(op.Children) < 1 || len(op.Children) > 2 {
		return nil, fmt.Errorf("%w: ExtendedRequest expects 1..2 children, got %d", ErrProtocol, len(op.Children))
	}
	if op.Children[0].Tag != ctxTagExtReqName || len(op.Children[0].Value) == 0 || len(op.Children[0].Value) > maxOIDBytes {
		return nil, fmt.Errorf("%w: invalid ExtendedRequest requestName", ErrProtocol)
	}
	req := &ExtendedRequest{
		Name: string(op.Children[0].Value),
	}
	if len(op.Children) == 2 {
		if op.Children[1].Tag != ctxTagExtReqValue {
			return nil, fmt.Errorf("%w: invalid ExtendedRequest requestValue tag 0x%02x", ErrProtocol, op.Children[1].Tag)
		}
		req.Value = op.Children[1].Value
	}
	return req, nil
}

func parseLDAPResult(op BERElement) (*LDAPResult, error) {
	if len(op.Children) < 3 {
		return nil, fmt.Errorf("%w: LDAPResult expects at least 3 children, got %d", ErrProtocol, len(op.Children))
	}
	if op.Children[0].Tag != TagEnumerated {
		return nil, fmt.Errorf("%w: LDAPResult resultCode must be ENUMERATED", ErrProtocol)
	}
	code, err := decodeBERInt(op.Children[0].Value)
	if err != nil || code < 0 || code > 65535 {
		return nil, fmt.Errorf("%w: invalid LDAPResult resultCode", ErrProtocol)
	}
	if op.Children[1].Tag != TagOctetString || op.Children[2].Tag != TagOctetString {
		return nil, fmt.Errorf("%w: LDAPResult matchedDN/diagnosticMessage must be OCTET STRING", ErrProtocol)
	}
	res := &LDAPResult{
		ResultCode:        int(code),
		MatchedDN:         string(op.Children[1].Value),
		DiagnosticMessage: string(op.Children[2].Value),
	}
	if op.Tag == AppExtendedResponse {
		for _, ch := range op.Children[3:] {
			switch ch.Tag {
			case ctxTagExtRespName:
				res.ResponseName = string(ch.Value)
			case ctxTagExtRespValue:
				res.ResponseValue = ch.Value
			}
		}
	}
	return res, nil
}

func parseSearchResultEntry(op BERElement) (*SearchResultEntry, error) {
	if len(op.Children) != 2 {
		return nil, fmt.Errorf("%w: SearchResultEntry expects 2 children, got %d", ErrProtocol, len(op.Children))
	}
	if op.Children[0].Tag != TagOctetString || op.Children[1].Tag != TagSequence {
		return nil, fmt.Errorf("%w: invalid SearchResultEntry structure", ErrProtocol)
	}
	entry := &SearchResultEntry{
		ObjectName: string(op.Children[0].Value),
		Attributes: make([]PartialAttribute, 0, len(op.Children[1].Children)),
	}
	for _, attrElem := range op.Children[1].Children {
		if attrElem.Tag != TagSequence || len(attrElem.Children) != 2 ||
			attrElem.Children[0].Tag != TagOctetString || attrElem.Children[1].Tag != TagSet {
			return nil, fmt.Errorf("%w: invalid PartialAttribute structure", ErrProtocol)
		}
		vals := make([]string, 0, len(attrElem.Children[1].Children))
		for _, valElem := range attrElem.Children[1].Children {
			if valElem.Tag != TagOctetString {
				return nil, fmt.Errorf("%w: PartialAttribute value must be OCTET STRING", ErrProtocol)
			}
			vals = append(vals, string(valElem.Value))
		}
		entry.Attributes = append(entry.Attributes, PartialAttribute{
			Type:   string(attrElem.Children[0].Value),
			Values: vals,
		})
	}
	return entry, nil
}

func decodeBERInt(raw []byte) (int64, error) {
	if len(raw) == 0 || len(raw) > 8 {
		return 0, fmt.Errorf("%w: invalid BER integer length %d", ErrProtocol, len(raw))
	}
	var val int64
	if raw[0]&0x80 != 0 {
		val = -1
	}
	for _, b := range raw {
		val = (val << 8) | int64(b)
	}
	return val, nil
}

func decodeBERBool(raw []byte) (bool, error) {
	if len(raw) != 1 {
		return false, fmt.Errorf("%w: invalid BER boolean length %d", ErrProtocol, len(raw))
	}
	return raw[0] != 0, nil
}

// --- RFC 4511 Definite-Length ASN.1 BER Encoders ---

func appendBERLength(dst []byte, length int) []byte {
	switch {
	case length < 128:
		return append(dst, byte(length))
	case length <= 0xFF:
		return append(dst, 0x81, byte(length))
	case length <= 0xFFFF:
		return append(dst, 0x82, byte(length>>8), byte(length))
	case length <= 0xFFFFFF:
		return append(dst, 0x83, byte(length>>16), byte(length>>8), byte(length))
	default:
		return append(dst, 0x84, byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
	}
}

func appendSignedInt(dst []byte, tag byte, v int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	start := 0
	for start < 7 {
		if buf[start] == 0x00 && buf[start+1]&0x80 == 0 {
			start++
		} else if buf[start] == 0xFF && buf[start+1]&0x80 != 0 {
			start++
		} else {
			break
		}
	}
	valBytes := buf[start:]
	dst = append(dst, tag, byte(len(valBytes)))
	return append(dst, valBytes...)
}

func appendTLV(dst []byte, tag byte, value []byte) []byte {
	dst = append(dst, tag)
	dst = appendBERLength(dst, len(value))
	return append(dst, value...)
}

func appendTLVParts(dst []byte, tag byte, parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	dst = append(dst, tag)
	dst = appendBERLength(dst, total)
	for _, p := range parts {
		dst = append(dst, p...)
	}
	return dst
}

// EncodeTLV encodes a single definite-length ASN.1 BER TLV element.
func EncodeTLV(tag byte, value []byte) []byte {
	out := make([]byte, 0, 6+len(value))
	return appendTLV(out, tag, value)
}

// EncodeInteger encodes a signed ASN.1 BER INTEGER (tag 0x02).
func EncodeInteger(v int64) []byte {
	out := make([]byte, 0, 10)
	return appendSignedInt(out, TagInteger, v)
}

// EncodeEnumerated encodes a signed ASN.1 BER ENUMERATED (tag 0x0A).
func EncodeEnumerated(v int64) []byte {
	out := make([]byte, 0, 10)
	return appendSignedInt(out, TagEnumerated, v)
}

// EncodeOctetString encodes a string as an ASN.1 BER OCTET STRING (tag 0x04).
func EncodeOctetString(s string) []byte {
	out := make([]byte, 0, 6+len(s))
	out = append(out, TagOctetString)
	out = appendBERLength(out, len(s))
	return append(out, s...)
}

// EncodeOctetBytes encodes bytes as an ASN.1 BER OCTET STRING (tag 0x04).
func EncodeOctetBytes(b []byte) []byte {
	return EncodeTLV(TagOctetString, b)
}

// EncodeBoolean encodes an ASN.1 BER BOOLEAN (tag 0x01).
func EncodeBoolean(v bool) []byte {
	if v {
		return []byte{TagBoolean, 0x01, 0xFF}
	}
	return []byte{TagBoolean, 0x01, 0x00}
}

// EncodeSequence encodes concatenated child TLVs into an ASN.1 BER SEQUENCE (tag 0x30).
func EncodeSequence(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, 6+total)
	return appendTLVParts(out, TagSequence, parts...)
}

// EncodeSet encodes concatenated child TLVs into an ASN.1 BER SET (tag 0x31).
func EncodeSet(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, 6+total)
	return appendTLVParts(out, TagSet, parts...)
}

// EncodeLDAPMessage wraps messageID and an encoded protocolOp in an LDAPMessage SEQUENCE (0x30).
func EncodeLDAPMessage(messageID int32, protocolOp []byte) []byte {
	idBytes := EncodeInteger(int64(messageID))
	out := make([]byte, 0, 6+len(idBytes)+len(protocolOp))
	return appendTLVParts(out, TagSequence, idBytes, protocolOp)
}

// EncodeLDAPResult encodes an RFC 4511 LDAPResult body tagged with opTag.
func EncodeLDAPResult(opTag byte, resultCode int, matchedDN, diagnosticMessage string) []byte {
	rc := EncodeEnumerated(int64(resultCode))
	mdn := EncodeOctetString(matchedDN)
	diag := EncodeOctetString(diagnosticMessage)
	out := make([]byte, 0, 6+len(rc)+len(mdn)+len(diag))
	return appendTLVParts(out, opTag, rc, mdn, diag)
}

// EncodeBindResponse encodes an RFC 4511 BindResponse (0x61) LDAPMessage.
func EncodeBindResponse(messageID int32, resultCode int, matchedDN, diagnosticMessage string) []byte {
	return EncodeLDAPMessage(messageID, EncodeLDAPResult(AppBindResponse, resultCode, matchedDN, diagnosticMessage))
}

// EncodeSearchResultEntry encodes an RFC 4511 SearchResultEntry (0x64) LDAPMessage.
func EncodeSearchResultEntry(messageID int32, objectName string, attrs []PartialAttribute) []byte {
	attrParts := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		valParts := make([][]byte, 0, len(a.Values))
		for _, v := range a.Values {
			valParts = append(valParts, EncodeOctetString(v))
		}
		attrParts = append(attrParts, EncodeSequence(
			EncodeOctetString(a.Type),
			EncodeSet(valParts...),
		))
	}
	op := appendTLVParts(nil, AppSearchResultEntry,
		EncodeOctetString(objectName),
		EncodeSequence(attrParts...),
	)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeSearchResultDone encodes an RFC 4511 SearchResultDone (0x65) LDAPMessage.
func EncodeSearchResultDone(messageID int32, resultCode int, matchedDN, diagnosticMessage string) []byte {
	return EncodeLDAPMessage(messageID, EncodeLDAPResult(AppSearchResultDone, resultCode, matchedDN, diagnosticMessage))
}

// EncodeModifyResponse encodes an RFC 4511 ModifyResponse (0x67) LDAPMessage.
func EncodeModifyResponse(messageID int32, resultCode int, matchedDN, diagnosticMessage string) []byte {
	return EncodeLDAPMessage(messageID, EncodeLDAPResult(AppModifyResponse, resultCode, matchedDN, diagnosticMessage))
}

// EncodeAddResponse encodes an RFC 4511 AddResponse (0x69) LDAPMessage.
func EncodeAddResponse(messageID int32, resultCode int, matchedDN, diagnosticMessage string) []byte {
	return EncodeLDAPMessage(messageID, EncodeLDAPResult(AppAddResponse, resultCode, matchedDN, diagnosticMessage))
}

// EncodeDelResponse encodes an RFC 4511 DelResponse (0x6B) LDAPMessage.
func EncodeDelResponse(messageID int32, resultCode int, matchedDN, diagnosticMessage string) []byte {
	return EncodeLDAPMessage(messageID, EncodeLDAPResult(AppDelResponse, resultCode, matchedDN, diagnosticMessage))
}

// EncodeModifyDNResponse encodes an RFC 4511 ModifyDNResponse (0x6D) LDAPMessage.
func EncodeModifyDNResponse(messageID int32, resultCode int, matchedDN, diagnosticMessage string) []byte {
	return EncodeLDAPMessage(messageID, EncodeLDAPResult(AppModifyDNResponse, resultCode, matchedDN, diagnosticMessage))
}

// EncodeExtendedResponse encodes an RFC 4511 ExtendedResponse (0x78) LDAPMessage.
func EncodeExtendedResponse(messageID int32, resultCode int, matchedDN, diagnosticMessage, responseName string, responseValue []byte) []byte {
	parts := [][]byte{
		EncodeEnumerated(int64(resultCode)),
		EncodeOctetString(matchedDN),
		EncodeOctetString(diagnosticMessage),
	}
	if responseName != "" {
		parts = append(parts, EncodeTLV(ctxTagExtRespName, []byte(responseName)))
	}
	if len(responseValue) > 0 {
		parts = append(parts, EncodeTLV(ctxTagExtRespValue, responseValue))
	}
	op := appendTLVParts(nil, AppExtendedResponse, parts...)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeNoticeOfDisconnection encodes an RFC 4511 §4.4.1 unsolicited disconnect ExtendedResponse (messageID 0).
func EncodeNoticeOfDisconnection(resultCode int, diagnosticMessage string) []byte {
	return EncodeExtendedResponse(0, resultCode, "", diagnosticMessage, OIDNoticeOfDisconnection, nil)
}

// --- RFC 4511 Client Request Encoders (for tests, simulation, and wire tools) ---

// EncodeSimpleBindRequest encodes an RFC 4511 Simple BindRequest (0x60 / 0x80) LDAPMessage.
func EncodeSimpleBindRequest(messageID int32, dn, password string) []byte {
	op := appendTLVParts(nil, AppBindRequest,
		EncodeInteger(3),
		EncodeOctetString(dn),
		EncodeTLV(AuthTagSimple, []byte(password)),
	)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeSASLBindRequest encodes an RFC 4511 SASL BindRequest (0x60 / 0xA3) LDAPMessage.
func EncodeSASLBindRequest(messageID int32, dn, mechanism string, creds []byte) []byte {
	saslParts := [][]byte{EncodeOctetString(mechanism)}
	if len(creds) > 0 {
		saslParts = append(saslParts, EncodeOctetBytes(creds))
	}
	op := appendTLVParts(nil, AppBindRequest,
		EncodeInteger(3),
		EncodeOctetString(dn),
		appendTLVParts(nil, AuthTagSASL, saslParts...),
	)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeFilterPresent encodes an RFC 4511 present Filter ([7] AttributeDescription, tag 0x87).
func EncodeFilterPresent(attr string) []byte {
	return EncodeTLV(filterTagPresent, []byte(attr))
}

// EncodeFilterEquality encodes an RFC 4511 equalityMatch Filter ([3] AVA, tag 0xA3).
func EncodeFilterEquality(attr, value string) []byte {
	return appendTLVParts(nil, filterTagEquality, EncodeOctetString(attr), EncodeOctetString(value))
}

// EncodeSearchRequest encodes an RFC 4511 SearchRequest (0x63) LDAPMessage.
// When filterBER is empty, it defaults to (objectClass=*).
func EncodeSearchRequest(messageID int32, baseObject string, scope int, filterBER []byte, attrs []string) []byte {
	if len(filterBER) == 0 {
		filterBER = EncodeFilterPresent("objectClass")
	}
	attrParts := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		attrParts = append(attrParts, EncodeOctetString(a))
	}
	op := appendTLVParts(nil, AppSearchRequest,
		EncodeOctetString(baseObject),
		EncodeEnumerated(int64(scope)),
		EncodeEnumerated(0), // derefAliases: neverDerefAliases
		EncodeInteger(0),    // sizeLimit
		EncodeInteger(0),    // timeLimit
		EncodeBoolean(false),
		filterBER,
		EncodeSequence(attrParts...),
	)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeExtendedRequest encodes an RFC 4511 ExtendedRequest (0x77) LDAPMessage.
func EncodeExtendedRequest(messageID int32, oid string, value []byte) []byte {
	parts := [][]byte{EncodeTLV(ctxTagExtReqName, []byte(oid))}
	if len(value) > 0 {
		parts = append(parts, EncodeTLV(ctxTagExtReqValue, value))
	}
	op := appendTLVParts(nil, AppExtendedRequest, parts...)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeUnbindRequest encodes an RFC 4511 UnbindRequest (0x42) LDAPMessage.
func EncodeUnbindRequest(messageID int32) []byte {
	return EncodeLDAPMessage(messageID, []byte{AppUnbindRequest, 0x00})
}

// EncodeAbandonRequest encodes an RFC 4511 AbandonRequest (0x50) LDAPMessage.
func EncodeAbandonRequest(messageID int32, abandonID int32) []byte {
	op := appendSignedInt(nil, AppAbandonRequest, int64(abandonID))
	return EncodeLDAPMessage(messageID, op)
}

// EncodeModifyRequest encodes a minimal RFC 4511 ModifyRequest (0x66) LDAPMessage.
func EncodeModifyRequest(messageID int32, objectDN string) []byte {
	op := appendTLVParts(nil, AppModifyRequest,
		EncodeOctetString(objectDN),
		EncodeSequence(),
	)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeAddRequest encodes an RFC 4511 AddRequest (0x68) LDAPMessage.
func EncodeAddRequest(messageID int32, entryDN string, attrs []PartialAttribute) []byte {
	attrParts := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		valParts := make([][]byte, 0, len(a.Values))
		for _, v := range a.Values {
			valParts = append(valParts, EncodeOctetString(v))
		}
		attrParts = append(attrParts, EncodeSequence(
			EncodeOctetString(a.Type),
			EncodeSet(valParts...),
		))
	}
	op := appendTLVParts(nil, AppAddRequest,
		EncodeOctetString(entryDN),
		EncodeSequence(attrParts...),
	)
	return EncodeLDAPMessage(messageID, op)
}

// EncodeDelRequest encodes an RFC 4511 DelRequest (0x4A) LDAPMessage.
func EncodeDelRequest(messageID int32, entryDN string) []byte {
	return EncodeLDAPMessage(messageID, EncodeTLV(AppDelRequest, []byte(entryDN)))
}

// EncodeModifyDNRequest encodes an RFC 4511 ModifyDNRequest (0x6C) LDAPMessage.
func EncodeModifyDNRequest(messageID int32, entryDN, newRDN string, deleteOld bool) []byte {
	op := appendTLVParts(nil, AppModifyDNRequest,
		EncodeOctetString(entryDN),
		EncodeOctetString(newRDN),
		EncodeBoolean(deleteOld),
	)
	return EncodeLDAPMessage(messageID, op)
}

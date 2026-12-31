// Package mongodecoy implements a pure-Go MongoDB Wire Protocol (OP_MSG /
// OP_QUERY / OP_REPLY) and BSON 1.1 document-database decoy listener with
// strict OOM/recursion bounds, cross-channel HoneyToken attribution, in-memory
// SASL buffer zeroing, and idempotent Channel 38 HoneyToken issuance.
package mongodecoy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

const (
	// Strict BSON 1.1 safety bounds (anti-OOM and anti-recursion-bomb).
	MinBSONDocBytes      = 5
	MaxBSONDocBytes      = 64 << 10
	MaxBSONNestingDepth  = 8
	MaxBSONFields        = 128
	MaxBSONTotalElements = 512
	MaxBSONKeyBytes      = 128
	MaxBSONStringBytes   = 16 << 10
	MaxBSONBinaryBytes   = 16 << 10

	// Supported BSON element type tags (bsonspec.org v1.1).
	BSONTypeDouble    byte = 0x01
	BSONTypeString    byte = 0x02
	BSONTypeDocument  byte = 0x03
	BSONTypeArray     byte = 0x04
	BSONTypeBinary    byte = 0x05
	BSONTypeObjectID  byte = 0x07 // tolerated & skipped on decode (12 bytes)
	BSONTypeBool      byte = 0x08
	BSONTypeDateTime  byte = 0x09 // tolerated & skipped on decode (8 bytes)
	BSONTypeNull      byte = 0x0A
	BSONTypeInt32     byte = 0x10
	BSONTypeTimestamp byte = 0x11
	BSONTypeInt64     byte = 0x12

	// Standard BSON binary subtype 0 (generic binary).
	BSONBinaryGeneric byte = 0x00
)

var (
	// ErrInvalidBSON indicates a truncated, malformed, or invalidly terminated BSON document.
	ErrInvalidBSON = errors.New("mongodecoy: invalid bson document")

	// ErrBSONTooLarge indicates a BSON document, key, string, or binary value exceeding safety bounds.
	ErrBSONTooLarge = errors.New("mongodecoy: bson payload exceeds max size")

	// ErrBSONDepthExceeded indicates nested BSON documents or arrays deeper than MaxBSONNestingDepth.
	ErrBSONDepthExceeded = errors.New("mongodecoy: bson nesting depth exceeded")

	// ErrBSONElementLimit indicates a BSON document exceeding MaxBSONFields or MaxBSONTotalElements.
	ErrBSONElementLimit = errors.New("mongodecoy: bson element limit exceeded")

	// ErrBSONUnsupportedType indicates an unsupported BSON element type tag.
	ErrBSONUnsupportedType = errors.New("mongodecoy: unsupported bson element type")
)

// BSONElem represents a single typed field inside an ordered BSONDoc or BSON array.
type BSONElem struct {
	Key        string
	Type       byte
	Str        string
	Int32      int32
	Int64      int64
	Float64    float64
	Bool       bool
	Binary     []byte
	BinSubtype byte
	Timestamp  uint64
	Doc        BSONDoc
	Arr        []BSONElem
}

// BSONDoc is an ordered slice of BSON elements. Maintaining element order is
// essential for MongoDB Wire commands where the first element names the command.
type BSONDoc []BSONElem

// DecodeBSON decodes one BSON 1.1 document from the prefix of data and returns
// the parsed document along with the exact number of bytes consumed.
//
// All lengths, nesting depths, field counts, and total element counts are
// strictly checked BEFORE allocating memory to defend against OOM and
// recursive BSON bombs. ObjectID (0x07, 12B) and DateTime (0x09, 8B) elements
// are safely validated and skipped for compatibility with modern MongoDB drivers.
func DecodeBSON(data []byte) (BSONDoc, int, error) {
	total := 0
	return decodeBSONDoc(data, 0, &total)
}

func decodeBSONDoc(data []byte, depth int, total *int) (BSONDoc, int, error) {
	if depth > MaxBSONNestingDepth {
		return nil, 0, ErrBSONDepthExceeded
	}
	if len(data) < MinBSONDocBytes {
		return nil, 0, fmt.Errorf("%w: length %d < %d", ErrInvalidBSON, len(data), MinBSONDocBytes)
	}

	docLen := int(int32(binary.LittleEndian.Uint32(data[0:4])))
	if docLen < MinBSONDocBytes {
		return nil, 0, fmt.Errorf("%w: declared size %d < %d", ErrInvalidBSON, docLen, MinBSONDocBytes)
	}
	if docLen > MaxBSONDocBytes {
		return nil, 0, fmt.Errorf("%w: declared size %d > %d", ErrBSONTooLarge, docLen, MaxBSONDocBytes)
	}
	if docLen > len(data) {
		return nil, 0, fmt.Errorf("%w: truncated document (%d > %d)", ErrInvalidBSON, docLen, len(data))
	}
	if data[docLen-1] != 0x00 {
		return nil, 0, fmt.Errorf("%w: missing trailing NUL terminator", ErrInvalidBSON)
	}

	docBytes := data[:docLen]
	end := docLen - 1 // index of mandatory trailing NUL
	pos := 4
	doc := make(BSONDoc, 0, 8)
	fields := 0

	for pos < end {
		elemType := docBytes[pos]
		pos++
		if elemType == 0x00 {
			return nil, 0, fmt.Errorf("%w: premature NUL terminator at offset %d", ErrInvalidBSON, pos-1)
		}

		fields++
		if fields > MaxBSONFields {
			return nil, 0, fmt.Errorf("%w: document exceeds %d fields", ErrBSONElementLimit, MaxBSONFields)
		}
		*total++
		if *total > MaxBSONTotalElements {
			return nil, 0, fmt.Errorf("%w: document tree exceeds %d total elements", ErrBSONElementLimit, MaxBSONTotalElements)
		}

		// Parse NUL-terminated element key within [pos, end).
		relNul := bytes.IndexByte(docBytes[pos:end], 0x00)
		if relNul < 0 {
			return nil, 0, fmt.Errorf("%w: unterminated key cstring", ErrInvalidBSON)
		}
		if relNul > MaxBSONKeyBytes {
			return nil, 0, fmt.Errorf("%w: key length %d > %d", ErrBSONTooLarge, relNul, MaxBSONKeyBytes)
		}
		key := string(docBytes[pos : pos+relNul])
		pos += relNul + 1

		rem := end - pos
		switch elemType {
		case BSONTypeDouble:
			if rem < 8 {
				return nil, 0, fmt.Errorf("%w: truncated double", ErrInvalidBSON)
			}
			bits := binary.LittleEndian.Uint64(docBytes[pos : pos+8])
			pos += 8
			doc = append(doc, BSONElem{
				Key:     key,
				Type:    BSONTypeDouble,
				Float64: math.Float64frombits(bits),
			})

		case BSONTypeString:
			if rem < 5 {
				return nil, 0, fmt.Errorf("%w: truncated string header", ErrInvalidBSON)
			}
			sLen := int(int32(binary.LittleEndian.Uint32(docBytes[pos : pos+4])))
			pos += 4
			rem -= 4
			if sLen < 1 {
				return nil, 0, fmt.Errorf("%w: invalid string length %d", ErrInvalidBSON, sLen)
			}
			if sLen-1 > MaxBSONStringBytes {
				return nil, 0, fmt.Errorf("%w: string length %d > %d", ErrBSONTooLarge, sLen-1, MaxBSONStringBytes)
			}
			if sLen > rem {
				return nil, 0, fmt.Errorf("%w: truncated string body", ErrInvalidBSON)
			}
			if docBytes[pos+sLen-1] != 0x00 {
				return nil, 0, fmt.Errorf("%w: missing string NUL terminator", ErrInvalidBSON)
			}
			str := string(docBytes[pos : pos+sLen-1])
			pos += sLen
			doc = append(doc, BSONElem{
				Key:  key,
				Type: BSONTypeString,
				Str:  str,
			})

		case BSONTypeDocument:
			if rem < MinBSONDocBytes {
				return nil, 0, fmt.Errorf("%w: truncated embedded document", ErrInvalidBSON)
			}
			subDoc, consumed, err := decodeBSONDoc(docBytes[pos:end], depth+1, total)
			if err != nil {
				return nil, 0, err
			}
			pos += consumed
			doc = append(doc, BSONElem{
				Key:  key,
				Type: BSONTypeDocument,
				Doc:  subDoc,
			})

		case BSONTypeArray:
			if rem < MinBSONDocBytes {
				return nil, 0, fmt.Errorf("%w: truncated embedded array", ErrInvalidBSON)
			}
			subArr, consumed, err := decodeBSONDoc(docBytes[pos:end], depth+1, total)
			if err != nil {
				return nil, 0, err
			}
			pos += consumed
			doc = append(doc, BSONElem{
				Key:  key,
				Type: BSONTypeArray,
				Arr:  []BSONElem(subArr),
			})

		case BSONTypeBinary:
			if rem < 5 {
				return nil, 0, fmt.Errorf("%w: truncated binary header", ErrInvalidBSON)
			}
			bLen := int(int32(binary.LittleEndian.Uint32(docBytes[pos : pos+4])))
			subtype := docBytes[pos+4]
			pos += 5
			rem -= 5
			if bLen < 0 {
				return nil, 0, fmt.Errorf("%w: negative binary length %d", ErrInvalidBSON, bLen)
			}
			if bLen > MaxBSONBinaryBytes {
				return nil, 0, fmt.Errorf("%w: binary length %d > %d", ErrBSONTooLarge, bLen, MaxBSONBinaryBytes)
			}
			if bLen > rem {
				return nil, 0, fmt.Errorf("%w: truncated binary payload", ErrInvalidBSON)
			}
			var bin []byte
			if bLen > 0 {
				bin = make([]byte, bLen)
				copy(bin, docBytes[pos:pos+bLen])
			} else {
				bin = []byte{}
			}
			pos += bLen
			doc = append(doc, BSONElem{
				Key:        key,
				Type:       BSONTypeBinary,
				Binary:     bin,
				BinSubtype: subtype,
			})

		case BSONTypeObjectID:
			// Tolerate and skip 12-byte ObjectID for modern driver compatibility.
			if rem < 12 {
				return nil, 0, fmt.Errorf("%w: truncated objectid", ErrInvalidBSON)
			}
			pos += 12

		case BSONTypeBool:
			if rem < 1 {
				return nil, 0, fmt.Errorf("%w: truncated bool", ErrInvalidBSON)
			}
			v := docBytes[pos]
			pos++
			if v != 0x00 && v != 0x01 {
				return nil, 0, fmt.Errorf("%w: invalid bool byte 0x%02x", ErrInvalidBSON, v)
			}
			doc = append(doc, BSONElem{
				Key:  key,
				Type: BSONTypeBool,
				Bool: v == 0x01,
			})

		case BSONTypeDateTime:
			// Tolerate and skip 8-byte UTC DateTime for modern driver compatibility.
			if rem < 8 {
				return nil, 0, fmt.Errorf("%w: truncated datetime", ErrInvalidBSON)
			}
			pos += 8

		case BSONTypeNull:
			doc = append(doc, BSONElem{
				Key:  key,
				Type: BSONTypeNull,
			})

		case BSONTypeInt32:
			if rem < 4 {
				return nil, 0, fmt.Errorf("%w: truncated int32", ErrInvalidBSON)
			}
			v := int32(binary.LittleEndian.Uint32(docBytes[pos : pos+4]))
			pos += 4
			doc = append(doc, BSONElem{
				Key:   key,
				Type:  BSONTypeInt32,
				Int32: v,
			})

		case BSONTypeTimestamp:
			if rem < 8 {
				return nil, 0, fmt.Errorf("%w: truncated timestamp", ErrInvalidBSON)
			}
			v := binary.LittleEndian.Uint64(docBytes[pos : pos+8])
			pos += 8
			doc = append(doc, BSONElem{
				Key:       key,
				Type:      BSONTypeTimestamp,
				Timestamp: v,
			})

		case BSONTypeInt64:
			if rem < 8 {
				return nil, 0, fmt.Errorf("%w: truncated int64", ErrInvalidBSON)
			}
			v := int64(binary.LittleEndian.Uint64(docBytes[pos : pos+8]))
			pos += 8
			doc = append(doc, BSONElem{
				Key:   key,
				Type:  BSONTypeInt64,
				Int64: v,
			})

		default:
			return nil, 0, fmt.Errorf("%w: type 0x%02x", ErrBSONUnsupportedType, elemType)
		}
	}

	return doc, docLen, nil
}

// EncodeBSON encodes doc into a valid BSON 1.1 byte slice while enforcing all
// depth, element count, field size, and total document size bounds.
func EncodeBSON(doc BSONDoc) ([]byte, error) {
	total := 0
	buf := make([]byte, 0, 128)
	out, err := appendBSONDoc(buf, doc, 0, &total, false)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func appendBSONDoc(buf []byte, doc BSONDoc, depth int, total *int, isArray bool) ([]byte, error) {
	if depth > MaxBSONNestingDepth {
		return nil, ErrBSONDepthExceeded
	}
	if len(doc) > MaxBSONFields {
		return nil, fmt.Errorf("%w: document exceeds %d fields", ErrBSONElementLimit, MaxBSONFields)
	}

	start := len(buf)
	if start+MinBSONDocBytes > MaxBSONDocBytes {
		return nil, ErrBSONTooLarge
	}
	// Reserve 4 bytes for the int32 little-endian document length.
	buf = append(buf, 0, 0, 0, 0)

	var numBuf [8]byte
	for i, elem := range doc {
		*total++
		if *total > MaxBSONTotalElements {
			return nil, fmt.Errorf("%w: document tree exceeds %d total elements", ErrBSONElementLimit, MaxBSONTotalElements)
		}

		key := elem.Key
		if isArray {
			key = strconv.Itoa(i)
		}
		if len(key) > MaxBSONKeyBytes {
			return nil, fmt.Errorf("%w: key length %d > %d", ErrBSONTooLarge, len(key), MaxBSONKeyBytes)
		}
		if strings.IndexByte(key, 0x00) >= 0 {
			return nil, fmt.Errorf("%w: key contains NUL byte", ErrInvalidBSON)
		}

		// Estimate fixed overhead: 1B type + len(key) + 1B NUL + 1B doc terminator.
		if len(buf)+1+len(key)+1+1 > MaxBSONDocBytes {
			return nil, ErrBSONTooLarge
		}

		switch elem.Type {
		case BSONTypeDouble:
			if len(buf)+1+len(key)+1+8+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeDouble)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			binary.LittleEndian.PutUint64(numBuf[:8], math.Float64bits(elem.Float64))
			buf = append(buf, numBuf[:8]...)

		case BSONTypeString:
			if len(elem.Str) > MaxBSONStringBytes {
				return nil, fmt.Errorf("%w: string length %d > %d", ErrBSONTooLarge, len(elem.Str), MaxBSONStringBytes)
			}
			if len(buf)+1+len(key)+1+4+len(elem.Str)+1+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeString)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			binary.LittleEndian.PutUint32(numBuf[:4], uint32(len(elem.Str)+1))
			buf = append(buf, numBuf[:4]...)
			buf = append(buf, elem.Str...)
			buf = append(buf, 0x00)

		case BSONTypeDocument:
			buf = append(buf, BSONTypeDocument)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			var err error
			buf, err = appendBSONDoc(buf, elem.Doc, depth+1, total, false)
			if err != nil {
				return nil, err
			}

		case BSONTypeArray:
			buf = append(buf, BSONTypeArray)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			var err error
			buf, err = appendBSONDoc(buf, BSONDoc(elem.Arr), depth+1, total, true)
			if err != nil {
				return nil, err
			}

		case BSONTypeBinary:
			if len(elem.Binary) > MaxBSONBinaryBytes {
				return nil, fmt.Errorf("%w: binary length %d > %d", ErrBSONTooLarge, len(elem.Binary), MaxBSONBinaryBytes)
			}
			if len(buf)+1+len(key)+1+5+len(elem.Binary)+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeBinary)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			binary.LittleEndian.PutUint32(numBuf[:4], uint32(len(elem.Binary)))
			buf = append(buf, numBuf[:4]...)
			buf = append(buf, elem.BinSubtype)
			buf = append(buf, elem.Binary...)

		case BSONTypeBool:
			if len(buf)+1+len(key)+1+1+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeBool)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			if elem.Bool {
				buf = append(buf, 0x01)
			} else {
				buf = append(buf, 0x00)
			}

		case BSONTypeNull:
			buf = append(buf, BSONTypeNull)
			buf = append(buf, key...)
			buf = append(buf, 0x00)

		case BSONTypeInt32:
			if len(buf)+1+len(key)+1+4+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeInt32)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			binary.LittleEndian.PutUint32(numBuf[:4], uint32(elem.Int32))
			buf = append(buf, numBuf[:4]...)

		case BSONTypeTimestamp:
			if len(buf)+1+len(key)+1+8+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeTimestamp)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			binary.LittleEndian.PutUint64(numBuf[:8], elem.Timestamp)
			buf = append(buf, numBuf[:8]...)

		case BSONTypeInt64:
			if len(buf)+1+len(key)+1+8+1 > MaxBSONDocBytes {
				return nil, ErrBSONTooLarge
			}
			buf = append(buf, BSONTypeInt64)
			buf = append(buf, key...)
			buf = append(buf, 0x00)
			binary.LittleEndian.PutUint64(numBuf[:8], uint64(elem.Int64))
			buf = append(buf, numBuf[:8]...)

		default:
			return nil, fmt.Errorf("%w: type 0x%02x", ErrBSONUnsupportedType, elem.Type)
		}
	}

	if len(buf)+1 > MaxBSONDocBytes {
		return nil, ErrBSONTooLarge
	}
	buf = append(buf, 0x00)

	docLen := len(buf) - start
	if docLen < MinBSONDocBytes || docLen > MaxBSONDocBytes {
		return nil, ErrBSONTooLarge
	}
	binary.LittleEndian.PutUint32(buf[start:start+4], uint32(docLen))
	return buf, nil
}

// clearBSONDocBinary zeroes all BSONTypeBinary byte slices recursively inside doc.
func clearBSONDocBinary(doc BSONDoc) {
	for i := range doc {
		if len(doc[i].Binary) > 0 {
			clear(doc[i].Binary)
			doc[i].Binary = nil
		}
		if len(doc[i].Doc) > 0 {
			clearBSONDocBinary(doc[i].Doc)
		}
		if len(doc[i].Arr) > 0 {
			clearBSONDocBinary(BSONDoc(doc[i].Arr))
		}
	}
}

func (d BSONDoc) find(key string) (BSONElem, bool) {
	for _, e := range d {
		if e.Key == key {
			return e, true
		}
	}
	return BSONElem{}, false
}

func (d BSONDoc) findFold(key string) (BSONElem, bool) {
	for _, e := range d {
		if strings.EqualFold(e.Key, key) {
			return e, true
		}
	}
	return BSONElem{}, false
}

func (d BSONDoc) getString(key string) string {
	if e, ok := d.find(key); ok && e.Type == BSONTypeString {
		return e.Str
	}
	return ""
}

func (d BSONDoc) getStringFold(key string) string {
	if e, ok := d.findFold(key); ok && e.Type == BSONTypeString {
		return e.Str
	}
	return ""
}

func (d BSONDoc) getDoc(key string) (BSONDoc, bool) {
	if e, ok := d.find(key); ok && e.Type == BSONTypeDocument {
		return e.Doc, true
	}
	return nil, false
}

func (d BSONDoc) getDocFold(key string) (BSONDoc, bool) {
	if e, ok := d.findFold(key); ok && e.Type == BSONTypeDocument {
		return e.Doc, true
	}
	return nil, false
}

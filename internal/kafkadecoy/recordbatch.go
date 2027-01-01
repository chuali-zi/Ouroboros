package kafkadecoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math"
)

const (
	recordBatchHeaderLen  = 61
	recordBatchMagicV2    = int8(2)
	maxRecordBatchRecords = 64
	maxRecordHeaders      = 32
)

var (
	// ErrInvalidRecordBatch indicates a malformed Kafka RecordBatch v2 payload.
	ErrInvalidRecordBatch = errors.New("kafkadecoy: invalid kafka record batch v2")

	// ErrInvalidRecordBatchCRC indicates a CRC32-C (Castagnoli) mismatch on RecordBatch v2.
	ErrInvalidRecordBatchCRC = errors.New("kafkadecoy: kafka record batch v2 crc32-c mismatch")

	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)
)

// RecordHeader represents a single Kafka v2 record header key/value pair.
type RecordHeader struct {
	Key   string
	Value []byte
}

// Record represents a single Kafka RecordBatch v2 record entry.
type Record struct {
	TimestampDelta int64
	OffsetDelta    int32
	Key            []byte
	Value          []byte
	Headers        []RecordHeader
}

// RecordBatchV2 represents a decoded Apache Kafka Message Format v2 (KIP-98)
// record batch with 61-byte fixed header and Castagnoli CRC32-C checksum.
type RecordBatchV2 struct {
	BaseOffset           int64
	PartitionLeaderEpoch int32
	Magic                int8
	CRC                  uint32
	Attributes           int16
	LastOffsetDelta      int32
	BaseTimestamp        int64
	MaxTimestamp         int64
	ProducerID           int64
	ProducerEpoch        int16
	BaseSequence         int32
	Records              []Record
}

// EncodeRecordBatchV2 serializes records into an uncompressed Apache Kafka
// RecordBatch v2 binary payload (exact 61-byte fixed header + ZigZag varint
// records) and computes the BigEndian CRC32-C (Castagnoli) checksum over
// batch[21:] written into batch[17:21].
func EncodeRecordBatchV2(baseOffset, baseTimestampMS int64, records []Record) ([]byte, error) {
	if len(records) > maxRecordBatchRecords {
		return nil, fmt.Errorf("%w: record count %d exceeds %d", ErrInvalidRecordBatch, len(records), maxRecordBatchRecords)
	}

	var recordsBytes []byte
	var recBody []byte
	var lastOffsetDelta int32
	maxTimestamp := baseTimestampMS

	for i, rec := range records {
		if len(rec.Headers) > maxRecordHeaders {
			return nil, fmt.Errorf("%w: record %d header count %d exceeds %d", ErrInvalidRecordBatch, i, len(rec.Headers), maxRecordHeaders)
		}
		if i == len(records)-1 {
			lastOffsetDelta = rec.OffsetDelta
		}
		if rec.TimestampDelta > 0 && baseTimestampMS <= math.MaxInt64-rec.TimestampDelta {
			if ts := baseTimestampMS + rec.TimestampDelta; ts > maxTimestamp {
				maxTimestamp = ts
			}
		}

		recBody = recBody[:0]
		recBody = append(recBody, 0x00) // record attributes (unused = 0)
		recBody = binary.AppendVarint(recBody, rec.TimestampDelta)
		recBody = binary.AppendVarint(recBody, int64(rec.OffsetDelta))

		if rec.Key == nil {
			recBody = binary.AppendVarint(recBody, -1)
		} else {
			recBody = binary.AppendVarint(recBody, int64(len(rec.Key)))
			recBody = append(recBody, rec.Key...)
		}

		if rec.Value == nil {
			recBody = binary.AppendVarint(recBody, -1)
		} else {
			recBody = binary.AppendVarint(recBody, int64(len(rec.Value)))
			recBody = append(recBody, rec.Value...)
		}

		recBody = binary.AppendVarint(recBody, int64(len(rec.Headers)))
		for _, hdr := range rec.Headers {
			recBody = binary.AppendVarint(recBody, int64(len(hdr.Key)))
			recBody = append(recBody, hdr.Key...)
			if hdr.Value == nil {
				recBody = binary.AppendVarint(recBody, -1)
			} else {
				recBody = binary.AppendVarint(recBody, int64(len(hdr.Value)))
				recBody = append(recBody, hdr.Value...)
			}
		}

		recordsBytes = binary.AppendVarint(recordsBytes, int64(len(recBody)))
		recordsBytes = append(recordsBytes, recBody...)
		if recordBatchHeaderLen+len(recordsBytes) > MaxFrameLen {
			return nil, fmt.Errorf("%w: encoded batch exceeds %d bytes", ErrInvalidRecordBatch, MaxFrameLen)
		}
	}

	totalLen := recordBatchHeaderLen + len(recordsBytes)
	batch := make([]byte, totalLen)

	// Exact 61-byte RecordBatch v2 header layout:
	// [0:8]   baseOffset (int64)
	// [8:12]  batchLength (int32 = 49 + len(recordsBytes) = len(batch) - 12)
	// [12:16] partitionLeaderEpoch (int32 = 0)
	// [16]    magic (int8 = 2)
	// [17:21] crc (uint32 Castagnoli over batch[21:])
	// [21:23] attributes (int16 = 0)
	// [23:27] lastOffsetDelta (int32)
	// [27:35] baseTimestamp (int64)
	// [35:43] maxTimestamp (int64)
	// [43:51] producerId (int64 = -1)
	// [51:53] producerEpoch (int16 = -1)
	// [53:57] baseSequence (int32 = -1)
	// [57:61] recordsCount (int32)
	binary.BigEndian.PutUint64(batch[0:8], uint64(baseOffset))
	binary.BigEndian.PutUint32(batch[8:12], uint32(int32(49+len(recordsBytes))))
	binary.BigEndian.PutUint32(batch[12:16], 0)
	batch[16] = byte(recordBatchMagicV2)
	binary.BigEndian.PutUint16(batch[21:23], 0)
	binary.BigEndian.PutUint32(batch[23:27], uint32(lastOffsetDelta))
	binary.BigEndian.PutUint64(batch[27:35], uint64(baseTimestampMS))
	binary.BigEndian.PutUint64(batch[35:43], uint64(maxTimestamp))
	binary.BigEndian.PutUint64(batch[43:51], ^uint64(0)) // producerId = -1
	binary.BigEndian.PutUint16(batch[51:53], ^uint16(0)) // producerEpoch = -1
	binary.BigEndian.PutUint32(batch[53:57], ^uint32(0)) // baseSequence = -1
	binary.BigEndian.PutUint32(batch[57:61], uint32(int32(len(records))))
	copy(batch[61:], recordsBytes)

	crc := crc32.Checksum(batch[21:], castagnoliTable)
	binary.BigEndian.PutUint32(batch[17:21], crc)
	return batch, nil
}

// DecodeRecordBatchV2 parses and strictly validates a Kafka RecordBatch v2
// payload: len(raw)>=61, len(raw)<=MaxFrameLen, magic==2,
// batchLength==len(raw)-12, CRC32-C (Castagnoli) over raw[21:],
// 0<=recordsCount<=64, and bounded ZigZag varint decoding for every record.
func DecodeRecordBatchV2(raw []byte) (RecordBatchV2, error) {
	if len(raw) < recordBatchHeaderLen {
		return RecordBatchV2{}, fmt.Errorf("%w: length %d < %d", ErrInvalidRecordBatch, len(raw), recordBatchHeaderLen)
	}
	if len(raw) > MaxFrameLen {
		return RecordBatchV2{}, fmt.Errorf("%w: length %d > %d", ErrInvalidRecordBatch, len(raw), MaxFrameLen)
	}

	magic := int8(raw[16])
	if magic != recordBatchMagicV2 {
		return RecordBatchV2{}, fmt.Errorf("%w: magic %d != 2", ErrInvalidRecordBatch, magic)
	}

	batchLength := int32(binary.BigEndian.Uint32(raw[8:12]))
	if batchLength < 49 || int(batchLength) != len(raw)-12 {
		return RecordBatchV2{}, fmt.Errorf("%w: batchLength %d != %d", ErrInvalidRecordBatch, batchLength, len(raw)-12)
	}

	wantCRC := binary.BigEndian.Uint32(raw[17:21])
	gotCRC := crc32.Checksum(raw[21:], castagnoliTable)
	if gotCRC != wantCRC {
		return RecordBatchV2{}, fmt.Errorf("%w: got 0x%08x want 0x%08x", ErrInvalidRecordBatchCRC, gotCRC, wantCRC)
	}

	attributes := int16(binary.BigEndian.Uint16(raw[21:23]))
	recordsCount := int32(binary.BigEndian.Uint32(raw[57:61]))
	if recordsCount < 0 || recordsCount > maxRecordBatchRecords {
		return RecordBatchV2{}, fmt.Errorf("%w: recordsCount %d out of [0, %d]", ErrInvalidRecordBatch, recordsCount, maxRecordBatchRecords)
	}
	if recordsCount > 0 && attributes&0x07 != 0 {
		return RecordBatchV2{}, fmt.Errorf("%w: compressed record batches not supported (codec=%d)", ErrInvalidRecordBatch, attributes&0x07)
	}

	batch := RecordBatchV2{
		BaseOffset:           int64(binary.BigEndian.Uint64(raw[0:8])),
		PartitionLeaderEpoch: int32(binary.BigEndian.Uint32(raw[12:16])),
		Magic:                magic,
		CRC:                  wantCRC,
		Attributes:           attributes,
		LastOffsetDelta:      int32(binary.BigEndian.Uint32(raw[23:27])),
		BaseTimestamp:        int64(binary.BigEndian.Uint64(raw[27:35])),
		MaxTimestamp:         int64(binary.BigEndian.Uint64(raw[35:43])),
		ProducerID:           int64(binary.BigEndian.Uint64(raw[43:51])),
		ProducerEpoch:        int16(binary.BigEndian.Uint16(raw[51:53])),
		BaseSequence:         int32(binary.BigEndian.Uint32(raw[53:57])),
		Records:              make([]Record, 0, recordsCount),
	}

	pos := recordBatchHeaderLen
	for i := int32(0); i < recordsCount; i++ {
		if pos >= len(raw) {
			clearRecords(batch.Records)
			return RecordBatchV2{}, fmt.Errorf("%w: truncated before record %d", ErrInvalidRecordBatch, i)
		}
		recLen, n := binary.Varint(raw[pos:])
		if n <= 0 || recLen < 1 || recLen > int64(len(raw)-pos-n) {
			clearRecords(batch.Records)
			return RecordBatchV2{}, fmt.Errorf("%w: invalid record %d length", ErrInvalidRecordBatch, i)
		}
		pos += n
		recBuf := raw[pos : pos+int(recLen)]
		pos += int(recLen)

		rec, err := decodeRecordV2(recBuf)
		if err != nil {
			clearRecords(batch.Records)
			return RecordBatchV2{}, err
		}
		batch.Records = append(batch.Records, rec)
	}

	if pos != len(raw) {
		clearRecords(batch.Records)
		return RecordBatchV2{}, fmt.Errorf("%w: trailing %d bytes after records", ErrInvalidRecordBatch, len(raw)-pos)
	}

	return batch, nil
}

func decodeRecordV2(buf []byte) (Record, error) {
	if len(buf) < 1 {
		return Record{}, fmt.Errorf("%w: empty record body", ErrInvalidRecordBatch)
	}
	pos := 1 // skip attributes int8

	tsDelta, n := binary.Varint(buf[pos:])
	if n <= 0 {
		return Record{}, fmt.Errorf("%w: invalid timestampDelta varint", ErrInvalidRecordBatch)
	}
	pos += n

	offDelta, n := binary.Varint(buf[pos:])
	if n <= 0 || offDelta < math.MinInt32 || offDelta > math.MaxInt32 {
		return Record{}, fmt.Errorf("%w: invalid offsetDelta varint", ErrInvalidRecordBatch)
	}
	pos += n

	keyLen, n := binary.Varint(buf[pos:])
	if n <= 0 || keyLen < -1 || keyLen > int64(len(buf)-pos-n) {
		return Record{}, fmt.Errorf("%w: invalid keyLength varint", ErrInvalidRecordBatch)
	}
	pos += n
	var key []byte
	if keyLen >= 0 {
		key = make([]byte, int(keyLen))
		copy(key, buf[pos:pos+int(keyLen)])
		pos += int(keyLen)
	}

	valLen, n := binary.Varint(buf[pos:])
	if n <= 0 || valLen < -1 || valLen > int64(len(buf)-pos-n) {
		clear(key)
		return Record{}, fmt.Errorf("%w: invalid valueLength varint", ErrInvalidRecordBatch)
	}
	pos += n
	var val []byte
	if valLen >= 0 {
		val = make([]byte, int(valLen))
		copy(val, buf[pos:pos+int(valLen)])
		pos += int(valLen)
	}

	hdrCount, n := binary.Varint(buf[pos:])
	if n <= 0 || hdrCount < 0 || hdrCount > maxRecordHeaders {
		clear(key)
		clear(val)
		return Record{}, fmt.Errorf("%w: invalid headersCount %d", ErrInvalidRecordBatch, hdrCount)
	}
	pos += n

	var headers []RecordHeader
	if hdrCount > 0 {
		headers = make([]RecordHeader, 0, int(hdrCount))
	}
	for h := int64(0); h < hdrCount; h++ {
		hkLen, hn := binary.Varint(buf[pos:])
		if hn <= 0 || hkLen < 0 || hkLen > int64(len(buf)-pos-hn) {
			clear(key)
			clear(val)
			clearRecordHeaders(headers)
			return Record{}, fmt.Errorf("%w: invalid header key length", ErrInvalidRecordBatch)
		}
		pos += hn
		hk := string(buf[pos : pos+int(hkLen)])
		pos += int(hkLen)

		hvLen, vn := binary.Varint(buf[pos:])
		if vn <= 0 || hvLen < -1 || hvLen > int64(len(buf)-pos-vn) {
			clear(key)
			clear(val)
			clearRecordHeaders(headers)
			return Record{}, fmt.Errorf("%w: invalid header value length", ErrInvalidRecordBatch)
		}
		pos += vn
		var hv []byte
		if hvLen >= 0 {
			hv = make([]byte, int(hvLen))
			copy(hv, buf[pos:pos+int(hvLen)])
			pos += int(hvLen)
		}
		headers = append(headers, RecordHeader{Key: hk, Value: hv})
	}

	if pos != len(buf) {
		clear(key)
		clear(val)
		clearRecordHeaders(headers)
		return Record{}, fmt.Errorf("%w: trailing %d bytes in record", ErrInvalidRecordBatch, len(buf)-pos)
	}

	return Record{
		TimestampDelta: tsDelta,
		OffsetDelta:    int32(offDelta),
		Key:            key,
		Value:          val,
		Headers:        headers,
	}, nil
}

func clearRecordHeaders(headers []RecordHeader) {
	for i := range headers {
		clear(headers[i].Value)
		headers[i].Value = nil
	}
}

func clearRecords(recs []Record) {
	for i := range recs {
		clear(recs[i].Key)
		clear(recs[i].Value)
		clearRecordHeaders(recs[i].Headers)
		recs[i].Key = nil
		recs[i].Value = nil
	}
}

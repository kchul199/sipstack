// Package pb is the protobuf wire format, only as much as vbg/vbgw.proto
// needs (VBG-024): varint, 64-bit, length-delimited and 32-bit fields.
// Messages are written in field number order; unknown fields are skipped.
package pb

import (
	"errors"
	"math"
)

// Wire types.
const (
	Varint = 0
	I64    = 1
	Bytes  = 2
	I32    = 5
)

// Errors of the decoder.
var (
	ErrTruncated = errors.New("pb: truncated")
	ErrOverflow  = errors.New("pb: varint overflow")
	ErrWireType  = errors.New("pb: bad wire type")
	ErrField     = errors.New("pb: bad field number")
)

// AppendVarint appends v as a base-128 varint.
func AppendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

// AppendTag appends the key of field num with wire type wt.
func AppendTag(b []byte, num int, wt int) []byte {
	return AppendVarint(b, uint64(num)<<3|uint64(wt))
}

// AppendBytes appends a length-delimited field.
func AppendBytes(b []byte, num int, v []byte) []byte {
	b = AppendTag(b, num, Bytes)
	b = AppendVarint(b, uint64(len(v)))
	return append(b, v...)
}

// AppendString appends a string field; proto3 leaves out empty values.
func AppendString(b []byte, num int, s string) []byte {
	if s == "" {
		return b
	}
	b = AppendTag(b, num, Bytes)
	b = AppendVarint(b, uint64(len(s)))
	return append(b, s...)
}

// AppendUint appends a varint field, left out when zero.
func AppendUint(b []byte, num int, v uint64) []byte {
	if v == 0 {
		return b
	}
	return AppendVarint(AppendTag(b, num, Varint), v)
}

// AppendBool appends a bool field, left out when false.
func AppendBool(b []byte, num int, v bool) []byte {
	if !v {
		return b
	}
	return AppendVarint(AppendTag(b, num, Varint), 1)
}

// AppendMessage appends a sub-message field even when empty: an empty
// message still says which oneof member is set.
func AppendMessage(b []byte, num int, sub []byte) []byte { return AppendBytes(b, num, sub) }

// Field is one decoded field. For Bytes, Data aliases the input.
type Field struct {
	Num  int
	Type int
	U    uint64 // Varint, I64, I32
	Data []byte // Bytes
}

// Reader walks the fields of one message.
type Reader struct {
	b   []byte
	err error
}

// NewReader reads the message in b.
func NewReader(b []byte) *Reader { return &Reader{b: b} }

// Err is the first decode error, if any.
func (r *Reader) Err() error { return r.err }

func readVarint(b []byte) (uint64, int, error) {
	var v uint64
	for i := 0; i < len(b); i++ {
		if i == 10 {
			return 0, 0, ErrOverflow
		}
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0, ErrOverflow
		}
		v |= uint64(c&0x7f) << (7 * uint(i))
		if c < 0x80 {
			return v, i + 1, nil
		}
	}
	return 0, 0, ErrTruncated
}

// Next returns the next field; false at the end or on an error (see Err).
func (r *Reader) Next() (Field, bool) {
	var f Field
	if r.err != nil || len(r.b) == 0 {
		return f, false
	}
	key, n, err := readVarint(r.b)
	if err != nil {
		r.err = err
		return f, false
	}
	r.b = r.b[n:]
	if key>>3 == 0 || key>>3 > math.MaxInt32 {
		r.err = ErrField
		return f, false
	}
	f.Num, f.Type = int(key>>3), int(key&7)
	switch f.Type {
	case Varint:
		f.U, n, err = readVarint(r.b)
	case I64:
		if len(r.b) < 8 {
			err = ErrTruncated
		} else {
			for i := 0; i < 8; i++ {
				f.U |= uint64(r.b[i]) << (8 * uint(i))
			}
			n = 8
		}
	case I32:
		if len(r.b) < 4 {
			err = ErrTruncated
		} else {
			for i := 0; i < 4; i++ {
				f.U |= uint64(r.b[i]) << (8 * uint(i))
			}
			n = 4
		}
	case Bytes:
		var l uint64
		l, n, err = readVarint(r.b)
		if err == nil && l > uint64(len(r.b)-n) {
			err = ErrTruncated
		}
		if err == nil {
			f.Data = r.b[n : n+int(l)]
			n += int(l)
		}
	default:
		err = ErrWireType // groups (3, 4) are not used by proto3
	}
	if err != nil {
		r.err = err
		return f, false
	}
	r.b = r.b[n:]
	return f, true
}

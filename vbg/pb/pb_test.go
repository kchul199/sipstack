package pb

import (
	"bytes"
	"testing"
)

// req: VBG-024
func TestWireTypes(t *testing.T) {
	var b []byte
	b = AppendUint(b, 1, 300)
	b = AppendTag(b, 2, I64)
	b = append(b, 1, 0, 0, 0, 0, 0, 0, 0x80)
	b = AppendString(b, 3, "hi")
	b = AppendTag(b, 4, I32)
	b = append(b, 7, 0, 0, 0)
	b = AppendBool(b, 5, true)
	b = AppendString(b, 6, "") // left out
	b = AppendUint(b, 7, 0)    // left out
	want := []Field{{Num: 1, Type: Varint, U: 300}, {Num: 2, Type: I64, U: 1 | 0x80<<56}, {Num: 3, Type: Bytes, Data: []byte("hi")},
		{Num: 4, Type: I32, U: 7}, {Num: 5, Type: Varint, U: 1}}
	r := NewReader(b)
	for i := 0; ; i++ {
		f, ok := r.Next()
		if !ok {
			if i != len(want) || r.Err() != nil {
				t.Fatalf("fields %d err %v", i, r.Err())
			}
			break
		}
		w := want[i]
		if f.Num != w.Num || f.Type != w.Type || f.U != w.U || !bytes.Equal(f.Data, w.Data) {
			t.Fatalf("field %d: %+v want %+v", i, f, w)
		}
	}
	if got := AppendVarint(nil, 1<<63); len(got) != 10 || got[9] != 1 {
		t.Fatalf("max varint %x", got)
	}
}

// req: VBG-024
func TestBadInput(t *testing.T) {
	for name, in := range map[string][]byte{
		"truncated varint": {0x08, 0x80},
		"truncated bytes":  {0x0a, 0x05, 'a'},
		"truncated i64":    {0x09, 1, 2},
		"truncated i32":    {0x0d, 1},
		"group":            {0x0b},
		"field zero":       {0x00, 0x01},
		"overflow":         {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02},
		"huge length":      {0x0a, 0xff, 0xff, 0xff, 0xff, 0x0f},
	} {
		r := NewReader(in)
		for _, ok := r.Next(); ok; _, ok = r.Next() {
		}
		if r.Err() == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

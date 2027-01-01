package sfo_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/bodgit/vitapkg/internal/sfo"
)

type testEntry struct {
	key        string
	typ        byte
	value      []byte
	paddedSize uint32
}

// build returns a param.sfo image. headerCount, if non-zero, overrides the
// entry count in the header, and valueOffsetAdj is added to the value offset.
//
//nolint:funlen
func build(t *testing.T, entries []testEntry, headerCount uint32, valueOffsetAdj int) []byte {
	t.Helper()

	const (
		headerSize = 20
		entrySize  = 16
	)

	keys := new(bytes.Buffer)
	values := new(bytes.Buffer)
	table := new(bytes.Buffer)

	for _, e := range entries {
		ent := struct {
			KeyOffset   uint16
			_           byte
			Type        byte
			Size        uint32
			PaddedSize  uint32
			ValueOffset uint32
		}{
			KeyOffset:   uint16(keys.Len()), //nolint:gosec
			Type:        e.typ,
			Size:        uint32(len(e.value)), //nolint:gosec
			PaddedSize:  e.paddedSize,
			ValueOffset: uint32(values.Len()), //nolint:gosec
		}

		if err := binary.Write(table, binary.LittleEndian, ent); err != nil {
			t.Fatal(err)
		}

		keys.WriteString(e.key + "\x00")
		values.Write(e.value)

		if pad := int(e.paddedSize) - len(e.value); pad > 0 {
			values.Write(make([]byte, pad))
		}
	}

	count := uint32(len(entries)) //nolint:gosec
	if headerCount != 0 {
		count = headerCount
	}

	keyOffset := headerSize + entrySize*len(entries)

	h := struct {
		Magic       uint32
		Version     uint32
		KeyOffset   uint32
		ValueOffset uint32
		Count       uint32
	}{
		Magic:       0x46535000,
		Version:     0x0101,
		KeyOffset:   uint32(keyOffset),                               //nolint:gosec
		ValueOffset: uint32(keyOffset + keys.Len() + valueOffsetAdj), //nolint:gosec
		Count:       count,
	}

	out := new(bytes.Buffer)
	if err := binary.Write(out, binary.LittleEndian, h); err != nil {
		t.Fatal(err)
	}

	out.Write(table.Bytes())
	out.Write(keys.Bytes())
	out.Write(values.Bytes())

	return out.Bytes()
}

func TestUnmarshalBinary(t *testing.T) {
	t.Parallel()

	data := build(t, []testEntry{
		{key: "TITLE_ID", typ: 2, value: []byte("PCSF00001\x00"), paddedSize: 12},
		{key: "ATTRIBUTE", typ: 4, value: []byte{1, 0, 0, 0}, paddedSize: 4},
	}, 0, 0)

	s := sfo.SFO{}
	if err := s.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}

	if v, ok := sfo.Get[string](s, "TITLE_ID"); !ok || v != "PCSF00001" {
		t.Errorf("TITLE_ID: got %q, %v", v, ok)
	}

	if v, ok := sfo.Get[uint32](s, "ATTRIBUTE"); !ok || v != 1 {
		t.Errorf("ATTRIBUTE: got %d, %v", v, ok)
	}
}

func TestUnmarshalBinaryBounds(t *testing.T) {
	t.Parallel()

	title := testEntry{key: "TITLE_ID", typ: 2, value: []byte("PCSF00001\x00"), paddedSize: 12}

	// A 4-byte value with 2 bytes cut off the end of the image
	truncated := build(t, []testEntry{{key: "A", typ: 0, value: []byte("abcd"), paddedSize: 4}}, 0, 0)
	truncated = truncated[:len(truncated)-2]

	tests := map[string][]byte{
		"huge entry count":      build(t, []testEntry{title}, 0xffffffff, 0),
		"value before key":      build(t, []testEntry{title}, 0, -100),
		"value past end":        build(t, []testEntry{title}, 0, 1<<20),
		"padded below size":     build(t, []testEntry{{key: "A", typ: 2, value: []byte("abcd\x00"), paddedSize: 2}}, 0, 0),
		"empty string":          build(t, []testEntry{{key: "A", typ: 2, value: nil, paddedSize: 0}}, 0, 0),
		"size larger than data": truncated,
	}

	for name, data := range tests {
		s := sfo.SFO{}
		if err := s.UnmarshalBinary(data); !errors.Is(err, sfo.ErrOutOfBounds) {
			t.Errorf("%s: got %v, want ErrOutOfBounds", name, err)
		}
	}
}

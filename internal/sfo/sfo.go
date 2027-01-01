// Package sfo reads PARAM.SFO files, which hold the parameters of a title.
package sfo

import (
	"bufio"
	"bytes"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/bodgit/vitapkg/internal/util"
)

type header struct {
	Magic       uint32
	Version     uint32
	KeyOffset   uint32
	ValueOffset uint32
	Count       uint32
}

type entry struct {
	KeyOffset   uint16
	_           byte
	Type        byte
	Size        uint32
	PaddedSize  uint32
	ValueOffset uint32
}

// Value is the types a parameter can have.
type Value interface {
	string | uint32 | []byte
}

const magic = 0x46535000

const (
	typeBinary = 0
	typeString = 2
	typeUint32 = 4
)

var (
	// ErrOutOfBounds is returned when a size or offset in the SFO data is
	// invalid.
	ErrOutOfBounds = errors.New("SFO value out of bounds")

	// ErrFormat is returned when the data isn't an SFO, or has a type of value
	// that isn't supported.
	ErrFormat = errors.New("bad SFO format")
)

// SFO is the parameters in a PARAM.SFO file, by key. Each is a Value.
type SFO map[string]any

// readError adds what was being read to err. The data ending early is always
// io.ErrUnexpectedEOF.
func readError(what string, err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}

	return fmt.Errorf("reading SFO %s: %w", what, err)
}

// UnmarshalBinary adds the parameters in data, the contents of a PARAM.SFO
// file, to s.
func (s SFO) UnmarshalBinary(data []byte) error {
	r := bytes.NewReader(data)

	h := new(header)
	if err := binary.Read(r, binary.LittleEndian, h); err != nil {
		return readError("header", err)
	}

	if h.Magic != magic {
		return fmt.Errorf("%w: magic %#08x", ErrFormat, h.Magic)
	}

	count, err := h.entryCount(r.Len())
	if err != nil {
		return err
	}

	if h.KeyOffset > h.ValueOffset || uint64(h.ValueOffset) > uint64(len(data)) {
		return fmt.Errorf("%w: key offset %d, value offset %d", ErrOutOfBounds, h.KeyOffset, h.ValueOffset)
	}

	entries := make([]entry, count)
	if err := binary.Read(r, binary.LittleEndian, &entries); err != nil {
		return readError("entries", err)
	}

	keys, err := readKeys(io.LimitReader(r, int64(h.ValueOffset-h.KeyOffset)), count)
	if err != nil {
		return err
	}

	for i := range entries {
		if err := s.readValue(r, keys[i], &entries[i]); err != nil {
			return err
		}
	}

	return nil
}

// entryCount returns the number of entries. They must fit in the size bytes
// after the header, which also bounds the memory used for them.
func (h *header) entryCount(size int) (int, error) {
	count, ok := util.SafeCast[uint32, int](h.Count)
	if !ok || int64(h.Count)*int64(binary.Size(entry{})) > int64(size) {
		return 0, fmt.Errorf("%w: entry count %d", ErrOutOfBounds, h.Count)
	}

	return count, nil
}

// readKeys reads the key table, which is all of r.
func readKeys(r io.Reader, count int) ([]string, error) {
	br := bufio.NewReader(r)
	keys := make([]string, 0, count)

	for range count {
		s, err := br.ReadString(0)
		if err != nil {
			return nil, readError("keys", err)
		}

		keys = append(keys, s[:len(s)-1]) // Strip trailing null byte
	}

	if _, err := io.Copy(io.Discard, br); err != nil {
		return nil, readError("keys", err)
	}

	return keys, nil
}

// readValue reads the value of key, and any padding after it, from r.
//
//nolint:cyclop
func (s SFO) readValue(r *bytes.Reader, key string, e *entry) error {
	if e.Size > e.PaddedSize || int64(e.PaddedSize) > int64(r.Len()) {
		return fmt.Errorf("%w: %s size %d, padded size %d", ErrOutOfBounds, key, e.Size, e.PaddedSize)
	}

	b := make([]byte, e.PaddedSize)
	if _, err := io.ReadFull(r, b); err != nil {
		return readError(key, err)
	}

	b = b[:e.Size:e.Size]

	switch e.Type {
	case typeBinary:
		Set(s, key, b)
	case typeString:
		if len(b) == 0 {
			return fmt.Errorf("%w: %s string has no null terminator", ErrOutOfBounds, key)
		}

		Set(s, key, string(b[:len(b)-1])) // Strip trailing null byte
	case typeUint32:
		if len(b) != 4 || e.PaddedSize != 4 {
			return fmt.Errorf("%w: %s integer of %d bytes", ErrFormat, key, e.Size)
		}

		Set(s, key, binary.LittleEndian.Uint32(b))
	default:
		return fmt.Errorf("%w: %s has unknown type %d", ErrFormat, key, e.Type)
	}

	return nil
}

var _ encoding.BinaryUnmarshaler = SFO{}

// Get returns the parameter key, and whether it is present with the type V.
func Get[V Value](s SFO, key string) (V, bool) {
	if cast, ok := s[key].(V); ok {
		return cast, true
	}

	var zero V

	return zero, false
}

// Set sets the parameter key.
func Set[V Value](s SFO, key string, value V) {
	s[key] = value
}

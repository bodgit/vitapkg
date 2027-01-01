// Package zrif decodes and encodes zRIF strings, the compact licence format
// used by NoPayStation and pkg2zip. A zRIF is a RIF (the licence file a Vita
// stores as work.bin) compressed with zlib using a preset dictionary and then
// base64 encoded.
package zrif

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	dictSize = 1024

	// MaxSize is the largest RIF a zRIF can hold (PSM licences); Vita app
	// and DLC licences are 512 bytes.
	MaxSize = 1024
)

// dictTail is the non-zero end of the zRIF dictionary from pkg2zip
// (https://github.com/mmozeiko/pkg2zip, pkg2zip_zrif.c); the rest is zeros.
// Its Adler-32, 0x627d1d5d, is the dictionary ID in every zRIF.
const dictTail = "" +
	"\x30\x30\x30\x30\x39\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" +
	"\x30\x30\x30\x30\x36\x30\x30\x30\x30\x37\x30\x30\x30\x30\x38\x00" +
	"\x30\x30\x30\x30\x33\x30\x30\x30\x30\x34\x30\x30\x30\x30\x35\x30" +
	"\x5f\x30\x30\x2d\x41\x44\x44\x43\x4f\x4e\x54\x30\x30\x30\x30\x32" +
	"\x2d\x50\x43\x53\x47\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x31" +
	"\x2d\x50\x43\x53\x45\x30\x30\x30\x2d\x50\x43\x53\x46\x30\x30\x30" +
	"\x2d\x50\x43\x53\x43\x30\x30\x30\x2d\x50\x43\x53\x44\x30\x30\x30" +
	"\x2d\x50\x43\x53\x41\x30\x30\x30\x2d\x50\x43\x53\x42\x30\x30\x30" +
	"\x00\x01\x00\x01\x00\x01\x00\x02\xef\xcd\xab\x89\x67\x45\x23\x01"

// ErrInvalid is returned when a zRIF can't be decoded.
var ErrInvalid = errors.New("invalid zRIF")

func dictionary() []byte {
	d := make([]byte, dictSize)
	copy(d[dictSize-len(dictTail):], dictTail)

	return d
}

// Decode returns the RIF held in the zRIF string s. It checks the
// dictionary ID and the zlib checksum, and returns at most MaxSize bytes.
func Decode(s string) ([]byte, error) {
	// pkg2zip accepts the string with or without base64 padding
	s = strings.TrimRight(strings.TrimSpace(s), "=")

	raw, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	zr, err := zlib.NewReaderDict(bytes.NewReader(raw), dictionary())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	defer zr.Close() //nolint:errcheck // only returns an error already returned by Read

	// Reading to EOF is what makes zlib verify the checksum
	rif, err := io.ReadAll(io.LimitReader(zr, MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	if len(rif) > MaxSize {
		return nil, fmt.Errorf("%w: licence larger than %d bytes", ErrInvalid, MaxSize)
	}

	return rif, nil
}

// Encode returns rif as a zRIF string, as pkg2zip's rif2zrif does.
func Encode(rif []byte) (string, error) {
	buf := new(bytes.Buffer)

	zw, err := zlib.NewWriterLevelDict(buf, zlib.BestCompression, dictionary())
	if err != nil {
		return "", fmt.Errorf("compressing zRIF: %w", err)
	}

	if _, err := zw.Write(rif); err != nil {
		return "", fmt.Errorf("compressing zRIF: %w", err)
	}

	if err := zw.Close(); err != nil {
		return "", fmt.Errorf("compressing zRIF: %w", err)
	}

	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

package zrif

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"errors"
	"hash/adler32"
	"strings"
	"testing"
)

// testRIF returns a 512-byte RIF shaped like a NoNpDrm fake licence.
func testRIF() []byte {
	rif := make([]byte, 512)
	copy(rif, "\x00\x01\x00\x01\x00\x01\x00\x02\xef\xcd\xab\x89\x67\x45\x23\x01")
	copy(rif[0x10:], "EP9000-PCSF00001_00-0000000000000000")

	for i := range 16 {
		rif[0x50+i] = byte(i * 17)
	}

	return rif
}

func TestDictionaryID(t *testing.T) {
	t.Parallel()

	// zlib identifies a preset dictionary by its Adler-32; pkg2zip checks for this ID
	if got := adler32.Checksum(dictionary()); got != 0x627d1d5d {
		t.Errorf("dictionary Adler-32 is %08x, want 627d1d5d", got)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	rif := testRIF()

	s, err := Encode(rif)
	if err != nil {
		t.Fatal(err)
	}

	for name, in := range map[string]string{
		"padded":   s,
		"unpadded": strings.TrimRight(s, "="),
		"spaces":   "  " + s + "\n",
	} {
		got, err := Decode(in)
		if err != nil {
			t.Errorf("%s: %v", name, err)

			continue
		}

		if !bytes.Equal(got, rif) {
			t.Errorf("%s: decoded RIF differs", name)
		}
	}
}

func TestDecodeInvalid(t *testing.T) {
	t.Parallel()

	good, err := Encode(testRIF())
	if err != nil {
		t.Fatal(err)
	}

	raw, err := base64.StdEncoding.DecodeString(good)
	if err != nil {
		t.Fatal(err)
	}

	// Flip a bit in the trailing Adler-32
	corrupt := bytes.Clone(raw)
	corrupt[len(corrupt)-1] ^= 1

	// Compressed against some other dictionary
	other := new(bytes.Buffer)

	zw, err := zlib.NewWriterLevelDict(other, zlib.BestCompression, []byte("not the zRIF dictionary"))
	if err != nil {
		t.Fatal(err)
	}

	zw.Write(testRIF()) //nolint:errcheck,gosec
	zw.Close()          //nolint:errcheck,gosec

	// Decompresses to more than MaxSize
	big, err := Encode(make([]byte, MaxSize+1))
	if err != nil {
		t.Fatal(err)
	}

	for name, s := range map[string]string{
		"not base64":       "!!!!",
		"empty":            "",
		"truncated":        good[:len(good)/2],
		"bad checksum":     base64.StdEncoding.EncodeToString(corrupt),
		"other dictionary": base64.StdEncoding.EncodeToString(other.Bytes()),
		"too large":        big,
	} {
		if _, err := Decode(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

package vitapkg

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

func TestNewCTRAt(t *testing.T) {
	t.Parallel()

	block, err := aes.NewCipher(make([]byte, aes.BlockSize))
	if err != nil {
		t.Fatal(err)
	}

	ivs := map[string][]byte{
		"zero": make([]byte, aes.BlockSize),
		// Low 64 bits about to overflow, to check the carry into the high half
		"carry": {0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe},
	}

	const length = 1024

	for name, iv := range ivs {
		want := make([]byte, length)
		cipher.NewCTR(block, iv).XORKeyStream(want, want)

		for _, offset := range []uint64{0, 1, 15, 16, 17, 32, 100, 511, 1000} {
			got := make([]byte, length-offset)
			newCTRAt(block, iv, offset).XORKeyStream(got, got)

			if !bytes.Equal(got, want[offset:]) {
				t.Errorf("%s: keystream mismatch at offset %d", name, offset)
			}
		}
	}
}

package vitapkg

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/bits"
)

// newCTRAt returns an AES-CTR stream positioned offset bytes into the
// keystream that cipher.NewCTR(block, iv) would produce. The counter is
// treated as a single 128-bit big-endian integer, matching cipher.NewCTR.
func newCTRAt(block cipher.Block, iv []byte, offset uint64) cipher.Stream {
	hi := binary.BigEndian.Uint64(iv[:8])
	lo := binary.BigEndian.Uint64(iv[8:aes.BlockSize])

	var carry uint64

	lo, carry = bits.Add64(lo, offset/aes.BlockSize, 0)
	hi, _ = bits.Add64(hi, 0, carry)

	counter := make([]byte, aes.BlockSize)
	binary.BigEndian.PutUint64(counter[:8], hi)
	binary.BigEndian.PutUint64(counter[8:], lo)

	s := cipher.NewCTR(block, counter) //nolint:gosec // counter is made from iv

	// Consume the keystream up to offset within the current block
	if skip := offset % aes.BlockSize; skip > 0 {
		discard := make([]byte, skip)
		s.XORKeyStream(discard, discard)
	}

	return s
}

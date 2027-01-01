//go:build !deprecated

package ecdsa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"math/big"

	"github.com/bodgit/vitapkg/internal/util"
)

//nolint:gochecknoglobals
var key = &ecdsa.PublicKey{
	Curve: &elliptic.CurveParams{
		Name:    "PS3_VSH",
		P:       new(big.Int).SetBytes(util.Must(util.BytesFromHexString(p))),
		N:       new(big.Int).SetBytes(util.Must(util.BytesFromHexString(n))),
		B:       new(big.Int).SetBytes(util.Must(util.BytesFromHexString(b))),
		Gx:      new(big.Int).SetBytes(util.Must(util.BytesFromHexString(gx))),
		Gy:      new(big.Int).SetBytes(util.Must(util.BytesFromHexString(gy))),
		BitSize: 160,
	},
	X: new(big.Int).SetBytes(util.Must(util.BytesFromHexString(x))),
	Y: new(big.Int).SetBytes(util.Must(util.BytesFromHexString(y))),
}

// Verify returns whether b is correctly verified by sig. It requires sig
// to be exactly 40 bytes long otherwise false is always returned.
func Verify(b, sig []byte) bool {
	if len(sig) != sigLen {
		return false
	}

	r := new(big.Int).SetBytes(sig[:halfSigLen])
	s := new(big.Int).SetBytes(sig[halfSigLen:])

	return ecdsa.Verify(key, b, r, s)
}

//go:build deprecated

package ecdsa

import (
	"math/big"

	"github.com/bodgit/vitapkg/internal/util"
)

type point struct {
	X *big.Int
	Y *big.Int
}

var curve = struct {
	P  *big.Int
	N  *big.Int
	A  *big.Int
	B  *big.Int
	Gx *big.Int
	Gy *big.Int
}{
	P:  new(big.Int).SetBytes(util.Must(util.BytesFromHexString(p))),
	A:  new(big.Int).SetBytes(util.Must(util.BytesFromHexString(a))),
	B:  new(big.Int).SetBytes(util.Must(util.BytesFromHexString(b))),
	N:  new(big.Int).SetBytes(util.Must(util.BytesFromHexString(n))),
	Gx: new(big.Int).SetBytes(util.Must(util.BytesFromHexString(gx))),
	Gy: new(big.Int).SetBytes(util.Must(util.BytesFromHexString(gy))),
}

var pub = point{
	X: new(big.Int).SetBytes(util.Must(util.BytesFromHexString(x))),
	Y: new(big.Int).SetBytes(util.Must(util.BytesFromHexString(y))),
}

func modInverse(k, p *big.Int) *big.Int {
	return new(big.Int).ModInverse(k, p)
}

func pointAdd(p1, p2 point) point {
	p := curve.P

	if p1.X == nil {
		return p2
	}
	if p2.X == nil {
		return p1
	}

	var lambda *big.Int

	if p1.X.Cmp(p2.X) == 0 && p1.Y.Cmp(p2.Y) == 0 {
		// Point doubling
		num := new(big.Int).Mul(p1.X, p1.X)
		num.Mul(num, big.NewInt(3))
		num.Add(num, curve.A)

		den := new(big.Int).Mul(p1.Y, big.NewInt(2))
		den = modInverse(den, p)

		lambda = new(big.Int).Mul(num, den)
	} else {
		// Point addition
		num := new(big.Int).Sub(p2.Y, p1.Y)
		den := new(big.Int).Sub(p2.X, p1.X)
		den = modInverse(den, p)

		lambda = new(big.Int).Mul(num, den)
	}

	lambda.Mod(lambda, p)

	x3 := new(big.Int).Mul(lambda, lambda)
	x3.Sub(x3, p1.X)
	x3.Sub(x3, p2.X)
	x3.Mod(x3, p)

	y3 := new(big.Int).Sub(p1.X, x3)
	y3.Mul(lambda, y3)
	y3.Sub(y3, p1.Y)
	y3.Mod(y3, p)

	return point{x3, y3}
}

func scalarMult(k *big.Int, p point) point {
	var result point

	addend := p

	for i := k.BitLen() - 1; i >= 0; i-- {
		if result.X != nil {
			result = pointAdd(result, result)
		}

		if k.Bit(i) == 1 {
			if result.X == nil {
				result = addend
			} else {
				result = pointAdd(result, addend)
			}
		}
	}

	return result
}

// Verify returns whether b is correctly verified by sig. It requires sig
// to be exactly 40 bytes long otherwise false is always returned.
func Verify(b, sig []byte) bool {
	if len(sig) != sigLen {
		return false
	}

	r := new(big.Int).SetBytes(sig[:halfSigLen])
	s := new(big.Int).SetBytes(sig[halfSigLen:])

	e := new(big.Int).SetBytes(b)

	n := curve.N

	if r.Sign() <= 0 || r.Cmp(n) >= 0 {
		return false
	}

	if s.Sign() <= 0 || s.Cmp(n) >= 0 {
		return false
	}

	w := modInverse(s, n)

	u1 := new(big.Int).Mul(e, w)
	u1.Mod(u1, n)

	u2 := new(big.Int).Mul(r, w)
	u2.Mod(u2, n)

	g := point{curve.Gx, curve.Gy}

	p1 := scalarMult(u1, g)
	p2 := scalarMult(u2, pub)

	x := pointAdd(p1, p2).X
	if x == nil {
		return false
	}

	x.Mod(x, n)

	return x.Cmp(r) == 0
}

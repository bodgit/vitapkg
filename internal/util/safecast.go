package util

import "golang.org/x/exp/constraints"

// SafeCast converts x to type To, reporting false if the value cannot be
// represented exactly, either because it does not fit or because the sign
// would change (for example a uint64 above math.MaxInt64 to int64).
func SafeCast[From, To constraints.Integer](x From) (To, bool) {
	y := To(x)

	if From(y) != x || (x < 0) != (y < 0) {
		return 0, false
	}

	return y, true
}

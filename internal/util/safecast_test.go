package util_test

import (
	"math"
	"strconv"
	"testing"

	"github.com/bodgit/vitapkg/internal/util"
)

func TestSafeCast(t *testing.T) {
	t.Parallel()

	check := func(t *testing.T, name string, gotOK, wantOK bool) {
		t.Helper()

		if gotOK != wantOK {
			t.Errorf("%s: got ok=%v, want %v", name, gotOK, wantOK)
		}
	}

	_, ok := util.SafeCast[uint64, int64](math.MaxInt64)
	check(t, "uint64 MaxInt64 -> int64", ok, true)

	_, ok = util.SafeCast[uint64, int64](math.MaxInt64 + 1)
	check(t, "uint64 MaxInt64+1 -> int64", ok, false)

	_, ok = util.SafeCast[uint64, int64](math.MaxUint64)
	check(t, "uint64 MaxUint64 -> int64", ok, false)

	_, ok = util.SafeCast[int64, uint64](-1)
	check(t, "int64 -1 -> uint64", ok, false)

	_, ok = util.SafeCast[int, uint32](-1)
	check(t, "int -1 -> uint32", ok, false)

	_, ok = util.SafeCast[uint64, uint32](math.MaxUint32 + 1)
	check(t, "uint64 MaxUint32+1 -> uint32", ok, false)

	_, ok = util.SafeCast[int32, int8](128)
	check(t, "int32 128 -> int8", ok, false)

	_, ok = util.SafeCast[int32, int8](-128)
	check(t, "int32 -128 -> int8", ok, true)

	_, ok = util.SafeCast[uint32, int](math.MaxUint32)
	check(t, "uint32 MaxUint32 -> int", ok, strconv.IntSize == 64)
}

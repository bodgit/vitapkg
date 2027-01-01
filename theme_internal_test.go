package vitapkg

import (
	"bytes"
	"errors"
	"testing"
)

func TestTaskDatabase(t *testing.T) {
	t.Parallel()

	const contentID = "EP1063-PCSB01129_00-KBTVTHEME0000001"

	d0 := taskDatabase("Theme", contentID, true)
	d1 := taskDatabase("Theme", contentID, false)

	if len(d0) != pdbSize || len(d1) != pdbSize {
		t.Fatalf("sizes %d and %d, want %d", len(d0), len(d1), pdbSize)
	}

	if d0[pdbFlag] != 2 || d1[pdbFlag] != 0 {
		t.Errorf("flags %d and %d, want 2 and 0", d0[pdbFlag], d1[pdbFlag])
	}

	// Otherwise the two are the same
	d1[pdbFlag] = 2
	if !bytes.Equal(d0, d1) {
		t.Error("d0.pdb and d1.pdb differ by more than the flag")
	}

	for _, tt := range []struct {
		name string
		off  int
		want string
		size int
	}{
		{"title", pdbTitle, "Theme", pdbTitleSize},
		{"content ID", pdbContentID, "PCSB01129_00-KBTVTHEME0000001", pdbContentIDSize},
		{"title ID", pdbTitleID, "PCSB01129", pdbTitleIDSize},
	} {
		want := make([]byte, tt.size)
		copy(want, tt.want)

		if got := d0[tt.off : tt.off+tt.size]; !bytes.Equal(got, want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, want)
		}
	}

	// A record header is in place
	if d0[0xd2] != 0x69 || d0[0xd6] != 0x44 {
		t.Error("title record header missing")
	}
}

func TestTaskDatabaseLongTitle(t *testing.T) {
	t.Parallel()

	// 0x3f bytes then a 3-byte character, which mustn't be split
	title := string(bytes.Repeat([]byte("a"), pdbTitleSize-1)) + "テ"

	pdb := taskDatabase(title, "EP1063-PCSB01129_00-KBTVTHEME0000001", true)
	got := pdb[pdbTitle : pdbTitle+pdbTitleSize]

	if !bytes.Equal(got[:pdbTitleSize-1], []byte(title[:pdbTitleSize-1])) || got[pdbTitleSize-1] != 0 {
		t.Errorf("got %q", got)
	}

	// Nothing written past the title field
	if pdb[pdbTitle+pdbTitleSize] != 0 {
		t.Error("title overflowed its field")
	}
}

func TestThemeEntries(t *testing.T) {
	t.Parallel()

	e := themeEntries(0x10, "Theme", "EP1063-PCSB01129_00-KBTVTHEME0000001")

	want := []string{"bgdl/t/00000010/d0.pdb", "bgdl/t/00000010/d1.pdb", "bgdl/t/00000010/f0.pdb"}
	if len(e) != len(want) {
		t.Fatalf("got %d entries, want %d", len(e), len(want))
	}

	for i, w := range want {
		if e[i].name != w || !e[i].abs || e[i].dir {
			t.Errorf("entry %d: got %+v, want file %s", i, e[i], w)
		}
	}

	if len(e[2].data) != 0 {
		t.Error("f0.pdb isn't empty")
	}
}

func TestCleanTitle(t *testing.T) {
	t.Parallel()

	for title, want := range map[string]string{
		`Touhou Kobuto V:Burst Battle "Theme-01"`: "Touhou Kobuto V -Burst Battle Theme-01",
		"Two\nLines":          "Two Lines",
		"a<b>c/d\\e|f?g*h\ti": "abcdefghi",
		"テーマ":                 "テーマ",
	} {
		if got := cleanTitle(title); got != want {
			t.Errorf("cleanTitle(%q): got %q, want %q", title, got, want)
		}
	}
}

func TestWithBGDLTaskZero(t *testing.T) {
	t.Parallel()

	if _, err := NewReader(bytes.NewReader(nil), WithBGDLTask(0)); !errors.Is(err, errOutOfBounds) {
		t.Errorf("got %v, want errOutOfBounds", err)
	}
}

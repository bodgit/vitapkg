package vitapkg

import (
	"fmt"
	"path"
	"strings"
	"unicode/utf8"
)

const (
	// bgdlTasks is where pkg2zip puts a Vita theme, as a background download
	// task the Vita installs on reboot: bgdl/t/<task>/<TITLE_ID>.
	bgdlTasks = "bgdl/t"

	// defaultBGDLTask is the task number pkg2zip uses when writing a zip.
	defaultBGDLTask = 1

	// pdbSize is the size of the d0.pdb and d1.pdb task databases.
	pdbSize = 0x200

	pdbTitleSize     = 0x40
	pdbContentIDSize = 0x25
	pdbTitleIDSize   = 9
)

// pdbRecord is a fixed part of a task database, copied from pkg2zip.
type pdbRecord struct {
	off  int
	data []byte
}

//nolint:gochecknoglobals
var pdbRecords = []pdbRecord{
	{0x04, []byte{0x64, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}},
	{0x14, []byte{0x65, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}},
	{0x24, []byte{0x66, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}}, // Task unregister auto
	{0x31, []byte{0x68, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}},
	{0x41, []byte{0x6b, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0x0c, 0, 0, 0}}, // Task subtype
	{0x51, []byte{0x6c, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0}},
	{0x61, []byte{0x6d, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0}},
	{0x71, []byte{0x6e, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}},
	{0x7e, []byte{0x6f, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}},
	{0x8e, []byte{0x70, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}},
	{0x9b, []byte{0x71, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}},
	{0xa8, []byte{0x72, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0}},
	{0xb8, []byte{0x73, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}},
	{0xc5, []byte{0x74, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0}},
	{0xd2, []byte{0x69, 0, 0, 0, 0x44, 0, 0, 0, 0x44, 0, 0, 0}},  // Title, at 0xde
	{0x122, []byte{0xd9, 0, 0, 0, 0x25, 0, 0, 0, 0x25, 0, 0, 0}}, // Content ID, at 0x12e
	{0x153, []byte{0xda, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}},    // Download complete
	{0x160, []byte{0xdc, 0, 0, 0, 0x0a, 0, 0, 0, 0x0a, 0, 0, 0}}, // Title ID, at 0x16c
}

const (
	pdbTitle     = 0xde
	pdbContentID = 0x12e
	pdbTitleID   = 0x16c
	pdbFlag      = 0x20 // 2 in d0.pdb, 0 in d1.pdb
)

// truncateUTF8 returns at most n bytes of s, not splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}

	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}

	return s[:n]
}

// pdbTitleMax is how many bytes of title pkg2zip examines.
const pdbTitleMax = 255

// cleanTitle cleans title as pkg2zip does for use in a file name, which it
// also puts in the task databases: ':' becomes " -", a newline a space, and
// other control characters and <>"/\|?* are dropped.
func cleanTitle(title string) string {
	var b strings.Builder

	// Each ':' also shortens the limit, as with pkg2zip
	limit := pdbTitleMax

	for i := 0; i < len(title) && i < limit; i++ {
		switch c := title[i]; {
		case c == ':':
			b.WriteString(" -")

			limit--
		case c == '\n':
			b.WriteByte(' ')
		case c >= 0x80, c >= ' ' && c < 0x7f && !strings.ContainsRune(`<>"/\|?*`, rune(c)):
			b.WriteByte(c)
		}
	}

	return b.String()
}

// taskDatabase returns d0.pdb, or d1.pdb if !first, for a theme with the
// given title and content ID, as pkg2zip writes them. As with pkg2zip, the
// content ID field holds the content ID from the title ID on.
func taskDatabase(title, contentID string, first bool) []byte {
	pdb := make([]byte, pdbSize)

	for _, r := range pdbRecords {
		copy(pdb[r.off:], r.data)
	}

	copy(pdb[pdbTitle:pdbTitle+pdbTitleSize], truncateUTF8(cleanTitle(title), pdbTitleSize))

	// The content ID has already been checked by contentTitleID
	id := contentID[contentIDSeparator+1:]
	copy(pdb[pdbContentID:pdbContentID+pdbContentIDSize], id)
	copy(pdb[pdbTitleID:pdbTitleID+pdbTitleIDSize], id)

	if first {
		pdb[pdbFlag] = 2
	}

	return pdb
}

// themeEntries returns the task databases pkg2zip writes beside a theme's
// directory, named in full rather than relative to it.
func themeEntries(task uint32, title, contentID string) []memEntry {
	dir := path.Join(bgdlTasks, bgdlTaskDir(task))

	return []memEntry{
		{name: path.Join(dir, "d0.pdb"), data: taskDatabase(title, contentID, true), abs: true},
		{name: path.Join(dir, "d1.pdb"), data: taskDatabase(title, contentID, false), abs: true},
		{name: path.Join(dir, "f0.pdb"), data: []byte{}, abs: true},
	}
}

// bgdlTaskDir returns the directory name of a background download task.
func bgdlTaskDir(task uint32) string {
	return fmt.Sprintf("%08x", task)
}

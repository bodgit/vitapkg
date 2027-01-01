package vitapkg

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/bodgit/vitapkg/internal/zrif"
)

const (
	testAppID = "PCSF00001"
	testDLCID = "PCSG00972"
)

func TestPackageKind(t *testing.T) {
	t.Parallel()

	tests := []struct {
		contentType uint32
		category    string
		want        kind
	}{
		{contentTypeVitaApp, "gd", kindApp},
		{contentTypeVitaApp, "", kindApp},
		{contentTypeVitaApp, categoryPatch, kindPatch},
		{contentTypeVitaDLC, "ac", kindDLC},
		// Only apps can be patches
		{contentTypeVitaDLC, categoryPatch, kindDLC},
		{contentTypeVitaPSM, "", kindPSM},
		{contentTypeVitaPSM2, "", kindPSM},
		{contentTypePSP, "HG", kindPSP},
		{contentTypePSP, categoryPatch, kindPSP},
		{contentTypePSPGo, "", kindPSP},
		{contentTypePSPMini, "", kindPSP},
		{contentTypePSPNeoGeo, "", kindPSP},
		{contentTypePSPTheme, "", kindPSPTheme},
		{contentTypeVitaTheme, "", kindTheme},
		{contentTypePSX, "", kindPSX},
	}

	for _, tt := range tests {
		if got := packageKind(tt.contentType, tt.category); got != tt.want {
			t.Errorf("packageKind(%#x, %q): got %d, want %d", tt.contentType, tt.category, got, tt.want)
		}
	}
}

func TestOutputPrefix(t *testing.T) {
	t.Parallel()

	const (
		app      = "EP9000-PCSF00001_00-0000000000000000"
		dlc      = "JP0117-PCSG00972_00-MMXDLC00002ITEMS"
		psm      = "EM0052-NPOA00030_00-0000000000000000"
		psp      = "JP0555-NPJJ30016_00-BLAZINGLAZERJH22"
		theme    = "EP1063-PCSB01129_00-KBTVTHEME0000001"
		pspTheme = "HP9000-NPHW00012_00-THMTLOCOROCOCHN4"
		psx      = "UP9000-NPUJ01342_00-0000000000000001"
	)

	tests := []struct {
		kind      kind
		title     string
		contentID string
		task      uint32
		want      string
	}{
		{kindApp, testAppID, app, 1, "app/PCSF00001"},
		{kindPatch, testAppID, app, 1, "patch/PCSF00001"},
		{kindDLC, testDLCID, dlc, 1, "addcont/PCSG00972/MMXDLC00002ITEMS"},
		// PSM packages have no param.sfo, so no title
		{kindPSM, "", psm, 1, "psm/NPOA00030"},
		{kindPSP, "", psp, 1, "pspemu/PSP/GAME/NPJJ30016"},
		// PSP and PS1 games are named after the DISC_ID in their PBP if any
		{kindPSP, "ULJS00090", psp, 1, "pspemu/PSP/GAME/ULJS00090"},
		{kindPSX, "SLUS01342", psx, 1, "pspemu/PSP/GAME/SLUS01342"},
		{kindPSX, "", psx, 1, "pspemu/PSP/GAME/NPUJ01342"},
		{kindTheme, "", theme, 1, "bgdl/t/00000001/PCSB01129"},
		{kindTheme, "", theme, 0x1a, "bgdl/t/0000001a/PCSB01129"},
		// PSP themes aren't in a directory of their own
		{kindPSPTheme, "", pspTheme, 1, "pspemu/PSP/THEME"},
		// Only Vita themes use the task
		{kindApp, testAppID, app, 2, "app/PCSF00001"},
	}

	for _, tt := range tests {
		got, err := outputPrefix(tt.kind, tt.title, tt.contentID, tt.task)
		if err != nil {
			t.Errorf("outputPrefix(%d, %q, %q, %d): %v", tt.kind, tt.title, tt.contentID, tt.task, err)

			continue
		}

		if got != tt.want {
			t.Errorf("outputPrefix(%d, %q, %q, %d): got %q, want %q", tt.kind, tt.title, tt.contentID, tt.task, got, tt.want)
		}
	}
}

func TestOutputPrefixInvalid(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		kind      kind
		title     string
		contentID string
	}{
		"title escapes":       {kindApp, "..", ""},
		"title has slash":     {kindApp, "PCSF/00001", ""},
		"empty title":         {kindApp, "", ""},
		"DLC ID too short":    {kindDLC, testDLCID, "JP0117-PCSG00972_00-"},
		"DLC no separator":    {kindDLC, testDLCID, "JP0117PCSG00972_00-MMXDLC00002ITEMS"},
		"DLC ID escapes":      {kindDLC, testDLCID, "JP0117-PCSG00972_00-.."},
		"DLC title escapes":   {kindDLC, testDLCID, "JP0117-../../../_00-MMXDLC00002ITEMS"},
		"PSM ID too short":    {kindPSM, "", "EM0052-NPOA"},
		"PSM no separator":    {kindPSM, "", "EM0052NPOA00030_00-0000000000000000"},
		"PSM title escapes":   {kindPSM, "", "EM0052-../../../_00-0000000000000000"},
		"PSP title escapes":   {kindPSP, "", "JP0555-../../../_00-BLAZINGLAZERJH22"},
		"PSP disc ID escapes": {kindPSP, "..", "JP0555-NPJJ30016_00-BLAZINGLAZERJH22"},
		"PS1 title escapes":   {kindPSX, "", "UP9000-../../../_00-0000000000000001"},
		"PS1 disc ID escapes": {kindPSX, "..", "UP9000-NPUJ01342_00-0000000000000001"},
		"PS1 disc ID slash":   {kindPSX, "SLUS/0134", "UP9000-NPUJ01342_00-0000000000000001"},
		"theme title escapes": {kindTheme, "", "EP1063-../../../_00-KBTVTHEME0000001"},
		"theme ID too short":  {kindTheme, "", "EP1063-PCSB"},
	}

	for name, tt := range tests {
		if _, err := outputPrefix(tt.kind, tt.title, tt.contentID, 1); !errors.Is(err, errInsecurePath) {
			t.Errorf("%s: got %v, want errInsecurePath", name, err)
		}
	}
}

func TestPSMName(t *testing.T) {
	t.Parallel()

	for name, want := range map[string]string{
		"contents":                        "RO",
		"contents/Application":            "RO/Application",
		"contents/Application/app.exe":    "RO/Application/app.exe",
		"contents/Application/contents/x": "RO/Application/contents/x",
		// A PSM for Unity's runtime goes beside RO
		"contents/runtime":               "runtime",
		"contents/runtime/eboot.bin":     "runtime/eboot.bin",
		"contents/runtime/sce_sys/x":     "runtime/sce_sys/x",
		"contents/runtimes":              "RO/runtimes",
		"contents/Application/runtime":   "RO/Application/runtime",
		"contents/Application/runtime/x": "RO/Application/runtime/x",
	} {
		got, err := psmName(name)
		if err != nil {
			t.Errorf("psmName(%q): %v", name, err)

			continue
		}

		if got != want {
			t.Errorf("psmName(%q): got %q, want %q", name, got, want)
		}
	}

	for _, name := range []string{"content/x", "contentsx", "Application/app.exe", "sce_sys/param.sfo"} {
		if _, err := psmName(name); !errors.Is(err, errUnsupported) {
			t.Errorf("psmName(%q): got %v, want errUnsupported", name, err)
		}
	}
}

// fakeRIF returns a zero-filled licence of size bytes with contentID at offset.
func fakeRIF(size, offset int, contentID string) []byte {
	rif := make([]byte, size)
	copy(rif[offset:], contentID)

	return rif
}

//nolint:cyclop,funlen
func TestDecodeLicence(t *testing.T) {
	t.Parallel()

	const contentID = "EM0052-NPOA00030_00-0000000000000000"

	h := new(header)
	copy(h.Content[:], contentID)

	encode := func(rif []byte) string {
		s, err := zrif.Encode(rif)
		if err != nil {
			t.Fatal(err)
		}

		return s
	}

	valid := map[kind][]byte{
		kindApp:   fakeRIF(rifSize, rifContentID, contentID),
		kindDLC:   fakeRIF(rifSize, rifContentID, contentID),
		kindPSM:   fakeRIF(psmRIFSize, psmRIFContentID, contentID),
		kindTheme: fakeRIF(rifSize, rifContentID, contentID),
		kindPSX:   fakeRIF(rifSize, rifContentID, contentID),
	}

	for k, rif := range valid {
		got, err := decodeLicence(encode(rif), h, k)
		if err != nil {
			t.Errorf("kind %d: %v", k, err)

			continue
		}

		if !bytes.Equal(got, rif) {
			t.Errorf("kind %d: licence changed", k)
		}
	}

	invalid := map[string]struct {
		kind kind
		rif  []byte
	}{
		"patch":                {kindPatch, valid[kindApp]},
		"PSP":                  {kindPSP, valid[kindApp]},
		"app given PSM size":   {kindApp, valid[kindPSM]},
		"PSM given app size":   {kindPSM, valid[kindApp]},
		"app ID at PSM offset": {kindApp, fakeRIF(rifSize, psmRIFContentID, contentID)},
		"PSM ID at app offset": {kindPSM, fakeRIF(psmRIFSize, rifContentID, contentID)},
		"PSM wrong ID":         {kindPSM, fakeRIF(psmRIFSize, psmRIFContentID, "EM0052-NPOA00031_00-0000000000000000")},
		"PS1 given PSM size":   {kindPSX, valid[kindPSM]},
		"PS1 wrong ID":         {kindPSX, fakeRIF(rifSize, rifContentID, "EM0052-NPOA00031_00-0000000000000000")},
	}

	for name, tt := range invalid {
		if _, err := decodeLicence(encode(tt.rif), h, tt.kind); !errors.Is(err, errLicence) {
			t.Errorf("%s: got %v, want errLicence", name, err)
		}

		if _, err := checkLicence(tt.rif, h, tt.kind); !errors.Is(err, errLicence) {
			t.Errorf("%s: raw: got %v, want errLicence", name, err)
		}
	}

	for k, rif := range valid {
		got, err := checkLicence(rif, h, k)
		if err != nil {
			t.Errorf("kind %d: raw: %v", k, err)
		} else if !bytes.Equal(got, rif) {
			t.Errorf("kind %d: raw: licence changed", k)
		}
	}

	if _, err := decodeLicence("not a zRIF", h, kindApp); !errors.Is(err, errLicence) {
		t.Errorf("bad zRIF: got %v, want errLicence", err)
	}
}

func TestLicenceOptions(t *testing.T) {
	t.Parallel()

	rif := []byte{1, 2, 3}

	tests := map[string]struct {
		opts []Option
		zrif string
		rif  []byte
	}{
		"zRIF":             {[]Option{WithZRIF("z")}, "z", nil},
		"RIF":              {[]Option{WithRIF(rif)}, "", rif},
		"RIF then zRIF":    {[]Option{WithRIF(rif), WithZRIF("z")}, "z", nil},
		"zRIF then RIF":    {[]Option{WithZRIF("z"), WithRIF(rif)}, "", rif},
		"nil RIF":          {[]Option{WithZRIF("z"), WithRIF(nil)}, "", nil},
		"empty RIF is set": {[]Option{WithRIF([]byte{})}, "", []byte{}},
	}

	for name, tt := range tests {
		o := new(options)
		for _, opt := range tt.opts {
			opt(o)
		}

		if o.zrif != tt.zrif || !bytes.Equal(o.rif, tt.rif) || (o.rif == nil) != (tt.rif == nil) {
			t.Errorf("%s: got zrif %q rif %v, want %q %v", name, o.zrif, o.rif, tt.zrif, tt.rif)
		}
	}

	// The licence is copied
	o := new(options)
	WithRIF(rif)(o)
	rif[0] = 9

	if o.rif[0] != 1 {
		t.Error("WithRIF kept the caller's slice")
	}
}

func TestValidateItemsPSP(t *testing.T) {
	t.Parallel()

	h := &header{DataSize: 1 << 20}

	names := []string{
		"PS3LOGO.DAT",
		"PARAM.SFO",
		"USRDIR",
		"USRDIR/CONTENT",
		"USRDIR/EBOOT.BIN",
		"USRDIR/CONTENT/CONTENT.DAT",
		"USRDIR/CONTENT/EBOOT.PBP",
		"USRDIR/CONTENT/DATA/",
		"USRDIR/CONTENTS/x",
		"USRDIR/ISO.BIN.EDAT",
	}

	items := make([]itemEntry, len(names))
	for i := range items {
		items[i].DataOffset = uint64(i)
	}

	gotItems, gotNames, err := validateItems(h, items, names, kindPSP)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"CONTENT.DAT", "EBOOT.PBP", "DATA"}
	if !slices.Equal(gotNames, want) {
		t.Fatalf("got %q, want %q", gotNames, want)
	}

	// Each kept name stays with its own entry
	for i, off := range []uint64{5, 6, 7} {
		if gotItems[i].DataOffset != off {
			t.Errorf("%s: entry at offset %d, want %d", gotNames[i], gotItems[i].DataOffset, off)
		}
	}
}

// testItems returns an item for each name, a directory if it ends in a slash,
// at an offset equal to its index.
func testItems(names []string) []itemEntry {
	items := make([]itemEntry, len(names))
	for i, n := range names {
		items[i].DataOffset = uint64(i)

		if strings.HasSuffix(n, "/") {
			items[i].Flags = itemTypeDirectory
		}
	}

	return items
}

func TestValidateItemsPSX(t *testing.T) {
	t.Parallel()

	h := &header{DataSize: 1 << 20}

	names := []string{
		"ICON0.PNG",
		"PARAM.SFO",
		"USRDIR/",
		"USRDIR/CONTENT/",
		"USRDIR/CONTENT/DOCUMENT.DAT",
		"USRDIR/CONTENT/EBOOT.PBP",
		"USRDIR/CONTENT/texture.enc",
		"USRDIR/CONTENT/CONFIG.DAT",
		"USRDIR/CONTENT/EBOOT.PBP/",
		"USRDIR/CONTENT/SUB/EBOOT.PBP",
		"USRDIR/EBOOT.PBP",
	}

	gotItems, gotNames, err := validateItems(h, testItems(names), names, kindPSX)
	if err != nil {
		t.Fatal(err)
	}

	want := []string{psxDocument, psxEBOOT, psxTexture}
	if !slices.Equal(gotNames, want) {
		t.Fatalf("got %q, want %q", gotNames, want)
	}

	for i, off := range []uint64{4, 5, 6} {
		if gotItems[i].DataOffset != off {
			t.Errorf("%s: entry at offset %d, want %d", gotNames[i], gotItems[i].DataOffset, off)
		}
	}
}

func TestValidateItemsBody(t *testing.T) {
	t.Parallel()

	h := &header{DataSize: 1 << 20}

	tests := map[string]struct {
		kind  kind
		names []string
		ok    bool
	}{
		"digs.bin":           {kindApp, []string{digsName}, true},
		"cert.bin":           {kindDLC, []string{certName}, true},
		"own body.bin":       {kindPatch, []string{bodyName}, true},
		"digs.bin and cert":  {kindApp, []string{digsName, certName}, false},
		"digs.bin and body":  {kindTheme, []string{bodyName, digsName}, false},
		"cert.bin and body":  {kindDLC, []string{certName, bodyName}, false},
		"directory named so": {kindApp, []string{digsName + "/", certName}, true},
		"PSM isn't renamed":  {kindPSM, []string{"contents/" + digsName, "contents/" + certName}, true},
		"other names are ok": {kindApp, []string{digsName, headName, "sce_sys/package/cert.bin.bak"}, true},
	}

	for name, tt := range tests {
		names := slices.Clone(tt.names)

		_, _, err := validateItems(h, testItems(names), names, tt.kind)
		if tt.ok && err != nil {
			t.Errorf("%s: %v", name, err)
		}

		if !tt.ok && !errors.Is(err, errUnsupported) {
			t.Errorf("%s: got %v, want errUnsupported", name, err)
		}
	}
}

func TestRawItem(t *testing.T) {
	t.Parallel()

	for _, k := range []kind{kindApp, kindDLC, kindPatch, kindTheme} {
		for _, n := range []string{digsName, certName} {
			if !rawItem(k, n) {
				t.Errorf("rawItem(%d, %q): got false, want true", k, n)
			}
		}

		for _, n := range []string{bodyName, headName, "digs.bin", "cert.bin", "sce_sys/package/digs.bin2"} {
			if rawItem(k, n) {
				t.Errorf("rawItem(%d, %q): got true, want false", k, n)
			}
		}
	}

	for _, k := range []kind{kindPSM, kindPSP, kindPSX} {
		if rawItem(k, digsName) || rawItem(k, certName) {
			t.Errorf("rawItem(%d): renamed outside a Vita package", k)
		}
	}
}

//nolint:cyclop
func TestExtraEntriesPSX(t *testing.T) {
	t.Parallel()

	const contentID = "UP9000-NPUJ01342_00-0000000000000001"

	h := new(header)
	copy(h.Content[:], contentID)

	if e, tail := extraEntries(kindPSX, h, nil, nil); e != nil || tail {
		t.Errorf("no licence: got %v, tail %v, want none", e, tail)
	}

	rif := fakeRIF(rifSize, rifContentID, contentID)

	e, tail := extraEntries(kindPSX, h, nil, rif)
	if tail {
		t.Error("PS1 game returned a tail.bin")
	}

	if len(e) != 2 {
		t.Fatalf("got %d entries, want 2", len(e))
	}

	if e[0].name != pspLicenceDir || !e[0].dir || !e[0].abs {
		t.Errorf("got %+v, want the absolute directory %s", e[0], pspLicenceDir)
	}

	want := pspLicenceDir + "/" + contentID + ".rif"
	if e[1].name != want || e[1].dir || !e[1].abs || !bytes.Equal(e[1].data, rif) {
		t.Errorf("got %q (dir %v, abs %v), want the absolute file %s holding the licence",
			e[1].name, e[1].dir, e[1].abs, want)
	}

	// A PSP game has none, licence or not
	if e, tail := extraEntries(kindPSP, h, nil, rif); e != nil || tail {
		t.Errorf("PSP: got %v, tail %v, want none", e, tail)
	}
}

func TestSequencePSX(t *testing.T) {
	t.Parallel()

	keys := []byte("0123456789abcdef")
	extras := []memEntry{{name: "x", data: []byte("x")}}
	names := []string{psxDocument, psxEBOOT, psxTexture}

	seq := sequence(kindPSX, names, "pspemu/PSP/GAME/SLUS01342", keys, extras)

	type entry struct {
		item int
		name string
		abs  string
	}

	got := make([]entry, len(seq))
	for i, s := range seq {
		got[i] = entry{s.item, s.mem.name, s.abs}
	}

	want := []entry{
		{0, "", ""},
		{-1, psxKeysName, ""},
		{1, "", ""},
		{2, "", "ps1emu/SLUS01342/texture.enc"},
		{-1, "x", ""},
	}

	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	if !bytes.Equal(seq[1].mem.data, keys) || seq[1].mem.dir || seq[1].mem.abs {
		t.Error("KEYS.BIN isn't a file in the game's directory holding the keys")
	}

	// Other packages get no KEYS.BIN and keep their names
	for _, s := range sequence(kindPSP, names, "pspemu/PSP/GAME/ULJS00090", nil, nil) {
		if s.item < 0 || s.abs != "" {
			t.Errorf("PSP: got %+v", s)
		}
	}
}

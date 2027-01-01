// Package vitapkg reads the .pkg files Sony used to distribute games and
// applications for the PS Vita, PSP and PlayStation Mobile, and PS1 Classics,
// from the PlayStation Store. Entries are decrypted, verified and named as
// pkg2zip does.
package vitapkg

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1" //nolint:gosec
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/bodgit/plumbing"
	"github.com/bodgit/vitapkg/internal/ecdsa"
	"github.com/bodgit/vitapkg/internal/sfo"
	"github.com/bodgit/vitapkg/internal/util"
	"github.com/bodgit/vitapkg/internal/zrif"
	"github.com/chmike/cmac-go"
)

//nolint:gochecknoglobals
var (
	// AES keys.
	ps3Key   = util.Must(util.BytesFromHexString(`2E7B71D7C9C9A14EA3221F188828B8F8`))
	pspKey   = util.Must(util.BytesFromHexString(`07F2C68290B50D2C33818D709B60E62B`))
	vita2Key = util.Must(util.BytesFromHexString(`E31A70C9CE1DD72BF3C0622963F2ECCB`))
	vita3Key = util.Must(util.BytesFromHexString(`423ACA3A2BD5649F9686ABAD6FD8801F`))
	vita4Key = util.Must(util.BytesFromHexString(`AF07FD59652527BAF13389668B17D9EA`))
)

var (
	errBadMagic         = errors.New("bad magic")
	errBadExtendedMagic = errors.New("bad extended magic")
	errBadDigest        = errors.New("bad digest")
	errOutOfBounds      = errors.New("value out of bounds")
	errInsecurePath     = errors.New("insecure path")
	errClosed           = errors.New("reader closed")
	errLicence          = errors.New("unusable licence")
	errUnsupported      = errors.New("unsupported package")
)

const (
	// trailerSize is the size of the trailing SHA-1 digest block at the end
	// of the package.
	trailerSize = 32

	// digestSize and itemEntrySize are the sizes of a digest and an itemEntry
	// in the package.
	digestSize    = 0x40
	itemEntrySize = 0x20

	// statSize is the size of the zero-filled stat.bin.
	statSize = 768

	contentTypePSX       = 0x06
	contentTypePSP       = 0x07
	contentTypePSPTheme  = 0x09
	contentTypePSPGo     = 0x0e
	contentTypePSPMini   = 0x0f
	contentTypePSPNeoGeo = 0x10

	contentTypeVitaApp   = 0x15
	contentTypeVitaDLC   = 0x16
	contentTypeVitaPSM   = 0x18
	contentTypeVitaPSM2  = 0x1d
	contentTypeVitaTheme = 0x1f

	// revisionRetail is set in the header revision of a finalized (retail)
	// package; others are debug packages, encrypted differently.
	revisionRetail = 0x8000

	// rifSize is the size of a Vita app or DLC licence, and rifContentID
	// and contentIDSize locate the content ID within it. PSM licences are
	// larger, with the content ID further in.
	rifSize         = 512
	rifContentID    = 0x10
	psmRIFSize      = 1024
	psmRIFContentID = 0x50
	contentIDSize   = 0x30

	// pmSize is the size of the zero-filled RW/System/pm.dat in a PSM.
	pmSize = 1 << 16

	// maxNameSize is the longest item name accepted, as with pkg2zip.
	maxNameSize = 1023

	categoryPatch = "gp"

	// Positions within a content ID such as
	// JP0117-PCSG00972_00-MMXDLC00002ITEMS.
	contentIDSeparator = 6
	titleIDSize        = 9
	dlcIDOffset        = 20

	digsName = "sce_sys/package/digs.bin"
	certName = "sce_sys/package/cert.bin"
	bodyName = "sce_sys/package/body.bin"
	headName = "sce_sys/package/head.bin"
	statName = "sce_sys/package/stat.bin"
	tailName = "sce_sys/package/tail.bin"
	workName = "sce_sys/package/work.bin"

	// A PSM's items are all under psmContents, which pkg2zip extracts to
	// psmRO, apart from a PSM for Unity's psmContents/psmRuntime, extracted
	// to psmRuntime; it also adds a licence and an empty RW tree.
	psmContents    = "contents"
	psmRuntime     = "runtime"
	psmRO          = "RO"
	psmLicenceDir  = "RO/License"
	psmLicenceName = "RO/License/FAKE.rif"
	psmRW          = "RW"
	psmDocuments   = "RW/Documents"
	psmTemp        = "RW/Temp"
	psmSystem      = "RW/System"
	psmContentID   = "RW/System/content_id"
	psmPM          = "RW/System/pm.dat"

	// A PSP package also installs on a PS3; only its items under pspContent
	// are for the PSP, and pkg2zip extracts just those.
	pspContent = "USRDIR/CONTENT"

	// PSP and PS1 titles go under pspEmu/pspDir.
	pspEmu  = "pspemu"
	pspDir  = "PSP"
	pspGame = "GAME"
)

// kind is the kind of package, which decides where pkg2zip extracts it.
type kind int

const (
	kindApp kind = iota
	kindPatch
	kindDLC
	kindPSM
	kindPSP
	kindTheme
	kindPSX
	kindPSPTheme
)

// psp reports whether k is a package for the PSP, which is encrypted
// differently to those for the Vita.
func (k kind) psp() bool {
	return k == kindPSP || k == kindPSX || k == kindPSPTheme
}

// Option configures a Reader.
type Option func(*options)

type options struct {
	zrif     string
	rif      []byte
	bgdlTask uint32
}

// WithZRIF supplies the package's licence as a zRIF string, the form
// NoPayStation and pkg2zip use. The licence is returned as the entry
// sce_sys/package/work.bin, after stat.bin, or for a PSM as
// RO/License/FAKE.rif. NewReader fails if the licence can't be decoded or is
// for a different content ID. Patches don't use a licence. It replaces any
// earlier WithZRIF or WithRIF.
func WithZRIF(zrif string) Option {
	return func(o *options) {
		o.zrif = zrif
		o.rif = nil
	}
}

// WithRIF supplies the package's licence as a RIF, the uncompressed form of
// a zRIF: a work.bin, or for a PSM a FAKE.rif, such as an earlier extraction
// wrote. It is checked and returned as with WithZRIF, and replaces any
// earlier WithZRIF or WithRIF. rif is copied. A nil rif supplies no licence.
func WithRIF(rif []byte) Option {
	return func(o *options) {
		o.rif = bytes.Clone(rif)
		o.zrif = ""
	}
}

// WithBGDLTask sets the number of the background download task a Vita theme
// is extracted to, bgdl/t/<task>/<TITLE_ID>, written as eight hex digits. It
// defaults to 1, as pkg2zip uses when writing a zip; pkg2zip writing to a
// directory picks the first number not already used there. It must not be
// zero. Other packages ignore it.
func WithBGDLTask(task uint32) Option {
	return func(o *options) {
		o.bgdlTask = task
	}
}

// toInt64 converts x to an int64, failing if it is too large.
func toInt64(x uint64, what string) (int64, error) {
	v, ok := util.SafeCast[uint64, int64](x)
	if !ok {
		return 0, fmt.Errorf("%w: %s %d", errOutOfBounds, what, x)
	}

	return v, nil
}

// Header describes an entry in a package.
type Header struct {
	// Name is the slash-separated path of the entry in the pkg2zip layout,
	// for example "app/PCSF00001/eboot.bin". Updates are under
	// patch/<TITLE_ID>, DLC under addcont/<TITLE_ID>/<DLC ID>, PSM titles
	// under psm/<TITLE_ID>, PSP and PS1 titles under pspemu/PSP/GAME/<DISC_ID>
	// and themes under bgdl/t/<task>/<TITLE_ID> (see WithBGDLTask).
	Name string
	// Size is the length of the entry's contents; zero for directories.
	Size int64
	// Mode is fs.ModeDir for directories and a regular file mode otherwise.
	Mode fs.FileMode
}

// Reader provides sequential access to the entries in a package.
//
// Next advances to the next entry, returning io.EOF after the last one, and
// Read reads the contents of the current entry. Entries are the items in the
// package in the order they appear, followed by the synthesised
// sce_sys/package/head.bin, stat.bin, work.bin (only with WithZRIF or
// WithRIF) and tail.bin. digs.bin or cert.bin is returned as
// sce_sys/package/body.bin, still encrypted, as pkg2zip does; a package with
// more than one of them, or one and its own body.bin, isn't supported.
//
// A PSM's items are returned under RO rather than contents, followed by
// RO/License/FAKE.rif (only with WithZRIF or WithRIF), the RW, RW/Documents,
// RW/Temp and RW/System directories, RW/System/content_id and
// RW/System/pm.dat. A PSM for
// Unity's contents/runtime is returned as runtime, beside RO. A PSM has no
// head.bin, stat.bin or tail.bin. A PSM's header and metadata signatures
// aren't checked, as they can't be with the keys available, so its digests
// show it isn't corrupt but not that it came from Sony.
//
// A Vita theme is returned like an app, followed by the background download
// task databases d0.pdb, d1.pdb and an empty f0.pdb in bgdl/t/<task>, the
// directory above its own, before tail.bin.
//
// Debug (non-finalized) packages aren't supported.
//
// A PSP package (including PC Engine, NeoGeo, Minis and PlayStation Go
// titles) only returns its items under USRDIR/CONTENT, moved to the top of
// its directory, as pkg2zip does with its -p option: EBOOT.PBP and any
// CONTENT.DAT, PSP-KEY.EDAT and so on, all still in their PSP encryption.
// The rest of the package is for a PS3 and is skipped. It has no synthesised
// entries. PSP packages have no item table digest, so their items are only
// covered by the whole-package digest.
//
// A PS1 Classic returns just its DOCUMENT.DAT, a synthesised KEYS.BIN and its
// EBOOT.PBP, as pkg2zip does, and any texture.enc as ps1emu/<DISC_ID>/
// texture.enc. With WithZRIF or WithRIF (only for PocketStation games) the
// licence is returned as pspemu/PSP/LICENSE/<CONTENT_ID>.rif.
//
// PSP and PS1 games are named after the DISC_ID in the PARAM.SFO of their
// first EBOOT.PBP, PBOOT.PBP or PARAM.PBP, as pkg2zip does, or if there is
// none their title ID.
//
// The SHA-1 digest of the whole package is checked when the end of the
// package is reached: on reading the end of tail.bin, or calling Next past
// it, or for a PSM on the call to Next after the last entry. An error there
// means the package is corrupt, so callers should not treat the entries as
// valid until Next has returned io.EOF.
//
// Close releases the reader without reading the rest of the package; it does
// not close the underlying io.Reader.
type Reader interface {
	io.ReadCloser
	Next() (*Header, error)
}

type reader struct {
	src io.Reader              // the package
	h   hash.Hash              // SHA-1 of everything before the trailer
	wc  *plumbing.WriteCounter // bytes read from src
	r   io.Reader              // src, also feeding h and wc

	hdr      *header
	block    cipher.Block // the package key
	ps3Block cipher.Block // the PS3 key for some PSP items, otherwise nil
	kind     kind
	prefix   string
	items    []itemEntry
	names    []string
	seq      []seqEntry // the entries Next returns, before any tail.bin
	sigErr   error      // bad header or metadata signature, if any
	tail     bool       // whether the tail is returned as tail.bin

	// Reading ahead, for a PSP or PS1 game's PBP: ra and base if the package
	// can be read at an offset, otherwise ahead holds what has been read
	// ahead of the current position from raw, the hashed package
	ra    io.ReaderAt
	base  int64
	raw   io.Reader
	ahead []byte

	next   int          // index of the next entry Next returns
	cur    io.Reader    // contents of the current entry, nil if none
	drain  func() error // skips the unread remainder of the current entry
	err    error        // sticky error, including io.EOF once finished
	closed bool
}

// seqEntry is an entry Next returns: an item, or if item is negative mem.
type seqEntry struct {
	item int
	mem  memEntry
	abs  string // for an item, its full name if not within the prefix
}

// memEntry is a directory, or a file whose contents are held in memory.
type memEntry struct {
	name string
	data []byte
	dir  bool
	abs  bool // name is the full name rather than within the prefix
}

// exactReader reads exactly n bytes from r, returning io.ErrUnexpectedEOF if
// r ends early.
type exactReader struct {
	r io.Reader
	n int64
}

func (e *exactReader) Read(p []byte) (int, error) {
	if e.n <= 0 {
		return 0, io.EOF
	}

	if int64(len(p)) > e.n {
		p = p[:e.n]
	}

	n, err := e.r.Read(p)
	e.n -= int64(n)

	if errors.Is(err, io.EOF) && e.n > 0 {
		err = io.ErrUnexpectedEOF
	}

	return n, err
}

// tailReader reads the tail of the package: the hashed body, then the
// trailer straight from the package. Once the trailer has been read it
// checks the whole-package SHA-1 before reporting io.EOF.
type tailReader struct {
	body    io.Reader
	src     io.Reader
	h       hash.Hash
	trailer [trailerSize]byte
	n       int
}

func (t *tailReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if n, err := t.body.Read(p); n > 0 || !errors.Is(err, io.EOF) {
		return n, err //nolint:wrapcheck // from the package itself
	}

	if t.n < trailerSize {
		n, err := t.src.Read(p[:min(len(p), trailerSize-t.n)])
		copy(t.trailer[t.n:], p[:n])
		t.n += n

		if errors.Is(err, io.EOF) {
			if t.n < trailerSize {
				return n, io.ErrUnexpectedEOF
			}

			// Defer io.EOF until the digest has been checked
			err = nil
		}

		return n, err
	}

	if !bytes.Equal(t.trailer[:sha1.Size], t.h.Sum(nil)) {
		return 0, fmt.Errorf("%w: package SHA-1", errBadDigest)
	}

	return 0, io.EOF
}

// discard reads and verifies what is left.
func (t *tailReader) discard() error {
	if _, err := io.Copy(io.Discard, t); err != nil {
		return fmt.Errorf("skipping tail: %w", err)
	}

	return nil
}

func (r *reader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, errClosed
	}

	if r.err != nil {
		return 0, r.err
	}

	if r.cur == nil {
		return 0, io.EOF
	}

	n, err := r.cur.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.err = err
	}

	return n, err //nolint:wrapcheck // io.EOF must be returned as it is
}

func (r *reader) Close() error {
	r.closed = true
	r.cur, r.drain = nil, nil
	r.items, r.names, r.seq, r.ahead = nil, nil, nil, nil

	return nil
}

func (r *reader) Next() (*Header, error) {
	if r.closed {
		return nil, errClosed
	}

	if r.err != nil {
		return nil, r.err
	}

	hdr, err := r.advance()
	if err != nil {
		r.err = err
		r.cur, r.drain = nil, nil

		return nil, err
	}

	return hdr, nil
}

func (r *reader) advance() (*Header, error) {
	if r.drain != nil {
		if err := r.drain(); err != nil {
			return nil, err
		}
	}

	r.cur, r.drain = nil, nil

	i := r.next
	r.next++

	switch n := len(r.seq); {
	case i < n && r.seq[i].item >= 0:
		return r.nextItem(&r.seq[i])
	case i < n:
		return r.nextMem(&r.seq[i].mem), nil
	case i == n && r.tail:
		return r.nextTail()
	case i == n:
		return nil, r.finish()
	default:
		return nil, io.EOF
	}
}

// nextMem returns an entry held in memory.
func (r *reader) nextMem(e *memEntry) *Header {
	var hdr *Header
	if e.dir {
		hdr = r.dirHeader(e.name)
	} else {
		r.cur = bytes.NewReader(e.data)
		hdr = r.fileHeader(e.name, int64(len(e.data)))
	}

	if e.abs {
		hdr.Name = e.name
	}

	e.data = nil // Released once read

	return hdr
}

// finish reads and verifies the tail without returning it. It returns io.EOF
// if the package is valid.
func (r *reader) finish() error {
	t, _, err := r.tailReader()
	if err != nil {
		return err
	}

	if err := t.discard(); err != nil {
		return err
	}

	return io.EOF
}

func (r *reader) fileHeader(name string, size int64) *Header {
	return &Header{Name: path.Join(r.prefix, name), Size: size, Mode: 0o644}
}

func (r *reader) dirHeader(name string) *Header {
	return &Header{Name: path.Join(r.prefix, name), Mode: fs.ModeDir | 0o755}
}

// skipTo discards bytes up to offset within the data area.
func (r *reader) skipTo(offset uint64, name string) error {
	pos := r.wc.Count() - r.hdr.DataOffset
	if offset < pos {
		return fmt.Errorf("%w: %s at offset %d is before current position %d", errOutOfBounds, name, offset, pos)
	}

	gap, err := toInt64(offset-pos, "gap")
	if err != nil {
		return err
	}

	return discard(r.r, gap, "gap")
}

func (r *reader) nextItem(s *seqEntry) (*Header, error) {
	e := &r.items[s.item]
	name := r.names[s.item]

	if e.isDir() {
		return r.dirHeader(name), nil
	}

	// Sizes and offsets were bounds checked in NewReader
	size, err := toInt64(e.DataSize, "item size")
	if err != nil {
		return nil, err
	}

	if size > 0 {
		if err := r.skipTo(e.DataOffset, name); err != nil {
			return nil, err
		}
	}

	src := r.r

	if rawItem(r.kind, name) {
		// Copied as-is (encrypted)
		name = bodyName
	} else {
		// Position the keystream from the item's offset rather than relying
		// on every preceding byte having been read through the stream
		src = &cipher.StreamReader{S: newCTRAt(r.itemBlock(e), r.hdr.DataRiv[:], e.DataOffset), R: r.r}
	}

	er := &exactReader{r: src, n: size}
	r.cur = er

	// Skip the remainder as raw ciphertext rather than decrypting it
	r.drain = func() error {
		if err := discard(r.r, er.n, name); err != nil {
			return err
		}

		er.n = 0

		return nil
	}

	hdr := r.fileHeader(name, size)
	if s.abs != "" {
		hdr.Name = s.abs
	}

	return hdr, nil
}

// tailReader skips the rest of the data area and returns a reader for the
// tail, which checks the whole-package digest, and the tail's size.
func (r *reader) tailReader() (*tailReader, int64, error) {
	// Skip any of the data area not covered by an item
	if err := r.skipTo(r.hdr.DataSize, "end of data"); err != nil {
		return nil, 0, err
	}

	// Both safe from underflow: NewReader bounds the data area by TotalSize-trailerSize
	end := r.hdr.DataOffset + r.hdr.DataSize

	body, err := toInt64(r.hdr.TotalSize-trailerSize-end, "tail size")
	if err != nil {
		return nil, 0, err
	}

	return &tailReader{body: &exactReader{r: r.r, n: body}, src: r.src, h: r.h}, body + trailerSize, nil
}

func (r *reader) nextTail() (*Header, error) {
	t, size, err := r.tailReader()
	if err != nil {
		return nil, err
	}

	r.cur = t
	r.drain = t.discard

	return r.fileHeader(tailName, size), nil
}

// verifySignature checks d against the SHA-1 and CMAC of the data it signs.
func verifySignature(sum, mac []byte, d *digest) bool {
	return bytes.Equal(sum[sha1.Size-len(d.SHA1Hash):], d.SHA1Hash[:]) &&
		bytes.Equal(mac, d.CMACHash[:]) &&
		ecdsa.Verify(sum, d.NpDrmSignature[:])
}

// readError adds what was being done to an error from reading the package. The
// package ending early is always io.ErrUnexpectedEOF, as Next returning io.EOF
// means the whole package has been read and is valid.
func readError(what string, err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}

	return fmt.Errorf("%s: %w", what, err)
}

// discard skips the next n bytes of r, which hold what.
func discard(r io.Reader, n int64, what string) error {
	if _, err := io.CopyN(io.Discard, r, n); err != nil {
		return readError("skipping "+what, err)
	}

	return nil
}

// readStruct reads the big-endian v, which is what, from r.
func readStruct(r io.Reader, v any, what string) error {
	if err := binary.Read(r, binary.BigEndian, v); err != nil {
		return readError("reading "+what, err)
	}

	return nil
}

func newCipher(key []byte) (cipher.Block, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating cipher: %w", err)
	}

	return b, nil
}

func newCMAC() (hash.Hash, error) {
	cm, err := cmac.New(aes.NewCipher, ps3Key)
	if err != nil {
		return nil, fmt.Errorf("creating CMAC: %w", err)
	}

	return cm, nil
}

// readHeader reads the package header. A bad signature is recorded in
// r.sigErr rather than returned, as whether it matters depends on the content
// type, which isn't known until the metadata has been read.
func (r *reader) readHeader() (*header, error) {
	cm, err := newCMAC()
	if err != nil {
		return nil, err
	}

	h := new(header)
	if err := readStruct(io.TeeReader(r.r, cm), h, "header"); err != nil {
		return nil, err
	}

	if h.Magic != magic {
		return nil, errBadMagic
	}

	if h.PkgType != pkgPSP {
		return nil, fmt.Errorf("%w: pkg type %d", errUnsupported, h.PkgType)
	}

	if h.Revision&revisionRetail == 0 {
		return nil, fmt.Errorf("%w: debug package, revision %#04x", errUnsupported, h.Revision)
	}

	b := r.h.Sum(nil)

	d := new(digest)
	if err := readStruct(r.r, d, "header digest"); err != nil {
		return nil, err
	}

	if !verifySignature(b, cm.Sum(nil), d) {
		r.sigErr = fmt.Errorf("%w: header signature", errBadDigest)
	}

	return h, nil
}

// checkBounds checks the data area and the trailer fit within the package,
// without overflowing.
func (h *header) checkBounds() error {
	if h.TotalSize < trailerSize || h.DataSize > h.TotalSize-trailerSize ||
		h.DataOffset > h.TotalSize-trailerSize-h.DataSize {
		return fmt.Errorf("%w: data offset %d, data size %d, total size %d",
			errOutOfBounds, h.DataOffset, h.DataSize, h.TotalSize)
	}

	return nil
}

func (r *reader) readExtendedHeader() (*extendedHeader, error) {
	eh := new(extendedHeader)
	if err := readStruct(r.r, eh, "extended header"); err != nil {
		return nil, err
	}

	if eh.Magic != extendedMagic {
		return nil, errBadExtendedMagic
	}

	if err := discard(r.r, int64(eh.ExtDataSize), "extended header signature"); err != nil {
		return nil, err
	}

	return eh, nil
}

// metadata is what the metadata area says about the package.
type metadata struct {
	contentType uint32
	items       *itemEntries // nil if there is no record of the item table
	params      sfo.SFO
	sections    []metadataSection
}

// metadataSection is a part of the package the metadata refers to, between the
// metadata area and the data.
type metadataSection struct {
	offset uint32
	fn     func(io.Reader) error
}

func (m *metadata) addSection(offset uint32, fn func(io.Reader) error) {
	m.sections = append(m.sections, metadataSection{offset: offset, fn: fn})
}

func readParamsSFO(size int64, digest []byte, params sfo.SFO) func(io.Reader) error {
	return func(r io.Reader) error {
		h := sha256.New()

		buf := new(bytes.Buffer)
		if _, err := io.CopyN(io.MultiWriter(buf, h), r, size); err != nil {
			return readError("reading param.sfo", err)
		}

		if err := params.UnmarshalBinary(buf.Bytes()); err != nil {
			return fmt.Errorf("param.sfo: %w", err)
		}

		if !bytes.Equal(digest, h.Sum(nil)) {
			return fmt.Errorf("%w: param.sfo", errBadDigest)
		}

		return nil
	}
}

func skipWithDigest(what string, skip int64, digest []byte) func(io.Reader) error {
	return func(r io.Reader) error {
		h := sha256.New()

		if err := discard(io.TeeReader(r, h), skip, what); err != nil {
			return err
		}

		if !bytes.Equal(digest, h.Sum(nil)) {
			return fmt.Errorf("%w: %s", errBadDigest, what)
		}

		return nil
	}
}

// readRecord reads the next metadata record.
func (m *metadata) readRecord(r io.Reader) error {
	mh := new(metadataHeader)
	if err := readStruct(r, mh, "metadata record"); err != nil {
		return err
	}

	switch mh.Type {
	case metadataContentType:
		return readStruct(r, &m.contentType, "content type")
	case metadataItemEntries:
		m.items = new(itemEntries)

		return readStruct(r, m.items, "item table record")
	case metadataParamSFO:
		si := new(sfoInfo)
		if err := readStruct(r, si, "param.sfo record"); err != nil {
			return err
		}

		m.addSection(si.Offset, readParamsSFO(int64(si.Size), si.Digest[:], m.params))

		return nil
	case metadataUnknownInfo, metadataEntiretyInfo, metadataSelfInfo:
		return m.readInfo(r, mh.Type)
	default:
		return discard(r, int64(mh.Size), "metadata record")
	}
}

// readInfo reads a record of a section that is only checked against its
// digest.
func (m *metadata) readInfo(r io.Reader, recordType uint32) error {
	switch recordType {
	case metadataUnknownInfo:
		ui := new(unknownInfo)
		if err := readStruct(r, ui, "unknown info record"); err != nil {
			return err
		}

		m.addSection(ui.Offset, skipWithDigest("unknown info", int64(ui.Size), ui.Digest[:]))
	case metadataEntiretyInfo:
		ei := new(entiretyInfo)
		if err := readStruct(r, ei, "entirety info record"); err != nil {
			return err
		}

		m.addSection(ei.Offset, skipWithDigest("entirety info", int64(ei.Size), ei.Digest[:]))
	case metadataSelfInfo:
		si := new(selfInfo)
		if err := readStruct(r, si, "self info record"); err != nil {
			return err
		}

		m.addSection(si.Offset, skipWithDigest("self info", int64(si.Size), si.Digest[:]))
	}

	return nil
}

// readMetadata reads the metadata records and their digest, which is the last
// part of the metadata area and also covers any padding after the records,
// then the sections they refer to.
func (r *reader) readMetadata(eh *extendedHeader) (*metadata, error) {
	if pos := r.wc.Count(); pos != uint64(r.hdr.MetadataOffset) {
		return nil, fmt.Errorf("%w: metadata at offset %d, expected %d", errOutOfBounds, r.hdr.MetadataOffset, pos)
	}

	// The metadata area ends with its digest and lies before the data
	end := uint64(r.hdr.MetadataOffset) + uint64(r.hdr.MetadataSize)
	if r.hdr.MetadataSize < digestSize || end > r.hdr.DataOffset {
		return nil, fmt.Errorf("%w: metadata size %d", errOutOfBounds, r.hdr.MetadataSize)
	}

	m := &metadata{params: make(sfo.SFO)}

	// The extended header's signatures; an offset of 0 means there is none,
	// as for the full header signature in PSP packages
	for _, offset := range []uint32{eh.MetadataHeaderHMACOffset, eh.FullHeaderHMACOffset} {
		if offset != 0 {
			m.addSection(offset, func(r io.Reader) error {
				return discard(r, int64(eh.ExtDataSize), "metadata signature")
			})
		}
	}

	if err := r.readRecords(m, end-digestSize); err != nil {
		return nil, err
	}

	if err := r.readSections(m.sections); err != nil {
		return nil, err
	}

	return m, nil
}

// readRecords reads the metadata records and the digest after them at offset
// end. Like readHeader it records a bad signature in r.sigErr.
func (r *reader) readRecords(m *metadata, end uint64) error {
	cm, err := newCMAC()
	if err != nil {
		return err
	}

	h := sha1.New() //nolint:gosec
	tr := io.TeeReader(r.r, io.MultiWriter(h, cm))

	for range r.hdr.MetadataCount {
		if err := m.readRecord(tr); err != nil {
			return err
		}
	}

	pos := r.wc.Count()
	if pos > end {
		return fmt.Errorf("%w: metadata records end at %d, after digest at %d", errOutOfBounds, pos, end)
	}

	padding, err := toInt64(end-pos, "metadata padding")
	if err != nil {
		return err
	}

	if err := discard(tr, padding, "metadata padding"); err != nil {
		return err
	}

	d := new(digest)
	if err := readStruct(r.r, d, "metadata digest"); err != nil {
		return err
	}

	if !verifySignature(h.Sum(nil), cm.Sum(nil), d) && r.sigErr == nil {
		r.sigErr = fmt.Errorf("%w: metadata signature", errBadDigest)
	}

	return nil
}

// readSections reads the sections in the order they are in the package.
func (r *reader) readSections(sections []metadataSection) error {
	slices.SortFunc(sections, func(x, y metadataSection) int {
		return cmp.Compare(x.offset, y.offset)
	})

	for _, s := range sections {
		pos := r.wc.Count()
		if pos > uint64(s.offset) {
			return fmt.Errorf("%w: metadata section at offset %d is before current position %d",
				errOutOfBounds, s.offset, pos)
		}

		gap, err := toInt64(uint64(s.offset)-pos, "gap")
		if err != nil {
			return err
		}

		if err := discard(r.r, gap, "gap"); err != nil {
			return err
		}

		if err := s.fn(r.r); err != nil {
			return err
		}
	}

	return nil
}

// itemBlock returns the cipher for an item's name and data. PSP packages
// encrypt some items with the PSP key and the rest with the PS3 key; every
// other package uses one key throughout.
func (r *reader) itemBlock(e *itemEntry) cipher.Block {
	if r.ps3Block == nil || e.Flags>>itemKeyShift == itemKeyPSP {
		return r.block
	}

	return r.ps3Block
}

// tableReader reads the item table at the start of the data area: the entries,
// then each filename at its offset. The table must fit within limit bytes. If
// digest is non-nil it is the SHA-256 of the decrypted table, which then runs
// to limit; such tables use a single key.
type tableReader struct {
	*reader

	limit  uint64
	digest []byte
	h      hash.Hash
}

// pos returns the current position in the data area.
func (t *tableReader) pos() uint64 {
	return t.wc.Count() - t.hdr.DataOffset
}

// decrypt reads n bytes at the current position, decrypted with b and added to
// the digest.
func (t *tableReader) decrypt(b cipher.Block, n uint64, w io.Writer) error {
	sr := &cipher.StreamReader{S: newCTRAt(b, t.hdr.DataRiv[:], t.pos()), R: t.r}

	m, err := toInt64(n, "item table")
	if err != nil {
		return err
	}

	if _, err := io.CopyN(io.MultiWriter(w, t.h), sr, m); err != nil {
		return readError("reading item table", err)
	}

	return nil
}

func (t *tableReader) readEntries() ([]itemEntry, error) {
	count := t.hdr.ItemCount
	if uint64(count)*itemEntrySize > t.limit {
		return nil, fmt.Errorf("%w: item count %d", errOutOfBounds, count)
	}

	// Grown as the entries are read, so a bogus count can't force a large
	// allocation before the data runs out
	var entries []itemEntry

	for range count {
		buf := new(bytes.Buffer)
		if err := t.decrypt(t.block, itemEntrySize, buf); err != nil {
			return nil, err
		}

		var e itemEntry
		if err := readStruct(buf, &e, "item entry"); err != nil {
			return nil, err
		}

		entries = append(entries, e)
	}

	return entries, nil
}

func (t *tableReader) readName(e *itemEntry) (string, error) {
	if e.FilenameSize > maxNameSize {
		return "", fmt.Errorf("%w: filename size %d", errOutOfBounds, e.FilenameSize)
	}

	pos, off := t.pos(), uint64(e.FilenameOffset)

	// Round up to the next whole multiple of 16 bytes (AES block size)
	padded := (uint64(e.FilenameSize) + aes.BlockSize - 1) &^ (aes.BlockSize - 1)

	if off < pos || off+padded > t.limit {
		return "", fmt.Errorf("%w: filename at offset %d, size %d", errOutOfBounds, off, e.FilenameSize)
	}

	// Any gap is only needed for the digest
	if err := t.decrypt(t.block, off-pos, io.Discard); err != nil {
		return "", err
	}

	buf := new(bytes.Buffer)
	if err := t.decrypt(t.itemBlock(e), padded, buf); err != nil {
		return "", err
	}

	return string(buf.Bytes()[:e.FilenameSize]), nil
}

func (t *tableReader) read() ([]itemEntry, []string, error) {
	entries, err := t.readEntries()
	if err != nil {
		return nil, nil, err
	}

	// Filenames are read in offset order, as the package is read sequentially
	order := make([]int, len(entries))
	for i := range order {
		order[i] = i
	}

	slices.SortStableFunc(order, func(i, j int) int {
		return cmp.Compare(entries[i].FilenameOffset, entries[j].FilenameOffset)
	})

	names := make([]string, len(entries))

	for _, i := range order {
		if names[i], err = t.readName(&entries[i]); err != nil {
			return nil, nil, err
		}
	}

	if t.digest == nil {
		return entries, names, nil
	}

	// The digest covers the whole table
	if err := t.decrypt(t.block, t.limit-t.pos(), io.Discard); err != nil {
		return nil, nil, err
	}

	if !bytes.Equal(t.digest, t.h.Sum(nil)) {
		return nil, nil, fmt.Errorf("%w: item table", errBadDigest)
	}

	return entries, names, nil
}

// readItems reads and decrypts the item table. PSP packages have no record of
// its size or digest, so it is bounded by the data area and only covered by the
// whole-package digest.
func (r *reader) readItems(items *itemEntries) ([]itemEntry, []string, error) {
	t := &tableReader{reader: r, limit: r.hdr.DataSize, h: sha256.New()}

	switch {
	case items != nil:
		if items.Offset != 0 {
			return nil, nil, fmt.Errorf("%w: item table at offset %d", errOutOfBounds, items.Offset)
		}

		if uint64(items.Size) > r.hdr.DataSize {
			return nil, nil, fmt.Errorf("%w: item table size %d", errOutOfBounds, items.Size)
		}

		t.limit, t.digest = uint64(items.Size), items.Digest[:]
	case !r.kind.psp():
		return nil, nil, fmt.Errorf("%w: no record of the item table", errUnsupported)
	}

	return t.read()
}

// identify returns the kind of package, and the title ID of an app or the
// title of a theme.
func (m *metadata) identify() (kind, string, error) {
	var title, category string

	switch m.contentType {
	case contentTypeVitaApp, contentTypeVitaDLC:
		var ok bool
		if title, ok = sfo.Get[string](m.params, "TITLE_ID"); !ok {
			return 0, "", fmt.Errorf("%w: no title ID", errUnsupported)
		}

		category, _ = sfo.Get[string](m.params, "CATEGORY")
	case contentTypeVitaTheme:
		// The title ID comes from the content ID, as with pkg2zip; the title
		// is only used in the task databases
		var ok bool
		if title, ok = sfo.Get[string](m.params, "STITLE"); !ok {
			title, _ = sfo.Get[string](m.params, "TITLE")
		}
	case contentTypeVitaPSM, contentTypeVitaPSM2, contentTypePSX,
		contentTypePSP, contentTypePSPTheme, contentTypePSPGo, contentTypePSPMini, contentTypePSPNeoGeo:
		// No param.sfo in the metadata; the title ID comes from the content ID
	default:
		return 0, "", fmt.Errorf("%w: content type %#x", errUnsupported, m.contentType)
	}

	return packageKind(m.contentType, category), title, nil
}

// readPreamble reads everything up to the end of the item table, and returns
// the title ID of an app or the title of a theme.
func (r *reader) readPreamble() (string, error) {
	var err error
	if r.hdr, err = r.readHeader(); err != nil {
		return "", err
	}

	if err := r.hdr.checkBounds(); err != nil {
		return "", err
	}

	eh, err := r.readExtendedHeader()
	if err != nil {
		return "", err
	}

	m, err := r.readMetadata(eh)
	if err != nil {
		return "", err
	}

	var title string
	if r.kind, title, err = m.identify(); err != nil {
		return "", err
	}

	// PSM packages are signed differently, so their header and metadata
	// signatures can't be checked, as with pkg2zip; the item table, section
	// and whole-package digests still are
	if r.sigErr != nil && r.kind != kindPSM {
		return "", r.sigErr
	}

	if err := r.skipPadding(); err != nil {
		return "", err
	}

	return title, r.initItems(m.items, eh.PkgKeyID&pkgKeyTypeMask)
}

// initItems sets up the package's ciphers and reads its item table.
func (r *reader) initItems(table *itemEntries, keyType uint32) error {
	if err := r.initKeys(r.kind, keyType); err != nil {
		return err
	}

	items, names, err := r.readItems(table)
	if err != nil {
		return err
	}

	r.items, r.names, err = validateItems(r.hdr, items, names, r.kind)

	return err
}

// skipPadding skips to the data area. The last metadata section can be
// followed by padding (for example to a 16-byte boundary in DLC packages); it
// is still covered by the whole-package digest.
func (r *reader) skipPadding() error {
	pos := r.wc.Count()
	if pos > r.hdr.DataOffset {
		return fmt.Errorf("%w: data at offset %d is before end of metadata %d", errOutOfBounds, r.hdr.DataOffset, pos)
	}

	padding, err := toInt64(r.hdr.DataOffset-pos, "padding")
	if err != nil {
		return err
	}

	return discard(r.r, padding, "padding")
}

// licence returns the licence in o, or nil if there is none.
func (o *options) licence(h *header, k kind) ([]byte, error) {
	switch {
	case o.zrif != "":
		return decodeLicence(o.zrif, h, k)
	case o.rif != nil:
		return checkLicence(o.rif, h, k)
	}

	return nil, nil
}

// initSequence works out the entries Next returns. title is from readPreamble,
// and head is everything up to the end of the item table.
func (r *reader) initSequence(o *options, title string, head []byte) error {
	// A PSP or PS1 game is named after the disc ID in its PBP, as with
	// pkg2zip, which is read ahead of the entries before it
	var (
		psxKeys []byte
		err     error
	)

	if r.kind == kindPSP || r.kind == kindPSX {
		if title, psxKeys, err = r.readPBP(r.kind); err != nil {
			return err
		}
	}

	r.replayAhead()

	contentID := string(cString(r.hdr.Content[:contentIDSize]))

	r.prefix, err = outputPrefix(r.kind, title, contentID, o.bgdlTask)
	if err != nil {
		return err
	}

	rif, err := o.licence(r.hdr, r.kind)
	if err != nil {
		return err
	}

	extras, tail := extraEntries(r.kind, r.hdr, head, rif)
	r.tail = tail

	if r.kind == kindTheme {
		extras = append(extras, themeEntries(o.bgdlTask, title, contentID)...)
	}

	r.seq = sequence(r.kind, r.names, r.prefix, psxKeys, extras)

	return nil
}

// NewReader verifies the headers and metadata of the package read from r
// and decrypts its item table, returning a Reader positioned before the first
// entry. r is read sequentially and never seeked.
//
// A PSP or PS1 game's PBP is read before any entry is returned, to name its
// directory. If r is an io.ReaderAt and an io.Seeker, such as an *os.File, it
// is read at its offset from r's current position, which must be the start
// of the package; otherwise everything before it, up to 64 MiB, is held in
// memory until it is returned.
func NewReader(r io.Reader, opts ...Option) (Reader, error) {
	o := &options{bgdlTask: defaultBGDLTask}
	for _, opt := range opts {
		opt(o)
	}

	if o.bgdlTask == 0 {
		return nil, fmt.Errorf("%w: bgdl task 0", errOutOfBounds)
	}

	nr := &reader{
		src: r,
		h:   sha1.New(), //nolint:gosec
		wc:  new(plumbing.WriteCounter),
	}

	// A package that can be read at an offset needn't be read ahead
	if ra, ok := r.(interface {
		io.ReaderAt
		io.Seeker
	}); ok {
		if base, err := ra.Seek(0, io.SeekCurrent); err == nil {
			nr.ra, nr.base = ra, base
		}
	}

	// head.bin is everything up to the end of the item table
	head := new(bytes.Buffer)
	nr.r = io.TeeReader(r, io.MultiWriter(nr.h, nr.wc, head))

	title, err := nr.readPreamble()
	if err != nil {
		return nil, err
	}

	nr.raw = io.TeeReader(r, nr.h)
	nr.r = io.TeeReader(nr.raw, nr.wc)

	if err := nr.initSequence(o, title, head.Bytes()); err != nil {
		return nil, err
	}

	return nr, nil
}

// sequence returns the entries Next returns before any tail.bin: the items
// with the given names, with a PS1 game's KEYS.BIN before its EBOOT.PBP and
// its texture.enc moved out of prefix, then extras.
func sequence(k kind, names []string, prefix string, psxKeys []byte, extras []memEntry) []seqEntry {
	seq := make([]seqEntry, 0, len(names)+len(extras)+1)

	for i, n := range names {
		s := seqEntry{item: i}

		if k == kindPSX {
			switch n {
			case psxEBOOT:
				seq = append(seq, seqEntry{item: -1, mem: memEntry{name: psxKeysName, data: psxKeys}})
			case psxTexture:
				// pkg2zip puts this outside the game's directory
				s.abs = path.Join(psxTextureDir, path.Base(prefix), psxTexture)
			}
		}

		seq = append(seq, s)
	}

	for _, e := range extras {
		seq = append(seq, seqEntry{item: -1, mem: e})
	}

	return seq
}

// findItem returns the first file whose name ok accepts, and its name, or nil.
func (r *reader) findItem(ok func(string) bool) (*itemEntry, string) {
	for i, n := range r.names {
		if e := &r.items[i]; !e.isDir() && ok(n) {
			return e, n
		}
	}

	return nil, ""
}

// readPBP returns the disc ID of a PSP or PS1 game, from the first EBOOT.PBP,
// PBOOT.PBP or PARAM.PBP, empty if there's none, and for a PS1 game its
// KEYS.BIN.
func (r *reader) readPBP(k kind) (string, []byte, error) {
	var id string

	// The PBPs pkg2zip reads the disc ID from
	e, name := r.findItem(func(n string) bool {
		return n == "EBOOT.PBP" || n == "PBOOT.PBP" || n == "PARAM.PBP"
	})
	if e != nil {
		var err error
		if id, err = r.pbpDiscID(e); err != nil {
			return "", nil, fmt.Errorf("%s: %w", name, err)
		}
	}

	if k != kindPSX {
		return id, nil, nil
	}

	e, name = r.findItem(func(n string) bool { return n == psxEBOOT })
	if e == nil {
		return "", nil, fmt.Errorf("%w: PS1 package has no %s", errUnsupported, psxEBOOT)
	}

	keys, err := r.psxKeys(e)
	if err != nil {
		return "", nil, fmt.Errorf("%s: %w", name, err)
	}

	return id, keys, nil
}

// initKeys sets up the package's ciphers from its key type, which must suit
// its kind.
func (r *reader) initKeys(k kind, keyType uint32) error {
	var err error

	if k.psp() {
		// The PSP key is used directly, with the PS3 key for some items
		if keyType != 1 {
			return fmt.Errorf("%w: key type %d for a PSP package", errUnsupported, keyType)
		}

		if r.block, err = newCipher(pspKey); err != nil {
			return err
		}

		r.ps3Block, err = newCipher(ps3Key)

		return err
	}

	var vitaKey []byte

	switch keyType {
	case 2:
		vitaKey = vita2Key
	case 3:
		vitaKey = vita3Key
	case 4:
		vitaKey = vita4Key
	default:
		return fmt.Errorf("%w: key type %d", errUnsupported, keyType)
	}

	kc, err := newCipher(vitaKey)
	if err != nil {
		return err
	}

	// The package key is the IV encrypted with the platform key
	key := make([]byte, aes.BlockSize)
	kc.Encrypt(key, r.hdr.DataRiv[:])

	r.block, err = newCipher(key)

	return err
}

// pathElement reports whether s can be used as a single directory name
// without escaping its parent.
func pathElement(s string) bool {
	return fs.ValidPath(s) && s != "." && !strings.ContainsAny(s, `/\`)
}

// packageKind returns the kind of package from its content type and, for an
// app, its category. The content type must be one NewReader supports.
func packageKind(contentType uint32, category string) kind {
	switch contentType {
	case contentTypeVitaDLC:
		return kindDLC
	case contentTypeVitaPSM, contentTypeVitaPSM2:
		return kindPSM
	case contentTypePSP, contentTypePSPGo, contentTypePSPMini, contentTypePSPNeoGeo:
		return kindPSP
	case contentTypePSPTheme:
		return kindPSPTheme
	case contentTypePSX:
		return kindPSX
	case contentTypeVitaTheme:
		return kindTheme
	}

	// Patches have the app content type and are told apart by category
	if category == categoryPatch {
		return kindPatch
	}

	return kindApp
}

// contentTitleID returns the title ID from a content ID, which is laid out as
// XXYYYY-TTTTTTTTT_00-IIIIIIIIIIIIIIII.
func contentTitleID(contentID string) (string, error) {
	if len(contentID) < contentIDSeparator+1+titleIDSize || contentID[contentIDSeparator] != '-' {
		return "", fmt.Errorf("%w: content ID %q", errInsecurePath, contentID)
	}

	return contentID[contentIDSeparator+1 : contentIDSeparator+1+titleIDSize], nil
}

// outputPrefix returns the directory pkg2zip extracts the package to, task
// being the background download task for a theme. Its parts come from the
// package, so each must be a single path element.
func outputPrefix(k kind, title, contentID string, task uint32) (string, error) {
	parts, err := outputParts(k, title, contentID)
	if err != nil {
		return "", err
	}

	for _, p := range parts {
		if !pathElement(p) {
			return "", fmt.Errorf("%w: output directory %q", errInsecurePath, p)
		}
	}

	if k == kindTheme {
		return path.Join(bgdlTasks, bgdlTaskDir(task), path.Join(parts...)), nil
	}

	return path.Join(parts...), nil
}

// outputParts returns the elements of a package's directory, for a theme
// within its task's.
func outputParts(k kind, title, contentID string) ([]string, error) {
	switch k {
	case kindApp:
		return []string{"app", title}, nil
	case kindPatch:
		return []string{"patch", title}, nil
	case kindPSPTheme:
		return []string{pspEmu, pspDir, "THEME"}, nil
	case kindPSP, kindPSX:
		// title is the disc ID from the game's PBP, if it has one
		if title != "" {
			return []string{pspEmu, pspDir, pspGame, title}, nil
		}
	case kindDLC, kindPSM, kindTheme:
	}

	return contentParts(k, contentID)
}

// contentParts is outputParts for a package named after its content ID.
func contentParts(k kind, contentID string) ([]string, error) {
	id, err := contentTitleID(contentID)
	if err != nil {
		return nil, err
	}

	switch k {
	case kindDLC:
		// pkg2zip uses addcont/TTTTTTTTT/IIIIIIIIIIIIIIII
		if len(contentID) <= dlcIDOffset {
			return nil, fmt.Errorf("%w: DLC content ID %q", errInsecurePath, contentID)
		}

		return []string{"addcont", id, contentID[dlcIDOffset:]}, nil
	case kindPSM:
		return []string{"psm", id}, nil
	case kindPSP, kindPSX:
		return []string{pspEmu, pspDir, pspGame, id}, nil
	case kindApp, kindPatch, kindPSPTheme, kindTheme:
	}

	return []string{id}, nil
}

// decodeLicence decodes the zRIF s and checks it is a licence for the
// package, as pkg2zip does.
func decodeLicence(s string, h *header, k kind) ([]byte, error) {
	rif, err := zrif.Decode(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errLicence, err)
	}

	return checkLicence(rif, h, k)
}

// checkLicence checks rif is a licence for the package, as pkg2zip does.
func checkLicence(rif []byte, h *header, k kind) ([]byte, error) {
	size, offset := rifSize, rifContentID

	switch k {
	case kindApp, kindDLC, kindTheme, kindPSX:
	case kindPSM:
		size, offset = psmRIFSize, psmRIFContentID
	case kindPatch:
		return nil, fmt.Errorf("%w: patches don't use one", errLicence)
	case kindPSP, kindPSPTheme:
		return nil, fmt.Errorf("%w: PSP packages don't use one", errLicence)
	}

	if len(rif) != size {
		return nil, fmt.Errorf("%w: licence is %d bytes, want %d", errLicence, len(rif), size)
	}

	// Compared as C strings, as pkg2zip does
	got := cString(rif[offset : offset+contentIDSize])
	want := cString(h.Content[:contentIDSize])

	if !bytes.Equal(got, want) {
		return nil, fmt.Errorf("%w: licence content ID %q doesn't match package %q", errLicence, got, want)
	}

	return rif, nil
}

// extraEntries returns the entries pkg2zip adds after the items, and whether
// the tail is returned as tail.bin. rif is the licence, or nil.
func extraEntries(k kind, h *header, head, rif []byte) ([]memEntry, bool) {
	switch {
	case k == kindPSP || k == kindPSPTheme:
		return nil, false
	case k == kindPSX && rif == nil:
		return nil, false
	case k == kindPSX:
		// A PocketStation licence, which pkg2zip names after its content ID
		return []memEntry{
			{name: pspLicenceDir, dir: true, abs: true},
			{name: path.Join(pspLicenceDir, string(cString(h.Content[:contentIDSize]))+".rif"), data: rif, abs: true},
		}, false
	}

	if k == kindPSM {
		var e []memEntry

		if rif != nil {
			e = append(e, memEntry{name: psmLicenceDir, dir: true}, memEntry{name: psmLicenceName, data: rif})
		}

		return append(e,
			memEntry{name: psmRW, dir: true},
			memEntry{name: psmDocuments, dir: true},
			memEntry{name: psmTemp, dir: true},
			memEntry{name: psmSystem, dir: true},
			memEntry{name: psmContentID, data: bytes.Clone(h.Content[:contentIDSize])},
			memEntry{name: psmPM, data: make([]byte, pmSize)},
		), false
	}

	e := []memEntry{
		{name: headName, data: head},
		{name: statName, data: make([]byte, statSize)},
	}

	if rif != nil {
		e = append(e, memEntry{name: workName, data: rif})
	}

	return e, true
}

// cString returns b up to its first NUL byte.
func cString(b []byte) []byte {
	b, _, _ = bytes.Cut(b, []byte{0})

	return b
}

// validateItems checks every item lies within the data area and has a name
// that can't escape the output directory, normalising directory names that
// end in a slash and moving a PSM's items from contents to RO. It returns
// the items to extract, dropping a PSP package's PS3 items. It fails if more
// than one item would be returned as body.bin.
func validateItems(h *header, items []itemEntry, names []string, k kind) ([]itemEntry, []string, error) {
	keptItems, keptNames := items[:0], names[:0]
	body := ""

	for i := range items {
		e := &items[i]

		name, err := validateItem(h, e, names[i])
		if err != nil {
			return nil, nil, err
		}

		name, ok, err := extractedName(k, name, e.isDir())
		if err != nil {
			return nil, nil, err
		}

		if !ok {
			continue
		}

		if !e.isDir() && (rawItem(k, name) || (vitaPackage(k) && name == bodyName)) {
			if body != "" {
				return nil, nil, fmt.Errorf("%w: both %s and %s are returned as %s", errUnsupported, body, name, bodyName)
			}

			body = name
		}

		keptItems = append(keptItems, *e)
		keptNames = append(keptNames, name)
	}

	return keptItems, keptNames, nil
}

// validateItem checks the item e with the given name, and returns its name
// without any trailing slash.
func validateItem(h *header, e *itemEntry, name string) (string, error) {
	if e.DataSize > h.DataSize || e.DataOffset > h.DataSize-e.DataSize {
		return "", fmt.Errorf("%w: %s offset %d, size %d", errOutOfBounds, name, e.DataOffset, e.DataSize)
	}

	if _, err := toInt64(e.DataSize, "item size"); err != nil {
		return "", err
	}

	name = strings.TrimSuffix(name, "/")

	if !fs.ValidPath(name) || name == "." || strings.Contains(name, `\`) {
		return "", fmt.Errorf("%w: %q", errInsecurePath, name)
	}

	return name, nil
}

// extractedName returns the name an item is returned with, within the
// package's directory, and whether it is returned at all.
func extractedName(k kind, name string, dir bool) (string, bool, error) {
	switch k {
	case kindPSM:
		name, err := psmName(name)

		return name, true, err
	case kindPSP:
		name, ok := strings.CutPrefix(name, pspContent+"/")

		return name, ok, nil
	case kindPSX:
		// pkg2zip only extracts these
		name, ok := strings.CutPrefix(name, pspContent+"/")
		ok = ok && !dir && (name == psxEBOOT || name == psxDocument || name == psxTexture)

		return name, ok, nil
	case kindApp, kindPatch, kindDLC, kindTheme, kindPSPTheme:
	}

	return name, true, nil
}

// vitaPackage reports whether k is a Vita app, DLC, patch or theme, the
// packages with a sce_sys/package directory.
func vitaPackage(k kind) bool {
	switch k {
	case kindApp, kindDLC, kindPatch, kindTheme:
		return true
	case kindPSM, kindPSP, kindPSX, kindPSPTheme:
	}

	return false
}

// rawItem reports whether the item name is copied still encrypted as
// body.bin, as pkg2zip does for digs.bin and cert.bin.
func rawItem(k kind, name string) bool {
	return vitaPackage(k) && (name == digsName || name == certName)
}

// psmName maps a PSM item name from contents to RO, as pkg2zip does by
// dropping the first 8 bytes and prefixing RO, except for a PSM for Unity's
// runtime, which pkg2zip extracts beside RO. pkg2zip does that for any name
// containing "runtime"; only contents/runtime and what is under it are moved
// here. Names must already be valid paths.
func psmName(name string) (string, error) {
	if name == psmContents {
		return psmRO, nil
	}

	rest, ok := strings.CutPrefix(name, psmContents+"/")
	if !ok {
		return "", fmt.Errorf("%w: PSM item %q isn't under %s", errUnsupported, name, psmContents)
	}

	if rest == psmRuntime || strings.HasPrefix(rest, psmRuntime+"/") {
		return rest, nil
	}

	return psmRO + "/" + rest, nil
}

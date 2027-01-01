package vitapkg

import (
	"bytes"
	"fmt"
	"io"

	"github.com/bodgit/psp/edat"
	"github.com/bodgit/psp/pbp"
	"github.com/bodgit/vitapkg/internal/sfo"
)

const (
	// readAheadLimit bounds how much of the package is held in memory to
	// read a PBP's PARAM.SFO and PGD header before returning any entry,
	// when the package can't be read at an offset.
	readAheadLimit = 64 << 20

	// pbpSFOMin and pbpSFOMax bound the PARAM.SFO in a PBP, as with pkg2zip.
	pbpSFOMin = 16
	pbpSFOMax = 16 << 10

	// The PGD header follows the PSAR's 16-byte magic, at an offset that
	// depends on the image type.
	psarMagicSize   = 16
	psTitlePGD      = 0x1f0
	psISOPGD        = 0x3f0
	psxKeysName     = "KEYS.BIN"
	psxEBOOT        = "EBOOT.PBP"
	psxDocument     = "DOCUMENT.DAT"
	psxTexture      = "texture.enc"
	psxTextureDir   = "ps1emu"
	pspLicenceDir   = pspEmu + "/" + pspDir + "/LICENSE"
	pbpDiscIDLength = titleIDSize
)

// peek returns n bytes of the data area at off, decrypted with e's key,
// without consuming them from the package. If the source can be read at an
// offset it is, otherwise the package up to there is read ahead and held
// until the entries are read.
func (r *reader) peek(e *itemEntry, off, n uint64) ([]byte, error) {
	if off > e.DataSize || n > e.DataSize-off {
		return nil, fmt.Errorf("%w: %d bytes at offset %d of a %d-byte item", errOutOfBounds, n, off, e.DataSize)
	}

	at := r.hdr.DataOffset + e.DataOffset + off

	b, err := r.peekRaw(at, n)
	if err != nil {
		return nil, err
	}

	newCTRAt(r.itemBlock(e), r.hdr.DataRiv[:], e.DataOffset+off).XORKeyStream(b, b)

	return b, nil
}

// peekRaw returns the n bytes at offset at in the package, still encrypted.
func (r *reader) peekRaw(at, n uint64) ([]byte, error) {
	if r.ra == nil {
		return r.peekAhead(at, n)
	}

	pos, err := toInt64(at, "offset")
	if err != nil {
		return nil, err
	}

	b := make([]byte, n)
	if m, err := r.ra.ReadAt(b, r.base+pos); m < len(b) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}

		return nil, readError("reading PBP", err)
	}

	return b, nil
}

// peekAhead is peekRaw for a package that can only be read in order. Bytes from
// the current position are in r.ahead, then unread.
func (r *reader) peekAhead(at, n uint64) ([]byte, error) {
	pos := r.wc.Count()
	if at < pos {
		return nil, fmt.Errorf("%w: offset %d is before current position %d", errOutOfBounds, at, pos)
	}

	if end := at + n - pos; end > uint64(len(r.ahead)) {
		if end > readAheadLimit {
			return nil, fmt.Errorf("%w: reading %d bytes ahead, over the %d byte limit", errOutOfBounds, end, readAheadLimit)
		}

		more := make([]byte, end-uint64(len(r.ahead)))
		if _, err := io.ReadFull(r.raw, more); err != nil {
			return nil, readError("reading PBP", err)
		}

		r.ahead = append(r.ahead, more...)
	}

	return bytes.Clone(r.ahead[at-pos : at-pos+n]), nil
}

// replayAhead makes the entries read the bytes read ahead before the rest of
// the package.
func (r *reader) replayAhead() {
	if len(r.ahead) > 0 {
		r.r = io.TeeReader(io.MultiReader(bytes.NewReader(r.ahead), r.raw), r.wc)
		r.ahead = nil
	}
}

// pbpSection returns the offset and size of a section of the PBP e.
func (r *reader) pbpSection(e *itemEntry, section pbp.Section) (uint64, uint64, error) {
	b, err := r.peek(e, 0, pbp.HeaderSize)
	if err != nil {
		return 0, 0, err
	}

	h, err := pbp.ParseHeader(b)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", errUnsupported, err)
	}

	total, err := toInt64(e.DataSize, "item size")
	if err != nil {
		return 0, 0, err
	}

	offset, size, err := h.Bounds(section, total)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", errOutOfBounds, err)
	}

	return uint64(offset), uint64(size), nil //nolint:gosec // never negative
}

// pbpDiscID returns the DISC_ID in the PARAM.SFO of the PBP e, as pkg2zip
// names a PSP or PS1 game's directory after, truncated to 9 bytes as
// pkg2zip does. It is empty if the PARAM.SFO has none.
func (r *reader) pbpDiscID(e *itemEntry) (string, error) {
	offset, size, err := r.pbpSection(e, pbp.ParamSFO)
	if err != nil {
		return "", err
	}

	if size < pbpSFOMin || size > pbpSFOMax {
		return "", fmt.Errorf("%w: PBP PARAM.SFO of %d bytes", errOutOfBounds, size)
	}

	b, err := r.peek(e, offset, size)
	if err != nil {
		return "", err
	}

	params := make(sfo.SFO)
	if err := params.UnmarshalBinary(b); err != nil {
		return "", fmt.Errorf("PBP PARAM.SFO: %w", err)
	}

	id, _ := sfo.Get[string](params, "DISC_ID")

	return id[:min(len(id), pbpDiscIDLength)], nil
}

// psxKeys returns the KEYS.BIN pkg2zip writes for the PS1 Classic EBOOT.PBP
// e.
func (r *reader) psxKeys(e *itemEntry) ([]byte, error) {
	psar, _, err := r.pbpSection(e, pbp.DataPSAR)
	if err != nil {
		return nil, err
	}

	m, err := r.peek(e, psar, psarMagicSize)
	if err != nil {
		return nil, err
	}

	var off uint64

	switch {
	case bytes.HasPrefix(m, []byte("PSTITLE")):
		off = psTitlePGD
	case bytes.HasPrefix(m, []byte("PSISO")):
		off = psISOPGD
	default:
		return nil, fmt.Errorf("%w: PS1 EBOOT.PBP PSAR magic %q", errUnsupported, m[:8])
	}

	pgd, err := r.peek(e, psar+psarMagicSize+off, edat.PGDSize)
	if err != nil {
		return nil, err
	}

	keys, err := edat.PS1Keys(pgd)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnsupported, err)
	}

	return keys, nil
}

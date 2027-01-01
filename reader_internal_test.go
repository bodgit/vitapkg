package vitapkg

import (
	"bytes"
	"crypto/aes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bodgit/plumbing"
	"github.com/bodgit/vitapkg/internal/zrif"
)

// The reader can only be tested against a real, signed package. Set
// VITAPKG_TEST_PKG to the path of one, and optionally VITAPKG_TEST_REF to a
// directory holding its reference extraction (containing app/<TITLE_ID>/...)
// to compare every entry against. If the reference has a work.bin, or for a
// PSM a RO/License/FAKE.rif, it is supplied as a zRIF so the licence is
// tested too.
func samplePackage(t *testing.T) string {
	t.Helper()

	name := os.Getenv("VITAPKG_TEST_PKG")
	if name == "" {
		t.Skip("VITAPKG_TEST_PKG not set")
	}

	return name
}

// refLicence returns the reference extraction's licence, or nil.
func refLicence(t *testing.T) []byte {
	t.Helper()

	ref := os.Getenv("VITAPKG_TEST_REF")
	if ref == "" {
		return nil
	}

	var matches []string

	for _, name := range []string{workName, psmLicenceName} {
		m, err := filepath.Glob(filepath.Join(ref, "*", "*", filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}

		matches = append(matches, m...)
	}

	if len(matches) != 1 {
		return nil
	}

	rif, err := os.ReadFile(matches[0]) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}

	return rif
}

// isLicence reports whether name is a licence entry.
func isLicence(name string) bool {
	return strings.HasSuffix(name, "/"+workName) || strings.HasSuffix(name, "/"+psmLicenceName)
}

func encodeLicence(t *testing.T, rif []byte) Option {
	t.Helper()

	s, err := zrif.Encode(rif)
	if err != nil {
		t.Fatal(err)
	}

	return WithZRIF(s)
}

func newSample(t *testing.T, wrap func(io.Reader, int64) io.Reader, opts ...Option) (Reader, error) {
	t.Helper()

	f, err := os.Open(samplePackage(t))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = f.Close() })

	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}

	var src io.Reader = f
	if wrap != nil {
		src = wrap(f, fi.Size())
	}

	r, err := NewReader(src, opts...)
	if err != nil {
		return nil, err
	}

	t.Cleanup(func() { _ = r.Close() })

	return r, nil
}

func openSample(t *testing.T, wrap func(io.Reader, int64) io.Reader, opts ...Option) Reader {
	t.Helper()

	r, err := newSample(t, wrap, opts...)
	if err != nil {
		t.Fatal(err)
	}

	return r
}

// flipReader inverts the byte at offset off.
type flipReader struct {
	r   io.Reader
	pos int64
	off int64
}

func (f *flipReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if i := f.off - f.pos; i >= 0 && i < int64(n) {
		p[i] ^= 0xff
	}

	f.pos += int64(n)

	return n, err //nolint:wrapcheck
}

//nolint:cyclop,funlen
func TestReaderEntries(t *testing.T) {
	t.Parallel()

	var opts []Option

	rif := refLicence(t)
	if rif != nil {
		opts = append(opts, encodeLicence(t, rif))
	}

	r := openSample(t, nil, opts...)
	ref := os.Getenv("VITAPKG_TEST_REF")

	var (
		files, dirs int
		sawWork     bool
	)

	for {
		hdr, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("%s: %v", hdr.Name, err)
		}

		if int64(len(b)) != hdr.Size {
			t.Errorf("%s: read %d bytes, header says %d", hdr.Name, len(b), hdr.Size)
		}

		if hdr.Mode.IsDir() {
			dirs++

			continue
		}

		files++

		if isLicence(hdr.Name) {
			sawWork = true
		}

		if ref == "" {
			continue
		}

		want, err := os.ReadFile(filepath.Join(ref, filepath.FromSlash(hdr.Name))) //nolint:gosec
		if err != nil {
			t.Errorf("%s: %v", hdr.Name, err)

			continue
		}

		if !bytes.Equal(b, want) {
			t.Errorf("%s: contents differ from reference", hdr.Name)
		}
	}

	if files == 0 {
		t.Error("no files returned")
	}

	if sawWork != (rif != nil) {
		t.Errorf("licence returned: %v, licence supplied: %v", sawWork, rif != nil)
	}

	t.Logf("%d files, %d directories, licence: %v", files, dirs, rif != nil)

	// Finished readers stay finished
	if _, err := r.Next(); !errors.Is(err, io.EOF) {
		t.Errorf("Next after end: got %v, want io.EOF", err)
	}
}

func TestReaderSkipAll(t *testing.T) {
	t.Parallel()

	r := openSample(t, nil)

	// Never calling Read must still consume and verify the whole package
	for {
		_, err := r.Next()
		if errors.Is(err, io.EOF) {
			return
		}

		if err != nil {
			t.Fatal(err)
		}
	}
}

//nolint:cyclop
func TestReaderBadTrailer(t *testing.T) {
	t.Parallel()

	// Count the entries in the intact package
	entries := 0

	for r := openSample(t, nil); ; entries++ {
		if _, err := r.Next(); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}

	// Corrupt the whole-package SHA-1 in the trailer, which nothing else covers
	r := openSample(t, func(r io.Reader, size int64) io.Reader {
		return &flipReader{r: r, off: size - trailerSize}
	})

	for i := 0; ; i++ {
		hdr, err := r.Next()
		if errors.Is(err, errBadDigest) {
			// Packages without a tail.bin (PSM) report it in place of io.EOF
			if i != entries {
				t.Fatalf("Next reported the bad digest at entry %d of %d", i, entries)
			}

			break
		}

		if err != nil {
			t.Fatal(err)
		}

		if _, err := io.Copy(io.Discard, r); err != nil {
			if strings.HasSuffix(hdr.Name, tailName) && errors.Is(err, errBadDigest) {
				break
			}

			t.Fatalf("%s: %v", hdr.Name, err)
		}
	}

	// The error is sticky
	if _, err := r.Next(); !errors.Is(err, errBadDigest) {
		t.Errorf("Next after bad digest: got %v, want errBadDigest", err)
	}
}

func TestReaderTruncated(t *testing.T) {
	t.Parallel()

	for name, size := range map[string]func(int64) int64{
		"trailer": func(size int64) int64 { return size - 1 },
		"items":   func(size int64) int64 { return size / 2 },
	} {
		r, err := newSample(t, func(r io.Reader, n int64) io.Reader {
			return io.LimitReader(r, size(n))
		})

		// Skipping every entry must not look like the end of the package
		for err == nil {
			_, err = r.Next()
		}

		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s: got %v, want io.ErrUnexpectedEOF", name, err)
		}
	}
}

// TestReaderTruncatedItem checks a package that ends within an item isn't
// reported as complete, whether or not the item is read.
func TestReaderTruncatedItem(t *testing.T) {
	t.Parallel()

	block, err := aes.NewCipher(make([]byte, aes.BlockSize))
	if err != nil {
		t.Fatal(err)
	}

	for name, read := range map[string]bool{"read": true, "skipped": false} {
		wc := new(plumbing.WriteCounter)
		r := &reader{
			r:     io.TeeReader(bytes.NewReader(make([]byte, 16)), wc),
			wc:    wc,
			hdr:   &header{DataSize: 32},
			block: block,
			items: []itemEntry{{DataSize: 32}},
			names: []string{"file"},
			seq:   []seqEntry{{item: 0}},
		}

		if _, err := r.Next(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if read {
			if _, err := io.Copy(io.Discard, r); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("%s: Read: got %v, want io.ErrUnexpectedEOF", name, err)
			}
		}

		if _, err := r.Next(); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s: Next: got %v, want io.ErrUnexpectedEOF", name, err)
		}
	}
}

func TestReaderClose(t *testing.T) {
	t.Parallel()

	r := openSample(t, nil)

	if _, err := r.Next(); err != nil {
		t.Fatal(err)
	}

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := r.Next(); !errors.Is(err, errClosed) {
		t.Errorf("Next after Close: got %v, want errClosed", err)
	}

	if _, err := r.Read(make([]byte, 1)); !errors.Is(err, errClosed) {
		t.Errorf("Read after Close: got %v, want errClosed", err)
	}
}

func TestReaderLicenceRejected(t *testing.T) {
	t.Parallel()

	rif := refLicence(t)
	if rif == nil {
		t.Skip("no reference work.bin")
	}

	offset := rifContentID
	if len(rif) == psmRIFSize {
		offset = psmRIFContentID
	}

	// Same licence, but for a different content ID
	other := bytes.Clone(rif)
	other[offset+7] ^= 0x01

	for name, opt := range map[string]Option{
		"wrong content ID":     encodeLicence(t, other),
		"wrong size":           encodeLicence(t, rif[:len(rif)-1]),
		"not a zRIF":           WithZRIF("not a zRIF"),
		"raw wrong content ID": WithRIF(other),
		"raw wrong size":       WithRIF(rif[:len(rif)-1]),
		"raw empty":            WithRIF([]byte{}),
	} {
		if _, err := newSample(t, nil, opt); !errors.Is(err, errLicence) {
			t.Errorf("%s: got %v, want errLicence", name, err)
		}
	}
}

// TestReaderRIF checks a raw licence gives the same entries as its zRIF.
func TestReaderRIF(t *testing.T) {
	t.Parallel()

	rif := refLicence(t)
	if rif == nil {
		t.Skip("no reference work.bin")
	}

	want := entryDigests(t, openSample(t, nil, encodeLicence(t, rif)))
	got := entryDigests(t, openSample(t, nil, WithRIF(rif)))

	if !slices.Equal(got, want) {
		t.Errorf("WithRIF entries differ from WithZRIF:\n%v\n%v", got, want)
	}
}

func TestReaderBadSignature(t *testing.T) {
	t.Parallel()

	// Corrupt the CMAC in the header digest, which follows the 0x80-byte header
	const cmacOffset = 0x80

	r, err := newSample(t, func(r io.Reader, _ int64) io.Reader {
		return &flipReader{r: r, off: cmacOffset}
	})

	// PSM signatures aren't checked, so only those packages may still open
	if err == nil {
		if !strings.HasPrefix(firstName(t, r), "psm/") {
			t.Fatal("bad header signature accepted")
		}

		return
	}

	if !errors.Is(err, errBadDigest) {
		t.Fatalf("got %v, want errBadDigest", err)
	}
}

func firstName(t *testing.T, r Reader) string {
	t.Helper()

	hdr, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}

	return hdr.Name
}

func TestReaderDebugPackage(t *testing.T) {
	t.Parallel()

	// Clear the finalized bit, the top bit of the revision after the magic
	const revisionOffset = 4

	_, err := newSample(t, func(r io.Reader, _ int64) io.Reader {
		return &flipReader{r: r, off: revisionOffset}
	})
	if !errors.Is(err, errUnsupported) {
		t.Fatalf("got %v, want errUnsupported", err)
	}
}

// entryDigests returns the name and SHA-256 of every entry in r.
func entryDigests(t *testing.T, r Reader) []string {
	t.Helper()

	var out []string

	for {
		hdr, err := r.Next()
		if errors.Is(err, io.EOF) {
			return out
		}

		if err != nil {
			t.Fatal(err)
		}

		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			t.Fatalf("%s: %v", hdr.Name, err)
		}

		out = append(out, fmt.Sprintf("%s %x", hdr.Name, h.Sum(nil)))
	}
}

func TestReaderSequential(t *testing.T) {
	t.Parallel()

	// An *os.File can be read at an offset, so a PSP or PS1 game's PBP is
	// read there; hidden behind a plain io.Reader it is read ahead instead
	at := entryDigests(t, openSample(t, nil))
	seq := entryDigests(t, openSample(t, func(r io.Reader, _ int64) io.Reader {
		return struct{ io.Reader }{r}
	}))

	if !slices.Equal(at, seq) {
		t.Errorf("entries differ:\n%q\n%q", at, seq)
	}
}

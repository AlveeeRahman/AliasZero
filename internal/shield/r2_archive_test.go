package shield

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
)

func ustarOf(t *testing.T, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		if err := tw.WriteHeader(&tar.Header{Name: files[i], Mode: 0o644, Size: int64(len(files[i+1])), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(files[i+1]))
	}
	_ = tw.Close()
	return b.Bytes()
}

func gz(b []byte) []byte {
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	_, _ = w.Write(b)
	_ = w.Close()
	return o.Bytes()
}

// v7 is a tar header without the ustar mark, as old tar programs wrote
// it. GNU tar still reads it.
func v7(t *testing.T, files ...string) []byte {
	b := ustarOf(t, files...)
	for off := 0; off+512 <= len(b); off += 512 {
		h := b[off : off+512]
		if string(h[257:262]) != "ustar" {
			continue
		}
		for i := 257; i < 512; i++ {
			h[i] = 0
		}
		for i := 148; i < 156; i++ {
			h[i] = ' '
		}
		sum := 0
		for _, c := range h {
			sum += int(c)
		}
		copy(h[148:], fmt.Sprintf("%06o\x00 ", sum))
		off += 512 * ((int(parseOctal(h[124:136])) + 511) / 512)
	}
	return b
}

func parseOctal(b []byte) int64 {
	var n int64
	for _, c := range b {
		if c >= '0' && c <= '7' {
			n = n*8 + int64(c-'0')
		}
	}
	return n
}

// N5: an archive that can't be read to its end is taken out. Tar programs
// unpack a gzip file with bytes after its end or with a wrong checksum, and
// an old tar without the ustar mark, so the program inside reached the owner.
func TestR2ArchivesReadCompletely(t *testing.T) {
	exe := "MZ\x90\x00" + strings.Repeat("\x00", 60) + "PE\x00\x00"
	tgz := gz(ustarOf(t, "invoice.exe", exe))
	badcrc := bytes.Clone(tgz)
	badcrc[len(badcrc)-8] ^= 0xff
	for name, data := range map[string][]byte{
		"garbage.tar.gz": append(bytes.Clone(tgz), "TRAILING-GARBAGE"...),
		"badcrc.tgz":     badcrc,
		"cut.tgz":        tgz[:len(tgz)-10],
		"old.tar":        v7(t, "invoice.exe", exe),
	} {
		_, got, r := one(t, name, "application/octet-stream", data)
		if len(r.Withheld()) != 1 || len(got) != 0 {
			t.Errorf("%s passed: %+v", name, r.Notes)
		}
	}
}

// N5, no false positive: ordinary archives, with the zero padding some
// programs add, and an old tar of text files, are rebuilt with their files.
func TestR2OrdinaryArchivesStay(t *testing.T) {
	for name, data := range map[string][]byte{
		"logs.tar.gz": gz(ustarOf(t, "a.log", "line one\n", "b.txt", "hello\n")),
		"padded.tgz":  append(gz(ustarOf(t, "a.log", "line one\n")), make([]byte, 512)...),
		"two.gz":      append(gz([]byte("part one\n")), gz([]byte("part two\n"))...),
		"old.tar":     v7(t, "a.log", "line one\n"),
	} {
		_, got, r := one(t, name, "application/octet-stream", data)
		if len(got) == 0 || r.Lossy() {
			t.Errorf("%s: %+v", name, r.Notes)
		}
	}
}

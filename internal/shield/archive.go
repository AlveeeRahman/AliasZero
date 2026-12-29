package shield

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"strings"
)

// members rebuilds the files of an archive with the same rules as an
// attachment. all is false when nothing in the archive could be kept: the
// notes about its files are then taken back, and the caller takes the whole
// archive out with one note.
func (c *cleaner) members(ms []member, depth int) (clean []member, all bool, tooMany bool, err error) {
	before := len(c.rep.Notes)
	for _, m := range ms {
		if c.parts++; c.parts > maxParts || depth >= maxDepth {
			c.rep.Notes = c.rep.Notes[:before] // the whole archive is taken out
			return nil, false, true, nil
		}
		f, err := c.rebuild(path.Base(m.name), "application/octet-stream", "", m.data, depth+1)
		if err != nil {
			return nil, false, false, err
		}
		if f != nil {
			clean = append(clean, member{path.Join(path.Dir(m.name), or(f.name, "file")), f.data})
		}
	}
	if len(clean) == 0 && len(ms) > 0 {
		c.rep.Notes = c.rep.Notes[:before]
		return nil, false, false, nil
	}
	return clean, true, false, nil
}

// tar rebuilds a tar archive member by member, under the limits of a zip.
// A symbolic link is how an archive writes outside the folder it is unpacked
// to, so links and device files are left out with a note. A hard link to a
// file earlier in the archive becomes a copy of that file.
func (c *cleaner) tar(name, shown string, raw []byte, depth int, withhold func(string) (*file, error)) (*file, error) {
	tr := tar.NewReader(bytes.NewReader(raw))
	seen := map[string]bool{}
	data := map[string][]byte{}
	var ms []member
	total, links := 0, false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return withhold("the archive is broken, so what is in it can't be told")
		}
		if len(seen) >= maxMembers {
			return withhold("the archive holds too many files to check")
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		raw := strings.ReplaceAll(h.Name, "\\", "/")
		n := strings.TrimPrefix(path.Clean("/"+raw), "/")
		if n == "" || seen[strings.ToLower(n)] || strings.HasPrefix(raw, "/") || strings.Contains("/"+raw+"/", "/../") {
			return withhold("the archive was built so that different programs see different files in it")
		}
		var d []byte
		switch h.Typeflag {
		case tar.TypeReg:
			if h.Size > maxMember {
				return withhold("the archive unpacks to far more than its size, which can jam a computer")
			}
			if d, err = io.ReadAll(io.LimitReader(tr, maxMember+1)); err != nil {
				return withhold("the archive could not be unpacked safely")
			}
		case tar.TypeLink:
			target, ok := data[strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(h.Linkname, "\\", "/")), "/")]
			if !ok {
				links = true
				continue
			}
			d = target
		default:
			links = true
			continue
		}
		seen[strings.ToLower(n)] = true
		if total += len(d); total > maxMember*3/2 || c.grow(len(d)) != nil {
			return withhold("the archive unpacks to far more than its size, which can jam a computer")
		}
		data[n] = d
		ms = append(ms, member{n, d})
	}
	if links {
		c.rep.Active++
		c.rep.note(Cleaned, shown, "links and device files in the archive were left out, because they can reach outside the folder it is unpacked to")
	}
	clean, all, tooMany, err := c.members(ms, depth)
	switch {
	case err != nil:
		return nil, err
	case tooMany:
		return withhold("the archive holds too many files to check")
	case !all:
		return withhold("every file in the archive runs as a program or could not be checked")
	}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, m := range clean {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.data)), Typeflag: tar.TypeReg}); err != nil {
			return withhold("the archive could not be written again")
		}
		if _, err := tw.Write(m.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return &file{name: safeName(name, "archive", ".tar"), mime: "application/x-tar", data: b.Bytes()}, nil
}

// compressed reads a gzip or bzip2 file, which holds one file, often a tar
// archive, and writes the clean copy as gzip, because Go writes no bzip2.
//
// One that can't be read to its very end is taken out: tar and gzip still
// unpack a file with bytes after its end or a wrong checksum, so what they
// would find in it can't be told.
func (c *cleaner) compressed(name, shown, what string, raw []byte, depth int, withhold func(string) (*file, error)) (*file, error) {
	var data []byte
	var err error
	if what == "gzip" {
		data, err = gunzip(raw)
	} else {
		data, err = io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(raw)), maxMember+1))
	}
	switch {
	case err != nil && !errors.Is(err, errBomb):
		return withhold("the archive is broken, or has data after its end, so what is in it can't be told")
	case err != nil || len(data) > maxMember || c.grow(len(data)) != nil:
		return withhold("the archive unpacks to far more than its size, which can jam a computer")
	}
	if c.parts++; c.parts > maxParts || depth >= maxDepth {
		return withhold("the archive holds too many files to check")
	}
	// The name of the file inside: report.tar.gz holds report.tar, and
	// report.tgz holds one too.
	base := safeName(name, "archive", "")
	inner := base
	switch e := ending(base); e {
	case "gz", "bz2", "gzip", "bzip2":
		inner = strings.TrimSuffix(base, path.Ext(base))
	case "tgz", "tbz", "tbz2":
		inner = strings.TrimSuffix(base, path.Ext(base)) + ".tar"
	case "svgz":
		inner = strings.TrimSuffix(base, path.Ext(base)) + ".svg"
	}
	before := len(c.rep.Notes)
	f, err := c.rebuild(inner, "application/octet-stream", "", data, depth+1)
	if err != nil {
		return nil, err
	}
	if f == nil {
		// The note about the file inside says why, under the archive's name.
		why := "every file in the archive runs as a program or could not be checked"
		for _, n := range c.rep.Notes[before:] {
			if n.Action == Withheld && n.Name == or(inner, "attachment") {
				why = n.Why
			}
		}
		c.rep.Notes = c.rep.Notes[:before]
		return withhold(why)
	}
	var b bytes.Buffer
	w, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	_, _ = w.Write(f.data)
	_ = w.Close()
	out := f.name + ".gz"
	switch e, in := ending(base), ending(f.name); {
	case (e == "tgz" || e == "tbz" || e == "tbz2") && in == "tar":
		out = strings.TrimSuffix(f.name, path.Ext(f.name)) + ".tgz"
	case e == "svgz" && in == "svg":
		out = f.name + "z"
	}
	return &file{name: out, mime: "application/gzip", data: b.Bytes()}, nil
}

// gunzip unpacks every member of a gzip file (RFC 1952 section 2.2). Zero
// bytes after the last member, which some programs add, end it as gzip does.
func gunzip(raw []byte) ([]byte, error) {
	br := bytes.NewReader(raw)
	g, err := gzip.NewReader(br)
	if err != nil {
		return nil, err
	}
	var out []byte
	for {
		g.Multistream(false)
		b, err := io.ReadAll(io.LimitReader(g, int64(maxMember+1-len(out))))
		if out = append(out, b...); err != nil {
			return nil, err
		}
		if len(out) > maxMember {
			return nil, errBomb
		}
		rest := raw[len(raw)-br.Len():]
		if len(bytes.Trim(rest, "\x00")) == 0 {
			return out, nil
		}
		if err := g.Reset(br); err != nil {
			return nil, err
		}
	}
}

// pdfMark reports a %PDF- mark where readers look for one: anywhere in the
// first kilobyte (ISO 32000-1, annex H.3, as readers do it).
func pdfMark(b []byte) bool {
	return bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-"))
}

// claims is the kind of file a name's ending promises, as sniff names kinds.
var claims = map[string]string{}

func init() {
	for kind, es := range map[string]string{
		"pdf": "pdf", "png": "png", "jpeg": "jpg jpeg jpe jfif", "gif": "gif",
		"zip": "zip docx docm dotx dotm xlsx xlsm xltx xltm xlsb xlam pptx pptm potx potm ppsx ppsm odt ods odp odg ott ots otp epub",
		"ole": "doc dot xls xlt xla ppt pot pps msg vsd pub", "rtf": "rtf", "gzip": "gz tgz gzip", "bzip2": "bz2 tbz tbz2 bzip2", "tar": "tar",
		"archive": "rar 7z xz txz zst arj",
	} {
		for _, e := range strings.Fields(es) {
			claims[e] = kind
		}
	}
}

// typeClaims is the kind of file a content type promises.
func typeClaims(mt string) string {
	switch {
	case mt == "application/pdf":
		return "pdf"
	case mt == "image/png":
		return "png"
	case mt == "image/jpeg":
		return "jpeg"
	case mt == "image/gif":
		return "gif"
	case strings.HasPrefix(mt, "application/vnd.openxmlformats-officedocument.") || strings.HasPrefix(mt, "application/vnd.oasis.opendocument."):
		return "zip"
	case mt == "application/msword" || mt == "application/vnd.ms-excel" || mt == "application/vnd.ms-powerpoint" || mt == "application/vnd.ms-outlook":
		return "ole"
	}
	return ""
}

// archiveEnding is the ending of an archive that is passed on unread.
func archiveEnding(b []byte) string {
	for _, m := range []struct{ m, e string }{{"Rar!\x1a\x07", ".rar"}, {"7z\xbc\xaf\x27\x1c", ".7z"}, {"\xfd7zXZ\x00", ".xz"}, {"\x28\xb5\x2f\xfd", ".zst"}, {"\x60\xea", ".arj"}} {
		if bytes.HasPrefix(b, []byte(m.m)) {
			return m.e
		}
	}
	return ".bin"
}

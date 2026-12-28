package shield

import (
	"bytes"
	"compress/zlib"
	"io"
	"strconv"
)

const (
	pdfClean   = iota // nothing in it acts by itself
	pdfCleaned        // actions switched off
	pdfLocked         // encrypted
	pdfBroken         // actions that could not be switched off
)

// pdfActs are the names that make a PDF do something: run a script, start a
// program, send a form, open another file or unpack one.
var pdfActs = map[string]bool{"JS": true, "JavaScript": true, "AA": true, "Launch": true, "RichMedia": true, "XFA": true, "ImportData": true, "SubmitForm": true,
	"GoToE": true, "GoToR": true, "EmbeddedFile": true, "EmbeddedFiles": true, "EF": true, "Rendition": true, "Movie": true, "Sound": true, "3D": true, "PRC": true, "U3D": true}

// pdf switches a PDF's actions off in place. Each active name becomes a name
// of the same length that no reader knows, so every offset in the file stays
// right and the pages look the same.
func pdf(raw []byte) ([]byte, int) {
	b := bytes.Clone(raw)
	found := false
	locked := encryptedPDF(b)
	// Names inside compressed object streams, after the plain ones.
	for i := 0; i < len(b); {
		s, start, end := nextStream(b, i)
		found = disarm(b[i:s]) || found
		if start < 0 {
			break
		}
		if !locked && objStm(b[max(i, s-2048):s]) {
			n, ok, act := disarmStream(b[start:end])
			if !ok {
				return raw, pdfBroken
			}
			if act {
				found = true
				copy(b[start:end], n)
			}
		}
		i = end
	}
	switch {
	case locked:
		return b, pdfLocked
	case found:
		return b, pdfCleaned
	}
	return b, pdfClean
}

// nextStream finds the next stream at or after i: where its dictionary ends,
// and its data. start is -1 when there is none.
func nextStream(b []byte, i int) (dict, start, end int) {
	for j := i; ; {
		k := bytes.Index(b[j:], []byte("stream"))
		if k < 0 {
			return len(b), -1, -1
		}
		k += j
		j = k + 6
		if k >= 3 && string(b[k-3:k]) == "end" {
			continue
		}
		// The keyword follows a dictionary and ends its line (ISO 32000-1, 7.3.8.1).
		p := k - 1
		for p >= 0 && space(b[p]) {
			p--
		}
		if p < 1 || b[p] != '>' || b[p-1] != '>' || j >= len(b) || b[j] != '\r' && b[j] != '\n' {
			continue
		}
		if b[j] == '\r' {
			j++
		}
		if j < len(b) && b[j] == '\n' {
			j++
		}
		e := bytes.Index(b[j:], []byte("endstream"))
		if e < 0 {
			return k, j, len(b)
		}
		return k, j, j + e
	}
}

// encryptedPDF reports an Encrypt entry in a trailer, where the object
// streams can't be read. Script names outside them still show.
func encryptedPDF(b []byte) bool {
	for i := 0; i < len(b); {
		s, start, end := nextStream(b, i)
		for j := i; j < s; j++ {
			if b[j] == '/' {
				n, e := name(b, j)
				if n == "Encrypt" {
					return true
				}
				j = e - 1
			}
		}
		if start < 0 {
			return false
		}
		i = end
	}
	return false
}

func space(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == 0x0c || c == 0
}

func delim(c byte) bool {
	return space(c) || c == '/' || c == '(' || c == ')' || c == '<' || c == '>' || c == '[' || c == ']' || c == '{' || c == '}' || c == '%'
}

// name reads the name at b[i] == '/', with #xx escapes resolved, and where it ends.
func name(b []byte, i int) (string, int) {
	var n []byte
	j := i + 1
	for j < len(b) && !delim(b[j]) {
		if b[j] == '#' && j+2 < len(b) {
			if v, err := strconv.ParseUint(string(b[j+1:j+3]), 16, 8); err == nil {
				n = append(n, byte(v))
				j += 3
				continue
			}
		}
		n = append(n, b[j])
		j++
	}
	return string(n), j
}

// disarm renames active names in b in place.
func disarm(b []byte) (changed bool) {
	for i := 0; i < len(b); i++ {
		if b[i] != '/' {
			continue
		}
		n, end := name(b, i)
		if pdfActs[n] {
			changed = true
			for k := i + 1; k < end; k++ {
				b[k] = 'z'
			}
		}
		i = end - 1
	}
	return changed
}

func objStm(dict []byte) bool {
	if i := bytes.LastIndex(dict, []byte("obj")); i >= 0 {
		dict = dict[i:]
	}
	for i := 0; i < len(dict); i++ {
		if dict[i] == '/' {
			n, end := name(dict, i)
			if n == "ObjStm" {
				return true
			}
			i = end - 1
		}
	}
	return false
}

// disarmStream does the same inside a compressed object stream. The result
// must fit where the old data was, or the offsets in the file would move.
func disarmStream(z []byte) (out []byte, ok, act bool) {
	r, err := zlib.NewReader(bytes.NewReader(z))
	if err != nil {
		return nil, false, false // another filter, or encrypted
	}
	p, err := io.ReadAll(io.LimitReader(r, 32<<20))
	if len(p) == 32<<20 || len(p) == 0 {
		return nil, false, false
	}
	if err != nil && err != io.ErrUnexpectedEOF {
		return nil, false, false
	}
	if act = disarm(p); !act {
		return nil, true, false
	}
	room := len(z)
	for room > 0 && (z[room-1] == '\n' || z[room-1] == '\r') {
		room--
	}
	var b bytes.Buffer
	w, _ := zlib.NewWriterLevel(&b, zlib.BestCompression)
	_, _ = w.Write(p)
	_ = w.Close()
	if b.Len() > room {
		return nil, false, true
	}
	o := make([]byte, len(z))
	n := copy(o, b.Bytes())
	for i := n; i < room; i++ {
		o[i] = 0
	}
	copy(o[room:], z[room:])
	return o, true, true
}

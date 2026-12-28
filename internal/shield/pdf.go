package shield

import (
	"bytes"
	"compress/zlib"
	"io"
	"regexp"
	"sort"
	"strconv"
)

const (
	pdfClean   = iota // nothing in it acts by itself
	pdfCleaned        // actions switched off
	pdfLocked         // encrypted
	pdfBroken         // actions that could not be switched off
)

// pdfBudget is how much one PDF may unpack, over all its compressed streams,
// so a small file can't keep the cleaner busy for minutes.
const pdfBudget = 64 << 20

// pdfActs are the names that make a PDF do something: run a script, start a
// program, send a form, open another file or unpack one.
var pdfActs = map[string]bool{"JS": true, "JavaScript": true, "AA": true, "Launch": true, "RichMedia": true, "XFA": true, "ImportData": true, "SubmitForm": true,
	"GoToE": true, "GoToR": true, "EmbeddedFile": true, "EmbeddedFiles": true, "EF": true, "Rendition": true, "Movie": true, "Sound": true, "3D": true, "PRC": true, "U3D": true}

// objHead is the start of an indirect object, "12 0 obj". A reader parses an
// object wherever its cross-reference table points, also inside the data of
// another stream, so encoded data is only safe without one.
var objHead = regexp.MustCompile(`\d\s+\d+\s+obj\b`)

// pdf switches a PDF's actions off in place. Each active name becomes a name
// of the same length that no reader knows, so every offset in the file stays
// right and the pages look the same.
//
// The file is read token by token, so a word inside a string or a comment is
// never taken for a keyword. A stream counts as stream data only when its
// /Length leads exactly to "endstream". Everything else is searched as plain
// text, so a mistake in the tokens means more searching, never less.
func pdf(raw []byte) ([]byte, int) {
	b := bytes.Clone(raw)
	sc := scanPDF(b)
	budget := pdfBudget
	found := false

	// Plain names everywhere, except in the data of proven streams that are
	// encoded: there they are bytes of something else.
	at := 0
	for _, s := range sc.proven {
		if len(s.filters) == 0 {
			continue
		}
		if s.start > at {
			found = disarm(b[at:s.start]) || found
		}
		at = max(at, s.end)
	}
	if at < len(b) {
		found = disarm(b[at:]) || found
	}

	starts := map[int]bool{}
	for _, s := range sc.streams {
		starts[s.start] = true
		if !s.proven {
			// Its end is not known for sure, so its bytes were searched as
			// plain text above. An object stream is unpacked from its start,
			// to see what a reader would find in it.
			if s.objstm() && unprovenStream(b[s.start:], sc.locked, true, &budget) == pdfBroken {
				return raw, pdfBroken
			}
			continue
		}
		data := b[s.start:s.end]
		if len(s.filters) > 0 && objHead.Match(data) && dryRun(data) {
			return raw, pdfBroken // plain objects hidden in encoded data
		}
		if s.xref() || s.image() && !s.objstm() || len(s.filters) == 0 {
			continue
		}
		if !s.flate() {
			if s.objstm() && !sc.locked {
				return raw, pdfBroken // objects packed in a way not read here
			}
			continue
		}
		n, st := flateStream(data, sc.locked, s.objstm(), &budget)
		switch st {
		case pdfBroken:
			return raw, pdfBroken
		case pdfCleaned:
			found = true
			copy(data, n)
		}
	}
	// Streams the tokens did not show, for example after a stream whose
	// length could not be proven. A reader finds them through its table.
	for _, start := range rawStreams(b) {
		if starts[start] || sc.inProven(start) {
			continue
		}
		if unprovenStream(b[start:], sc.locked, false, &budget) == pdfBroken {
			return raw, pdfBroken
		}
	}
	switch {
	case sc.locked:
		return b, pdfLocked
	case found:
		return b, pdfCleaned
	}
	return b, pdfClean
}

// flateStream switches actions off inside one proven FlateDecode stream. The
// result must fit where the old data was, or the offsets in the file would
// move.
func flateStream(z []byte, locked, objstm bool, budget *int) ([]byte, int) {
	p, err, over := inflate(z, budget)
	switch {
	case over && objstm:
		return nil, pdfBroken
	case over:
		return nil, pdfClean // too much to unpack, and it holds no objects
	case err != nil && objstm && locked:
		// Encrypted data does not unpack. If part of it does, it was not
		// encrypted, and what it holds is judged like any other.
		if dryRun(p) {
			return nil, pdfBroken
		}
		return nil, pdfClean
	case err != nil && objstm:
		return nil, pdfBroken // a cut or broken object stream
	case err != nil:
		return nil, pdfClean // a page that does not unpack holds no objects
	}
	if !objstm && !looksText(p) {
		return nil, pdfClean // a font or other binary data
	}
	n, ok, act := disarmStream(z, p)
	switch {
	case !act:
		return nil, pdfClean
	case !ok && objstm:
		return nil, pdfBroken
	case !ok:
		return nil, pdfClean
	}
	return n, pdfCleaned
}

// unprovenStream unpacks data that may start a FlateDecode stream, up to the
// end its own zlib data has. It reports pdfBroken when it holds actions,
// because without a proven end they can't be switched off in place.
func unprovenStream(b []byte, locked, objstm bool, budget *int) int {
	p, err, over := inflate(b, budget)
	switch {
	case over && objstm:
		return pdfBroken
	case over:
		return pdfClean
	case dryRun(p):
		return pdfBroken
	case err != nil && objstm && !locked:
		return pdfBroken
	}
	return pdfClean
}

// inflate unpacks a zlib stream within the budget. over says the budget ran
// out. A read error returns what came before it.
func inflate(z []byte, budget *int) (p []byte, err error, over bool) {
	r, err := zlib.NewReader(bytes.NewReader(z))
	if err != nil {
		return nil, err, false
	}
	lim := max(*budget, 0)
	p, err = io.ReadAll(io.LimitReader(r, int64(lim)+1))
	*budget -= min(len(p), lim)
	if len(p) > lim {
		return nil, nil, true
	}
	return p, err, false
}

// dryRun reports whether b holds an active name, without changing it.
func dryRun(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '/' {
			continue
		}
		n, end := name(b, i)
		if pdfActs[n] {
			return true
		}
		i = end - 1
	}
	return false
}

// rawStreams lists where the data of every "stream" keyword would start,
// read as plain bytes, so a stream the tokens missed is still looked at.
func rawStreams(b []byte) []int {
	var out []int
	for j := 0; ; {
		k := bytes.Index(b[j:], []byte("stream"))
		if k < 0 {
			return out
		}
		k += j
		j = k + 6
		if k >= 3 && string(b[k-3:k]) == "end" {
			continue
		}
		if s := nextLine(b, j); s < len(b) {
			out = append(out, s)
		}
	}
}

// nextLine is where the line after b[i] starts. Readers skip whatever
// follows the stream keyword on its line.
func nextLine(b []byte, i int) int {
	for i < len(b) && b[i] != '\r' && b[i] != '\n' {
		i++
	}
	if i < len(b) && b[i] == '\r' {
		i++
	}
	if i < len(b) && b[i] == '\n' {
		i++
	}
	return i
}

// pdfStream is one stream the tokens showed.
type pdfStream struct {
	start, end int // its data; end is only sure when proven
	proven     bool
	keys       map[string]string // the dictionary's names and plain values
	filters    []string
	parms      bool
}

// objstm reports an object stream. Readers load one by its /N and /First,
// whatever its /Type says.
func (s pdfStream) objstm() bool {
	if s.keys["Type"] == "ObjStm" {
		return true
	}
	_, n := s.keys["N"]
	_, f := s.keys["First"]
	return n && f
}

func (s pdfStream) image() bool { return s.keys["Subtype"] == "Image" }
func (s pdfStream) xref() bool  { return s.keys["Type"] == "XRef" && !s.objstm() }

// flate reports the one filter read here, with no predictor.
func (s pdfStream) flate() bool {
	return len(s.filters) == 1 && (s.filters[0] == "FlateDecode" || s.filters[0] == "Fl") && !s.parms
}

type pdfScan struct {
	streams []pdfStream
	proven  []pdfStream // sorted by start
	locked  bool
}

func (sc *pdfScan) inProven(i int) bool {
	k := sort.Search(len(sc.proven), func(k int) bool { return sc.proven[k].end > i })
	return k < len(sc.proven) && sc.proven[k].start <= i
}

// scanPDF reads the file twice: once to learn the plain integer objects that
// stream lengths may point to, and once with those lengths known.
func scanPDF(b []byte) *pdfScan {
	ints, _ := scanTokens(b, nil)
	_, sc := scanTokens(b, ints)
	for _, s := range sc.streams {
		if s.proven {
			sc.proven = append(sc.proven, s)
		}
	}
	sort.Slice(sc.proven, func(i, j int) bool { return sc.proven[i].start < sc.proven[j].start })
	return sc
}

// maxNest is how deep the tokens keep track of nested dictionaries and
// arrays. Readers stop far earlier.
const maxNest = 512

const (
	tEOF = iota
	tName
	tString
	tDictOpen
	tDictClose
	tArrOpen
	tArrClose
	tWord
	tOther
)

// lexPDF reads the token at or after i. Comments are skipped, and strings
// are read whole with their nesting and escapes (ISO 32000-1, 7.2 and 7.3).
func lexPDF(b []byte, i int) (kind, s, e int) {
	for i < len(b) {
		if space(b[i]) {
			i++
			continue
		}
		if b[i] == '%' {
			for i < len(b) && b[i] != '\r' && b[i] != '\n' {
				i++
			}
			continue
		}
		break
	}
	if i >= len(b) {
		return tEOF, i, i
	}
	s = i
	switch b[i] {
	case '(':
		depth := 0
		for i < len(b) {
			switch b[i] {
			case '\\':
				i += 2
				continue
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					return tString, s, i + 1
				}
			}
			i++
		}
		return tString, s, len(b)
	case '<':
		if i+1 < len(b) && b[i+1] == '<' {
			return tDictOpen, s, i + 2
		}
		if j := bytes.IndexByte(b[i+1:], '>'); j >= 0 {
			return tString, s, i + j + 2
		}
		return tString, s, len(b)
	case '>':
		if i+1 < len(b) && b[i+1] == '>' {
			return tDictClose, s, i + 2
		}
		return tOther, s, i + 1
	case '[':
		return tArrOpen, s, i + 1
	case ']':
		return tArrClose, s, i + 1
	case ')', '{', '}':
		return tOther, s, i + 1
	case '/':
		_, e = name(b, i)
		return tName, s, e
	}
	for i < len(b) && !delim(b[i]) {
		i++
	}
	return tWord, s, i
}

// pdfDict is the outermost dictionary being read.
type pdfDict struct {
	keys    map[string]string
	filters []string
	parms   bool
	encrypt bool
	key     string   // the key whose value comes next
	nums    []string // numbers read for that value
}

func (d *pdfDict) setKey(n string) {
	d.key = n
	switch n {
	case "Encrypt":
		d.encrypt = true
	case "DecodeParms":
		d.parms = true
	}
}

// done ends a value made of numbers: one integer, or a reference.
func (d *pdfDict) done() {
	if d.key != "" && len(d.nums) > 0 {
		d.keys[d.key] = d.nums[0]
	}
	d.key, d.nums = "", nil
}

// token reads one token directly inside the dictionary.
func (d *pdfDict) token(k int, tok, n string) {
	switch {
	case d.key == "" && k == tName:
		d.setKey(n)
	case d.key == "":
	case k == tName && len(d.nums) > 0:
		d.done()
		d.setKey(n)
	case k == tName:
		d.keys[d.key] = n
		if d.key == "Filter" {
			d.filters = []string{n}
		}
		d.key = ""
	case k == tWord && tok == "R" && len(d.nums) == 2:
		d.keys[d.key] = "ref " + d.nums[0]
		d.key, d.nums = "", nil
	case k == tWord:
		d.nums = append(d.nums, tok)
	case k == tDictOpen || k == tArrOpen:
		if len(d.nums) > 0 {
			d.done()
		}
	default: // a string
		d.keys[d.key] = ""
		d.key, d.nums = "", nil
	}
}

// scanTokens reads the file's tokens at the top level, the dictionaries
// there and the streams that follow them. ints maps object numbers to the
// integers they hold, -1 when an object is defined twice with two values.
func scanTokens(b []byte, lengths map[int]int) (map[int]int, *pdfScan) {
	sc := &pdfScan{}
	ints := map[int]int{}
	var (
		stack    []int // tDictOpen or tArrOpen
		deep     int   // opened past maxNest, not kept on the stack
		d        *pdfDict
		last     *pdfDict // the dictionary that just closed at the top
		lastEnd  = -1
		trailer  bool
		w1, w2   string // the last two words at the top, for "N G obj"
		objNum   = -1
		objToks  int
		objInt   int
		objIsInt bool
	)
	for i := 0; i < len(b); {
		k, s, e := lexPDF(b, i)
		if k == tEOF {
			break
		}
		i = e
		tok := ""
		if k == tWord {
			tok = string(b[s:e])
		}
		top := len(stack) == 0
		if top && objNum >= 0 {
			objToks++
			if v, err := strconv.Atoi(tok); err == nil && objToks == 1 {
				objInt, objIsInt = v, true
			} else if tok != "endobj" {
				objIsInt = false
			}
		}
		if d != nil && len(stack) == 1 && k != tDictClose && k != tArrClose {
			n := ""
			if k == tName {
				n, _ = name(b, s)
			}
			d.token(k, tok, n)
		}
		if d != nil && len(stack) == 2 && stack[1] == tArrOpen && k == tName && d.key == "Filter" {
			n, _ := name(b, s)
			d.filters = append(d.filters, n)
		}
		switch k {
		case tDictOpen, tArrOpen:
			if top && k == tDictOpen {
				d = &pdfDict{keys: map[string]string{}}
			}
			if len(stack) >= maxNest {
				deep++
			} else {
				stack = append(stack, k)
			}
			continue
		case tDictClose, tArrClose:
			if deep > 0 {
				deep--
				continue
			}
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			switch {
			case d != nil && len(stack) == 1 && d.key != "":
				// A dictionary or array value ended.
				if k == tArrClose {
					d.keys[d.key] = "array"
				} else {
					d.keys[d.key] = "dict"
				}
				d.key = ""
			case d != nil && len(stack) == 0:
				d.done()
				if d.encrypt && (trailer || d.keys["Type"] == "XRef") {
					sc.locked = true
				}
				last, lastEnd, d, trailer = d, e, nil, false
			}
			continue
		}
		if !top || k != tWord {
			continue
		}
		switch tok {
		case "obj":
			if n, err := strconv.Atoi(w2); err == nil && isInt(w1) {
				objNum, objToks, objIsInt = n, 0, false
			}
		case "endobj":
			if objNum >= 0 && objIsInt && objToks == 2 {
				if v, ok := ints[objNum]; !ok {
					ints[objNum] = objInt
				} else if v != objInt {
					ints[objNum] = -1
				}
			}
			objNum = -1
		case "trailer":
			trailer = true
		case "stream":
			if last != nil && onlySpace(b, lastEnd, s) {
				i = max(i, sc.stream(b, e, last, lengths))
				objNum = -1
			}
		}
		last, lastEnd = nil, -1
		w2, w1 = w1, tok
	}
	return ints, sc
}

// stream records the stream whose keyword ends at e, with the dictionary d,
// and returns where the tokens go on.
func (sc *pdfScan) stream(b []byte, e int, d *pdfDict, lengths map[int]int) int {
	s := pdfStream{start: nextLine(b, e), keys: d.keys, filters: d.filters, parms: d.parms}
	if v, ok := d.keys["Filter"]; ok && len(s.filters) == 0 && v != "null" {
		s.filters = []string{"?"} // a reference or something odd: not read here
	}
	if _, ok := d.keys["F"]; ok {
		s.filters = append(s.filters, "?") // the data is in another file
	}
	l := -1
	if v := d.keys["Length"]; len(v) > 4 && v[:4] == "ref " {
		if n, err := strconv.Atoi(v[4:]); err == nil && lengths != nil {
			if x, ok := lengths[n]; ok {
				l = x
			}
		}
	} else if n, err := strconv.Atoi(v); err == nil {
		l = n
	}
	if l >= 0 && s.start+l <= len(b) {
		p := s.start + l
		for p < len(b) && space(b[p]) {
			p++
		}
		if bytes.HasPrefix(b[p:], []byte("endstream")) {
			s.end, s.proven = s.start+l, true
			sc.streams = append(sc.streams, s)
			return p + 9
		}
	}
	// Readers then look for endstream themselves.
	next := len(b)
	if k := bytes.Index(b[s.start:], []byte("endstream")); k >= 0 {
		next = s.start + k + 9
	}
	s.end = next
	sc.streams = append(sc.streams, s)
	return next
}

func isInt(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
}

// onlySpace reports whether b[i:j] holds nothing but white space and
// comments.
func onlySpace(b []byte, i, j int) bool {
	if i < 0 || i > j {
		return false
	}
	k, _, _ := lexPDF(b[:j], i)
	return k == tEOF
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

// disarmStream writes p, which z unpacks to, again with its actions switched
// off. The result must fit where z was.
func disarmStream(z, p []byte) (out []byte, ok, act bool) {
	p = bytes.Clone(p)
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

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

// objHead is the start of an indirect object, "12 0 obj", written the many
// ways readers accept: any white space (NUL included), comments, and
// numbers with a sign or a point. A reader parses an object wherever its
// cross-reference table points, also inside the data of another stream.
var objHead = regexp.MustCompile(`[+-]?[\d.]+(?:[\x00\t\n\f\r ]|%[^\r\n]*)+[+-]?[\d.]+(?:[\x00\t\n\f\r ]|%[^\r\n]*)+obj`)

// Limits for streams the first reading of the tokens missed. Ordinary PDFs
// have none, so a file over them is not judged here.
const (
	maxMissed   = 2000     // streams found again from an object start
	maxResync   = 64 << 20 // bytes read again to find them
	maxBackward = 64       // object starts tried for one of them
)

// pdf switches a PDF's actions off in place. Each active name becomes a name
// of the same length that no reader knows, so every offset in the file stays
// right and the pages look the same.
//
// The file is read token by token, so a word inside a string or a comment is
// never taken for a keyword. A stream counts as stream data only when its
// /Length leads exactly to "endstream". Everything else is searched as plain
// text, so a mistake in the tokens means more searching, never less. A
// stream keyword the tokens did not reach, for example after a stray "(",
// is read again from the start of its object, as a reader would.
func pdf(raw []byte) ([]byte, int) {
	b, st, _ := pdfMail(raw)
	return b, st
}

// pdfMail is pdf, and also reports whether mail links were all that was
// switched off.
func pdfMail(raw []byte) ([]byte, int, bool) {
	b := bytes.Clone(raw)
	sc := scanPDF(b)
	if sc.broken {
		return raw, pdfBroken, false
	}
	budget := pdfBudget
	found, other := false, false
	var key *pdfKey
	if sc.locked {
		// An empty password locks nothing: every reader opens the file, so it
		// is opened here too and judged like any other.
		if key = openPDF(b); key != nil {
			sc.locked = false
		}
	}

	// Plain names everywhere, except in the data of proven streams that are
	// encoded: there they are bytes of something else. One actor for the
	// whole file, so its lookups have one budget.
	file := &actor{whole: b}
	at := 0
	for _, s := range sc.proven {
		if len(s.filters) == 0 {
			continue
		}
		if s.start > at {
			found = file.disarm(b[at:s.start]) || found
		}
		at = max(at, s.end)
	}
	if at < len(b) {
		found = file.disarm(b[at:]) || found
	}

	for _, s := range sc.streams {
		st := pdfClean
		if key != nil && !s.xref() {
			st = judgeOpened(b, s, key, &budget)
		} else {
			st = judge(b, s, sc.locked, &budget)
		}
		switch st {
		case pdfBroken:
			return raw, pdfBroken, false
		case pdfCleaned:
			found, other = true, true
		}
	}
	other = other || file.other
	switch {
	case sc.locked:
		return b, pdfLocked, file.mail && !other
	case found:
		return b, pdfCleaned, file.mail && !other
	}
	return b, pdfClean, false
}

// judgeOpened judges an encrypted stream by what it decrypts to. What was
// changed is encrypted again in place, to the same length.
func judgeOpened(b []byte, s pdfStream, key *pdfKey, budget *int) int {
	data := b[s.start:s.end]
	if !s.proven {
		// Its end is where readers stop: before endstream and the line end.
		data = bytes.TrimSuffix(data, []byte("endstream"))
		data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	}
	if s.proven && len(s.filters) > 0 && objHead.Match(data) {
		return pdfBroken // an object hidden in encoded data
	}
	plain, seal, ok := key.open(s.num, s.gen, data)
	if !ok {
		// Not encrypted, whatever the file says. A reader shows nothing of
		// it, or takes it as it is.
		if s.objstm() {
			return pdfBroken
		}
		return judge(b, s, false, budget)
	}
	o := s
	o.start, o.end = 0, len(plain)
	act := len(s.filters) == 0 && s.proven && disarm(plain)
	st := judge(plain, o, false, budget)
	if st == pdfClean && act {
		st = pdfCleaned
	}
	if st == pdfCleaned {
		copy(data, seal(plain))
	}
	return st
}

// judge looks at one stream's data, and switches actions off in it where it
// can. It writes into b.
func judge(b []byte, s pdfStream, locked bool, budget *int) int {
	if !s.proven {
		// Its end is not known for sure, so its bytes were searched as plain
		// text. An object stream is unpacked from its start, to see what a
		// reader would find in it.
		if s.objstm() {
			return unprovenStream(b[s.start:], locked, true, budget)
		}
		return pdfClean
	}
	data := b[s.start:s.end]
	if len(s.filters) > 0 && objHead.Match(data) {
		return pdfBroken // an object hidden in encoded data
	}
	if s.xref() || s.image() && !s.objstm() || len(s.filters) == 0 {
		return pdfClean
	}
	if !s.flate() {
		if s.objstm() && (!locked || looksText(data)) {
			return pdfBroken // objects packed in a way not read here
		}
		return pdfClean
	}
	n, st := flateStream(data, locked, s.objstm(), budget)
	if st == pdfCleaned {
		copy(data, n)
	}
	return st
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
// out. A read error returns what came before it. Every try costs at least
// 32 KB of the budget, so many tiny streams can't take long either.
func inflate(z []byte, budget *int) (p []byte, err error, over bool) {
	*budget -= 32 << 10
	if *budget < 0 {
		return nil, nil, true
	}
	r, err := zlib.NewReader(bytes.NewReader(z))
	if err != nil {
		return nil, err, false
	}
	lim := *budget
	p, err = io.ReadAll(io.LimitReader(r, int64(lim)+1))
	*budget -= min(len(p), lim)
	if len(p) > lim {
		return nil, nil, true
	}
	return p, err, false
}

// dryRun reports whether b holds an active name, without changing it.
func dryRun(b []byte) bool {
	// Where nothing can be switched off, an object an open action points
	// to, which can't be looked up, is not taken as an action.
	a := actor{lenient: true}
	for i := 0; i < len(b); i++ {
		if b[i] != '/' {
			continue
		}
		n, end := name(b, i)
		if a.active(b, i, end, n) {
			return true
		}
		i = end - 1
	}
	return false
}

// rawStreams lists every "stream" keyword read as plain bytes: where the
// word ends, and where its data would start.
func rawStreams(b []byte) [][2]int {
	var out [][2]int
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
			out = append(out, [2]int{j, s})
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
	num, gen   int // the object it belongs to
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
	broken  bool         // too many missed streams to judge
	objAt   map[int]bool // where "obj" keywords end that the tokens read
}

func (sc *pdfScan) inProven(i int) bool {
	k := sort.Search(len(sc.proven), func(k int) bool { return sc.proven[k].end > i })
	return k < len(sc.proven) && sc.proven[k].start <= i
}

// scanPDF reads the file twice: once to learn the plain integer objects that
// stream lengths may point to, and once with those lengths known. Then it
// finds again, from the start of their objects, the streams that the tokens
// missed.
func scanPDF(b []byte) *pdfScan {
	ints, _ := scanTokens(b, nil, 0, len(b), false)
	_, sc := scanTokens(b, ints, 0, len(b), false)
	sc.locked = lockedPDF(b, sc.locked)
	starts := map[int]bool{}
	for _, s := range sc.streams {
		starts[s.start] = true
	}
	mark := func() {
		sc.proven = sc.proven[:0]
		for _, s := range sc.streams {
			if s.proven {
				sc.proven = append(sc.proven, s)
			}
		}
		sort.Slice(sc.proven, func(i, j int) bool { return sc.proven[i].start < sc.proven[j].start })
	}
	mark()
	heads := objHead.FindAllIndex(b, -1)
	missed, read := 0, 0
	for _, r := range rawStreams(b) {
		kw, start := r[0], r[1]
		if starts[start] || sc.inProven(kw-6) {
			continue
		}
		// Object starts before the keyword, nearest first. One the tokens
		// read in step settles it: they did not see a stream there.
		h := sort.Search(len(heads), func(i int) bool { return heads[i][1] > kw-6 }) - 1
		for tried := 0; h >= 0 && tried < maxBackward; h, tried = h-1, tried+1 {
			if sc.objAt[heads[h][1]] {
				break
			}
			read += kw - heads[h][0]
			if read > maxResync {
				sc.broken = true
				return sc
			}
			_, again := scanTokens(b, ints, heads[h][0], kw, false)
			var hit *pdfStream
			for i := range again.streams {
				if again.streams[i].start == start {
					hit = &again.streams[i]
				}
			}
			if hit == nil {
				if tried == maxBackward-1 {
					sc.broken = true // too far from any object start read in step
					return sc
				}
				continue
			}
			if missed++; missed > maxMissed {
				sc.broken = true
				return sc
			}
			sc.streams = append(sc.streams, *hit)
			starts[start] = true
			break
		}
	}
	mark()
	return sc
}

// lockedPDF reads /Encrypt where readers do: in the trailer or cross
// reference stream that the last startxref leads to. A file without a
// usable startxref is read the way readers repair one, from any trailer.
func lockedPDF(b []byte, anyTrailer bool) bool {
	i := bytes.LastIndex(b, []byte("startxref"))
	if i < 0 {
		return anyTrailer
	}
	k, s, e := lexPDF(b, i+9)
	if k != tWord {
		return anyTrailer
	}
	off, err := strconv.Atoi(string(b[s:e]))
	if err != nil || off < 0 || off >= len(b) {
		return anyTrailer
	}
	_, sc := scanTokens(b, nil, off, len(b), true)
	return sc.locked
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
//
// It reads from b[from:] and stops at until. With one, it stops after the
// first dictionary at the top.
func scanTokens(b []byte, lengths map[int]int, from, until int, one bool) (map[int]int, *pdfScan) {
	sc := &pdfScan{objAt: map[int]bool{}}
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
		objGen   int
		objToks  int
		objInt   int
		objIsInt bool
	)
	for i := from; i < until; {
		k, s, e := lexPDF(b, i)
		if k == tEOF || s >= until {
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
				if one {
					return ints, sc
				}
			}
			continue
		}
		if !top || k != tWord {
			continue
		}
		switch tok {
		case "obj":
			sc.objAt[e] = true
			if n, err := strconv.Atoi(w2); err == nil && isInt(w1) {
				objNum, objToks, objIsInt = n, 0, false
				objGen, _ = strconv.Atoi(w1)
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
				if k := len(sc.streams) - 1; objNum >= 0 {
					sc.streams[k].num, sc.streams[k].gen = objNum, objGen
				}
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
	if v, ok := d.keys["Filter"]; ok && len(s.filters) == 0 && v != "null" && v != "array" {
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

// disarm renames active names in b, the data of a stream, in place. An
// open action there that points to an object is switched off: objects in a
// stream have no "obj" to be found by.
func disarm(b []byte) bool { return (&actor{}).disarm(b) }

// disarm renames active names in b, a piece of a.whole, in place.
func (a *actor) disarm(b []byte) (changed bool) {
	a.prev, a.prevEnd = "", 0
	for i := 0; i < len(b); i++ {
		if b[i] != '/' {
			continue
		}
		n, end := name(b, i)
		if a.active(b, i, end, n) {
			changed = true
			if n != "URI" {
				a.other = true
			}
			for k := i + 1; k < end; k++ {
				b[k] = 'z'
			}
		}
		i = end - 1
	}
	return changed
}

// actor decides which names make a PDF act. Besides the names in pdfActs,
// that is an open action that does more than choose the page and view the
// file opens at, a thread action, which can open another file, and a file
// named by a web address (ISO 32000-1, 12.6.4.6 and 7.11.5). A link a person
// clicks stays.
type actor struct {
	whole    []byte // the file, where objects are looked up; nil for none
	prev     string // the name before the one being judged
	prevEnd  int
	resolved int // objects looked up, for all open actions together
	lenient  bool
	mail     bool // a mail link was switched off
	other    bool // something else was
}

func (a *actor) active(b []byte, i, end int, n string) bool {
	prev := ""
	if a.prevEnd <= i && onlySpace(b, a.prevEnd, i) {
		prev = a.prev
	}
	a.prev, a.prevEnd = n, end
	switch {
	case pdfActs[n]:
		return true
	case n == "OpenAction":
		return !a.viewOnly(b, end)
	case n == "Thread":
		return prev == "S"
	case n == "URL":
		return prev == "FS"
	case n == "URI" && prev != "S":
		// The target of a URI action. A mail link would make the owner's mail
		// app write from the owner's own address, and the target can't be
		// written again in place, so the action is switched off.
		if mailURI(b, end) {
			a.mail = true
			return true
		}
	}
	return false
}

// mailURI reports whether the value at b[i:] is a mail link, or a reference
// to an object, which can't be told without looking it up (ISO 32000-1,
// 12.6.4.7: the URI is a string).
func mailURI(b []byte, i int) bool {
	k, s, e := lexPDF(b, i)
	switch k {
	case tString:
		v := pdfString(b[s:e])
		if v == nil && e-s > 2 && b[s] == '<' {
			return true // hex readers disagree on, so it can't be told
		}
		if len(v) >= 2 && v[0] == 0xfe && v[1] == 0xff {
			var o []byte
			for j := 2; j+1 < len(v); j += 2 {
				if v[j] == 0 {
					o = append(o, v[j+1])
				} else {
					o = append(o, '?')
				}
			}
			v = o
		}
		v = bytes.TrimLeft(v, "\x00\t\n\f\r ")
		return len(v) >= 7 && bytes.EqualFold(v[:7], []byte("mailto:"))
	case tWord:
		k2, _, e2 := lexPDF(b, e)
		k3, s3, e3 := lexPDF(b, e2)
		return k2 == tWord && k3 == tWord && string(b[s3:e3]) == "R"
	}
	return false
}


// viewOnly reports whether the open action at b[i:] is a destination, or a
// GoTo action with no action after it (ISO 32000-1, 12.3.2 and 12.6.4.2).
// One that can't be told is switched off: the file then opens at its first
// page.
func (a *actor) viewOnly(b []byte, i int) bool {
	k, s, e := lexPDF(b, i)
	switch k {
	case tArrOpen:
		return true
	case tDictOpen:
		return goTo(b, s)
	case tWord:
		k2, s2, e2 := lexPDF(b, e)
		k3, s3, e3 := lexPDF(b, e2)
		if k2 != tWord || k3 != tWord || string(b[s3:e3]) != "R" || !isInt(string(b[s:e])) || !isInt(string(b[s2:e2])) {
			return false
		}
		if a.whole == nil {
			return a.lenient
		}
		if a.resolved++; a.resolved > 16 {
			return false
		}
		re, err := regexp.Compile(`(?:^|[^0-9])` + regexp.QuoteMeta(string(b[s:e])) + `[\x00\t\n\f\r ]+` + regexp.QuoteMeta(string(b[s2:e2])) + `[\x00\t\n\f\r ]+obj`)
		if err != nil {
			return false
		}
		// Every definition of the object, since readers differ in which
		// one they take.
		found := re.FindAllIndex(a.whole, 64)
		for _, m := range found {
			switch k, s, _ := lexPDF(a.whole, m[1]); k {
			case tArrOpen:
			case tDictOpen:
				if !goTo(a.whole, s) {
					return false
				}
			default:
				return false
			}
		}
		return len(found) > 0 && len(found) < 64
	}
	return false
}

// goTo reports whether the dictionary at b[i] is a GoTo action without a
// Next entry.
func goTo(b []byte, i int) bool {
	depth, key, number := 0, "", false
	isGoTo, next := false, false
	for n := 0; n < 4096; n++ {
		k, s, e := lexPDF(b, i)
		if k == tEOF {
			return false
		}
		i = e
		switch k {
		case tDictOpen, tArrOpen:
			if depth++; depth == 2 && key == "" {
				return false // a value without a key
			}
			continue
		case tDictClose, tArrClose:
			if depth--; depth == 0 {
				return isGoTo && !next
			}
			if depth == 1 {
				key, number = "", false
			}
			continue
		}
		if depth != 1 {
			continue
		}
		w := ""
		if k == tWord {
			w = string(b[s:e])
		}
		switch {
		case k == tName && (key == "" || number):
			key, number = "", false
			key, _ = name(b, s)
			if key == "Next" {
				next = true
			}
		case key == "":
			return false
		case k == tName:
			v, _ := name(b, s)
			if key == "S" {
				isGoTo = v == "GoTo"
			}
			key = ""
		case w == "R":
			key, number = "", false
		case k == tWord:
			number = true
		default:
			key = ""
		}
	}
	return false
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

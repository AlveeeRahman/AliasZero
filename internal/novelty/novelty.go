// Package novelty tells how suspicious a mail is next to ordinary mail, from
// the first mail on.
//
// Nobody has to label anything and there is no list of known attacks. Each
// mail becomes a short row of counts in which more is always worse, such as
// how many links name one site and open another. How rare each count is
// among ordinary mail adds up to one score (Li et al., "ECOD", IEEE TKDE,
// arXiv:2201.00382, here with the bad side only). A conformal p-value then
// says how often ordinary mail scores at least that high (Bates et al.,
// Annals of Statistics 51(1), 2023), so labelling below Alpha labels about
// that share of ordinary mail.
//
// A new address has no mail to compare with, so everyday.csv ships what
// ordinary public mail looks like. It counts as 200 mails at first. Every
// mail that arrives here takes the place of one of them, so after 200 mails
// only this address's own mail counts.
//
// It learns as mail comes in, because the window moves along. A stranger
// can't teach it that attacks are normal by sending many: all the mail of one
// sender together counts as one mail (Kloft and Laskov, arXiv:1003.0078, show
// that a cap on what one source adds bounds what poisoning can achieve).
package novelty

import (
	_ "embed"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	// Window is how many mails are remembered.
	Window = 500
	// Warm is how many mails everyday.csv stands for at the start.
	Warm = 200
	// Alpha is the share of ordinary mail that may be labelled by mistake.
	Alpha = 0.01
	// PerSender is how many of the remembered mails one sender may fill.
	PerSender = Window / 20
	// A mail is only labelled when at least signs of its columns are among
	// the rarest share of ordinary mail. One odd thing alone is common.
	signs = 2
	rare  = 0.25
)

// Row is one mail as counts, always in the same order.
type Row []float64

// Mail is a remembered mail. Sender is any key that is the same for all mail
// of one sender.
type Mail struct {
	Sender string
	Row    Row
}

//go:embed everyday.csv
var everydayCSV string

// everyday holds counts taken from public ordinary mail. See everyday.md.
var everyday = func() []Row {
	var out []Row
	for _, l := range strings.Split(strings.TrimSpace(everydayCSV), "\n") {
		var r Row
		for _, f := range strings.Split(l, ",") {
			v, err := strconv.ParseFloat(f, 64)
			if err != nil {
				panic("everyday.csv: " + err.Error())
			}
			r = append(r, v)
		}
		out = append(out, r)
	}
	return out
}()

// Next moves the level after every scored mail (Gibbs and Candes, "Adaptive
// Conformal Inference Under Distribution Shift", arXiv:2106.00170). A label
// makes the check a little stricter with itself, every quiet mail a little
// more watchful. Over time the share of labelled mail settles at Alpha even
// when the mail changes its nature. The bounds stop a flood of strange mail
// from switching the check off.
func Next(level float64, labelled bool) float64 {
	const step = 0.002
	level += step * Alpha
	if labelled {
		level -= step
	}
	return math.Max(Alpha/2, math.Min(2*Alpha, level))
}

type example struct {
	row    Row
	weight float64
}

// Score returns the p-value of x next to the mails seen here and, while
// those are few, everyday mail. columns are the counts that are rare in
// ordinary mail, the rarest first.
func Score(seen []Mail, x Row) (p float64, columns []int) {
	bag, own, from := []example{{x, 1}}, 0.0, map[string]float64{}
	for _, m := range seen {
		if len(m.Row) == len(x) {
			from[m.Sender]++
		}
	}
	for _, m := range seen {
		if len(m.Row) == len(x) {
			w := 1 / from[m.Sender]
			bag, own = append(bag, example{m.Row, w}), own+w
		}
	}
	if gap := Warm - own; gap > 0 {
		var fit []Row
		for _, r := range everyday {
			if len(r) == len(x) {
				fit = append(fit, r)
			}
		}
		for _, r := range fit {
			bag = append(bag, example{r, gap / float64(len(fit))})
		}
	}
	total := 0.0
	for _, e := range bag {
		total += e.weight
	}
	// tail is the share of mails with at least this count. A count of zero
	// is never a sign.
	tail := func(j int, v float64) float64 {
		if !(v > 0) {
			return 1
		}
		s := 0.0
		for _, e := range bag {
			if e.row[j] >= v {
				s += e.weight
			}
		}
		return s / total
	}
	score := func(r Row) float64 {
		s := 0.0
		for j, v := range r {
			s -= math.Log(tail(j, v))
		}
		return s
	}
	mine, atLeast := score(x), 0.0
	for _, e := range bag {
		if score(e.row) >= mine-1e-9 {
			atLeast += e.weight
		}
	}
	tails := make([]float64, len(x))
	for j, v := range x {
		if tails[j] = tail(j, v); tails[j] <= rare {
			columns = append(columns, j)
		}
	}
	sort.SliceStable(columns, func(a, b int) bool { return tails[columns[a]] < tails[columns[b]] })
	return atLeast / total, columns
}

// Odd says whether a mail with this p-value and these columns is labelled.
func Odd(p, level float64, columns []int) bool {
	return p <= level && len(columns) >= signs
}

// Package novelty tells how unusual a mail is for this address.
//
// Nobody has to label anything and there is no list of known attacks. Each
// mail becomes a short row of numbers. The distance to its nearest neighbours
// among the last mails says how strange it is, and a conformal p-value says
// how often a mail like the usual ones would look at least that strange
// (Bates et al., "Testing for Outliers with Conformal p-values", Annals of
// Statistics 51(1), 2023). Labelling below Alpha therefore labels at most
// about that share of ordinary mail, whatever ordinary looks like here. That
// holds as long as the mail does not change its nature overnight.
//
// It learns as mail comes in, because the window moves along. A stranger
// can't teach it that attacks are normal by sending many: one sender's domain
// fills only a small part of the window (Kloft and Laskov, arXiv:1003.0078,
// show that a cap like this bounds what poisoning can achieve).
package novelty

import (
	"math"
	"sort"
)

const (
	// Window is how many mails are remembered.
	Window = 500
	// Warm is how many it needs before it says anything.
	Warm = 200
	// Alpha is the share of ordinary mail that may be labelled by mistake.
	Alpha = 0.01
	// PerSender is how many of the remembered mails one domain may fill.
	PerSender = Window / 20
	near      = 5
	standout  = 3.0 // spreads away from the middle
)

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

// Row is one mail as numbers, always in the same order.
type Row []float64

// Score returns the p-value of x among past, and the column that makes it
// stand out the most, or -1 when none stands out clearly. ok is false while
// there is too little to go by.
func Score(past []Row, x Row) (p float64, column int, ok bool) {
	var rows []Row
	for _, r := range past {
		if len(r) == len(x) {
			rows = append(rows, r)
		}
	}
	if len(rows) < Warm || len(x) == 0 {
		return 1, -1, false
	}
	// Full conformal: the new mail is put in the bag, every mail is scored
	// against the others the same way, and x is ranked among them.
	bag := append(append(make([]Row, 0, len(rows)+1), rows...), x)
	z := scale(bag)
	last := len(z) - 1
	mine := lonely(z, last)
	atLeast := 0
	for i := range z {
		if i == last || lonely(z, i) >= mine {
			atLeast++
		}
	}
	// Where many mails are alike to the digit, a small difference is already
	// the loneliest one. So a column must also stand out clearly.
	best := standout
	column = -1
	for j, v := range z[last] {
		if a := math.Abs(v); a > best {
			best, column = a, j
		}
	}
	return float64(atLeast) / float64(len(z)), column, true
}

// scale centres every column on its median and divides by its spread, so no
// column wins by its unit and a few odd mails do not move the scale.
func scale(rows []Row) []Row {
	d := len(rows[0])
	out := make([]Row, len(rows))
	for i := range out {
		out[i] = make(Row, d)
	}
	col := make([]float64, len(rows))
	for j := 0; j < d; j++ {
		mean, sq := 0.0, 0.0
		for i, r := range rows {
			v := r[j]
			if math.IsNaN(v) || math.IsInf(v, 0) {
				v = 0
			}
			col[i] = v
			mean += v
		}
		mean /= float64(len(rows))
		for _, v := range col {
			sq += (v - mean) * (v - mean)
		}
		s := append([]float64(nil), col...)
		sort.Float64s(s)
		mid := s[len(s)/2]
		spread := (s[len(s)*9/10] - s[len(s)/10]) / 2.56
		if spread == 0 { // nearly always the same value, as a yes or no is
			spread = math.Sqrt(sq / float64(len(rows)))
		}
		if spread == 0 {
			continue
		}
		for i, v := range col {
			out[i][j] = math.Max(-8, math.Min(8, (v-mid)/spread))
		}
	}
	return out
}

// lonely is the mean distance from row i to its nearest neighbours.
func lonely(z []Row, i int) float64 {
	var best [near]float64
	for k := range best {
		best[k] = math.Inf(1)
	}
	for j := range z {
		if j == i {
			continue
		}
		s := 0.0
		for c, v := range z[i] {
			e := v - z[j][c]
			s += e * e
		}
		for k := range best {
			if s < best[k] {
				copy(best[k+1:], best[k:near-1])
				best[k] = s
				break
			}
		}
	}
	t := 0.0
	for _, v := range best {
		t += math.Sqrt(v)
	}
	return t / near
}

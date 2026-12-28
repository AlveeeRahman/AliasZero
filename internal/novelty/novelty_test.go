package novelty

import (
	"math/rand"
	"testing"
	"time"
)

// ordinary draws a mail from three kinds of everyday mail.
func ordinary(r *rand.Rand) Row {
	b := func(p float64) float64 {
		if r.Float64() < p {
			return 1
		}
		return 0
	}
	switch r.Intn(3) {
	case 0: // a person
		return Row{6 + r.NormFloat64(), b(.5), 0, float64(r.Intn(2)), b(.1), 0, 1}
	case 1: // a newsletter
		return Row{10 + r.NormFloat64(), b(.1), 3 + r.NormFloat64(), 0, 0, b(.2), 1}
	}
	return Row{8 + r.NormFloat64(), b(.3), 1 + r.Float64(), 0, b(.3), 0, b(.9)}
}

func TestFalseAlarmsStayUnderAlpha(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	labelled, n := 0, 0
	for run := 0; run < 6; run++ {
		var past []Row
		for i := 0; i < Window; i++ {
			past = append(past, ordinary(r))
		}
		for i := 0; i < 250; i++ {
			x := ordinary(r)
			if p, _, ok := Score(past, x); ok && p <= Alpha {
				labelled++
			}
			n++
			past = append(past[1:], x)
		}
	}
	t.Logf("%d of %d ordinary mails labelled", labelled, n)
	if float64(labelled) > 2*Alpha*float64(n) {
		t.Errorf("%d of %d ordinary mails labelled, more than twice the promise", labelled, n)
	}
}

func TestStrangeMailStandsOut(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	var past []Row
	for i := 0; i < Window; i++ {
		past = append(past, ordinary(r))
	}
	p, col, ok := Score(past, Row{7, 1, 0, 9, 1, 1, 0})
	if !ok || p > Alpha || col != 3 {
		t.Errorf("p=%v column=%d ok=%v", p, col, ok)
	}
	if _, _, ok := Score(past[:Warm-1], Row{7, 1, 0, 9, 1, 1, 0}); ok {
		t.Error("spoke with too little to go by")
	}
}

func TestFast(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	var past []Row
	for i := 0; i < Window; i++ {
		x := make(Row, 24)
		for j := range x {
			x[j] = r.Float64()
		}
		past = append(past, x)
	}
	st := time.Now()
	Score(past, past[0])
	if d := time.Since(st); d > 2*time.Second {
		t.Errorf("one mail took %s", d)
	}
}

// Mail changes its nature halfway. The adjusting level brings the share of
// labelled mail back to about Alpha.
func TestLevelFollowsChange(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	var past []Row
	for i := 0; i < Window; i++ {
		past = append(past, ordinary(r))
	}
	level, labelled, n := Alpha, 0, 3000
	for i := 0; i < n; i++ {
		x := ordinary(r)
		if i > n/3 { // slowly longer mails with more links
			x[0] += 4 * float64(i) / float64(n)
			x[2] += 3 * float64(i) / float64(n)
		}
		p, _, _ := Score(past, x)
		odd := p <= level
		if odd {
			labelled++
		}
		level = Next(level, odd)
		past = append(past[1:], x)
	}
	t.Logf("%d of %d labelled, level %.4f", labelled, n, level)
	if labelled > n*3/200 {
		t.Errorf("%d of %d ordinary mails labelled", labelled, n)
	}
	for i := 0; i < 1000; i++ {
		level = Next(level, true)
	}
	if level < Alpha/2 {
		t.Error("a flood switched the check off")
	}
}

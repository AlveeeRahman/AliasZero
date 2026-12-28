package novelty

import (
	"math/rand"
	"strconv"
	"testing"
)

// Three streams of ordinary mail unlike the shipped one: many senders whose
// domain vouches for nothing, a lot of hidden preview text, or a lot of talk
// about money.
func stream(r *rand.Rand, unproven, hidden, money float64) Row {
	x := append(Row(nil), everyday[r.Intn(len(everyday))]...)
	for j, p := range map[int]float64{1: hidden, 3: unproven, 5: money} {
		if x[j] = 0; r.Float64() < p {
			x[j] = float64(1 + r.Intn(2))
			if j == 3 {
				x[j] = 1
			}
		}
	}
	return x
}

func TestFalseAlarmsFromTheFirstMailOn(t *testing.T) {
	for _, s := range [][3]float64{{.2, .1, .2}, {.7, .1, .2}, {.2, .8, .2}, {.2, .1, .9}, {.5, .5, .5}} {
		r := rand.New(rand.NewSource(5))
		early, late, nEarly, nLate := 0, 0, 0, 0
		for run := 0; run < 20; run++ {
			var seen []Mail
			level := Alpha
			for i := 0; i < 300; i++ {
				x := stream(r, s[0], s[1], s[2])
				p, cols := Score(seen, x)
				odd := Odd(p, level, cols)
				level = Next(level, odd)
				seen = append(seen, Mail{strconv.Itoa(i), x})
				if i < 30 {
					nEarly++
				} else {
					nLate++
				}
				if odd && i < 30 {
					early++
				} else if odd {
					late++
				}
			}
		}
		t.Logf("%v: first 30 mails %.2f%%, then %.2f%%", s, 100*float64(early)/float64(nEarly), 100*float64(late)/float64(nLate))
		if float64(early) > 0.04*float64(nEarly) || float64(late) > 0.015*float64(nLate) {
			t.Errorf("%v: too many ordinary mails labelled", s)
		}
	}
}

// links that lie, hidden text, invisible, unproven, answers elsewhere, money,
// made-up domain, strange links, borrowed name
func TestAttacksStandOutFromTheFirstMailOn(t *testing.T) {
	for _, x := range []Row{
		{0, 0, 0, 1, 0, 2, 2, 0, 0},
		{3, 0, 0, 1, 0, 1, 0, 0, 0},
		{0, 0, 40, 1, 0, 0, 0, 1, 0},
		{0, 0, 0, 1, 1, 1, 0, 0, 1},
	} {
		p, cols := Score(nil, x)
		if !Odd(p, Alpha, cols) {
			t.Errorf("%v: p=%.4f columns=%v", x, p, cols)
		}
	}
	for _, x := range []Row{{0, 0, 0, 0, 0, 0, 0, 0, 0}, {0, 0, 0, 1, 0, 0, 0, 0, 0}, {0, 1, 0, 0, 0, 1, 0, 0, 0}, {0, 0, 0, 0, 1, 0, 0, 0, 0}} {
		if p, cols := Score(nil, x); Odd(p, Alpha, cols) {
			t.Errorf("ordinary %v: p=%.4f columns=%v", x, p, cols)
		}
	}
}

// A sender who fills all the room one domain may have can't make an attack
// look normal.
func TestOneSenderCantTeachIt(t *testing.T) {
	r := rand.New(rand.NewSource(6))
	x := Row{3, 0, 40, 1, 1, 3, 2, 1, 1}
	var seen []Mail
	for i := 0; i < Window-PerSender; i++ {
		seen = append(seen, Mail{strconv.Itoa(i), everyday[r.Intn(len(everyday))]})
	}
	p0, _ := Score(seen, x)
	for i := 0; i < PerSender; i++ {
		seen = append(seen, Mail{"one", x})
	}
	p, _ := Score(seen, x)
	t.Logf("p was %.4f and is %.4f after one domain sent it %d times", p0, p, PerSender)
	if p0 > Alpha || p > Alpha {
		t.Error("the attack does not stand out")
	}
}

func TestLevelStaysInBounds(t *testing.T) {
	level := Alpha
	for i := 0; i < 1000; i++ {
		level = Next(level, true)
	}
	if level < Alpha/2 {
		t.Error("a flood switched the check off")
	}
	for i := 0; i < 1_000_000; i++ {
		level = Next(level, false)
	}
	if level > 2*Alpha {
		t.Error("quiet months made it jumpy")
	}
}

func TestOldRowsAreIgnored(t *testing.T) {
	if p, _ := Score([]Mail{{"a", Row{1, 2}}, {"b", nil}}, everyday[0]); p <= 0 || p > 1 {
		t.Error(p)
	}
}

func BenchmarkScore(b *testing.B) {
	seen := make([]Mail, Window)
	for i := range seen {
		seen[i] = Mail{strconv.Itoa(i), everyday[i%len(everyday)]}
	}
	for b.Loop() {
		Score(seen, everyday[0])
	}
}

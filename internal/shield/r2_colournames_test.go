package shield

import "testing"

// Every name the shield accepts as a colour has a value it can judge.
func TestR2ColourNamesHaveValues(t *testing.T) {
	if len(namedRGB) != 148 {
		t.Errorf("CSS Color 4 names 148 colours, the table has %d", len(namedRGB))
	}
	for n := range namedRGB {
		if _, ok := rgb(n); !ok || colour(n) != n {
			t.Errorf("%s", n)
		}
	}
}

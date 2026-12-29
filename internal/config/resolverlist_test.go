package config

import (
	"strings"
	"testing"
)

func TestResolverLists(t *testing.T) {
	for _, name := range []string{"ALIASZERO_DANE_RESOLVER", "ALIASZERO_PIPE_RESOLVER"} {
		get := func(extra map[string]string) func(string, string) string {
			return func(k, def string) string {
				if v, ok := extra[k]; ok {
					return v
				}
				return def
			}
		}
		ok := []string{"127.0.0.1:53", "127.0.0.1:53,127.0.0.1:5353", " [::1]:53 , 127.0.0.1:5353 , localhost:5300 "}
		for _, v := range ok {
			if errs := checkResolver(get(nil), name, v); len(errs) != 0 {
				t.Errorf("%s=%q refused: %v", name, v, errs)
			}
		}
		bad := map[string]string{
			"four":        "127.0.0.1:53,127.0.0.1:54,127.0.0.1:55,127.0.0.1:56",
			"no port":     "127.0.0.1:53,127.0.0.1",
			"twice":       "127.0.0.1:53,127.0.0.1:53",
			"remote":      "127.0.0.1:53,9.9.9.9:53",
			"only commas": ",,",
		}
		for why, v := range bad {
			if errs := checkResolver(get(nil), name, v); len(errs) == 0 || !strings.Contains(errs[0].Error(), name) {
				t.Errorf("%s (%s) %q accepted: %v", name, why, v, errs)
			}
		}
		if errs := checkResolver(get(map[string]string{name + "_REMOTE": "on"}), name, "127.0.0.1:53,9.9.9.9:53"); len(errs) != 0 {
			t.Errorf("%s remote with _REMOTE=on: %v", name, errs)
		}
	}
}

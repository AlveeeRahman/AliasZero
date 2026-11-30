package config

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
)

var envLine = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*=`)

// ReadEnvFile reads KEY=value lines as plain text, the way systemd's
// EnvironmentFile does for simple values. Nothing in the file is run, so a
// value with spaces, quotes or $( ) is kept as written. Blank lines and lines
// starting with # are skipped. Surrounding double or single quotes are
// removed.
func ReadEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !envLine.MatchString(line) {
			return nil, fmt.Errorf("%s line %d is not KEY=value", path, n)
		}
		k, v, _ := strings.Cut(line, "=")
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out, sc.Err()
}

// WithFile returns a lookup that prefers the process environment and falls
// back to the values read from a file.
func WithFile(file map[string]string) func(string) string {
	return func(k string) string {
		if v, ok := os.LookupEnv(k); ok {
			return v
		}
		return file[k]
	}
}

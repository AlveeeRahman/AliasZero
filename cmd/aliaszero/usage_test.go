package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// topCommands reads the command names that main's switch accepts.
func topCommands(t *testing.T) []string {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" {
			continue
		}
		for _, st := range fn.Body.List {
			sw, ok := st.(*ast.SwitchStmt)
			if !ok {
				continue
			}
			for _, c := range sw.Body.List {
				for _, e := range c.(*ast.CaseClause).List {
					lit, ok := e.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					s, _ := strconv.Unquote(lit.Value)
					names = append(names, s)
				}
			}
		}
	}
	if len(names) < 30 {
		t.Fatalf("found only %d commands in main", len(names))
	}
	return names
}

func usageList() string { return strings.SplitN(usage, "\n\n", 3)[1] }

func TestHelpNamesEveryCommand(t *testing.T) {
	for _, c := range topCommands(t) {
		if c == "-h" || c == "--help" {
			continue
		}
		if !regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(c) + `( |$)`).MatchString(usageList()) {
			t.Errorf("aliaszero %s is missing from the help text", c)
		}
	}
}

func TestReadmeCommandListMatchesHelp(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	const mark = "`aliaszero help` prints this list:\n\n```\n"
	s := string(b)
	i := strings.Index(s, mark)
	if i < 0 {
		t.Fatal("README.md has no command list")
	}
	s = s[i+len(mark):]
	got := s[:strings.Index(s, "```\n")]
	if got != usageList()+"\n" {
		t.Error("the command list in README.md differs from aliaszero help. Copy the help text into it.")
	}
}

func TestCommandLinePageNamesEveryCommand(t *testing.T) {
	b, err := os.ReadFile("../../docs-src/command-line.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range topCommands(t) {
		if c == "-h" || c == "--help" {
			continue
		}
		if !strings.Contains(string(b), "`aliaszero "+c) {
			t.Errorf("docs-src/command-line.md does not list aliaszero %s", c)
		}
	}
}

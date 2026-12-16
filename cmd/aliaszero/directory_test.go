package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestDomainsAndAddressesFromTheCommandLine(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir, "ALIASZERO_ALIAS_INBOXES=support@example.com=desk@mail.example")
	run := func(cmd string, args ...string) (string, error) {
		var out bytes.Buffer
		err := manage(cmd, append([]string{"--env", env}, args...), &out, quiet)
		return out.String(), err
	}
	mustFail := func(want string, cmd string, args ...string) {
		t.Helper()
		if _, err := run(cmd, args...); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s %v: want an error with %q, got %v", cmd, args, want, err)
		}
	}

	mustFail("not on example.com", "addresses", "add", "Help <help@second.example>")
	mustFail("already in the settings file", "domains", "add", "example.com")
	mustFail("not a domain", "domains", "add", "second")
	mustFail("would loop", "domains", "add", "mail.example")
	mustFail("Remove it there", "domains", "remove", "example.com")

	if out, err := run("domains", "add", "Second.Example"); err != nil || !strings.Contains(out, "no restart") || !strings.Contains(out, "Email Routing") {
		t.Fatalf("domains add: %v %s", err, out)
	}
	mustFail("already in the database", "domains", "add", "second.example")
	if out, _ := run("domains"); !strings.Contains(out, "example.com") || !strings.Contains(out, "second.example  database") {
		t.Fatalf("domains:\n%s", out)
	}

	mustFail("reply prefix", "addresses", "add", "reply+x@second.example")
	mustFail("in ALIASZERO_ALIASES", "addresses", "add", "Support <support@example.com>")
	mustFail("would loop", "addresses", "add", "help@second.example", "--owners", "me@example.com")
	mustFail("plain address", "addresses", "add", "help@second.example", "--owners", "Me <me@mail.example>")
	mustFail("already answers for", "addresses", "add", "help@second.example", "--owners", "owner@mail.example")
	mustFail("already answers for", "addresses", "add", "help@second.example", "--owners=desk@mail.example")
	mustFail("usage", "addresses", "add", "help@second.example", "--owner", "x@mail.example")

	if out, err := run("addresses", "add", "Second Help <Help@Second.Example>"); err != nil || !strings.Contains(out, "help@second.example now forwards to the shared mailboxes") {
		t.Fatalf("addresses add: %v %s", err, out)
	}
	if out, err := run("addresses", "add", "Second Help <help@second.example>"); err != nil || !strings.Contains(out, "already set up") {
		t.Fatalf("addresses add again: %v %s", err, out)
	}
	if out, err := run("addresses", "add", "Billing <billing@second.example>", "--owners", "money@mail.example,books@mail.example"); err != nil || !strings.Contains(out, "money@mail.example, books@mail.example") {
		t.Fatalf("addresses add with owners: %v %s", err, out)
	}
	mustFail("already answers for", "addresses", "add", "sales@second.example", "--owners", "money@mail.example")
	if _, err := run("addresses", "add", "Sales <sales@second.example>", "--owners", "money@mail.example,books@mail.example"); err != nil {
		t.Fatalf("the same group of mailboxes can answer for two addresses: %v", err)
	}

	out, _ := run("addresses")
	for _, want := range []string{"support@example.com", "desk@mail.example", "help@second.example", "owner@mail.example (database)", "billing@second.example", "money@mail.example, books@mail.example (database)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("addresses does not show %q:\n%s", want, out)
		}
	}
	if out, err := run("pause", "billing@second.example"); err != nil || !strings.Contains(out, "is paused") {
		t.Fatalf("pause a database address: %v %s", err, out)
	}
	if out, _ := run("addresses"); !strings.Contains(out, "paused") {
		t.Fatalf("addresses after pause:\n%s", out)
	}

	mustFail("still has support addresses", "domains", "remove", "second.example")
	mustFail("Remove it there", "addresses", "remove", "support@example.com")
	for _, a := range []string{"help@second.example", "billing@second.example", "sales@second.example"} {
		if _, err := run("addresses", "remove", a); err != nil {
			t.Fatal(a, err)
		}
	}
	mustFail("not in the database", "addresses", "remove", "help@second.example")
	if out, err := run("domains", "remove", "second.example"); err != nil || !strings.Contains(out, "removed second.example") {
		t.Fatalf("domains remove: %v %s", err, out)
	}
	mustFail("not in the database", "domains", "remove", "second.example")
}

func TestTheDoctorChecksDomainsFromTheDatabase(t *testing.T) {
	dir := t.TempDir()
	makeDB(t, dir)
	env := writeEnv(t, dir)
	if err := manage("domains", []string{"--env", env, "add", "second.example"}, &bytes.Buffer{}, quiet); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	doctor([]string{"--env", env}, &out, quiet, fakeDNS{err: errors.New("offline")})
	for _, want := range []string{"MX for second.example", "the database adds 1 domain(s)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("doctor does not say %q:\n%s", want, out.String())
		}
	}
}

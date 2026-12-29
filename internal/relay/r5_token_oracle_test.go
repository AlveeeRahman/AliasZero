package relay

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// strangerTo is a mail from someone who is not the owner, written to a
// reply address. It carries a DKIM signature header of its own domain, so
// checking it costs a key lookup as a real outsider's mail does.
func strangerTo(rcpt, id string) []byte {
	return []byte(crlf(`DKIM-Signature: v=1; a=rsa-sha256; d=probe.example; s=s1; c=relaxed/relaxed; h=from:to:subject:date:message-id; bh=AAAA; b=AAAA
From: Probe <probe@probe.example>
To: ` + rcpt + `
Subject: hello
Date: Mon, 30 Nov 2026 09:00:00 +0000
Message-ID: <` + id + `>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

hi
`))
}

// final-fwd row 6, r1-owner 5: an outsider's mail to a real conversation's
// reply address got "only accepts replies from the mailbox owner", and to a
// made-up one "unknown or expired conversation", so the answer told a real
// token from a guess. Both now get the stranger's answer, after the same
// sender check, with the same key lookups. Only mail that passes the owner
// check learns that a conversation is unknown.
func TestR5AnOutsiderCantTellARealReplyTokenFromAMadeUpOne(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	real := f.forward(t)
	lookup := f.relay.cfg.LookupTXT
	var lookups atomic.Int64
	f.relay.cfg.LookupTXT = func(name string) ([]string, error) {
		lookups.Add(1)
		return lookup(name)
	}
	made := "abcdefghijklmnopqrst"
	if made == real {
		made = "bcdefghijklmnopqrstu"
	}
	probe := func(token string, i int) (string, int64, time.Duration) {
		before := lookups.Load()
		start := time.Now()
		_, err := f.relay.Handle(ctx, envFrom, "reply+"+token+"@example.com", strangerTo("reply+"+token+"@example.com", "p"+token+string(rune('a'+i%26))+"@probe.example"))
		took := time.Since(start)
		return answer("", err), lookups.Load() - before, took
	}
	const rounds = 41
	var realTimes, madeTimes []time.Duration
	for i := 0; i < rounds; i++ {
		ra, rl, rt := probe(real, i)
		ma, ml, mt := probe(made, i)
		if ra != ma {
			t.Fatalf("real token answered %q, made-up token %q", ra, ma)
		}
		if rl != ml {
			t.Fatalf("real token cost %d key lookups, made-up token %d", rl, ml)
		}
		realTimes, madeTimes = append(realTimes, rt), append(madeTimes, mt)
	}
	median := func(d []time.Duration) time.Duration {
		sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
		return d[len(d)/2]
	}
	t.Logf("median over %d probes: real token %v, made-up token %v", rounds, median(realTimes), median(madeTimes))
	if _, err := f.relay.Handle(ctx, envFrom, "reply+"+made+"@example.com", strangerTo("reply+"+made+"@example.com", "x@probe.example")); !strings.Contains(answer("", err), notOwner) {
		t.Fatalf("made-up token: %v", err)
	}

	// The owner still learns that a conversation is gone.
	_, err := f.relay.Handle(ctx, envFrom, "reply+"+made+"@example.com", f.sign(t, ownerReply(made)))
	var rej Rejected
	if !errors.As(err, &rej) || rej.Reason != "unknown or expired conversation" {
		t.Fatalf("owner's mail to a made-up token: %v", err)
	}
	// And a real reply still goes out.
	if res, err := f.relay.Handle(ctx, envFrom, "reply+"+real+"@example.com", f.sign(t, ownerReply(real))); err != nil || res != Replied {
		t.Fatalf("owner's reply: %v %v", res, err)
	}
}

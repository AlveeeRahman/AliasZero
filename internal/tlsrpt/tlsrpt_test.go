package tlsrpt

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"
)

var sts = Policy{Type: PolicySTS, Domain: "mail.example", Strings: []string{"version: STSv1", "mode: enforce", "mx: *.mail.example", "max_age: 86400"}, MXHost: []string{"*.mail.example"}}

// RFC 8460 section 4.4: one entry per policy, a summary of the successful
// and failed sessions, and the failures by result type and MX host.
func TestJSONGroupsSessionsUnderTheirPolicy(t *testing.T) {
	none := Policy{Type: PolicyNone, Domain: "mail.example"}
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	r := Report{
		Domain: "mail.example", Org: "relay.example", Contact: "tls-reports@relay.example", ID: "1797465600_ab",
		Start: start, End: start.Add(24 * time.Hour),
		Counts: []Count{
			{Session{Policy: sts, MX: "a.mail.example"}, 5},
			{Session{Policy: sts, MX: "b.mail.example", Result: CertificateExpired}, 2},
			{Session{Policy: sts, MX: "a.mail.example", Result: StartTLSNotSupported}, 1},
			{Session{Policy: sts, MX: "b.mail.example", Result: CertificateExpired}, 1},
			{Session{Policy: none, MX: "c.mail.example"}, 3},
		},
	}
	js, err := r.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(js, &got); err != nil {
		t.Fatal(err)
	}
	if got["organization-name"] != "relay.example" || got["contact-info"] != "tls-reports@relay.example" || got["report-id"] != "1797465600_ab" {
		t.Fatalf("top fields: %s", js)
	}
	dr := got["date-range"].(map[string]any)
	if dr["start-datetime"] != "2026-12-17T00:00:00Z" || dr["end-datetime"] != "2026-12-18T00:00:00Z" {
		t.Fatalf("date range: %v", dr)
	}
	pols := got["policies"].([]any)
	if len(pols) != 2 {
		t.Fatalf("want 2 policies, got %s", js)
	}
	var stsEntry map[string]any
	for _, p := range pols {
		e := p.(map[string]any)
		if e["policy"].(map[string]any)["policy-type"] == "sts" {
			stsEntry = e
		}
	}
	if stsEntry == nil {
		t.Fatalf("no sts entry: %s", js)
	}
	pol := stsEntry["policy"].(map[string]any)
	if pol["policy-domain"] != "mail.example" || len(pol["policy-string"].([]any)) != 4 || pol["mx-host"].([]any)[0] != "*.mail.example" {
		t.Fatalf("policy: %v", pol)
	}
	sum := stsEntry["summary"].(map[string]any)
	if sum["total-successful-session-count"] != 5.0 || sum["total-failure-session-count"] != 4.0 {
		t.Fatalf("summary: %v", sum)
	}
	det := stsEntry["failure-details"].([]any)
	if len(det) != 2 {
		t.Fatalf("the two expired-certificate lines were not merged: %v", det)
	}
	d0 := det[0].(map[string]any)
	if d0["result-type"] != CertificateExpired || d0["receiving-mx-hostname"] != "b.mail.example" || d0["failed-session-count"] != 3.0 {
		t.Fatalf("first failure: %v", d0)
	}
}

// Section 3: records that don't start with v=TLSRPTv1 are dropped, and a
// domain must be left with exactly one.
func TestParseRecord(t *testing.T) {
	cases := []struct {
		txts []string
		want []string
	}{
		{[]string{"v=TLSRPTv1; rua=mailto:tls@mail.example,https://r.mail.example/tls"}, []string{"mailto:tls@mail.example", "https://r.mail.example/tls"}},
		{[]string{"v=spf1 -all", "v=TLSRPTv1;rua=mailto:tls@mail.example"}, []string{"mailto:tls@mail.example"}},
		{[]string{"v=TLSRPTv1 ; rua=mailto:tls@mail.example"}, []string{"mailto:tls@mail.example"}},
		{[]string{"v=TLSRPTv1; rua=mailto:a@mail.example", "v=TLSRPTv1; rua=mailto:b@mail.example"}, nil},
		{[]string{"v=TLSRPTv10; rua=mailto:a@mail.example"}, nil},
		{[]string{"v=TLSRPTv1; rua=http://plain.example/x,ftp://x.example"}, nil},
		{nil, nil},
	}
	for _, c := range cases {
		got, err := ParseRecord(c.txts)
		if c.want == nil {
			if !errors.Is(err, ErrNoRecord) {
				t.Errorf("%q: want no record, got %v", c.txts, got)
			}
			continue
		}
		if err != nil || len(got) != len(c.want) {
			t.Errorf("%q: %v %v", c.txts, got, err)
			continue
		}
		for i := range got {
			if got[i].String() != c.want[i] {
				t.Errorf("%q: got %s want %s", c.txts, got[i], c.want[i])
			}
		}
	}
}

func TestFileName(t *testing.T) {
	s := time.Unix(1797465600, 0)
	if got := FileName("relay.example", "mail.example", s, s.Add(24*time.Hour), "x1"); got != "relay.example!mail.example!1797465600!1797552000!x1.json.gz" {
		t.Fatal(got)
	}
}

// Section 5.3: multipart/report with report-type tlsrpt, the two
// TLS-Report fields, and the gzipped JSON as an application/tlsrpt+gzip
// part. Auto-Submitted keeps auto-replies away (RFC 3834 section 5).
func TestMailCarriesTheReport(t *testing.T) {
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	r := Report{Domain: "mail.example", ID: "1797465600_ab", Start: start, End: start.Add(24 * time.Hour)}
	gz := Gzip([]byte(`{"report-id":"1797465600_ab"}`))
	raw := Mail("tls-reports@relay.example", "tls@mail.example", "relay.example", r, gz, start.Add(30*time.Hour))
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"TLS-Report-Domain": "mail.example", "TLS-Report-Submitter": "relay.example",
		"Auto-Submitted": "auto-generated", "From": "<tls-reports@relay.example>", "To": "<tls@mail.example>",
		"Subject": "Report Domain: mail.example Submitter: relay.example Report-ID: <1797465600_ab>",
	} {
		if got := m.Header.Get(k); got != v {
			t.Errorf("%s: got %q want %q", k, got, v)
		}
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/report" || params["report-type"] != "tlsrpt" {
		t.Fatalf("content type: %s %v %v", mt, params, err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	var found bool
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(p.Header.Get("Content-Type"), "application/tlsrpt+gzip") {
			continue
		}
		b, _ := io.ReadAll(p)
		dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(b), "\r\n", ""))
		if err != nil || !bytes.Equal(dec, gz) {
			t.Fatalf("attachment differs: %v", err)
		}
		if !strings.Contains(p.Header.Get("Content-Disposition"), "relay.example!mail.example!1797465600!1797552000.json.gz") {
			t.Fatalf("file name: %s", p.Header.Get("Content-Disposition"))
		}
		found = true
	}
	if !found {
		t.Fatal("no report part")
	}
}

type memStore struct {
	mu   sync.Mutex
	rows map[string]*Stored
	seq  int
}

func (m *memStore) AddTLSSession(_ context.Context, day string, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string]*Stored{}
	}
	b, _ := json.Marshal(s)
	k := day + string(b)
	if r, ok := m.rows[k]; ok {
		r.N++
		return nil
	}
	m.seq++
	m.rows[k] = &Stored{ID: k, Day: day, Session: s, N: 1}
	return nil
}

func (m *memStore) TLSCountsBefore(_ context.Context, day string) ([]Stored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Stored
	for _, r := range m.rows {
		if r.Day < day {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (m *memStore) DropTLSCounts(_ context.Context, ids []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range ids {
		delete(m.rows, id)
	}
	return nil
}

func (m *memStore) len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rows)
}

type sentMail struct{ from, to string }

func reporter(st *memStore, now *time.Time, txt map[string][]string, lookupErr error) (*Reporter, *[]sentMail) {
	var sent []sentMail
	r := &Reporter{
		Store: st, Org: "relay.example", Contact: "tls-reports@relay.example", Submitter: "relay.example", From: "tls-reports@relay.example",
		Now: func() time.Time { return *now },
		LookupTXT: func(_ context.Context, name string) ([]string, error) {
			if lookupErr != nil {
				return nil, lookupErr
			}
			if v, ok := txt[name]; ok {
				return v, nil
			}
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		},
		Mail: func(_ context.Context, from, to string, _ []byte) error {
			sent = append(sent, sentMail{from, to})
			return nil
		},
	}
	return r, &sent
}

// A day's counts go out the next UTC day (section 4.1), to the HTTPS
// address before any mail one (as Stalwart's smtp/src/reporting/tls.rs
// does), and are then dropped. Today's counts wait.
func TestReportsGoToHTTPSFirstAndOnlyForFinishedDays(t *testing.T) {
	var posted [][]byte
	var ctype string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctype = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		posted = append(posted, b)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	st := &memStore{}
	now := time.Date(2026, 12, 17, 23, 0, 0, 0, time.UTC)
	r, sent := reporter(st, &now, map[string][]string{"_smtp._tls.mail.example": {"v=TLSRPTv1; rua=mailto:tls@mail.example," + srv.URL + "/r"}}, nil)
	r.HTTP = srv.Client()
	r.Record(Session{Policy: sts, MX: "a.mail.example"})
	r.Record(Session{Policy: sts, MX: "a.mail.example"})
	if err := r.SendDue(context.Background()); err != nil || len(posted) != 0 {
		t.Fatalf("today's counts were sent: %v %d", err, len(posted))
	}
	now = now.Add(2 * time.Hour) // Dec 18, 01:00 UTC
	r.Record(Session{Policy: sts, MX: "a.mail.example"})
	if err := r.SendDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(posted) != 1 || ctype != "application/tlsrpt+gzip" || len(*sent) != 0 {
		t.Fatalf("posted %d (%s), mailed %d", len(posted), ctype, len(*sent))
	}
	zr, err := gzip.NewReader(bytes.NewReader(posted[0]))
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		ID        string `json:"report-id"`
		DateRange struct {
			Start string `json:"start-datetime"`
			End   string `json:"end-datetime"`
		} `json:"date-range"`
		Policies []struct {
			Summary struct {
				OK int `json:"total-successful-session-count"`
			} `json:"summary"`
		} `json:"policies"`
	}
	if err := json.NewDecoder(zr).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if rep.DateRange.Start != "2026-12-17T00:00:00Z" || rep.DateRange.End != "2026-12-18T00:00:00Z" ||
		!strings.HasPrefix(rep.ID, "1797465600_") || len(rep.Policies) != 1 || rep.Policies[0].Summary.OK != 2 {
		t.Fatalf("report: %+v", rep)
	}
	if st.len() != 1 {
		t.Fatalf("want only today's count left, have %d", st.len())
	}
}

// When no HTTPS address takes the report, every mailto address gets it.
func TestReportFallsBackToMailWhenHTTPSFails(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	st := &memStore{}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	r, sent := reporter(st, &now, map[string][]string{"_smtp._tls.mail.example": {"v=TLSRPTv1; rua=" + srv.URL + ",mailto:a@mail.example,mailto:b%40x@mail.example?subject=x"}}, nil)
	r.HTTP = srv.Client()
	r.Record(Session{Policy: sts, MX: "a.mail.example", Result: CertificateExpired})
	now = now.Add(24 * time.Hour)
	if err := r.SendDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*sent) != 1 || (*sent)[0].to != "a@mail.example" || (*sent)[0].from != "tls-reports@relay.example" {
		t.Fatalf("mailed %+v", *sent)
	}
	if st.len() != 0 {
		t.Fatal("counts kept after delivery")
	}
}

// A domain with no record gets no report and its counts go. A lookup
// that fails for another reason, or a report no address took, is tried
// again until GiveUp has passed.
func TestUndeliverableReportsAreRetriedThenDropped(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	st := &memStore{}
	r, sent := reporter(st, &now, nil, nil)
	r.Record(Session{Policy: sts, MX: "a.mail.example"})
	now = now.Add(24 * time.Hour)
	if err := r.SendDue(ctx); err != nil || st.len() != 0 || len(*sent) != 0 {
		t.Fatalf("no record: %v, %d left, %d sent", err, st.len(), len(*sent))
	}

	now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	st = &memStore{}
	r, _ = reporter(st, &now, nil, &net.DNSError{Err: "server misbehaving", Name: "x", IsTemporary: true})
	r.Record(Session{Policy: sts, MX: "a.mail.example"})
	now = now.Add(24 * time.Hour)
	if err := r.SendDue(ctx); err == nil || st.len() != 1 {
		t.Fatalf("a failed lookup dropped the counts: %v %d", err, st.len())
	}

	now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	st = &memStore{}
	r, _ = reporter(st, &now, map[string][]string{"_smtp._tls.mail.example": {"v=TLSRPTv1; rua=mailto:a@mail.example"}}, nil)
	fail := true
	var tries int
	r.Mail = func(context.Context, string, string, []byte) error {
		tries++
		if fail {
			return errors.New("451 try later")
		}
		return nil
	}
	r.Record(Session{Policy: sts, MX: "a.mail.example"})
	now = now.Add(24 * time.Hour)
	if err := r.SendDue(ctx); err == nil || st.len() != 1 {
		t.Fatalf("an undelivered report was dropped: %v %d", err, st.len())
	}
	fail = false
	now = now.Add(time.Hour)
	if err := r.SendDue(ctx); err != nil || st.len() != 0 || tries != 2 {
		t.Fatalf("retry: %v, %d left, %d tries", err, st.len(), tries)
	}

	fail = true
	r.Record(Session{Policy: sts, MX: "a.mail.example"}) // counted on Dec 18
	now = time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC).Add(GiveUp)
	_ = r.SendDue(ctx)
	if st.len() != 0 {
		t.Fatal("counts kept past GiveUp")
	}
}

func TestAnEmptyDomainIsNotCounted(t *testing.T) {
	st := &memStore{}
	now := time.Now()
	r, _ := reporter(st, &now, nil, nil)
	r.Record(Session{MX: "a.mail.example"})
	if st.len() != 0 {
		t.Fatal("counted a session with no domain")
	}
}

package aliaszero

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
)

// HandlerOptions configures Client.ContactHandler.
type HandlerOptions struct {
	// AllowedOrigins may post from a browser on another site, for example
	// "https://www.example.com". Same-site requests and requests with no
	// Origin header always pass.
	AllowedOrigins []string
	// MaxBodyBytes is the largest request body. It defaults to 64 KiB.
	MaxBodyBytes int64
	// DefaultSubject is used when the form has no subject.
	DefaultSubject string
	// OnResult is called after each attempt, for your own logging. It never
	// gets the secret. err is nil on success.
	OnResult func(r *http.Request, res Response, err error)
}

// Response is the JSON a ContactHandler answers with. It is the same shape
// the JavaScript handler and the Django view use, so a form can post to any.
type Response struct {
	OK     bool              `json:"ok"`
	Status string            `json:"status,omitempty"`
	Errors map[string]string `json:"errors,omitempty"`
	Error  string            `json:"error,omitempty"`
}

const unavailable = "Your message could not be sent right now. Please try again later."

// refused is what a visitor sees when the relay refuses the mail. The relay's
// reason can name a mail server or say why an address was stopped, so it
// stays in the error that OnResult gets.
const refused = "Your message was refused and was not sent. Please contact us another way."

func writeJSON(w http.ResponseWriter, code int, v Response) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ContactHandler returns an http.Handler for a contact form. It takes JSON or
// a URL-encoded form with name, email, subject, message, website (the
// honeypot) and, in JSON, a fields object. It answers:
//
//	200 {"ok":true,"status":"forwarded"}   sent, or "ignored" for a filled honeypot
//	400 {"ok":false,"errors":{...}}        a field is wrong, nothing was sent
//	422 {"ok":false,"error":"..."}         AliasZero refused it for good
//	502 {"ok":false,"error":"..."}         a server-side problem, details stay out of the answer
//
// Add a captcha and a rate limit in front of it: anyone can type any address
// into a contact form.
func (c *Client) ContactHandler(o HandlerOptions) http.Handler {
	max := o.MaxBodyBytes
	if max <= 0 {
		max = 64 << 10
	}
	allowed := map[string]bool{}
	for _, a := range o.AllowedOrigins {
		allowed[a] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			u, err := url.Parse(origin)
			sameSite := err == nil && u.Host == r.Host
			if !sameSite {
				if !allowed[origin] {
					writeJSON(w, http.StatusForbidden, Response{Error: "origin not allowed"})
					return
				}
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Add("Vary", "Origin")
			}
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "POST")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST, OPTIONS")
			writeJSON(w, http.StatusMethodNotAllowed, Response{Error: "method not allowed"})
			return
		}
		if r.ContentLength > max {
			writeJSON(w, http.StatusRequestEntityTooLarge, Response{Error: "request too large"})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, Response{Error: "could not read the form"})
			return
		}
		if int64(len(body)) > max {
			writeJSON(w, http.StatusRequestEntityTooLarge, Response{Error: "request too large"})
			return
		}
		var in Contact
		mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch mt {
		case "application/json":
			if err := json.Unmarshal(body, &in); err != nil {
				writeJSON(w, http.StatusBadRequest, Response{Error: "could not read the form"})
				return
			}
		case "application/x-www-form-urlencoded":
			v, err := url.ParseQuery(string(body))
			if err != nil {
				writeJSON(w, http.StatusBadRequest, Response{Error: "could not read the form"})
				return
			}
			in = Contact{Name: v.Get("name"), Email: v.Get("email"), Subject: v.Get("subject"),
				Message: v.Get("message"), Website: v.Get("website")}
		default:
			writeJSON(w, http.StatusUnsupportedMediaType, Response{Error: "send JSON or a URL-encoded form"})
			return
		}

		res, err := c.SubmitContact(r.Context(), in, SubmitOptions{DefaultSubject: o.DefaultSubject})
		var out Response
		code := http.StatusOK
		var ve *ValidationError
		var ae *Error
		switch {
		case err == nil:
			out = Response{OK: true, Status: res.Status}
		case errors.As(err, &ve):
			out, code = Response{Errors: ve.Errors}, http.StatusBadRequest
		case errors.As(err, &ae) && errors.Is(err, ErrRejected):
			out, code = Response{Error: refused}, http.StatusUnprocessableEntity
		default:
			// Auth and network problems are ours, not the visitor's.
			out, code = Response{Error: unavailable}, http.StatusBadGateway
		}
		if o.OnResult != nil {
			o.OnResult(r, out, err)
		}
		writeJSON(w, code, out)
	})
}

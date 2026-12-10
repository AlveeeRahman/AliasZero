package server

import (
	"net/http"
	"strings"

	"github.com/AlveeeRahman/AliasZero/internal/pgp"
)

// KeyPublisher gives the public key for one address on the domain.
type KeyPublisher interface {
	Cert(addr string) ([]byte, error)
}

// WKD serves the relay key in a Web Key Directory (the direct and the
// advanced method of draft-koch-openpgp-webkey-service), so mail apps that
// look keys up, Proton Mail and GnuPG among them, can encrypt to an alias or
// a reply address.
type WKD struct {
	Keys   KeyPublisher
	Domain string
	// Serve says whether a local part is one of this relay's addresses.
	Serve func(local string) bool
	// Fixed maps the WKD hash of each alias's local part to that local
	// part, so an alias can be found without the l= parameter. A reply
	// address needs l=, because its hash can't be turned back into it.
	Fixed map[string]string
}

func (s *Server) wkd(w http.ResponseWriter, r *http.Request) {
	k := s.WKD
	rest := strings.TrimPrefix(r.URL.Path, "/.well-known/openpgpkey/")
	if d, after, ok := strings.Cut(rest, "/"); ok && d != "hu" {
		if !strings.EqualFold(d, k.Domain) {
			http.NotFound(w, r)
			return
		}
		rest = after
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if rest == "policy" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		return
	}
	hash, ok := strings.CutPrefix(rest, "hu/")
	if !ok || len(hash) != 32 || strings.Contains(hash, "/") {
		http.NotFound(w, r)
		return
	}
	local, found := k.Fixed[hash]
	if !found {
		local = r.URL.Query().Get("l")
		if local == "" || pgp.Hash(local) != hash {
			http.NotFound(w, r)
			return
		}
	}
	local = strings.ToLower(local)
	if !k.Serve(local) {
		http.NotFound(w, r)
		return
	}
	cert, err := k.Keys.Cert(local + "@" + k.Domain)
	if err != nil {
		s.Log.Error("wkd", "err", err)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "max-age=3600")
	w.Write(cert)
}

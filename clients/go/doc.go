// Package aliaszero signs and sends mail to an AliasZero relay from a Go
// program, most often a contact form on your own website.
//
// The relay takes one signed HTTP call, POST /inbound, described in
// api/openapi.yaml at the root of the AliasZero repository. This package makes
// that call. It matches the JavaScript package (@aliaszero/client) and the
// Python package (aliaszero): the same signature, the same contact form checks
// and the same JSON answers, so a browser form can post to any of them.
//
// Keep a Client on the server. It holds ALIASZERO_SECRET, which must never
// reach a browser.
//
//	c, err := aliaszero.New(aliaszero.Config{
//		Endpoint:       "http://127.0.0.1:8090/inbound",
//		Secret:         os.Getenv("ALIASZERO_SECRET"),
//		SupportAddress: "support@example.com",
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//	http.Handle("POST /api/contact", c.ContactHandler(aliaszero.HandlerOptions{}))
//
// The package uses only the standard library.
package aliaszero

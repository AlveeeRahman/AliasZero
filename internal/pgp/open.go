package pgp

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
)

// Opened is a message the relay decrypted.
type Opened struct {
	Header textproto.MIMEHeader // content headers of what was inside
	Body   []byte
	// Subject is the Subject header found inside, for mail apps that hide
	// the real subject in the encrypted part and show "..." outside.
	Subject string
}

const (
	beginMessage = "-----BEGIN PGP MESSAGE-----"
	endMessage   = "-----END PGP MESSAGE-----"
)

// Open decrypts a message encrypted to the relay key: PGP/MIME, or a plain
// text message with one inline PGP block. h holds the message's content
// headers. It returns nil and no error when the message is not encrypted
// to the relay key, or is a kind it does not open (S/MIME, or an inline
// block inside a multipart message).
func (p *Policy) Open(h textproto.MIMEHeader, body []byte) (*Opened, error) {
	if p == nil || p.Relay == nil {
		return nil, nil
	}
	mt, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
	var (
		o   *Opened
		err error
	)
	switch {
	case mt == "multipart/encrypted":
		o, err = p.openPGPMIME(params["boundary"], body)
	case mt == "" || mt == "text/plain":
		o, err = p.openInline(h, body)
	default:
		return nil, nil
	}
	if errors.Is(err, ErrNotForRelay) {
		return nil, nil
	}
	return o, err
}

func (p *Policy) openPGPMIME(boundary string, body []byte) (*Opened, error) {
	if boundary == "" {
		return nil, errors.New("PGP/MIME message without a boundary")
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	var data []byte
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		mt, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if mt == "application/octet-stream" {
			data, err = io.ReadAll(io.LimitReader(part, MaxPlaintext))
			if err != nil {
				return nil, err
			}
			break
		}
	}
	if data == nil {
		return nil, errors.New("PGP/MIME message without an encrypted part")
	}
	plain, err := p.Relay.Decrypt(data)
	if err != nil {
		return nil, err
	}
	plain = crlf(plain)
	end, sep := bytes.Index(plain, []byte("\r\n\r\n")), 4
	if end < 0 {
		return &Opened{Header: textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}}, Body: plain}, nil
	}
	inner, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(plain[:end+sep]))).ReadMIMEHeader()
	if err != nil && len(inner) == 0 {
		return nil, errors.New("the decrypted part has no readable header")
	}
	o := &Opened{Header: textproto.MIMEHeader{}, Body: plain[end+sep:], Subject: inner.Get("Subject")}
	for _, k := range innerHeaders {
		if v := inner.Values(k); len(v) > 0 {
			o.Header[k] = v
		}
	}
	if len(o.Header) == 0 {
		o.Header.Set("Content-Type", "text/plain; charset=utf-8")
	}
	return o, nil
}

func (p *Policy) openInline(h textproto.MIMEHeader, body []byte) (*Opened, error) {
	text := body
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "quoted-printable":
		b, err := io.ReadAll(io.LimitReader(quotedprintable.NewReader(bytes.NewReader(body)), MaxPlaintext))
		if err != nil {
			return nil, err
		}
		text = b
	case "base64":
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		if err != nil {
			return nil, err
		}
		text = b
	}
	start := bytes.Index(text, []byte(beginMessage))
	if start < 0 {
		return nil, nil
	}
	n := bytes.Index(text[start:], []byte(endMessage))
	if n < 0 {
		return nil, errors.New("inline PGP block without an end line")
	}
	stop := start + n + len(endMessage)
	if bytes.Contains(text[stop:], []byte(beginMessage)) {
		return nil, errors.New("more than one inline PGP block")
	}
	plain, err := p.Relay.Decrypt(text[start:stop])
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(text[:start])
	out.Write(plain)
	out.Write(text[stop:])
	var enc bytes.Buffer
	w := quotedprintable.NewWriter(&enc)
	_, _ = w.Write(crlf(out.Bytes()))
	_ = w.Close()
	return &Opened{
		Header: textproto.MIMEHeader{
			"Content-Type":              {"text/plain; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		},
		Body: enc.Bytes(),
	}, nil
}

// crlf makes every line end in CRLF, as mail wants.
func crlf(b []byte) []byte {
	return bytes.ReplaceAll(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
}

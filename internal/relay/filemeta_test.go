package relay

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"testing"
)

func attachmentReply(file []byte, ct, name string) string {
	return "--b\nContent-Type: text/plain; charset=UTF-8\n\nHere is the file.\n--b\n" +
		"Content-Type: " + ct + "; name=\"" + name + "\"\nContent-Disposition: attachment; filename=\"" + name + "\"\n" +
		"Content-Transfer-Encoding: base64\n\n" + base64.StdEncoding.EncodeToString(file) + "\n--b--\n"
}

// A PDF whose author field holds the owner's address would tell the customer
// who answered, so the reply is refused and only the owner hears.
func TestAFileWithThePrivateAddressInItsPropertiesIsRefused(t *testing.T) {
	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /Author (owner@gmail.example) /Producer (Word) >>\nendobj\n%%EOF\n")
	refused(t, `multipart/mixed; boundary="b"`, attachmentReply(pdf, "application/pdf", "quote.pdf"), errFileNamesOwner)

	var utf16 []byte
	for _, c := range "owner@gmail.example" {
		utf16 = append(utf16, byte(c), 0)
	}
	doc := append([]byte{0xd0, 0xcf, 0x11, 0xe0}, utf16...)
	refused(t, `multipart/mixed; boundary="b"`, attachmentReply(doc, "application/msword", "old.doc"), errFileNamesOwner)

	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.Create("word/document.xml")
	_, _ = w.Write([]byte("<w:document>hello</w:document>"))
	w, _ = z.Create("docProps/core.xml")
	_, _ = w.Write([]byte("<cp:coreProperties><dc:creator>owner@gmail.example</dc:creator></cp:coreProperties>"))
	_ = z.Close()
	refused(t, `multipart/mixed; boundary="b"`, attachmentReply(buf.Bytes(), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "plan.docx"), errFileNamesOwner)
}

// A file that shows no private address goes out unchanged, and the owner's
// name inside a document is no reason to refuse it.
func TestAFileWithoutThePrivateAddressGoesOut(t *testing.T) {
	pdf := []byte("%PDF-1.7\n1 0 obj\n<< /Author (Alvee Private) >>\nendobj\n%%EOF\n")
	out := scrubFor(t, `multipart/mixed; boundary="b"`, attachmentReply(pdf, "application/pdf", "quote.pdf"))
	if !bytes.Contains(out, []byte(base64.StdEncoding.EncodeToString(pdf))) {
		t.Fatal("the file was changed")
	}
}

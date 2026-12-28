package shield

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"sync"

	_ "golang.org/x/image/bmp" // registered for image.Decode
	"golang.org/x/image/tiff"
	_ "golang.org/x/image/webp"
)

// Redrawing a picture holds all its pixels in memory. One at a time, and none
// over this size, so a small server is never pushed over.
const maxPixels = 24_000_000

var drawing sync.Mutex

// picture decodes a picture to its pixels and draws it again. Whatever was
// built to trip the picture code of a phone or a mail app does not survive
// that, known or not. It returns nil without an error when it is too large.
func picture(kind string, raw []byte) ([]byte, error) {
	cfg, k, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || k != kind || cfg.Width <= 0 || cfg.Height <= 0 {
		return nil, errors.New("not a picture")
	}
	size := int64(cfg.Width) * int64(cfg.Height)
	if cfg.ColorModel == color.RGBA64Model || cfg.ColorModel == color.NRGBA64Model {
		size *= 2
	}
	if size > maxPixels {
		return nil, nil
	}
	drawing.Lock()
	defer drawing.Unlock()
	var b bytes.Buffer
	switch kind {
	case "png":
		m, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		err = (&png.Encoder{CompressionLevel: png.DefaultCompression}).Encode(&b, m)
		return b.Bytes(), err
	case "jpeg":
		m, err := jpeg.Decode(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		if err := jpeg.Encode(&b, m, &jpeg.Options{Quality: 92}); err != nil {
			return nil, err
		}
		return turned(b.Bytes(), orientation(raw)), nil
	}
	if kind == "webp" || kind == "bmp" || kind == "tiff" {
		// Drawn again as a PNG: the same pixels in a format every app reads.
		if kind == "tiff" && !oneTIFFPage(raw) {
			return nil, errors.New("more than one page")
		}
		var m image.Image
		if kind == "tiff" {
			m, err = tiff.Decode(bytes.NewReader(raw))
		} else {
			m, _, err = image.Decode(bytes.NewReader(raw))
		}
		if err != nil {
			return nil, err
		}
		err = (&png.Encoder{CompressionLevel: png.DefaultCompression}).Encode(&b, m)
		return b.Bytes(), err
	}
	n := frames(raw)
	if n < 0 || int64(n)*int64(cfg.Width)*int64(cfg.Height) > 4*maxPixels {
		return nil, nil
	}
	g, err := gif.DecodeAll(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	err = gif.EncodeAll(&b, g)
	return b.Bytes(), err
}

// frames counts the pictures in a GIF without unpacking them.
func frames(b []byte) int {
	if len(b) < 13 {
		return -1
	}
	i := 13
	if b[10]&0x80 != 0 {
		i += 3 << (b[10]&7 + 1)
	}
	n := 0
	blocks := func() bool {
		for i < len(b) {
			l := int(b[i])
			i += l + 1
			if l == 0 {
				return true
			}
		}
		return false
	}
	for i < len(b) {
		switch b[i] {
		case 0x21:
			i += 2
			if !blocks() {
				return -1
			}
		case 0x2c:
			if i+10 > len(b) {
				return -1
			}
			n++
			f := b[i+9]
			i += 10
			if f&0x80 != 0 {
				i += 3 << (f&7 + 1)
			}
			i++
			if !blocks() {
				return -1
			}
		case 0x3b:
			return n
		default:
			return -1
		}
	}
	return n
}

// orientation reads the one thing worth keeping from a photo's EXIF block:
// which way up it is. 1 to 8, or 1 when it does not say.
func orientation(b []byte) int {
	for i := 2; i+4 < len(b) && b[i] == 0xff; {
		m, l := b[i+1], int(b[i+2])<<8|int(b[i+3])
		if m == 0xda || l < 2 || i+2+l > len(b) {
			return 1
		}
		if s := b[i+4 : i+2+l]; m == 0xe1 && len(s) > 14 && string(s[:6]) == "Exif\x00\x00" {
			t := s[6:]
			var o binary.ByteOrder = binary.BigEndian
			if t[0] == 'I' {
				o = binary.LittleEndian
			}
			off := int(o.Uint32(t[4:]))
			if off < 8 || off+2 > len(t) {
				return 1
			}
			for k, n := 0, int(o.Uint16(t[off:])); k < n; k++ {
				e := off + 2 + 12*k
				if e+12 > len(t) {
					return 1
				}
				if o.Uint16(t[e:]) == 0x0112 {
					if v := int(o.Uint16(t[e+8:])); v >= 1 && v <= 8 {
						return v
					}
					return 1
				}
			}
			return 1
		}
		i += 2 + l
	}
	return 1
}

// turned writes a fresh EXIF block that holds the orientation and nothing else.
func turned(b []byte, o int) []byte {
	if o == 1 || len(b) < 2 {
		return b
	}
	exif := []byte("Exif\x00\x00MM\x00\x2a\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01\x00" + string(rune(o)) + "\x00\x00\x00\x00\x00\x00")
	l := len(exif) + 2
	out := append([]byte{0xff, 0xd8, 0xff, 0xe1, byte(l >> 8), byte(l)}, exif...)
	return append(out, b[2:]...)
}

// otherKind names the picture kinds that are drawn again as a PNG.
func otherKind(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("II*\x00")) || bytes.HasPrefix(b, []byte("MM\x00*")):
		return "tiff"
	case bytes.HasPrefix(b, []byte("BM")) && len(b) > 54:
		return "bmp"
	case len(b) > 12 && string(b[:4]) == "RIFF" && string(b[8:12]) == "WEBP":
		return "webp"
	}
	return ""
}

// oneTIFFPage reports a TIFF with a single page. A redraw keeps only the
// first one, so a scan of several pages is not drawn again.
func oneTIFFPage(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	var o binary.ByteOrder = binary.BigEndian
	if b[0] == 'I' {
		o = binary.LittleEndian
	}
	off := int(o.Uint32(b[4:]))
	if off < 8 || off+2 > len(b) {
		return false
	}
	n := int(o.Uint16(b[off:]))
	next := off + 2 + 12*n
	return next+4 <= len(b) && o.Uint32(b[next:]) == 0
}

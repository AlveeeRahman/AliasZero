package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/AlveeeRahman/AliasZero/internal/dmarcreport"
)

// dmarcCmd reads DMARC report files, or every file in a folder, and explains
// them.
func dmarcCmd(args []string, w io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: aliaszero dmarc FILE-OR-FOLDER ...")
	}
	var files []string
	for _, a := range args {
		err := filepath.WalkDir(a, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				files = append(files, p)
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	var reports []*dmarcreport.Report
	skipped := 0
	for _, f := range files {
		r, err := readReport(f)
		if err != nil {
			skipped++
			fmt.Fprintf(w, "skipped %q: %v\n", filepath.Base(f), err)
			continue
		}
		reports = append(reports, r)
	}
	if len(reports) == 0 {
		return errors.New("no DMARC report found. Providers mail them to the rua= address in your _dmarc record, as .xml, .xml.gz or .zip files")
	}
	dmarcreport.Explain(w, reports)
	return nil
}

func readReport(path string) (*dmarcreport.Report, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 32<<20))
	if err != nil {
		return nil, err
	}
	return dmarcreport.Read(b)
}

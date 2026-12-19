package guidg

import (
	"bytes"
	"encoding/csv"
	"strings"
)

// rowsTSV joins rows with tabs; tabs and line breaks inside a cell become spaces.
func rowsTSV(header []string, rows [][]string) string {
	var b strings.Builder
	line := func(cells []string) {
		for i, c := range cells {
			if i > 0 {
				b.WriteByte('\t')
			}
			b.WriteString(tsvCell(c))
		}
		b.WriteByte('\n')
	}
	if header != nil {
		line(header)
	}
	for _, r := range rows {
		line(r)
	}
	return b.String()
}

func tsvCell(s string) string {
	if !strings.ContainsAny(s, "\t\r\n") {
		return s
	}
	return strings.NewReplacer("\t", " ", "\r\n", " ", "\r", " ", "\n", " ").Replace(s)
}

// rowsCSV encodes rows as RFC 4180 CSV.
func rowsCSV(header []string, rows [][]string) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if header != nil {
		w.Write(header)
	}
	w.WriteAll(rows) // flushes
	return buf.String()
}

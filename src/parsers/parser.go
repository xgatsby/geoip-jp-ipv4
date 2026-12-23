package parsers

import (
	"fmt"
	"strings"

	"geoip-japan-ipv4/src/models"
)

// Parser mendefinisikan kontrak standar untuk membaca dan menginspeksi sumber data.
type Parser interface {
	Format() models.FileFormat
	Inspect(path string, sampleSize int) (models.InspectionResult, error)
	Parse(path string, src models.SourceConfig) ([]models.RawRecord, error)
}

// ForFormat mengembalikan parser yang sesuai dengan format aktual file.
func ForFormat(format models.FileFormat) (Parser, error) {
	switch format {
	case models.FormatCSV:
		return &DelimitedParser{Comma: ',', FileFmt: models.FormatCSV}, nil
	case models.FormatTSV:
		return &DelimitedParser{Comma: '\t', FileFmt: models.FormatTSV}, nil
	case models.FormatJSON:
		return &JSONParser{}, nil
	case models.FormatCIDR, models.FormatTXT:
		return &TextCIDRParser{FileFmt: format}, nil
	case models.FormatRIR:
		return &RIRDelegatedParser{}, nil
	case models.FormatMMDB:
		return &MMDBParser{}, nil
	default:
		return nil, fmt.Errorf("no MVP parser available for format %q", format)
	}
}

func isCountryCode(s string) bool {
	s = strings.TrimSpace(strings.ToUpper(s))
	if len(s) != 2 {
		return false
	}
	return s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

func normalizeCountry(s string) string {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "ZZ" || s == "--" {
		return ""
	}
	return s
}

func looksLikeDomain(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || strings.ContainsAny(s, " \t/") || strings.Contains(s, ":") {
		return false
	}
	if !strings.Contains(s, ".") {
		return false
	}
	// Jika semua bagian berupa digit, kemungkinan IPv4.
	hasLetter := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || r == '-' {
			hasLetter = true
			break
		}
	}
	return hasLetter
}

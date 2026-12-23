package parsers

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"geoip-japan-ipv4/src/models"
)

// TextCIDRParser membaca daftar CIDR teks polos (satu CIDR per baris, opsional komentar # atau ;).
type TextCIDRParser struct {
	FileFmt models.FileFormat
}

func (p *TextCIDRParser) Format() models.FileFormat {
	if p.FileFmt == "" {
		return models.FormatCIDR
	}
	return p.FileFmt
}

func (p *TextCIDRParser) Inspect(path string, sampleSize int) (models.InspectionResult, error) {
	if sampleSize <= 0 {
		sampleSize = 2000
	}
	res := models.InspectionResult{
		Format:            p.Format(),
		SchemaDescription: "plain-text CIDR list (no per-record country column)",
	}
	f, err := os.Open(path)
	if err != nil {
		return res, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()
	res.Readable = true

	scanner := bufio.NewScanner(f)
	for scanner.Scan() && res.SampledRecords < sampleSize {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		res.SampledRecords++
		token := strings.Fields(line)[0]
		if pfx, err := netip.ParsePrefix(token); err == nil {
			res.HasIPData = true
			if pfx.Addr().Is4() {
				res.HasIPv4 = true
				res.IPv4Records++
			} else {
				res.HasIPv6 = true
				res.IPv6Records++
			}
			continue
		}
		if addr, err := netip.ParseAddr(token); err == nil {
			res.HasIPData = true
			if addr.Is4() {
				res.HasIPv4 = true
				res.IPv4Records++
			} else {
				res.HasIPv6 = true
				res.IPv6Records++
			}
			continue
		}
		if looksLikeDomain(token) {
			res.HasDomain = true
		}
		res.InvalidRecords++
	}
	if err := scanner.Err(); err != nil {
		return res, err
	}
	res.SchemaValid = res.HasIPData
	res.Notes = append(res.Notes, "plain CIDR list lacks per-record country mapping; requires review or supporting role")
	return res, nil
}

func (p *TextCIDRParser) Parse(path string, src models.SourceConfig) ([]models.RawRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	var out []models.RawRecord
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		token := strings.Fields(line)[0]
		if _, err := netip.ParsePrefix(token); err == nil {
			out = append(out, models.RawRecord{
				SourceID:   src.ID,
				SourceRole: src.Role,
				Category:   src.Category,
				Prefix:     token,
				SourceFile: path,
			})
		} else if a, err := netip.ParseAddr(token); err == nil {
			bits := 128
			if a.Is4() {
				bits = 32
			}
			out = append(out, models.RawRecord{
				SourceID:   src.ID,
				SourceRole: src.Role,
				Category:   src.Category,
				Prefix:     fmt.Sprintf("%s/%d", a.String(), bits),
				SourceFile: path,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RIRDelegatedParser membaca format RIR extended statistics (APNIC, NRO, JPNIC):
// registry|cc|type|start|value|date|status[|extensions...]
type RIRDelegatedParser struct{}

func (p *RIRDelegatedParser) Format() models.FileFormat { return models.FormatRIR }

func (p *RIRDelegatedParser) Inspect(path string, sampleSize int) (models.InspectionResult, error) {
	if sampleSize <= 0 {
		sampleSize = 2000
	}
	res := models.InspectionResult{
		Format:            models.FormatRIR,
		SchemaDescription: "RIR delegated extended statistics (allocation evidence, NOT physical geolocation)",
	}
	f, err := os.Open(path)
	if err != nil {
		return res, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()
	res.Readable = true

	scanner := bufio.NewScanner(f)
	for scanner.Scan() && res.SampledRecords < sampleSize {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 {
			continue
		}
		recType := strings.ToLower(strings.TrimSpace(parts[2]))
		cc := normalizeCountry(parts[1])
		status := strings.ToLower(strings.TrimSpace(parts[6]))
		if recType == "summary" || cc == "*" || status == "available" || status == "reserved" {
			continue
		}
		switch recType {
		case "ipv4":
			res.SampledRecords++
			res.HasIPData = true
			res.HasIPv4 = true
			res.IPv4Records++
		case "ipv6":
			res.SampledRecords++
			res.HasIPData = true
			res.HasIPv6 = true
			res.IPv6Records++
		case "asn":
			// File NRO menempatkan >100.000 baris ASN sebelum blok IPv4; jangan habiskan
			// kuota sampleSize hanya untuk baris ASN agar deteksi IPv4 tetap akurat.
			res.HasASN = true
			continue
		default:
			res.InvalidRecords++
			continue
		}
		if isCountryCode(cc) {
			res.HasCountryMapping = true
			if cc == "JP" {
				res.HasJPRecords = true
				res.JPRecords++
			}
		}
		if res.DatasetBuildDate == "" && len(strings.TrimSpace(parts[5])) == 8 {
			d := strings.TrimSpace(parts[5])
			res.DatasetBuildDate = d[0:4] + "-" + d[4:6] + "-" + d[6:8]
		}
	}
	if err := scanner.Err(); err != nil {
		return res, err
	}
	res.SchemaValid = res.HasIPData
	res.Notes = append(res.Notes, "RIR allocation data must be used as supporting evidence only (allocation_country)")
	return res, nil
}

func (p *RIRDelegatedParser) Parse(path string, src models.SourceConfig) ([]models.RawRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	var out []models.RawRecord
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 7 {
			continue
		}
		recType := strings.ToLower(strings.TrimSpace(parts[2]))
		cc := normalizeCountry(parts[1])
		status := strings.ToLower(strings.TrimSpace(parts[6]))
		if status != "allocated" && status != "assigned" {
			continue
		}
		if recType != "ipv4" {
			continue
		}
		count, err := strconv.ParseUint(strings.TrimSpace(parts[4]), 10, 64)
		if err != nil || count == 0 {
			continue
		}
		dateStr := strings.TrimSpace(parts[5])
		if len(dateStr) == 8 {
			dateStr = dateStr[0:4] + "-" + dateStr[4:6] + "-" + dateStr[6:8]
		}
		out = append(out, models.RawRecord{
			SourceID:    src.ID,
			SourceRole:  src.Role,
			Category:    src.Category,
			StartIP:     strings.TrimSpace(parts[3]),
			IPCount:     count,
			CountryCode: cc,
			SourceFile:  path,
			DatasetDate: dateStr,
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

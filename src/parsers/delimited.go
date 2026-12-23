package parsers

import (
	"bufio"
	"encoding/csv"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"geoip-japan-ipv4/src/models"
)

// DelimitedParser membaca file CSV dan TSV termasuk:
//   - MaxMind GeoLite2 Country CSV (dengan lookup sibling Locations CSV bila ada)
//   - DB-IP Lite Country CSV (start_ip,end_ip,country_code)
//   - IP2Location LITE CSV (start_int,end_int,country_code,country_name)
//   - IPtoASN TSV (start_ip\tend_ip\tasn\tcountry_code\tas_name)
//   - RFC 8805 Geofeed (cidr,country,region,city,postal)
//   - Generic CSV/TSV dengan header (network/cidr/prefix, start_ip/end_ip, country_code, asn)
type DelimitedParser struct {
	Comma   rune
	FileFmt models.FileFormat
}

type colMapping struct {
	hasHeader     bool
	prefixIdx     int
	startIdx      int
	endIdx        int
	countryIdx    int
	geonameIdx    int
	regGeonameIdx int
	asnIdx        int
	schemaDesc    string
	headers       []string
}

func newEmptyMapping() colMapping {
	return colMapping{
		prefixIdx:     -1,
		startIdx:      -1,
		endIdx:        -1,
		countryIdx:    -1,
		geonameIdx:    -1,
		regGeonameIdx: -1,
		asnIdx:        -1,
	}
}

func (p *DelimitedParser) Format() models.FileFormat {
	if p.FileFmt == "" {
		return models.FormatCSV
	}
	return p.FileFmt
}

func (p *DelimitedParser) newReader(r io.Reader) *csv.Reader {
	br := bufio.NewReaderSize(r, 64*1024)
	cr := csv.NewReader(br)
	cr.Comma = p.Comma
	if cr.Comma == 0 {
		cr.Comma = ','
	}
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.Comment = '#'
	cr.TrimLeadingSpace = true
	return cr
}

func (p *DelimitedParser) Inspect(path string, sampleSize int) (models.InspectionResult, error) {
	if sampleSize <= 0 {
		sampleSize = 2000
	}
	res := models.InspectionResult{
		Format: p.Format(),
	}

	f, err := os.Open(path)
	if err != nil {
		return res, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()
	res.Readable = true

	cr := p.newReader(f)
	first, err := cr.Read()
	if err != nil {
		if err == io.EOF {
			res.Notes = append(res.Notes, "file has no records")
			return res, nil
		}
		res.Readable = false
		return res, fmt.Errorf("read first row %q: %w", path, err)
	}
	stripBOM(first)

	m := detectColumns(first, p.Comma)
	res.DetectedColumns = m.headers
	res.SchemaDescription = m.schemaDesc
	if m.asnIdx >= 0 {
		res.HasASN = true
	}

	// Cek sibling MaxMind Locations CSV jika header menggunakan geoname_id.
	var geoMap map[string]string
	if m.countryIdx < 0 && (m.geonameIdx >= 0 || m.regGeonameIdx >= 0) {
		geoMap = loadSiblingGeoLiteLocations(path)
		if len(geoMap) > 0 {
			res.HasCountryMapping = true
			res.Notes = append(res.Notes, fmt.Sprintf("resolved geoname_id via sibling Locations CSV (%d entries)", len(geoMap)))
		} else {
			res.Notes = append(res.Notes, "geoname_id detected without sibling Country-Locations CSV; cannot resolve country codes")
		}
	}

	processRow := func(row []string) {
		if len(row) == 0 {
			return
		}
		res.SampledRecords++
		hasIP, isV4, isV6 := classifyRowIP(row, m)
		if hasIP {
			res.HasIPData = true
			if isV4 {
				res.HasIPv4 = true
				res.IPv4Records++
			}
			if isV6 {
				res.HasIPv6 = true
				res.IPv6Records++
			}
		} else if len(row) > 0 && looksLikeDomain(row[0]) {
			res.HasDomain = true
			res.InvalidRecords++
		} else {
			res.InvalidRecords++
		}

		cc := extractCountry(row, m, geoMap)
		if cc != "" {
			res.HasCountryMapping = true
			if cc == "JP" {
				res.HasJPRecords = true
				res.JPRecords++
			}
		}
		if m.asnIdx >= 0 && m.asnIdx < len(row) && strings.TrimSpace(row[m.asnIdx]) != "" {
			res.HasASN = true
		}
	}

	if !m.hasHeader {
		processRow(first)
	}

	for res.SampledRecords < sampleSize {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			res.InvalidRecords++
			continue
		}
		processRow(row)
	}

	res.SchemaValid = res.HasIPData && (m.prefixIdx >= 0 || (m.startIdx >= 0 && m.endIdx >= 0))
	return res, nil
}

func (p *DelimitedParser) Parse(path string, src models.SourceConfig) ([]models.RawRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	cr := p.newReader(f)
	first, err := cr.Read()
	if err != nil {
		if err == io.EOF {
			return nil, nil
		}
		return nil, fmt.Errorf("read first row %q: %w", path, err)
	}
	stripBOM(first)
	m := detectColumns(first, p.Comma)

	var geoMap map[string]string
	if m.countryIdx < 0 && (m.geonameIdx >= 0 || m.regGeonameIdx >= 0) {
		geoMap = loadSiblingGeoLiteLocations(path)
	}

	var out []models.RawRecord
	appendRow := func(row []string) {
		if len(row) == 0 {
			return
		}
		rec := models.RawRecord{
			SourceID:   src.ID,
			SourceRole: src.Role,
			Category:   src.Category,
			SourceFile: path,
		}
		if m.prefixIdx >= 0 && m.prefixIdx < len(row) {
			rec.Prefix = strings.TrimSpace(row[m.prefixIdx])
		} else if m.startIdx >= 0 && m.endIdx >= 0 && m.startIdx < len(row) && m.endIdx < len(row) {
			rec.StartIP = strings.TrimSpace(row[m.startIdx])
			rec.EndIP = strings.TrimSpace(row[m.endIdx])
		} else {
			return
		}
		if rec.Prefix == "" && (rec.StartIP == "" || rec.EndIP == "") {
			return
		}
		rec.CountryCode = extractCountry(row, m, geoMap)
		if m.asnIdx >= 0 && m.asnIdx < len(row) {
			rec.ASN = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(row[m.asnIdx])), "AS")
			if rec.ASN == "0" {
				rec.ASN = ""
			}
		}
		out = append(out, rec)
	}

	if !m.hasHeader {
		appendRow(first)
	}
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		appendRow(row)
	}
	return out, nil
}

func detectColumns(first []string, comma rune) colMapping {
	m := newEmptyMapping()
	lower := make([]string, len(first))
	for i, c := range first {
		lower[i] = strings.ToLower(strings.TrimSpace(c))
	}

	// Cek apakah baris pertama tampak seperti header.
	for i, h := range lower {
		switch h {
		case "network", "cidr", "prefix", "ip_cidr", "subnet", "range_cidr":
			m.prefixIdx = i
			m.hasHeader = true
		case "start_ip", "ip_from", "from_ip", "start", "range_start", "first_ip":
			m.startIdx = i
			m.hasHeader = true
		case "end_ip", "ip_to", "to_ip", "end", "range_end", "last_ip":
			m.endIdx = i
			m.hasHeader = true
		case "country", "country_code", "country_iso_code", "cc", "iso_code", "alpha2":
			m.countryIdx = i
			m.hasHeader = true
		case "geoname_id":
			m.geonameIdx = i
			m.hasHeader = true
		case "registered_country_geoname_id":
			m.regGeonameIdx = i
			m.hasHeader = true
		case "asn", "autonomous_system_number", "origin_asn", "as_number":
			m.asnIdx = i
			m.hasHeader = true
		}
	}

	if m.hasHeader {
		m.headers = first
		switch {
		case m.prefixIdx >= 0 && m.countryIdx >= 0:
			m.schemaDesc = "headered CIDR + country table"
		case m.prefixIdx >= 0 && (m.geonameIdx >= 0 || m.regGeonameIdx >= 0):
			m.schemaDesc = "MaxMind GeoLite2 CSV blocks format"
		case m.prefixIdx >= 0 && m.asnIdx >= 0:
			m.schemaDesc = "headered CIDR + ASN table"
		case m.startIdx >= 0 && m.endIdx >= 0 && m.countryIdx >= 0:
			m.schemaDesc = "headered IP range + country table"
		case m.startIdx >= 0 && m.endIdx >= 0 && m.asnIdx >= 0:
			m.schemaDesc = "headered IP range + ASN table"
		default:
			m.schemaDesc = "headered delimited file (partial/unknown schema)"
		}
		return m
	}

	// Deteksi pola tanpa header (IP2Location, DB-IP, IPtoASN, Geofeed RFC8805).
	if len(first) >= 2 {
		if _, err := netip.ParsePrefix(strings.TrimSpace(first[0])); err == nil && isCountryCode(first[1]) {
			m.prefixIdx = 0
			m.countryIdx = 1
			m.schemaDesc = "headerless CIDR,country format (e.g. RFC 8805 Geofeed)"
			return m
		}
		if _, err := netip.ParsePrefix(strings.TrimSpace(first[0])); err == nil && len(first) == 1 {
			m.prefixIdx = 0
			m.schemaDesc = "headerless CIDR-only column"
			return m
		}
	}

	if len(first) >= 3 {
		f0, f1 := strings.TrimSpace(first[0]), strings.TrimSpace(first[1])
		_, errIP0 := netip.ParseAddr(f0)
		_, errIP1 := netip.ParseAddr(f1)
		_, errInt0 := strconv.ParseUint(f0, 10, 32)
		_, errInt1 := strconv.ParseUint(f1, 10, 32)
		isIP0, isIP1 := errIP0 == nil, errIP1 == nil
		isInt0, isInt1 := errInt0 == nil, errInt1 == nil

		if isIP0 && isIP1 {
			m.startIdx = 0
			m.endIdx = 1
			if comma == '\t' && len(first) >= 4 && isCountryCode(first[3]) {
				// IPtoASN TSV: start_ip, end_ip, asn, country_code, as_name
				m.asnIdx = 2
				m.countryIdx = 3
				m.schemaDesc = "IPtoASN TSV format (start_ip, end_ip, asn, country, as_name)"
				return m
			}
			if isCountryCode(first[2]) {
				m.countryIdx = 2
				m.schemaDesc = "DB-IP style CSV format (start_ip, end_ip, country_code)"
				return m
			}
			if _, err := strconv.ParseUint(strings.TrimSpace(first[2]), 10, 32); err == nil {
				m.asnIdx = 2
				if len(first) >= 4 && isCountryCode(first[3]) {
					m.countryIdx = 3
				}
				m.schemaDesc = "headerless IP range + ASN format"
				return m
			}
		}

		if isInt0 && isInt1 && isCountryCode(first[2]) {
			m.startIdx = 0
			m.endIdx = 1
			m.countryIdx = 2
			m.schemaDesc = "IP2Location style integer range CSV (start_int, end_int, country_code)"
			return m
		}
	}

	m.schemaDesc = "unrecognized delimited schema"
	return m
}

func classifyRowIP(row []string, m colMapping) (hasIP, isV4, isV6 bool) {
	if m.prefixIdx >= 0 && m.prefixIdx < len(row) {
		p, err := netip.ParsePrefix(strings.TrimSpace(row[m.prefixIdx]))
		if err == nil {
			return true, p.Addr().Is4(), p.Addr().Is6()
		}
		return false, false, false
	}
	if m.startIdx >= 0 && m.startIdx < len(row) {
		s := strings.TrimSpace(row[m.startIdx])
		if a, err := netip.ParseAddr(s); err == nil {
			return true, a.Is4(), a.Is6()
		}
		if _, err := strconv.ParseUint(s, 10, 32); err == nil {
			return true, true, false
		}
	}
	return false, false, false
}

func extractCountry(row []string, m colMapping, geoMap map[string]string) string {
	if m.countryIdx >= 0 && m.countryIdx < len(row) {
		cc := normalizeCountry(row[m.countryIdx])
		if isCountryCode(cc) {
			return cc
		}
	}
	if len(geoMap) > 0 {
		if m.geonameIdx >= 0 && m.geonameIdx < len(row) {
			if cc, ok := geoMap[strings.TrimSpace(row[m.geonameIdx])]; ok && isCountryCode(cc) {
				return cc
			}
		}
		if m.regGeonameIdx >= 0 && m.regGeonameIdx < len(row) {
			if cc, ok := geoMap[strings.TrimSpace(row[m.regGeonameIdx])]; ok && isCountryCode(cc) {
				return cc
			}
		}
	}
	return ""
}

func loadSiblingGeoLiteLocations(blocksPath string) map[string]string {
	dir := filepath.Dir(blocksPath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var locPath string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if strings.Contains(name, "locations") && strings.HasSuffix(name, ".csv") {
			locPath = filepath.Join(dir, e.Name())
			if strings.Contains(name, "en.csv") {
				break
			}
		}
	}
	if locPath == "" {
		return nil
	}
	f, err := os.Open(locPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	cr := csv.NewReader(f)
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return nil
	}
	stripBOM(header)
	idIdx, ccIdx := -1, -1
	for i, h := range header {
		switch strings.ToLower(strings.TrimSpace(h)) {
		case "geoname_id":
			idIdx = i
		case "country_iso_code":
			ccIdx = i
		}
	}
	if idIdx < 0 || ccIdx < 0 {
		return nil
	}
	result := make(map[string]string, 512)
	for {
		row, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil || idIdx >= len(row) || ccIdx >= len(row) {
			continue
		}
		id := strings.TrimSpace(row[idIdx])
		cc := normalizeCountry(row[ccIdx])
		if id != "" && isCountryCode(cc) {
			result[id] = cc
		}
	}
	return result
}

func stripBOM(row []string) {
	if len(row) > 0 {
		row[0] = strings.TrimPrefix(row[0], "\xef\xbb\xbf")
	}
}

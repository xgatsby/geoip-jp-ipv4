package parsers

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"geoip-japan-ipv4/src/models"
	"github.com/oschwald/maxminddb-golang"
)

// MMDBParser membaca database MaxMind DB (.mmdb) menggunakan library resmi
// github.com/oschwald/maxminddb-golang (mendukung GeoLite2, DB-IP, IPinfo, dan schema ASN).
type MMDBParser struct{}

func (p *MMDBParser) Format() models.FileFormat { return models.FormatMMDB }

func (p *MMDBParser) Inspect(path string, sampleSize int) (models.InspectionResult, error) {
	if sampleSize <= 0 {
		sampleSize = 2000
	}
	res := models.InspectionResult{
		Format: models.FormatMMDB,
	}

	db, err := maxminddb.Open(path)
	if err != nil {
		res.Readable = false
		return res, fmt.Errorf("open mmdb %q: %w", path, err)
	}
	defer db.Close()
	res.Readable = true

	meta := db.Metadata
	res.SchemaDescription = fmt.Sprintf("MMDB database_type=%q ip_version=%d nodes=%d", meta.DatabaseType, meta.IPVersion, meta.NodeCount)
	if meta.BuildEpoch > 0 {
		res.DatasetBuildDate = time.Unix(int64(meta.BuildEpoch), 0).UTC().Format("2006-01-02")
	}
	if strings.Contains(strings.ToLower(meta.DatabaseType), "asn") {
		res.HasASN = true
		res.Notes = append(res.Notes, "MMDB database_type indicates ASN database; must NOT be used as primary geolocation")
	}

	networks := db.Networks(maxminddb.SkipAliasedNetworks)
	for networks.Next() && res.SampledRecords < sampleSize {
		var raw map[string]any
		prefix, err := networks.Network(&raw)
		if err != nil {
			res.InvalidRecords++
			continue
		}
		res.SampledRecords++
		if prefix != nil {
			res.HasIPData = true
			if prefix.IP.To4() != nil {
				res.HasIPv4 = true
				res.IPv4Records++
			} else {
				res.HasIPv6 = true
				res.IPv6Records++
			}
		}
		if cc := extractMMDBCountry(raw); cc != "" {
			res.HasCountryMapping = true
			if cc == "JP" {
				res.HasJPRecords = true
				res.JPRecords++
			}
		}
		if asn := extractMMDBASN(raw); asn != "" {
			res.HasASN = true
		}
	}
	if err := networks.Err(); err != nil {
		return res, fmt.Errorf("iterate mmdb %q: %w", path, err)
	}

	res.SchemaValid = res.HasIPData && (res.HasCountryMapping || res.HasASN)
	return res, nil
}

func (p *MMDBParser) Parse(path string, src models.SourceConfig) ([]models.RawRecord, error) {
	db, err := maxminddb.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open mmdb %q: %w", path, err)
	}
	defer db.Close()

	var buildDate string
	if db.Metadata.BuildEpoch > 0 {
		buildDate = time.Unix(int64(db.Metadata.BuildEpoch), 0).UTC().Format("2006-01-02")
	}

	var out []models.RawRecord
	networks := db.Networks(maxminddb.SkipAliasedNetworks)
	for networks.Next() {
		var raw map[string]any
		prefix, err := networks.Network(&raw)
		if err != nil || prefix == nil {
			continue
		}
		// Catatan: IPv6 juga diparsing ke RawRecord agar normalizer dapat mencatat metrik IPv6 filtered.
		rec := models.RawRecord{
			SourceID:    src.ID,
			SourceRole:  src.Role,
			Category:    src.Category,
			Prefix:      prefix.String(),
			CountryCode: extractMMDBCountry(raw),
			ASN:         extractMMDBASN(raw),
			SourceFile:  path,
			DatasetDate: buildDate,
		}
		out = append(out, rec)
	}
	if err := networks.Err(); err != nil {
		return nil, fmt.Errorf("iterate mmdb %q: %w", path, err)
	}
	return out, nil
}

// extractMMDBCountry membaca beberapa variasi skema MMDB umum:
//   - MaxMind GeoLite2/GeoIP2: country.iso_code atau registered_country.iso_code
//   - DB-IP Country Lite: country.iso_code
//   - IPinfo Country / Free: country (string) atau country_code (string)
func extractMMDBCountry(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	if s, ok := m["country_code"].(string); ok {
		if cc := normalizeCountry(s); isCountryCode(cc) {
			return cc
		}
	}
	if c, ok := m["country"]; ok {
		switch t := c.(type) {
		case string:
			if cc := normalizeCountry(t); isCountryCode(cc) {
				return cc
			}
		case map[string]any:
			if iso, ok := t["iso_code"].(string); ok {
				if cc := normalizeCountry(iso); isCountryCode(cc) {
					return cc
				}
			}
		}
	}
	if rc, ok := m["registered_country"].(map[string]any); ok {
		if iso, ok := rc["iso_code"].(string); ok {
			if cc := normalizeCountry(iso); isCountryCode(cc) {
				return cc
			}
		}
	}
	return ""
}

func extractMMDBASN(m map[string]any) string {
	if len(m) == 0 {
		return ""
	}
	for _, k := range []string{"autonomous_system_number", "asn", "as_number"} {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case uint64:
				if t > 0 {
					return strconv.FormatUint(t, 10)
				}
			case int:
				if t > 0 {
					return strconv.Itoa(t)
				}
			case string:
				clean := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(t)), "AS")
				if clean != "" && clean != "0" {
					return clean
				}
			}
		}
	}
	return ""
}

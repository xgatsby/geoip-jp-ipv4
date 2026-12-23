package parsers

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"geoip-japan-ipv4/src/models"
)

// JSONParser mendukung:
//   - JSON array objek dengan field prefix/cidr/network/ip_cidr dan country/country_code/asn
//   - sing-box headless rule-set JSON ({"version": ..., "rules": [{"ip_cidr": [...]}]})
//   - NDJSON / JSON Lines
type JSONParser struct{}

func (p *JSONParser) Format() models.FileFormat { return models.FormatJSON }

func (p *JSONParser) Inspect(path string, sampleSize int) (models.InspectionResult, error) {
	if sampleSize <= 0 {
		sampleSize = 2000
	}
	res := models.InspectionResult{
		Format: models.FormatJSON,
	}
	records, schemaDesc, err := readJSONRecords(path, sampleSize)
	if err != nil {
		res.Readable = false
		return res, err
	}
	res.Readable = true
	res.SchemaDescription = schemaDesc

	for _, r := range records {
		res.SampledRecords++
		if r.Prefix != "" {
			if pfx, err := netip.ParsePrefix(r.Prefix); err == nil {
				res.HasIPData = true
				if pfx.Addr().Is4() {
					res.HasIPv4 = true
					res.IPv4Records++
				} else {
					res.HasIPv6 = true
					res.IPv6Records++
				}
			} else {
				res.InvalidRecords++
			}
		} else if r.StartIP != "" {
			if a, err := netip.ParseAddr(r.StartIP); err == nil {
				res.HasIPData = true
				if a.Is4() {
					res.HasIPv4 = true
					res.IPv4Records++
				} else {
					res.HasIPv6 = true
					res.IPv6Records++
				}
			} else {
				res.InvalidRecords++
			}
		} else {
			res.InvalidRecords++
		}
		if r.CountryCode != "" {
			res.HasCountryMapping = true
			if r.CountryCode == "JP" {
				res.HasJPRecords = true
				res.JPRecords++
			}
		}
		if r.ASN != "" {
			res.HasASN = true
		}
	}
	res.SchemaValid = res.HasIPData
	return res, nil
}

func (p *JSONParser) Parse(path string, src models.SourceConfig) ([]models.RawRecord, error) {
	records, _, err := readJSONRecords(path, 0)
	if err != nil {
		return nil, err
	}
	for i := range records {
		records[i].SourceID = src.ID
		records[i].SourceRole = src.Role
		records[i].Category = src.Category
		records[i].SourceFile = path
	}
	return records, nil
}

func readJSONRecords(path string, limit int) ([]models.RawRecord, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read json %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	if len(trimmed) == 0 {
		return nil, "empty JSON file", nil
	}

	// 1. JSON array of objects
	if trimmed[0] == '[' {
		var items []map[string]any
		if err := json.Unmarshal(trimmed, &items); err == nil {
			var out []models.RawRecord
			for _, obj := range items {
				if rec, ok := mapToRawRecord(obj); ok {
					out = append(out, rec)
					if limit > 0 && len(out) >= limit {
						break
					}
				}
			}
			return out, "JSON array of IP records", nil
		}
	}

	// 2. sing-box rule-set JSON atau objek wrapper dengan key "data"/"records"/"prefixes"
	if trimmed[0] == '{' && json.Valid(trimmed) {
		var rs models.SingBoxRuleSet
		if err := json.Unmarshal(trimmed, &rs); err == nil && len(rs.Rules) > 0 {
			var out []models.RawRecord
			for _, rule := range rs.Rules {
				for _, cidr := range rule.IPCIDR {
					out = append(out, models.RawRecord{Prefix: strings.TrimSpace(cidr)})
					if limit > 0 && len(out) >= limit {
						return out, "sing-box rule-set JSON (CIDR list without per-record country)", nil
					}
				}
			}
			if len(out) > 0 {
				return out, "sing-box rule-set JSON (CIDR list without per-record country)", nil
			}
		}

		var wrapper map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &wrapper); err == nil {
			for _, key := range []string{"records", "data", "prefixes"} {
				if raw, ok := wrapper[key]; ok {
					var items []map[string]any
					if err := json.Unmarshal(raw, &items); err == nil {
						var out []models.RawRecord
						for _, obj := range items {
							if rec, ok := mapToRawRecord(obj); ok {
								out = append(out, rec)
								if limit > 0 && len(out) >= limit {
									break
								}
							}
						}
						return out, fmt.Sprintf("JSON wrapper object (%s array)", key), nil
					}
				}
			}
		}
	}

	// 3. NDJSON / JSON Lines
	var out []models.RawRecord
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}
		if rec, ok := mapToRawRecord(obj); ok {
			out = append(out, rec)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	if len(out) > 0 {
		return out, "NDJSON / JSON Lines records", nil
	}
	return nil, "unrecognized JSON structure", fmt.Errorf("could not parse IP records from JSON %q", path)
}

func mapToRawRecord(obj map[string]any) (models.RawRecord, bool) {
	var rec models.RawRecord
	for _, k := range []string{"prefix", "cidr", "network", "ip_cidr", "subnet"} {
		if v := strVal(obj[k]); v != "" {
			rec.Prefix = v
			break
		}
	}
	if rec.Prefix == "" {
		for _, k := range []string{"start_ip", "ip_from", "from_ip", "start"} {
			if v := strVal(obj[k]); v != "" {
				rec.StartIP = v
				break
			}
		}
		for _, k := range []string{"end_ip", "ip_to", "to_ip", "end"} {
			if v := strVal(obj[k]); v != "" {
				rec.EndIP = v
				break
			}
		}
	}
	if rec.Prefix == "" && (rec.StartIP == "" || rec.EndIP == "") {
		return rec, false
	}
	for _, k := range []string{"country_code", "country", "country_iso_code", "cc"} {
		if v := normalizeCountry(strVal(obj[k])); isCountryCode(v) {
			rec.CountryCode = v
			break
		}
	}
	for _, k := range []string{"asn", "origin_asn", "as_number"} {
		if v := strVal(obj[k]); v != "" {
			rec.ASN = strings.TrimPrefix(strings.ToUpper(v), "AS")
			break
		}
	}
	return rec, true
}

func strVal(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return fmt.Sprintf("%.0f", t)
	default:
		return ""
	}
}

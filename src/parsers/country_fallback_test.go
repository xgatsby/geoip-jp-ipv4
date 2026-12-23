package parsers

import (
	"os"
	"path/filepath"
	"testing"

	"geoip-japan-ipv4/src/models"
)

func TestMMDBCountryDoesNotFallbackToRegisteredCountry(t *testing.T) {
	// Only registered_country is set -> must return empty string (not "JP").
	onlyReg := map[string]any{
		"registered_country": map[string]any{"iso_code": "JP"},
	}
	if got := extractMMDBCountry(onlyReg); got != "" {
		t.Fatalf("expected empty country when only registered_country is set, got %q", got)
	}

	// Both set -> must return country.iso_code ("US"), NOT registered_country ("JP").
	both := map[string]any{
		"country":            map[string]any{"iso_code": "US"},
		"registered_country": map[string]any{"iso_code": "JP"},
	}
	if got := extractMMDBCountry(both); got != "US" {
		t.Fatalf("expected US from country.iso_code, got %q", got)
	}

	// Flat IPinfo-style country string -> must still work.
	flat := map[string]any{"country": "JP"}
	if got := extractMMDBCountry(flat); got != "JP" {
		t.Fatalf("expected JP from flat country string, got %q", got)
	}
}

func TestDelimitedDoesNotFallbackToRegisteredCountryGeonameID(t *testing.T) {
	dir := t.TempDir()
	locPath := filepath.Join(dir, "GeoLite2-Country-Locations-en.csv")
	locCSV := "geoname_id,country_iso_code\n1861060,JP\n6252001,US\n"
	if err := os.WriteFile(locPath, []byte(locCSV), 0o644); err != nil {
		t.Fatal(err)
	}

	blocksPath := filepath.Join(dir, "GeoLite2-Country-Blocks-IPv4.csv")
	// Row 1: geoname_id empty, registered_country_geoname_id=JP -> CountryCode must stay ""
	// Row 2: geoname_id=US, registered_country_geoname_id=JP -> CountryCode must be "US"
	blocksCSV := "network,geoname_id,registered_country_geoname_id\n" +
		"1.0.16.0/24,,1861060\n" +
		"1.0.17.0/24,6252001,1861060\n"
	if err := os.WriteFile(blocksPath, []byte(blocksCSV), 0o644); err != nil {
		t.Fatal(err)
	}

	p := &DelimitedParser{Comma: ',', FileFmt: models.FormatCSV}
	recs, err := p.Parse(blocksPath, models.SourceConfig{ID: "maxmind", Role: models.RolePrimary, Category: models.CategoryGeolocation})
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
	if recs[0].CountryCode != "" {
		t.Fatalf("row 1: expected empty country (no registered_country fallback), got %q", recs[0].CountryCode)
	}
	if recs[1].CountryCode != "US" {
		t.Fatalf("row 2: expected US from geoname_id, got %q", recs[1].CountryCode)
	}
}

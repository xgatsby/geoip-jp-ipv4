package tests

import (
	"os"
	"path/filepath"
	"testing"

	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/normalization"
	"geoip-japan-ipv4/src/validation"
)

func TestIPv4FilteringRejectsIPv6AndSpecialUse(t *testing.T) {
	policy := models.ReconciliationPolicy{
		MinPrefixLen:          8,
		MaxPrefixLen:          32,
		ExcludeSpecialUseIPv4: true,
	}

	raw := []models.RawRecord{
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "1.0.16.0/24", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "2001:db8::/32", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, StartIP: "2400:2410::", EndIP: "2400:2410::ff", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "10.0.0.0/8", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "192.168.1.0/24", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "127.0.0.0/8", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "203.0.113.0/24", CountryCode: "JP"},
		{SourceID: "s1", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "133.1.0.0/16", CountryCode: "JP"},
	}

	got, stats := normalization.NormalizeRecords(raw, policy)
	if stats.IPv4Accepted != 2 {
		t.Fatalf("expected 2 accepted IPv4 records, got %d (%+v)", stats.IPv4Accepted, got)
	}
	if stats.IPv6Filtered != 2 {
		t.Fatalf("expected 2 filtered IPv6 records, got %d", stats.IPv6Filtered)
	}
	if stats.SpecialUseSkipped != 4 {
		t.Fatalf("expected 4 skipped special-use records, got %d", stats.SpecialUseSkipped)
	}
	if got[0].Prefix != "1.0.16.0/24" || got[1].Prefix != "133.1.0.0/16" {
		t.Fatalf("unexpected normalized prefixes: %+v", got)
	}
}

func TestValidationRejectsIPv6OnlyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "maxmind-ipv6.csv")
	content := "network,country_iso_code\n2400:2410::/32,JP\n2001:268::/32,JP\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	vc := config.DefaultValidationConfig()
	src := &models.SourceConfig{
		ID:            "maxmind-geolite2-country",
		Category:      models.CategoryGeolocation,
		Role:          models.RolePrimary,
		LicenseStatus: models.LicenseRestricted,
	}
	rep, err := validation.ValidateFile(path, src, vc)
	if err != nil {
		t.Fatalf("ValidateFile error: %v", err)
	}
	if rep.Decision != models.DecisionReject {
		t.Fatalf("expected REJECT for IPv6-only source, got %s (reasons=%v)", rep.Decision, rep.Reasons)
	}
}

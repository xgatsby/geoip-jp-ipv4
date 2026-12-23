package tests

import (
	"testing"

	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/normalization"
)

func TestDeduplicationAndMerge(t *testing.T) {
	policy := models.ReconciliationPolicy{
		MinPrefixLen:          8,
		MaxPrefixLen:          32,
		ExcludeSpecialUseIPv4: true,
	}
	raw := []models.RawRecord{
		{SourceID: "mm", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "1.0.16.0/24", CountryCode: "JP"},
		{SourceID: "mm", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "1.0.16.1/24", CountryCode: "JP"}, // duplicate after masking
		{SourceID: "mm", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "1.0.17.0/24", CountryCode: "JP"},
	}

	norm, stats := normalization.NormalizeRecords(raw, policy)
	if stats.DuplicatesRemoved != 1 {
		t.Fatalf("expected 1 duplicate removed, got %d", stats.DuplicatesRemoved)
	}
	if len(norm) != 2 {
		t.Fatalf("expected 2 normalized records, got %d", len(norm))
	}

	merged, err := normalization.MergePrefixes([]string{norm[0].Prefix, norm[1].Prefix})
	if err != nil {
		t.Fatal(err)
	}
	if len(merged) != 1 || merged[0] != "1.0.16.0/23" {
		t.Fatalf("expected adjacent /24s to merge into 1.0.16.0/23, got %v", merged)
	}
}

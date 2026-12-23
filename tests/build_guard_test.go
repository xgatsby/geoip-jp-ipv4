package tests

import (
	"testing"

	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/reconciliation"
)

func TestValidatePrimaryAvailabilityGuards(t *testing.T) {
	// 1. No enabled primary source.
	err := reconciliation.ValidatePrimaryAvailability(
		[]models.SourceConfig{
			{ID: "maxmind", Category: models.CategoryGeolocation, Role: models.RolePrimary, Enabled: false},
			{ID: "dbip", Category: models.CategoryGeolocation, Role: models.RoleSecondary, Enabled: true},
		},
		nil,
		"JP",
	)
	if err == nil {
		t.Fatal("expected error when no primary source is enabled")
	}

	sources := []models.SourceConfig{
		{ID: "dbip", Category: models.CategoryGeolocation, Role: models.RolePrimary, Enabled: true},
		{ID: "ip2loc", Category: models.CategoryGeolocation, Role: models.RoleSecondary, Enabled: true},
	}

	// 2. Primary enabled, but yielded 0 records (only secondary present).
	err = reconciliation.ValidatePrimaryAvailability(
		sources,
		[]models.NormalizedRecord{
			{Prefix: "1.0.16.0/24", CountryCode: "JP", SourceID: "ip2loc", SourceRole: models.RoleSecondary, Category: models.CategoryGeolocation},
		},
		"JP",
	)
	if err == nil {
		t.Fatal("expected error when primary yields 0 IPv4 records")
	}

	// 3. Primary has IPv4 records, but 0 for target country JP.
	err = reconciliation.ValidatePrimaryAvailability(
		sources,
		[]models.NormalizedRecord{
			{Prefix: "8.8.8.0/24", CountryCode: "US", SourceID: "dbip", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation},
		},
		"JP",
	)
	if err == nil {
		t.Fatal("expected error when primary yields 0 JP records")
	}

	// 4. Valid primary with JP IPv4 records -> must pass.
	err = reconciliation.ValidatePrimaryAvailability(
		sources,
		[]models.NormalizedRecord{
			{Prefix: "1.0.16.0/24", CountryCode: "JP", SourceID: "dbip", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation},
		},
		"JP",
	)
	if err != nil {
		t.Fatalf("expected valid primary to pass guard, got: %v", err)
	}
}

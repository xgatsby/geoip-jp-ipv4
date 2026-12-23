package tests

import (
	"os"
	"path/filepath"
	"testing"

	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/reconciliation"
	"geoip-japan-ipv4/src/validation"
)

func TestReconciliationCorroboratedSingleSourceAndConflict(t *testing.T) {
	vc := config.DefaultValidationConfig()
	vc.Reconciliation.IncludeCorroborated = true
	vc.Reconciliation.IncludeSingleSource = true
	vc.Reconciliation.IncludeConflict = false

	records := []models.NormalizedRecord{
		// Primary claims 3 JP prefixes
		{Prefix: "1.0.16.0/24", CountryCode: "JP", SourceID: "maxmind", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, DatasetDate: "2026-12-01"},
		{Prefix: "1.0.17.0/24", CountryCode: "JP", SourceID: "maxmind", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, DatasetDate: "2026-12-01"},
		{Prefix: "1.0.18.0/24", CountryCode: "JP", SourceID: "maxmind", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, DatasetDate: "2026-12-01"},
		// Secondary corroborates .16, conflicts on .17 (says US), omits .18
		{Prefix: "1.0.16.0/24", CountryCode: "JP", SourceID: "dbip", SourceRole: models.RoleSecondary, Category: models.CategoryGeolocation},
		{Prefix: "1.0.17.0/24", CountryCode: "US", SourceID: "dbip", SourceRole: models.RoleSecondary, Category: models.CategoryGeolocation},
		// Supporting registry + ASN enrichment (must NOT create new JP prefixes!)
		{Prefix: "1.0.16.0/20", CountryCode: "JP", SourceID: "apnic", SourceRole: models.RoleSupporting, Category: models.CategoryRegistry},
		{Prefix: "1.0.16.0/24", ASN: "2497", SourceID: "iptoasn", SourceRole: models.RoleSupporting, Category: models.CategoryNetwork},
		// Extra prefix present only in RIR/ASN must NOT appear in master geolocation output
		{Prefix: "133.10.0.0/24", CountryCode: "JP", SourceID: "apnic", SourceRole: models.RoleSupporting, Category: models.CategoryRegistry},
	}

	res, err := reconciliation.Reconcile(records, nil, vc, "v1.0.0-test", 0)
	if err != nil {
		t.Fatalf("Reconcile error: %v", err)
	}
	if res.Report.TotalMasterPrefix != 3 {
		t.Fatalf("expected 3 master prefixes (no RIR-only additions), got %d (%+v)", res.Report.TotalMasterPrefix, res.Master)
	}
	if res.Report.CorroboratedCount != 1 || res.Report.SingleSourceCount != 1 || res.Report.ConflictCount != 1 {
		t.Fatalf("unexpected evidence breakdown: %+v", res.Report)
	}
	if res.Report.ReleasedPrefixes != 2 {
		t.Fatalf("expected strict release to exclude conflict (2 released), got %d", res.Report.ReleasedPrefixes)
	}
	if len(res.Conflicts) != 1 || res.Conflicts[0].Prefix != "1.0.17.0/24" || res.Conflicts[0].SecondaryCountry != "US" {
		t.Fatalf("unexpected conflicts: %+v", res.Conflicts)
	}

	// Verify enrichment on 1.0.16.0/24
	for _, m := range res.Master {
		if m.Prefix == "1.0.16.0/24" {
			if m.AllocationCountry != "JP" || m.OriginASN != "2497" {
				t.Fatalf("expected enrichment allocation=JP asn=2497, got %+v", m)
			}
			if m.EvidenceStatus != models.EvidenceCorroborated {
				t.Fatalf("expected corroborated, got %s", m.EvidenceStatus)
			}
		}
	}
}

func TestASNFileNotAcceptedAsPrimaryGeolocation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "geoip-asn-sample.tsv")
	content := "1.0.16.0\t1.0.16.255\t2497\n133.1.0.0\t133.1.255.255\t4713\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	vc := config.DefaultValidationConfig()
	src := &models.SourceConfig{
		ID:            "mislabelled-geoip",
		Category:      models.CategoryGeolocation,
		Role:          models.RolePrimary,
		LicenseStatus: models.LicenseVerified,
	}
	rep, err := validation.ValidateFile(path, src, vc)
	if err != nil {
		t.Fatalf("ValidateFile error: %v", err)
	}
	if rep.Decision != models.DecisionAcceptSupport {
		t.Fatalf("expected ASN-only file to be downgraded to ACCEPT_SUPPORT, got %s (reasons=%v)", rep.Decision, rep.Reasons)
	}
}

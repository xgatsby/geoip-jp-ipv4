package tests

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"geoip-japan-ipv4/src/file_detection"
	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/normalization"
	"geoip-japan-ipv4/src/parsers"
)

func TestRangeToCIDRConversion(t *testing.T) {
	policy := models.ReconciliationPolicy{
		MinPrefixLen:          8,
		MaxPrefixLen:          32,
		ExcludeSpecialUseIPv4: true,
	}
	raw := []models.RawRecord{
		// Dotted range spanning exactly 1.0.16.0/24
		{SourceID: "dbip", SourceRole: models.RoleSecondary, Category: models.CategoryGeolocation, StartIP: "1.0.16.0", EndIP: "1.0.16.255", CountryCode: "JP"},
		// Integer range (IP2Location style): 1.0.32.0 (16785408) .. 1.0.32.255 (16785663)
		{SourceID: "ip2loc", SourceRole: models.RoleSecondary, Category: models.CategoryGeolocation, StartIP: "16785408", EndIP: "16785663", CountryCode: "JP"},
		// RIR count style: 1.0.64.0 + 4096 = 1.0.64.0/20 (actually 1.0.64.0/20 is 4096 addrs)
		{SourceID: "apnic", SourceRole: models.RoleSupporting, Category: models.CategoryRegistry, StartIP: "1.0.64.0", IPCount: 4096, CountryCode: "JP"},
		// Non-canonical CIDR with host bits set -> must mask to 133.1.0.0/16
		{SourceID: "mm", SourceRole: models.RolePrimary, Category: models.CategoryGeolocation, Prefix: "133.1.5.42/16", CountryCode: "JP"},
	}

	got, stats := normalization.NormalizeRecords(raw, policy)
	if stats.IPv4Accepted != 4 {
		t.Fatalf("expected 4 records, got %d (stats=%+v)", stats.IPv4Accepted, stats)
	}

	want := map[string]string{
		"dbip":   "1.0.16.0/24",
		"ip2loc": "1.0.32.0/24",
		"apnic":  "1.0.64.0/20",
		"mm":     "133.1.0.0/16",
	}
	for _, r := range got {
		if want[r.SourceID] != r.Prefix {
			t.Errorf("source %s: got prefix %s, want %s", r.SourceID, r.Prefix, want[r.SourceID])
		}
	}
}

func TestDetectsZIPDisguisedAsDAT(t *testing.T) {
	dir := t.TempDir()
	fakeDat := filepath.Join(dir, "database.dat")
	f, err := os.Create(fakeDat)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("geoip.csv")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("network,country_code\n1.0.16.0/24,JP\n"))
	_ = zw.Close()
	_ = f.Close()

	det, err := file_detection.Detect(fakeDat)
	if err != nil {
		t.Fatalf("Detect error: %v", err)
	}
	if det.ActualFormat != models.FormatZIP {
		t.Fatalf("expected actual format ZIP for disguised .dat, got %q", det.ActualFormat)
	}
	if !det.ExtMismatch {
		t.Fatalf("expected ExtMismatch=true for .dat containing ZIP")
	}
	if !det.IsArchive {
		t.Fatalf("expected IsArchive=true")
	}
}

func TestSafeZIPExtractionBlocksZipSlip(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../escape.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("malicious"))
	_ = zw.Close()
	_ = f.Close()

	_, err = file_detection.ExtractZIP(zipPath, filepath.Join(dir, "out"), models.IntakeConfig{
		MaxFileSizeBytes:      10 << 20,
		MaxExtractedSizeBytes: 10 << 20,
		MaxArchiveEntries:     10,
		MaxCompressionRatio:   100,
	})
	if err == nil {
		t.Fatal("expected zip-slip extraction to be rejected")
	}
}

func TestRIRDelegatedParser(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "delegated-apnic-latest")
	content := "# comment\n" +
		"apnic|JP|ipv4|1.0.16.0|4096|20110412|allocated\n" +
		"apnic|JP|ipv6|2400:2410::|32|20110412|allocated\n" +
		"apnic|JP|asn|2497|1|19930101|allocated\n" +
		"apnic|US|ipv4|1.2.3.0|256|20120101|available\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	parser := &parsers.RIRDelegatedParser{}
	insp, err := parser.Inspect(p, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !insp.HasIPv4 || !insp.HasIPv6 || !insp.HasASN || !insp.HasJPRecords {
		t.Fatalf("unexpected RIR inspection: %+v", insp)
	}
	if insp.DatasetBuildDate != "2011-04-12" {
		t.Fatalf("expected build date 2011-04-12, got %q", insp.DatasetBuildDate)
	}

	recs, err := parser.Parse(p, models.SourceConfig{ID: "apnic-delegated", Role: models.RoleSupporting, Category: models.CategoryRegistry})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].IPCount != 4096 {
		t.Fatalf("expected 1 allocated IPv4 record, got %+v", recs)
	}
}

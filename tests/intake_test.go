package tests

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/ingestion"
	"geoip-japan-ipv4/src/models"
)

func TestIntakeImmutableRawCopyAndStagingExtracted(t *testing.T) {
	base := t.TempDir()
	vc := config.DefaultValidationConfig()
	vc.Paths.InboxDir = filepath.Join(base, "inbox")
	vc.Paths.StagingDir = filepath.Join(base, "staging")
	vc.Paths.StagingExtractedDir = filepath.Join(base, "staging", "extracted")
	vc.Paths.QuarantineUnknownFormat = filepath.Join(base, "quarantine", "unknown-format")
	vc.Paths.QuarantineInsufficientMetadata = filepath.Join(base, "quarantine", "insufficient-metadata")
	vc.Paths.QuarantineNeedsReview = filepath.Join(base, "quarantine", "needs-review")
	vc.Paths.SourceAuditDir = filepath.Join(base, "reports", "source-audit")

	rawDBIPDir := filepath.Join(base, "raw", "geolocation", "db-ip")
	sf := &models.SourcesFile{
		Version: "1.0",
		Sources: []models.SourceConfig{
			{
				ID:           "db-ip-lite-country",
				Category:     models.CategoryGeolocation,
				Role:         models.RolePrimary,
				Enabled:      true,
				LocalDir:     rawDBIPDir,
				FilePatterns: []string{"*dbip-country*"},
			},
		},
	}

	if err := os.MkdirAll(vc.Paths.InboxDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Place a gzipped CSV matching db-ip-lite-country in inbox.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("1.0.16.0,1.0.16.255,JP\n"))
	_ = gw.Close()

	inboxFile := filepath.Join(vc.Paths.InboxDir, "dbip-country-sample.csv.gz")
	if err := os.WriteFile(inboxFile, gzBuf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	recs, err := ingestion.ScanInbox(vc, sf)
	if err != nil {
		t.Fatalf("ScanInbox error: %v", err)
	}
	if len(recs) != 1 {
		t.Fatalf("expected 1 intake record, got %d", len(recs))
	}
	rec := recs[0]
	if rec.Action != "staged" {
		t.Fatalf("expected action=staged, got %q (reason=%s)", rec.Action, rec.Reason)
	}
	if rec.MatchedSource != "db-ip-lite-country" {
		t.Fatalf("expected matched source db-ip-lite-country, got %q", rec.MatchedSource)
	}

	// Original inbox file must remain untouched.
	if _, err := os.Stat(inboxFile); err != nil {
		t.Fatalf("inbox file should remain intact: %v", err)
	}
	// Immutable copy must exist in data/raw/geolocation/db-ip/.
	expectedRaw := filepath.Join(rawDBIPDir, "dbip-country-sample.csv.gz")
	if rec.RawCopyPath != expectedRaw {
		t.Fatalf("expected raw copy at %q, got %q", expectedRaw, rec.RawCopyPath)
	}
	if _, err := os.Stat(expectedRaw); err != nil {
		t.Fatalf("raw copy missing: %v", err)
	}
	// Archive must be extracted into data/staging/extracted/<hash12>/.
	expectedExtractPrefix := filepath.Join(vc.Paths.StagingExtractedDir, rec.SHA256[:12])
	if !strings.HasPrefix(rec.Destination, expectedExtractPrefix) {
		t.Fatalf("expected destination under %q, got %q", expectedExtractPrefix, rec.Destination)
	}
	if len(rec.ExtractedFiles) != 1 {
		t.Fatalf("expected 1 extracted file, got %d", len(rec.ExtractedFiles))
	}

	// 2. Replace inbox file with DIFFERENT content under same filename -> must NOT overwrite raw copy.
	var gzBuf2 bytes.Buffer
	gw2 := gzip.NewWriter(&gzBuf2)
	_, _ = gw2.Write([]byte("1.0.17.0,1.0.17.255,JP\n"))
	_ = gw2.Close()
	if err := os.WriteFile(inboxFile, gzBuf2.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	recs2, err := ingestion.ScanInbox(vc, sf)
	if err != nil {
		t.Fatalf("second ScanInbox error: %v", err)
	}
	if recs2[0].RawCopyPath == expectedRaw {
		t.Fatalf("immutable raw copy was overwritten instead of versioned by hash")
	}
	if _, err := os.Stat(recs2[0].RawCopyPath); err != nil {
		t.Fatalf("new immutable copy missing: %v", err)
	}

	// 3. Verify latest-intake.json audit file is written with raw_copy_path.
	auditData, err := os.ReadFile(filepath.Join(vc.Paths.SourceAuditDir, "latest-intake.json"))
	if err != nil {
		t.Fatalf("latest-intake.json missing: %v", err)
	}
	var parsed []models.IntakeRecord
	if err := json.Unmarshal(auditData, &parsed); err != nil {
		t.Fatalf("invalid latest-intake.json: %v", err)
	}
	if len(parsed) != 1 || parsed[0].RawCopyPath == "" {
		t.Fatalf("expected raw_copy_path recorded in audit report, got %+v", parsed)
	}
}

package validation

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/file_detection"
	"geoip-japan-ipv4/src/ingestion"
	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/parsers"
)

// ValidateFile mengevaluasi satu file berdasarkan format aktual, struktur data,
// keberadaan IPv4/country/JP, metadata sumber, dan status lisensi.
func ValidateFile(path string, src *models.SourceConfig, vcfg *models.ValidationConfig) (models.ValidationReport, error) {
	rep := models.ValidationReport{
		Timestamp:     time.Now().UTC(),
		FilePath:      path,
		LicenseStatus: models.LicenseUnknown,
		Decision:      models.DecisionReview,
	}

	hash, err := ingestion.ComputeSHA256(path)
	if err != nil {
		return rep, err
	}
	rep.SHA256 = hash

	det, err := file_detection.Detect(path)
	if err != nil {
		return rep, err
	}
	rep.Detection = det
	rep.FormatRecognized = det.ActualFormat != models.FormatUnknown

	if det.ExtMismatch {
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("extension mismatch: declared %q but actual format is %q (%s)", det.DeclaredExt, det.ActualFormat, det.SignatureDetail))
	}

	if src != nil {
		rep.SourceKnown = true
		rep.SourceID = src.ID
		rep.SourceCategory = src.Category
		rep.SourceRole = src.Role
		rep.LicenseStatus = src.LicenseStatus
		rep.LicenseDetail = src.License
	} else {
		rep.Reasons = append(rep.Reasons, "source metadata not matched in config/sources.yaml")
	}

	// File kosong atau format binary/asing yang belum punya parser MVP.
	if det.FileSizeBytes == 0 {
		rep.Decision = models.DecisionReject
		rep.Reasons = append(rep.Reasons, "file is empty (0 bytes)")
		return rep, nil
	}
	if !ingestion.IsSupportedFormat(det.ActualFormat, vcfg.Intake) {
		rep.Decision = models.DecisionReview
		rep.QuarantineTarget = vcfg.Paths.QuarantineUnknownFormat
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("format %q is not supported by MVP parsers (quarantined)", det.ActualFormat))
		return rep, nil
	}
	if det.ActualFormat == models.FormatZIP || det.ActualFormat == models.FormatGZIP {
		rep.Decision = models.DecisionReview
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("archive format %q must be extracted via intake command before content validation", det.ActualFormat))
		return rep, nil
	}

	parser, err := parsers.ForFormat(det.ActualFormat)
	if err != nil {
		rep.Decision = models.DecisionReview
		rep.QuarantineTarget = vcfg.Paths.QuarantineUnknownFormat
		rep.Reasons = append(rep.Reasons, err.Error())
		return rep, nil
	}

	insp, err := parser.Inspect(path, vcfg.Validation.SampleSize)
	rep.Inspection = insp
	if err != nil || !insp.Readable {
		rep.Decision = models.DecisionReject
		if err != nil {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("file cannot be parsed safely: %v", err))
		} else {
			rep.Reasons = append(rep.Reasons, "file is unreadable")
		}
		return rep, nil
	}

	// Periksa freshness berdasarkan metadata build date atau mtime file.
	if src != nil && src.FreshnessMaxDays > 0 {
		if stale, detail := checkFreshness(path, insp.DatasetBuildDate, src.FreshnessMaxDays); stale {
			rep.StaleWarning = true
			rep.Reasons = append(rep.Reasons, detail)
		}
	}

	// 1. Apakah berisi data IP?
	if !insp.HasIPData {
		rep.Decision = models.DecisionReject
		if insp.HasDomain {
			rep.Reasons = append(rep.Reasons, "file contains domain data instead of IP addresses")
		} else {
			rep.Reasons = append(rep.Reasons, "file contains no recognizable IPv4/IPv6 data")
		}
		return rep, nil
	}

	// 2. Tolak file yang hanya berisi IPv6 (tidak ada IPv4 sama sekali).
	if vcfg.Validation.RejectNonIPv4OnlySources && insp.HasIPv6 && !insp.HasIPv4 {
		rep.Decision = models.DecisionReject
		rep.Reasons = append(rep.Reasons, "file contains IPv6 data only and no IPv4 records")
		return rep, nil
	}

	// 3. Jika sumber tidak dikenal / metadata kurang -> REVIEW (karantina insufficient-metadata).
	if !rep.SourceKnown {
		rep.Decision = models.DecisionReview
		rep.QuarantineTarget = vcfg.Paths.QuarantineInsufficientMetadata
		rep.Reasons = append(rep.Reasons, "file contains IP data but provenance/source metadata is missing")
		return rep, nil
	}

	// 4. Periksa status lisensi.
	if vcfg.Validation.QuarantineUnknownLicense && rep.LicenseStatus == models.LicenseUnknown {
		rep.Decision = models.DecisionReview
		rep.QuarantineTarget = vcfg.Paths.QuarantineNeedsReview
		rep.Reasons = append(rep.Reasons, "license status is 'unknown'; verify license before accepting")
		return rep, nil
	}
	if !vcfg.Validation.AllowRestrictedLicense && rep.LicenseStatus == models.LicenseRestricted {
		rep.Decision = models.DecisionReview
		rep.QuarantineTarget = vcfg.Paths.QuarantineNeedsReview
		rep.Reasons = append(rep.Reasons, "license status is 'restricted' and allow_restricted_license is false")
		return rep, nil
	}

	// 5. Terapkan kebijakan klasifikasi peran sumber (PRD/TDS v1.0 Bagian 2 & 6).
	if src.Category == models.CategoryNetwork || src.Category == models.CategoryRegistry ||
		src.Category == models.CategoryRouting || src.Category == models.CategoryGeofeed ||
		src.Category == models.CategoryAnycast || src.Role == models.RoleSupporting {
		rep.Decision = models.DecisionAcceptSupport
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("accepted as supporting evidence (category=%s); must NOT be used alone as geolocation claim", src.Category))
		return rep, nil
	}

	// 6. Cegah file ASN-only disalahartikan sebagai sumber geolokasi utama.
	if insp.HasASN && !insp.HasCountryMapping {
		if src.Category == models.CategoryGeolocation {
			rep.Decision = models.DecisionAcceptSupport
			rep.Reasons = append(rep.Reasons, "file contains ASN mapping without country geolocation; downgraded from geolocation candidate to ACCEPT_SUPPORT")
			return rep, nil
		}
	}

	// 7. Evaluasi kandidat sumber geolokasi utama / pembanding.
	if src.Category == models.CategoryGeolocation && (src.Role == models.RolePrimary || src.Role == models.RoleSecondary) {
		if vcfg.Validation.RequireIPv4ForPrimary && !insp.HasIPv4 {
			rep.Decision = models.DecisionReject
			rep.Reasons = append(rep.Reasons, "geolocation candidate lacks IPv4 records")
			return rep, nil
		}
		if vcfg.Validation.RequireCountryForPrimary && !insp.HasCountryMapping {
			rep.Decision = models.DecisionReview
			rep.QuarantineTarget = vcfg.Paths.QuarantineNeedsReview
			rep.Reasons = append(rep.Reasons, "geolocation candidate lacks country mapping (e.g., missing Locations lookup CSV or unlabelled CIDR list)")
			return rep, nil
		}
		if vcfg.Validation.RequireJPRecordsForPrimary && !insp.HasJPRecords {
			rep.Decision = models.DecisionReview
			rep.QuarantineTarget = vcfg.Paths.QuarantineNeedsReview
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("no %s records found in initial sample (%d rows); review full dataset", vcfg.TargetCountry, insp.SampledRecords))
			return rep, nil
		}

		rep.Decision = models.DecisionAcceptPrimary
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("valid IPv4 geolocation dataset with country mapping and %s records (role=%s, license=%s)", vcfg.TargetCountry, src.Role, src.LicenseStatus))
		return rep, nil
	}

	rep.Decision = models.DecisionReview
	rep.QuarantineTarget = vcfg.Paths.QuarantineNeedsReview
	rep.Reasons = append(rep.Reasons, "source does not meet clear primary or supporting classification criteria")
	return rep, nil
}

// ValidatePath menerima path file dan secara otomatis mencocokkan sumber dari sources.yaml.
func ValidatePath(path string, sf *models.SourcesFile, vcfg *models.ValidationConfig) (models.ValidationReport, error) {
	src := config.MatchSource(path, sf)
	return ValidateFile(path, src, vcfg)
}

// WriteAuditReport menulis laporan audit JSON ke data/reports/source-audit/.
func WriteAuditReport(auditDir, fileName string, reports []models.ValidationReport) (string, error) {
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir audit dir %q: %w", auditDir, err)
	}
	if fileName == "" {
		fileName = "latest-validation.json"
	}
	outPath := filepath.Join(auditDir, fileName)
	data, err := json.MarshalIndent(reports, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		return "", err
	}
	return outPath, nil
}

func checkFreshness(path, datasetBuildDate string, maxDays int) (bool, string) {
	now := time.Now().UTC()
	var ref time.Time
	label := "dataset_build_date"
	if strings.TrimSpace(datasetBuildDate) != "" {
		if t, err := time.Parse("2006-01-02", strings.TrimSpace(datasetBuildDate)); err == nil {
			ref = t
		}
	}
	if ref.IsZero() {
		info, err := os.Stat(path)
		if err != nil {
			return false, ""
		}
		ref = info.ModTime().UTC()
		label = "file_mtime"
	}
	ageDays := int(now.Sub(ref).Hours() / 24)
	if ageDays > maxDays {
		return true, fmt.Sprintf("freshness warning: %s (%s) is %d days old (max %d days)", label, ref.Format("2006-01-02"), ageDays, maxDays)
	}
	return false, ""
}

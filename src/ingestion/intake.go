package ingestion

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/file_detection"
	"geoip-japan-ipv4/src/models"
)

// ComputeSHA256 menghitung hash SHA-256 hex lowercase dari sebuah file.
func ComputeSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("hash open %q: %w", path, err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash read %q: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// IsSupportedFormat memeriksa apakah format terdaftar sebagai format MVP yang didukung.
func IsSupportedFormat(format models.FileFormat, cfg models.IntakeConfig) bool {
	if format == models.FormatRIR {
		return true
	}
	for _, f := range cfg.SupportedFormats {
		if string(format) == f {
			return true
		}
	}
	return false
}

// ScanInbox memindai data/inbox/unclassified, menghitung SHA-256, mendeteksi format aktual,
// mengekstrak arsip ZIP/GZIP secara aman ke staging, dan mengarantina file tak dikenal.
// File tidak pernah dieksekusi dan file asli disalin (bukan dihapus) untuk jejak audit.
func ScanInbox(vcfg *models.ValidationConfig, sf *models.SourcesFile) ([]models.IntakeRecord, error) {
	inboxDir := vcfg.Paths.InboxDir
	if err := os.MkdirAll(inboxDir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir inbox %q: %w", inboxDir, err)
	}

	var files []string
	err := filepath.WalkDir(inboxDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() == ".gitkeep" {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan inbox %q: %w", inboxDir, err)
	}
	sort.Strings(files)

	var records []models.IntakeRecord
	for _, path := range files {
		rec := processInboxFile(path, vcfg, sf)
		records = append(records, rec)
	}

	if err := writeIntakeReport(vcfg.Paths.SourceAuditDir, records); err != nil {
		return records, err
	}
	return records, nil
}

func processInboxFile(path string, vcfg *models.ValidationConfig, sf *models.SourcesFile) models.IntakeRecord {
	rec := models.IntakeRecord{
		Timestamp:    time.Now().UTC(),
		OriginalPath: path,
	}

	hash, err := ComputeSHA256(path)
	if err != nil {
		rec.Action = "error"
		rec.Reason = fmt.Sprintf("failed to compute SHA-256: %v", err)
		return rec
	}
	rec.SHA256 = hash

	det, err := file_detection.Detect(path)
	if err != nil {
		rec.Action = "error"
		rec.Reason = fmt.Sprintf("failed to detect format: %v", err)
		return rec
	}
	rec.Detection = det

	if vcfg.Intake.MaxFileSizeBytes > 0 && det.FileSizeBytes > vcfg.Intake.MaxFileSizeBytes {
		dst := quarantinePath(vcfg.Paths.QuarantineNeedsReview, hash, path)
		_ = copyFile(path, dst)
		rec.Destination = dst
		rec.Action = "quarantined_review"
		rec.Reason = fmt.Sprintf("file size %d exceeds max_file_size_bytes %d", det.FileSizeBytes, vcfg.Intake.MaxFileSizeBytes)
		return rec
	}

	if src := config.MatchSource(path, sf); src != nil {
		rec.MatchedSource = src.ID
	}

	if !IsSupportedFormat(det.ActualFormat, vcfg.Intake) {
		dst := quarantinePath(vcfg.Paths.QuarantineUnknownFormat, hash, path)
		if err := copyFile(path, dst); err != nil {
			rec.Action = "error"
			rec.Reason = fmt.Sprintf("quarantine copy failed: %v", err)
			return rec
		}
		rec.Destination = dst
		rec.Action = "quarantined_unknown"
		rec.Reason = fmt.Sprintf("unsupported or unknown actual format %q (%s)", det.ActualFormat, det.SignatureDetail)
		return rec
	}

	stageDir := filepath.Join(vcfg.Paths.StagingDir, hash[:12])
	switch det.ActualFormat {
	case models.FormatZIP:
		extracted, err := file_detection.ExtractZIP(path, stageDir, vcfg.Intake)
		if err != nil {
			dst := quarantinePath(vcfg.Paths.QuarantineUnknownFormat, hash, path)
			_ = copyFile(path, dst)
			rec.Destination = dst
			rec.Action = "quarantined_unknown"
			rec.Reason = fmt.Sprintf("safe ZIP extraction rejected: %v", err)
			return rec
		}
		rec.ExtractedFiles = extracted
		rec.Destination = stageDir
		rec.Action = "staged"
		rec.Reason = fmt.Sprintf("verified ZIP archive extracted safely (%d files)", len(extracted))
	case models.FormatGZIP:
		extracted, err := file_detection.ExtractGZIP(path, stageDir, vcfg.Intake)
		if err != nil {
			dst := quarantinePath(vcfg.Paths.QuarantineUnknownFormat, hash, path)
			_ = copyFile(path, dst)
			rec.Destination = dst
			rec.Action = "quarantined_unknown"
			rec.Reason = fmt.Sprintf("safe GZIP extraction rejected: %v", err)
			return rec
		}
		rec.ExtractedFiles = []string{extracted}
		rec.Destination = stageDir
		rec.Action = "staged"
		rec.Reason = "verified GZIP archive extracted safely"
	default:
		if rec.MatchedSource == "" {
			dst := quarantinePath(vcfg.Paths.QuarantineInsufficientMetadata, hash, path)
			if err := copyFile(path, dst); err != nil {
				rec.Action = "error"
				rec.Reason = fmt.Sprintf("quarantine copy failed: %v", err)
				return rec
			}
			rec.Destination = dst
			rec.Action = "quarantined_metadata"
			rec.Reason = fmt.Sprintf("supported format %q detected, but source metadata is missing (not matched in sources.yaml)", det.ActualFormat)
			return rec
		}
		dst := filepath.Join(stageDir, filepath.Base(path))
		if err := copyFile(path, dst); err != nil {
			rec.Action = "error"
			rec.Reason = fmt.Sprintf("staging copy failed: %v", err)
			return rec
		}
		rec.Destination = dst
		rec.Action = "staged"
		rec.Reason = fmt.Sprintf("staged for validation as format %q", det.ActualFormat)
	}

	return rec
}

func quarantinePath(baseDir, sha256Hex, origPath string) string {
	prefix := sha256Hex
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	return filepath.Join(baseDir, fmt.Sprintf("%s_%s", prefix, filepath.Base(origPath)))
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func writeIntakeReport(auditDir string, records []models.IntakeRecord) error {
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		return fmt.Errorf("mkdir audit dir %q: %w", auditDir, err)
	}
	outPath := filepath.Join(auditDir, "latest-intake.json")
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, data, 0o644)
}

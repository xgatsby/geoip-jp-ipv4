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

// ExtractedDirForHash mengembalikan lokasi tunggal hasil ekstraksi arsip di staging/extracted.
func ExtractedDirForHash(vcfg *models.ValidationConfig, sha256Hex string) string {
	base := vcfg.Paths.StagingExtractedDir
	if base == "" {
		base = filepath.Join(vcfg.Paths.StagingDir, "extracted")
	}
	prefix := sha256Hex
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	return filepath.Join(base, prefix)
}

// ScanInbox memindai data/inbox/unclassified, menghitung SHA-256, mendeteksi format aktual,
// menyalin sumber teridentifikasi secara immutable ke data/raw/<kategori>/<provider>/,
// mengekstrak arsip ZIP/GZIP ke data/staging/extracted/<hash12>/, dan mengarantina file tak dikenal.
// File asli di inbox/ tidak pernah diubah, dipindahkan, atau dieksekusi.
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
		if err := copyImmutable(path, dst, hash); err != nil {
			rec.Action = "error"
			rec.Reason = fmt.Sprintf("quarantine copy failed: %v", err)
			return rec
		}
		rec.Destination = dst
		rec.Action = "quarantined_review"
		rec.Reason = fmt.Sprintf("file size %d exceeds max_file_size_bytes %d", det.FileSizeBytes, vcfg.Intake.MaxFileSizeBytes)
		return rec
	}

	matched := config.MatchSource(path, sf)
	if matched != nil {
		rec.MatchedSource = matched.ID
	}

	if !IsSupportedFormat(det.ActualFormat, vcfg.Intake) {
		dst := quarantinePath(vcfg.Paths.QuarantineUnknownFormat, hash, path)
		if err := copyImmutable(path, dst, hash); err != nil {
			rec.Action = "error"
			rec.Reason = fmt.Sprintf("quarantine copy failed: %v", err)
			return rec
		}
		rec.Destination = dst
		rec.Action = "quarantined_unknown"
		rec.Reason = fmt.Sprintf("unsupported or unknown actual format %q (%s)", det.ActualFormat, det.SignatureDetail)
		return rec
	}

	// Jika cocok dengan registry sumber, selalu simpan salinan immutable di data/raw/<kategori>/<provider>/.
	var disabledNote string
	if matched != nil && matched.LocalDir != "" {
		rawDst, err := ensureImmutableRawCopy(path, matched.LocalDir, hash)
		if err != nil {
			rec.Action = "error"
			rec.Reason = fmt.Sprintf("immutable raw copy failed: %v", err)
			return rec
		}
		rec.RawCopyPath = rawDst
		if !matched.Enabled {
			disabledNote = " (note: matched source is currently disabled in sources.yaml)"
		}
	}

	extractDir := ExtractedDirForHash(vcfg, hash)
	switch det.ActualFormat {
	case models.FormatZIP:
		extracted, err := file_detection.ExtractZIP(path, extractDir, vcfg.Intake)
		if err != nil {
			dst := quarantinePath(vcfg.Paths.QuarantineUnknownFormat, hash, path)
			_ = copyImmutable(path, dst, hash)
			rec.Destination = dst
			rec.Action = "quarantined_unknown"
			rec.Reason = fmt.Sprintf("safe ZIP extraction rejected: %v", err)
			return rec
		}
		rec.ExtractedFiles = extracted
		rec.Destination = extractDir
		rec.Action = "staged"
		rec.Reason = fmt.Sprintf("verified ZIP archive extracted safely to staging/extracted (%d files)%s", len(extracted), disabledNote)
	case models.FormatGZIP:
		extracted, err := file_detection.ExtractGZIP(path, extractDir, vcfg.Intake)
		if err != nil {
			dst := quarantinePath(vcfg.Paths.QuarantineUnknownFormat, hash, path)
			_ = copyImmutable(path, dst, hash)
			rec.Destination = dst
			rec.Action = "quarantined_unknown"
			rec.Reason = fmt.Sprintf("safe GZIP extraction rejected: %v", err)
			return rec
		}
		rec.ExtractedFiles = []string{extracted}
		rec.Destination = extractDir
		rec.Action = "staged"
		rec.Reason = fmt.Sprintf("verified GZIP archive extracted safely to staging/extracted%s", disabledNote)
	default:
		if matched == nil {
			dst := quarantinePath(vcfg.Paths.QuarantineInsufficientMetadata, hash, path)
			if err := copyImmutable(path, dst, hash); err != nil {
				rec.Action = "error"
				rec.Reason = fmt.Sprintf("quarantine copy failed: %v", err)
				return rec
			}
			rec.Destination = dst
			rec.Action = "quarantined_metadata"
			rec.Reason = fmt.Sprintf("supported format %q detected, but source metadata is missing (not matched in sources.yaml)", det.ActualFormat)
			return rec
		}
		rec.Destination = rec.RawCopyPath
		rec.Action = "staged"
		rec.Reason = fmt.Sprintf("immutable copy stored in raw/ for validation as format %q%s", det.ActualFormat, disabledNote)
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

// ensureImmutableRawCopy menyalin file secara immutable ke destDir:
// - Jika file bernama sama belum ada -> salin.
// - Jika sudah ada dengan SHA-256 identik -> gunakan ulang (idempoten).
// - Jika sudah ada dengan isi berbeda -> simpan sebagai <hash8>_<nama> agar salinan lama tidak tertimpa.
func ensureImmutableRawCopy(src, destDir, srcSHA256 string) (string, error) {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", err
	}
	base := filepath.Base(src)
	candidate := filepath.Join(destDir, base)
	if _, err := os.Stat(candidate); err == nil {
		existingHash, hashErr := ComputeSHA256(candidate)
		if hashErr == nil && existingHash == srcSHA256 {
			return candidate, nil
		}
		candidate = quarantinePath(destDir, srcSHA256, src)
	}
	if err := copyImmutable(src, candidate, srcSHA256); err != nil {
		return "", err
	}
	return candidate, nil
}

func copyImmutable(src, dst, srcSHA256 string) error {
	if _, err := os.Stat(dst); err == nil {
		existingHash, hashErr := ComputeSHA256(dst)
		if hashErr == nil && existingHash == srcSHA256 {
			return nil
		}
	}
	return copyFile(src, dst)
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

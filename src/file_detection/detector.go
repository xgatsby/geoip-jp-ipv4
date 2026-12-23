package file_detection

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"geoip-japan-ipv4/src/models"
)

var (
	mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")
	sqliteHeader       = []byte("SQLite format 3\x00")
	zipMagicLocal      = []byte{0x50, 0x4b, 0x03, 0x04}
	zipMagicEmpty      = []byte{0x50, 0x4b, 0x05, 0x06}
	zipMagicSpanned    = []byte{0x50, 0x4b, 0x07, 0x08}
	gzipMagic          = []byte{0x1f, 0x8b}
	srsMagic           = []byte("SRS")
)

// Detect memeriksa format aktual file menggunakan signature byte dan analisis konten,
// bukan sekadar mengandalkan ekstensi nama file.
func Detect(path string) (models.DetectionResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return models.DetectionResult{}, fmt.Errorf("stat %q: %w", path, err)
	}
	if info.IsDir() {
		return models.DetectionResult{}, fmt.Errorf("%q is a directory", path)
	}

	ext := strings.ToLower(filepath.Ext(path))
	res := models.DetectionResult{
		Path:          path,
		DeclaredExt:   ext,
		ActualFormat:  models.FormatUnknown,
		Confidence:    "low",
		FileSizeBytes: info.Size(),
	}

	if info.Size() == 0 {
		res.SignatureDetail = "empty file (0 bytes)"
		return res, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return models.DetectionResult{}, fmt.Errorf("open %q: %w", path, err)
	}
	defer f.Close()

	// Baca maksimal 64 KiB dari awal file untuk signature & inspeksi teks.
	const headSize = 64 * 1024
	head := make([]byte, minInt64(info.Size(), headSize))
	n, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return models.DetectionResult{}, fmt.Errorf("read header %q: %w", path, err)
	}
	head = head[:n]

	// 1. Signature arsip dan format binary yang dikenal.
	switch {
	case bytes.HasPrefix(head, zipMagicLocal), bytes.HasPrefix(head, zipMagicEmpty), bytes.HasPrefix(head, zipMagicSpanned):
		res.ActualFormat = models.FormatZIP
		res.Confidence = "high"
		res.IsArchive = true
		res.IsBinary = true
		res.SignatureDetail = "PK ZIP archive magic bytes"
	case bytes.HasPrefix(head, gzipMagic):
		res.ActualFormat = models.FormatGZIP
		res.Confidence = "high"
		res.IsArchive = true
		res.IsBinary = true
		res.SignatureDetail = "GZIP magic bytes (0x1f 0x8b)"
	case bytes.HasPrefix(head, sqliteHeader):
		res.ActualFormat = models.FormatSQLite
		res.Confidence = "high"
		res.IsBinary = true
		res.SignatureDetail = "SQLite format 3 header"
	case len(head) >= 4 && bytes.HasPrefix(head, srsMagic) && (head[3] >= 1 && head[3] <= 5):
		res.ActualFormat = models.FormatSRS
		res.Confidence = "high"
		res.IsBinary = true
		res.SignatureDetail = fmt.Sprintf("sing-box SRS magic bytes (version %d)", head[3])
	}

	// 2. Deteksi MMDB dari marker metadata pada 128 KiB terakhir file.
	if res.ActualFormat == models.FormatUnknown {
		tailLen := minInt64(info.Size(), 128*1024)
		if _, err := f.Seek(-tailLen, io.SeekEnd); err == nil {
			tail := make([]byte, tailLen)
			tn, _ := io.ReadFull(f, tail)
			if bytes.Contains(tail[:tn], mmdbMetadataMarker) {
				res.ActualFormat = models.FormatMMDB
				res.Confidence = "high"
				res.IsBinary = true
				res.SignatureDetail = "MaxMind DB metadata marker (abcdefMaxMind.com)"
			}
		}
	}

	// 3. Jika belum cocok signature binary, periksa apakah binary tak dikenal atau teks.
	if res.ActualFormat == models.FormatUnknown {
		if looksBinary(head) {
			res.IsBinary = true
			if ext == ".mrs" {
				res.ActualFormat = models.FormatMRS
				res.Confidence = "low"
				res.SignatureDetail = "binary content with .mrs extension (unsupported in MVP)"
			} else if ext == ".dat" {
				res.ActualFormat = models.FormatDAT
				res.Confidence = "low"
				res.SignatureDetail = "binary content with .dat extension (unidentified schema)"
			} else {
				res.ActualFormat = models.FormatUnknown
				res.Confidence = "low"
				res.SignatureDetail = "unrecognized binary format"
			}
		} else {
			detectTextFormat(head, &res)
		}
	}

	res.ExtMismatch = isExtensionMismatch(ext, res.ActualFormat)
	return res, nil
}

func looksBinary(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if bytes.IndexByte(b, 0x00) >= 0 {
		return true
	}
	var ctrl int
	for _, c := range b {
		if c < 0x09 || (c > 0x0d && c < 0x20) {
			ctrl++
		}
	}
	if float64(ctrl)/float64(len(b)) > 0.05 {
		return true
	}
	return !utf8.Valid(trimPartialUTF8Tail(b))
}

func trimPartialUTF8Tail(b []byte) []byte {
	for i := 0; i < 3 && len(b) > 0; i++ {
		if utf8.Valid(b) {
			return b
		}
		b = b[:len(b)-1]
	}
	return b
}

func detectTextFormat(head []byte, res *models.DetectionResult) {
	trimmed := bytes.TrimSpace(head)
	if bytes.HasPrefix(trimmed, []byte("\xef\xbb\xbf")) {
		trimmed = bytes.TrimSpace(trimmed[3:])
	}

	// JSON object / array / NDJSON
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		if json.Valid(trimmed) {
			res.ActualFormat = models.FormatJSON
			res.Confidence = "high"
			res.SignatureDetail = "valid UTF-8 JSON document"
			return
		}
		// Cek apakah baris pertama valid JSON (NDJSON atau dokumen JSON terpotong oleh headSize)
		firstLine := trimmed
		if idx := bytes.IndexByte(trimmed, '\n'); idx > 0 {
			firstLine = bytes.TrimSpace(trimmed[:idx])
		}
		if json.Valid(firstLine) || bytes.HasPrefix(trimmed, []byte("{\n")) || bytes.HasPrefix(trimmed, []byte("{\"")) || bytes.HasPrefix(trimmed, []byte("[{")) {
			res.ActualFormat = models.FormatJSON
			res.Confidence = "medium"
			res.SignatureDetail = "JSON / NDJSON structure detected"
			return
		}
	}

	// Scan sampel baris teks non-komentar.
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	var lines []string
	for scanner.Scan() && len(lines) < 30 {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		res.ActualFormat = models.FormatTXT
		res.Confidence = "low"
		res.SignatureDetail = "text file with comments/whitespace only"
		return
	}

	var pipeRIR, tabCount, commaCount, cidrCount int
	for _, line := range lines {
		fieldsPipe := strings.Split(line, "|")
		if len(fieldsPipe) >= 7 {
			recType := strings.ToLower(strings.TrimSpace(fieldsPipe[2]))
			if recType == "ipv4" || recType == "ipv6" || recType == "asn" {
				pipeRIR++
			}
		}
		if strings.Contains(line, "\t") {
			tabCount++
		}
		if strings.Contains(line, ",") {
			commaCount++
		}
		token := strings.Fields(line)[0]
		if _, err := netip.ParsePrefix(token); err == nil {
			cidrCount++
		}
	}

	switch {
	case pipeRIR >= 1:
		res.ActualFormat = models.FormatRIR
		res.Confidence = "high"
		res.SignatureDetail = "RIR delegated pipe-delimited format"
	case tabCount >= max(1, len(lines)/2):
		res.ActualFormat = models.FormatTSV
		res.Confidence = "high"
		res.SignatureDetail = "tab-separated values (TSV)"
	case commaCount >= max(1, len(lines)/2):
		res.ActualFormat = models.FormatCSV
		res.Confidence = "high"
		res.SignatureDetail = "comma-separated values (CSV)"
	case cidrCount >= max(1, len(lines)/2):
		res.ActualFormat = models.FormatCIDR
		res.Confidence = "high"
		res.SignatureDetail = "plain-text CIDR list"
	default:
		res.ActualFormat = models.FormatTXT
		res.Confidence = "medium"
		res.SignatureDetail = "plain UTF-8 text"
	}
}

func isExtensionMismatch(ext string, actual models.FileFormat) bool {
	if ext == "" || actual == models.FormatUnknown {
		return false
	}
	switch ext {
	case ".zip":
		return actual != models.FormatZIP
	case ".gz", ".gzip":
		return actual != models.FormatGZIP
	case ".mmdb":
		return actual != models.FormatMMDB
	case ".csv":
		return actual != models.FormatCSV
	case ".tsv":
		return actual != models.FormatTSV
	case ".json", ".ndjson", ".jsonl":
		return actual != models.FormatJSON
	case ".srs":
		return actual != models.FormatSRS
	case ".mrs":
		return actual != models.FormatMRS
	case ".dat":
		return actual != models.FormatDAT
	case ".db", ".sqlite", ".sqlite3":
		return actual != models.FormatSQLite
	case ".txt", ".cidr", ".list":
		return actual != models.FormatTXT && actual != models.FormatCIDR && actual != models.FormatRIR && actual != models.FormatCSV && actual != models.FormatTSV
	default:
		// Contoh: file bernama database.dat ternyata ZIP -> mismatch terdeteksi.
		return true
	}
}

// ExtractZIP mengekstrak arsip ZIP secara aman dengan perlindungan zip-slip,
// batas jumlah entri, batas ukuran total, dan batas rasio kompresi.
func ExtractZIP(zipPath, destDir string, cfg models.IntakeConfig) ([]string, error) {
	info, err := os.Stat(zipPath)
	if err != nil {
		return nil, fmt.Errorf("stat zip %q: %w", zipPath, err)
	}
	if cfg.MaxFileSizeBytes > 0 && info.Size() > cfg.MaxFileSizeBytes {
		return nil, fmt.Errorf("archive exceeds max_file_size_bytes (%d > %d)", info.Size(), cfg.MaxFileSizeBytes)
	}

	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("open zip %q: %w", zipPath, err)
	}
	defer r.Close()

	if cfg.MaxArchiveEntries > 0 && len(r.File) > cfg.MaxArchiveEntries {
		return nil, fmt.Errorf("zip entry count %d exceeds limit %d", len(r.File), cfg.MaxArchiveEntries)
	}

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, fmt.Errorf("abs dest %q: %w", destDir, err)
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir dest %q: %w", absDest, err)
	}

	var totalExtracted int64
	var extracted []string

	for _, f := range r.File {
		// Zip-slip guard: pastikan jalur hasil tetap di dalam absDest.
		cleanRel := filepath.Clean(f.Name)
		if filepath.IsAbs(cleanRel) || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) || cleanRel == ".." {
			return nil, fmt.Errorf("unsafe zip entry path rejected: %q", f.Name)
		}
		targetPath := filepath.Join(absDest, cleanRel)
		absTarget, err := filepath.Abs(targetPath)
		if err != nil {
			return nil, err
		}
		sep := string(filepath.Separator)
		if absTarget != absDest && !strings.HasPrefix(absTarget, absDest+sep) {
			return nil, fmt.Errorf("zip-slip path traversal detected: %q", f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(absTarget, 0o755); err != nil {
				return nil, err
			}
			continue
		}

		// Zip bomb compression ratio check.
		if cfg.MaxCompressionRatio > 0 && f.CompressedSize64 > 0 && f.UncompressedSize64 > 0 {
			ratio := f.UncompressedSize64 / f.CompressedSize64
			if int(ratio) > cfg.MaxCompressionRatio {
				return nil, fmt.Errorf("zip entry %q compression ratio %d exceeds limit %d", f.Name, ratio, cfg.MaxCompressionRatio)
			}
		}

		if err := os.MkdirAll(filepath.Dir(absTarget), 0o755); err != nil {
			return nil, err
		}

		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open zip entry %q: %w", f.Name, err)
		}

		remaining := int64(-1)
		var reader io.Reader = rc
		if cfg.MaxExtractedSizeBytes > 0 {
			remaining = cfg.MaxExtractedSizeBytes - totalExtracted
			if remaining <= 0 {
				rc.Close()
				return nil, fmt.Errorf("zip extraction exceeded max_extracted_size_bytes (%d)", cfg.MaxExtractedSizeBytes)
			}
			reader = io.LimitReader(rc, remaining+1)
		}

		out, err := os.Create(absTarget)
		if err != nil {
			rc.Close()
			return nil, fmt.Errorf("create extracted file %q: %w", absTarget, err)
		}

		written, copyErr := io.Copy(out, reader)
		closeOutErr := out.Close()
		rc.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("extract zip entry %q: %w", f.Name, copyErr)
		}
		if closeOutErr != nil {
			return nil, fmt.Errorf("close extracted file %q: %w", absTarget, closeOutErr)
		}

		totalExtracted += written
		if cfg.MaxExtractedSizeBytes > 0 && totalExtracted > cfg.MaxExtractedSizeBytes {
			_ = os.Remove(absTarget)
			return nil, fmt.Errorf("zip extraction exceeded max_extracted_size_bytes (%d)", cfg.MaxExtractedSizeBytes)
		}

		extracted = append(extracted, absTarget)
	}

	return extracted, nil
}

// ExtractGZIP mengekstrak file GZIP secara aman dengan batas ukuran maksimum.
func ExtractGZIP(gzPath, destDir string, cfg models.IntakeConfig) (string, error) {
	info, err := os.Stat(gzPath)
	if err != nil {
		return "", fmt.Errorf("stat gzip %q: %w", gzPath, err)
	}
	if cfg.MaxFileSizeBytes > 0 && info.Size() > cfg.MaxFileSizeBytes {
		return "", fmt.Errorf("gzip exceeds max_file_size_bytes (%d > %d)", info.Size(), cfg.MaxFileSizeBytes)
	}

	in, err := os.Open(gzPath)
	if err != nil {
		return "", fmt.Errorf("open gzip %q: %w", gzPath, err)
	}
	defer in.Close()

	gr, err := gzip.NewReader(in)
	if err != nil {
		return "", fmt.Errorf("gzip reader %q: %w", gzPath, err)
	}
	defer gr.Close()

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir dest %q: %w", destDir, err)
	}

	base := filepath.Base(gzPath)
	ext := strings.ToLower(filepath.Ext(base))
	if ext == ".gz" || ext == ".gzip" {
		base = strings.TrimSuffix(base, filepath.Ext(base))
	} else {
		base = base + ".extracted"
	}
	// Sanitasi nama file agar tidak keluar dari destDir.
	base = filepath.Base(base)
	if base == "" || base == "." || base == ".." {
		base = "payload.bin"
	}
	targetPath := filepath.Join(destDir, base)

	var reader io.Reader = gr
	if cfg.MaxExtractedSizeBytes > 0 {
		reader = io.LimitReader(gr, cfg.MaxExtractedSizeBytes+1)
	}

	out, err := os.Create(targetPath)
	if err != nil {
		return "", fmt.Errorf("create output %q: %w", targetPath, err)
	}
	written, copyErr := io.Copy(out, reader)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(targetPath)
		return "", fmt.Errorf("decompress gzip %q: %w", gzPath, copyErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("close gzip output %q: %w", targetPath, closeErr)
	}
	if cfg.MaxExtractedSizeBytes > 0 && written > cfg.MaxExtractedSizeBytes {
		_ = os.Remove(targetPath)
		return "", fmt.Errorf("gzip extraction exceeded max_extracted_size_bytes (%d)", cfg.MaxExtractedSizeBytes)
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return targetPath, nil
	}
	return absTarget, nil
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

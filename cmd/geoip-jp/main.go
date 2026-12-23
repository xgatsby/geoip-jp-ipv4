package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"geoip-japan-ipv4/src/compiler"
	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/file_detection"
	"geoip-japan-ipv4/src/ingestion"
	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/normalization"
	"geoip-japan-ipv4/src/parsers"
	"geoip-japan-ipv4/src/reconciliation"
	"geoip-japan-ipv4/src/validation"
)

const (
	defaultSourcesConfig    = "config/sources.yaml"
	defaultValidationConfig = "config/validation.yaml"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "intake":
		err = cmdIntake(args)
	case "validate":
		err = cmdValidate(args)
	case "build":
		err = cmdBuild(args)
	case "compile":
		err = cmdCompile(args)
	case "status":
		err = cmdStatus(args)
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`GeoIP Japan IPv4 — Pipeline CLI (Go)

Usage:
  geoip-jp <command> [flags]

Commands:
  intake     Scan data/inbox/unclassified, detect actual format, hash SHA-256, stage or quarantine
  validate   Inspect and classify a file or all files under data/raw and data/staging
  build      Run full pipeline: validate -> parse -> normalize -> reconcile -> compile
  compile    Compile an existing master CSV to sing-box JSON/SRS and manifest.json
  status     Show summary of configured sources, local files, quarantine, and latest output
  help       Show this help message`)
}

func loadConfigs(sourcesPath, validationPath string) (*models.SourcesFile, *models.ValidationConfig, error) {
	sf, err := config.LoadSources(sourcesPath)
	if err != nil {
		return nil, nil, err
	}
	vc, err := config.LoadValidation(validationPath)
	if err != nil {
		return nil, nil, err
	}
	return sf, vc, nil
}

func setupLogger(logsDir string) (*log.Logger, func()) {
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return log.New(os.Stdout, "[geoip-jp] ", log.LstdFlags), func() {}
	}
	logPath := filepath.Join(logsDir, "pipeline.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return log.New(os.Stdout, "[geoip-jp] ", log.LstdFlags), func() {}
	}
	mw := io.MultiWriter(os.Stdout, f)
	return log.New(mw, "[geoip-jp] ", log.LstdFlags), func() { _ = f.Close() }
}

func cmdIntake(args []string) error {
	fs := flag.NewFlagSet("intake", flag.ExitOnError)
	sourcesPath := fs.String("sources", defaultSourcesConfig, "path to sources.yaml")
	validationPath := fs.String("config", defaultValidationConfig, "path to validation.yaml")
	_ = fs.Parse(args)

	sf, vc, err := loadConfigs(*sourcesPath, *validationPath)
	if err != nil {
		return err
	}
	logger, closeLog := setupLogger(vc.Paths.LogsDir)
	defer closeLog()

	records, err := ingestion.ScanInbox(vc, sf)
	if err != nil {
		return err
	}
	logger.Printf("intake processed %d file(s)", len(records))
	for _, r := range records {
		logger.Printf("  [%s] %s -> actual=%s ext_mismatch=%v sha256=%s reason=%s",
			r.Action, r.OriginalPath, r.Detection.ActualFormat, r.Detection.ExtMismatch, shortHash(r.SHA256), r.Reason)
	}
	return nil
}

func cmdValidate(args []string) error {
	fset := flag.NewFlagSet("validate", flag.ExitOnError)
	sourcesPath := fset.String("sources", defaultSourcesConfig, "path to sources.yaml")
	validationPath := fset.String("config", defaultValidationConfig, "path to validation.yaml")
	target := fset.String("path", "", "optional single file or directory to validate")
	_ = fset.Parse(args)

	sf, vc, err := loadConfigs(*sourcesPath, *validationPath)
	if err != nil {
		return err
	}
	logger, closeLog := setupLogger(vc.Paths.LogsDir)
	defer closeLog()

	var files []string
	if *target != "" {
		info, err := os.Stat(*target)
		if err != nil {
			return err
		}
		if info.IsDir() {
			files, err = collectFiles(*target)
			if err != nil {
				return err
			}
		} else {
			files = []string{*target}
		}
	} else {
		for _, dir := range []string{"data/raw", vc.Paths.StagingExtractedDir} {
			if found, err := collectFiles(dir); err == nil {
				files = append(files, found...)
			}
		}
	}
	sort.Strings(files)

	var reports []models.ValidationReport
	for _, path := range files {
		rep, err := validation.ValidatePath(path, sf, vc)
		if err != nil {
			logger.Printf("  [ERROR] %s: %v", path, err)
			continue
		}
		reports = append(reports, rep)
		logger.Printf("  [%s] %s (source=%q fmt=%s license=%s) — %s",
			rep.Decision, path, rep.SourceID, rep.Detection.ActualFormat, rep.LicenseStatus, strings.Join(rep.Reasons, "; "))
	}

	outPath, err := validation.WriteAuditReport(vc.Paths.SourceAuditDir, "latest-validation.json", reports)
	if err != nil {
		return err
	}
	logger.Printf("validation complete: %d file(s) audited -> %s", len(reports), outPath)
	return nil
}

func cmdBuild(args []string) error {
	fset := flag.NewFlagSet("build", flag.ExitOnError)
	sourcesPath := fset.String("sources", defaultSourcesConfig, "path to sources.yaml")
	validationPath := fset.String("config", defaultValidationConfig, "path to validation.yaml")
	relVersion := fset.String("release-version", "", "release version label (e.g. v1.0.0-20261223)")
	_ = fset.Parse(args)

	sf, vc, err := loadConfigs(*sourcesPath, *validationPath)
	if err != nil {
		return err
	}
	logger, closeLog := setupLogger(vc.Paths.LogsDir)
	defer closeLog()

	version := *relVersion
	if version == "" {
		version = fmt.Sprintf("%s-%s", vc.Release.DefaultVersionPrefix, time.Now().UTC().Format("20060102"))
	}

	// Guard awal: pastikan ada sumber geolocation primary yang aktif sebelum memproses file.
	var enabledPrimary []models.SourceConfig
	var enabledSecondary []models.SourceConfig
	for _, s := range sf.Sources {
		if !s.Enabled || s.Role == models.RoleDisabled {
			continue
		}
		if s.Category == models.CategoryGeolocation && s.Role == models.RolePrimary {
			enabledPrimary = append(enabledPrimary, s)
		}
		if s.Category == models.CategoryGeolocation && s.Role == models.RoleSecondary {
			enabledSecondary = append(enabledSecondary, s)
		}
	}
	if len(enabledPrimary) == 0 {
		return fmt.Errorf("no enabled geolocation source with role 'primary' in %s", *sourcesPath)
	}
	if len(enabledSecondary) == 0 {
		logger.Printf("[WARN] no enabled 'secondary' geolocation source; all %s prefixes will be marked single_source", vc.TargetCountry)
	}

	intakeExtracted := loadIntakeExtractedMap(filepath.Join(vc.Paths.SourceAuditDir, "latest-intake.json"))

	var allNormalized []models.NormalizedRecord
	var summaries []models.SourceSummary
	var auditReports []models.ValidationReport
	sourceChecksums := make(map[string]string)
	totalDuplicates := 0

	for _, src := range sf.Sources {
		if !src.Enabled || src.Role == models.RoleDisabled {
			continue
		}
		files := resolveSourceFiles(src, vc, intakeExtracted, logger)
		if len(files) == 0 {
			logger.Printf("  [SKIP:NO_FILES] %s (role=%s, dir=%s)", src.ID, src.Role, src.LocalDir)
			continue
		}
		for _, path := range files {
			rep, err := validation.ValidateFile(path, &src, vc)
			if err != nil {
				logger.Printf("  [ERROR] validate %s: %v", path, err)
				continue
			}
			auditReports = append(auditReports, rep)

			// Skip file pendukung yang berupa arsip atau file non-accepted (mis. Locations CSV).
			if rep.Decision != models.DecisionAcceptPrimary && rep.Decision != models.DecisionAcceptSupport {
				logger.Printf("  [SKIP:%s] %s (%s) — %s", rep.Decision, path, src.ID, strings.Join(rep.Reasons, "; "))
				continue
			}

			parser, err := parsers.ForFormat(rep.Detection.ActualFormat)
			if err != nil {
				logger.Printf("  [SKIP:NO_PARSER] %s: %v", path, err)
				continue
			}

			raw, err := parser.Parse(path, src)
			if err != nil {
				logger.Printf("  [ERROR] parse %s: %v", path, err)
				continue
			}
			if len(raw) == 0 {
				logger.Printf("  [SKIP:EMPTY] %s (%s)", path, src.ID)
				continue
			}

			norm, stats := normalization.NormalizeRecords(raw, vc.Reconciliation)
			totalDuplicates += stats.DuplicatesRemoved
			if _, err := normalization.WriteNormalizedCSV(vc.Paths.NormalizedDir, src.ID, norm); err != nil {
				return err
			}

			allNormalized = append(allNormalized, norm...)
			sourceChecksums[src.ID+":"+filepath.Base(path)] = rep.SHA256
			summaries = append(summaries, models.SourceSummary{
				SourceID:       src.ID,
				Role:           src.Role,
				FilePath:       path,
				SHA256:         rep.SHA256,
				Decision:       rep.Decision,
				TotalParsed:    stats.TotalInput,
				IPv4Accepted:   stats.IPv4Accepted,
				IPv6Filtered:   stats.IPv6Filtered,
				InvalidSkipped: stats.InvalidSkipped,
				DatasetDate:    rep.Inspection.DatasetBuildDate,
			})
			logger.Printf("  [OK:%s] %s (%s): parsed=%d ipv4=%d ipv6_filtered=%d dup_removed=%d",
				rep.Decision, filepath.Base(path), src.ID, stats.TotalInput, stats.IPv4Accepted, stats.IPv6Filtered, stats.DuplicatesRemoved)
		}
	}

	if _, err := validation.WriteAuditReport(vc.Paths.SourceAuditDir, "latest-validation.json", auditReports); err != nil {
		return err
	}

	if err := reconciliation.ValidatePrimaryAvailability(sf.Sources, allNormalized, vc.TargetCountry); err != nil {
		return err
	}

	res, err := reconciliation.Reconcile(allNormalized, summaries, vc, version, totalDuplicates)
	if err != nil {
		return err
	}
	masterPath, conflictsPath, reportPath, err := reconciliation.WriteArtifacts(res, vc)
	if err != nil {
		return err
	}
	logger.Printf("master written: %s (%d prefixes: corroborated=%d single_source=%d conflict=%d agreement=%.2f%%)",
		masterPath, res.Report.TotalMasterPrefix, res.Report.CorroboratedCount, res.Report.SingleSourceCount, res.Report.ConflictCount, res.Report.SourceAgreementPct)
	logger.Printf("conflicts written: %s | quality report: %s", conflictsPath, reportPath)

	manifest, err := compiler.Compile(res.Master, vc, version, sourceChecksums)
	if err != nil {
		return err
	}
	logger.Printf("sing-box output: %s (prefixes=%d ipv4=%d json_sha256=%s srs_status=%s)",
		filepath.Join(vc.Paths.OutputSingBoxDir, manifest.JSONFile),
		manifest.PrefixCount, manifest.TotalIPv4Address, shortHash(manifest.JSONSHA256), manifest.SRSCompileStatus)
	if manifest.SRSCompileMessage != "" {
		logger.Printf("srs notice: %s", manifest.SRSCompileMessage)
	}
	return nil
}

func cmdCompile(args []string) error {
	fset := flag.NewFlagSet("compile", flag.ExitOnError)
	validationPath := fset.String("config", defaultValidationConfig, "path to validation.yaml")
	masterPath := fset.String("master", "", "path to master CSV (default: data/master/<ruleset>-master.csv)")
	relVersion := fset.String("release-version", "", "release version label")
	_ = fset.Parse(args)

	vc, err := config.LoadValidation(*validationPath)
	if err != nil {
		return err
	}
	logger, closeLog := setupLogger(vc.Paths.LogsDir)
	defer closeLog()

	mp := *masterPath
	if mp == "" {
		mp = filepath.Join(vc.Paths.MasterDir, vc.Release.RuleSetName+"-master.csv")
	}
	records, err := readMasterCSV(mp)
	if err != nil {
		return err
	}

	version := *relVersion
	if version == "" {
		version = fmt.Sprintf("%s-%s", vc.Release.DefaultVersionPrefix, time.Now().UTC().Format("20060102"))
	}
	manifest, err := compiler.Compile(records, vc, version, nil)
	if err != nil {
		return err
	}
	logger.Printf("compiled %d prefixes from %s -> %s (srs_status=%s)",
		manifest.PrefixCount, mp, manifest.JSONFile, manifest.SRSCompileStatus)
	return nil
}

func cmdStatus(args []string) error {
	fset := flag.NewFlagSet("status", flag.ExitOnError)
	sourcesPath := fset.String("sources", defaultSourcesConfig, "path to sources.yaml")
	validationPath := fset.String("config", defaultValidationConfig, "path to validation.yaml")
	_ = fset.Parse(args)

	sf, vc, err := loadConfigs(*sourcesPath, *validationPath)
	if err != nil {
		return err
	}

	fmt.Printf("GeoIP Japan IPv4 — Status\n")
	fmt.Printf("Target country : %s\n", vc.TargetCountry)
	fmt.Printf("Rule-set name  : %s (sing-box JSON v%d)\n\n", vc.Release.RuleSetName, vc.Release.SingBoxRuleSetVersion)

	fmt.Println("Configured Sources:")
	primaryEnabled, secondaryEnabled := 0, 0
	for _, s := range sf.Sources {
		count := 0
		if files, err := collectFiles(s.LocalDir); err == nil {
			count = len(files)
		}
		state := "disabled"
		if s.Enabled {
			state = "enabled"
			if s.Category == models.CategoryGeolocation && s.Role == models.RolePrimary {
				primaryEnabled++
			}
			if s.Category == models.CategoryGeolocation && s.Role == models.RoleSecondary {
				secondaryEnabled++
			}
		}
		fmt.Printf("  - %-26s [%-8s | %-10s | license:%-10s] files=%d (%s)\n",
			s.ID, state, s.Role, s.LicenseStatus, count, s.LocalDir)
	}
	fmt.Printf("\nGeolocation Roles Active: primary=%d secondary=%d\n", primaryEnabled, secondaryEnabled)
	if primaryEnabled == 0 {
		fmt.Println("  [WARN] No enabled 'primary' geolocation source! 'build' will fail until one is set.")
	} else if primaryEnabled > 1 {
		fmt.Println("  [WARN] Multiple enabled 'primary' geolocation sources; recommended setup is 1 primary + 1 secondary.")
	}

	fmt.Println("\nInbox, Quarantine & Staging:")
	for _, item := range []struct {
		label string
		dir   string
	}{
		{"inbox/unclassified", vc.Paths.InboxDir},
		{"quarantine/unknown-format", vc.Paths.QuarantineUnknownFormat},
		{"quarantine/insufficient-metadata", vc.Paths.QuarantineInsufficientMetadata},
		{"quarantine/needs-review", vc.Paths.QuarantineNeedsReview},
		{"staging/extracted", vc.Paths.StagingExtractedDir},
	} {
		count := 0
		if files, err := collectFiles(item.dir); err == nil {
			count = len(files)
		}
		fmt.Printf("  - %-34s : %d file(s)\n", item.label, count)
	}
	return nil
}

func collectFiles(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return nil, err
	}
	var out []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Name() == ".gitkeep" {
			return nil
		}
		out = append(out, path)
		return nil
	})
	sort.Strings(out)
	return out, err
}

func readMasterCSV(path string) ([]models.MasterRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) <= 1 {
		return nil, nil
	}
	out := make([]models.MasterRecord, 0, len(rows)-1)
	for _, row := range rows[1:] {
		if len(row) < 11 {
			continue
		}
		out = append(out, models.MasterRecord{
			Prefix:            row[0],
			CountryCode:       row[1],
			PrimarySource:     row[2],
			SecondarySource:   row[3],
			EvidenceStatus:    models.EvidenceStatus(row[4]),
			AllocationCountry: row[5],
			OriginASN:         row[6],
			FirstSeen:         row[7],
			LastUpdated:       row[8],
			ValidationStatus:  row[9],
			SourceVersion:     row[10],
		})
	}
	return out, nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func loadIntakeExtractedMap(reportPath string) map[string][]string {
	result := make(map[string][]string)
	data, err := os.ReadFile(reportPath)
	if err != nil {
		return result
	}
	var records []models.IntakeRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return result
	}
	for _, r := range records {
		if r.MatchedSource == "" || len(r.ExtractedFiles) == 0 {
			continue
		}
		result[r.MatchedSource] = append(result[r.MatchedSource], r.ExtractedFiles...)
	}
	return result
}

// resolveSourceFiles mengumpulkan file siap parse dari data/raw/<provider>/ dan
// hasil ekstraksi arsip yang sesuai di data/staging/extracted/<hash12>/.
func resolveSourceFiles(src models.SourceConfig, vc *models.ValidationConfig, intakeExtracted map[string][]string, logger *log.Logger) []string {
	seen := make(map[string]struct{})
	var out []string
	addUnique := func(p string) {
		if _, err := os.Stat(p); err != nil {
			return
		}
		key := strings.ToLower(filepath.Clean(p))
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}

	if rawFiles, err := collectFiles(src.LocalDir); err == nil {
		for _, p := range rawFiles {
			det, err := file_detection.Detect(p)
			if err != nil {
				logger.Printf("  [WARN] detect failed for %s: %v", p, err)
				continue
			}
			if det.ActualFormat == models.FormatZIP || det.ActualFormat == models.FormatGZIP {
				h, err := ingestion.ComputeSHA256(p)
				if err != nil {
					logger.Printf("  [WARN] hash failed for %s: %v", p, err)
					continue
				}
				extractDir := ingestion.ExtractedDirForHash(vc, h)
				extracted, err := collectFiles(extractDir)
				if err != nil || len(extracted) == 0 {
					logger.Printf("  [HINT] archive %s (%s) not extracted yet; run 'geoip-jp intake' first", filepath.Base(p), src.ID)
					continue
				}
				for _, ef := range extracted {
					addUnique(ef)
				}
				continue
			}
			addUnique(p)
		}
	}

	for _, ef := range intakeExtracted[src.ID] {
		addUnique(ef)
	}
	sort.Strings(out)
	return out
}

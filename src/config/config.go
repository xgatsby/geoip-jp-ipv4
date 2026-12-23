package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"geoip-japan-ipv4/src/models"
	"gopkg.in/yaml.v3"
)

// LoadSources membaca config/sources.yaml.
func LoadSources(path string) (*models.SourcesFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read sources config %q: %w", path, err)
	}
	var sf models.SourcesFile
	if err := yaml.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("parse sources config %q: %w", path, err)
	}
	seen := make(map[string]struct{}, len(sf.Sources))
	for i := range sf.Sources {
		src := &sf.Sources[i]
		if src.ID == "" {
			return nil, fmt.Errorf("sources[%d] missing required field 'id'", i)
		}
		if _, dup := seen[src.ID]; dup {
			return nil, fmt.Errorf("duplicate source id %q in %q", src.ID, path)
		}
		seen[src.ID] = struct{}{}
		if src.LicenseStatus == "" {
			src.LicenseStatus = models.LicenseUnknown
		}
	}
	return &sf, nil
}

// LoadValidation membaca config/validation.yaml dengan default aman untuk field yang kosong.
func LoadValidation(path string) (*models.ValidationConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read validation config %q: %w", path, err)
	}
	cfg := DefaultValidationConfig()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse validation config %q: %w", path, err)
	}
	if cfg.TargetCountry == "" {
		cfg.TargetCountry = "JP"
	}
	if cfg.Paths.StagingExtractedDir == "" {
		cfg.Paths.StagingExtractedDir = filepath.Join(cfg.Paths.StagingDir, "extracted")
	}
	cfg.TargetCountry = strings.ToUpper(strings.TrimSpace(cfg.TargetCountry))
	if cfg.Reconciliation.MinPrefixLen <= 0 || cfg.Reconciliation.MinPrefixLen > 32 {
		cfg.Reconciliation.MinPrefixLen = 8
	}
	if cfg.Reconciliation.MaxPrefixLen < cfg.Reconciliation.MinPrefixLen || cfg.Reconciliation.MaxPrefixLen > 32 {
		cfg.Reconciliation.MaxPrefixLen = 32
	}
	if cfg.Release.SingBoxRuleSetVersion < 1 || cfg.Release.SingBoxRuleSetVersion > 3 {
		cfg.Release.SingBoxRuleSetVersion = 1
	}
	return cfg, nil
}

// DefaultValidationConfig menyediakan nilai default konservatif.
func DefaultValidationConfig() *models.ValidationConfig {
	return &models.ValidationConfig{
		Version:       "1.0",
		TargetCountry: "JP",
		Paths: models.PathsConfig{
			InboxDir:                       "data/inbox/unclassified",
			QuarantineUnknownFormat:        "data/quarantine/unknown-format",
			QuarantineInsufficientMetadata: "data/quarantine/insufficient-metadata",
			QuarantineNeedsReview:          "data/quarantine/needs-review",
			StagingDir:                     "data/staging",
			StagingExtractedDir:            "data/staging/extracted",
			NormalizedDir:                  "data/normalized",
			ReconciledDir:                  "data/reconciled",
			MasterDir:                      "data/master",
			ReportsDir:                     "data/reports",
			SourceAuditDir:                 "data/reports/source-audit",
			OutputSingBoxDir:               "output/sing-box",
			LogsDir:                        "logs",
		},
		Intake: models.IntakeConfig{
			MaxFileSizeBytes:      1 << 30,
			MaxExtractedSizeBytes: 2 << 30,
			MaxArchiveEntries:     200,
			MaxCompressionRatio:   100,
			SupportedFormats:      []string{"mmdb", "csv", "tsv", "json", "txt", "cidr", "zip", "gzip"},
			QuarantineFormats:     []string{"srs", "mrs", "dat", "sqlite", "unknown"},
		},
		Validation: models.ValidationPolicy{
			SampleSize:                 2000,
			RequireIPv4ForPrimary:      true,
			RequireCountryForPrimary:   true,
			RequireJPRecordsForPrimary: true,
			QuarantineUnknownLicense:   true,
			RejectNonIPv4OnlySources:   true,
			AllowRestrictedLicense:     true,
		},
		Reconciliation: models.ReconciliationPolicy{
			IncludeCorroborated:   true,
			IncludeSingleSource:   true,
			IncludeConflict:       false,
			MinPrefixLen:          8,
			MaxPrefixLen:          32,
			ExcludeSpecialUseIPv4: true,
		},
		Release: models.ReleasePolicy{
			RuleSetName:           "geoip-jp-ipv4",
			SingBoxRuleSetVersion: 1,
			SingBoxBinary:         "sing-box",
			RequireSingBoxBinary:  false,
			DefaultVersionPrefix:  "v1.0.0",
		},
	}
}

// MatchSource mencocokkan sebuah file path ke entri config/sources.yaml berdasarkan
// direktori lokal atau pola nama file. Mengembalikan nil bila tidak cocok.
func MatchSource(filePath string, sf *models.SourcesFile) *models.SourceConfig {
	if sf == nil {
		return nil
	}
	normPath := strings.ToLower(filepath.ToSlash(filePath))
	baseName := strings.ToLower(filepath.Base(filePath))

	for i := range sf.Sources {
		src := &sf.Sources[i]
		if src.LocalDir != "" {
			normDir := strings.ToLower(filepath.ToSlash(src.LocalDir))
			if !strings.HasSuffix(normDir, "/") {
				normDir += "/"
			}
			if strings.Contains(normPath, normDir) {
				return src
			}
		}
	}
	for i := range sf.Sources {
		src := &sf.Sources[i]
		for _, pat := range src.FilePatterns {
			ok, err := filepath.Match(strings.ToLower(pat), baseName)
			if err == nil && ok {
				return src
			}
		}
	}
	return nil
}

package compiler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"geoip-japan-ipv4/src/ingestion"
	"geoip-japan-ipv4/src/models"
	"geoip-japan-ipv4/src/normalization"
)

// Compile menyaring dataset master sesuai kebijakan rilis, menghasilkan file
// headless rule-set JSON untuk sing-box, mencoba kompilasi ke binary .srs
// menggunakan CLI resmi sing-box jika tersedia, dan membuat manifest.json.
func Compile(
	master []models.MasterRecord,
	vcfg *models.ValidationConfig,
	releaseVersion string,
	sourceChecksums map[string]string,
) (models.ReleaseManifest, error) {
	if releaseVersion == "" {
		releaseVersion = vcfg.Release.DefaultVersionPrefix
	}
	if releaseVersion == "" {
		releaseVersion = "v1.0.0"
	}

	outDir := vcfg.Paths.OutputSingBoxDir
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return models.ReleaseManifest{}, fmt.Errorf("mkdir output dir %q: %w", outDir, err)
	}

	// 1. Saring master record sesuai kebijakan rilis.
	var candidates []string
	for _, m := range master {
		if strings.ToUpper(m.CountryCode) != vcfg.TargetCountry {
			continue
		}
		switch m.EvidenceStatus {
		case models.EvidenceCorroborated:
			if !vcfg.Reconciliation.IncludeCorroborated {
				continue
			}
		case models.EvidenceSingleSource:
			if !vcfg.Reconciliation.IncludeSingleSource {
				continue
			}
		case models.EvidenceConflict:
			if !vcfg.Reconciliation.IncludeConflict {
				continue
			}
		default:
			continue
		}
		p, err := netip.ParsePrefix(m.Prefix)
		if err != nil || !p.Addr().Is4() {
			return models.ReleaseManifest{}, fmt.Errorf("invalid or non-IPv4 prefix leaked into release: %q", m.Prefix)
		}
		candidates = append(candidates, p.Masked().String())
	}

	// 2. Gabungkan prefix yang bersebelahan/overlap menjadi daftar CIDR kanonik minimal.
	merged, err := normalization.MergePrefixes(candidates)
	if err != nil {
		return models.ReleaseManifest{}, fmt.Errorf("merge release prefixes: %w", err)
	}

	var totalAddrs uint64
	for _, s := range merged {
		p := netip.MustParsePrefix(s)
		totalAddrs += uint64(1) << (32 - p.Bits())
	}

	// 3. Tulis file JSON sing-box headless rule-set.
	rsVersion := vcfg.Release.SingBoxRuleSetVersion
	if rsVersion < 1 || rsVersion > 3 {
		rsVersion = 2
	}
	ruleset := models.SingBoxRuleSet{
		Version: rsVersion,
		Rules: []models.SingBoxRule{
			{IPCIDR: merged},
		},
	}

	jsonName := vcfg.Release.RuleSetName + ".json"
	jsonPath := filepath.Join(outDir, jsonName)
	jsonBytes, err := json.MarshalIndent(ruleset, "", "  ")
	if err != nil {
		return models.ReleaseManifest{}, err
	}
	if err := os.WriteFile(jsonPath, append(jsonBytes, '\n'), 0o644); err != nil {
		return models.ReleaseManifest{}, fmt.Errorf("write ruleset JSON %q: %w", jsonPath, err)
	}

	jsonHash, err := ingestion.ComputeSHA256(jsonPath)
	if err != nil {
		return models.ReleaseManifest{}, err
	}

	if sourceChecksums == nil {
		sourceChecksums = map[string]string{}
	}

	manifest := models.ReleaseManifest{
		Name:             vcfg.Release.RuleSetName,
		Version:          releaseVersion,
		GeneratedAt:      time.Now().UTC(),
		TargetCountry:    vcfg.TargetCountry,
		IPVersion:        "ipv4",
		PrefixCount:      len(merged),
		TotalIPv4Address: totalAddrs,
		JSONFile:         jsonName,
		JSONSHA256:       jsonHash,
		RuleSetVersion:   rsVersion,
		SourceChecksums:  sourceChecksums,
		PolicySummary: map[string]any{
			"include_corroborated":     vcfg.Reconciliation.IncludeCorroborated,
			"include_single_source":    vcfg.Reconciliation.IncludeSingleSource,
			"include_conflict":         vcfg.Reconciliation.IncludeConflict,
			"exclude_special_use_ipv4": vcfg.Reconciliation.ExcludeSpecialUseIPv4,
		},
	}

	// 4. Kompilasi ke .srs menggunakan binary resmi sing-box jika tersedia.
	srsName := vcfg.Release.RuleSetName + ".srs"
	srsPath := filepath.Join(outDir, srsName)
	bin := vcfg.Release.SingBoxBinary
	if bin == "" {
		bin = "sing-box"
	}

	resolvedBin, lookErr := exec.LookPath(bin)
	if lookErr != nil {
		manifest.SRSCompileStatus = "skipped"
		manifest.SRSCompileMessage = fmt.Sprintf("sing-box binary %q not found in PATH; JSON rule-set generated successfully", bin)
		if vcfg.Release.RequireSingBoxBinary {
			manifest.SRSCompileStatus = "failed"
			_ = writeManifest(filepath.Join(outDir, "manifest.json"), manifest)
			return manifest, fmt.Errorf("required sing-box binary %q not found: %w", bin, lookErr)
		}
	} else {
		if verOut, err := exec.Command(resolvedBin, "version").Output(); err == nil {
			lines := strings.Split(strings.TrimSpace(string(verOut)), "\n")
			if len(lines) > 0 {
				manifest.SingBoxVersion = strings.TrimSpace(lines[0])
			}
		}

		cmd := exec.Command(resolvedBin, "rule-set", "compile", "--output", srsPath, jsonPath)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			manifest.SRSCompileStatus = "failed"
			manifest.SRSCompileMessage = fmt.Sprintf("sing-box compile failed: %v (%s)", err, strings.TrimSpace(stderr.String()))
			_ = writeManifest(filepath.Join(outDir, "manifest.json"), manifest)
			return manifest, fmt.Errorf("%s", manifest.SRSCompileMessage)
		}

		srsHash, err := ingestion.ComputeSHA256(srsPath)
		if err != nil {
			return manifest, err
		}
		manifest.SRSFile = srsName
		manifest.SRSSHA256 = srsHash
		manifest.SRSCompileStatus = "compiled"
		manifest.SRSCompileMessage = "compiled with official sing-box CLI"
	}

	manifestPath := filepath.Join(outDir, "manifest.json")
	if err := writeManifest(manifestPath, manifest); err != nil {
		return manifest, err
	}
	return manifest, nil
}

func writeManifest(path string, m models.ReleaseManifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"geoip-japan-ipv4/src/compiler"
	"geoip-japan-ipv4/src/config"
	"geoip-japan-ipv4/src/models"
)

func TestSingBoxCompileJSONAndDeterminism(t *testing.T) {
	outDir1 := filepath.Join(t.TempDir(), "run1")
	outDir2 := filepath.Join(t.TempDir(), "run2")

	master := []models.MasterRecord{
		{Prefix: "1.0.16.0/24", CountryCode: "JP", PrimarySource: "maxmind", EvidenceStatus: models.EvidenceCorroborated},
		{Prefix: "1.0.17.0/24", CountryCode: "JP", PrimarySource: "maxmind", EvidenceStatus: models.EvidenceSingleSource},
		{Prefix: "1.0.18.0/24", CountryCode: "JP", PrimarySource: "maxmind", EvidenceStatus: models.EvidenceConflict},
		{Prefix: "8.8.8.0/24", CountryCode: "US", PrimarySource: "maxmind", EvidenceStatus: models.EvidenceCorroborated},
	}

	vc1 := config.DefaultValidationConfig()
	vc1.Paths.OutputSingBoxDir = outDir1
	vc1.Release.SingBoxBinary = "nonexistent-sing-box-binary-for-unit-test"
	vc1.Release.RequireSingBoxBinary = false

	m1, err := compiler.Compile(master, vc1, "v1.0.0-test", map[string]string{"maxmind": "abc"})
	if err != nil {
		t.Fatalf("Compile run1 error: %v", err)
	}
	if m1.PrefixCount != 1 { // 1.0.16.0/24 + 1.0.17.0/24 merge into 1.0.16.0/23; conflict & US excluded
		t.Fatalf("expected 1 merged prefix (1.0.16.0/23), got %d", m1.PrefixCount)
	}
	if m1.TotalIPv4Address != 512 {
		t.Fatalf("expected 512 IPv4 addresses, got %d", m1.TotalIPv4Address)
	}
	if m1.SRSCompileStatus != "skipped" {
		t.Fatalf("expected srs_compile_status=skipped, got %q", m1.SRSCompileStatus)
	}

	// Verify JSON structure matches sing-box headless rule-set format.
	rawJSON, err := os.ReadFile(filepath.Join(outDir1, m1.JSONFile))
	if err != nil {
		t.Fatal(err)
	}
	var rs models.SingBoxRuleSet
	if err := json.Unmarshal(rawJSON, &rs); err != nil {
		t.Fatalf("invalid sing-box JSON: %v", err)
	}
	if rs.Version != 2 || len(rs.Rules) != 1 || len(rs.Rules[0].IPCIDR) != 1 || rs.Rules[0].IPCIDR[0] != "1.0.16.0/23" {
		t.Fatalf("unexpected rule-set JSON: %+v", rs)
	}

	// Reproducibility: running again with same input must yield identical JSON SHA-256.
	vc2 := *vc1
	vc2.Paths.OutputSingBoxDir = outDir2
	m2, err := compiler.Compile(master, &vc2, "v1.0.0-test", map[string]string{"maxmind": "abc"})
	if err != nil {
		t.Fatalf("Compile run2 error: %v", err)
	}
	if m1.JSONSHA256 != m2.JSONSHA256 {
		t.Fatalf("output is not deterministic: run1=%s run2=%s", m1.JSONSHA256, m2.JSONSHA256)
	}
}

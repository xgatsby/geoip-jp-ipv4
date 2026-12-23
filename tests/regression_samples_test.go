package tests

import (
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"geoip-japan-ipv4/src/models"
	"gopkg.in/yaml.v3"
)

type sampleIPFile struct {
	Version string         `yaml:"version"`
	Samples []sampleIPEntry `yaml:"samples"`
}

type sampleIPEntry struct {
	IP         string `yaml:"ip"`
	Category   string `yaml:"category"`
	ExpectedJP bool   `yaml:"expected_jp"`
	Note       string `yaml:"note"`
}

func loadSampleIPs(t *testing.T) []sampleIPEntry {
	t.Helper()
	path := filepath.Join("testdata", "sample_ips.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read sample_ips.yaml: %v", err)
	}
	var sf sampleIPFile
	if err := yaml.Unmarshal(data, &sf); err != nil {
		t.Fatalf("parse sample_ips.yaml: %v", err)
	}
	if len(sf.Samples) == 0 {
		t.Fatal("sample_ips.yaml has no entries")
	}
	for i, s := range sf.Samples {
		if _, err := netip.ParseAddr(s.IP); err != nil {
			t.Fatalf("samples[%d] invalid IP %q: %v", i, s.IP, err)
		}
	}
	return sf.Samples
}

func TestSampleIPsAgainstJSONRuleSet(t *testing.T) {
	samples := loadSampleIPs(t)

	jsonPath := filepath.Join("..", "output", "sing-box", "geoip-jp-ipv4.json")
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Skipf("no compiled JSON rule-set at %s yet: %v", jsonPath, err)
	}

	var rs models.SingBoxRuleSet
	if err := json.Unmarshal(data, &rs); err != nil {
		t.Fatalf("parse rule-set JSON %s: %v", jsonPath, err)
	}

	var prefixes []netip.Prefix
	for _, rule := range rs.Rules {
		for _, cidr := range rule.IPCIDR {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				t.Fatalf("invalid CIDR in rule-set JSON: %q: %v", cidr, err)
			}
			if !p.Addr().Is4() {
				t.Fatalf("non-IPv4 CIDR leaked into rule-set JSON: %q", cidr)
			}
			prefixes = append(prefixes, p)
		}
	}

	for _, s := range samples {
		addr := netip.MustParseAddr(s.IP)
		matched := false
		if addr.Is4() {
			for _, p := range prefixes {
				if p.Contains(addr) {
					matched = true
					break
				}
			}
		}
		if matched != s.ExpectedJP {
			t.Errorf("sample %s [%s - %s]: matched=%v, want expected_jp=%v", s.IP, s.Category, s.Note, matched, s.ExpectedJP)
		}
	}
}

func TestSampleIPsAgainstBinarySRS(t *testing.T) {
	samples := loadSampleIPs(t)

	srsPath := filepath.Join("..", "output", "sing-box", "geoip-jp-ipv4.srs")
	if _, err := os.Stat(srsPath); err != nil {
		t.Skipf("no compiled SRS at %s yet: %v", srsPath, err)
	}
	singBoxBin, err := exec.LookPath("sing-box")
	if err != nil {
		t.Skipf("sing-box binary not found in PATH: %v", err)
	}

	for _, s := range samples {
		cmd := exec.Command(singBoxBin, "rule-set", "match", "-f", "binary", srsPath, s.IP)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sing-box match failed for %s: %v (%s)", s.IP, err, strings.TrimSpace(string(out)))
		}
		matched := strings.Contains(string(out), "match rules")
		if matched != s.ExpectedJP {
			t.Errorf("SRS sample %s [%s - %s]: matched=%v, want expected_jp=%v (out=%q)",
				s.IP, s.Category, s.Note, matched, s.ExpectedJP, strings.TrimSpace(string(out)))
		}
	}
}

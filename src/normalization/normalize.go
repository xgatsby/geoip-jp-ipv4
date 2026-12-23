package normalization

import (
	"encoding/binary"
	"encoding/csv"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"geoip-japan-ipv4/src/models"
	"go4.org/netipx"
)

// Stats merangkum hasil normalisasi untuk satu sumber atau batch record.
type Stats struct {
	TotalInput        int
	IPv4Accepted      int
	IPv6Filtered      int
	SpecialUseSkipped int
	PrefixLenSkipped  int
	InvalidSkipped    int
	DuplicatesRemoved int
}

// Special-use IPv4 ranges (RFC 6890 / IANA) yang tidak boleh masuk database GeoIP publik.
var specialUseIPv4 = mustParsePrefixes([]string{
	"0.0.0.0/8",       // "This host on this network" (RFC 1122)
	"10.0.0.0/8",      // Private-Use (RFC 1918)
	"100.64.0.0/10",   // Shared Address Space / CGNAT (RFC 6598)
	"127.0.0.0/8",     // Loopback (RFC 1122)
	"169.254.0.0/16",  // Link Local (RFC 3927)
	"172.16.0.0/12",   // Private-Use (RFC 1918)
	"192.0.0.0/24",    // IETF Protocol Assignments
	"192.0.2.0/24",    // Documentation TEST-NET-1
	"192.168.0.0/16",  // Private-Use (RFC 1918)
	"198.18.0.0/15",   // Benchmarking (RFC 2544)
	"198.51.100.0/24", // Documentation TEST-NET-2
	"203.0.113.0/24",  // Documentation TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved for Future Use / Broadcast
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// IsSpecialUseIPv4 memeriksa apakah sebuah prefix tumpang tindih dengan blok private/reserved.
func IsSpecialUseIPv4(p netip.Prefix) bool {
	p = p.Masked()
	if !p.Addr().Is4() {
		return false
	}
	for _, sp := range specialUseIPv4 {
		if p.Overlaps(sp) {
			return true
		}
	}
	return false
}

// NormalizeRecords mengonversi seluruh RawRecord (CIDR, rentang IP dotted/integer, atau start+count)
// menjadi NormalizedRecord IPv4 CIDR kanonik yang telah difilter, divalidasi, dan dideduplikasi.
func NormalizeRecords(raw []models.RawRecord, policy models.ReconciliationPolicy) ([]models.NormalizedRecord, Stats) {
	var stats Stats
	stats.TotalInput = len(raw)

	type dedupKey struct {
		prefix      string
		countryCode string
		sourceID    string
		asn         string
	}
	seen := make(map[dedupKey]struct{}, len(raw))
	out := make([]models.NormalizedRecord, 0, len(raw))

	for _, r := range raw {
		prefixes, isV6, err := rawToPrefixes(r)
		if isV6 {
			stats.IPv6Filtered++
			continue
		}
		if err != nil || len(prefixes) == 0 {
			stats.InvalidSkipped++
			continue
		}

		cc := strings.ToUpper(strings.TrimSpace(r.CountryCode))
		for _, pfx := range prefixes {
			pfx = pfx.Masked()
			if !pfx.Addr().Is4() {
				stats.IPv6Filtered++
				continue
			}
			if policy.ExcludeSpecialUseIPv4 && IsSpecialUseIPv4(pfx) {
				stats.SpecialUseSkipped++
				continue
			}
			if policy.MinPrefixLen > 0 && pfx.Bits() < policy.MinPrefixLen {
				stats.PrefixLenSkipped++
				continue
			}
			if policy.MaxPrefixLen > 0 && pfx.Bits() > policy.MaxPrefixLen {
				stats.PrefixLenSkipped++
				continue
			}

			key := dedupKey{
				prefix:      pfx.String(),
				countryCode: cc,
				sourceID:    r.SourceID,
				asn:         r.ASN,
			}
			if _, exists := seen[key]; exists {
				stats.DuplicatesRemoved++
				continue
			}
			seen[key] = struct{}{}

			out = append(out, models.NormalizedRecord{
				Prefix:      pfx.String(),
				CountryCode: cc,
				SourceID:    r.SourceID,
				SourceRole:  r.SourceRole,
				Category:    r.Category,
				ASN:         r.ASN,
				DatasetDate: r.DatasetDate,
			})
			stats.IPv4Accepted++
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].SourceID != out[j].SourceID {
			return out[i].SourceID < out[j].SourceID
		}
		pi := netip.MustParsePrefix(out[i].Prefix)
		pj := netip.MustParsePrefix(out[j].Prefix)
		return comparePrefix(pi, pj) < 0
	})
	return out, stats
}

// MergePrefixes menggabungkan prefix IPv4 yang tumpang tindih atau bersebelahan
// menjadi himpunan CIDR minimal dan deterministik menggunakan go4.org/netipx.
func MergePrefixes(prefixes []string) ([]string, error) {
	var b netipx.IPSetBuilder
	for _, s := range prefixes {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("invalid prefix %q: %w", s, err)
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("non-IPv4 prefix rejected: %q", s)
		}
		b.AddPrefix(p.Masked())
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	pfxs := set.Prefixes()
	out := make([]string, len(pfxs))
	for i, p := range pfxs {
		out[i] = p.String()
	}
	return out, nil
}

// WriteNormalizedCSV menyimpan NormalizedRecord ke file CSV di data/normalized/.
func WriteNormalizedCSV(dir, sourceID string, records []models.NormalizedRecord) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("mkdir normalized dir %q: %w", dir, err)
	}
	outPath := filepath.Join(dir, fmt.Sprintf("%s.csv", sanitizeFileName(sourceID)))
	f, err := os.Create(outPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	if err := w.Write([]string{"prefix", "country_code", "source_id", "source_role", "category", "asn", "dataset_date"}); err != nil {
		return "", err
	}
	for _, r := range records {
		if err := w.Write([]string{r.Prefix, r.CountryCode, r.SourceID, string(r.SourceRole), string(r.Category), r.ASN, r.DatasetDate}); err != nil {
			return "", err
		}
	}
	w.Flush()
	return outPath, w.Error()
}

func rawToPrefixes(r models.RawRecord) ([]netip.Prefix, bool, error) {
	if r.Prefix != "" {
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Prefix))
		if err != nil {
			return nil, false, err
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if !p.Addr().Is4() {
			return nil, true, nil
		}
		return []netip.Prefix{p.Masked()}, false, nil
	}

	if r.StartIP != "" && r.IPCount > 0 {
		start, isV6, err := parseIPv4OrUint(r.StartIP)
		if isV6 {
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		startU := ipv4ToUint32(start)
		if uint64(startU)+r.IPCount-1 > 0xffffffff {
			return nil, false, fmt.Errorf("IPv4 count overflows 32-bit space")
		}
		end := uint32ToIPv4(startU + uint32(r.IPCount-1))
		rng := netipx.IPRangeFrom(start, end)
		return rng.Prefixes(), false, nil
	}

	if r.StartIP != "" && r.EndIP != "" {
		start, isV6Start, err1 := parseIPv4OrUint(r.StartIP)
		end, isV6End, err2 := parseIPv4OrUint(r.EndIP)
		if isV6Start || isV6End {
			return nil, true, nil
		}
		if err1 != nil {
			return nil, false, err1
		}
		if err2 != nil {
			return nil, false, err2
		}
		if start.Compare(end) > 0 {
			return nil, false, fmt.Errorf("start IP %s > end IP %s", start, end)
		}
		rng := netipx.IPRangeFrom(start, end)
		return rng.Prefixes(), false, nil
	}

	return nil, false, fmt.Errorf("record has neither prefix nor valid IP range")
}

func parseIPv4OrUint(s string) (netip.Addr, bool, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Is4In6() {
			return a.Unmap(), false, nil
		}
		if a.Is6() {
			return netip.Addr{}, true, nil
		}
		return a, false, nil
	}
	u, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return netip.Addr{}, false, err
	}
	return uint32ToIPv4(uint32(u)), false, nil
}

func ipv4ToUint32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func uint32ToIPv4(u uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], u)
	return netip.AddrFrom4(b)
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	if a.Bits() < b.Bits() {
		return -1
	}
	if a.Bits() > b.Bits() {
		return 1
	}
	return 0
}

func sanitizeFileName(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", " ", "_", ":", "_")
	return r.Replace(strings.TrimSpace(s))
}

package reconciliation

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"geoip-japan-ipv4/src/models"
	"go4.org/netipx"
)

// Result menampung seluruh artefak hasil rekonsiliasi lintas sumber.
type Result struct {
	Master    []models.MasterRecord
	Conflicts []models.ConflictRecord
	Report    models.QualityReport
}

// ValidatePrimaryAvailability memastikan build multi-sumber memiliki minimal satu sumber
// primary aktif dengan record IPv4 dan target negara (JP) yang valid — mencegah master kosong diam-diam.
func ValidatePrimaryAvailability(sources []models.SourceConfig, records []models.NormalizedRecord, targetCountry string) error {
	var primaryIDs []string
	for _, s := range sources {
		if s.Enabled && s.Category == models.CategoryGeolocation && s.Role == models.RolePrimary {
			primaryIDs = append(primaryIDs, s.ID)
		}
	}
	if len(primaryIDs) == 0 {
		return fmt.Errorf("no enabled geolocation source with role 'primary' in config/sources.yaml")
	}

	var primaryIPv4, primaryTarget int
	for _, r := range records {
		if r.Category == models.CategoryGeolocation && r.SourceRole == models.RolePrimary {
			primaryIPv4++
			if r.CountryCode == targetCountry {
				primaryTarget++
			}
		}
	}
	if primaryIPv4 == 0 {
		return fmt.Errorf("primary source(s) %v yielded 0 accepted IPv4 records; check files in data/raw/ and data/staging/extracted/", primaryIDs)
	}
	if primaryTarget == 0 {
		return fmt.Errorf("primary source(s) %v yielded %d IPv4 records but 0 records for target_country %q", primaryIDs, primaryIPv4, targetCountry)
	}
	return nil
}

// Reconcile membandingkan sumber geolokasi primary terhadap sumber pembanding (secondary),
// mendeteksi overlap dan konflik secara presisi menggunakan go4.org/netipx, lalu memperkaya
// record dengan allocation_country (RIR) dan origin_asn (network/ASN).
func Reconcile(
	records []models.NormalizedRecord,
	sources []models.SourceSummary,
	vcfg *models.ValidationConfig,
	releaseVersion string,
	duplicatesRemoved int,
) (Result, error) {
	targetCC := vcfg.TargetCountry
	if targetCC == "" {
		targetCC = "JP"
	}
	nowDate := time.Now().UTC().Format("2006-01-02")

	var primaryJP []models.NormalizedRecord
	var secondaryJPBuilder netipx.IPSetBuilder
	var secondaryNonJPBuilder netipx.IPSetBuilder
	secondarySourceNames := make(map[string]struct{})

	type metaEntry struct {
		prefix netip.Prefix
		value  string
		source string
	}
	var secondaryNonJPList []metaEntry
	var secondaryJPList []metaEntry
	var allocList []metaEntry
	var asnList []metaEntry

	for _, r := range records {
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil || !p.Addr().Is4() {
			continue
		}
		p = p.Masked()

		switch {
		case r.Category == models.CategoryGeolocation && r.SourceRole == models.RolePrimary:
			if r.CountryCode == targetCC {
				primaryJP = append(primaryJP, r)
			}
		case r.Category == models.CategoryGeolocation && r.SourceRole == models.RoleSecondary:
			secondarySourceNames[r.SourceID] = struct{}{}
			if r.CountryCode == targetCC {
				secondaryJPBuilder.AddPrefix(p)
				secondaryJPList = append(secondaryJPList, metaEntry{prefix: p, value: r.CountryCode, source: r.SourceID})
			} else if r.CountryCode != "" {
				secondaryNonJPBuilder.AddPrefix(p)
				secondaryNonJPList = append(secondaryNonJPList, metaEntry{prefix: p, value: r.CountryCode, source: r.SourceID})
			}
		case r.Category == models.CategoryRegistry:
			if r.CountryCode != "" {
				allocList = append(allocList, metaEntry{prefix: p, value: r.CountryCode, source: r.SourceID})
			}
		case r.Category == models.CategoryNetwork:
			if r.ASN != "" {
				asnList = append(asnList, metaEntry{prefix: p, value: r.ASN, source: r.SourceID})
			}
		}
	}

	secJPSet, err := secondaryJPBuilder.IPSet()
	if err != nil {
		return Result{}, fmt.Errorf("build secondary JP IPSet: %w", err)
	}
	secNonJPSet, err := secondaryNonJPBuilder.IPSet()
	if err != nil {
		return Result{}, fmt.Errorf("build secondary non-JP IPSet: %w", err)
	}

	// Gabungkan seluruh prefix primary JP menjadi IPSet kanonik dan catat sumber primer per prefix.
	var primaryBuilder netipx.IPSetBuilder
	primarySourceName := "unknown"
	primaryVersion := nowDate
	primaryLookup := make([]metaEntry, 0, len(primaryJP))
	for _, r := range primaryJP {
		p := netip.MustParsePrefix(r.Prefix).Masked()
		primaryBuilder.AddPrefix(p)
		primaryLookup = append(primaryLookup, metaEntry{prefix: p, value: r.SourceID, source: r.DatasetDate})
		if primarySourceName == "unknown" && r.SourceID != "" {
			primarySourceName = r.SourceID
		}
		if r.DatasetDate != "" {
			primaryVersion = r.DatasetDate
		}
	}
	primarySet, err := primaryBuilder.IPSet()
	if err != nil {
		return Result{}, fmt.Errorf("build primary JP IPSet: %w", err)
	}

	// Pisahkan secara eksak menggunakan operasi himpunan IPSet (tidak ada overlap tersembunyi).
	conflictSet := intersectIPSet(primarySet, secNonJPSet)
	nonConflictPrimary := subtractIPSet(primarySet, conflictSet)
	corroboratedSet := intersectIPSet(nonConflictPrimary, secJPSet)
	singleSourceSet := subtractIPSet(nonConflictPrimary, corroboratedSet)

	findPrimary := func(p netip.Prefix) (string, string) {
		for _, e := range primaryLookup {
			if e.prefix.Overlaps(p) {
				ver := e.source
				if ver == "" {
					ver = primaryVersion
				}
				return e.value, ver
			}
		}
		return primarySourceName, primaryVersion
	}
	findFirst := func(list []metaEntry, p netip.Prefix) (val, src string) {
		for _, e := range list {
			if e.prefix.Overlaps(p) {
				return e.value, e.source
			}
		}
		return "", ""
	}

	var master []models.MasterRecord
	var conflicts []models.ConflictRecord

	addMaster := func(set *netipx.IPSet, status models.EvidenceStatus) {
		for _, p := range set.Prefixes() {
			p = p.Masked()
			pSrc, pVer := findPrimary(p)
			secSrc := ""
			if status == models.EvidenceCorroborated {
				_, secSrc = findFirst(secondaryJPList, p)
			} else if status == models.EvidenceConflict {
				otherCC, otherSrc := findFirst(secondaryNonJPList, p)
				secSrc = otherSrc
				resText := "excluded_from_strict_release"
				if vcfg.Reconciliation.IncludeConflict {
					resText = "included_by_policy"
				}
				conflicts = append(conflicts, models.ConflictRecord{
					Prefix:           p.String(),
					PrimarySource:    pSrc,
					PrimaryCountry:   targetCC,
					SecondarySource:  otherSrc,
					SecondaryCountry: otherCC,
					Resolution:       resText,
				})
			}

			allocCC, _ := findFirst(allocList, p)
			asn, _ := findFirst(asnList, p)
			valStatus := "pass"
			if status == models.EvidenceConflict {
				valStatus = "needs_review"
			}

			master = append(master, models.MasterRecord{
				Prefix:            p.String(),
				CountryCode:       targetCC,
				PrimarySource:     pSrc,
				SecondarySource:   secSrc,
				EvidenceStatus:    status,
				AllocationCountry: allocCC,
				OriginASN:         asn,
				FirstSeen:         nowDate,
				LastUpdated:       nowDate,
				ValidationStatus:  valStatus,
				SourceVersion:     pVer,
			})
		}
	}

	addMaster(corroboratedSet, models.EvidenceCorroborated)
	addMaster(singleSourceSet, models.EvidenceSingleSource)
	addMaster(conflictSet, models.EvidenceConflict)

	sort.Slice(master, func(i, j int) bool {
		pi := netip.MustParsePrefix(master[i].Prefix)
		pj := netip.MustParsePrefix(master[j].Prefix)
		if c := pi.Addr().Compare(pj.Addr()); c != 0 {
			return c < 0
		}
		return pi.Bits() < pj.Bits()
	})
	sort.Slice(conflicts, func(i, j int) bool {
		pi := netip.MustParsePrefix(conflicts[i].Prefix)
		pj := netip.MustParsePrefix(conflicts[j].Prefix)
		if c := pi.Addr().Compare(pj.Addr()); c != 0 {
			return c < 0
		}
		return pi.Bits() < pj.Bits()
	})

	// Hitung metrik kualitas.
	var corrCount, singleCount, conflictCount, releasedCount int
	var totalAddrs uint64
	for _, m := range master {
		switch m.EvidenceStatus {
		case models.EvidenceCorroborated:
			corrCount++
			if vcfg.Reconciliation.IncludeCorroborated {
				releasedCount++
				totalAddrs += prefixIPv4Count(netip.MustParsePrefix(m.Prefix))
			}
		case models.EvidenceSingleSource:
			singleCount++
			if vcfg.Reconciliation.IncludeSingleSource {
				releasedCount++
				totalAddrs += prefixIPv4Count(netip.MustParsePrefix(m.Prefix))
			}
		case models.EvidenceConflict:
			conflictCount++
			if vcfg.Reconciliation.IncludeConflict {
				releasedCount++
				totalAddrs += prefixIPv4Count(netip.MustParsePrefix(m.Prefix))
			}
		}
	}

	var agreementPct float64
	if corrCount+conflictCount > 0 {
		agreementPct = float64(corrCount) / float64(corrCount+conflictCount) * 100.0
	}

	notes := []string{
		"source_agreement_pct measures inter-provider agreement only, NOT physical geolocation accuracy.",
	}
	if len(secondarySourceNames) == 0 {
		notes = append(notes, "No secondary geolocation source provided; all primary JP prefixes are marked single_source.")
	}

	sampleConflicts := conflicts
	if len(sampleConflicts) > 100 {
		sampleConflicts = sampleConflicts[:100]
	}

	report := models.QualityReport{
		GeneratedAt:        time.Now().UTC(),
		ReleaseVersion:     releaseVersion,
		TargetCountry:      targetCC,
		TotalMasterPrefix:  len(master),
		CorroboratedCount:  corrCount,
		SingleSourceCount:  singleCount,
		ConflictCount:      conflictCount,
		ReleasedPrefixes:   releasedCount,
		TotalIPv4Addresses: totalAddrs,
		SourceAgreementPct: agreementPct,
		IPv6InOutput:       0,
		DuplicatesRemoved:  duplicatesRemoved,
		Sources:            sources,
		ConflictsSample:    sampleConflicts,
		Notes:              notes,
	}

	return Result{
		Master:    master,
		Conflicts: conflicts,
		Report:    report,
	}, nil
}

// WriteArtifacts menyimpan master CSV, conflicts JSON, dan quality report JSON.
func WriteArtifacts(res Result, vcfg *models.ValidationConfig) (masterPath, conflictsPath, reportPath string, err error) {
	if err = os.MkdirAll(vcfg.Paths.MasterDir, 0o755); err != nil {
		return "", "", "", err
	}
	if err = os.MkdirAll(vcfg.Paths.ReconciledDir, 0o755); err != nil {
		return "", "", "", err
	}
	if err = os.MkdirAll(vcfg.Paths.ReportsDir, 0o755); err != nil {
		return "", "", "", err
	}

	masterPath = filepath.Join(vcfg.Paths.MasterDir, fmt.Sprintf("%s-master.csv", vcfg.Release.RuleSetName))
	if err = WriteMasterCSV(masterPath, res.Master); err != nil {
		return "", "", "", err
	}

	conflictsPath = filepath.Join(vcfg.Paths.ReconciledDir, "conflicts.json")
	cdata, err := json.MarshalIndent(res.Conflicts, "", "  ")
	if err != nil {
		return "", "", "", err
	}
	if err = os.WriteFile(conflictsPath, cdata, 0o644); err != nil {
		return "", "", "", err
	}

	reportPath = filepath.Join(vcfg.Paths.ReportsDir, "quality-report.json")
	rdata, err := json.MarshalIndent(res.Report, "", "  ")
	if err != nil {
		return "", "", "", err
	}
	if err = os.WriteFile(reportPath, rdata, 0o644); err != nil {
		return "", "", "", err
	}
	return masterPath, conflictsPath, reportPath, nil
}

// WriteMasterCSV menulis dataset master sesuai skema tabel docx.md Bagian 2.
func WriteMasterCSV(path string, records []models.MasterRecord) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	header := []string{
		"prefix",
		"country_code",
		"primary_source",
		"secondary_source",
		"evidence_status",
		"allocation_country",
		"origin_asn",
		"first_seen",
		"last_updated",
		"validation_status",
		"source_version",
	}
	if err := w.Write(header); err != nil {
		return err
	}
	for _, m := range records {
		row := []string{
			m.Prefix,
			m.CountryCode,
			m.PrimarySource,
			m.SecondarySource,
			string(m.EvidenceStatus),
			m.AllocationCountry,
			m.OriginASN,
			m.FirstSeen,
			m.LastUpdated,
			m.ValidationStatus,
			m.SourceVersion,
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

func intersectIPSet(a, b *netipx.IPSet) *netipx.IPSet {
	var builder netipx.IPSetBuilder
	builder.AddSet(a)
	builder.Intersect(b)
	s, _ := builder.IPSet()
	return s
}

func subtractIPSet(a, b *netipx.IPSet) *netipx.IPSet {
	var builder netipx.IPSetBuilder
	builder.AddSet(a)
	builder.RemoveSet(b)
	s, _ := builder.IPSet()
	return s
}

func prefixIPv4Count(p netip.Prefix) uint64 {
	if !p.Addr().Is4() {
		return 0
	}
	hostBits := 32 - p.Bits()
	return uint64(1) << hostBits
}

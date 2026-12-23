package models

import "time"

// FileFormat merepresentasikan format aktual file berdasarkan signature/isi, bukan ekstensi.
type FileFormat string

const (
	FormatMMDB    FileFormat = "mmdb"
	FormatCSV     FileFormat = "csv"
	FormatTSV     FileFormat = "tsv"
	FormatJSON    FileFormat = "json"
	FormatTXT     FileFormat = "txt"
	FormatCIDR    FileFormat = "cidr"
	FormatRIR     FileFormat = "rir"
	FormatZIP     FileFormat = "zip"
	FormatGZIP    FileFormat = "gzip"
	FormatSRS     FileFormat = "srs"
	FormatMRS     FileFormat = "mrs"
	FormatDAT     FileFormat = "dat"
	FormatSQLite  FileFormat = "sqlite"
	FormatUnknown FileFormat = "unknown"
)

// Decision adalah keputusan penerimaan sumber sesuai kebijakan PRD/TDS v1.0.
type Decision string

const (
	DecisionAcceptPrimary Decision = "ACCEPT_PRIMARY"
	DecisionAcceptSupport Decision = "ACCEPT_SUPPORT"
	DecisionReview        Decision = "REVIEW"
	DecisionReject        Decision = "REJECT"
)

// LicenseStatus mencatat kejelasan status lisensi sumber.
type LicenseStatus string

const (
	LicenseVerified   LicenseStatus = "verified"
	LicenseRestricted LicenseStatus = "restricted"
	LicenseUnknown    LicenseStatus = "unknown"
)

// EvidenceStatus mencatat hasil perbandingan lintas sumber untuk sebuah prefix JP.
type EvidenceStatus string

const (
	EvidenceCorroborated EvidenceStatus = "corroborated"
	EvidenceSingleSource EvidenceStatus = "single_source"
	EvidenceConflict     EvidenceStatus = "conflict"
)

// SourceCategory mengelompokkan jenis informasi sumber.
type SourceCategory string

const (
	CategoryGeolocation SourceCategory = "geolocation"
	CategoryNetwork     SourceCategory = "network"
	CategoryRegistry    SourceCategory = "registry"
	CategoryRouting     SourceCategory = "routing"
	CategoryGeofeed     SourceCategory = "geofeed"
	CategoryAnycast     SourceCategory = "anycast"
)

// SourceRole menetapkan peran sumber dalam pipeline.
type SourceRole string

const (
	RolePrimary    SourceRole = "primary"
	RoleSecondary  SourceRole = "secondary"
	RoleSupporting SourceRole = "supporting"
	RoleDisabled   SourceRole = "disabled"
)

// SourcesFile adalah struktur root config/sources.yaml.
type SourcesFile struct {
	Version string         `yaml:"version" json:"version"`
	Sources []SourceConfig `yaml:"sources" json:"sources"`
}

// SourceConfig mendefinisikan satu sumber data di registry.
type SourceConfig struct {
	ID               string         `yaml:"id" json:"id"`
	Name             string         `yaml:"name" json:"name"`
	Provider         string         `yaml:"provider" json:"provider"`
	Category         SourceCategory `yaml:"category" json:"category"`
	Role             SourceRole     `yaml:"role" json:"role"`
	Enabled          bool           `yaml:"enabled" json:"enabled"`
	LocalDir         string         `yaml:"local_dir" json:"local_dir"`
	ExpectedFormats  []string       `yaml:"expected_formats" json:"expected_formats"`
	FilePatterns     []string       `yaml:"file_patterns" json:"file_patterns"`
	URL              string         `yaml:"url" json:"url"`
	License          string         `yaml:"license" json:"license"`
	LicenseStatus    LicenseStatus  `yaml:"license_status" json:"license_status"`
	FreshnessMaxDays int            `yaml:"freshness_max_days" json:"freshness_max_days"`
	Notes            string         `yaml:"notes" json:"notes"`
}

// ValidationConfig adalah struktur root config/validation.yaml.
type ValidationConfig struct {
	Version        string               `yaml:"version" json:"version"`
	TargetCountry  string               `yaml:"target_country" json:"target_country"`
	Paths          PathsConfig          `yaml:"paths" json:"paths"`
	Intake         IntakeConfig         `yaml:"intake" json:"intake"`
	Validation     ValidationPolicy     `yaml:"validation" json:"validation"`
	Reconciliation ReconciliationPolicy `yaml:"reconciliation" json:"reconciliation"`
	Release        ReleasePolicy        `yaml:"release" json:"release"`
}

type PathsConfig struct {
	InboxDir                        string `yaml:"inbox_dir" json:"inbox_dir"`
	QuarantineUnknownFormat         string `yaml:"quarantine_unknown_format" json:"quarantine_unknown_format"`
	QuarantineInsufficientMetadata  string `yaml:"quarantine_insufficient_metadata" json:"quarantine_insufficient_metadata"`
	QuarantineNeedsReview           string `yaml:"quarantine_needs_review" json:"quarantine_needs_review"`
	StagingDir                      string `yaml:"staging_dir" json:"staging_dir"`
	StagingExtractedDir             string `yaml:"staging_extracted_dir" json:"staging_extracted_dir"`
	NormalizedDir                   string `yaml:"normalized_dir" json:"normalized_dir"`
	ReconciledDir                   string `yaml:"reconciled_dir" json:"reconciled_dir"`
	MasterDir                       string `yaml:"master_dir" json:"master_dir"`
	ReportsDir                      string `yaml:"reports_dir" json:"reports_dir"`
	SourceAuditDir                  string `yaml:"source_audit_dir" json:"source_audit_dir"`
	OutputSingBoxDir                string `yaml:"output_singbox_dir" json:"output_singbox_dir"`
	LogsDir                         string `yaml:"logs_dir" json:"logs_dir"`
}

type IntakeConfig struct {
	MaxFileSizeBytes      int64    `yaml:"max_file_size_bytes" json:"max_file_size_bytes"`
	MaxExtractedSizeBytes int64    `yaml:"max_extracted_size_bytes" json:"max_extracted_size_bytes"`
	MaxArchiveEntries     int      `yaml:"max_archive_entries" json:"max_archive_entries"`
	MaxCompressionRatio   int      `yaml:"max_compression_ratio" json:"max_compression_ratio"`
	SupportedFormats      []string `yaml:"supported_formats" json:"supported_formats"`
	QuarantineFormats     []string `yaml:"quarantine_formats" json:"quarantine_formats"`
}

type ValidationPolicy struct {
	SampleSize                 int  `yaml:"sample_size" json:"sample_size"`
	RequireIPv4ForPrimary      bool `yaml:"require_ipv4_for_primary" json:"require_ipv4_for_primary"`
	RequireCountryForPrimary   bool `yaml:"require_country_for_primary" json:"require_country_for_primary"`
	RequireJPRecordsForPrimary bool `yaml:"require_jp_records_for_primary" json:"require_jp_records_for_primary"`
	QuarantineUnknownLicense   bool `yaml:"quarantine_unknown_license" json:"quarantine_unknown_license"`
	RejectNonIPv4OnlySources   bool `yaml:"reject_non_ipv4_only_sources" json:"reject_non_ipv4_only_sources"`
	AllowRestrictedLicense     bool `yaml:"allow_restricted_license" json:"allow_restricted_license"`
}

type ReconciliationPolicy struct {
	IncludeCorroborated   bool `yaml:"include_corroborated" json:"include_corroborated"`
	IncludeSingleSource   bool `yaml:"include_single_source" json:"include_single_source"`
	IncludeConflict       bool `yaml:"include_conflict" json:"include_conflict"`
	MinPrefixLen          int  `yaml:"min_prefix_len" json:"min_prefix_len"`
	MaxPrefixLen          int  `yaml:"max_prefix_len" json:"max_prefix_len"`
	ExcludeSpecialUseIPv4 bool `yaml:"exclude_special_use_ipv4" json:"exclude_special_use_ipv4"`
}

type ReleasePolicy struct {
	RuleSetName           string `yaml:"ruleset_name" json:"ruleset_name"`
	SingBoxRuleSetVersion int    `yaml:"singbox_ruleset_version" json:"singbox_ruleset_version"`
	SingBoxBinary         string `yaml:"singbox_binary" json:"singbox_binary"`
	RequireSingBoxBinary  bool   `yaml:"require_singbox_binary" json:"require_singbox_binary"`
	DefaultVersionPrefix  string `yaml:"default_version_prefix" json:"default_version_prefix"`
}

// DetectionResult adalah hasil identifikasi format aktual sebuah file.
type DetectionResult struct {
	Path            string     `json:"path"`
	DeclaredExt     string     `json:"declared_ext"`
	ActualFormat    FileFormat `json:"actual_format"`
	Confidence      string     `json:"confidence"` // high, medium, low
	SignatureDetail string     `json:"signature_detail"`
	ExtMismatch     bool       `json:"ext_mismatch"`
	IsArchive       bool       `json:"is_archive"`
	IsBinary        bool       `json:"is_binary"`
	FileSizeBytes   int64      `json:"file_size_bytes"`
}

// IntakeRecord mencatat hasil pemeriksaan awal sebuah file di inbox.
type IntakeRecord struct {
	Timestamp      time.Time       `json:"timestamp"`
	OriginalPath   string          `json:"original_path"`
	SHA256         string          `json:"sha256"`
	Detection      DetectionResult `json:"detection"`
	MatchedSource  string          `json:"matched_source,omitempty"`
	RawCopyPath    string          `json:"raw_copy_path,omitempty"`
	ExtractedFiles []string        `json:"extracted_files,omitempty"`
	Destination    string          `json:"destination"`
	Action         string          `json:"action"` // staged, quarantined_unknown, quarantined_metadata, quarantined_review, error
	Reason         string          `json:"reason"`
}

// InspectionResult merangkum fakta struktural dari file yang diinspeksi.
type InspectionResult struct {
	Readable          bool       `json:"readable"`
	Format            FileFormat `json:"format"`
	SchemaValid       bool       `json:"schema_valid"`
	SchemaDescription string     `json:"schema_description"`
	HasIPData         bool       `json:"has_ip_data"`
	HasIPv4           bool       `json:"has_ipv4"`
	HasIPv6           bool       `json:"has_ipv6"`
	HasCountryMapping bool       `json:"has_country_mapping"`
	HasASN            bool       `json:"has_asn"`
	HasDomain         bool       `json:"has_domain"`
	HasJPRecords      bool       `json:"has_jp_records"`
	SampledRecords    int        `json:"sampled_records"`
	IPv4Records       int        `json:"ipv4_records"`
	IPv6Records       int        `json:"ipv6_records"`
	JPRecords         int        `json:"jp_records"`
	InvalidRecords    int        `json:"invalid_records"`
	DetectedColumns   []string   `json:"detected_columns,omitempty"`
	DatasetBuildDate  string     `json:"dataset_build_date,omitempty"`
	Notes             []string   `json:"notes,omitempty"`
}

// ValidationReport mencatat keputusan klasifikasi dan alasan auditabilitas per file.
type ValidationReport struct {
	Timestamp        time.Time        `json:"timestamp"`
	FilePath         string           `json:"file_path"`
	SHA256           string           `json:"sha256"`
	SourceID         string           `json:"source_id,omitempty"`
	SourceCategory   SourceCategory   `json:"source_category,omitempty"`
	SourceRole       SourceRole       `json:"source_role,omitempty"`
	SourceKnown      bool             `json:"source_known"`
	LicenseStatus    LicenseStatus    `json:"license_status"`
	LicenseDetail    string           `json:"license_detail,omitempty"`
	FormatRecognized bool             `json:"format_recognized"`
	Detection        DetectionResult  `json:"detection"`
	Inspection       InspectionResult `json:"inspection"`
	Decision         Decision         `json:"decision"`
	Reasons          []string         `json:"reasons"`
	QuarantineTarget string           `json:"quarantine_target,omitempty"`
	StaleWarning     bool             `json:"stale_warning"`
}

// RawRecord adalah representasi netral hasil parsing sebelum normalisasi CIDR.
type RawRecord struct {
	SourceID     string
	SourceRole   SourceRole
	Category     SourceCategory
	Prefix       string // CIDR jika sudah berbentuk CIDR
	StartIP      string // IP awal (dotted atau integer decimal) bila berbentuk range
	EndIP        string // IP akhir (dotted atau integer decimal) bila berbentuk range
	IPCount      uint64 // Jumlah alamat (misalnya format delegated RIR)
	CountryCode  string
	ASN          string
	SourceFile   string
	DatasetDate  string
}

// NormalizedRecord adalah satu record IPv4 CIDR yang sudah tervalidasi dan kanonik.
type NormalizedRecord struct {
	Prefix      string         `json:"prefix"`
	CountryCode string         `json:"country_code"`
	SourceID    string         `json:"source_id"`
	SourceRole  SourceRole     `json:"source_role"`
	Category    SourceCategory `json:"category"`
	ASN         string         `json:"asn,omitempty"`
	DatasetDate string         `json:"dataset_date,omitempty"`
}

// MasterRecord mengikuti skema tabel master pada docx.md Bagian 2.
type MasterRecord struct {
	Prefix            string         `json:"prefix"`
	CountryCode       string         `json:"country_code"`
	PrimarySource     string         `json:"primary_source"`
	SecondarySource   string         `json:"secondary_source,omitempty"`
	EvidenceStatus    EvidenceStatus `json:"evidence_status"`
	AllocationCountry string         `json:"allocation_country,omitempty"`
	OriginASN         string         `json:"origin_asn,omitempty"`
	FirstSeen         string         `json:"first_seen"`
	LastUpdated       string         `json:"last_updated"`
	ValidationStatus  string         `json:"validation_status"`
	SourceVersion     string         `json:"source_version"`
}

// ConflictRecord mencatat prefix di mana sumber geolokasi berbeda pendapat.
type ConflictRecord struct {
	Prefix           string `json:"prefix"`
	PrimarySource    string `json:"primary_source"`
	PrimaryCountry   string `json:"primary_country"`
	SecondarySource  string `json:"secondary_source"`
	SecondaryCountry string `json:"secondary_country"`
	Resolution       string `json:"resolution"`
}

// SourceSummary merangkum kontribusi tiap sumber dalam satu build.
type SourceSummary struct {
	SourceID       string     `json:"source_id"`
	Role           SourceRole `json:"source_role"`
	FilePath       string     `json:"file_path,omitempty"`
	SHA256         string     `json:"sha256,omitempty"`
	Decision       Decision   `json:"decision"`
	TotalParsed    int        `json:"total_parsed"`
	IPv4Accepted   int        `json:"ipv4_accepted"`
	IPv6Filtered   int        `json:"ipv6_filtered"`
	InvalidSkipped int        `json:"invalid_skipped"`
	DatasetDate    string     `json:"dataset_date,omitempty"`
}

// QualityReport adalah laporan kualitas komprehensif yang dihasilkan setiap build.
type QualityReport struct {
	GeneratedAt        time.Time        `json:"generated_at"`
	ReleaseVersion     string           `json:"release_version"`
	TargetCountry      string           `json:"target_country"`
	TotalMasterPrefix  int              `json:"total_master_prefixes"`
	CorroboratedCount  int              `json:"corroborated_count"`
	SingleSourceCount  int              `json:"single_source_count"`
	ConflictCount      int              `json:"conflict_count"`
	ReleasedPrefixes   int              `json:"released_prefixes"`
	TotalIPv4Addresses uint64           `json:"total_ipv4_addresses"`
	SourceAgreementPct float64          `json:"source_agreement_pct"`
	IPv6InOutput       int              `json:"ipv6_in_output"`
	DuplicatesRemoved  int              `json:"duplicates_removed"`
	Sources            []SourceSummary  `json:"sources"`
	ConflictsSample    []ConflictRecord `json:"conflicts_sample,omitempty"`
	Notes              []string         `json:"notes,omitempty"`
}

// SingBoxRuleSet merepresentasikan format headless rule-set JSON untuk sing-box.
type SingBoxRuleSet struct {
	Version int           `json:"version"`
	Rules   []SingBoxRule `json:"rules"`
}

type SingBoxRule struct {
	IPCIDR []string `json:"ip_cidr"`
}

// ReleaseManifest menyimpan metadata rilis, versi, checksum, dan status kompilasi SRS.
type ReleaseManifest struct {
	Name              string            `json:"name"`
	Version           string            `json:"version"`
	GeneratedAt       time.Time         `json:"generated_at"`
	TargetCountry     string            `json:"target_country"`
	IPVersion         string            `json:"ip_version"`
	PrefixCount       int               `json:"prefix_count"`
	TotalIPv4Address  uint64            `json:"total_ipv4_addresses"`
	JSONFile          string            `json:"json_file"`
	JSONSHA256        string            `json:"json_sha256"`
	SRSFile           string            `json:"srs_file,omitempty"`
	SRSSHA256         string            `json:"srs_sha256,omitempty"`
	SRSCompileStatus  string            `json:"srs_compile_status"` // compiled, skipped, failed
	SRSCompileMessage string            `json:"srs_compile_message,omitempty"`
	SingBoxVersion    string            `json:"sing_box_version,omitempty"`
	RuleSetVersion    int               `json:"ruleset_version"`
	SourceChecksums   map[string]string `json:"source_checksums"`
	PolicySummary     map[string]any    `json:"policy_summary"`
}

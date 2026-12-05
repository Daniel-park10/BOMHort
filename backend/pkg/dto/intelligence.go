package dto

// Dependency intelligence (#509 outdated, #510 end of life, #529
// publication status). Every signal carries its own provenance so a
// reader can tell "the source says no" from "nobody asked yet".

// FactStatus is the provenance of one signal on one package.
type FactStatus struct {
	State     string `json:"state"` // ok | not_found | not_evaluated
	Source    string `json:"source,omitempty"`
	Reason    string `json:"reason,omitempty"`
	FetchedAt string `json:"fetched_at,omitempty"`
}

// PackageIntelligence is one package of an SBOM with its outside facts.
type PackageIntelligence struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	PURL            string `json:"purl"`
	DependencyScope string `json:"dependency_scope"`

	LatestVersion   string     `json:"latest_version,omitempty"`
	VersionDistance string     `json:"version_distance"` // current | patch | minor | major | unknown
	Latest          FactStatus `json:"latest"`

	ReleaseStatus    string     `json:"release_status,omitempty"` // ok | deprecated
	PublishedAt      string     `json:"published_at,omitempty"`
	DeprecatedReason string     `json:"deprecated_reason,omitempty"`
	Release          FactStatus `json:"release"`

	EOLProduct  string     `json:"eol_product,omitempty"`
	EOLCycle    string     `json:"eol_cycle,omitempty"`
	EOLStatus   string     `json:"eol_status,omitempty"` // supported | security-only | eol | unknown
	EOLDate     string     `json:"eol_date,omitempty"`
	SupportEnd  string     `json:"support_end,omitempty"`
	CycleLatest string     `json:"cycle_latest,omitempty"`
	DaysToEOL   *int       `json:"days_to_eol,omitempty"`
	EOL         FactStatus `json:"eol"`
}

// IntelligenceSummary counts one SBOM's packages per signal value.
type IntelligenceSummary struct {
	Packages         int `json:"packages"`
	Current          int `json:"current"`
	OutdatedPatch    int `json:"outdated_patch"`
	OutdatedMinor    int `json:"outdated_minor"`
	OutdatedMajor    int `json:"outdated_major"`
	VersionUnknown   int `json:"version_unknown"`
	Deprecated       int `json:"deprecated"`
	EOL              int `json:"eol"`
	SecurityOnly     int `json:"security_only"`
	EOLWithin90Days  int `json:"eol_within_90_days"`
	LatestEvaluated  int `json:"latest_evaluated"`
	ReleaseEvaluated int `json:"release_evaluated"`
	EOLMapped        int `json:"eol_mapped"`
}

// SBOMIntelligence is the response of GET /api/v1/sboms/{id}/intelligence.
type SBOMIntelligence struct {
	SBOMID   string                                 `json:"sbom_id"`
	Summary  IntelligenceSummary                    `json:"summary"`
	Packages PaginatedResponse[PackageIntelligence] `json:"packages"`
}

// EOLProductUsage is one product cycle running in the fleet (GET /api/v1/eol).
type EOLProductUsage struct {
	Product     string `json:"product"`
	Cycle       string `json:"cycle"`
	Status      string `json:"status"`
	EOLDate     string `json:"eol_date,omitempty"`
	SupportEnd  string `json:"support_end,omitempty"`
	CycleLatest string `json:"cycle_latest,omitempty"`
	DaysToEOL   *int   `json:"days_to_eol,omitempty"`
	Packages    int    `json:"packages"`
	SBOMs       uint64 `json:"sboms"`
	// SBOMList names up to 50 of those SBOMs, sorted by file name.
	SBOMList []SBOMRef  `json:"sbom_list"`
	Fact     FactStatus `json:"fact"`
}

// SBOMRef links to one SBOM by id, with the file it was ingested from.
type SBOMRef struct {
	SBOMID string `json:"sbom_id"`
	Name   string `json:"name"`
}

// EnrichmentCoverageRow is one (signal, source, state) count of stored facts.
type EnrichmentCoverageRow struct {
	Signal      string `json:"signal"`
	Source      string `json:"source"`
	State       string `json:"state"`
	Facts       uint64 `json:"facts"`
	Expired     uint64 `json:"expired"`
	NewestFetch string `json:"newest_fetch"`
}

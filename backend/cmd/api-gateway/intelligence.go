package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/depgraph"
	"github.com/seebom-labs/bomhort/backend/internal/enrich"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

// Dependency intelligence read side (#509, #510, #529). The gateway never
// calls deps.dev or endoflife.date: it reads what the cve-refresher stored
// and says "not evaluated" for everything else.

type intelStore interface {
	enrich.Store
	QuerySBOMPackageList(ctx context.Context, sbomID string) (*clickhouse.SBOMPackageList, error)
	QueryPURLUsage(ctx context.Context, project string) ([]clickhouse.PURLUsage, error)
	QuerySBOMsForPURLs(ctx context.Context, purls []string, project string) (map[string][]clickhouse.SBOMLink, error)
	QueryEnrichmentCoverage(ctx context.Context) ([]clickhouse.EnrichmentCoverage, error)
}

type intelDeps struct {
	store   intelStore
	mapper  *enrich.EOLMapper
	offline bool
	now     func() time.Time
}

func (d intelDeps) engine() *enrich.Engine {
	return enrich.NewEngine(d.store, enrich.Options{Mapper: d.mapper, Offline: d.offline, Now: d.now})
}

func (d intelDeps) today() time.Time {
	n := time.Now().UTC()
	if d.now != nil {
		n = d.now().UTC()
	}
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
}

func factStatus(f enrich.Fact, offline bool) dto.FactStatus {
	s := dto.FactStatus{State: string(f.State), Source: f.Source, Reason: f.Reason}
	if f.State == enrich.StateNotEvaluated && offline && f.Reason == enrich.ReasonPending {
		s.Reason = enrich.ReasonOffline
	}
	if !f.FetchedAt.IsZero() {
		s.FetchedAt = f.FetchedAt.UTC().Format(time.RFC3339)
	}
	return s
}

// daysUntil returns the whole days from today to date (YYYY-MM-DD);
// negative once the date has passed.
func daysUntil(today time.Time, date string) *int {
	t, err := time.Parse("2006-01-02", date)
	if err != nil {
		return nil
	}
	d := int(t.Sub(today).Hours() / 24)
	return &d
}

type intelFilter struct {
	outdated   string // "", any, patch, minor, major, unknown, current
	eol        string // "", any, eol, security-only, supported, unknown
	deprecated bool
}

func parseIntelFilter(r *http.Request) (intelFilter, string) {
	q := r.URL.Query()
	f := intelFilter{outdated: q.Get("outdated"), eol: q.Get("eol")}
	switch f.outdated {
	case "", "any", "patch", "minor", "major", "unknown", "current":
	default:
		return f, "Invalid outdated (expected any, patch, minor, major, current or unknown)"
	}
	switch f.eol {
	case "", "any", enrich.EOLEnded, enrich.EOLSecurityOnly, enrich.EOLSupported, enrich.EOLUnknown:
	default:
		return f, "Invalid eol (expected any, eol, security-only, supported or unknown)"
	}
	switch q.Get("deprecated") {
	case "":
	case "true":
		f.deprecated = true
	default:
		return f, "Invalid deprecated (expected true)"
	}
	return f, ""
}

func (f intelFilter) keep(p dto.PackageIntelligence) bool {
	switch f.outdated {
	case "any":
		if p.VersionDistance != "patch" && p.VersionDistance != "minor" && p.VersionDistance != "major" {
			return false
		}
	case "":
	default:
		if p.VersionDistance != f.outdated {
			return false
		}
	}
	switch f.eol {
	case "":
	case "any":
		if p.EOLStatus != enrich.EOLEnded && p.EOLStatus != enrich.EOLSecurityOnly {
			return false
		}
	default:
		if p.EOLStatus != f.eol {
			return false
		}
	}
	if f.deprecated && p.ReleaseStatus != enrich.ReleaseDeprecated {
		return false
	}
	return true
}

func buildPackageIntel(name, purl string, depth string, pi enrich.PackageIntel, offline bool, today time.Time) dto.PackageIntelligence {
	row := dto.PackageIntelligence{
		Name: name, Version: pi.Version, PURL: purl, DependencyScope: depth,
		VersionDistance: pi.Distance.String(),
		Latest:          factStatus(pi.Latest, offline),
		Release:         factStatus(pi.Release, offline),
		EOL:             factStatus(pi.EOL, offline),
		EOLProduct:      pi.EOLProduct,
		EOLCycle:        pi.EOLCycle,
	}
	if pi.Latest.State == enrich.StateOK {
		row.LatestVersion = pi.Latest.Value
	}
	if pi.Release.State == enrich.StateOK {
		row.ReleaseStatus = pi.Release.Value
		row.PublishedAt = pi.Release.Detail[enrich.DetailPublishedAt]
		row.DeprecatedReason = pi.Release.Detail[enrich.DetailDeprecatedReason]
	}
	if pi.EOL.State == enrich.StateOK {
		row.EOLStatus = pi.EOL.Value
		row.EOLDate = pi.EOL.Detail[enrich.DetailEOLDate]
		row.SupportEnd = pi.EOL.Detail[enrich.DetailSupportEnd]
		row.CycleLatest = pi.EOL.Detail[enrich.DetailCycleLatest]
		if row.EOLDate != "" {
			row.DaysToEOL = daysUntil(today, row.EOLDate)
		}
	}
	return row
}

func summarize(rows []dto.PackageIntelligence) dto.IntelligenceSummary {
	s := dto.IntelligenceSummary{Packages: len(rows)}
	for _, r := range rows {
		switch r.VersionDistance {
		case "current":
			s.Current++
		case "patch":
			s.OutdatedPatch++
		case "minor":
			s.OutdatedMinor++
		case "major":
			s.OutdatedMajor++
		default:
			s.VersionUnknown++
		}
		if r.Latest.State != string(enrich.StateNotEvaluated) {
			s.LatestEvaluated++
		}
		if r.Release.State != string(enrich.StateNotEvaluated) {
			s.ReleaseEvaluated++
		}
		if r.ReleaseStatus == enrich.ReleaseDeprecated {
			s.Deprecated++
		}
		if r.EOLProduct != "" {
			s.EOLMapped++
		}
		switch r.EOLStatus {
		case enrich.EOLEnded:
			s.EOL++
		case enrich.EOLSecurityOnly:
			s.SecurityOnly++
		}
		if r.DaysToEOL != nil && *r.DaysToEOL >= 0 && *r.DaysToEOL <= 90 && r.EOLStatus != enrich.EOLEnded {
			s.EOLWithin90Days++
		}
	}
	return s
}

// sbomIntelligenceHandler serves GET /api/v1/sboms/{id}/intelligence.
func sbomIntelligenceHandler(d intelDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sbomID := r.PathValue("id")
		if !isValidUUID(sbomID) {
			writeError(w, http.StatusBadRequest, "Invalid SBOM ID")
			return
		}
		filter, msg := parseIntelFilter(r)
		if msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		list, err := d.store.QuerySBOMPackageList(r.Context(), sbomID)
		if errors.Is(err, clickhouse.ErrSBOMNotFound) {
			writeError(w, http.StatusNotFound, "SBOM not found")
			return
		}
		if err != nil {
			log.Printf("ERROR: intelligence packages for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to fetch SBOM packages")
			return
		}
		// One row per distinct PURL: an SBOM may list the same package twice.
		var purls []string
		idx := map[string]int{}
		for i, p := range list.PURLs {
			if p == "" {
				continue
			}
			if _, ok := idx[p]; ok {
				continue
			}
			idx[p] = i
			purls = append(purls, p)
		}
		intel, err := d.engine().Evaluate(r.Context(), purls)
		if err != nil {
			log.Printf("ERROR: intelligence facts for %s: %v", sanitizeLogParam(sbomID), err)
			writeError(w, http.StatusInternalServerError, "Failed to read dependency intelligence")
			return
		}
		today := d.today()
		rows := make([]dto.PackageIntelligence, 0, len(intel))
		for _, pi := range intel {
			i := idx[pi.PURL]
			name := ""
			if i < len(list.Names) {
				name = list.Names[i]
			}
			if pi.Version == "" && i < len(list.Versions) {
				pi.Version = list.Versions[i]
			}
			rows = append(rows, buildPackageIntel(name, pi.PURL, depgraph.ScopeOf(list.Depths, i), pi, d.offline, today))
		}
		sort.SliceStable(rows, func(a, b int) bool {
			if ra, rb := intelRank(rows[a]), intelRank(rows[b]); ra != rb {
				return ra > rb
			}
			return rows[a].Name < rows[b].Name
		})
		summary := summarize(rows)
		kept := rows[:0:0]
		for _, row := range rows {
			if filter.keep(row) {
				kept = append(kept, row)
			}
		}
		page := parseUint64(r.URL.Query().Get("page"), 1)
		if page == 0 {
			page = 1
		}
		size := clampPageSize(parseUint64(r.URL.Query().Get("page_size"), 50))
		start := min(int((page-1)*size), len(kept))
		end := min(start+int(size), len(kept))
		writeJSON(w, http.StatusOK, dto.SBOMIntelligence{
			SBOMID:  sbomID,
			Summary: summary,
			Packages: dto.PaginatedResponse[dto.PackageIntelligence]{
				Data: kept[start:end], Total: uint64(len(kept)), Page: page, PageSize: size,
			},
		})
	}
}

// intelRank orders the riskiest packages first: end of life, deprecated,
// major behind, security-only, then the rest.
func intelRank(p dto.PackageIntelligence) int {
	score := 0
	if p.EOLStatus == enrich.EOLEnded {
		score += 8
	}
	if p.ReleaseStatus == enrich.ReleaseDeprecated {
		score += 4
	}
	switch p.VersionDistance {
	case "major":
		score += 3
	case "minor":
		score += 1
	}
	if p.EOLStatus == enrich.EOLSecurityOnly {
		score += 2
	}
	return score
}

// eolFleetHandler serves GET /api/v1/eol: every product cycle running in
// the fleet (or one project), riskiest first.
func eolFleetHandler(d intelDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project := ""
		if raw := r.URL.Query().Get("project"); raw != "" {
			if project = sanitizeProjectName(raw); project == "" {
				writeError(w, http.StatusBadRequest, "Invalid project name")
				return
			}
		}
		status := r.URL.Query().Get("status")
		switch status {
		case "", enrich.EOLEnded, enrich.EOLSecurityOnly, enrich.EOLSupported, enrich.EOLUnknown, string(enrich.StateNotEvaluated):
		default:
			writeError(w, http.StatusBadRequest, "Invalid status (expected eol, security-only, supported, unknown or not_evaluated)")
			return
		}
		usage, err := d.store.QueryPURLUsage(r.Context(), project)
		if err != nil {
			log.Printf("ERROR: eol fleet usage: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to read fleet packages")
			return
		}
		// Only mapped packages matter here; skip the rest before reading facts.
		var purls []string
		for _, u := range usage {
			if _, ok := d.mapper.Match(u.PURL); ok {
				purls = append(purls, u.PURL)
			}
		}
		intel, err := d.engine().Evaluate(r.Context(), purls)
		if err != nil {
			log.Printf("ERROR: eol fleet facts: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to read dependency intelligence")
			return
		}
		type group struct {
			row   dto.EOLProductUsage
			purls []string
		}
		groups := map[string]*group{}
		today := d.today()
		for _, pi := range intel {
			cycle := pi.EOLCycle
			if cycle == "" {
				cycle = "?"
			}
			key := pi.EOLProduct + "@" + cycle
			g, ok := groups[key]
			if !ok {
				g = &group{row: dto.EOLProductUsage{Product: pi.EOLProduct, Cycle: cycle, Fact: factStatus(pi.EOL, d.offline)}}
				if pi.EOL.State == enrich.StateOK {
					g.row.Status = pi.EOL.Value
					g.row.EOLDate = pi.EOL.Detail[enrich.DetailEOLDate]
					g.row.SupportEnd = pi.EOL.Detail[enrich.DetailSupportEnd]
					g.row.CycleLatest = pi.EOL.Detail[enrich.DetailCycleLatest]
					g.row.DaysToEOL = daysUntil(today, g.row.EOLDate)
				} else {
					g.row.Status = string(pi.EOL.State)
				}
				groups[key] = g
			}
			g.purls = append(g.purls, pi.PURL)
		}
		var all []string
		for _, g := range groups {
			all = append(all, g.purls...)
		}
		sbomsOf, err := d.store.QuerySBOMsForPURLs(r.Context(), all, project)
		if err != nil {
			log.Printf("ERROR: eol fleet sboms: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to read fleet SBOMs")
			return
		}
		out := make([]dto.EOLProductUsage, 0, len(groups))
		for _, g := range groups {
			seen := map[string]string{}
			for _, p := range g.purls {
				for _, l := range sbomsOf[p] {
					seen[l.ID] = l.Name
				}
			}
			g.row.Packages = len(g.purls)
			g.row.SBOMs = uint64(len(seen))
			g.row.SBOMList = sbomRefs(seen)
			if status == "" || g.row.Status == status {
				out = append(out, g.row)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			ri, rj := eolStatusRank(out[i].Status), eolStatusRank(out[j].Status)
			if ri != rj {
				return ri < rj
			}
			di, dj := daysOr(out[i].DaysToEOL), daysOr(out[j].DaysToEOL)
			if di != dj {
				return di < dj
			}
			return out[i].Product+out[i].Cycle < out[j].Product+out[j].Cycle
		})
		writeJSON(w, http.StatusOK, out)
	}
}

// eolSBOMListLimit caps the SBOMs listed per product cycle; the count in
// EOLProductUsage.SBOMs stays exact.
const eolSBOMListLimit = 50

// sbomRefs turns an id -> name set into a list sorted by name, then id.
func sbomRefs(seen map[string]string) []dto.SBOMRef {
	refs := make([]dto.SBOMRef, 0, len(seen))
	for id, name := range seen {
		refs = append(refs, dto.SBOMRef{SBOMID: id, Name: name})
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].Name != refs[j].Name {
			return refs[i].Name < refs[j].Name
		}
		return refs[i].SBOMID < refs[j].SBOMID
	})
	if len(refs) > eolSBOMListLimit {
		refs = refs[:eolSBOMListLimit]
	}
	return refs
}

func eolStatusRank(s string) int {
	switch s {
	case enrich.EOLEnded:
		return 0
	case enrich.EOLSecurityOnly:
		return 1
	case enrich.EOLSupported:
		return 2
	case enrich.EOLUnknown:
		return 3
	}
	return 4
}

func daysOr(d *int) int {
	if d == nil {
		return 1 << 30
	}
	return *d
}

// enrichmentCoverageHandler serves GET /api/v1/enrichment/coverage: how
// many facts each source stored, per state, and how many are expired.
func enrichmentCoverageHandler(d intelDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := d.store.QueryEnrichmentCoverage(r.Context())
		if err != nil {
			log.Printf("ERROR: enrichment coverage: %v", err)
			writeError(w, http.StatusInternalServerError, "Failed to read enrichment coverage")
			return
		}
		out := make([]dto.EnrichmentCoverageRow, 0, len(rows))
		for _, c := range rows {
			out = append(out, dto.EnrichmentCoverageRow{
				Signal: c.Signal, Source: c.Source, State: c.State, Facts: c.Facts, Expired: c.Expired,
				NewestFetch: c.Newest.Format(time.RFC3339),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"offline": d.offline,
			"facts":   out,
			"note":    "Counts of stored, definite facts. Packages nobody could evaluate are not stored; see the per-SBOM summary for those.",
		})
	}
}

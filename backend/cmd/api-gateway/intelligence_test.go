package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/clickhouse"
	"github.com/seebom-labs/bomhort/backend/internal/enrich"
	"github.com/seebom-labs/bomhort/backend/pkg/dto"
)

const intelSBOM = "550e8400-e29b-41d4-a716-446655440000"

type fakeIntelStore struct {
	*enrich.MemoryStore
	lists map[string]*clickhouse.SBOMPackageList
	usage []clickhouse.PURLUsage
	sboms map[string][]clickhouse.SBOMLink
}

func (f *fakeIntelStore) QuerySBOMPackageList(_ context.Context, id string) (*clickhouse.SBOMPackageList, error) {
	if l, ok := f.lists[id]; ok {
		return l, nil
	}
	return nil, clickhouse.ErrSBOMNotFound
}

func (f *fakeIntelStore) QueryPURLUsage(context.Context, string) ([]clickhouse.PURLUsage, error) {
	return f.usage, nil
}

func (f *fakeIntelStore) QuerySBOMsForPURLs(_ context.Context, purls []string, _ string) (map[string][]clickhouse.SBOMLink, error) {
	out := map[string][]clickhouse.SBOMLink{}
	for _, p := range purls {
		out[p] = f.sboms[p]
	}
	return out, nil
}

func (f *fakeIntelStore) QueryEnrichmentCoverage(context.Context) ([]clickhouse.EnrichmentCoverage, error) {
	return []clickhouse.EnrichmentCoverage{{Signal: "latest_version", Source: "deps.dev", State: "ok", Facts: 2}}, nil
}

var intelNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func newIntelDeps(t *testing.T) intelDeps {
	t.Helper()
	mem := enrich.NewMemoryStore()
	fetched := intelNow.Add(-time.Hour)
	exp := intelNow.Add(47 * time.Hour)
	facts := []enrich.Fact{
		{Signal: enrich.SignalLatest, Subject: "npm/lodash", State: enrich.StateOK, Source: "deps.dev", Value: "4.17.21", FetchedAt: fetched, ExpiresAt: exp},
		{Signal: enrich.SignalRelease, Subject: "npm/lodash@3.10.1", State: enrich.StateOK, Source: "deps.dev", Value: "ok", Detail: map[string]string{"published_at": "2015-08-31T00:00:00Z"}, FetchedAt: fetched, ExpiresAt: exp},
		{Signal: enrich.SignalLatest, Subject: "npm/request", State: enrich.StateOK, Source: "deps.dev", Value: "2.88.2", FetchedAt: fetched, ExpiresAt: exp},
		{Signal: enrich.SignalRelease, Subject: "npm/request@2.88.2", State: enrich.StateOK, Source: "deps.dev", Value: "deprecated", Detail: map[string]string{"deprecated_reason": "request has been deprecated"}, FetchedAt: fetched, ExpiresAt: exp},
		{Signal: enrich.SignalEOL, Subject: "debian@10", State: enrich.StateOK, Source: "endoflife.date", Value: "eol", Detail: map[string]string{"eol_date": "2024-06-30"}, FetchedAt: fetched, ExpiresAt: exp},
		{Signal: enrich.SignalEOL, Subject: "debian@12", State: enrich.StateOK, Source: "endoflife.date", Value: "supported", Detail: map[string]string{"eol_date": "2027-01-15"}, FetchedAt: fetched, ExpiresAt: exp},
	}
	if err := mem.SaveFacts(context.Background(), facts); err != nil {
		t.Fatal(err)
	}
	store := &fakeIntelStore{
		MemoryStore: mem,
		lists: map[string]*clickhouse.SBOMPackageList{intelSBOM: {
			Names:    []string{"app", "lodash", "request", "zlib1g", "left-pad", "openssl"},
			Versions: []string{"1.0.0", "3.10.1", "2.88.2", "1.2.11", "1.3.0", "3.0.11"},
			PURLs: []string{"", "pkg:npm/lodash@3.10.1", "pkg:npm/request@2.88.2",
				"pkg:deb/debian/zlib1g@1.2.11?distro=debian-10", "pkg:npm/left-pad@1.3.0",
				"pkg:deb/debian/openssl@3.0.11?distro=debian-12.7"},
			Depths: []uint16{0, 1, 1, 2, 2, 2},
		}},
		usage: []clickhouse.PURLUsage{
			{PURL: "pkg:deb/debian/zlib1g@1.2.11?distro=debian-10", SBOMs: 2},
			{PURL: "pkg:deb/debian/bash@5.0?distro=debian-10", SBOMs: 2},
			{PURL: "pkg:deb/debian/openssl@3.0.11?distro=debian-12.7", SBOMs: 1},
			{PURL: "pkg:npm/lodash@3.10.1", SBOMs: 3},
		},
		sboms: map[string][]clickhouse.SBOMLink{
			"pkg:deb/debian/zlib1g@1.2.11?distro=debian-10":    {{ID: "b", Name: "web.spdx.json"}, {ID: "a", Name: "api.spdx.json"}},
			"pkg:deb/debian/bash@5.0?distro=debian-10":         {{ID: "a", Name: "api.spdx.json"}, {ID: "b", Name: "web.spdx.json"}},
			"pkg:deb/debian/openssl@3.0.11?distro=debian-12.7": {{ID: "c", Name: "worker.spdx.json"}},
		},
	}
	mapper, err := enrich.NewEOLMapper("")
	if err != nil {
		t.Fatal(err)
	}
	return intelDeps{store: store, mapper: mapper, now: func() time.Time { return intelNow }}
}

func getIntel(t *testing.T, d intelDeps, url string) (*httptest.ResponseRecorder, dto.SBOMIntelligence) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/sboms/{id}/intelligence", sbomIntelligenceHandler(d))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
	var body dto.SBOMIntelligence
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
	}
	return rec, body
}

func TestSBOMIntelligence(t *testing.T) {
	d := newIntelDeps(t)
	rec, body := getIntel(t, d, "/api/v1/sboms/"+intelSBOM+"/intelligence")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	s := body.Summary
	if s.Packages != 5 || s.OutdatedMajor != 1 || s.Current != 1 || s.Deprecated != 1 || s.EOL != 1 || s.EOLWithin90Days != 1 {
		t.Fatalf("summary = %+v", s)
	}
	rows := map[string]dto.PackageIntelligence{}
	for _, r := range body.Packages.Data {
		rows[r.Name] = r
	}
	// Riskiest first: the package on an end-of-life OS.
	if body.Packages.Data[0].Name != "zlib1g" {
		t.Errorf("first row = %s, want zlib1g (end of life)", body.Packages.Data[0].Name)
	}
	if l := rows["lodash"]; l.VersionDistance != "major" || l.LatestVersion != "4.17.21" || l.Latest.Source != "deps.dev" || l.DependencyScope != "direct" {
		t.Errorf("lodash = %+v", l)
	}
	if r := rows["request"]; r.ReleaseStatus != "deprecated" || r.DeprecatedReason == "" {
		t.Errorf("request = %+v", r)
	}
	if z := rows["zlib1g"]; z.EOLProduct != "debian" || z.EOLCycle != "10" || z.EOLStatus != "eol" || z.DaysToEOL == nil || *z.DaysToEOL >= 0 {
		t.Errorf("zlib1g = %+v", z)
	}
	// Nothing stored for left-pad: not evaluated, and not "current".
	if lp := rows["left-pad"]; lp.Latest.State != "not_evaluated" || lp.VersionDistance != "unknown" {
		t.Errorf("left-pad = %+v", lp)
	}
}

func TestSBOMIntelligenceFilters(t *testing.T) {
	d := newIntelDeps(t)
	cases := map[string][]string{
		"?outdated=major":   {"lodash"},
		"?outdated=any":     {"lodash"},
		"?eol=eol":          {"zlib1g"},
		"?eol=supported":    {"openssl"},
		"?deprecated=true":  {"request"},
		"?outdated=current": {"request"},
	}
	for q, want := range cases {
		rec, body := getIntel(t, d, "/api/v1/sboms/"+intelSBOM+"/intelligence"+q)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", q, rec.Code)
		}
		var got []string
		for _, r := range body.Packages.Data {
			got = append(got, r.Name)
		}
		if len(got) != len(want) || (len(got) > 0 && got[0] != want[0]) {
			t.Errorf("%s = %v, want %v", q, got, want)
		}
		if body.Summary.Packages != 5 {
			t.Errorf("%s: summary must count the whole SBOM, got %d", q, body.Summary.Packages)
		}
	}
	for _, bad := range []string{"?outdated=huge", "?eol=maybe", "?deprecated=yes"} {
		if rec, _ := getIntel(t, d, "/api/v1/sboms/"+intelSBOM+"/intelligence"+bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", bad, rec.Code)
		}
	}
	if rec, _ := getIntel(t, d, "/api/v1/sboms/not-a-uuid/intelligence"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad id: status %d", rec.Code)
	}
	if rec, _ := getIntel(t, d, "/api/v1/sboms/11111111-2222-3333-4444-555555555555/intelligence"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown sbom: status %d", rec.Code)
	}
}

func TestSBOMIntelligenceOfflineReason(t *testing.T) {
	d := newIntelDeps(t)
	d.offline = true
	_, body := getIntel(t, d, "/api/v1/sboms/"+intelSBOM+"/intelligence?outdated=unknown")
	for _, r := range body.Packages.Data {
		if r.Name == "left-pad" && r.Latest.Reason != enrich.ReasonOffline {
			t.Errorf("offline install must say so, got reason %q", r.Latest.Reason)
		}
	}
}

func TestEOLFleet(t *testing.T) {
	d := newIntelDeps(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/eol", eolFleetHandler(d))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/eol", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var rows []dto.EOLProductUsage
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Product != "debian" || rows[0].Cycle != "10" || rows[0].Status != "eol" {
		t.Fatalf("rows = %+v", rows)
	}
	// Two packages of the same release in the same two images count two SBOMs, not four.
	if rows[0].Packages != 2 || rows[0].SBOMs != 2 {
		t.Errorf("debian 10 = %+v, want 2 packages in 2 SBOMs", rows[0])
	}
	if l := rows[0].SBOMList; len(l) != 2 || l[0] != (dto.SBOMRef{SBOMID: "a", Name: "api.spdx.json"}) || l[1].SBOMID != "b" {
		t.Errorf("debian 10 SBOM list = %+v, want api then web", l)
	}

	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/eol?status=supported", nil))
	_ = json.Unmarshal(rec.Body.Bytes(), &rows)
	if len(rows) != 1 || rows[0].Cycle != "12" {
		t.Errorf("status filter: %+v", rows)
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/eol?status=dead", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad status: %d", rec.Code)
	}
}

func TestEnrichmentCoverage(t *testing.T) {
	d := newIntelDeps(t)
	rec := httptest.NewRecorder()
	enrichmentCoverageHandler(d).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/enrichment/coverage", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var body struct {
		Facts []dto.EnrichmentCoverageRow `json:"facts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Facts) != 1 {
		t.Fatalf("body %s err %v", rec.Body.String(), err)
	}
}

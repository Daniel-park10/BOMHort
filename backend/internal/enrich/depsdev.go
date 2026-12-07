package enrich

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
)

// DepsDevSource answers SignalLatest and SignalRelease from one deps.dev
// GetPackage call per package: the response lists every version with its
// publication date, the registry's default ("latest") flag and npm/NuGet
// style deprecation. One request covers every version of the package that
// runs anywhere in the fleet.
type DepsDevSource struct {
	baseURL string
	f       *fetcher
}

// DepsDevName is the provenance recorded on its facts.
const DepsDevName = "deps.dev"

// NewDepsDevSource talks to baseURL ("" = the public API). deps.dev asks
// for no key; 10 requests per second with a burst of 20 stays well below
// what it tolerates and is the same budget the license resolver uses.
func NewDepsDevSource(baseURL string) *DepsDevSource {
	if baseURL == "" {
		baseURL = depsdev.DefaultBaseURL
	}
	return &DepsDevSource{baseURL: strings.TrimRight(baseURL, "/"), f: newFetcher(DepsDevName, 10, 20)}
}

// PackageRef is a package as deps.dev knows it.
type PackageRef struct {
	System  string // deps.dev system: NPM, PYPI, GO, MAVEN, CARGO, NUGET, RUBYGEMS
	Name    string
	Version string
}

// LatestSubject is the SignalLatest subject of the package.
func (p PackageRef) LatestSubject() string { return strings.ToLower(p.System) + "/" + p.Name }

// ReleaseSubject is the SignalRelease subject of the version.
func (p PackageRef) ReleaseSubject() string { return p.LatestSubject() + "@" + p.Version }

// PackageFromPURL maps a PURL to its deps.dev package. It reuses the
// mapping the license resolver already relies on, plus RubyGems, which
// deps.dev serves but the license resolver does not need.
func PackageFromPURL(purl string) (PackageRef, bool) {
	if pv, ok := depsdev.ExtractPackageVersion(purl); ok {
		return PackageRef{System: pv.System, Name: pv.Name, Version: pv.Version}, true
	}
	p, ok := advisory.ParsePURL(purl)
	if !ok || p.Type() != "gem" {
		return PackageRef{}, false
	}
	name := strings.TrimPrefix(p.Key(), "gem/")
	v := p.Version()
	if name == "" || strings.ContainsAny(name, "/ ") || v == "" || strings.ContainsAny(v, " ,<>=~^*") {
		return PackageRef{}, false
	}
	return PackageRef{System: "RUBYGEMS", Name: name, Version: v}, true
}

// depsDevTypes are the PURL types deps.dev covers. A PURL of one of them
// that still does not map has no exact version (a manifest range), which
// is reported as such instead of "ecosystem not covered".
var depsDevTypes = map[string]bool{"npm": true, "pypi": true, "maven": true, "golang": true, "cargo": true, "nuget": true, "gem": true}

func unmappedReason(purl string) string {
	if depsDevTypes[purlType(purl)] {
		return ReasonNoVersion
	}
	return ReasonUnsupported
}

type depsDevPackage struct {
	Versions []struct {
		VersionKey struct {
			Version string `json:"version"`
		} `json:"versionKey"`
		PublishedAt      string `json:"publishedAt"`
		IsDefault        bool   `json:"isDefault"`
		IsDeprecated     bool   `json:"isDeprecated"`
		DeprecatedReason string `json:"deprecatedReason"`
	} `json:"versions"`
}

// Fetch returns the latest-version fact for the package and one release
// fact per requested version. A failed request yields not-evaluated facts
// for all of them; nothing is guessed.
func (s *DepsDevSource) Fetch(ctx context.Context, pkg PackageRef, versions []string, now time.Time, ttl TTLs) []Fact {
	latestSubj := pkg.LatestSubject()
	u := s.baseURL + "/v3/systems/" + strings.ToLower(pkg.System) + "/packages/" + url.PathEscape(pkg.Name)
	body, err := s.f.get(ctx, u)
	if errors.Is(err, ErrNotFound) {
		out := []Fact{definite(SignalLatest, latestSubj, StateNotFound, "", nil, ReasonUnknownPkg, now, ttl.NotFound)}
		for _, v := range versions {
			out = append(out, definite(SignalRelease, latestSubj+"@"+v, StateNotFound, "", nil, ReasonUnknownPkg, now, ttl.NotFound))
		}
		return out
	}
	if err != nil {
		reason := ReasonUnavailable + ": " + err.Error()
		out := []Fact{NotEvaluated(SignalLatest, latestSubj, DepsDevName, reason)}
		for _, v := range versions {
			out = append(out, NotEvaluated(SignalRelease, latestSubj+"@"+v, DepsDevName, reason))
		}
		return out
	}
	var pr depsDevPackage
	if err := json.Unmarshal(body, &pr); err != nil {
		reason := "invalid response: " + err.Error()
		out := []Fact{NotEvaluated(SignalLatest, latestSubj, DepsDevName, reason)}
		for _, v := range versions {
			out = append(out, NotEvaluated(SignalRelease, latestSubj+"@"+v, DepsDevName, reason))
		}
		return out
	}

	// Latest: the registry's default version ("latest" dist-tag), which
	// respects maintained backport lines; the greatest final release only
	// when the registry marks none.
	all := make([]string, 0, len(pr.Versions))
	latest, latestFrom := "", ""
	for _, v := range pr.Versions {
		all = append(all, v.VersionKey.Version)
		if v.IsDefault && stable(v.VersionKey.Version) {
			latest, latestFrom = v.VersionKey.Version, "default"
		}
	}
	if latest == "" {
		if g, ok := greatestStable(all); ok {
			latest, latestFrom = g, "greatest-stable"
		}
	}
	var out []Fact
	if latest == "" {
		out = append(out, definite(SignalLatest, latestSubj, StateNotFound, "", nil, "no final release listed", now, ttl.NotFound))
	} else {
		out = append(out, definite(SignalLatest, latestSubj, StateOK, latest,
			map[string]string{DetailMatchedBy: latestFrom}, "", now, ttl.Latest))
	}

	byVersion := make(map[string]int, len(pr.Versions))
	for i, v := range pr.Versions {
		byVersion[v.VersionKey.Version] = i
	}
	for _, want := range versions {
		subj := latestSubj + "@" + want
		i, ok := byVersion[want]
		if !ok {
			// Not listed: unpublished, yanked from the index, or a private
			// build. Report it; do not call it deprecated.
			out = append(out, definite(SignalRelease, subj, StateNotFound, "", nil, ReasonVersionAbsent, now, ttl.NotFound))
			continue
		}
		v := pr.Versions[i]
		status, detail := ReleaseOK, map[string]string{}
		if v.PublishedAt != "" {
			detail[DetailPublishedAt] = v.PublishedAt
		}
		detail[DetailIsDefault] = strconv.FormatBool(v.IsDefault)
		if v.IsDeprecated {
			status = ReleaseDeprecated
			if v.DeprecatedReason != "" {
				detail[DetailDeprecatedReason] = truncate(v.DeprecatedReason, 300)
			}
		}
		out = append(out, definite(SignalRelease, subj, StateOK, status, detail, "", now, ttl.Release))
	}
	return out
}

func definite(signal Signal, subject string, state State, value string, detail map[string]string, reason string, now time.Time, ttl time.Duration) Fact {
	return Fact{
		Signal: signal, Subject: subject, State: state, Source: DepsDevName,
		Value: value, Detail: detail, Reason: reason,
		FetchedAt: now, ExpiresAt: now.Add(ttl),
	}
}

// truncate shortens s to n characters, cutting on a character boundary.
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

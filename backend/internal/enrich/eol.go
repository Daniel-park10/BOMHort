package enrich

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/advisory"
)

// EOLName is the provenance recorded on lifecycle facts.
const EOLName = "endoflife.date"

// DefaultEOLBaseURL is the public endoflife.date site. Its v1 API is
// keyless; an air-gapped install points EOL_BASE_URL at a mirror of the
// same JSON files.
const DefaultEOLBaseURL = "https://endoflife.date"

//go:embed eol-products.json
var defaultEOLRules []byte

// EOLRule maps packages to an endoflife.date product.
//
//   - PURL rules match the package key ("type/namespace/name", no version);
//     the cycle comes from the package version: "pkg:npm/@angular/core" at
//     17.3.1 is angular 17.
//   - Distro rules match OS packages by their distro qualifier
//     ("distro=debian-12.7"); every package of that image collapses into
//     one fact about the OS release: debian 12.
type EOLRule struct {
	PURL    string `json:"purl,omitempty"`
	Distro  string `json:"distro,omitempty"`
	Product string `json:"product"`
}

// EOLMatch is a package resolved to a product and the version to place in
// a cycle.
type EOLMatch struct {
	Product string `json:"product"`
	Version string `json:"version"`
	By      string `json:"matched_by"`
}

// EOLMapper resolves PURLs to products. It knows the built-in rules, the
// operator's overrides and (when loaded) the PURL identifiers endoflife.date
// publishes for its products. Unknown packages stay unmapped: matching on
// display names would put libraries on the lifecycle of unrelated products.
type EOLMapper struct {
	byKey    map[string]string // "npm/@angular/core" -> "angular"
	byDistro map[string]string // "debian" -> "debian"
}

var productPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// NewEOLMapper loads the built-in rules plus the optional overrides file
// (a JSON list of EOLRule; later rules win).
func NewEOLMapper(overridesPath string) (*EOLMapper, error) {
	m := &EOLMapper{byKey: map[string]string{}, byDistro: map[string]string{}}
	if err := m.addRules(defaultEOLRules, "built-in rules"); err != nil {
		return nil, err
	}
	if overridesPath != "" {
		data, err := os.ReadFile(overridesPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			return nil, fmt.Errorf("read %s: %w", overridesPath, err)
		default:
			if err := m.addRules(data, overridesPath); err != nil {
				return nil, err
			}
		}
	}
	return m, nil
}

func (m *EOLMapper) addRules(data []byte, origin string) error {
	var rules []EOLRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("parse %s: %w", origin, err)
	}
	for i, r := range rules {
		if !productPattern.MatchString(r.Product) {
			return fmt.Errorf("%s rule %d: invalid product %q", origin, i, r.Product)
		}
		switch {
		case r.PURL != "" && r.Distro == "":
			p, ok := advisory.ParsePURL(strings.TrimSuffix(r.PURL, "@") + "@0")
			if !ok {
				return fmt.Errorf("%s rule %d: invalid purl %q", origin, i, r.PURL)
			}
			m.byKey[p.Key()] = r.Product
		case r.Distro != "" && r.PURL == "":
			m.byDistro[strings.ToLower(r.Distro)] = r.Product
		default:
			return fmt.Errorf("%s rule %d: set exactly one of purl or distro", origin, i)
		}
	}
	return nil
}

// Match maps one PURL. OS packages carrying a distro qualifier map to the
// distribution; other packages map by key, the version being their own.
func (m *EOLMapper) Match(purl string) (EOLMatch, bool) {
	p, ok := advisory.ParsePURL(purl)
	if !ok {
		return EOLMatch{}, false
	}
	switch p.Type() {
	case "apk", "deb", "rpm":
		if d := qualifier(purl, "distro"); d != "" {
			name, ver := splitDistro(d)
			if product, ok := m.byDistro[name]; ok && ver != "" {
				return EOLMatch{Product: product, Version: ver, By: "distro:" + name}, true
			}
		}
	}
	if product, ok := m.byKey[p.Key()]; ok {
		v := p.Version()
		if t := p.Type(); t == "oci" || t == "docker" || v == "" {
			// Image references carry the version in the tag, not in the digest.
			v = qualifier(purl, "tag")
		}
		if v != "" {
			return EOLMatch{Product: product, Version: v, By: "purl:" + p.Key()}, true
		}
	}
	return EOLMatch{}, false
}

func qualifier(purl, key string) string {
	_, q, ok := strings.Cut(purl, "?")
	if !ok {
		return ""
	}
	if i := strings.IndexByte(q, '#'); i >= 0 {
		q = q[:i]
	}
	vals, err := url.ParseQuery(q)
	if err != nil {
		return ""
	}
	return vals.Get(key)
}

// splitDistro reads "debian-12.7", "alpine-3.19.1", "ubuntu-22.04",
// "rhel-9.4", "rocky-linux-9.3" and the bare Alpine form "3.20.0".
func splitDistro(d string) (name, ver string) {
	d = strings.ToLower(strings.TrimSpace(d))
	i := strings.LastIndexByte(d, '-')
	if i < 0 {
		if d != "" && d[0] >= '0' && d[0] <= '9' {
			return "alpine", d
		}
		return d, ""
	}
	return d[:i], d[i+1:]
}

// EOLSource answers SignalEOL from endoflife.date v1.
type EOLSource struct {
	baseURL string
	f       *fetcher

	mu       sync.Mutex
	products map[string]*eolProduct // per-run cache of product documents
}

type eolProduct struct {
	releases []eolRelease
	err      error
}

type eolRelease struct {
	Name         string `json:"name"`
	IsLts        bool   `json:"isLts"`
	IsEoas       bool   `json:"isEoas"`
	EoasFrom     string `json:"eoasFrom"`
	IsEol        bool   `json:"isEol"`
	EolFrom      string `json:"eolFrom"`
	IsMaintained bool   `json:"isMaintained"`
	Latest       *struct {
		Name string `json:"name"`
	} `json:"latest"`
}

// NewEOLSource talks to baseURL ("" = endoflife.date). The site documents
// no rate limit; 2 requests per second is polite and still fetches the
// ~50 products a large fleet uses in well under a minute.
func NewEOLSource(baseURL string) *EOLSource {
	if baseURL == "" {
		baseURL = DefaultEOLBaseURL
	}
	return &EOLSource{baseURL: strings.TrimRight(baseURL, "/"), f: newFetcher(EOLName, 2, 4), products: map[string]*eolProduct{}}
}

func (s *EOLSource) product(ctx context.Context, name string) *eolProduct {
	s.mu.Lock()
	p, ok := s.products[name]
	s.mu.Unlock()
	if ok {
		return p
	}
	p = &eolProduct{}
	body, err := s.f.get(ctx, s.baseURL+"/api/v1/products/"+url.PathEscape(name)+"/")
	if err == nil {
		var doc struct {
			Result struct {
				Releases []eolRelease `json:"releases"`
			} `json:"result"`
		}
		if err = json.Unmarshal(body, &doc); err == nil {
			p.releases = doc.Result.Releases
		}
	}
	p.err = err
	s.mu.Lock()
	s.products[name] = p
	s.mu.Unlock()
	return p
}

// CycleFor places version in one of the product's release cycles: the
// longest cycle name that equals the version or prefixes it at a dot
// ("3.12" for 3.12.4, "22" for 22.11.0, "22.04" for 22.04).
func CycleFor(version string, cycles []string) (string, bool) {
	v := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(version)), "v")
	v = strings.TrimPrefix(v, "go") // pkg:golang/stdlib@go1.22.3
	best := ""
	for _, c := range cycles {
		cl := strings.ToLower(c)
		if v == cl || strings.HasPrefix(v, cl+".") || strings.HasPrefix(v, cl+"-") {
			if len(cl) > len(best) {
				best = c
			}
		}
	}
	return best, best != ""
}

// ProductSubject is the SignalEOL subject of one cycle.
func ProductSubject(product, cycle string) string { return product + "@" + cycle }

// productMarker is stored for a product endoflife.date does not know, so
// it is not asked again until the negative TTL runs out.
const productMarker = "*"

// FetchProduct returns one fact per release cycle of product. All cycles
// are stored, not only those running today, so a version ingested
// tomorrow is placed without asking the source again. A product the
// source does not know yields one not-found marker; a failed request one
// not-evaluated fact.
func (s *EOLSource) FetchProduct(ctx context.Context, product string, now time.Time, ttl TTLs) []Fact {
	p := s.product(ctx, product)
	if errors.Is(p.err, ErrNotFound) {
		return []Fact{eolFact(ProductSubject(product, productMarker), StateNotFound, "", nil, "product unknown to the source", now, ttl.NotFound)}
	}
	if p.err != nil {
		return []Fact{NotEvaluated(SignalEOL, ProductSubject(product, productMarker), EOLName, ReasonUnavailable+": "+p.err.Error())}
	}
	facts := make([]Fact, 0, len(p.releases))
	for _, r := range p.releases {
		if r.Name == "" || r.Name == productMarker {
			continue
		}
		detail := map[string]string{}
		if r.EolFrom != "" {
			detail[DetailEOLDate] = r.EolFrom
		}
		if r.EoasFrom != "" {
			detail[DetailSupportEnd] = r.EoasFrom
		}
		if r.Latest != nil && r.Latest.Name != "" {
			detail[DetailCycleLatest] = r.Latest.Name
		}
		if r.IsLts {
			detail[DetailLTS] = "true"
		}
		facts = append(facts, eolFact(ProductSubject(product, r.Name), StateOK, eolStatus(r), detail, "", now, ttl.EOL))
	}
	sort.Slice(facts, func(i, j int) bool { return facts[i].Subject < facts[j].Subject })
	return facts
}

// PlaceVersion finds the cycle fact for version among a product's stored
// facts. ok is false when the product is unknown or no cycle fits.
func PlaceVersion(product, version string, facts []Fact) (Fact, bool) {
	var names []string
	byCycle := map[string]Fact{}
	for _, f := range facts {
		_, cycle, _ := strings.Cut(f.Subject, "@")
		if cycle == productMarker || cycle == "" {
			continue
		}
		names = append(names, cycle)
		byCycle[cycle] = f
	}
	cycle, ok := CycleFor(version, names)
	if !ok {
		return Fact{}, false
	}
	return byCycle[cycle], true
}

// eolStatus reads the source's flags. End of life wins; end of active
// support with security fixes continuing is "security-only"; a maintained
// cycle is "supported". Anything else is "unknown", never "supported".
func eolStatus(r eolRelease) string {
	switch {
	case r.IsEol:
		return EOLEnded
	case r.IsEoas && r.IsMaintained:
		return EOLSecurityOnly
	case r.IsMaintained:
		return EOLSupported
	}
	return EOLUnknown
}

func eolFact(subject string, state State, value string, detail map[string]string, reason string, now time.Time, ttl time.Duration) Fact {
	return Fact{
		Signal: SignalEOL, Subject: subject, State: state, Source: EOLName,
		Value: value, Detail: detail, Reason: reason,
		FetchedAt: now, ExpiresAt: now.Add(ttl),
	}
}

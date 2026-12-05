package enrich

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

// TTLs says how long each kind of definite fact stays valid. Failures are
// never cached; the next refresh asks again.
type TTLs struct {
	Latest   time.Duration // new releases appear daily
	Release  time.Duration // deprecation can be added after publication
	EOL      time.Duration // lifecycle dates change rarely
	NotFound time.Duration // "unknown to the source" is re-asked weekly
}

// DefaultTTLs fit a daily refresh: a fact is refreshed once half its TTL
// has passed, so one failed nightly run does not turn it into "not
// evaluated" in the API.
func DefaultTTLs() TTLs {
	return TTLs{Latest: 48 * time.Hour, Release: 7 * 24 * time.Hour, EOL: 48 * time.Hour, NotFound: 7 * 24 * time.Hour}
}

// Store keeps facts between runs. The ClickHouse implementation lives in
// internal/clickhouse; MemoryStore serves tests and the coverage tool.
type Store interface {
	LoadFacts(ctx context.Context, signal Signal, subjects []string) (map[string]Fact, error)
	LoadEOLFacts(ctx context.Context, products []string) (map[string][]Fact, error)
	SaveFacts(ctx context.Context, facts []Fact) error
}

// Group returns the key a fact is grouped by in storage: the package for
// latest/release facts, the product for lifecycle facts.
func Group(f Fact) string {
	switch f.Signal {
	case SignalRelease:
		if i := strings.LastIndexByte(f.Subject, '@'); i > 0 {
			return f.Subject[:i]
		}
	case SignalEOL:
		if i := strings.IndexByte(f.Subject, '@'); i > 0 {
			return f.Subject[:i]
		}
	}
	return f.Subject
}

// MemoryStore is an in-process Store.
type MemoryStore struct {
	mu    sync.Mutex
	facts map[Signal]map[string]Fact
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{facts: map[Signal]map[string]Fact{}} }

func (m *MemoryStore) LoadFacts(_ context.Context, signal Signal, subjects []string) (map[string]Fact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]Fact{}
	for _, s := range subjects {
		if f, ok := m.facts[signal][s]; ok {
			out[s] = f
		}
	}
	return out, nil
}

func (m *MemoryStore) LoadEOLFacts(_ context.Context, products []string) (map[string][]Fact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]bool{}
	for _, p := range products {
		want[p] = true
	}
	out := map[string][]Fact{}
	for _, f := range m.facts[SignalEOL] {
		if g := Group(f); want[g] {
			out[g] = append(out[g], f)
		}
	}
	return out, nil
}

func (m *MemoryStore) SaveFacts(_ context.Context, facts []Fact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range facts {
		if !f.Definite() {
			continue
		}
		if m.facts[f.Signal] == nil {
			m.facts[f.Signal] = map[string]Fact{}
		}
		m.facts[f.Signal][f.Subject] = f
	}
	return nil
}

// Options configure an Engine.
type Options struct {
	DepsDev *DepsDevSource // nil = signal disabled
	EOL     *EOLSource     // nil = signal disabled
	Mapper  *EOLMapper
	Offline bool // never call a source; everything not cached is "not evaluated"
	TTLs    TTLs
	// MaxPackages bounds deps.dev lookups per refresh (0 = no bound). What
	// does not fit stays "not evaluated" and is picked up next run.
	MaxPackages int
	Workers     int
	Now         func() time.Time
}

// Engine refreshes and reads facts.
type Engine struct {
	store Store
	opt   Options
}

// NewEngine wires an engine. A read-only engine (the API) passes no sources.
func NewEngine(store Store, opt Options) *Engine {
	if opt.TTLs == (TTLs{}) {
		opt.TTLs = DefaultTTLs()
	}
	if opt.Workers <= 0 {
		opt.Workers = 4
	}
	if opt.Now == nil {
		opt.Now = func() time.Time { return time.Now().UTC() }
	}
	if opt.Mapper == nil {
		opt.Mapper, _ = NewEOLMapper("")
	}
	return &Engine{store: store, opt: opt}
}

// Mapper returns the lifecycle mapper the engine uses.
func (e *Engine) Mapper() *EOLMapper { return e.opt.Mapper }

// SourceReport counts what one refresh did per source.
type SourceReport struct {
	Source        string         `json:"source"`
	Asked         int            `json:"asked"`
	SkippedFresh  int            `json:"skipped_fresh"`
	SkippedBudget int            `json:"skipped_budget"`
	Requests      int            `json:"requests"`
	Failures      int            `json:"failures"`
	States        map[State]int  `json:"states"`
	Unsupported   map[string]int `json:"unsupported,omitempty"`
}

// Report is the outcome of one refresh.
type Report struct {
	PURLs   int            `json:"purls"`
	Sources []SourceReport `json:"sources"`
	Saved   int            `json:"saved"`
}

type pkgWork struct {
	ref      PackageRef
	versions []string
}

// Refresh fetches what is missing or expired for purls and stores every
// definite answer. It never deletes: a failed source leaves yesterday's
// facts in place until they expire.
func (e *Engine) Refresh(ctx context.Context, purls []string) (Report, error) {
	now := e.opt.Now()
	rep := Report{PURLs: len(purls)}
	var saved []Fact

	var runErr error
	if e.opt.DepsDev != nil && !e.opt.Offline {
		facts, sr, err := e.refreshPackages(ctx, purls, now)
		runErr = err
		saved = append(saved, facts...)
		rep.Sources = append(rep.Sources, sr)
	}
	if e.opt.EOL != nil && !e.opt.Offline && runErr == nil {
		facts, sr := e.refreshEOL(ctx, purls, now)
		saved = append(saved, facts...)
		rep.Sources = append(rep.Sources, sr)
	}
	var definite []Fact
	for _, f := range saved {
		if f.Definite() {
			definite = append(definite, f)
		}
	}
	// What was fetched before a timeout is still worth keeping.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	const batch = 5000
	for i := 0; i < len(definite); i += batch {
		if err := e.store.SaveFacts(saveCtx, definite[i:min(i+batch, len(definite))]); err != nil {
			return rep, err
		}
	}
	rep.Saved = len(definite)
	return rep, runErr
}

func (e *Engine) refreshPackages(ctx context.Context, purls []string, now time.Time) ([]Fact, SourceReport, error) {
	sr := SourceReport{Source: DepsDevName, States: map[State]int{}, Unsupported: map[string]int{}}
	work := map[string]*pkgWork{}
	var order []string
	for _, p := range purls {
		ref, ok := PackageFromPURL(p)
		if !ok {
			if unmappedReason(p) == ReasonNoVersion {
				sr.Unsupported[purlType(p)+" (no exact version)"]++
			} else {
				sr.Unsupported[purlType(p)]++
			}
			continue
		}
		key := ref.LatestSubject()
		w, ok := work[key]
		if !ok {
			w = &pkgWork{ref: ref}
			work[key] = w
			order = append(order, key)
		}
		if ref.Version != "" && !containsString(w.versions, ref.Version) {
			w.versions = append(w.versions, ref.Version)
		}
	}
	sort.Strings(order)

	// Skip packages whose facts are all still fresh.
	latest, err := e.store.LoadFacts(ctx, SignalLatest, order)
	if err != nil {
		return nil, sr, err
	}
	var relSubjects []string
	for _, k := range order {
		for _, v := range work[k].versions {
			relSubjects = append(relSubjects, k+"@"+v)
		}
	}
	releases, err := e.store.LoadFacts(ctx, SignalRelease, relSubjects)
	if err != nil {
		return nil, sr, err
	}
	var todo []*pkgWork
	for _, k := range order {
		w := work[k]
		fresh := !due(latest[k], now)
		for _, v := range w.versions {
			if due(releases[k+"@"+v], now) {
				fresh = false
			}
		}
		if fresh {
			sr.SkippedFresh++
			continue
		}
		todo = append(todo, w)
	}
	if e.opt.MaxPackages > 0 && len(todo) > e.opt.MaxPackages {
		sr.SkippedBudget = len(todo) - e.opt.MaxPackages
		todo = todo[:e.opt.MaxPackages]
	}
	sr.Asked = len(todo)

	jobs := make(chan *pkgWork)
	var mu sync.Mutex
	var out []Fact
	var wg sync.WaitGroup
	for i := 0; i < e.opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for w := range jobs {
				facts := e.opt.DepsDev.Fetch(ctx, w.ref, w.versions, now, e.opt.TTLs)
				mu.Lock()
				out = append(out, facts...)
				for _, f := range facts {
					sr.States[f.State]++
				}
				mu.Unlock()
			}
		}()
	}
	for _, w := range todo {
		if ctx.Err() != nil {
			break
		}
		jobs <- w
	}
	close(jobs)
	wg.Wait()
	sr.Requests, sr.Failures = e.opt.DepsDev.f.stats()
	return out, sr, ctx.Err()
}

func (e *Engine) refreshEOL(ctx context.Context, purls []string, now time.Time) ([]Fact, SourceReport) {
	sr := SourceReport{Source: EOLName, States: map[State]int{}}
	products := map[string]bool{}
	for _, p := range purls {
		if m, ok := e.opt.Mapper.Match(p); ok {
			products[m.Product] = true
		}
	}
	names := make([]string, 0, len(products))
	for p := range products {
		names = append(names, p)
	}
	sort.Strings(names)
	stored, _ := e.store.LoadEOLFacts(ctx, names)
	var out []Fact
	for _, p := range names {
		if allFresh(stored[p], now) {
			sr.SkippedFresh++
			continue
		}
		if ctx.Err() != nil {
			break
		}
		sr.Asked++
		facts := e.opt.EOL.FetchProduct(ctx, p, now, e.opt.TTLs)
		for _, f := range facts {
			sr.States[f.State]++
		}
		out = append(out, facts...)
	}
	sr.Requests, sr.Failures = e.opt.EOL.f.stats()
	return out, sr
}

func allFresh(facts []Fact, now time.Time) bool {
	if len(facts) == 0 {
		return false
	}
	for _, f := range facts {
		if due(f, now) {
			return false
		}
	}
	return true
}

// due reports whether a fact should be fetched again: missing, not
// definite, or past half of its lifetime.
func due(f Fact, now time.Time) bool {
	if !f.Definite() {
		return true
	}
	return now.Sub(f.FetchedAt) >= f.ExpiresAt.Sub(f.FetchedAt)/2
}

// PackageIntel is everything known about one package of an SBOM.
type PackageIntel struct {
	PURL       string   `json:"purl"`
	Version    string   `json:"version"`
	Latest     Fact     `json:"latest"`
	Distance   Distance `json:"-"`
	Release    Fact     `json:"release"`
	EOL        Fact     `json:"eol"`
	EOLProduct string   `json:"eol_product,omitempty"`
	EOLCycle   string   `json:"eol_cycle,omitempty"`
}

// Evaluate reads the stored facts for purls without touching the
// network. Anything missing or expired is reported "not evaluated" with
// the reason, never as current or supported.
func (e *Engine) Evaluate(ctx context.Context, purls []string) ([]PackageIntel, error) {
	now := e.opt.Now()
	out := make([]PackageIntel, len(purls))
	var latestSubj, relSubj []string
	refs := make([]PackageRef, len(purls))
	okRef := make([]bool, len(purls))
	products := map[string]bool{}
	matches := make([]EOLMatch, len(purls))
	okMatch := make([]bool, len(purls))
	for i, p := range purls {
		out[i].PURL = p
		if ref, ok := PackageFromPURL(p); ok {
			refs[i], okRef[i] = ref, true
			out[i].Version = ref.Version
			latestSubj = append(latestSubj, ref.LatestSubject())
			if ref.Version != "" {
				relSubj = append(relSubj, ref.ReleaseSubject())
			}
		}
		if m, ok := e.opt.Mapper.Match(p); ok {
			matches[i], okMatch[i] = m, true
			products[m.Product] = true
		}
	}
	latest, err := e.store.LoadFacts(ctx, SignalLatest, latestSubj)
	if err != nil {
		return nil, err
	}
	releases, err := e.store.LoadFacts(ctx, SignalRelease, relSubj)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(products))
	for p := range products {
		names = append(names, p)
	}
	eolFacts, err := e.store.LoadEOLFacts(ctx, names)
	if err != nil {
		return nil, err
	}

	for i := range purls {
		pi := &out[i]
		pi.Distance = DistanceUnknown
		if !okRef[i] {
			reason := unmappedReason(purls[i])
			pi.Latest = NotEvaluated(SignalLatest, "", DepsDevName, reason)
			pi.Release = NotEvaluated(SignalRelease, "", DepsDevName, reason)
		} else {
			ref := refs[i]
			pi.Latest = readFact(latest, SignalLatest, ref.LatestSubject(), DepsDevName, now)
			if ref.Version == "" {
				pi.Release = NotEvaluated(SignalRelease, ref.LatestSubject(), DepsDevName, ReasonNoVersion)
			} else {
				pi.Release = readFact(releases, SignalRelease, ref.ReleaseSubject(), DepsDevName, now)
			}
			if pi.Latest.State == StateOK {
				pi.Distance = Compare(ref.Version, pi.Latest.Value)
			}
		}
		if !okMatch[i] {
			pi.EOL = NotEvaluated(SignalEOL, "", EOLName, ReasonNoMapping)
			continue
		}
		m := matches[i]
		pi.EOLProduct = m.Product
		facts := eolFacts[m.Product]
		if marker, ok := findSubject(facts, ProductSubject(m.Product, productMarker)); ok && marker.Fresh(now) {
			pi.EOL = marker
			continue
		}
		f, ok := PlaceVersion(m.Product, m.Version, facts)
		switch {
		case !ok && len(facts) == 0:
			pi.EOL = NotEvaluated(SignalEOL, m.Product, EOLName, ReasonPending)
		case !ok:
			pi.EOL = Fact{Signal: SignalEOL, Subject: m.Product, State: StateNotFound, Source: EOLName, Reason: ReasonUnknownCycle}
		case !f.Fresh(now):
			pi.EOL = NotEvaluated(SignalEOL, f.Subject, EOLName, "fact expired, waiting for refresh")
		default:
			pi.EOL = f
		}
		if ok {
			_, pi.EOLCycle, _ = strings.Cut(f.Subject, "@")
		}
	}
	return out, nil
}

func readFact(m map[string]Fact, signal Signal, subject, source string, now time.Time) Fact {
	f, ok := m[subject]
	switch {
	case !ok:
		return NotEvaluated(signal, subject, source, ReasonPending)
	case !f.Fresh(now):
		return NotEvaluated(signal, subject, source, "fact expired, waiting for refresh")
	}
	return f
}

func findSubject(facts []Fact, subject string) (Fact, bool) {
	for _, f := range facts {
		if f.Subject == subject {
			return f, true
		}
	}
	return Fact{}, false
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func purlType(p string) string {
	rest, ok := strings.CutPrefix(p, "pkg:")
	if !ok {
		return "not-a-purl"
	}
	t, _, _ := strings.Cut(rest, "/")
	return strings.ToLower(t)
}

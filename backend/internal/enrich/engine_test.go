package enrich

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const lodashDoc = `{"versions":[
 {"versionKey":{"version":"4.17.15"},"publishedAt":"2019-07-19T02:28:46Z","isDefault":false},
 {"versionKey":{"version":"4.17.21"},"publishedAt":"2021-02-20T15:42:16Z","isDefault":true},
 {"versionKey":{"version":"5.0.0-beta.1"},"publishedAt":"2025-01-01T00:00:00Z","isDefault":false}]}`

const requestDoc = `{"versions":[
 {"versionKey":{"version":"2.88.2"},"publishedAt":"2020-02-11T16:35:36Z","isDefault":true,"isDeprecated":true,"deprecatedReason":"request has been deprecated"}]}`

const pythonDoc = `{"result":{"releases":[
 {"name":"3.13","isMaintained":true,"eolFrom":"2029-10-31","latest":{"name":"3.13.9"}},
 {"name":"3.12","isEoas":true,"isMaintained":true,"eoasFrom":"2025-04-02","eolFrom":"2028-10-31"},
 {"name":"3.8","isEol":true,"eolFrom":"2024-10-07"}]}}`

const debianDoc = `{"result":{"releases":[
 {"name":"12","isMaintained":true,"eolFrom":"2028-06-30","isLts":true},
 {"name":"10","isEol":true,"eolFrom":"2024-06-30"}]}}`

type fakeUpstream struct {
	srv      *httptest.Server
	requests atomic.Int64
	failNext atomic.Int64 // answer this many requests with 503 first
}

func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	u := &fakeUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.requests.Add(1)
		if u.failNext.Load() > 0 {
			u.failNext.Add(-1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/v3/systems/npm/packages/lodash":
			_, _ = w.Write([]byte(lodashDoc))
		case "/v3/systems/npm/packages/request":
			_, _ = w.Write([]byte(requestDoc))
		case "/api/v1/products/python/":
			_, _ = w.Write([]byte(pythonDoc))
		case "/api/v1/products/debian/":
			_, _ = w.Write([]byte(debianDoc))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func newTestEngine(t *testing.T, u *fakeUpstream, store Store, now time.Time, offline bool) *Engine {
	t.Helper()
	dd := NewDepsDevSource(u.srv.URL)
	dd.f.sleep = func(context.Context, time.Duration) error { return nil }
	eol := NewEOLSource(u.srv.URL)
	eol.f.sleep = dd.f.sleep
	return NewEngine(store, Options{DepsDev: dd, EOL: eol, Offline: offline, Now: func() time.Time { return now }})
}

var testPURLs = []string{
	"pkg:npm/lodash@4.17.15",
	"pkg:npm/request@2.88.2",
	"pkg:npm/no-such-package-xyz@1.0.0",
	"pkg:generic/python@3.12.4",
	"pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.7",
	"pkg:deb/debian/zlib1g@1.2.11?distro=debian-10",
	"pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.1", // product not served by the fake: not found
	"pkg:github/actions/checkout@v4",                    // no deps.dev system, no mapping
}

func byPURL(rows []PackageIntel) map[string]PackageIntel {
	m := map[string]PackageIntel{}
	for _, r := range rows {
		m[r.PURL] = r
	}
	return m
}

func TestRefreshThenEvaluate(t *testing.T) {
	u := newFakeUpstream(t)
	store := NewMemoryStore()
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	e := newTestEngine(t, u, store, now, false)

	rep, err := e.Refresh(context.Background(), testPURLs)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Saved == 0 {
		t.Fatalf("nothing saved: %+v", rep)
	}

	rows, err := e.Evaluate(context.Background(), testPURLs)
	if err != nil {
		t.Fatal(err)
	}
	got := byPURL(rows)

	lodash := got["pkg:npm/lodash@4.17.15"]
	if lodash.Latest.State != StateOK || lodash.Latest.Value != "4.17.21" || lodash.Distance != DistancePatch {
		t.Errorf("lodash latest = %+v distance %s, want 4.17.21 patch (default version, beta ignored)", lodash.Latest, lodash.Distance)
	}
	if lodash.Release.Value != ReleaseOK || lodash.Release.Detail[DetailPublishedAt] != "2019-07-19T02:28:46Z" {
		t.Errorf("lodash release = %+v", lodash.Release)
	}

	req := got["pkg:npm/request@2.88.2"]
	if req.Release.Value != ReleaseDeprecated || req.Release.Detail[DetailDeprecatedReason] == "" {
		t.Errorf("request must be deprecated with reason, got %+v", req.Release)
	}
	if req.Distance != DistanceCurrent {
		t.Errorf("request is the default version, distance = %s", req.Distance)
	}

	missing := got["pkg:npm/no-such-package-xyz@1.0.0"]
	if missing.Latest.State != StateNotFound {
		t.Errorf("unknown package must be not_found, got %+v", missing.Latest)
	}

	py := got["pkg:generic/python@3.12.4"]
	if py.EOL.Value != EOLSecurityOnly || py.EOLCycle != "3.12" || py.EOL.Detail[DetailEOLDate] != "2028-10-31" {
		t.Errorf("python eol = %+v cycle %q", py.EOL, py.EOLCycle)
	}
	if py.Latest.State != StateNotEvaluated || py.Latest.Reason != ReasonUnsupported {
		t.Errorf("generic/python has no deps.dev system, latest = %+v", py.Latest)
	}

	deb12 := got["pkg:deb/debian/openssl@3.0.11-1~deb12u1?arch=amd64&distro=debian-12.7"]
	if deb12.EOLProduct != "debian" || deb12.EOLCycle != "12" || deb12.EOL.Value != EOLSupported {
		t.Errorf("debian 12 package eol = %+v %s@%s", deb12.EOL, deb12.EOLProduct, deb12.EOLCycle)
	}
	deb10 := got["pkg:deb/debian/zlib1g@1.2.11?distro=debian-10"]
	if deb10.EOL.Value != EOLEnded {
		t.Errorf("debian 10 package must be eol, got %+v", deb10.EOL)
	}

	alpine := got["pkg:apk/alpine/musl@1.2.4-r2?distro=alpine-3.19.1"]
	if alpine.EOL.State != StateNotFound {
		t.Errorf("product unknown to the source must be not_found, got %+v", alpine.EOL)
	}

	gh := got["pkg:github/actions/checkout@v4"]
	if gh.EOL.State != StateNotEvaluated || gh.EOL.Reason != ReasonNoMapping {
		t.Errorf("unmapped package eol = %+v", gh.EOL)
	}
}

func TestRefreshSkipsFreshFactsAndRetriesTransientFailures(t *testing.T) {
	u := newFakeUpstream(t)
	store := NewMemoryStore()
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	purls := []string{"pkg:npm/lodash@4.17.15"}

	// The first request fails twice with 503 and then succeeds: retried
	// within the same refresh, nothing guessed.
	u.failNext.Store(2)
	e := newTestEngine(t, u, store, now, false)
	if _, err := e.Refresh(context.Background(), purls); err != nil {
		t.Fatal(err)
	}
	rows, _ := e.Evaluate(context.Background(), purls)
	if rows[0].Latest.State != StateOK {
		t.Fatalf("503 twice then 200 must resolve, got %+v", rows[0].Latest)
	}

	// Second run an hour later: fresh, no request.
	before := u.requests.Load()
	e2 := newTestEngine(t, u, store, now.Add(time.Hour), false)
	rep, _ := e2.Refresh(context.Background(), purls)
	if u.requests.Load() != before || rep.Sources[0].SkippedFresh != 1 {
		t.Errorf("fresh facts were fetched again (requests %d -> %d, report %+v)", before, u.requests.Load(), rep.Sources[0])
	}

	// Two days later the latest fact expired: fetched again.
	e3 := newTestEngine(t, u, store, now.Add(48*time.Hour), false)
	if _, err := e3.Refresh(context.Background(), purls); err != nil {
		t.Fatal(err)
	}
	if u.requests.Load() == before {
		t.Error("expired fact was not refreshed")
	}
}

func TestFailuresAreNeverCached(t *testing.T) {
	u := newFakeUpstream(t)
	store := NewMemoryStore()
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	purls := []string{"pkg:npm/lodash@4.17.15"}

	u.failNext.Store(100) // the source is down for the whole run
	e := newTestEngine(t, u, store, now, false)
	rep, err := e.Refresh(context.Background(), purls)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Saved != 0 {
		t.Fatalf("a failed lookup was stored: %+v", rep)
	}
	rows, _ := e.Evaluate(context.Background(), purls)
	if rows[0].Latest.State != StateNotEvaluated || rows[0].Distance != DistanceUnknown {
		t.Fatalf("failed source must read as not evaluated, got %+v", rows[0].Latest)
	}

	// The source recovers: the next run asks again and succeeds (#481).
	u.failNext.Store(0)
	e2 := newTestEngine(t, u, store, now.Add(time.Minute), false)
	if _, err := e2.Refresh(context.Background(), purls); err != nil {
		t.Fatal(err)
	}
	rows, _ = e2.Evaluate(context.Background(), purls)
	if rows[0].Latest.State != StateOK {
		t.Fatalf("recovered source not asked again: %+v", rows[0].Latest)
	}
}

func TestBreakerStopsHammeringADeadSource(t *testing.T) {
	u := newFakeUpstream(t)
	u.failNext.Store(1 << 30)
	e := newTestEngine(t, u, NewMemoryStore(), time.Now(), false)
	var purls []string
	for i := 0; i < 50; i++ {
		purls = append(purls, "pkg:npm/pkg-"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+"@1.0.0")
	}
	if _, err := e.Refresh(context.Background(), purls); err != nil {
		t.Fatal(err)
	}
	// 5 failed lookups x 4 attempts trip the breaker; a few in-flight
	// workers may add one more round, but never 50 x 4.
	if n := u.requests.Load(); n > 40 {
		t.Fatalf("dead source was asked %d times", n)
	}
}

func TestOfflineNeverCallsASource(t *testing.T) {
	u := newFakeUpstream(t)
	e := newTestEngine(t, u, NewMemoryStore(), time.Now(), true)
	rep, err := e.Refresh(context.Background(), testPURLs)
	if err != nil {
		t.Fatal(err)
	}
	if u.requests.Load() != 0 || rep.Saved != 0 {
		t.Fatalf("offline refresh made %d requests", u.requests.Load())
	}
	rows, _ := e.Evaluate(context.Background(), testPURLs)
	for _, r := range rows {
		if r.Latest.State == StateOK || r.EOL.State == StateOK {
			t.Fatalf("offline evaluation invented a fact: %+v", r)
		}
	}
}

func TestMaxPackagesBudget(t *testing.T) {
	u := newFakeUpstream(t)
	e := newTestEngine(t, u, NewMemoryStore(), time.Now(), false)
	e.opt.MaxPackages = 1
	rep, err := e.Refresh(context.Background(), []string{"pkg:npm/lodash@4.17.15", "pkg:npm/request@2.88.2"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sources[0].Asked != 1 || rep.Sources[0].SkippedBudget != 1 {
		t.Fatalf("budget not applied: %+v", rep.Sources[0])
	}
}

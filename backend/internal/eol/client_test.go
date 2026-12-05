package eol

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLookupCycleStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/products/go/" {
			t.Errorf("request path = %q, want /api/v1/products/go/", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"result":{"releases":[
			{"name":"1.24","isEol":true,"isMaintained":false,"eolFrom":"2026-02-10","latest":{"name":"1.24.13"}},
			{"name":"1.26","isEol":false,"isEoas":false,"isMaintained":true,"latest":{"name":"1.26.11"}},
			{"name":"22","isEol":false,"isEoas":true,"eoasFrom":"2025-10-21","eolFrom":"2027-04-30","isMaintained":true,"latest":{"name":"22.23.5"}},
			{"name":"1.23","isEol":false,"isEoas":true,"isEoes":true,"isMaintained":false},
			{"name":"1.25","isEol":false,"isMaintained":false,"latest":{"name":"1.25.14"}}
		]}}`))
	}))
	defer srv.Close()

	c := NewClientWithBaseURL(srv.URL)
	for _, tc := range []struct {
		cycle string
		want  string
	}{
		{"1.24", "eol"},
		{"1.26", "supported"},
		{"22", "security-only"},
		{"1.23", "unknown"},
		{"1.25", "unknown"},
	} {
		fact, err := c.Lookup(context.Background(), "go", tc.cycle)
		if err != nil {
			t.Fatalf("Lookup(%q): %v", tc.cycle, err)
		}
		if fact.Status != tc.want || fact.Source != "endoflife.date" || fact.FetchedAt.IsZero() {
			t.Errorf("Lookup(%q) = %+v, want status %q with provenance", tc.cycle, fact, tc.want)
		}
		if tc.cycle == "22" && (fact.EOASDate != "2025-10-21" || fact.EOLDate != "2027-04-30") {
			t.Errorf("security-only dates = EOAS %q / EOL %q, want source dates", fact.EOASDate, fact.EOLDate)
		}
	}
}

func TestLookupDistinguishesMissingCycleFromSourceFailure(t *testing.T) {
	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"releases":[{"name":"1.26"}]}}`))
	}))
	defer missing.Close()
	_, err := NewClientWithBaseURL(missing.URL).Lookup(context.Background(), "go", "9.99")
	if !errors.Is(err, ErrCycleNotFound) {
		t.Fatalf("missing cycle error = %v, want ErrCycleNotFound", err)
	}

	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unavailable.Close()
	_, err = NewClientWithBaseURL(unavailable.URL).Lookup(context.Background(), "go", "1.26")
	if err == nil || errors.Is(err, ErrCycleNotFound) || errors.Is(err, ErrProductNotFound) {
		t.Fatalf("HTTP 503 error = %v, want a transient source error", err)
	}
}

func TestMapPURLToProductCycle(t *testing.T) {
	for _, tc := range []struct {
		purl, product, cycle string
		want                 bool
	}{
		{"pkg:golang/stdlib@1.24.1", "go", "1.24", true},
		{"pkg:golang/stdlib@go1.26.2", "go", "1.26", true},
		{"pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64&distro=alpine-3.20.3", "alpine", "3.20", true},
		{"pkg:oci/alpine@sha256:abc?tag=3.21", "alpine", "3.21", true},
		{"pkg:apk/alpine/@1.0?distro=alpine-3.21", "", "", false},
		{"pkg:npm/alpine@3.21.0", "", "", false},
		{"pkg:apk/alpine/busybox@1.0?distro=unknown-3.20", "", "", false},
		{"pkg:golang/stdlib@unknown", "", "", false},
	} {
		product, cycle, ok := MapPURLToProductCycle(tc.purl)
		if ok != tc.want || product != tc.product || cycle != tc.cycle {
			t.Errorf("MapPURLToProductCycle(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.purl, product, cycle, ok, tc.product, tc.cycle, tc.want)
		}
	}
}

func TestLookupRejectsUnsafePathParts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("invalid product/cycle must not make a request")
	}))
	defer srv.Close()

	for _, tc := range [][2]string{{"../go", "1.24"}, {"go", "../../etc"}} {
		if _, err := NewClientWithBaseURL(srv.URL).Lookup(context.Background(), tc[0], tc[1]); err == nil {
			t.Errorf("Lookup(%q, %q) unexpectedly succeeded", tc[0], tc[1])
		}
	}
}

func TestLookupRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"result":{"releases":[{"name":"1.24","isEol":true}]},"padding":"` + strings.Repeat("x", maxResponse) + `"}`))
	}))
	defer server.Close()

	if _, err := NewClientWithBaseURL(server.URL).Lookup(context.Background(), "go", "1.24"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized response error = %v, want response size error", err)
	}
}

package main

import (
	"context"
	"errors"
	"testing"

	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
	"github.com/seebom-labs/bomhort/backend/internal/eol"
)

type fakeSource struct {
	versions map[string]string
	errors   map[string]error
	calls    map[string]int
}

func (f *fakeSource) LatestStableVersion(_ context.Context, pv depsdev.PackageVersion) (string, error) {
	key := pv.System + ":" + pv.Name
	f.calls[key]++
	return f.versions[key], f.errors[key]
}

type fakeLifecycleSource struct {
	facts map[string]eol.Fact
	errs  map[string]error
	calls map[string]int
}

func (f *fakeLifecycleSource) Lookup(_ context.Context, product, cycle string) (eol.Fact, error) {
	key := product + ":" + cycle
	f.calls[key]++
	return f.facts[key], f.errs[key]
}

func TestEvaluateDedupeAndKeepFailuresNotEvaluated(t *testing.T) {
	source := &fakeSource{
		versions: map[string]string{"NPM:widget": "3.0.0"},
		errors:   map[string]error{"NPM:offline": errors.New("connection refused")},
		calls:    make(map[string]int),
	}
	inputs := []packageInput{
		{Name: "widget", Version: "1.0.0", PURL: "pkg:npm/widget@1.0.0"},
		{Name: "widget", Version: "2.9.0", PURL: "pkg:npm/widget@2.9.0"},
		{Name: "offline", Version: "1.0.0", PURL: "pkg:npm/offline@1.0.0"},
		{Name: "unmapped", Version: "1.0.0", PURL: "pkg:generic/unmapped@1.0.0"},
	}

	got := evaluate(context.Background(), source, inputs, 10, "2026-12-05T00:00:00Z")
	if len(got) != len(inputs) {
		t.Fatalf("got %d results, want %d", len(got), len(inputs))
	}
	if got[0].Status != "outdated" || got[0].Distance != "major" || got[0].LatestVersion != "3.0.0" {
		t.Errorf("first result = %+v, want major outdated", got[0])
	}
	if got[1].Status != "outdated" || got[1].Distance != "major" {
		t.Errorf("second result = %+v, want major outdated", got[1])
	}
	if source.calls["NPM:widget"] != 1 {
		t.Errorf("widget source lookups = %d, want one shared lookup", source.calls["NPM:widget"])
	}
	if got[2].Status != "not_evaluated" || got[2].LatestVersion != "" || got[2].Note == "" {
		t.Errorf("failed source result = %+v, want explicit not_evaluated", got[2])
	}
	if got[3].Status != "not_evaluated" || got[3].Source != "" {
		t.Errorf("unmapped result = %+v, want not_evaluated without source provenance", got[3])
	}
	if summary := summarize(got); summary.OutdatedMajor != 2 || summary.NotEvaluated != 2 {
		t.Errorf("summary = %+v, want 2 major outdated and 2 not evaluated", summary)
	}
}

func TestEvaluateRespectsPrototypeRequestLimit(t *testing.T) {
	source := &fakeSource{
		versions: map[string]string{"NPM:first": "1.0.0"},
		calls:    make(map[string]int),
	}
	inputs := []packageInput{
		{Name: "first", Version: "1.0.0", PURL: "pkg:npm/first@1.0.0"},
		{Name: "second", Version: "1.0.0", PURL: "pkg:npm/second@1.0.0"},
	}

	got := evaluate(context.Background(), source, inputs, 1, "2026-12-05T00:00:00Z")
	if got[0].Status != "current" {
		t.Errorf("first result status = %q, want current", got[0].Status)
	}
	if got[1].Status != "not_evaluated" || got[1].Source != "" || got[1].Note != "prototype lookup limit reached" {
		t.Errorf("limited result = %+v, want explicit not_evaluated", got[1])
	}
	if len(source.calls) != 1 {
		t.Errorf("source lookups = %d, want 1", len(source.calls))
	}
}

func TestEvaluateLifecycleUsesExplicitMappingsAndDeduplicates(t *testing.T) {
	source := &fakeLifecycleSource{
		facts: map[string]eol.Fact{
			"alpine:3.21": {Product: "alpine", Cycle: "3.21", Status: "eol", Source: "endoflife.date"},
			"go:1.24":     {Product: "go", Cycle: "1.24", Status: "eol", Source: "endoflife.date"},
		},
		errs:  make(map[string]error),
		calls: make(map[string]int),
	}
	inputs := []packageInput{
		{Name: "busybox", PURL: "pkg:apk/alpine/busybox@1.36.1-r29?arch=x86_64&distro=alpine-3.21"},
		{Name: "certificates", PURL: "pkg:apk/alpine/ca-certificates@2025-r0?arch=noarch&distro=alpine-3.21"},
		{Name: "Go", Version: "go1.24.1", PURL: "pkg:golang/stdlib@1.24.1"},
		{Name: "unmapped", PURL: "pkg:npm/alpine@3.21.0"},
	}

	got := evaluateLifecycle(context.Background(), source, inputs, 10)
	if len(got) != 3 {
		t.Fatalf("got %d lifecycle results, want 3", len(got))
	}
	if source.calls["alpine:3.21"] != 1 || source.calls["go:1.24"] != 1 {
		t.Errorf("lifecycle lookup calls = %v, want one call per distinct product/cycle", source.calls)
	}
	if got[0].Status != "eol" || got[1].Status != "eol" || got[2].Status != "eol" {
		t.Errorf("lifecycle statuses = %q, %q, %q; want all eol", got[0].Status, got[1].Status, got[2].Status)
	}
	if summary := summarizeLifecycle(got); summary.Mapped != 3 || summary.EOL != 3 {
		t.Errorf("lifecycle summary = %+v, want 3 mapped EOL packages", summary)
	}
}

func TestEvaluateLifecycleKeepsSourceFailureNotEvaluated(t *testing.T) {
	source := &fakeLifecycleSource{
		facts: make(map[string]eol.Fact),
		errs:  map[string]error{"go:1.24": errors.New("connection refused")},
		calls: make(map[string]int),
	}
	inputs := []packageInput{{Name: "Go", PURL: "pkg:golang/stdlib@1.24.1"}}
	got := evaluateLifecycle(context.Background(), source, inputs, 10)
	if len(got) != 1 || got[0].Status != "not_evaluated" || got[0].Note == "" {
		t.Fatalf("lifecycle result = %+v, want explicit not_evaluated", got)
	}
}

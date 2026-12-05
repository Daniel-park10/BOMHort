// Command enrichment-prototype demonstrates the #509 outdated-version and
// #510 lifecycle signals against one local SBOM. It is an exploratory tool,
// not part of BOMHort's production services or API.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/seebom-labs/bomhort/backend/internal/depsdev"
	"github.com/seebom-labs/bomhort/backend/internal/eol"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
)

const sourceName = "deps.dev"

type versionSource interface {
	LatestStableVersion(context.Context, depsdev.PackageVersion) (string, error)
}

type lifecycleSource interface {
	Lookup(context.Context, string, string) (eol.Fact, error)
}

type packageInput struct {
	Name    string `json:"name"`
	Version string `json:"current_version"`
	PURL    string `json:"purl"`
}

type packageResult struct {
	Name           string `json:"name"`
	PURL           string `json:"purl"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	Status         string `json:"status"`
	Distance       string `json:"distance"`
	Source         string `json:"source,omitempty"`
	EvaluatedAt    string `json:"evaluated_at,omitempty"`
	Note           string `json:"note,omitempty"`
}

type report struct {
	Mode             string            `json:"mode"`
	SBOM             string            `json:"sbom"`
	Sources          []string          `json:"sources"`
	EvaluatedAt      string            `json:"evaluated_at"`
	Disclaimer       string            `json:"disclaimer"`
	Summary          reportSummary     `json:"summary"`
	Packages         []packageResult   `json:"packages"`
	Lifecycle        []lifecycleResult `json:"lifecycle,omitempty"`
	LifecycleSummary lifecycleSummary  `json:"lifecycle_summary"`
}

type reportSummary struct {
	Total         int `json:"total"`
	Current       int `json:"current"`
	OutdatedPatch int `json:"outdated_patch"`
	OutdatedMinor int `json:"outdated_minor"`
	OutdatedMajor int `json:"outdated_major"`
	NotEvaluated  int `json:"not_evaluated"`
}

type lifecycleResult struct {
	Name      string `json:"name"`
	PURL      string `json:"purl"`
	Product   string `json:"product"`
	Cycle     string `json:"cycle"`
	Status    string `json:"status"`
	EOASDate  string `json:"end_of_active_support_date,omitempty"`
	EOLDate   string `json:"eol_date,omitempty"`
	Latest    string `json:"latest_version,omitempty"`
	Source    string `json:"source,omitempty"`
	FetchedAt string `json:"fetched_at,omitempty"`
	Note      string `json:"note,omitempty"`
}

type lifecycleSummary struct {
	Mapped       int `json:"mapped"`
	Supported    int `json:"supported"`
	SecurityOnly int `json:"security_only"`
	EOL          int `json:"eol"`
	Unknown      int `json:"unknown"`
	NotFound     int `json:"not_found"`
	NotEvaluated int `json:"not_evaluated"`
}

type cachedLookup struct {
	latest string
	err    error
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("enrichment-prototype", flag.ContinueOnError)
	flags.SetOutput(stderr)
	sbomPath := flags.String("sbom", "", "path to an SPDX or CycloneDX JSON SBOM")
	maxPackages := flags.Int("max-packages", 50, "maximum distinct package lookups to deps.dev")
	timeout := flags.Duration("timeout", 2*time.Minute, "overall lookup timeout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *sbomPath == "" {
		return errors.New("provide -sbom <path>")
	}
	if *maxPackages < 1 {
		return errors.New("-max-packages must be greater than zero")
	}
	if *timeout <= 0 {
		return errors.New("-timeout must be greater than zero")
	}

	data, err := os.ReadFile(*sbomPath)
	if err != nil {
		return fmt.Errorf("read SBOM: %w", err)
	}
	parsed, err := sbom.Parse(bytes.NewReader(data), *sbomPath, "")
	if err != nil {
		return fmt.Errorf("parse SBOM: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	evaluatedAt := time.Now().UTC().Format(time.RFC3339)
	results := evaluate(ctx, depsdev.NewResolver(), packageInputs(parsed), *maxPackages, evaluatedAt)
	lifecycle := evaluateLifecycle(ctx, eol.NewClient(), packageInputs(parsed), *maxPackages)
	r := report{
		Mode:             "prototype",
		SBOM:             filepath.Clean(*sbomPath),
		Sources:          []string{sourceName, "endoflife.date"},
		EvaluatedAt:      evaluatedAt,
		Disclaimer:       "Live #509/#510 source-layer demo only: deduplicates lookups within this SBOM; no persistent cache, retries, ClickHouse, API, or UI integration.",
		Summary:          summarize(results),
		Packages:         results,
		Lifecycle:        lifecycle,
		LifecycleSummary: summarizeLifecycle(lifecycle),
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(r); err != nil {
		return fmt.Errorf("write prototype report: %w", err)
	}
	return nil
}

func packageInputs(parsed *sbom.ParseResult) []packageInput {
	inputs := make([]packageInput, 0, len(parsed.Packages.PackageNames))
	for i, name := range parsed.Packages.PackageNames {
		var version, purl string
		if i < len(parsed.Packages.PackageVersions) {
			version = parsed.Packages.PackageVersions[i]
		}
		if i < len(parsed.Packages.PackagePURLs) {
			purl = parsed.Packages.PackagePURLs[i]
		}
		inputs = append(inputs, packageInput{Name: name, Version: version, PURL: purl})
	}
	return inputs
}

func evaluate(ctx context.Context, source versionSource, inputs []packageInput, maxPackages int, evaluatedAt string) []packageResult {
	results := make([]packageResult, 0, len(inputs))
	lookups := make(map[string]cachedLookup)
	requests := 0
	for _, input := range inputs {
		result := packageResult{
			Name:           input.Name,
			PURL:           input.PURL,
			CurrentVersion: input.Version,
			Status:         "not_evaluated",
			Distance:       "unknown",
		}
		pv, ok := depsdev.ExtractPackageVersion(input.PURL)
		if !ok {
			result.Note = "missing, unsupported, or unparseable PURL/version"
			results = append(results, result)
			continue
		}
		result.Source = sourceName
		result.EvaluatedAt = evaluatedAt
		key := pv.System + ":" + pv.Name
		lookup, found := lookups[key]
		if !found {
			if requests >= maxPackages {
				result.Source = ""
				result.EvaluatedAt = ""
				result.Note = "prototype lookup limit reached"
				results = append(results, result)
				continue
			}
			requests++
			lookup.latest, lookup.err = source.LatestStableVersion(ctx, pv)
			lookups[key] = lookup
		}
		if lookup.err != nil {
			result.Note = "source did not provide a comparable version: " + lookup.err.Error()
			results = append(results, result)
			continue
		}
		comparison := depsdev.CompareVersionDistance(input.Version, lookup.latest)
		result.LatestVersion = lookup.latest
		result.Status = comparison.Status
		result.Distance = distanceName(comparison.Distance)
		if result.Status == "unknown" {
			result.Status = "not_evaluated"
			result.Note = "version scheme is not supported by the prototype comparator"
		}
		results = append(results, result)
	}
	return results
}

func distanceName(distance depsdev.VersionDistance) string {
	switch distance {
	case depsdev.DistanceCurrent:
		return "current"
	case depsdev.DistancePatch:
		return "patch"
	case depsdev.DistanceMinor:
		return "minor"
	case depsdev.DistanceMajor:
		return "major"
	default:
		return "unknown"
	}
}

func summarize(results []packageResult) reportSummary {
	summary := reportSummary{Total: len(results)}
	for _, result := range results {
		switch {
		case result.Status == "current":
			summary.Current++
		case result.Status == "outdated" && result.Distance == "patch":
			summary.OutdatedPatch++
		case result.Status == "outdated" && result.Distance == "minor":
			summary.OutdatedMinor++
		case result.Status == "outdated" && result.Distance == "major":
			summary.OutdatedMajor++
		default:
			summary.NotEvaluated++
		}
	}
	return summary
}

func evaluateLifecycle(ctx context.Context, source lifecycleSource, inputs []packageInput, maxLookups int) []lifecycleResult {
	results := make([]lifecycleResult, 0)
	cache := make(map[string]lifecycleResult)
	requests := 0
	for _, input := range inputs {
		product, cycle, ok := eol.MapPURLToProductCycle(input.PURL)
		if !ok {
			continue
		}
		key := product + ":" + cycle
		if cached, found := cache[key]; found {
			cached.Name = input.Name
			cached.PURL = input.PURL
			results = append(results, cached)
			continue
		}
		result := lifecycleResult{
			Name:    input.Name,
			PURL:    input.PURL,
			Product: product,
			Cycle:   cycle,
			Status:  "not_evaluated",
			Source:  "endoflife.date",
		}
		if requests >= maxLookups {
			result.Source = ""
			result.Note = "prototype lookup limit reached"
			results = append(results, result)
			continue
		}
		requests++
		fact, err := source.Lookup(ctx, product, cycle)
		if err != nil {
			if errors.Is(err, eol.ErrProductNotFound) || errors.Is(err, eol.ErrCycleNotFound) {
				result.Status = "not_found"
			} else {
				result.Note = "source unavailable or invalid: " + err.Error()
			}
		} else {
			result.Status = fact.Status
			result.EOASDate = fact.EOASDate
			result.EOLDate = fact.EOLDate
			result.Latest = fact.Latest
			result.Source = fact.Source
			result.FetchedAt = fact.FetchedAt.Format(time.RFC3339)
			if fact.Status == "unknown" {
				result.Note = "source does not provide enough detail to infer a support state"
			}
		}
		cache[key] = result
		results = append(results, result)
	}
	return results
}

func summarizeLifecycle(results []lifecycleResult) lifecycleSummary {
	summary := lifecycleSummary{Mapped: len(results)}
	for _, result := range results {
		switch result.Status {
		case "supported":
			summary.Supported++
		case "security-only":
			summary.SecurityOnly++
		case "eol":
			summary.EOL++
		case "unknown":
			summary.Unknown++
		case "not_found":
			summary.NotFound++
		default:
			summary.NotEvaluated++
		}
	}
	return summary
}

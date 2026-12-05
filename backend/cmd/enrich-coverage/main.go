// enrich-coverage measures how much the dependency-intelligence sources
// know about a set of real SBOMs, before anyone turns them on for a fleet.
//
// It parses every SBOM under -dir with BOMHort's own parser, asks deps.dev
// and endoflife.date exactly like the cve-refresher would (same rate limits,
// retries and breaker, an in-memory store instead of ClickHouse) and prints
// per ecosystem how many packages got a definite answer, how many the source
// does not know, and how many could not be evaluated. It is a developer and
// operator tool; it is not shipped as an image.
//
//	go run ./cmd/enrich-coverage -dir ../sboms
//	go run ./cmd/enrich-coverage -dir ./corpus -json coverage.json
package main

import (
	"context"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/enrich"
	"github.com/seebom-labs/bomhort/backend/internal/sbom"
)

type ecoStats struct {
	Ecosystem    string         `json:"ecosystem"`
	Packages     int            `json:"packages"`
	Latest       map[string]int `json:"latest"`
	Distance     map[string]int `json:"distance"`
	Release      map[string]int `json:"release"`
	Deprecated   int            `json:"deprecated"`
	NoVersion    int            `json:"no_exact_version"`
	EOLMapped    int            `json:"eol_mapped"`
	EOLEvaluated int            `json:"eol_evaluated"`
}

type report struct {
	GeneratedAt string                `json:"generated_at"`
	SBOMs       int                   `json:"sboms"`
	ParseErrors int                   `json:"parse_errors"`
	PURLs       int                   `json:"distinct_purls"`
	Ecosystems  []*ecoStats           `json:"ecosystems"`
	EOL         map[string]int        `json:"eol_cycles"` // "debian@10 (eol)" -> packages
	Sources     []enrich.SourceReport `json:"sources"`
	Elapsed     string                `json:"elapsed"`
}

func main() {
	dir := flag.String("dir", "", "directory with SBOM files (searched recursively)")
	offline := flag.Bool("offline", false, "do not call any source")
	maxPkgs := flag.Int("max-packages", 0, "bound deps.dev lookups (0 = all)")
	jsonOut := flag.String("json", "", "also write the report as JSON to this file")
	depsdevURL := flag.String("depsdev-url", "", "deps.dev mirror (default public API)")
	eolURL := flag.String("eol-url", "", "endoflife.date mirror (default public site)")
	rules := flag.String("eol-rules", "", "extra EOL product rules (JSON)")
	timeout := flag.Duration("timeout", 30*time.Minute, "overall time budget")
	flag.Parse()
	if *dir == "" {
		flag.Usage()
		os.Exit(2)
	}

	started := time.Now()
	purlSet := map[string]bool{}
	rep := report{GeneratedAt: started.UTC().Format(time.RFC3339), EOL: map[string]int{}}
	err := filepath.WalkDir(*dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".json") {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		res, err := sbom.Parse(f, filepath.Base(path), "")
		if err != nil || res == nil || res.SBOM.SPDXVersion == "" {
			rep.ParseErrors++
			return nil
		}
		rep.SBOMs++
		for _, p := range res.Packages.PackagePURLs {
			if p != "" {
				purlSet[p] = true
			}
		}
		return nil
	})
	if err != nil {
		log.Fatalf("walk %s: %v", *dir, err)
	}
	purls := make([]string, 0, len(purlSet))
	for p := range purlSet {
		purls = append(purls, p)
	}
	sort.Strings(purls)
	rep.PURLs = len(purls)

	mapper, err := enrich.NewEOLMapper(*rules)
	if err != nil {
		log.Fatal(err)
	}
	opt := enrich.Options{Mapper: mapper, Offline: *offline, MaxPackages: *maxPkgs}
	opt.DepsDev = enrich.NewDepsDevSource(*depsdevURL)
	opt.EOL = enrich.NewEOLSource(*eolURL)
	engine := enrich.NewEngine(enrich.NewMemoryStore(), opt)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	refresh, err := engine.Refresh(ctx, purls)
	if err != nil {
		log.Printf("refresh stopped early: %v (reporting what was fetched)", err)
	}
	rep.Sources = refresh.Sources
	intel, err := engine.Evaluate(context.Background(), purls)
	if err != nil {
		log.Fatal(err)
	}

	byEco := map[string]*ecoStats{}
	for _, pi := range intel {
		eco := ecosystem(pi.PURL)
		s, ok := byEco[eco]
		if !ok {
			s = &ecoStats{Ecosystem: eco, Latest: map[string]int{}, Distance: map[string]int{}, Release: map[string]int{}}
			byEco[eco] = s
		}
		s.Packages++
		s.Latest[string(pi.Latest.State)]++
		if pi.Latest.Reason == enrich.ReasonNoVersion {
			s.NoVersion++
		}
		if pi.Latest.State == enrich.StateOK {
			s.Distance[pi.Distance.String()]++
		}
		s.Release[string(pi.Release.State)]++
		if pi.Release.Value == enrich.ReleaseDeprecated {
			s.Deprecated++
		}
		if pi.EOLProduct != "" {
			s.EOLMapped++
			if pi.EOL.State == enrich.StateOK {
				s.EOLEvaluated++
				rep.EOL[fmt.Sprintf("%s@%s (%s)", pi.EOLProduct, pi.EOLCycle, pi.EOL.Value)]++
			}
		}
	}
	for _, s := range byEco {
		rep.Ecosystems = append(rep.Ecosystems, s)
	}
	sort.Slice(rep.Ecosystems, func(i, j int) bool { return rep.Ecosystems[i].Packages > rep.Ecosystems[j].Packages })
	rep.Elapsed = time.Since(started).Round(time.Second).String()

	printMarkdown(rep)
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil {
			log.Fatal(err)
		}
	}
}

func ecosystem(purl string) string {
	rest := strings.TrimPrefix(purl, "pkg:")
	t, _, _ := strings.Cut(rest, "/")
	return strings.ToLower(t)
}

func pct(n, total int) string {
	if total == 0 {
		return "-"
	}
	return fmt.Sprintf("%d (%.0f%%)", n, 100*float64(n)/float64(total))
}

func printMarkdown(r report) {
	fmt.Printf("SBOMs: %d (unparsable %d), distinct PURLs: %d, took %s\n\n", r.SBOMs, r.ParseErrors, r.PURLs, r.Elapsed)
	fmt.Println("| Ecosystem | Packages | Latest known | Unknown to source | Not evaluated | of which no exact version | Major behind | Deprecated | EOL mapped |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, s := range r.Ecosystems {
		fmt.Printf("| %s | %d | %s | %s | %s | %d | %d | %d | %s |\n", s.Ecosystem, s.Packages,
			pct(s.Latest["ok"], s.Packages), pct(s.Latest["not_found"], s.Packages), pct(s.Latest["not_evaluated"], s.Packages),
			s.NoVersion, s.Distance["major"], s.Deprecated, pct(s.EOLMapped, s.Packages))
	}
	if len(r.EOL) > 0 {
		fmt.Println("\n| Product cycle (status) | Packages |\n|---|---:|")
		keys := make([]string, 0, len(r.EOL))
		for k := range r.EOL {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("| %s | %d |\n", k, r.EOL[k])
		}
	}
	fmt.Println()
	for _, s := range r.Sources {
		fmt.Printf("%s: asked %d, requests %d, failed %d, states %v\n", s.Source, s.Asked, s.Requests, s.Failures, s.States)
	}
}

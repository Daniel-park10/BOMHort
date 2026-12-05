---
title: "Dependency Intelligence"
linkTitle: "Dependency Intelligence"
type: docs
weight: 8
description: >
  Outdated, deprecated and end-of-life components: the latest upstream version from deps.dev,
  deprecation and publication dates, and support lifecycles from endoflife.date.
---

A package can be free of known CVEs and still be a risk: three major versions behind,
deprecated by its maintainer, or running on a runtime or OS release that no longer gets
security fixes. None of that is a CVE, so the vulnerability views never show it. Dependency
intelligence adds three signals to every package BOMHort already knows:

| Signal | Question | Source | Issue |
|---|---|---|---|
| `latest_version` | Is a newer release out, and how far behind is this one? | deps.dev | #509 |
| `release` | When was this version published, is it deprecated? | deps.dev | #529 |
| `eol` | Does the runtime, framework or OS release still get fixes? | endoflife.date | #510 |

## How it works

```
cve-refresher (daily)                         api-gateway (every request)
──────────────────────                        ───────────────────────────
distinct PURLs of the fleet                   packages of one SBOM / the fleet
   │                                              │
   ├─ deps.dev  GetPackage, 1 call per package    │  read facts, no network
   │    → latest_version, release facts           │
   ├─ endoflife.date, 1 call per product          ├─ distance = installed vs latest
   │    → one eol fact per release cycle          ├─ cycle    = version placed in product cycles
   ▼                                              ▼
enrichment_facts (ClickHouse, one row per     /sboms/{id}/intelligence, /eol,
package / version / product cycle)            /enrichment/coverage, UI tab
```

* **One fact per subject, not per SBOM.** A thousand images that ship `lodash 4.17.15` share
  the same three rows. Nothing is copied onto `sbom_packages`, so a refresh shows on every SBOM
  at once and no re-ingest is needed.
* **Only definite answers are stored**: `ok` (the source answered) and `not_found` (the source
  answered and does not know the package). A timeout, a 5xx, a rate limit or offline mode is never
  stored; the next run asks again.
* **Everything else is `not_evaluated`**, with the reason: ecosystem not covered, no lifecycle
  mapping, not fetched yet, offline, source unavailable. The API and UI never show a package that
  could not be evaluated as "current" or "supported".
* **Provenance on every value**: source, state and fetch time are returned with each signal.

### Version distance

`current`, `patch`, `minor`, `major` or `unknown`. The latest version is the registry's default
release (npm's `latest` tag and its equivalents), so maintained backport lines are respected; the
greatest final release is used only when the registry marks none. Pre-releases are never "newer".
Versions that do not start with a number, distro versions with epochs, and an installed version
newer than the source's latest (a private build or pre-release) are `unknown`, not guessed.

### Lifecycle mapping

endoflife.date publishes lifecycles per product, not per package, so every package has to be
mapped to a product first. Two kinds of rules do that, built in and extendable:

* **Distro rules** map OS packages by their `distro` qualifier: every package of an image with
  `distro=debian-10` reads as Debian 10. One fact covers the whole image.
* **PURL rules** map runtimes, frameworks and base images by package key: `pkg:golang/stdlib`
  is Go, `pkg:npm/@angular/core` is Angular, `pkg:oci/python?tag=3.12-slim` is Python 3.12.

The cycle is the longest cycle name that equals the version or prefixes it at a dot or dash
(`3.12` for 3.12.4, `22` for 22.11.0, `22.04` for Ubuntu 22.04). A package without a rule is
not mapped; names are never matched loosely. Status: `eol`, `security-only` (active support
ended, security fixes continue), `supported`, or `unknown`.

Operators add rules in `EOL_PRODUCTS_FILE` (default `/data/config/eol-products.json`); they win
over the built-in ones:

```json
[
  {"purl": "pkg:maven/com.acme/acme-platform", "product": "acme-platform"},
  {"distro": "wolfi", "product": "wolfi"}
]
```

## Load on public services

| Source | Requests per run | Rate | Notes |
|---|---|---|---|
| deps.dev | one per distinct package whose facts are older than half their TTL | 10/s, burst 20 | no key; `ENRICH_MAX_PACKAGES` caps a run |
| endoflife.date | one per product in use | 2/s | no key, no documented limit |

Every source has bounded retries (exponential backoff, `Retry-After` honoured on 429/503) and a
breaker: after five failed lookups in a row the source is skipped for the rest of the run instead
of being hammered. Facts are refreshed once half of their lifetime has passed, so one failed
nightly run does not turn yesterday's answers into `not_evaluated`.

## Configuration (cve-refresher)

| Variable | Default | Helm (`cveRefresher.enrichment.*`) |
|---|---|---|
| `SKIP_ENRICHMENT` | `false` | `enabled` |
| `ENRICH_OFFLINE` | `false` | `offline` |
| `SKIP_LATEST_VERSION_RESOLVE` | `false` | `latestVersion` |
| `SKIP_EOL` | `false` | `eol` |
| `DEPSDEV_BASE_URL` | `https://api.deps.dev` | `depsDevUrl` |
| `EOL_BASE_URL` | `https://endoflife.date` | `eolUrl` |
| `EOL_PRODUCTS_FILE` | `/data/config/eol-products.json` | — |
| `ENRICH_MAX_PACKAGES` | `20000` | `maxPackages` |
| `ENRICH_TIMEOUT_MINUTES` | `30` | `timeoutMinutes` |
| `ENRICH_REFRESH_HOURS` | `24` | — (facts live twice as long) |

**Air-gapped installs**: point `DEPSDEV_BASE_URL` / `EOL_BASE_URL` at a mirror with the same
paths, or set `ENRICH_OFFLINE=true`. Offline, nothing is called and every package without a
stored fact says `offline mode`.

## Measuring coverage before turning it on

`cmd/enrich-coverage` runs the same code against a directory of SBOMs with an in-memory store
and prints, per ecosystem, how many packages got a definite answer:

```bash
cd backend
go run ./cmd/enrich-coverage -dir ../sboms -json coverage.json
```

`GET /api/v1/enrichment/coverage` reports the same numbers for what a running install stored.

## API

* [`GET /api/v1/sboms/{id}/intelligence`](../api-reference/#get-apiv1sbomsidintelligence)
* [`GET /api/v1/eol`](../api-reference/#get-apiv1eol)
* [`GET /api/v1/enrichment/coverage`](../api-reference/#get-apiv1enrichmentcoverage)

## Not in scope (yet)

* Registry checksum verification (#516) and build provenance (#529 second half).
* Yanked PyPI/crates.io releases: deps.dev reports deprecation, not yanking; a version the
  source does not list reads as `not_found` with reason "version not listed by the source".
* Policy: the signals are informational. A rule such as "nothing past end of life in
  production" belongs to the component policy (#517).
* Base-image attribution of inherited findings (#532).

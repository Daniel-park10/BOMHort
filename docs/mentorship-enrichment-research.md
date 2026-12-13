# Mentorship enrichment research (local draft)

**Research date:** 2026-12-05  
**Upstream revision checked:** `9764a26` (`main`, 2026-12-03)  
**Status:** local research for mentor review; not an approved design.

## Scope from the mentorship issues

- [#509: outdated components](https://github.com/seebom-labs/BOMHort/issues/509) asks for the upstream version and a conservative patch/minor/major distance.
- [#510: end of life](https://github.com/seebom-labs/BOMHort/issues/510) asks for support lifecycle facts for runtimes, base images and frameworks.
- [#516](https://github.com/seebom-labs/BOMHort/issues/516) is an optional checksum extension. The current parsers/model must be rechecked before relying on the issue's statement that checksums are retained.
- [#530](https://github.com/seebom-labs/BOMHort/issues/530) is already represented by the existing ClearlyDefined concluded-vs-declared license feature and user PR #615.

The issue pages are labelled `mentorship-reserved` and explicitly say not to open PRs. This branch is therefore for local exploration only.

## What the checkout already has

- `sbom_packages` stores package names, versions, PURLs and license data in parallel arrays.
- `internal/depsdev` already maps Go, npm, Maven, PyPI, Cargo and NuGet PURLs and calls deps.dev for license resolution.
- `cve-refresher` already reads distinct fleet PURLs once per run, making it a natural place for daily refresh work.
- `registry_license_cache` is license-specific and has no general fact status, source provenance or expiry field. Resolver cache plumbing is being consolidated around #489, but it does not yet provide the enrichment contract described by the mentorship.
- `/api/v1/stats/version-skew` compares versions across projects; it does not compare an installed version with its upstream release.
- There is no EOL client, EOL product mapping or EOL result in the current API/UI.

## Source survey and small-corpus coverage

### deps.dev

The current [deps.dev v3alpha API reference](https://docs.deps.dev/api/v3alpha/) documents `GetPackage`: it returns the available versions, `isDefault`, publication dates and deprecation metadata. It supports GO, RUBYGEMS, NPM, CARGO, MAVEN, PYPI and NUGET. The API also caps a version batch at 5,000 requests. The checkout already uses the v3 package/version endpoints; the package-list response is the useful source for latest-version lookup.

I queried exact versions from two small checked-in corpora using one versionbatch request per corpus. A “found” result means deps.dev recognized that exact version; it does not mean a newer version exists or that the whole ecosystem is covered.

| Corpus | SBOMs with PURLs | Unique PURLs | Eligible exact-version queries | Found by deps.dev |
|---|---:|---:|---:|---:|
| BOMHort bundled examples | 4 | 27 | 21 | 16 |
| CNCF `cncf/sbom` checkout | 2 | 23 | 16 | 5 |

The CNCF repository's `sbom/` directory is empty in this checkout; its two PURL-bearing files are tooling/fixture SBOMs. These figures are useful for exercising source handling, but too small and fixture-heavy to claim fleet-wide coverage. The research note should be extended with a larger real SBOM corpus before making a general coverage claim.

### endoflife.date

The issue's old `/api/<product>.json` endpoint is the v0 API. The [current API documentation](https://endoflife.date/docs/api) says v0 is deprecated. Product data is now available from `/api/v1/products/{product}/`; a response includes product identifiers and release cycles. A release cycle can carry `isEoas`, `isEol`, `isMaintained`, `eolFrom`, `latest`, and `isLts`.

Examples checked on 2026-12-05:

- Go `1.24` is marked EOL from 2026-02-10.
- Alpine `3.21` is marked EOL from 2026-11-01.
- Node.js `22` has left active support but remains maintained for security until 2027-04-30.
- Python `3.12` has left active support and remains maintained until 2028-10-31.

This shows why a single boolean is insufficient: EOL, active-support end and security-support end are separate facts. The API's product PURL identifiers can support exact matches for some runtimes and images, but not every SBOM representation (for example, `pkg:golang/stdlib` needs an explicit mapping to the Go lifecycle product). Unknown mappings must stay unknown rather than matching by a display-name substring.

## Proposed first design for mentor review

1. Use one enrichment fact contract: subject (PURL or product/cycle), signal, evaluation state, value, source, fetched time, expiry and a bounded failure reason. Keep `not_evaluated` distinct from `not_found`; a failed/offline source must never become “current” or “safe”.
2. Keep facts fleet-wide and keyed by distinct PURL or lifecycle product/cycle, not duplicated once per SBOM. API queries should retrieve facts only for the current page's PURLs. Measure ClickHouse bytes and query cost before choosing array columns instead.
3. Reuse deps.dev's package listing for the six supported ecosystems; use a strict semantic-version parser. Normalize Go `v` prefixes/pseudo-versions only when the base version is recoverable. Exclude pre-releases from “latest stable”. Unknown formats remain unknown.
4. Use endoflife.date v1 and explicit product mappings. Classify `isEol` as EOL, `isEoas` with continued maintenance as security-only, and `isMaintained` as supported. Do not infer an EOL cycle from an unrelated library's name.
5. Start with a 24-hour refresh for package versions and a daily EOL product refresh. Apply a per-source token bucket, bounded retries for transport/429/5xx errors, negative caching only for authoritative “not found”, and an explicit not-evaluated result for offline/disabled/unreachable sources. Keep a mirror URL setting for air-gapped deployments.
6. Implement the two required signals (#509 and #510) first. Defer the optional integrity/publication-status extension until the core model and source coverage have been reviewed.

The fact-store choice, TTLs, cycle mapping and UI placement are open for the two mentors to review; the numbers above are not a production coverage claim.

## Local environment note

Docker Desktop's installer downloaded and its SHA-256 checksum verified, but installation could not proceed. The Ubuntu-dev WSL distribution is WSL1; WSL2 cannot start because VirtualMachinePlatform is missing. The earlier feature-enable attempt failed with 0xC1900401. After explicit approval, DISM RestoreHealth ran and ended with 0x800f0915 (CBS_E_REPAIR_CONTENT_MISSING); it reported no reboot required. Windows is on Insider Experimental build 26340.10032; Windows Update offered same-channel build 26340.10147 (KB 5135630). A download attempt through the Windows Update COM helper made no progress and was cancelled; the update was not installed and no Lenovo firmware/driver update was selected. The Settings app exposed no targetable window to continue through its UI. The Docker CLI exists in Ubuntu, but there is no daemon, so Compose/e2e remain blocked. C: currently has about 98 GB free.

## Local prototype

The working tree has a runnable #509/#510 source-layer prototype. `backend/examples/enrichment-prototype` parses a real checked-in SPDX/CycloneDX fixture with BOMHort's parser, asks deps.dev for the latest strict stable SemVer, and asks endoflife.date v1 for explicitly mapped lifecycle facts. It reports source, timestamps, current/latest versions, coarse distance, EOL status and `not_evaluated`/`not_found` outcomes as JSON. It rate-limits source calls and deduplicates repeated package/product-cycle lookups within one SBOM run.

Current EOL mappings are intentionally narrow: `pkg:golang/stdlib` → Go, and Alpine APK/OCI PURLs only when the PURL contains an explicit Alpine distro or image tag. It does not guess from display names. endoflife.date's `isEoas` is treated as `security-only`; `isEol` as `eol`; `isMaintained` as `supported` only when the source does not mark end of active support. An absent or ambiguous state stays `unknown`.

The version comparator accepts strict stable SemVer and a leading `v`; Go pseudo-versions and ecosystem-specific versions currently remain `not_evaluated`. #509 asks for conservative pseudo-version handling when a base version can be recovered. This is a known prototype gap, not an implemented claim.

Run from `backend`: `go run ./examples/enrichment-prototype -sbom ../sboms/_example-intoto.spdx.json -max-packages 20`.

This is a proposal/demo prototype, not the required feature completed in BOMHort. It has no persistent or cross-run cache, retry/backoff policy, refresh worker, ClickHouse storage, API endpoint or Angular UI. The checked-in SBOM is an illustrative fixture, so this run is not a real-fleet coverage claim. Those production contracts and broader source mappings remain for design review with mentors.

### Live fixture result (2026-12-05)

On `sboms/_example-intoto.spdx.json`, the prototype reported 13 package rows: 3 current, 6 outdated by minor version, and 4 not evaluated. The 4 not-evaluated rows were the image root with no PURL, two Alpine OS packages unsupported by deps.dev, and Go stdlib with no comparable package version there. The separate EOL signal mapped 3 package rows: two Alpine 3.21 packages and Go 1.24; endoflife.date marked all three EOL (Alpine from 2026-11-01; Go from 2026-02-10). These are source answers for this illustrative fixture on that date, not proof that the packages are vulnerable or unsafe.

## Validation already run

- Prototype/deps.dev/EOL Go tests pass on Windows and WSL1; `go vet ./...` and `go build ./examples/enrichment-prototype` pass.
- The live prototype command completed against both upstream sources. The exact reproduction command and limitations are in `backend/examples/enrichment-prototype/README.md`.
- Full `go test ./... -count=1` on Windows ran but failed in `api-gateway`, `advisory`, `config`, `docstore` and `exploit`. Failures are Windows path separator/file-URL expectations and Windows filesystem permission/sync behavior. Other packages, including the new prototype and EOL client, passed. The full suite is therefore not a clean pass on this laptop.
- Angular unit tests: 281 passed across 37 files; production build passed with existing budget/optional-chaining warnings in the earlier UI-only validation. This prototype changes no Angular files.
- Release tooling tests: 41 passed. Helm lint passed. Helm chart tests: 152 passed with Helm 4.3.2 in earlier validation.
- Docker CLI is present inside Ubuntu-dev WSL1, but there is no Docker daemon (`/var/run/docker.sock` is absent). Docker Compose, ClickHouse-backed app flow and browser end-to-end checks were not run. The local runtime repair previously failed with missing Windows servicing content, so the full app stack remains blocked on Docker/WSL2.
- Release tooling tests: 41 passed. Helm lint passed. Helm chart tests: 152 passed with Helm 4.3.2.
- Docker Compose and end-to-end tests were not run because Docker Desktop cannot start without the missing Windows virtualization component.

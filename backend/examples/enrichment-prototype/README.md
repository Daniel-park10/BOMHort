# BOMHort enrichment prototype

This local prototype parses one SBOM with BOMHort's existing parser and emits
JSON facts from deps.dev (#509) and endoflife.date (#510). It makes live,
read-only requests to those public sources.

From the `backend` directory:

```sh
go run ./examples/enrichment-prototype \
  -sbom ../sboms/_example-intoto.spdx.json \
  -max-packages 20
```

The report includes the installed/latest versions, coarse distance, lifecycle
product/cycle, source, fetch time and explicit `not_evaluated` or `not_found`
states. It bounds source requests and deduplicates repeated package/product
lookups within this one SBOM run.

The current EOL mapping deliberately covers only Go's standard library PURL
and Alpine APK/OCI PURLs with an explicit `distro` or `tag` qualifier. Unknown
mappings are left out of lifecycle results instead of being guessed.

The version comparator accepts strict stable SemVer and a leading `v`; Go
pseudo-versions and ecosystem-specific versions currently remain
`not_evaluated`. Issue #509 calls for conservative pseudo-version handling
where the base version can be recovered, so this is a known prototype gap.

This is not the mentorship feature completed in BOMHort. Results are not
persisted; the prototype has no cross-run cache, retries, refresh worker,
ClickHouse table, API endpoint or Angular UI. It is useful for discussing the
source and fact model with the mentors. Its checked-in example SBOM is a
fixture, not a real fleet or a coverage benchmark.

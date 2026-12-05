-- 038_create_enrichment_facts.up.sql
-- Facts from outside sources about the packages in the fleet: the latest
-- upstream version (#509), publication status (#529) and the support
-- lifecycle of runtimes, frameworks and OS releases (#510).
--
-- One table for every signal, one row per (signal, subject), where the
-- subject is fleet-wide, not per SBOM:
--
--   latest_version  "npm/lodash"            one row per package
--   release         "npm/lodash@4.17.15"    one row per package version
--   eol             "python@3.12"           one row per product cycle
--
-- 10,000 SBOMs that all ship lodash 4.17.15 share three rows, so the table
-- grows with the number of distinct packages, not with the number of SBOMs
-- or of package occurrences. Readers join at query time; nothing is copied
-- onto sbom_packages, so a refresh is visible on every SBOM at once and no
-- re-ingest is needed. A reference table, like exploit_refs and
-- registry_license_cache, so no ownership columns.
--
-- Only definite answers are stored: state 'ok' (value set) or 'not_found'
-- (the source answered and knows nothing). A source that is offline,
-- disabled or failing is never written; readers report the package as
-- "not evaluated" and the next refresh asks again (#481).
--
-- detail holds the signal-specific fields as a small JSON object
-- (published_at, deprecated_reason, eol_date, support_end, ...).
-- subject_group is the package (latest/release) or product (eol), so all
-- cycles of a product load in one range read.
--
-- ReplacingMergeTree(fetched_at): a refresh re-inserts the row; the newest
-- answer wins.
CREATE TABLE IF NOT EXISTS enrichment_facts
(
    signal        LowCardinality(String),
    subject       String,
    subject_group String,
    state         LowCardinality(String),
    source        LowCardinality(String),
    value         String DEFAULT '',
    detail        String DEFAULT '',
    reason        String DEFAULT '',
    fetched_at    DateTime,
    expires_at    DateTime
) ENGINE = ReplacingMergeTree(fetched_at)
ORDER BY (signal, subject_group, subject);

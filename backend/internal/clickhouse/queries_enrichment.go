package clickhouse

import (
	"context"
	"fmt"
	"time"

	json "github.com/goccy/go-json"

	"github.com/seebom-labs/bomhort/backend/internal/enrich"
)

// Enrichment facts (enrichment_facts, migration 038). The table holds only
// definite answers; see internal/enrich for the meaning of each signal.

// factQueryChunk bounds the IN lists of LoadFacts.
const factQueryChunk = 5000

// LoadFacts returns the stored facts of one signal for the given subjects.
func (c *Client) LoadFacts(ctx context.Context, signal enrich.Signal, subjects []string) (map[string]enrich.Fact, error) {
	out := make(map[string]enrich.Fact, len(subjects))
	for i := 0; i < len(subjects); i += factQueryChunk {
		chunk := subjects[i:min(i+factQueryChunk, len(subjects))]
		if err := c.scanFacts(ctx, out, `
			SELECT signal, subject, state, source, value, detail, reason, fetched_at, expires_at
			FROM enrichment_facts FINAL
			WHERE signal = ? AND subject IN ?
		`, string(signal), chunk); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// LoadEOLFacts returns every stored cycle of the given products.
func (c *Client) LoadEOLFacts(ctx context.Context, products []string) (map[string][]enrich.Fact, error) {
	out := map[string][]enrich.Fact{}
	if len(products) == 0 {
		return out, nil
	}
	flat := map[string]enrich.Fact{}
	if err := c.scanFacts(ctx, flat, `
		SELECT signal, subject, state, source, value, detail, reason, fetched_at, expires_at
		FROM enrichment_facts FINAL
		WHERE signal = ? AND subject_group IN ?
	`, string(enrich.SignalEOL), products); err != nil {
		return nil, err
	}
	for _, f := range flat {
		g := enrich.Group(f)
		out[g] = append(out[g], f)
	}
	return out, nil
}

func (c *Client) scanFacts(ctx context.Context, into map[string]enrich.Fact, query string, args ...any) error {
	rows, err := c.Conn.Query(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("failed to query enrichment facts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var f enrich.Fact
		var signal, state, detail string
		if err := rows.Scan(&signal, &f.Subject, &state, &f.Source, &f.Value, &detail, &f.Reason, &f.FetchedAt, &f.ExpiresAt); err != nil {
			return fmt.Errorf("failed to scan enrichment fact: %w", err)
		}
		f.Signal, f.State = enrich.Signal(signal), enrich.State(state)
		if detail != "" {
			if err := json.Unmarshal([]byte(detail), &f.Detail); err != nil {
				return fmt.Errorf("enrichment fact %s %s: bad detail: %w", signal, f.Subject, err)
			}
		}
		f.FetchedAt, f.ExpiresAt = f.FetchedAt.UTC(), f.ExpiresAt.UTC()
		into[f.Subject] = f
	}
	return rows.Err()
}

// SaveFacts batch-inserts definite facts. Anything else is dropped here as
// a second line of defence: a failure must never be cached.
func (c *Client) SaveFacts(ctx context.Context, facts []enrich.Fact) error {
	if len(facts) == 0 {
		return nil
	}
	batch, err := c.Conn.PrepareBatch(ctx, `INSERT INTO enrichment_facts
		(signal, subject, subject_group, state, source, value, detail, reason, fetched_at, expires_at)`)
	if err != nil {
		return fmt.Errorf("failed to prepare enrichment batch: %w", err)
	}
	n := 0
	for _, f := range facts {
		if !f.Definite() {
			continue
		}
		detail := ""
		if len(f.Detail) > 0 {
			b, err := json.Marshal(f.Detail)
			if err != nil {
				return fmt.Errorf("encode detail of %s: %w", f.Subject, err)
			}
			detail = string(b)
		}
		if err := batch.Append(string(f.Signal), f.Subject, enrich.Group(f), string(f.State), f.Source,
			f.Value, detail, f.Reason, f.FetchedAt.UTC().Truncate(time.Second), f.ExpiresAt.UTC().Truncate(time.Second)); err != nil {
			return fmt.Errorf("append enrichment fact %s: %w", f.Subject, err)
		}
		n++
	}
	if n == 0 {
		_ = batch.Abort()
		return nil
	}
	return batch.Send()
}

// EnrichmentCoverage counts stored facts per signal, source and state, and
// how many of them are expired. The coverage endpoint uses it to show how
// much the sources actually know.
type EnrichmentCoverage struct {
	Signal  string    `json:"signal"`
	Source  string    `json:"source"`
	State   string    `json:"state"`
	Facts   uint64    `json:"facts"`
	Expired uint64    `json:"expired"`
	Newest  time.Time `json:"newest_fetch"`
}

// QueryEnrichmentCoverage aggregates enrichment_facts.
func (c *Client) QueryEnrichmentCoverage(ctx context.Context) ([]EnrichmentCoverage, error) {
	rows, err := c.Conn.Query(ctx, `
		SELECT signal, source, state, count(), countIf(expires_at < now()), max(fetched_at)
		FROM enrichment_facts FINAL
		GROUP BY signal, source, state
		ORDER BY signal, source, state
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query enrichment coverage: %w", err)
	}
	defer rows.Close()
	var out []EnrichmentCoverage
	for rows.Next() {
		var r EnrichmentCoverage
		if err := rows.Scan(&r.Signal, &r.Source, &r.State, &r.Facts, &r.Expired, &r.Newest); err != nil {
			return nil, fmt.Errorf("failed to scan enrichment coverage: %w", err)
		}
		r.Newest = r.Newest.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// SBOMPackageList is the package arrays of one SBOM.
type SBOMPackageList struct {
	Names    []string
	Versions []string
	PURLs    []string
	Depths   []uint16
}

// QuerySBOMPackageList reads the package arrays of one SBOM. ErrSBOMNotFound
// when the id is unknown; an SBOM that is still ingesting returns no rows.
func (c *Client) QuerySBOMPackageList(ctx context.Context, sbomID string) (*SBOMPackageList, error) {
	var l SBOMPackageList
	err := c.Conn.QueryRow(ctx, `
		SELECT package_names, package_versions, package_purls, package_depths
		FROM sbom_packages
		WHERE sbom_id = ?
		ORDER BY ingested_at DESC
		LIMIT 1
	`, sbomID).Scan(&l.Names, &l.Versions, &l.PURLs, &l.Depths)
	if isNoRows(err) {
		exists, existsErr := c.sbomExists(ctx, sbomID)
		if existsErr != nil {
			return nil, existsErr
		}
		if !exists {
			return nil, ErrSBOMNotFound
		}
		return &SBOMPackageList{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to query packages of %s: %w", sbomID, err)
	}
	return &l, nil
}

// SBOMLink names one SBOM: its id and the file it was ingested from.
type SBOMLink struct {
	ID   string
	Name string
}

// QuerySBOMsForPURLs returns, per PURL, the SBOMs that contain it,
// optionally scoped to a project. The lifecycle view needs the SBOM sets,
// not counts: one image carries hundreds of packages of the same Debian
// release and must count once.
func (c *Client) QuerySBOMsForPURLs(ctx context.Context, purls []string, project string) (map[string][]SBOMLink, error) {
	out := make(map[string][]SBOMLink, len(purls))
	for i := 0; i < len(purls); i += factQueryChunk {
		chunk := purls[i:min(i+factQueryChunk, len(purls))]
		q := `
			SELECT DISTINCT purl, toString(sbom_id), source_file
			FROM sbom_packages
			ARRAY JOIN package_purls AS purl
			WHERE purl IN ?`
		args := []any{chunk}
		if project != "" {
			q += ` AND project = ?`
			args = append(args, project)
		}
		rows, err := c.Conn.Query(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("failed to query sboms for purls: %w", err)
		}
		for rows.Next() {
			var p string
			var l SBOMLink
			if err := rows.Scan(&p, &l.ID, &l.Name); err != nil {
				rows.Close()
				return nil, fmt.Errorf("failed to scan sboms for purl: %w", err)
			}
			out[p] = append(out[p], l)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PURLUsage is one distinct PURL and how many SBOMs carry it.
type PURLUsage struct {
	PURL  string
	SBOMs uint64
}

// QueryPURLUsage returns every distinct non-empty PURL in the fleet with the
// number of SBOMs that contain it, optionally scoped to a project. Used by
// the fleet lifecycle view; at fleet scale it reads one array column.
func (c *Client) QueryPURLUsage(ctx context.Context, project string) ([]PURLUsage, error) {
	q := `
		SELECT purl, uniqExact(sbom_id)
		FROM sbom_packages
		ARRAY JOIN package_purls AS purl
		WHERE purl != ''`
	args := []any{}
	if project != "" {
		q += ` AND project = ?`
		args = append(args, project)
	}
	q += ` GROUP BY purl`
	rows, err := c.Conn.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query purl usage: %w", err)
	}
	defer rows.Close()
	var out []PURLUsage
	for rows.Next() {
		var u PURLUsage
		if err := rows.Scan(&u.PURL, &u.SBOMs); err != nil {
			return nil, fmt.Errorf("failed to scan purl usage: %w", err)
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

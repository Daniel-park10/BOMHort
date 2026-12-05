import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { SimpleChange } from '@angular/core';
import { SbomIntelligenceComponent } from './sbom-intelligence.component';
import { SBOMIntelligence } from '../../core/api.models';

const response: SBOMIntelligence = {
  sbom_id: 'sbom-1',
  summary: {
    packages: 3, current: 1, outdated_patch: 0, outdated_minor: 0, outdated_major: 1, version_unknown: 1,
    deprecated: 1, eol: 1, security_only: 0, eol_within_90_days: 0, latest_evaluated: 2, release_evaluated: 2, eol_mapped: 1,
  },
  packages: {
    page: 1, page_size: 50, total: 3,
    data: [
      {
        name: 'zlib1g', version: '1.2.11', purl: 'pkg:deb/debian/zlib1g@1.2.11?distro=debian-10', dependency_scope: 'transitive',
        version_distance: 'unknown', latest: { state: 'not_evaluated', reason: 'ecosystem not covered by the source' },
        release: { state: 'not_evaluated' }, eol_product: 'debian', eol_cycle: '10', eol_status: 'eol',
        eol_date: '2024-06-30', days_to_eol: -890, eol: { state: 'ok', source: 'endoflife.date', fetched_at: '2026-12-05T10:00:00Z' },
      },
      {
        name: 'lodash', version: '3.10.1', purl: 'pkg:npm/lodash@3.10.1', dependency_scope: 'direct',
        latest_version: '4.17.21', version_distance: 'major', latest: { state: 'ok', source: 'deps.dev' },
        release_status: 'ok', published_at: '2015-08-31T00:00:00Z', release: { state: 'ok', source: 'deps.dev' },
        eol: { state: 'not_evaluated', reason: 'no lifecycle product mapped' },
      },
      {
        name: 'request', version: '2.88.2', purl: 'pkg:npm/request@2.88.2', dependency_scope: 'direct',
        latest_version: '2.88.2', version_distance: 'current', latest: { state: 'ok', source: 'deps.dev' },
        release_status: 'deprecated', deprecated_reason: 'request has been deprecated', release: { state: 'ok', source: 'deps.dev' },
        eol: { state: 'not_evaluated', reason: 'no lifecycle product mapped' },
      },
    ],
  },
};

describe('SbomIntelligenceComponent', () => {
  let http: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SbomIntelligenceComponent],
      providers: [provideHttpClient(), provideHttpClientTesting()],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
  });

  function render() {
    const fixture = TestBed.createComponent(SbomIntelligenceComponent);
    const c = fixture.componentInstance;
    c.sbomId = 'sbom-1';
    c.ngOnChanges({ sbomId: new SimpleChange('', 'sbom-1', true) });
    const req = http.expectOne((r) => r.url.endsWith('/sboms/sbom-1/intelligence'));
    req.flush(response);
    fixture.detectChanges();
    return { fixture, c, req };
  }

  it('shows the summary cards and one row per package', () => {
    const { fixture } = render();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('.intel-summary-count.danger')?.textContent?.trim()).toBe('1');
    expect(el.querySelectorAll('tbody tr').length).toBe(3);
    expect(el.querySelector('tbody tr .cycle')?.textContent?.trim()).toBe('debian 10');
    expect(el.querySelector('tbody tr .eol-eol')?.textContent?.trim()).toBe('eol');
    expect(el.textContent).toContain('ended 2024-06-30');
    expect(el.textContent).toContain('deprecated');
  });

  it('labels unevaluated packages instead of calling them current', () => {
    const { fixture } = render();
    const first = (fixture.nativeElement as HTMLElement).querySelector('tbody tr');
    expect(first?.textContent).toContain('not covered');
    expect(first?.textContent).not.toContain('current');
  });

  it('asks the API with the matching filter when a card is clicked', () => {
    const { c } = render();
    c.setQuick('major');
    const req = http.expectOne((r) => r.url.endsWith('/sboms/sbom-1/intelligence'));
    expect(req.request.params.get('outdated')).toBe('major');
    req.flush(response);
    c.setQuick('major'); // clicking again clears the filter
    const again = http.expectOne((r) => r.url.endsWith('/sboms/sbom-1/intelligence'));
    expect(again.request.params.get('outdated')).toBeNull();
    again.flush(response);
    http.verify();
  });

  it('counts security-only releases once and names releases ending soon', () => {
    const fixture = TestBed.createComponent(SbomIntelligenceComponent);
    const c = fixture.componentInstance;
    c.sbomId = 'sbom-1';
    c.ngOnChanges({ sbomId: new SimpleChange('', 'sbom-1', true) });
    http.expectOne((r) => r.url.endsWith('/sboms/sbom-1/intelligence'))
      .flush({ ...response, summary: { ...response.summary, security_only: 2, eol_within_90_days: 1 } });
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const card = Array.from(el.querySelectorAll('.intel-summary-item')).find((e) => e.textContent?.includes('Security fixes only'));
    expect(card?.querySelector('.intel-summary-count')?.textContent?.trim()).toBe('2');
    expect(el.querySelector('.soon')?.textContent).toContain('1 reach end of life within 90 days');
  });

  it('shows provenance in the tooltip text', () => {
    const { c } = render();
    expect(c.provenance({ state: 'ok', source: 'deps.dev', fetched_at: '2026-12-05T10:00:00Z' }))
      .toBe('ok · source: deps.dev · fetched 2026-12-05');
  });
});

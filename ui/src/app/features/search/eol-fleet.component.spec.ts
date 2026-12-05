import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { EolFleetComponent } from './eol-fleet.component';
import { EOLProductUsage } from '../../core/api.models';

const rows: EOLProductUsage[] = [
  {
    product: 'debian', cycle: '10', status: 'eol', eol_date: '2024-06-30', days_to_eol: -888,
    packages: 2, sboms: 3,
    sbom_list: [{ sbom_id: 'a', name: 'api.spdx.json' }, { sbom_id: 'b', name: 'web.spdx.json' }],
    fact: { state: 'ok', source: 'endoflife.date' },
  },
  {
    product: 'python', cycle: '3.12', status: 'supported', packages: 1, sboms: 1,
    sbom_list: [{ sbom_id: 'c', name: 'worker.spdx.json' }],
    fact: { state: 'ok', source: 'endoflife.date' },
  },
];

describe('EolFleetComponent', () => {
  let http: HttpTestingController;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [EolFleetComponent],
      providers: [provideHttpClient(), provideHttpClientTesting(), provideRouter([])],
    }).compileComponents();
    http = TestBed.inject(HttpTestingController);
  });

  function render() {
    const fixture = TestBed.createComponent(EolFleetComponent);
    fixture.detectChanges();
    return fixture;
  }

  it('lists product cycles and opens the SBOMs behind one', () => {
    const fixture = render();
    http.expectOne((r) => r.url.endsWith('/eol')).flush(rows);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelectorAll('tr.eol-row').length).toBe(2);
    expect(el.querySelector('tr.detail-row')).toBeNull();

    (el.querySelector('tr.eol-row') as HTMLElement).click();
    fixture.detectChanges();
    const links = Array.from(el.querySelectorAll('tr.detail-row a')) as HTMLAnchorElement[];
    expect(links.map((a) => a.textContent?.trim())).toEqual(['api.spdx.json', 'web.spdx.json']);
    expect(links[0].getAttribute('href')).toBe('/sboms/a');
    expect(el.querySelector('tr.detail-row')?.textContent).toContain('and 1 more');

    (el.querySelector('tr.eol-row') as HTMLElement).click();
    fixture.detectChanges();
    expect(el.querySelector('tr.detail-row')).toBeNull();
  });

  it('sends the status filter and says when loading failed', () => {
    const fixture = render();
    http.expectOne((r) => r.url.endsWith('/eol')).flush(rows);
    fixture.componentInstance.setStatus('eol');
    const req = http.expectOne((r) => r.url.endsWith('/eol'));
    expect(req.request.params.get('status')).toBe('eol');
    req.flush('boom', { status: 500, statusText: 'Server Error' });
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Could not load lifecycle data.');
    http.verify();
  });
});

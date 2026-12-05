import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnChanges, SimpleChanges, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ApiService } from '../../core/api.service';
import { FactStatus, IntelligenceFilter, PackageIntelligence, SBOMIntelligence } from '../../core/api.models';
import { ScopeBadgeComponent } from '../../shared/scope-badge/scope-badge.component';

type Quick = 'all' | 'eol' | 'major' | 'deprecated' | 'unknown';

/**
 * Dependency intelligence of one SBOM (#509 outdated, #510 end of life,
 * #529 deprecated). Every value shows where it came from; packages nobody
 * could evaluate say so instead of looking current. Styling follows the
 * Licenses and Dependencies tabs of the SBOM page.
 */
@Component({
  selector: 'app-sbom-intelligence',
  standalone: true,
  imports: [CommonModule, ScopeBadgeComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="intel" *ngIf="data as d">
      <div class="intel-summary">
        <button type="button" class="intel-summary-item" [class.active]="quick === 'eol'" [attr.aria-pressed]="quick === 'eol'"
                (click)="setQuick('eol')" title="Runtime, framework or OS release past end of life">
          <span class="intel-summary-count danger">{{ d.summary.eol | number }}</span>
          <span class="intel-summary-label">End of life</span>
        </button>
        <button type="button" class="intel-summary-item" [class.active]="quick === 'major'" [attr.aria-pressed]="quick === 'major'"
                (click)="setQuick('major')" title="At least one major version behind upstream">
          <span class="intel-summary-count warn">{{ d.summary.outdated_major | number }}</span>
          <span class="intel-summary-label">Major behind</span>
        </button>
        <button type="button" class="intel-summary-item" [class.active]="quick === 'deprecated'" [attr.aria-pressed]="quick === 'deprecated'"
                (click)="setQuick('deprecated')" title="Marked deprecated by the registry">
          <span class="intel-summary-count warn">{{ d.summary.deprecated | number }}</span>
          <span class="intel-summary-label">Deprecated</span>
        </button>
        <div class="intel-summary-item static" title="The release line still gets security fixes, but nothing else">
          <span class="intel-summary-count">{{ d.summary.security_only | number }}</span>
          <span class="intel-summary-label">Security fixes only</span>
        </div>
        <button type="button" class="intel-summary-item" [class.active]="quick === 'unknown'" [attr.aria-pressed]="quick === 'unknown'"
                (click)="setQuick('unknown')" title="Latest version unknown: unsupported ecosystem, unparsable version, source offline or not refreshed">
          <span class="intel-summary-count muted">{{ d.summary.version_unknown | number }}</span>
          <span class="intel-summary-label">Latest unknown</span>
        </button>
      </div>

      <p class="coverage">
        Latest version known for {{ d.summary.latest_evaluated | number }} of {{ d.summary.packages | number }} packages,
        lifecycle mapped for {{ d.summary.eol_mapped | number }}.
        <span class="soon" *ngIf="d.summary.eol_within_90_days">{{ d.summary.eol_within_90_days | number }} reach end of life within 90 days.</span>
        <button type="button" class="show-all" *ngIf="quick !== 'all'" (click)="setQuick('all')">Show all</button>
      </p>

      <table class="intel-table" *ngIf="d.packages.data.length; else empty">
        <thead>
          <tr><th>Package</th><th class="col-scope">Scope</th><th>Installed</th><th>Latest</th><th>Behind</th><th>Lifecycle</th><th>Release</th></tr>
        </thead>
        <tbody>
          <tr *ngFor="let p of d.packages.data; trackBy: trackByPurl">
            <td class="pkg-name" [title]="p.purl">{{ p.name || p.purl }}</td>
            <td class="col-scope"><app-scope-badge [scope]="p.dependency_scope"></app-scope-badge></td>
            <td class="version">{{ p.version }}</td>
            <td class="version" [title]="provenance(p.latest)">
              <ng-container *ngIf="p.latest_version; else latestNA">{{ p.latest_version }}</ng-container>
              <ng-template #latestNA><span class="na">{{ stateLabel(p.latest) }}</span></ng-template>
            </td>
            <td><span class="intel-badge" [ngClass]="'dist-' + p.version_distance">{{ p.version_distance }}</span></td>
            <td [title]="provenance(p.eol)">
              <ng-container *ngIf="p.eol_status; else eolNA">
                <span class="cycle">{{ p.eol_product }} {{ p.eol_cycle }}</span>
                <span class="intel-badge" [ngClass]="'eol-' + p.eol_status">{{ p.eol_status }}</span>
                <span class="date" *ngIf="p.eol_date">{{ eolLine(p) }}</span>
              </ng-container>
              <ng-template #eolNA><span class="na">{{ p.eol_product ? p.eol_product + ': ' + stateLabel(p.eol) : '—' }}</span></ng-template>
            </td>
            <td [title]="provenance(p.release)">
              <span class="intel-badge eol-eol" *ngIf="p.release_status === 'deprecated'" [title]="p.deprecated_reason || 'deprecated'">deprecated</span>
              <span class="date" *ngIf="p.published_at">{{ p.published_at | date: 'yyyy-MM-dd' }}</span>
              <span class="na" *ngIf="!p.release_status">{{ stateLabel(p.release) }}</span>
            </td>
          </tr>
        </tbody>
      </table>
      <ng-template #empty><p class="na">No package matches this filter.</p></ng-template>

      <div class="pagination" *ngIf="d.packages.total > d.packages.page_size">
        <button type="button" (click)="go(page - 1)" [disabled]="page <= 1">← Prev</button>
        <span class="page-info">Page {{ page }} of {{ pages(d) }}</span>
        <button type="button" (click)="go(page + 1)" [disabled]="page >= pages(d)">Next →</button>
      </div>
    </div>
    <p class="loading" *ngIf="!data && !error">Loading dependency health...</p>
    <p class="na" *ngIf="error">{{ error }}</p>
  `,
  styles: [`
    .intel-summary { display: flex; gap: 8px; margin-bottom: 12px; }
    .intel-summary-item {
      flex: 1; display: flex; flex-direction: column; align-items: center; gap: 2px;
      padding: 12px; border-radius: 4px; border: 1px solid var(--border); background: var(--surface-alt);
      font-family: inherit; cursor: pointer; transition: border-color 0.15s;
    }
    .intel-summary-item:hover, .intel-summary-item.active { border-color: var(--accent); }
    .intel-summary-item.static { cursor: default; }
    .intel-summary-item.static:hover { border-color: var(--border); }
    .intel-summary-count { font-size: 1.25rem; font-weight: 700; color: var(--text); }
    .intel-summary-count.danger { color: var(--severity-critical); }
    .intel-summary-count.warn { color: var(--severity-high); }
    .intel-summary-count.muted { color: var(--text-secondary); }
    .intel-summary-label { font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-secondary); font-weight: 500; }
    .coverage { font-size: 0.75rem; color: var(--text-secondary); margin: 0 0 12px; }
    .soon { color: var(--status-warning); }
    .show-all { background: none; border: none; color: var(--accent); cursor: pointer; font-family: inherit; font-size: 0.75rem; padding: 0 4px; }
    .show-all:hover { text-decoration: underline; }
    .intel-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
    .intel-table th {
      text-align: left; padding: 8px 12px; font-size: 0.7rem; font-weight: 600;
      color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.04em;
      background: var(--bg); border-bottom: 1px solid var(--border);
    }
    .intel-table td { padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
    .intel-table tbody tr { transition: background 0.1s; }
    .intel-table tbody tr:hover { background: var(--surface-alt); }
    .col-scope { width: 90px; }
    .pkg-name { font-weight: 500; }
    .version { color: var(--text-secondary); font-family: monospace; font-size: 0.78rem; }
    .na { color: var(--text-muted); font-size: 0.75rem; }
    .cycle { margin-right: 6px; }
    .date { display: block; font-size: 0.7rem; color: var(--text-secondary); margin-top: 2px; }
    .intel-badge {
      display: inline-block; padding: 2px 7px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.03em; white-space: nowrap;
    }
    .dist-major, .eol-eol { background: var(--severity-critical-bg); color: var(--severity-critical); }
    .dist-minor, .eol-security-only { background: var(--severity-high-bg); color: var(--severity-high); }
    .dist-patch { background: var(--severity-medium-bg); color: var(--status-warning); }
    .dist-current, .eol-supported { background: var(--status-success-bg); color: var(--status-success); }
    .dist-unknown, .eol-unknown { background: var(--severity-low-bg); color: var(--text-secondary); border: 1px dashed var(--border); }
    .pagination {
      display: flex; align-items: center; justify-content: center; gap: 16px;
      padding: 16px 0; border-top: 1px solid var(--border); margin-top: 12px;
    }
    .pagination button {
      background: var(--surface-alt); border: 1px solid var(--border); color: var(--text);
      padding: 6px 14px; border-radius: 4px; cursor: pointer; font-size: 0.8rem; font-family: inherit;
    }
    .pagination button:disabled { opacity: 0.4; cursor: not-allowed; }
    .pagination button:not(:disabled):hover { background: var(--accent); color: #fff; }
    .page-info { font-size: 0.8rem; color: var(--text-secondary); }
    .loading { padding: 24px; color: var(--text-muted); }
  `],
})
export class SbomIntelligenceComponent implements OnChanges {
  @Input({ required: true }) sbomId = '';

  private api = inject(ApiService);
  private cdr = inject(ChangeDetectorRef);

  data: SBOMIntelligence | null = null;
  error = '';
  quick: Quick = 'all';
  page = 1;
  readonly pageSize = 50;

  ngOnChanges(changes: SimpleChanges): void {
    if (changes['sbomId'] && this.sbomId) {
      this.page = 1;
      this.load();
    }
  }

  setQuick(q: Quick): void {
    this.quick = this.quick === q ? 'all' : q;
    this.page = 1;
    this.load();
  }

  go(page: number): void {
    this.page = page;
    this.load();
  }

  pages(d: SBOMIntelligence): number {
    return Math.max(1, Math.ceil(d.packages.total / d.packages.page_size));
  }

  private filter(): IntelligenceFilter {
    switch (this.quick) {
      case 'eol': return { eol: 'eol' };
      case 'major': return { outdated: 'major' };
      case 'deprecated': return { deprecated: true };
      case 'unknown': return { outdated: 'unknown' };
    }
    return {};
  }

  private load(): void {
    this.api.getSbomIntelligence(this.sbomId, this.page, this.pageSize, this.filter()).subscribe({
      next: (d) => { this.data = d; this.error = ''; this.cdr.markForCheck(); },
      error: () => { this.error = 'Dependency intelligence is not available.'; this.cdr.markForCheck(); },
    });
  }

  trackByPurl(_: number, p: PackageIntelligence): string {
    return p.purl;
  }

  stateLabel(f: FactStatus): string {
    if (f.state === 'not_found') return 'unknown to source';
    if (f.state === 'not_evaluated') return f.reason === 'ecosystem not covered by the source' ? 'not covered' : 'not evaluated';
    return '';
  }

  provenance(f: FactStatus): string {
    const parts = [f.state.replace('_', ' ')];
    if (f.source) parts.push('source: ' + f.source);
    if (f.fetched_at) parts.push('fetched ' + f.fetched_at.slice(0, 10));
    if (f.reason) parts.push(f.reason);
    return parts.join(' · ');
  }

  eolLine(p: PackageIntelligence): string {
    if (p.days_to_eol === undefined || p.days_to_eol === null) return 'EOL ' + p.eol_date;
    if (p.days_to_eol < 0) return `ended ${p.eol_date} (${-p.days_to_eol} days ago)`;
    return `ends ${p.eol_date} (in ${p.days_to_eol} days)`;
  }
}

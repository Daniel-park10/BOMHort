import { ChangeDetectionStrategy, ChangeDetectorRef, Component, Input, OnChanges, SimpleChanges, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ApiService } from '../../core/api.service';
import { FactStatus, IntelligenceFilter, PackageIntelligence, SBOMIntelligence } from '../../core/api.models';

type Quick = 'all' | 'eol' | 'major' | 'deprecated' | 'unknown';

/**
 * Dependency intelligence of one SBOM (#509 outdated, #510 end of life,
 * #529 deprecated). Every value shows where it came from; packages nobody
 * could evaluate say so instead of looking current.
 */
@Component({
  selector: 'app-sbom-intelligence',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="intel" *ngIf="data as d">
      <div class="cards">
        <button class="card" [class.on]="quick === 'eol'" (click)="setQuick('eol')" title="Runtime, framework or OS release past end of life">
          <span class="num danger">{{ d.summary.eol }}</span><span class="lbl">End of life</span>
        </button>
        <button class="card" [class.on]="quick === 'major'" (click)="setQuick('major')" title="At least one major version behind upstream">
          <span class="num warn">{{ d.summary.outdated_major }}</span><span class="lbl">Major behind</span>
        </button>
        <button class="card" [class.on]="quick === 'deprecated'" (click)="setQuick('deprecated')" title="Marked deprecated by the registry">
          <span class="num warn">{{ d.summary.deprecated }}</span><span class="lbl">Deprecated</span>
        </button>
        <div class="card static" title="The release line still gets security fixes, but nothing else">
          <span class="num">{{ d.summary.security_only }}</span><span class="lbl">Security fixes only</span>
        </div>
        <button class="card" [class.on]="quick === 'unknown'" (click)="setQuick('unknown')" title="Latest version unknown: unsupported ecosystem, unparsable version, source offline or not refreshed">
          <span class="num muted">{{ d.summary.version_unknown }}</span><span class="lbl">Latest unknown</span>
        </button>
      </div>

      <p class="coverage">
        Latest version known for {{ d.summary.latest_evaluated }} of {{ d.summary.packages }} packages,
        lifecycle mapped for {{ d.summary.eol_mapped }}.
        <span class="soon" *ngIf="d.summary.eol_within_90_days">{{ d.summary.eol_within_90_days }} reach end of life within 90 days.</span>
        <button class="link" *ngIf="quick !== 'all'" (click)="setQuick('all')">Show all</button>
      </p>

      <table *ngIf="d.packages.data.length; else empty">
        <thead>
          <tr><th>Package</th><th>Installed</th><th>Latest</th><th>Behind</th><th>Lifecycle</th><th>Release</th></tr>
        </thead>
        <tbody>
          <tr *ngFor="let p of d.packages.data; trackBy: trackByPurl">
            <td class="pkg"><span class="name">{{ p.name || p.purl }}</span><span class="scope">{{ p.dependency_scope }}</span></td>
            <td class="mono">{{ p.version }}</td>
            <td class="mono" [title]="provenance(p.latest)">
              <ng-container *ngIf="p.latest_version; else latestNA">{{ p.latest_version }}</ng-container>
              <ng-template #latestNA><span class="na">{{ stateLabel(p.latest) }}</span></ng-template>
            </td>
            <td><span class="pill" [class]="'dist-' + p.version_distance">{{ p.version_distance }}</span></td>
            <td [title]="provenance(p.eol)">
              <ng-container *ngIf="p.eol_status; else eolNA">
                <span class="pill" [class]="'eol-' + p.eol_status">{{ p.eol_product }} {{ p.eol_cycle }} · {{ p.eol_status }}</span>
                <span class="date" *ngIf="p.eol_date">{{ eolLine(p) }}</span>
              </ng-container>
              <ng-template #eolNA><span class="na">{{ p.eol_product ? p.eol_product + ': ' + stateLabel(p.eol) : '—' }}</span></ng-template>
            </td>
            <td [title]="provenance(p.release)">
              <span class="pill eol-eol" *ngIf="p.release_status === 'deprecated'" [title]="p.deprecated_reason || 'deprecated'">deprecated</span>
              <span class="date" *ngIf="p.published_at">{{ p.published_at | date: 'yyyy-MM-dd' }}</span>
              <span class="na" *ngIf="!p.release_status">{{ stateLabel(p.release) }}</span>
            </td>
          </tr>
        </tbody>
      </table>
      <ng-template #empty><p class="na">No package matches this filter.</p></ng-template>

      <div class="pager" *ngIf="d.packages.total > d.packages.page_size">
        <button (click)="go(page - 1)" [disabled]="page <= 1">Previous</button>
        <span>Page {{ page }} of {{ pages(d) }}</span>
        <button (click)="go(page + 1)" [disabled]="page >= pages(d)">Next</button>
      </div>
    </div>
    <p class="na" *ngIf="error">{{ error }}</p>
  `,
  styles: [`
    .cards { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
    .card { display: flex; flex-direction: column; align-items: flex-start; min-width: 120px; padding: 8px 12px;
      background: var(--surface); border: 1px solid var(--border); border-radius: 4px; cursor: pointer; font-family: inherit; color: var(--text); }
    .card.static { cursor: default; }
    .card.on { border-color: var(--accent); }
    .num { font-size: 1.3rem; font-weight: 700; }
    .num.danger { color: var(--severity-critical); }
    .num.warn { color: var(--severity-high); }
    .num.muted { color: var(--text-secondary); }
    .lbl { font-size: 0.72rem; color: var(--text-secondary); }
    .coverage { font-size: 0.75rem; color: var(--text-secondary); margin: 0 0 10px; }
    .soon { color: var(--severity-high); }
    .link { background: none; border: none; color: var(--accent); cursor: pointer; font-size: 0.75rem; padding: 0 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.78rem; }
    th { text-align: left; color: var(--text-secondary); font-weight: 600; border-bottom: 1px solid var(--border); padding: 6px 8px; }
    td { border-bottom: 1px solid var(--border); padding: 6px 8px; vertical-align: top; }
    .pkg .name { display: block; font-weight: 500; }
    .pkg .scope { font-size: 0.68rem; color: var(--text-secondary); }
    .mono { font-family: monospace; font-size: 0.72rem; }
    .na { color: var(--text-secondary); font-size: 0.72rem; }
    .date { display: block; font-size: 0.68rem; color: var(--text-secondary); margin-top: 2px; }
    .pill { display: inline-block; padding: 1px 6px; border-radius: 2px; font-size: 0.68rem; font-weight: 600; border: 1px solid var(--border); }
    .dist-major, .eol-eol { color: var(--severity-critical); border-color: var(--severity-critical); }
    .dist-minor, .eol-security-only { color: var(--severity-high); border-color: var(--severity-high); }
    .dist-patch { color: var(--status-warning); border-color: var(--status-warning); }
    .dist-current, .eol-supported { color: var(--status-success); border-color: var(--status-success); }
    .dist-unknown, .eol-unknown { color: var(--text-secondary); }
    .pager { display: flex; gap: 10px; align-items: center; justify-content: flex-end; margin-top: 10px; font-size: 0.75rem; }
    .pager button { font-family: inherit; font-size: 0.75rem; padding: 4px 10px; border: 1px solid var(--border); background: var(--surface); color: var(--text); border-radius: 3px; cursor: pointer; }
    .pager button:disabled { opacity: 0.5; cursor: default; }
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

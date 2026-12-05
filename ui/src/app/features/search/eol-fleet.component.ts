import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnInit, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { ApiService } from '../../core/api.service';
import { EOLProductUsage } from '../../core/api.models';

/**
 * Fleet lifecycle view (#510): every runtime, framework and OS release in
 * the fleet with its end-of-life date, end of life first. A row opens the
 * SBOMs that run it. Layout follows the Version Skew page.
 */
@Component({
  selector: 'app-eol-fleet',
  standalone: true,
  imports: [CommonModule, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="eol-page">
      <h1>End of Life</h1>
      <p class="subtitle">
        Runtimes, frameworks and OS releases running in the fleet, with the support dates published by
        endoflife.date. A cycle without data shows as not evaluated, never as supported.
      </p>

      <div class="toolbar">
        <div class="view-toggle" role="group" aria-label="Lifecycle status filter">
          <button *ngFor="let s of statuses" type="button" class="toggle-btn"
                  [class.active]="status === s.value" [attr.aria-pressed]="status === s.value"
                  (click)="setStatus(s.value)">{{ s.label }}</button>
        </div>
      </div>

      <div class="table-container" *ngIf="rows.length; else empty">
        <table class="eol-table">
          <thead>
            <tr>
              <th>Product</th><th>Cycle</th><th>Status</th><th>End of life</th><th>Security support until</th>
              <th>Latest in cycle</th><th class="col-num">Packages</th><th class="col-num">SBOMs</th>
            </tr>
          </thead>
          <tbody>
            <ng-container *ngFor="let r of rows; trackBy: trackByKey">
              <tr class="eol-row" [class.expanded]="open === trackByKey(0, r)" (click)="toggle(r)">
                <td class="product"><span class="row-toggle">{{ open === trackByKey(0, r) ? '▼' : '▶' }}</span>{{ r.product }}</td>
                <td class="mono">{{ r.cycle }}</td>
                <td><span class="status-badge" [ngClass]="'st-' + r.status">{{ r.status }}</span></td>
                <td>{{ r.eol_date || '—' }} <span class="days" *ngIf="r.days_to_eol !== undefined && r.days_to_eol !== null">{{ daysLabel(r.days_to_eol) }}</span></td>
                <td>{{ r.support_end || '—' }}</td>
                <td class="mono">{{ r.cycle_latest || '—' }}</td>
                <td class="col-num">{{ r.packages | number }}</td>
                <td class="col-num">{{ r.sboms | number }}</td>
              </tr>
              <tr class="detail-row" *ngIf="open === trackByKey(0, r)">
                <td colspan="8">
                  <div class="sbom-tags">
                    <a class="sbom-tag" *ngFor="let s of r.sbom_list" [routerLink]="['/sboms', s.sbom_id]">{{ s.name || s.sbom_id }}</a>
                  </div>
                  <span class="days" *ngIf="r.sboms > (r.sbom_list?.length ?? 0)">and {{ r.sboms - (r.sbom_list?.length ?? 0) | number }} more</span>
                </td>
              </tr>
            </ng-container>
          </tbody>
        </table>
      </div>
      <ng-template #empty>
        <p class="loading">{{ error || (loaded ? 'No product cycle matches.' : 'Loading lifecycle data...') }}</p>
      </ng-template>
    </div>
  `,
  styles: [`
    .eol-page { padding: 24px; height: 100%; display: flex; flex-direction: column; }
    h1 { margin: 0; font-size: 1.1rem; font-weight: 700; letter-spacing: -0.02em; }
    .subtitle { color: var(--text-secondary); margin: 4px 0 16px; font-size: 0.8rem; }
    .toolbar { display: flex; align-items: center; gap: 16px; margin-bottom: 16px; }
    .view-toggle { display: flex; border: 1px solid var(--border); border-radius: 4px; overflow: hidden; }
    .toggle-btn {
      background: var(--surface); border: none; cursor: pointer; font-family: inherit;
      padding: 5px 12px; font-size: 0.74rem; color: var(--text-secondary); transition: all 0.12s;
    }
    .toggle-btn + .toggle-btn { border-left: 1px solid var(--border); }
    .toggle-btn:hover { color: var(--text); }
    .toggle-btn.active { background: var(--accent); color: var(--surface); font-weight: 600; }
    .table-container { flex: 1; overflow: auto; }
    .eol-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
    .eol-table th {
      text-align: left; padding: 8px 12px; font-size: 0.7rem; font-weight: 600;
      color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.04em;
      border-bottom: 2px solid var(--border); background: var(--bg);
      position: sticky; top: 0; z-index: 1;
    }
    .eol-table td { padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
    .eol-row { cursor: pointer; transition: background 0.1s; }
    .eol-row:hover, .eol-row.expanded { background: var(--surface-alt); }
    .product { font-weight: 600; }
    .row-toggle { display: inline-block; width: 16px; font-size: 0.6rem; color: var(--text-muted); }
    .mono { font-family: monospace; font-size: 0.78rem; }
    .col-num { width: 80px; text-align: center; font-weight: 600; font-variant-numeric: tabular-nums; }
    .days { color: var(--text-muted); font-size: 0.72rem; margin-left: 4px; }
    .status-badge {
      display: inline-block; padding: 2px 7px; border-radius: 2px; font-size: 0.6rem; font-weight: 600;
      text-transform: uppercase; letter-spacing: 0.03em; white-space: nowrap;
    }
    .st-eol { background: var(--severity-critical-bg); color: var(--severity-critical); }
    .st-security-only { background: var(--severity-high-bg); color: var(--severity-high); }
    .st-supported { background: var(--status-success-bg); color: var(--status-success); }
    .st-unknown, .st-not_evaluated, .st-not_found { background: var(--severity-low-bg); color: var(--text-secondary); border: 1px dashed var(--border); }
    .detail-row td { padding: 12px 12px 16px 40px; background: var(--surface-alt); border-bottom: 2px solid var(--border); }
    .sbom-tags { display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 4px; }
    .sbom-tag {
      background: var(--bg); color: var(--accent); padding: 2px 8px; border-radius: 2px;
      font-size: 0.7rem; border: 1px solid var(--border); text-decoration: none;
      transition: background 0.15s, border-color 0.15s;
    }
    .sbom-tag:hover { border-color: var(--accent); background: var(--surface-alt); }
    .loading { color: var(--text-muted); }
  `],
})
export class EolFleetComponent implements OnInit {
  private api = inject(ApiService);
  private cdr = inject(ChangeDetectorRef);

  readonly statuses = [
    { value: '', label: 'All' },
    { value: 'eol', label: 'End of life' },
    { value: 'security-only', label: 'Security only' },
    { value: 'supported', label: 'Supported' },
    { value: 'not_evaluated', label: 'Not evaluated' },
  ];
  status = '';
  rows: EOLProductUsage[] = [];
  open = '';
  loaded = false;
  error = '';

  ngOnInit(): void {
    this.load();
  }

  setStatus(s: string): void {
    this.status = s;
    this.open = '';
    this.load();
  }

  toggle(r: EOLProductUsage): void {
    const key = this.trackByKey(0, r);
    this.open = this.open === key ? '' : key;
  }

  private load(): void {
    this.api.getEOLFleet('', this.status).subscribe({
      next: (rows) => { this.rows = rows ?? []; this.error = ''; this.loaded = true; this.cdr.markForCheck(); },
      error: () => { this.rows = []; this.error = 'Could not load lifecycle data.'; this.loaded = true; this.cdr.markForCheck(); },
    });
  }

  trackByKey(_: number, r: EOLProductUsage): string {
    return r.product + '@' + r.cycle;
  }

  daysLabel(d: number): string {
    return d < 0 ? `(${-d} days ago)` : `(in ${d} days)`;
  }
}

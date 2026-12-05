import { ChangeDetectionStrategy, ChangeDetectorRef, Component, OnInit, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ApiService } from '../../core/api.service';
import { EOLProductUsage } from '../../core/api.models';

/**
 * Fleet lifecycle view (#510): every runtime, framework and OS release in
 * the fleet with its end-of-life date, end of life first.
 */
@Component({
  selector: 'app-eol-fleet',
  standalone: true,
  imports: [CommonModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="page">
      <h2>End of Life</h2>
      <p class="sub">
        Runtimes, frameworks and OS releases running in the fleet, with the support dates published by
        endoflife.date. A cycle without data shows as not evaluated, never as supported.
      </p>
      <div class="filters">
        <button *ngFor="let s of statuses" [class.on]="status === s.value" (click)="setStatus(s.value)">{{ s.label }}</button>
      </div>
      <table *ngIf="rows.length; else empty">
        <thead>
          <tr><th>Product</th><th>Cycle</th><th>Status</th><th>End of life</th><th>Security support until</th><th>Latest in cycle</th><th>Packages</th><th>SBOMs</th></tr>
        </thead>
        <tbody>
          <tr *ngFor="let r of rows; trackBy: trackByKey">
            <td>{{ r.product }}</td>
            <td class="mono">{{ r.cycle }}</td>
            <td><span class="pill" [class]="'st-' + r.status">{{ r.status }}</span></td>
            <td>{{ r.eol_date || '—' }} <span class="days" *ngIf="r.days_to_eol !== undefined && r.days_to_eol !== null">{{ daysLabel(r.days_to_eol) }}</span></td>
            <td>{{ r.support_end || '—' }}</td>
            <td class="mono">{{ r.cycle_latest || '—' }}</td>
            <td>{{ r.packages | number }}</td>
            <td>{{ r.sboms | number }}</td>
          </tr>
        </tbody>
      </table>
      <ng-template #empty><p class="sub">{{ loaded ? 'No product cycle matches.' : 'Loading…' }}</p></ng-template>
    </div>
  `,
  styles: [`
    .page { padding: 16px 0; }
    h2 { margin: 0 0 4px; font-size: 1.1rem; }
    .sub { color: var(--text-secondary); font-size: 0.78rem; margin: 0 0 12px; }
    .filters { display: flex; gap: 6px; margin-bottom: 12px; }
    .filters button { font-family: inherit; font-size: 0.75rem; padding: 4px 10px; border: 1px solid var(--border); background: var(--surface); color: var(--text); border-radius: 3px; cursor: pointer; }
    .filters button.on { border-color: var(--accent); color: var(--accent); }
    table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }
    th { text-align: left; color: var(--text-secondary); font-weight: 600; border-bottom: 1px solid var(--border); padding: 6px 8px; }
    td { border-bottom: 1px solid var(--border); padding: 6px 8px; }
    .mono { font-family: monospace; font-size: 0.74rem; }
    .days { color: var(--text-secondary); font-size: 0.7rem; margin-left: 4px; }
    .pill { display: inline-block; padding: 1px 6px; border-radius: 2px; font-size: 0.7rem; font-weight: 600; border: 1px solid var(--border); }
    .st-eol { color: var(--severity-critical); border-color: var(--severity-critical); }
    .st-security-only { color: var(--severity-high); border-color: var(--severity-high); }
    .st-supported { color: var(--status-success); border-color: var(--status-success); }
    .st-unknown, .st-not_evaluated, .st-not_found { color: var(--text-secondary); }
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
  loaded = false;

  ngOnInit(): void {
    this.load();
  }

  setStatus(s: string): void {
    this.status = s;
    this.load();
  }

  private load(): void {
    this.api.getEOLFleet('', this.status).subscribe({
      next: (rows) => { this.rows = rows ?? []; this.loaded = true; this.cdr.markForCheck(); },
      error: () => { this.rows = []; this.loaded = true; this.cdr.markForCheck(); },
    });
  }

  trackByKey(_: number, r: EOLProductUsage): string {
    return r.product + '@' + r.cycle;
  }

  daysLabel(d: number): string {
    return d < 0 ? `(${-d} days ago)` : `(in ${d} days)`;
  }
}

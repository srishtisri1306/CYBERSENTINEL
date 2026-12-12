import React from 'react';
import { AlertCircle, CheckCircle2, Info } from 'lucide-react';

const BADGE_STYLES = {
  Critical: 'bg-rose-50 text-rose-700 border-rose-200',
  High: 'bg-orange-50 text-orange-700 border-orange-200',
  Medium: 'bg-amber-50 text-amber-700 border-amber-200',
  Low: 'bg-sky-50 text-sky-700 border-sky-200',
  Informational: 'bg-slate-100 text-slate-700 border-slate-200',
  Incomplete: 'bg-amber-50 text-amber-700 border-amber-200',
  Unknown: 'bg-slate-100 text-slate-600 border-slate-200',
  'Not available': 'bg-slate-100 text-slate-600 border-slate-200',
  'Confirmed Malicious': 'bg-rose-50 text-rose-700 border-rose-200',
  'Actively Exploited Vulnerability': 'bg-rose-50 text-rose-700 border-rose-200',
  Suspicious: 'bg-amber-50 text-amber-700 border-amber-200',
  'Clean (No Known Threats Found)': 'bg-emerald-50 text-emerald-700 border-emerald-200',
  'Unknown / Not Observed in Threat Feeds': 'bg-slate-100 text-slate-700 border-slate-200',
  'Unknown / Insufficient Evidence': 'bg-slate-100 text-slate-700 border-slate-200',
};

export function SeverityBadge({ value }) {
  const label = value || 'Unknown';
  const style = BADGE_STYLES[label] || 'bg-slate-100 text-slate-700 border-slate-200';
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${style}`}>
      {label}
    </span>
  );
}

export function RiskScoreBar({ score, category }) {
  const numeric = typeof score === 'number' ? Math.max(0, Math.min(100, score)) : null;
  const barColor =
    numeric === null
      ? 'bg-slate-400'
      : numeric >= 85
        ? 'bg-[#E11D48]'
        : numeric >= 70
          ? 'bg-orange-500'
          : numeric >= 50
            ? 'bg-amber-500'
            : numeric >= 25
              ? 'bg-blue-500'
              : 'bg-emerald-500';

  return (
    <div className="space-y-2">
      <div className="flex items-baseline justify-between">
        <div className="flex items-baseline gap-1.5">
          <span className="text-3xl font-bold text-slate-900 tabular-nums">
            {numeric !== null ? numeric : '—'}
          </span>
          <span className="text-xs text-slate-500">/ 100 risk score</span>
        </div>
        <SeverityBadge value={category} />
      </div>
      <div className="h-2.5 w-full rounded-full bg-slate-100 border border-slate-200 overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${barColor}`}
          style={{ width: `${numeric !== null ? numeric : 0}%` }}
        />
      </div>
      <div className="flex justify-between text-[11px] text-slate-400">
        <span>0 (Minimal)</span>
        <span>50 (Moderate)</span>
        <span>100 (Critical)</span>
      </div>
    </div>
  );
}

export function TinyFishProgress({ active, label, steps = [] }) {
  if (!active) return null;
  return (
    <div className="surface-card p-5 border-indigo-200 bg-indigo-50/50 space-y-3">
      <div className="flex items-start gap-3">
        <div className="w-5 h-5 mt-0.5 rounded-full border-2 border-indigo-600 border-t-transparent animate-spin shrink-0" />
        <div>
          <p className="text-sm font-semibold text-slate-900">
            {label || 'Checking official security databases...'}
          </p>
          <p className="text-xs text-slate-600 mt-0.5">
            CyberSentry is reading live security pages and verifying facts. This usually takes 20–60 seconds.
          </p>
        </div>
      </div>
      {steps.length > 0 && (
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
          {steps.map((s, idx) => (
            <div
              key={idx}
              className="bg-white border border-indigo-100 rounded-lg px-3 py-2 text-xs text-slate-700 flex items-center gap-2"
            >
              <span className="w-1.5 h-1.5 rounded-full bg-indigo-600 animate-pulse shrink-0" />
              <span className="truncate">{s}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function ErrorBanner({ errors = [] }) {
  const list = Array.isArray(errors) ? errors.filter(Boolean) : [errors].filter(Boolean);
  if (list.length === 0) return null;
  return (
    <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 flex items-start gap-3 text-sm text-rose-900">
      <AlertCircle className="w-5 h-5 text-rose-600 shrink-0 mt-0.5" />
      <div className="space-y-1 text-xs">
        <div className="font-semibold text-rose-900 text-sm">Could not complete all live checks</div>
        {list.map((err, i) => (
          <div key={i} className="text-rose-700 leading-relaxed">
            {err}
          </div>
        ))}
      </div>
    </div>
  );
}

export function InfoCallout({ title, children, tone = 'info' }) {
  const styles =
    tone === 'success'
      ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
      : 'border-slate-200 bg-white text-slate-800';
  const Icon = tone === 'success' ? CheckCircle2 : Info;
  const iconColor = tone === 'success' ? 'text-emerald-600' : 'text-indigo-600';

  return (
    <div className={`rounded-xl border p-4 flex items-start gap-3 shadow-sm ${styles}`}>
      <Icon className={`w-4 h-4 ${iconColor} shrink-0 mt-0.5`} />
      <div className="text-xs leading-relaxed space-y-0.5">
        {title && <div className="font-semibold text-slate-900">{title}</div>}
        <div className="text-slate-600">{children}</div>
      </div>
    </div>
  );
}

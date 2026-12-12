import React, { useState } from 'react';
import {
  Download,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  BookOpen,
} from 'lucide-react';
import { api } from '../services/api';
import { RiskScoreBar, SeverityBadge } from './StatusBadge';

export default function InvestigationReportView({ investigation }) {
  const [showTechLogs, setShowTechLogs] = useState(false);

  if (!investigation) return null;

  const {
    id,
    risk_assessment,
    report,
    recommendations,
    source_links,
    tinyfish_runs,
    created_at,
  } = investigation;

  return (
    <div className="space-y-5">
      {/* Top Report Summary Bar */}
      <div className="surface-card p-6 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-xs px-2.5 py-0.5 rounded-md bg-slate-100 text-slate-700 border border-slate-200">
              {id}
            </span>
            <SeverityBadge value={investigation.classification} />
            <span className="text-xs text-slate-500">
              Checked {new Date(created_at).toLocaleString()}
            </span>
          </div>
          <h3 className="text-xl font-bold text-slate-900">
            Investigation Report: <span className="text-indigo-700">{investigation.target}</span>
          </h3>
        </div>

        <a
          href={api.getReportPdfUrl(id)}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] text-white font-semibold text-sm transition shadow-sm shrink-0"
        >
          <Download className="w-4 h-4" />
          Download PDF Report
        </a>
      </div>

      {/* Plain-English Summary + Risk Score */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 surface-card p-6 space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <BookOpen className="w-4 h-4 text-indigo-600" />
            <span>Plain-English Summary</span>
          </div>
          <p className="text-sm text-slate-700 leading-relaxed">
            {report?.executive_summary || investigation.summary}
          </p>
          <div className="pt-3 border-t border-slate-100">
            <div className="text-xs font-semibold text-amber-700 mb-1 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5" />
              What Could Happen If Ignored
            </div>
            <p className="text-xs text-slate-600 leading-relaxed">
              {report?.potential_impact}
            </p>
          </div>
        </div>

        <div className="surface-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-slate-900">Risk Score</h4>
            <span className="text-xs text-slate-500">
              Confidence: <strong className="text-slate-900">{risk_assessment?.confidence_score ?? 0}%</strong>
            </span>
          </div>
          <RiskScoreBar score={risk_assessment?.score} category={risk_assessment?.category} />
          {risk_assessment?.incomplete && (
            <p className="text-xs text-amber-700 leading-relaxed">
              Some data sources were unavailable, so this score is marked incomplete.
            </p>
          )}
        </div>
      </div>

      {/* Why We Gave This Score */}
      <div className="surface-card p-6 space-y-3">
        <h4 className="text-sm font-semibold text-slate-900">How This Score Was Calculated</h4>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {(risk_assessment?.reasons || []).map((r, idx) => (
            <div
              key={idx}
              className="surface-inset p-3.5 flex items-start justify-between gap-3"
            >
              <div className="space-y-0.5">
                <div className="text-xs font-semibold text-slate-900">{r.factor}</div>
                <div className="text-xs text-slate-600 leading-relaxed">{r.detail}</div>
              </div>
              <span className="font-mono text-xs text-indigo-700 shrink-0 bg-indigo-50 border border-indigo-100 px-2 py-0.5 rounded-md">
                {r.impact}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Recommended Actions & Verified Facts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="surface-card p-6 space-y-3">
          <h4 className="text-sm font-semibold text-emerald-700 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4" />
            What You Should Do Next
          </h4>
          <ul className="space-y-2.5">
            {(recommendations || []).map((rec, i) => (
              <li
                key={i}
                className="surface-inset p-3 text-xs text-slate-700 leading-relaxed flex items-start gap-2.5"
              >
                <span className="w-5 h-5 rounded-full bg-emerald-100 text-emerald-700 font-semibold flex items-center justify-center shrink-0 text-[11px]">
                  {i + 1}
                </span>
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>

        <div className="surface-card p-6 space-y-3">
          <h4 className="text-sm font-semibold text-slate-900">Verified Facts Collected</h4>
          <ul className="space-y-2 text-xs text-slate-700">
            {(report?.verified_findings || []).map((item, i) => (
              <li key={i} className="surface-inset p-3 leading-relaxed">
                {item}
              </li>
            ))}
          </ul>
        </div>
      </div>

      {/* Sources & Related Links */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="surface-card p-6 space-y-3">
          <h4 className="text-sm font-semibold text-slate-900">Sources Checked</h4>
          <div className="space-y-2">
            {(source_links || []).map((link, i) => (
              <a
                key={i}
                href={link.url}
                target="_blank"
                rel="noopener noreferrer"
                className="surface-inset hover:border-slate-300 px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs transition"
              >
                <span className="font-semibold text-indigo-700 shrink-0">{link.source}</span>
                <span className="text-slate-500 truncate flex-1 text-right">{link.url}</span>
                <ExternalLink className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              </a>
            ))}
            {(!source_links || source_links.length === 0) && (
              <p className="text-xs text-slate-500">No external sources were reachable for this check.</p>
            )}
          </div>
        </div>

        <div className="surface-card p-6 space-y-3">
          <h4 className="text-sm font-semibold text-slate-900">Important Limitations</h4>
          <ul className="space-y-2 text-xs text-slate-600 leading-relaxed">
            {(report?.uncertainties_and_limitations || []).map((lim, i) => (
              <li key={i}>• {lim}</li>
            ))}
          </ul>
        </div>
      </div>

      {/* Collapsible Technical Details */}
      <div className="surface-card overflow-hidden">
        <button
          type="button"
          onClick={() => setShowTechLogs((v) => !v)}
          className="w-full px-6 py-3.5 flex items-center justify-between text-xs font-medium text-slate-600 hover:text-slate-900 transition"
        >
          <span>Technical Details & Related Correlations</span>
          {showTechLogs ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
        </button>

        {showTechLogs && (
          <div className="px-6 pb-5 pt-3 border-t border-slate-100 grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-800">Correlated Intelligence</div>
              {(report?.correlated_intelligence || []).map((c, i) => (
                <div key={i} className="surface-inset px-3 py-2 text-[11px] font-mono text-slate-700">
                  {c}
                </div>
              ))}
            </div>
            <div className="space-y-2">
              <div className="text-xs font-semibold text-slate-800">Live Lookup Status</div>
              {(tinyfish_runs || []).map((run, idx) => (
                <div
                  key={idx}
                  className="surface-inset p-3 text-xs flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-800">{run.source}</div>
                    <div className="text-[11px] text-slate-500 truncate">{run.url}</div>
                    {run.error && <div className="text-[11px] text-rose-600 mt-1">{run.error}</div>}
                  </div>
                  <div className="text-right shrink-0">
                    <span
                      className={`font-mono text-[11px] px-2 py-0.5 rounded ${
                        run.status === 'COMPLETED'
                          ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : 'bg-rose-50 text-rose-700 border border-rose-200'
                      }`}
                    >
                      {run.status}
                    </span>
                    {run.duration_ms ? (
                      <div className="text-[11px] text-slate-500 mt-1">
                        {(run.duration_ms / 1000).toFixed(1)}s
                      </div>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

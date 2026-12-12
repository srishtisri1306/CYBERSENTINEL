import React, { useEffect, useState } from 'react';
import {
  Database,
  AlertOctagon,
  ShieldAlert,
  Flame,
  Globe2,
  FileCheck2,
  RefreshCw,
  Bug,
  Newspaper,
  ArrowRight,
  ExternalLink,
  KeyRound,
  SearchCheck,
  Gauge,
  FileDown,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
  AreaChart,
  Area,
  Cell,
} from 'recharts';
import { api } from '../services/api';
import { SeverityBadge } from '../components/StatusBadge';

const SEVERITY_COLORS = {
  Critical: '#E11D48',
  High: '#F97316',
  Medium: '#F59E0B',
  Low: '#2563EB',
  Informational: '#64748B',
  Unknown: '#94A3B8',
};

export default function OverviewPage({ onNavigate, onSelectInvestigation }) {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadStats = () => {
    setLoading(true);
    setError('');
    api
      .dashboardStats()
      .then((data) => setStats(data))
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadStats();
  }, []);

  const m = stats?.metrics || {
    total_findings: 0,
    critical_vulnerabilities: 0,
    high_risk_findings: 0,
    known_exploited: 0,
    suspicious_indicators: 0,
    total_investigations: 0,
  };

  const kpis = [
    {
      label: 'TOTAL ALERTS',
      value: m.total_findings,
      pill: 'Collected',
      pillClass: 'bg-indigo-50 text-indigo-700',
      note: 'Verified security advisories',
      icon: Database,
      iconBg: 'bg-indigo-600',
    },
    {
      label: 'CRITICAL FLAWS',
      value: m.critical_vulnerabilities,
      pill: 'Urgent',
      pillClass: 'bg-rose-50 text-rose-700',
      note: 'Highest severity alerts',
      icon: AlertOctagon,
      iconBg: 'bg-[#E11D48]',
    },
    {
      label: 'HIGH-RISK ALERTS',
      value: m.high_risk_findings,
      pill: 'Priority',
      pillClass: 'bg-amber-50 text-amber-700',
      note: 'Critical & High combined',
      icon: ShieldAlert,
      iconBg: 'bg-amber-500',
    },
    {
      label: 'ACTIVELY ATTACKED',
      value: m.known_exploited,
      pill: 'Exploited',
      pillClass: 'bg-orange-50 text-orange-700',
      note: 'Confirmed real-world attacks',
      icon: Flame,
      iconBg: 'bg-orange-500',
    },
    {
      label: 'FLAGGED SITES / IPS',
      value: m.suspicious_indicators,
      pill: 'Monitored',
      pillClass: 'bg-blue-50 text-blue-700',
      note: 'Suspicious or malicious IOCs',
      icon: Globe2,
      iconBg: 'bg-blue-600',
    },
    {
      label: 'COMPLETED CHECKS',
      value: m.total_investigations,
      pill: 'Ready',
      pillClass: 'bg-emerald-50 text-emerald-700',
      note: 'Saved reports & PDFs',
      icon: FileCheck2,
      iconBg: 'bg-emerald-600',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Indigo Gradient Welcome Hero Banner matching reference */}
      <section className="rounded-2xl bg-gradient-to-r from-[#1E293B] via-[#1E1B4B] to-[#312E81] px-6 py-7 text-white shadow-sm flex flex-col lg:flex-row lg:items-center justify-between gap-5">
        <div className="space-y-1.5 max-w-2xl">
          <h1 className="text-xl md:text-2xl font-bold tracking-tight">
            CyberSentry AI Threat Workspace
          </h1>
          <p className="text-xs md:text-sm text-indigo-100/85 leading-relaxed">
            Check if a software flaw, website, or IP address is dangerous — backed by live security databases, transparent 0–100 risk scores, and downloadable PDF reports.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            onClick={loadStats}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-white hover:bg-slate-100 text-slate-900 font-semibold text-xs md:text-sm transition shadow-sm"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh Stats
          </button>
          <button
            onClick={() => onNavigate('intelligence')}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] text-white font-semibold text-xs md:text-sm transition shadow-sm"
          >
            <Newspaper className="w-4 h-4" />
            Fetch Live Intelligence
          </button>
        </div>
      </section>

      {/* Setup Banner if TinyFish API Key missing */}
      {stats && !stats.tinyfish_configured && (
        <div className="rounded-2xl border border-amber-200 bg-amber-50 p-4 flex items-start gap-3">
          <KeyRound className="w-5 h-5 text-amber-600 shrink-0 mt-0.5" />
          <div className="text-xs text-amber-900 space-y-1 leading-relaxed">
            <div className="font-semibold text-sm">
              Connect your TinyFish API key to enable live web research
            </div>
            <p className="text-amber-800">
              Add your key to <code className="px-1.5 py-0.5 rounded bg-white border border-amber-200 font-mono">TINYFISH_API_KEY=</code> in the root <code className="px-1.5 py-0.5 rounded bg-white border border-amber-200 font-mono">.env</code> file. Saved reports, charts, and PDF exports work immediately.
            </p>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-xs text-rose-800">
          Could not reach the backend service: {error}
        </div>
      )}

      {/* 6 KPI Stat Cards matching reference card anatomy */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="surface-card surface-card-interactive p-5 flex flex-col justify-between gap-4">
              <div className="flex items-start justify-between gap-3">
                <span className="text-[11px] font-semibold tracking-wider text-slate-500 uppercase leading-snug">
                  {kpi.label}
                </span>
                <div className={`w-9 h-9 rounded-xl ${kpi.iconBg} flex items-center justify-center shrink-0 shadow-sm`}>
                  <Icon className="w-4 h-4 text-white" />
                </div>
              </div>

              <div className="text-3xl font-bold text-slate-900 tabular-nums">
                {loading ? '—' : kpi.value}
              </div>

              <div className="flex items-center gap-2">
                <span className={`px-2 py-0.5 rounded-md text-[11px] font-semibold shrink-0 ${kpi.pillClass}`}>
                  {kpi.pill}
                </span>
                <span className="text-xs text-slate-500 truncate">{kpi.note}</span>
              </div>
            </div>
          );
        })}
      </section>

      {/* Quick Start Actions + How It Works */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <button
          onClick={() => onNavigate('cve')}
          className="surface-card surface-card-interactive p-5 text-left flex items-start gap-3.5 group"
        >
          <div className="w-10 h-10 rounded-xl bg-rose-50 border border-rose-100 flex items-center justify-center shrink-0">
            <Bug className="w-5 h-5 text-[#E11D48]" />
          </div>
          <div className="space-y-1 flex-1">
            <div className="text-sm font-semibold text-slate-900 flex items-center justify-between">
              <span>Check a Software Flaw (CVE)</span>
              <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-[#E11D48] group-hover:translate-x-0.5 transition" />
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              Enter a CVE ID like <span className="font-mono text-slate-700">CVE-2024-3400</span> to check severity, active attacks, and fix steps.
            </p>
          </div>
        </button>

        <button
          onClick={() => onNavigate('indicator')}
          className="surface-card surface-card-interactive p-5 text-left flex items-start gap-3.5 group"
        >
          <div className="w-10 h-10 rounded-xl bg-blue-50 border border-blue-100 flex items-center justify-center shrink-0">
            <Globe2 className="w-5 h-5 text-blue-600" />
          </div>
          <div className="space-y-1 flex-1">
            <div className="text-sm font-semibold text-slate-900 flex items-center justify-between">
              <span>Check a Website, Link, or IP</span>
              <ArrowRight className="w-4 h-4 text-slate-400 group-hover:text-blue-600 group-hover:translate-x-0.5 transition" />
            </div>
            <p className="text-xs text-slate-500 leading-relaxed">
              Safely check malware and phishing reports without visiting the target URL directly.
            </p>
          </div>
        </button>

        <div className="surface-card p-5 flex items-start gap-3.5">
          <div className="w-10 h-10 rounded-xl bg-indigo-50 border border-indigo-100 flex items-center justify-center shrink-0">
            <SearchCheck className="w-5 h-5 text-indigo-600" />
          </div>
          <div className="space-y-1">
            <div className="text-sm font-semibold text-slate-900">How It Works</div>
            <p className="text-xs text-slate-500 leading-relaxed">
              <span className="inline-flex items-center gap-1 font-medium text-slate-700"><Gauge className="w-3 h-3" /> Live checks</span> → transparent 0–100 score → <span className="inline-flex items-center gap-1 font-medium text-slate-700"><FileDown className="w-3 h-3" /> PDF report</span>.
            </p>
          </div>
        </div>
      </section>

      {/* Recently Collected Alerts & Recent Investigations Split Cards */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="surface-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-slate-900">Latest Security Alerts</h2>
            <button
              onClick={() => onNavigate('intelligence')}
              className="px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 transition"
            >
              View All
            </button>
          </div>

          <div className="space-y-2.5">
            {(stats?.recent_findings || []).map((item) => (
              <div key={item.id} className="surface-inset p-3.5 space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="text-sm font-semibold text-slate-900 leading-snug">{item.title}</div>
                  <SeverityBadge value={item.severity} />
                </div>
                <div className="flex items-center justify-between text-xs text-slate-500">
                  <span>
                    {item.source_name} • {item.published_date}
                  </span>
                  <a
                    href={item.source_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-indigo-600 hover:text-indigo-800 font-medium"
                  >
                    Source <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
              </div>
            ))}
            {(!stats?.recent_findings || stats.recent_findings.length === 0) && (
              <div className="surface-inset py-8 text-center text-xs text-slate-500">
                No security alerts collected yet. Click <strong>Fetch Live Intelligence</strong> to start.
              </div>
            )}
          </div>
        </div>

        <div className="surface-card p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-bold text-slate-900">Recent Investigations</h2>
            <button
              onClick={() => onNavigate('reports')}
              className="px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 transition"
            >
              View All
            </button>
          </div>

          <div className="space-y-2.5">
            {(stats?.recent_investigations || []).map((inv) => (
              <button
                key={inv.id}
                onClick={() => onSelectInvestigation(inv.id)}
                className="w-full text-left surface-inset surface-card-interactive p-3.5 flex items-center justify-between gap-3"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-indigo-700 font-semibold">{inv.id}</span>
                    <span className="text-[10px] uppercase px-1.5 py-0.5 rounded bg-slate-200/70 text-slate-700 font-semibold">
                      {inv.investigation_type}
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-slate-900 mt-1 truncate">{inv.target}</div>
                  <div className="text-xs text-slate-500 mt-0.5">{inv.classification}</div>
                </div>
                <div className="text-right shrink-0 space-y-1">
                  <SeverityBadge value={inv.risk_category} />
                  <div className="text-xs font-mono text-slate-700">
                    {inv.risk_score !== null && inv.risk_score !== undefined
                      ? `${inv.risk_score}/100`
                      : 'Incomplete'}
                  </div>
                </div>
              </button>
            ))}
            {(!stats?.recent_investigations || stats.recent_investigations.length === 0) && (
              <div className="surface-inset py-8 text-center text-xs text-slate-500">
                No completed checks yet. Run a CVE or Website/IP check to generate your first report.
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Light-Mode Charts */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="surface-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-bold text-slate-900">Alerts by Severity</h3>
            <p className="text-xs text-slate-500">Computed from stored threat intelligence</p>
          </div>
          {stats?.severity_breakdown?.length > 0 ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={stats.severity_breakdown}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="severity" stroke="#64748B" fontSize={12} />
                  <YAxis stroke="#64748B" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#E2E8F0',
                      borderRadius: 10,
                      fontSize: 12,
                      color: '#0F172A',
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {stats.severity_breakdown.map((entry, idx) => (
                      <Cell key={idx} fill={SEVERITY_COLORS[entry.severity] || '#4F46E5'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-56 surface-inset flex items-center justify-center text-xs text-slate-400">
              Severity chart populates automatically once alerts are collected.
            </div>
          )}
        </div>

        <div className="surface-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-bold text-slate-900">Daily Investigation Activity</h3>
            <p className="text-xs text-slate-500">Alerts & checks recorded per day (UTC)</p>
          </div>
          {stats?.activity_timeline?.length > 0 ? (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={stats.activity_timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" />
                  <XAxis dataKey="date" stroke="#64748B" fontSize={12} />
                  <YAxis stroke="#64748B" fontSize={12} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      borderColor: '#E2E8F0',
                      borderRadius: 10,
                      fontSize: 12,
                      color: '#0F172A',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="findings"
                    stroke="#4F46E5"
                    fill="#4F46E5"
                    fillOpacity={0.14}
                    name="Alerts"
                  />
                  <Area
                    type="monotone"
                    dataKey="investigations"
                    stroke="#E11D48"
                    fill="#E11D48"
                    fillOpacity={0.14}
                    name="Checks"
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-56 surface-inset flex items-center justify-center text-xs text-slate-400">
              Activity timeline populates automatically after your first scan or check.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

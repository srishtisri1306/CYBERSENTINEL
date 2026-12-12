import React, { useState } from 'react';
import { Globe2, Search, ShieldCheck, AlertTriangle, CheckCircle2, HelpCircle } from 'lucide-react';
import { api } from '../services/api';
import { ErrorBanner, InfoCallout, SeverityBadge, TinyFishProgress } from '../components/StatusBadge';
import InvestigationReportView from '../components/InvestigationReportView';

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;
const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const URL_REGEX = /^https?:\/\/[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?(?:\/[^\s]*)?$/;

const EXAMPLE_INDICATORS = ['example.com', '8.8.8.8', 'https://example.com'];

function detectIndicatorType(val) {
  const s = val.trim();
  if (!s) return null;
  if (IPV4_REGEX.test(s) || (s.includes(':') && !s.startsWith('http'))) return 'ip';
  if (URL_REGEX.test(s)) return 'url';
  if (DOMAIN_REGEX.test(s.replace(/\.$/, ''))) return 'domain';
  return null;
}

const TYPE_LABELS = {
  domain: 'Website Domain',
  url: 'Web Link (URL)',
  ip: 'IP Address',
};

function VerdictBanner({ classification, target }) {
  if (!classification) return null;
  const lower = classification.toLowerCase();
  if (lower.includes('malicious')) {
    return (
      <div className="rounded-2xl border border-rose-200 bg-rose-50 p-5 flex items-start gap-3.5">
        <AlertTriangle className="w-6 h-6 text-rose-600 shrink-0 mt-0.5" />
        <div>
          <div className="text-base font-bold text-rose-900">Warning: Confirmed Malicious Activity</div>
          <p className="text-xs text-rose-800 mt-1 leading-relaxed">
            Security threat databases explicitly link <strong className="font-mono">{target}</strong> to malware, phishing, or malicious infrastructure. Avoid opening it and block it on your network.
          </p>
        </div>
      </div>
    );
  }
  if (lower.includes('suspicious')) {
    return (
      <div className="rounded-2xl border border-amber-200 bg-amber-50 p-5 flex items-start gap-3.5">
        <AlertTriangle className="w-6 h-6 text-amber-600 shrink-0 mt-0.5" />
        <div>
          <div className="text-base font-bold text-amber-900">Caution: Suspicious Signals Found</div>
          <p className="text-xs text-amber-800 mt-1 leading-relaxed">
            <strong className="font-mono">{target}</strong> appeared in suspicious threat reports. Verify ownership before trusting it.
          </p>
        </div>
      </div>
    );
  }
  if (lower.includes('clean')) {
    return (
      <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-5 flex items-start gap-3.5">
        <CheckCircle2 className="w-6 h-6 text-emerald-600 shrink-0 mt-0.5" />
        <div>
          <div className="text-base font-bold text-emerald-900">No Known Threats Found</div>
          <p className="text-xs text-emerald-800 mt-1 leading-relaxed">
            Checked reputation feeds did not report malicious activity for <strong className="font-mono">{target}</strong>.
          </p>
        </div>
      </div>
    );
  }
  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 flex items-start gap-3.5 shadow-sm">
      <HelpCircle className="w-6 h-6 text-slate-500 shrink-0 mt-0.5" />
      <div>
        <div className="text-base font-bold text-slate-900">Unknown — Not Listed in Threat Feeds</div>
        <p className="text-xs text-slate-600 mt-1 leading-relaxed">
          <strong className="font-mono">{target}</strong> has not been flagged in the queried databases. Unknown does not automatically mean malicious — it simply means there is not enough public threat evidence yet.
        </p>
      </div>
    </div>
  );
}

export default function IndicatorInvestigationPage() {
  const [input, setInput] = useState('example.com');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [errors, setErrors] = useState([]);

  const detectedType = detectIndicatorType(input);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const cleaned = input.trim();
    const kind = detectIndicatorType(cleaned);
    if (!kind) {
      setErrors([
        'Please enter a valid domain (example.com), web link (https://example.com), or IP address (8.8.8.8).',
      ]);
      return;
    }
    setLoading(true);
    setErrors([]);
    try {
      const data =
        kind === 'ip'
          ? await api.investigateIp(cleaned)
          : await api.investigateDomain(cleaned);
      setResult(data);
      if (data.errors?.length) {
        setErrors(data.errors);
      }
    } catch (err) {
      setErrors([err.message]);
    } finally {
      setLoading(false);
    }
  };

  const f = result?.findings || {};

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Check a Website, Link, or IP Address</h1>
        <p className="text-sm text-slate-500 mt-1">
          Find out if a web address or server IP has been reported for phishing, malware, or botnets — safely, without ever opening the site directly.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="surface-card p-5 space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Enter domain, URL, or IP (e.g. example.com or 8.8.8.8)"
              className="w-full bg-slate-50 border border-slate-200 focus:border-indigo-500 focus:bg-white rounded-xl pl-10 pr-36 py-2.5 text-sm font-mono text-slate-900 placeholder-slate-400 outline-none"
            />
            {input.trim() && (
              <span
                className={`absolute right-3 top-2.5 text-[11px] font-medium px-2 py-0.5 rounded border ${
                  detectedType
                    ? 'bg-indigo-50 border-indigo-200 text-indigo-700'
                    : 'bg-rose-50 border-rose-200 text-rose-700'
                }`}
              >
                {detectedType ? TYPE_LABELS[detectedType] : 'Check format'}
              </span>
            )}
          </div>

          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-6 py-2.5 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] disabled:opacity-60 text-white font-semibold text-sm transition shadow-sm shrink-0"
          >
            <Globe2 className="w-4 h-4" />
            {loading ? 'Checking...' : 'Check Safety'}
          </button>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-slate-500">Try an example:</span>
            {EXAMPLE_INDICATORS.map((ex) => (
              <button
                key={ex}
                type="button"
                onClick={() => setInput(ex)}
                className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-200 font-mono text-slate-700 transition"
              >
                {ex}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-1.5 text-slate-500">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 shrink-0" />
            <span>Safe lookup — never visits risky URLs directly</span>
          </div>
        </div>
      </form>

      {!result && !loading && (
        <InfoCallout title="How safety checking works">
          CyberSentry searches <strong>AlienVault OTX</strong> (community threat reports) and <strong>URLhaus</strong> (active malware link tracker) for records mentioning your domain or IP, then translates the evidence into a clear verdict.
        </InfoCallout>
      )}

      <TinyFishProgress
        active={loading}
        label={`Checking reputation databases for ${input.trim()}...`}
        steps={[
          'Searching AlienVault OTX threat reports',
          'Checking URLhaus malware listings',
          'Cross-checking saved alerts',
        ]}
      />

      <ErrorBanner errors={errors} />

      {result && (
        <div className="space-y-6">
          <VerdictBanner classification={result.classification} target={f.indicator || result.target} />

          <div className="surface-card p-6 space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div>
                <div className="text-xs text-slate-500">{TYPE_LABELS[f.indicator_type] || 'Target'}</div>
                <h2 className="text-lg font-bold font-mono text-slate-900">{f.indicator || result.target}</h2>
              </div>
              <SeverityBadge value={result.classification} />
            </div>

            <p className="text-sm text-slate-700 leading-relaxed">{f.reputation_summary}</p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div className="surface-inset p-3.5">
                <div className="text-slate-500 font-medium mb-1">Threat Categories Observed</div>
                <div className="text-slate-800">
                  {f.threat_categories?.length ? f.threat_categories.join(', ') : 'None observed'}
                </div>
              </div>
              <div className="surface-inset p-3.5">
                <div className="text-slate-500 font-medium mb-1">Related Software Flaws (CVEs)</div>
                <div className="text-slate-800 font-mono">
                  {f.associated_cves?.length ? f.associated_cves.join(', ') : 'None observed'}
                </div>
              </div>
              <div className="surface-inset p-3.5">
                <div className="text-slate-500 font-medium mb-1">Threat Feed Signals</div>
                <div className="text-slate-800">
                  OTX Reports: {f.otx_pulse_count ?? 0} • URLhaus Listed:{' '}
                  {f.urlhaus_listed === null || f.urlhaus_listed === undefined
                    ? 'Unavailable'
                    : f.urlhaus_listed
                      ? 'Yes'
                      : 'No'}
                </div>
              </div>
            </div>

            {f.detection_evidence?.length > 0 && (
              <div className="surface-inset p-4 space-y-1.5">
                <div className="text-xs font-semibold text-slate-900">Evidence Found</div>
                {f.detection_evidence.map((ev, i) => (
                  <div key={i} className="text-xs text-slate-600 leading-relaxed">
                    • {ev}
                  </div>
                ))}
              </div>
            )}
          </div>

          <InvestigationReportView investigation={result} />
        </div>
      )}
    </div>
  );
}

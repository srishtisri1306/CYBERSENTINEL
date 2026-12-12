import React, { useEffect, useState } from 'react';
import { Bug, Search } from 'lucide-react';
import { api } from '../services/api';
import { ErrorBanner, InfoCallout, SeverityBadge, TinyFishProgress } from '../components/StatusBadge';
import InvestigationReportView from '../components/InvestigationReportView';

const EXAMPLE_CVES = ['CVE-2024-3400', 'CVE-2021-44228', 'CVE-2023-4966'];

export default function CveInvestigationPage({ initialCve = '' }) {
  const [cveInput, setCveInput] = useState(initialCve || 'CVE-2024-3400');
  const [exposure, setExposure] = useState('unknown');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [errors, setErrors] = useState([]);

  useEffect(() => {
    if (initialCve) {
      setCveInput(initialCve);
    }
  }, [initialCve]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    const cleaned = cveInput.trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,}$/.test(cleaned)) {
      setErrors(['Please enter a valid CVE ID, like CVE-2024-3400.']);
      return;
    }
    setLoading(true);
    setErrors([]);
    try {
      const data = await api.investigateCve(cleaned, exposure);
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
        <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Check a Software Vulnerability</h1>
        <p className="text-sm text-slate-500 mt-1">
          A CVE is a standardized ID for a known software security flaw. Enter one below to see how dangerous it is and whether attackers are actively exploiting it.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="surface-card p-5 space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
            <input
              type="text"
              value={cveInput}
              onChange={(e) => setCveInput(e.target.value)}
              placeholder="Enter CVE ID (for example: CVE-2024-3400)"
              className="w-full bg-slate-50 border border-slate-200 focus:border-indigo-500 focus:bg-white rounded-xl pl-10 pr-4 py-2.5 text-sm font-mono text-slate-900 placeholder-slate-400 outline-none"
            />
          </div>

          <select
            value={exposure}
            onChange={(e) => setExposure(e.target.value)}
            title="Where this software runs in your environment"
            className="bg-slate-50 border border-slate-200 rounded-xl px-3.5 py-2.5 text-sm text-slate-700 outline-none"
          >
            <option value="unknown">Exposure: Not specified</option>
            <option value="internet_facing">Exposed to the Internet</option>
            <option value="internal">Internal Company Network Only</option>
            <option value="isolated">Isolated / Offline System</option>
          </select>

          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-6 py-2.5 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] disabled:opacity-60 text-white font-semibold text-sm transition shadow-sm shrink-0"
          >
            <Bug className="w-4 h-4" />
            {loading ? 'Checking...' : 'Investigate CVE'}
          </button>
        </div>

        <div className="flex items-center gap-2 flex-wrap text-xs">
          <span className="text-slate-500">Try an example:</span>
          {EXAMPLE_CVES.map((ex) => (
            <button
              key={ex}
              type="button"
              onClick={() => setCveInput(ex)}
              className="px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-200 font-mono text-slate-700 transition"
            >
              {ex}
            </button>
          ))}
        </div>
      </form>

      {!result && !loading && (
        <InfoCallout title="What happens when you click Investigate CVE?">
          CyberSentry checks three independent sources: <strong>NIST NVD</strong> (official flaw details & technical score), <strong>CISA KEV</strong> (whether the US government confirms real-world attacks), and <strong>FIRST EPSS</strong> (the statistical probability of attacks in the next 30 days).
        </InfoCallout>
      )}

      <TinyFishProgress
        active={loading}
        label={`Investigating ${cveInput.trim().toUpperCase()}...`}
        steps={[
          'Reading NIST NVD advisory',
          'Checking CISA Known Exploited list',
          'Checking EPSS attack probability',
        ]}
      />

      <ErrorBanner errors={errors} />

      {result && (
        <div className="space-y-6">
          <div className="surface-card p-6 space-y-5">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div>
                <div className="text-xs text-slate-500">Vulnerability ID</div>
                <h2 className="text-xl font-bold font-mono text-slate-900">{f.cve_id || result.target}</h2>
              </div>
              <div className="flex items-center gap-2">
                <SeverityBadge value={f.severity} />
                {f.in_cisa_kev && <SeverityBadge value="Confirmed Malicious" />}
              </div>
            </div>

            <p className="text-sm text-slate-700 leading-relaxed">{f.description || 'Not available'}</p>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
              <div className="surface-inset p-4 space-y-1">
                <div className="text-xs font-medium text-slate-500">Technical Severity (CVSS)</div>
                <div className="text-xl font-bold text-slate-900">
                  {f.cvss_score !== null && f.cvss_score !== undefined ? `${f.cvss_score} / 10` : 'Not available'}
                </div>
                <p className="text-[11px] text-slate-500">
                  Measures how severe the flaw is technically if someone can reach it.
                </p>
              </div>

              <div className="surface-inset p-4 space-y-1">
                <div className="text-xs font-medium text-slate-500">30-Day Attack Likelihood (EPSS)</div>
                <div className="text-xl font-bold text-indigo-700">
                  {f.epss_score !== null && f.epss_score !== undefined
                    ? `${(f.epss_score * 100).toFixed(2)}%`
                    : 'Not available'}
                </div>
                <p className="text-[11px] text-slate-500">
                  Estimated chance attackers will actively exploit this flaw soon.
                </p>
              </div>

              <div className="surface-inset p-4 space-y-1">
                <div className="text-xs font-medium text-slate-500">Active Real-World Attacks</div>
                <div className="text-base font-bold text-slate-900 mt-0.5">
                  {f.in_cisa_kev ? 'Yes — Confirmed in CISA KEV' : 'Not listed in CISA KEV'}
                </div>
                <p className="text-[11px] text-slate-500">
                  {f.exploitation_status || 'Status unavailable'}
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div className="surface-inset p-3.5">
                <div className="text-slate-500 font-medium mb-1">Affected Software</div>
                <div className="text-slate-800">
                  {f.affected_products?.length ? f.affected_products.join(', ') : 'Not available'}
                </div>
              </div>
              <div className="surface-inset p-3.5">
                <div className="text-slate-500 font-medium mb-1">First Published</div>
                <div className="text-slate-800 font-mono">{f.published_date || 'Not available'}</div>
              </div>
              <div className="surface-inset p-3.5">
                <div className="text-slate-500 font-medium mb-1">Last Updated</div>
                <div className="text-slate-800 font-mono">{f.last_modified_date || 'Not available'}</div>
              </div>
            </div>
          </div>

          <InvestigationReportView investigation={result} />
        </div>
      )}
    </div>
  );
}

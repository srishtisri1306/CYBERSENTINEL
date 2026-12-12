import React, { useEffect, useState } from 'react';
import { RefreshCw, Search, ExternalLink, Bug, Check } from 'lucide-react';
import { api } from '../services/api';
import { ErrorBanner, InfoCallout, SeverityBadge, TinyFishProgress } from '../components/StatusBadge';

const SOURCE_HELPERS = {
  cisa_kev: 'US government list of flaws attackers are actively using right now',
  nvd: 'Official US database of known software security vulnerabilities',
  thehackernews: 'Daily cybersecurity news, breaches, and threat advisories',
  microsoft_security: 'Microsoft threat research & enterprise security updates',
  google_cti: 'Google Cloud threat intelligence & malware campaign reports',
  mitre_attack: 'Catalog of real-world attacker tactics and techniques',
  alienvault_otx: 'Community threat exchange sharing malicious domains & IPs',
  urlhaus: 'Abuse.ch feed tracking active malware distribution links',
};

const SEVERITY_PILLS = ['all', 'Critical', 'High', 'Medium', 'Low'];

export default function ThreatIntelPage({ onInvestigateCve }) {
  const [sources, setSources] = useState([]);
  const [selectedSources, setSelectedSources] = useState(['cisa_kev', 'nvd', 'thehackernews']);
  const [topicFilter, setTopicFilter] = useState('');
  const [items, setItems] = useState([]);
  const [feedSources, setFeedSources] = useState([]);
  const [query, setQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [collecting, setCollecting] = useState(false);
  const [loadingFeed, setLoadingFeed] = useState(true);
  const [collectResult, setCollectResult] = useState(null);
  const [errors, setErrors] = useState([]);

  const loadFeed = async (overrides = {}) => {
    setLoadingFeed(true);
    try {
      const data = await api.intelligenceFeed({
        q: overrides.q !== undefined ? overrides.q : query,
        severity: overrides.severity !== undefined ? overrides.severity : severityFilter,
        source: overrides.source !== undefined ? overrides.source : sourceFilter,
      });
      setItems(data.items || []);
      setFeedSources(data.sources || []);
    } catch (err) {
      setErrors([err.message]);
    } finally {
      setLoadingFeed(false);
    }
  };

  useEffect(() => {
    api.sources().then((d) => setSources(d.sources || [])).catch(() => {});
    loadFeed();
  }, []);

  const toggleSource = (id) => {
    setSelectedSources((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleFetchLive = async () => {
    if (selectedSources.length === 0) {
      setErrors(['Pick at least one security source below before scanning.']);
      return;
    }
    setCollecting(true);
    setErrors([]);
    setCollectResult(null);
    try {
      const res = await api.collectIntelligence(selectedSources, topicFilter.trim());
      setCollectResult(res);
      if (res.errors?.length) {
        setErrors(res.errors);
      }
      await loadFeed();
    } catch (err) {
      setErrors([err.message]);
    } finally {
      setCollecting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Live Threat Feed</h1>
          <p className="text-sm text-slate-500 mt-1">
            Gather the latest vulnerability warnings and security news from trusted organizations, summarized in one place.
          </p>
        </div>
        <button
          onClick={handleFetchLive}
          disabled={collecting}
          className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] disabled:opacity-60 text-white font-semibold text-sm transition shadow-sm shrink-0"
        >
          <RefreshCw className={`w-4 h-4 ${collecting ? 'animate-spin' : ''}`} />
          {collecting ? 'Scanning Sources...' : 'Fetch Live Intelligence'}
        </button>
      </div>

      {/* Source Selector */}
      <div className="surface-card p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-bold text-slate-900">1. Choose which sources to scan</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Selecting 2–3 sources keeps scans fast. Duplicates are automatically removed.
            </p>
          </div>
          <input
            type="text"
            value={topicFilter}
            onChange={(e) => setTopicFilter(e.target.value)}
            placeholder="Optional topic filter (e.g. ransomware, Chrome, VPN)"
            className="w-full md:w-80 bg-slate-50 border border-slate-200 focus:border-indigo-500 focus:bg-white rounded-xl px-3.5 py-2 text-xs text-slate-900 placeholder-slate-400 outline-none"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {sources.map((src) => {
            const active = selectedSources.includes(src.id);
            return (
              <button
                key={src.id}
                type="button"
                onClick={() => toggleSource(src.id)}
                className={`text-left p-3.5 rounded-xl border transition flex flex-col justify-between gap-1.5 ${
                  active
                    ? 'bg-indigo-50/70 border-indigo-300 text-slate-900'
                    : 'bg-slate-50 border-slate-200 text-slate-600 hover:border-slate-300'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-900">{src.name}</span>
                  <span
                    className={`w-4 h-4 rounded flex items-center justify-center border shrink-0 ${
                      active
                        ? 'bg-[#E11D48] border-[#E11D48] text-white'
                        : 'border-slate-300 bg-white'
                    }`}
                  >
                    {active && <Check className="w-3 h-3 stroke-[3]" />}
                  </span>
                </div>
                <p className="text-[11px] text-slate-500 leading-snug">
                  {SOURCE_HELPERS[src.id] || src.category}
                </p>
              </button>
            );
          })}
        </div>
      </div>

      <TinyFishProgress
        active={collecting}
        label="Reading selected security websites..."
        steps={sources.filter((s) => selectedSources.includes(s.id)).map((s) => s.name)}
      />

      {collectResult && (
        <InfoCallout
          tone={collectResult.inserted_count > 0 ? 'success' : 'info'}
          title="Scan Complete"
        >
          Added <strong>{collectResult.inserted_count}</strong> new alert(s) to your feed
          {collectResult.duplicate_count > 0
            ? ` (${collectResult.duplicate_count} already saved earlier).`
            : '.'}
        </InfoCallout>
      )}

      <ErrorBanner errors={errors} />

      {/* Search & Filter */}
      <div className="surface-card p-4 space-y-3">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-2.5" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadFeed()}
              placeholder="Search by keyword, product name, or CVE ID..."
              className="w-full bg-slate-50 border border-slate-200 focus:border-indigo-500 focus:bg-white rounded-xl pl-9 pr-3 py-2 text-sm text-slate-900 placeholder-slate-400 outline-none"
            />
          </div>
          <select
            value={sourceFilter}
            onChange={(e) => {
              setSourceFilter(e.target.value);
              loadFeed({ source: e.target.value });
            }}
            className="bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-sm text-slate-700 outline-none"
          >
            <option value="all">All Sources</option>
            {feedSources.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <button
            onClick={() => loadFeed()}
            className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-sm font-medium text-white transition"
          >
            Search
          </button>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-xs text-slate-500 mr-1">Severity:</span>
          {SEVERITY_PILLS.map((sev) => (
            <button
              key={sev}
              onClick={() => {
                setSeverityFilter(sev);
                loadFeed({ severity: sev });
              }}
              className={`px-3 py-1 rounded-full text-xs font-medium border transition ${
                severityFilter === sev
                  ? 'bg-[#E11D48] border-[#E11D48] text-white'
                  : 'bg-slate-50 border-slate-200 text-slate-600 hover:bg-slate-100'
              }`}
            >
              {sev === 'all' ? 'All' : sev}
            </button>
          ))}
        </div>
      </div>

      {/* Feed Items */}
      {loadingFeed ? (
        <div className="surface-card p-10 text-center text-sm text-slate-500">
          Loading saved alerts...
        </div>
      ) : items.length === 0 ? (
        <div className="surface-card p-10 text-center space-y-2">
          <p className="text-sm font-semibold text-slate-800">No security alerts in your feed yet</p>
          <p className="text-xs text-slate-500">
            Click <strong>Fetch Live Intelligence</strong> above to pull the latest real-time security advisories.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {items.map((item) => (
            <article key={item.id} className="surface-card p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="text-xs font-semibold text-indigo-700">
                    {item.source_name}
                    <span className="text-slate-300 mx-1.5">•</span>
                    <span className="text-slate-500 font-normal">{item.threat_category}</span>
                  </div>
                  <SeverityBadge value={item.severity} />
                </div>

                <h3 className="text-base font-bold text-slate-900 leading-snug">{item.title}</h3>
                <p className="text-xs text-slate-600 leading-relaxed">
                  {item.description || 'No description was provided on the source page.'}
                </p>

                {item.cve_ids?.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-slate-500 mr-1">Related flaws:</span>
                    {item.cve_ids.map((cve) => (
                      <button
                        key={cve}
                        onClick={() => onInvestigateCve(cve)}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-50 hover:bg-rose-100 border border-rose-200 text-rose-700 font-mono text-[11px] font-medium transition"
                        title="Click to investigate this CVE"
                      >
                        <Bug className="w-3 h-3" />
                        {cve}
                      </button>
                    ))}
                  </div>
                )}

                {item.affected_technologies?.length > 0 && (
                  <div className="text-xs text-slate-500">
                    <span className="font-medium text-slate-700">Affected software: </span>
                    {item.affected_technologies.join(', ')}
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-slate-100 flex items-center justify-between gap-2 text-xs text-slate-500">
                <span>
                  {item.published_date} • {item.exploitation_status}
                </span>
                <a
                  href={item.source_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-indigo-600 hover:text-indigo-800 font-medium shrink-0"
                >
                  Original article <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

import React, { useEffect, useState } from 'react';
import { FileText, Download, RefreshCw, Search } from 'lucide-react';
import { api } from '../services/api';
import { SeverityBadge } from '../components/StatusBadge';
import InvestigationReportView from '../components/InvestigationReportView';

export default function ReportsPage({ selectedInvestigationId }) {
  const [investigations, setInvestigations] = useState([]);
  const [activeInv, setActiveInv] = useState(null);
  const [filterText, setFilterText] = useState('');
  const [loading, setLoading] = useState(true);

  const loadList = async (preferredId = selectedInvestigationId) => {
    setLoading(true);
    try {
      const data = await api.listInvestigations();
      const items = data.items || [];
      setInvestigations(items);
      if (preferredId) {
        const match = items.find((x) => x.id === preferredId);
        if (match) {
          setActiveInv(match);
        } else {
          const single = await api.getInvestigation(preferredId);
          setActiveInv(single);
        }
      } else if (items.length > 0 && !activeInv) {
        setActiveInv(items[0]);
      }
    } catch {
      // handled cleanly in empty state
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadList(selectedInvestigationId);
  }, [selectedInvestigationId]);

  const filtered = investigations.filter((inv) => {
    const q = filterText.trim().toLowerCase();
    if (!q) return true;
    return (
      inv.target.toLowerCase().includes(q) ||
      inv.id.toLowerCase().includes(q) ||
      inv.investigation_type.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">Saved Investigation Reports</h1>
          <p className="text-sm text-slate-500 mt-1">
            Review past vulnerability and website safety checks, or download a formatted PDF report to share with your team.
          </p>
        </div>
        <button
          onClick={() => loadList(activeInv?.id)}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white hover:bg-slate-50 border border-slate-200 text-xs font-medium text-slate-700 self-start"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {loading ? (
        <div className="surface-card p-10 text-center text-sm text-slate-500">
          Loading saved reports...
        </div>
      ) : investigations.length === 0 ? (
        <div className="surface-card p-10 text-center space-y-2">
          <FileText className="w-8 h-8 text-slate-400 mx-auto" />
          <p className="text-sm text-slate-800 font-semibold">No reports saved yet</p>
          <p className="text-xs text-slate-500">
            Run a CVE check or Website/IP safety check to generate your first report and PDF export.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-4 gap-5 items-start">
          <div className="surface-card p-4 space-y-3 max-h-[78vh] overflow-y-auto">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter history..."
                className="w-full bg-slate-50 border border-slate-200 focus:border-indigo-500 focus:bg-white rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-900 placeholder-slate-400 outline-none"
              />
            </div>

            <div className="space-y-2">
              {filtered.map((inv) => {
                const selected = activeInv?.id === inv.id;
                return (
                  <div
                    key={inv.id}
                    onClick={() => setActiveInv(inv)}
                    className={`cursor-pointer rounded-xl border p-3 transition space-y-1.5 ${
                      selected
                        ? 'bg-indigo-50/70 border-indigo-300'
                        : 'bg-slate-50 border-slate-200 hover:border-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-indigo-700 font-semibold">{inv.id}</span>
                      <SeverityBadge value={inv.risk_assessment?.category} />
                    </div>
                    <div className="text-sm font-semibold text-slate-900 truncate">{inv.target}</div>
                    <div className="flex items-center justify-between text-[11px] text-slate-500">
                      <span className="uppercase">{inv.investigation_type}</span>
                      <a
                        href={api.getReportPdfUrl(inv.id)}
                        onClick={(e) => e.stopPropagation()}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-[#E11D48] hover:text-[#BE123C] font-semibold"
                      >
                        <Download className="w-3 h-3" /> PDF
                      </a>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="xl:col-span-3">
            {activeInv && <InvestigationReportView investigation={activeInv} />}
          </div>
        </div>
      )}
    </div>
  );
}

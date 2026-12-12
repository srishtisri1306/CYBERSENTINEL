import React, { useEffect, useState } from 'react';
import { X, ShieldCheck, Globe2, Gauge, FileDown } from 'lucide-react';
import Sidebar from './components/Sidebar';
import OverviewPage from './pages/OverviewPage';
import ThreatIntelPage from './pages/ThreatIntelPage';
import CveInvestigationPage from './pages/CveInvestigationPage';
import IndicatorInvestigationPage from './pages/IndicatorInvestigationPage';
import ThreatCorrelationPage from './pages/ThreatCorrelationPage';
import ReportsPage from './pages/ReportsPage';
import { api } from './services/api';

const PAGE_LABELS = {
  overview: 'Dashboard Overview',
  intelligence: 'Live Threat Feed',
  cve: 'Vulnerability Check',
  indicator: 'Website & IP Check',
  correlation: 'Threat Connections',
  reports: 'Saved Reports',
};

function HowItWorksModal({ open, onClose }) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-slate-900/50 backdrop-blur-sm" onClick={onClose} />
      <div className="relative z-10 w-full max-w-xl surface-card p-6 space-y-5 shadow-xl">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-[#E11D48] flex items-center justify-center">
              <ShieldCheck className="w-4 h-4 text-white" />
            </div>
            <h2 className="text-lg font-bold text-slate-900">How CyberSentry AI Works</h2>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100"
            aria-label="Close modal"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="space-y-3 text-xs text-slate-600 leading-relaxed">
          <div className="surface-inset p-3.5 flex items-start gap-3">
            <Globe2 className="w-4 h-4 text-indigo-600 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-900">1. Live Evidence Collection</div>
              <p className="mt-0.5">
                Instead of guessing, CyberSentry checks live security catalogs (NIST NVD, CISA KEV, FIRST EPSS, AlienVault OTX, URLhaus) using the TinyFish Web Agent.
              </p>
            </div>
          </div>

          <div className="surface-inset p-3.5 flex items-start gap-3">
            <Gauge className="w-4 h-4 text-indigo-600 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-900">2. Transparent Risk Scoring (0–100)</div>
              <p className="mt-0.5">
                Software flaws are scored using technical severity, real-world attack confirmation, and 30-day attack probability. Websites and IPs are scored separately — unknown addresses are never falsely marked malicious.
              </p>
            </div>
          </div>

          <div className="surface-inset p-3.5 flex items-start gap-3">
            <FileDown className="w-4 h-4 text-indigo-600 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-900">3. Actionable Reports & PDF Export</div>
              <p className="mt-0.5">
                Every check saves a structured report with plain-English recommendations, source links, limitations, and one-click PDF download.
              </p>
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-2 rounded-xl bg-[#E11D48] hover:bg-[#BE123C] text-white font-semibold text-xs transition"
          >
            Got it
          </button>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [activePage, setActivePage] = useState('overview');
  const [health, setHealth] = useState(null);
  const [pendingCve, setPendingCve] = useState('');
  const [selectedReportId, setSelectedReportId] = useState('');
  const [guideOpen, setGuideOpen] = useState(false);

  useEffect(() => {
    const checkHealth = () => {
      api.health().then(setHealth).catch(() => setHealth({ status: 'offline' }));
    };
    checkHealth();
    const timer = setInterval(checkHealth, 30000);
    return () => clearInterval(timer);
  }, []);

  const handleInvestigateCve = (cveId) => {
    setPendingCve(cveId);
    setActivePage('cve');
  };

  const handleSelectInvestigation = (invId) => {
    setSelectedReportId(invId);
    setActivePage('reports');
  };

  return (
    <div className="min-h-screen flex bg-[#F8FAFC] text-slate-900">
      <Sidebar
        activePage={activePage}
        onNavigate={setActivePage}
        health={health}
        onOpenGuide={() => setGuideOpen(true)}
      />

      <div className="flex-1 min-w-0 flex flex-col pt-14 lg:pt-0">
        {/* Crisp White Top Header Bar matching reference */}
        <header className="sticky top-0 z-20 h-14 bg-white border-b border-slate-200 px-5 md:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2 text-xs md:text-sm">
            <span className="text-slate-400 font-medium">CyberSentry</span>
            <span className="text-slate-300">/</span>
            <span className="font-semibold text-slate-800">{PAGE_LABELS[activePage]}</span>
          </div>

          <div className="flex items-center gap-3">
            <span
              className={`hidden sm:inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium border ${
                health?.tinyfish_configured
                  ? 'bg-emerald-50 text-emerald-700 border-emerald-200'
                  : 'bg-amber-50 text-amber-700 border-amber-200'
              }`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  health?.tinyfish_configured ? 'bg-emerald-500' : 'bg-amber-500'
                }`}
              />
              {health?.tinyfish_configured ? 'TinyFish Active' : 'TinyFish Key Needed'}
            </span>

            <div className="flex items-center gap-2.5 pl-2 border-l border-slate-200">
              <div className="w-8 h-8 rounded-full bg-indigo-50 border border-indigo-200 text-indigo-700 font-bold text-xs flex items-center justify-center">
                CS
              </div>
              <div className="hidden md:block leading-tight">
                <div className="text-xs font-semibold text-slate-800">Threat Analyst</div>
                <div className="text-[11px] text-slate-400">SQLite Workspace</div>
              </div>
            </div>
          </div>
        </header>

        <main className="flex-1 p-5 md:p-7 overflow-y-auto">
          <div className="max-w-7xl mx-auto">
            {activePage === 'overview' && (
              <OverviewPage
                onNavigate={setActivePage}
                onSelectInvestigation={handleSelectInvestigation}
              />
            )}
            {activePage === 'intelligence' && (
              <ThreatIntelPage onInvestigateCve={handleInvestigateCve} />
            )}
            {activePage === 'cve' && <CveInvestigationPage initialCve={pendingCve} />}
            {activePage === 'indicator' && <IndicatorInvestigationPage />}
            {activePage === 'correlation' && <ThreatCorrelationPage />}
            {activePage === 'reports' && (
              <ReportsPage selectedInvestigationId={selectedReportId} />
            )}
          </div>
        </main>
      </div>

      <HowItWorksModal open={guideOpen} onClose={() => setGuideOpen(false)} />
    </div>
  );
}

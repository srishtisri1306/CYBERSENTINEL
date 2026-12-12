import React, { useState } from 'react';
import {
  LayoutGrid,
  Newspaper,
  Bug,
  Globe2,
  Share2,
  FileText,
  ShieldCheck,
  Menu,
  X,
  HelpCircle,
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'overview', label: 'Dashboard Overview', icon: LayoutGrid },
  { id: 'intelligence', label: 'Live Threat Feed', icon: Newspaper },
  { id: 'cve', label: 'Vulnerability Check', icon: Bug },
  { id: 'indicator', label: 'Website & IP Check', icon: Globe2 },
  { id: 'correlation', label: 'Threat Connections', icon: Share2 },
  { id: 'reports', label: 'Saved Reports', icon: FileText },
];

export default function Sidebar({ activePage, onNavigate, health, onOpenGuide }) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleNav = (id) => {
    onNavigate(id);
    setMobileOpen(false);
  };

  const navContent = (
    <div className="flex flex-col h-full bg-[#0D1526] text-slate-200">
      {/* Brand Header */}
      <div className="px-5 py-5 border-b border-slate-800/80 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl bg-[#E11D48] flex items-center justify-center shadow-sm">
            <ShieldCheck className="w-5 h-5 text-white" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white leading-tight">
              CyberSentry AI
            </div>
            <div className="text-[10px] font-semibold tracking-wider uppercase text-slate-400 mt-0.5">
              Intelligence Portal
            </div>
          </div>
        </div>
        <button
          onClick={() => setMobileOpen(false)}
          className="lg:hidden p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800"
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Navigation Group */}
      <div className="flex-1 px-3 py-5 overflow-y-auto">
        <div className="px-3 mb-2.5 text-[10px] font-semibold tracking-wider uppercase text-slate-500">
          Workspace
        </div>
        <nav className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                onClick={() => handleNav(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                  active
                    ? 'bg-[#E11D48] text-white shadow-sm'
                    : 'text-slate-300 hover:text-white hover:bg-white/5'
                }`}
              >
                <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-white' : 'text-slate-400'}`} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom Status & Guide */}
      <div className="p-3.5 border-t border-slate-800/80 space-y-2.5">
        <div className="rounded-xl bg-[#151E34] border border-slate-800 px-3.5 py-2.5 flex items-center justify-between text-xs">
          <span className="inline-flex items-center gap-2 text-slate-300 font-medium">
            <span
              className={`w-2 h-2 rounded-full ${
                health?.status === 'ok' ? 'bg-emerald-400' : 'bg-rose-400'
              }`}
            />
            {health?.status === 'ok' ? 'API Connected' : 'API Offline'}
          </span>
          <span className="text-[11px] font-mono text-slate-400">
            v{health?.version || '1.0'}
          </span>
        </div>

        <button
          onClick={onOpenGuide}
          className="w-full flex items-center justify-center gap-2 px-3.5 py-2.5 rounded-xl text-xs font-medium text-slate-200 hover:text-white bg-[#19152B] hover:bg-[#241C3D] border border-rose-500/20 transition"
        >
          <HelpCircle className="w-3.5 h-3.5 text-rose-400" />
          How CyberSentry Works
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Mobile Top Bar */}
      <div className="lg:hidden fixed top-0 inset-x-0 z-30 h-14 bg-[#0D1526] border-b border-slate-800 px-4 flex items-center justify-between">
        <div className="flex items-center gap-2.5">
          <div className="w-7 h-7 rounded-lg bg-[#E11D48] flex items-center justify-center">
            <ShieldCheck className="w-4 h-4 text-white" />
          </div>
          <span className="text-sm font-bold text-white">CyberSentry AI</span>
        </div>
        <button
          onClick={() => setMobileOpen(true)}
          className="p-2 rounded-lg text-slate-300 hover:bg-slate-800"
          aria-label="Open navigation"
        >
          <Menu className="w-5 h-5" />
        </button>
      </div>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-40 flex">
          <div
            className="fixed inset-0 bg-slate-950/60 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] z-10 h-full">{navContent}</aside>
        </div>
      )}

      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex w-64 shrink-0 flex-col min-h-screen sticky top-0 h-screen border-r border-slate-800">
        {navContent}
      </aside>
    </>
  );
}

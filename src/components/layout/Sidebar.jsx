import React from 'react';
import {
  Activity,
  BarChart3,
  Database,
  FileText,
  History,
  LayoutDashboard,
  Scale,
  Search,
  Settings,
  Shield,
  X,
} from 'lucide-react';

export const NAV_SECTIONS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'scanner', label: 'URL Scanner', icon: Search },
  { id: 'dataset', label: 'Dataset Intelligence', icon: Database },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Shield },
  { id: 'risk-analysis', label: 'Risk Analysis', icon: Scale },
  { id: 'model-analytics', label: 'Model Analytics', icon: BarChart3 },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'reports', label: 'Reports', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

function NavList({ activePage, onSelect }) {
  return (
    <nav className="flex-1 px-3 py-4 space-y-0.5 overflow-y-auto" aria-label="Sidebar navigation">
      {NAV_SECTIONS.map((item) => {
        const Icon = item.icon;
        const isActive = activePage === item.id;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => onSelect(item.id)}
            className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm transition-colors text-left whitespace-nowrap ${
              isActive
                ? 'bg-[#131d2e] text-teal-300 font-medium border border-[#293b56]'
                : 'text-slate-400 hover:text-slate-100 hover:bg-[#131d2e]/60 border border-transparent'
            }`}
          >
            <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-teal-400' : 'text-slate-500'}`} strokeWidth={1.75} />
            <span className="truncate">{item.label}</span>
          </button>
        );
      })}
    </nav>
  );
}

export default function Sidebar({ activePage, onSelect, mobileOpen, onCloseMobile, health }) {
  const handleSelect = (id) => {
    onSelect(id);
    onCloseMobile();
  };

  const brandBlock = (
    <div className="h-14 px-5 border-b border-[#1c2a3f] flex items-center justify-between shrink-0">
      <div className="flex items-center gap-2.5 min-w-0">
        <Shield className="w-5 h-5 text-teal-400 shrink-0" strokeWidth={1.8} />
        <span className="font-display text-base font-semibold text-white tracking-tight whitespace-nowrap">
          ThreatLens
        </span>
      </div>
      <button
        type="button"
        onClick={onCloseMobile}
        className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded-md"
        aria-label="Close navigation"
      >
        <X className="w-4 h-4" />
      </button>
    </div>
  );

  const footerBlock = (
    <div className="px-4 py-3.5 border-t border-[#1c2a3f] text-xs text-slate-400 shrink-0">
      <div className="flex items-center gap-2 text-slate-300 font-medium">
        <Activity className="w-3.5 h-3.5 text-slate-500 shrink-0" />
        <span className="truncate">
          {health?.ml_ready ? 'ML model active' : 'Model unavailable'}
        </span>
      </div>
      <div className="mt-1 text-[11px] text-slate-500 truncate">
        {health?.status === 'ok' ? 'API reachable' : 'Checking API status'}
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-[#0c1320] border-r border-[#1c2a3f] sticky top-0 h-screen">
        {brandBlock}
        <NavList activePage={activePage} onSelect={handleSelect} />
        {footerBlock}
      </aside>

      {/* Mobile slide-over sidebar */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative w-72 max-w-[85vw] bg-[#0c1320] border-r border-[#1c2a3f] flex flex-col h-full z-10">
            {brandBlock}
            <NavList activePage={activePage} onSelect={handleSelect} />
            {footerBlock}
          </aside>
        </div>
      )}
    </>
  );
}

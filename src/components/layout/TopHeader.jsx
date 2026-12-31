import React from 'react';
import { Menu } from 'lucide-react';
import { NAV_SECTIONS } from './Sidebar';

export default function TopHeader({ activePage, onOpenMobile, onNavigateScan }) {
  const current = NAV_SECTIONS.find((s) => s.id === activePage) || NAV_SECTIONS[0];

  return (
    <header className="h-14 bg-[#0c1320] border-b border-[#1c2a3f] px-4 sm:px-6 flex items-center justify-between gap-4 sticky top-0 z-30">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobile}
          className="lg:hidden p-2 -ml-2 text-slate-300 hover:text-white rounded-md"
          aria-label="Open navigation menu"
        >
          <Menu className="w-5 h-5" />
        </button>
        <div className="flex items-center gap-2 text-sm min-w-0 whitespace-nowrap">
          <span className="text-slate-500 hidden sm:inline">ThreatLens</span>
          <span className="text-slate-600 hidden sm:inline" aria-hidden="true">
            /
          </span>
          <span className="text-slate-100 font-medium truncate">{current.label}</span>
        </div>
      </div>

      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onNavigateScan}
          className="px-4 py-1.5 text-xs font-semibold text-[#04101a] bg-teal-400 hover:bg-teal-300 rounded-md transition-colors whitespace-nowrap shrink-0"
        >
          Analyze URL
        </button>
      </div>
    </header>
  );
}

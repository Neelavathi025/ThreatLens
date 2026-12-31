import React from 'react';
import { Shield } from 'lucide-react';

export function Panel({ title, subtitle, action, children, className = '' }) {
  return (
    <section className={`bg-[#0e1624] border border-[#1c2a3f] rounded-lg ${className}`}>
      {(title || action) && (
        <div className="px-5 py-4 border-b border-[#1c2a3f] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div className="min-w-0">
            {title && (
              <h2 className="text-sm font-semibold text-slate-100 tracking-tight">{title}</h2>
            )}
            {subtitle && <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function EmptyState({ title, description, actionLabel, onAction }) {
  return (
    <div className="px-6 py-12 text-center flex flex-col items-center justify-center">
      <div className="w-10 h-10 rounded-md border border-[#1c2a3f] bg-[#131d2e] flex items-center justify-center text-slate-400 mb-3">
        <Shield className="w-5 h-5" strokeWidth={1.6} />
      </div>
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="text-xs text-slate-400 mt-1 max-w-md leading-relaxed">{description}</p>
      {actionLabel && onAction && (
        <button
          type="button"
          onClick={onAction}
          className="mt-4 px-4 py-2 text-xs font-medium text-[#04101a] bg-teal-400 hover:bg-teal-300 rounded-md transition-colors whitespace-nowrap"
        >
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function PageHeader({ title, description, action }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3 mb-6">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold text-white tracking-tight">{title}</h1>
        {description && <p className="text-sm text-slate-400 mt-1 max-w-3xl">{description}</p>}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}

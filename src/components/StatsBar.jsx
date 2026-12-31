import React from 'react';

function KpiCell({ label, value, detail, valueClass = 'text-white' }) {
  return (
    <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
      <div className="text-xs font-medium text-slate-400">{label}</div>
      <div className={`text-2xl font-semibold mt-1.5 tabular-nums font-display ${valueClass}`}>
        {value}
      </div>
      {detail && <div className="text-xs text-slate-500 mt-1">{detail}</div>}
    </div>
  );
}

export default function StatsBar({ stats }) {
  if (!stats) return null;

  const total = stats.total || 0;
  const benign = stats.benign_count || 0;
  const malicious = (stats.phishing_count || 0) + (stats.malware_count || 0) + (stats.defacement_count || 0);
  const highRisk = (stats.risk_distribution?.high || 0) + (stats.risk_distribution?.critical || 0);
  const safePct = total > 0 ? `${((benign / total) * 100).toFixed(1)}% of total` : 'No scans yet';
  const threatPct = total > 0 ? `${((malicious / total) * 100).toFixed(1)}% threat rate` : 'No scans yet';

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <KpiCell label="Total URLs analysed" value={total} detail="In-memory buffer (max 500)" />
      <KpiCell label="Safe URLs" value={benign} detail={safePct} valueClass="text-emerald-400" />
      <KpiCell
        label="Malicious URLs"
        value={malicious}
        detail={threatPct}
        valueClass={malicious > 0 ? 'text-red-400' : 'text-slate-100'}
      />
      <KpiCell
        label="High-risk detections"
        value={highRisk}
        detail="Composite score 50 or above"
        valueClass={highRisk > 0 ? 'text-amber-400' : 'text-slate-100'}
      />
    </div>
  );
}

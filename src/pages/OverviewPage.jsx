import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import StatsBar from '../components/StatsBar';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import { useScanHistory, useStats } from '../hooks/useThreatLens';
import {
  LABEL_META,
  RISK_BUCKET_COLORS,
  formatTimestamp,
  getLabelMeta,
  getRiskLevel,
  getScanKey,
} from '../utils/format';

export default function OverviewPage({
  refetchInterval,
  datasetState,
  onNavigate,
  onInspectScan,
}) {
  const { data: stats, isLoading: statsLoading, isError: statsError } = useStats(refetchInterval);
  const { data: history = [], isLoading: historyLoading, isError: historyError } = useScanHistory(refetchInterval);

  if (statsLoading || historyLoading) {
    return (
      <div className="space-y-6">
        <PageHeader
          title="Security Operations Overview"
          description="Live summary of URL threat telemetry, classification distributions, and dataset readiness."
        />
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 rounded-lg bg-[#0e1624] border border-[#1c2a3f] animate-pulse" />
          ))}
        </div>
      </div>
    );
  }

  if (statsError || historyError) {
    return (
      <div>
        <PageHeader title="Security Operations Overview" />
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 text-sm text-red-300">
          Unable to retrieve telemetry from the ThreatLens API. Verify the server is reachable and try again.
        </div>
      </div>
    );
  }

  const total = stats?.total || 0;
  const unknownCount = Math.max(
    0,
    total -
      ((stats?.benign_count || 0) +
        (stats?.phishing_count || 0) +
        (stats?.malware_count || 0) +
        (stats?.defacement_count || 0)),
  );

  const threatData = [
    { name: 'Safe', value: stats?.benign_count || 0, color: LABEL_META.benign.color },
    { name: 'Phishing', value: stats?.phishing_count || 0, color: LABEL_META.phishing.color },
    { name: 'Malware', value: stats?.malware_count || 0, color: LABEL_META.malware.color },
    { name: 'Defacement', value: stats?.defacement_count || 0, color: LABEL_META.defacement.color },
    { name: 'Unknown', value: unknownCount, color: LABEL_META.unknown.color },
  ].filter((item) => item.value > 0);

  const riskData = Object.entries(stats?.risk_distribution || {})
    .map(([key, value]) => ({
      name: key.charAt(0).toUpperCase() + key.slice(1),
      value,
      color: RISK_BUCKET_COLORS[key] || '#64748b',
    }))
    .filter((item) => item.value > 0);

  const recentActivity = history.slice(0, 6);
  const latestThreats = history
    .filter((item) => ['phishing', 'malware', 'defacement'].includes((item.label || '').toLowerCase()))
    .slice(0, 5);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Overview"
        description="Real-time summary of URL scans, detected threats, risk distribution, and dataset processing status."
        action={
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="px-4 py-2 text-xs font-medium text-slate-200 bg-[#0e1624] hover:bg-[#131d2e] border border-[#1c2a3f] rounded-md transition-colors whitespace-nowrap"
          >
            Open URL Scanner
          </button>
        }
      />

      <StatsBar stats={stats} />

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <Panel
          title="Threat distribution"
          subtitle="Classification counts from actual scan history"
          className="xl:col-span-2"
        >
          {threatData.length > 0 ? (
            <div className="p-5 h-[260px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={threatData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="name" axisLine={false} tickLine={false} />
                  <YAxis allowDecimals={false} axisLine={false} tickLine={false} />
                  <Tooltip
                    cursor={{ fill: '#131d2e' }}
                    contentStyle={{
                      backgroundColor: '#090e18',
                      borderColor: '#293b56',
                      borderRadius: '6px',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="value" radius={[3, 3, 0, 0]} maxBarSize={56}>
                    {threatData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="No scan data recorded yet"
              description="Submit a URL in the URL Scanner to populate classification counts and charts from live API results."
              actionLabel="Analyze first URL"
              onAction={() => onNavigate('scanner')}
            />
          )}
        </Panel>

        <Panel title="Risk-level distribution" subtitle="Composite score buckets (0–100)">
          {riskData.length > 0 ? (
            <div className="p-5 flex flex-col justify-between h-[260px]">
              <ResponsiveContainer width="100%" height={180}>
                <PieChart>
                  <Pie
                    data={riskData}
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={74}
                    paddingAngle={3}
                    dataKey="value"
                    stroke="none"
                  >
                    {riskData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#090e18',
                      borderColor: '#293b56',
                      borderRadius: '6px',
                      fontSize: '12px',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div className="flex flex-wrap justify-center gap-x-4 gap-y-1 text-xs text-slate-300">
                {riskData.map((item) => (
                  <span key={item.name} className="tabular-nums">
                    <span style={{ color: item.color }} className="font-semibold">
                      {item.name}
                    </span>
                    <span className="text-slate-500 ml-1">{item.value}</span>
                  </span>
                ))}
              </div>
            </div>
          ) : (
            <EmptyState
              title="Awaiting risk scores"
              description="Low, medium, high, and critical buckets appear once URLs are analysed."
            />
          )}
        </Panel>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <Panel
          title="Recent scanning activity"
          subtitle="Most recent URLs submitted to ThreatLens"
          className="xl:col-span-2"
          action={
            history.length > 0 ? (
              <button
                type="button"
                onClick={() => onNavigate('history')}
                className="text-xs text-teal-400 hover:text-teal-300 whitespace-nowrap"
              >
                View full history
              </button>
            ) : null
          }
        >
          {recentActivity.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-[#1c2a3f]">
                  <tr>
                    <th className="px-5 py-3 font-medium">URL</th>
                    <th className="px-5 py-3 font-medium">Label</th>
                    <th className="px-5 py-3 font-medium text-right">Risk</th>
                    <th className="px-5 py-3 font-medium text-right">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c2a3f]">
                  {recentActivity.map((scan, idx) => {
                    const meta = getLabelMeta(scan.label);
                    const risk = getRiskLevel(scan.risk_score);
                    return (
                      <tr
                        key={getScanKey(scan, idx)}
                        onClick={() => onInspectScan(scan, 'threat-intel')}
                        className="hover:bg-[#131d2e]/70 cursor-pointer transition-colors"
                      >
                        <td className="px-5 py-3 font-mono text-slate-200 max-w-[300px] truncate" title={scan.url}>
                          {scan.url}
                        </td>
                        <td className={`px-5 py-3 font-medium whitespace-nowrap ${meta.textClass}`}>
                          {meta.display}
                        </td>
                        <td className={`px-5 py-3 text-right tabular-nums whitespace-nowrap ${risk.textClass}`}>
                          {(scan.risk_score * 100).toFixed(1)}
                        </td>
                        <td className="px-5 py-3 text-right text-slate-400 whitespace-nowrap tabular-nums">
                          {formatTimestamp(scan.timestamp)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              title="No scanning activity yet"
              description="Recent URL analyses will appear here automatically as scans complete."
            />
          )}
        </Panel>

        <div className="space-y-6">
          <Panel
            title="Latest detected threats"
            subtitle="Phishing, malware, and defacement flags"
          >
            {latestThreats.length > 0 ? (
              <ul className="divide-y divide-[#1c2a3f]">
                {latestThreats.map((threat, idx) => {
                  const meta = getLabelMeta(threat.label);
                  return (
                    <li key={getScanKey(threat, idx)}>
                      <button
                        type="button"
                        onClick={() => onInspectScan(threat, 'risk-analysis')}
                        className="w-full text-left px-5 py-3 hover:bg-[#131d2e]/70 transition-colors"
                      >
                        <div className="font-mono text-xs text-slate-200 truncate" title={threat.url}>
                          {threat.url}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1 flex items-center gap-2 tabular-nums">
                          <span className={meta.textClass}>{meta.display}</span>
                          <span aria-hidden="true">·</span>
                          <span>Score {(threat.risk_score * 100).toFixed(1)}</span>
                          <span aria-hidden="true">·</span>
                          <span>{formatTimestamp(threat.timestamp)}</span>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            ) : (
              <div className="px-5 py-8 text-xs text-slate-400 text-center">
                No malicious URLs detected in the current session.
              </div>
            )}
          </Panel>

          <Panel
            title="Dataset processing status"
            subtitle="Ingestion pipeline overview"
          >
            <div className="p-5 text-xs space-y-3">
              <div className="flex justify-between gap-3">
                <span className="text-slate-400">Loaded dataset</span>
                <span className="text-slate-200 font-medium truncate max-w-[160px]" title={datasetState?.file_name || datasetState?.fileName || ''}>
                  {datasetState?.file_name || datasetState?.fileName || 'None'}
                </span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-slate-400">Format</span>
                <span className="text-slate-200 font-mono uppercase">
                  {datasetState?.format || '—'}
                </span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-slate-400">Records / Valid</span>
                <span className="text-slate-200 tabular-nums">
                  {datasetState
                    ? `${(datasetState.total_records ?? datasetState.totalRows ?? 0).toLocaleString()} / ${(datasetState.valid_urls ?? datasetState.totalRows ?? 0).toLocaleString()}`
                    : '0 / 0'}
                </span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-slate-400">Feature hashing</span>
                <span className="text-slate-300 capitalize">
                  {datasetState?.feature_extraction?.status || 'Idle'}
                </span>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('dataset')}
                className="w-full mt-2 px-3 py-2 text-xs font-medium text-slate-200 bg-[#131d2e] hover:bg-[#1a2840] border border-[#1c2a3f] rounded-md transition-colors"
              >
                Open Dataset Intelligence
              </button>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}

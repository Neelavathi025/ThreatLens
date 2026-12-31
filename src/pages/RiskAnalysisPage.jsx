import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import { useScanHistory } from '../hooks/useThreatLens';
import { extractHostname, getRiskLevel, getScanKey } from '../utils/format';
import { computeScoreBreakdown, extractSignalFindings } from '../utils/riskBreakdown';

export default function RiskAnalysisPage({
  refetchInterval,
  selectedScanId,
  onSelectScanId,
  onNavigate,
}) {
  const { data: history = [], isLoading, isError } = useScanHistory(refetchInterval);

  if (isLoading) {
    return (
      <div>
        <PageHeader title="Risk Analysis" />
        <div className="text-sm text-slate-400 py-8">Loading risk telemetry...</div>
      </div>
    );
  }

  if (isError) {
    return (
      <div>
        <PageHeader title="Risk Analysis" />
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 text-sm text-red-300">
          Failed to retrieve scan history for risk analysis.
        </div>
      </div>
    );
  }

  if (history.length === 0) {
    return (
      <div>
        <PageHeader
          title="Risk Analysis"
          description="Weighted risk factor breakdown, explainable signal contributions, and Bayesian posterior readiness."
        />
        <Panel>
          <EmptyState
            title="No scans available for risk breakdown"
            description="Analyze a URL first to inspect its composite risk calculation and contributing lexical, CTI, age, and typosquatting factors."
            actionLabel="Open URL Scanner"
            onAction={() => onNavigate('scanner')}
          />
        </Panel>
      </div>
    );
  }

  const activeScan =
    history.find((item, idx) => getScanKey(item, idx) === selectedScanId) || history[0];
  const breakdown = computeScoreBreakdown(activeScan);
  const findings = extractSignalFindings(activeScan);
  const risk = getRiskLevel(activeScan.risk_score);

  const chartData = breakdown.components.map((c) => ({
    name: c.label,
    points: Number((c.contribution * 100).toFixed(2)),
    maxPoints: Number((c.weight * 100).toFixed(0)),
  }));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Risk Analysis"
        description="Transparent breakdown of composite risk score weights and observed URL threat indicators."
        action={
          <select
            value={getScanKey(activeScan, 0)}
            onChange={(e) => onSelectScanId(e.target.value)}
            aria-label="Select scanned URL for risk analysis"
            className="bg-[#0e1624] border border-[#293b56] rounded-md px-3 py-2 text-xs text-slate-200 font-mono max-w-xs focus:outline-none focus:border-teal-400"
          >
            {history.map((item, idx) => (
              <option key={getScanKey(item, idx)} value={getScanKey(item, idx)}>
                {extractHostname(item.url)} — {(item.risk_score * 100).toFixed(1)}/100
              </option>
            ))}
          </select>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Panel
          title={activeScan.prediction_available === false ? 'Evidence-only risk score' : 'Composite risk score'}
          subtitle={
            activeScan.prediction_available === false
              ? 'ML classifier unavailable — ML component held at 0.0 (no fabricated probability)'
              : 'Calculated strictly from live backend formula'
          }
          className="lg:col-span-2"
        >
          <div className="p-5 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-2">
              <div className="font-mono text-xs text-slate-300 break-all">{activeScan.url}</div>
              <div className={`text-2xl font-semibold tabular-nums font-display whitespace-nowrap ${risk.textClass}`}>
                {(breakdown.total * 100).toFixed(1)} / 100 · {risk.label}
              </div>
            </div>

            <div className="h-[220px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={chartData}
                  layout="vertical"
                  margin={{ top: 4, right: 20, left: 20, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" domain={[0, 50]} axisLine={false} tickLine={false} />
                  <YAxis type="category" dataKey="name" width={165} axisLine={false} tickLine={false} />
                  <Tooltip
                    cursor={{ fill: '#131d2e' }}
                    contentStyle={{
                      backgroundColor: '#090e18',
                      borderColor: '#293b56',
                      borderRadius: '6px',
                      fontSize: '12px',
                    }}
                    formatter={(val, _name, item) => [`${val} / ${item.payload.maxPoints} pts`, 'Contribution']}
                  />
                  <Bar dataKey="points" radius={[0, 3, 3, 0]} maxBarSize={26}>
                    {chartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.points > 0 ? '#14b8a6' : '#293b56'} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </Panel>

        <Panel
          title="Bayesian risk probability"
          subtitle="Posterior probability estimation"
        >
          <div className="p-5 space-y-3 text-xs leading-relaxed">
            <div className="text-slate-300 font-medium">Awaiting calibrated priors &amp; likelihoods</div>
            <p className="text-slate-400">
              Bayesian posterior probability estimation requires empirical class priors P(Y) and feature likelihoods P(X|Y) estimated from a real labeled training dataset via the Python backend pipeline.
            </p>
            <p className="text-slate-500">
              No synthetic Bayesian probabilities are displayed here. Until the backend model is trained and connected, rely on the deterministic composite score breakdown on the left.
            </p>
          </div>
        </Panel>
      </div>

      <Panel
        title="Weight formula components"
        subtitle="score = (classifier × 0.5) + (CTI × 0.3) + (domain age × 0.1) + (typosquatting × 0.1)"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-[#1c2a3f]">
              <tr>
                <th className="px-5 py-3 font-medium">Component</th>
                <th className="px-5 py-3 font-medium">Evidence</th>
                <th className="px-5 py-3 font-medium text-right">Weight</th>
                <th className="px-5 py-3 font-medium text-right">Raw</th>
                <th className="px-5 py-3 font-medium text-right">Points</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2a3f]">
              {breakdown.components.map((item) => (
                <tr key={item.key}>
                  <td className="px-5 py-3 text-slate-200 font-medium whitespace-nowrap">{item.label}</td>
                  <td className="px-5 py-3 text-slate-400">{item.detail}</td>
                  <td className="px-5 py-3 text-right tabular-nums text-slate-400">
                    {(item.weight * 100).toFixed(0)}%
                  </td>
                  <td className="px-5 py-3 text-right tabular-nums text-slate-300">
                    {item.raw.toFixed(2)}
                  </td>
                  <td className="px-5 py-3 text-right tabular-nums text-teal-400 font-medium">
                    {(item.contribution * 100).toFixed(2)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel
        title="Observed risk factors"
        subtitle="Factual URL indicators contributing to this assessment"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-[#1c2a3f]">
              <tr>
                <th className="px-5 py-3 font-medium">Signal</th>
                <th className="px-5 py-3 font-medium">Observed detail</th>
                <th className="px-5 py-3 font-medium text-right">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1c2a3f]">
              {findings.length > 0 ? (
                findings.map((finding) => (
                  <tr key={finding.signal}>
                    <td className="px-5 py-3 text-slate-200 font-medium">{finding.signal}</td>
                    <td className="px-5 py-3 text-slate-400 font-mono">{finding.value}</td>
                    <td className="px-5 py-3 text-right text-slate-300 whitespace-nowrap">
                      {finding.impact}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={3} className="px-5 py-6 text-center text-slate-500">
                    No elevated risk factors triggered.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

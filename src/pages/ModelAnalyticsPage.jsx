import React, { useMemo } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import { useHealth, useScanHistory } from '../hooks/useThreatLens';

function computeSummary(values) {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
  return {
    min: sorted[0],
    mean: sum / sorted.length,
    median,
    max: sorted[sorted.length - 1],
  };
}

export default function ModelAnalyticsPage({ refetchInterval, onNavigate }) {
  const { data: health } = useHealth();
  const { data: history = [], isLoading, isError } = useScanHistory(refetchInterval);

  const featureStats = useMemo(() => {
    const keys = [
      { key: 'url_length', label: 'URL length (chars)' },
      { key: 'entropy', label: 'Shannon entropy (bits)' },
      { key: 'digit_ratio', label: 'Digit ratio' },
      { key: 'subdomain_count', label: 'Subdomain count' },
      { key: 'suspicious_keyword_count', label: 'Suspicious keyword count' },
      { key: 'brand_impersonation_score', label: 'Brand distance ratio' },
    ];
    return keys
      .map((meta) => {
        const vals = history
          .map((item) => item.features?.[meta.key])
          .filter((v) => typeof v === 'number' && !Number.isNaN(v));
        const stats = computeSummary(vals);
        return { ...meta, count: vals.length, stats };
      })
      .filter((row) => row.stats !== null);
  }, [history]);

  const entropyBins = useMemo(() => {
    const bins = [
      { range: '0–2.9', min: 0, max: 3, count: 0 },
      { range: '3.0–3.4', min: 3, max: 3.5, count: 0 },
      { range: '3.5–3.9', min: 3.5, max: 4.0, count: 0 },
      { range: '4.0–4.4', min: 4.0, max: 4.5, count: 0 },
      { range: '4.5+', min: 4.5, max: Infinity, count: 0 },
    ];
    for (const item of history) {
      const e = item.features?.entropy;
      if (typeof e !== 'number') continue;
      const bucket = bins.find((b) => e >= b.min && e < b.max);
      if (bucket) bucket.count += 1;
    }
    return bins;
  }, [history]);

  if (isLoading) {
    return (
      <div>
        <PageHeader title="Model Analytics" />
        <div className="text-sm text-slate-400 py-8">Loading model telemetry...</div>
      </div>
    );
  }

  if (isError) {
    return (
      <div>
        <PageHeader title="Model Analytics" />
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 text-sm text-red-300">
          Failed to retrieve scan telemetry from the API.
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Model Analytics"
        description="Runtime model status, empirical evaluation artifacts (ROC, confusion matrix, feature importance), and statistical distributions from scanned URLs."
      />

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">ML artifact loaded</div>
          <div className={`text-lg font-semibold mt-1.5 font-display ${health?.ml_ready ? 'text-emerald-400' : 'text-amber-400'}`}>
            {health?.ml_ready ? 'Yes' : 'No (model unavailable)'}
          </div>
          <div className="text-xs text-slate-500 mt-1">Reported by /api/health</div>
        </div>
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">Evaluation artifacts</div>
          <div className="text-lg font-semibold text-slate-200 mt-1.5 font-display">
            Awaiting training run
          </div>
          <div className="text-xs text-slate-500 mt-1">No fabricated metrics shown</div>
        </div>
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">Observed scan sample</div>
          <div className="text-lg font-semibold text-white mt-1.5 tabular-nums font-display">
            {history.length} URLs
          </div>
          <div className="text-xs text-slate-500 mt-1">Live lexical feature distribution</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Panel title="ROC curve" subtitle="Matplotlib evaluation artifact">
          <EmptyState
            title="ROC curve not generated yet"
            description="Requires a real hold-out test split evaluated against a trained Python model (ml/artifacts/model.pkl)."
          />
        </Panel>

        <Panel title="Confusion matrix" subtitle="True vs. predicted class counts">
          <EmptyState
            title="Confusion matrix unavailable"
            description="Run the Python evaluation pipeline on a labeled CSV dataset to compute real TP, FP, TN, and FN counts."
          />
        </Panel>

        <Panel title="Feature importance" subtitle="Model-derived feature weights">
          <EmptyState
            title="Feature importance pending"
            description="Generated automatically after fitting Scikit-learn models on actual labeled URL training data."
          />
        </Panel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Panel
          title="Observed entropy distribution"
          subtitle="Computed from actual scanned URLs in current session"
        >
          {history.length > 0 ? (
            <div className="p-5 h-[260px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={entropyBins} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="range" axisLine={false} tickLine={false} />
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
                  <Bar dataKey="count" fill="#22d3ee" radius={[3, 3, 0, 0]} maxBarSize={48} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="No scans to profile"
              description="Analyze URLs to inspect live lexical entropy distributions."
              actionLabel="Analyze URL"
              onAction={() => onNavigate('scanner')}
            />
          )}
        </Panel>

        <Panel
          title="Observed lexical feature statistics"
          subtitle="Min, mean, median, and max across live scanned URLs"
        >
          {featureStats.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-[#1c2a3f]">
                  <tr>
                    <th className="px-5 py-3 font-medium">Feature</th>
                    <th className="px-4 py-3 font-medium text-right">Min</th>
                    <th className="px-4 py-3 font-medium text-right">Mean</th>
                    <th className="px-4 py-3 font-medium text-right">Median</th>
                    <th className="px-5 py-3 font-medium text-right">Max</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c2a3f]">
                  {featureStats.map((row) => (
                    <tr key={row.key}>
                      <td className="px-5 py-3 text-slate-200">{row.label}</td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-400">
                        {row.stats.min.toFixed(2)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-teal-400">
                        {row.stats.mean.toFixed(2)}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-300">
                        {row.stats.median.toFixed(2)}
                      </td>
                      <td className="px-5 py-3 text-right font-mono tabular-nums text-slate-400">
                        {row.stats.max.toFixed(2)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <EmptyState
              title="No feature statistics yet"
              description="Statistical summaries compute automatically once URLs have been scanned."
            />
          )}
        </Panel>
      </div>
    </div>
  );
}

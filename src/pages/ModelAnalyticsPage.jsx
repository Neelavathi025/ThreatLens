import React, { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import {
  useAnalyticsCharts,
  useAnalyticsEvaluation,
  useAnalyticsOverview,
  useAnalyticsProfile,
} from '../hooks/useThreatLens';
import { extractApiError, getChartUrl } from '../services/api';

const TOOLTIP_STYLE = {
  backgroundColor: '#090e18',
  borderColor: '#293b56',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#e2e8f0',
};

const CLASS_COLORS = {
  safe: '#10b981',
  suspicious: '#f59e0b',
  malicious: '#f43f5e',
  unclassified: '#64748b',
};

function fmtNum(val, digits = 2) {
  if (val === null || val === undefined || Number.isNaN(val)) return '—';
  return Number(val).toFixed(digits);
}

function corrCellStyle(r) {
  if (r === null || r === undefined) return { backgroundColor: '#0b121e', color: '#475569' };
  const alpha = Math.min(0.75, Math.abs(r) * 0.72 + 0.06);
  if (r >= 0) {
    return { backgroundColor: `rgba(34, 211, 238, ${alpha.toFixed(2)})`, color: Math.abs(r) > 0.55 ? '#041219' : '#e2e8f0' };
  }
  return { backgroundColor: `rgba(244, 63, 94, ${alpha.toFixed(2)})`, color: Math.abs(r) > 0.55 ? '#fff1f2' : '#e2e8f0' };
}

function BoxPlotView({ dist }) {
  if (!dist || !dist.boxplot || dist.boxplot.count === 0) {
    return <EmptyState title="No box plot data" description="No valid numeric observations are available for this feature." />;
  }

  const byClass = dist.by_class || {};
  const entries = Object.keys(byClass).length > 0
    ? Object.entries(byClass).map(([cls, box]) => ({ key: cls, label: cls.charAt(0).toUpperCase() + cls.slice(1), box, color: CLASS_COLORS[cls] || '#2dd4bf' }))
    : [{ key: 'all', label: 'All URLs', box: dist.boxplot, color: '#22d3ee' }];

  const allLows = entries.map((e) => e.box.min ?? 0);
  const allHighs = entries.map((e) => e.box.max ?? 1);
  const domainMin = Math.min(...allLows);
  const domainMax = Math.max(...allHighs);
  const span = Math.max(domainMax - domainMin, 1);

  const toPct = (v) => ((v - domainMin) / span) * 100;

  return (
    <div className="p-5 space-y-5">
      {entries.map((entry) => {
        const b = entry.box;
        const wLow = toPct(b.whisker_low ?? b.min);
        const wHigh = toPct(b.whisker_high ?? b.max);
        const q1 = toPct(b.q1);
        const q3 = toPct(b.q3);
        const med = toPct(b.median);
        const mean = toPct(b.mean);
        const boxWidth = Math.max(q3 - q1, 1.2);

        return (
          <div key={entry.key} className="space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-200 font-medium">{entry.label}</span>
              <span className="text-slate-400 font-mono tabular-nums">
                n={b.count} · Q1 {fmtNum(b.q1)} · Med {fmtNum(b.median)} · Q3 {fmtNum(b.q3)} · Outliers {b.outlier_count}
              </span>
            </div>
            <div className="relative h-8 bg-[#090e18] border border-[#1c2a3f] rounded px-3 flex items-center">
              <div className="relative w-full h-5">
                {/* Whisker line */}
                <div
                  className="absolute top-1/2 -translate-y-1/2 h-[2px] bg-slate-500"
                  style={{ left: `${wLow}%`, width: `${Math.max(wHigh - wLow, 0.5)}%` }}
                />
                {/* Whisker caps */}
                <div className="absolute top-1 bottom-1 w-[2px] bg-slate-400" style={{ left: `${wLow}%` }} />
                <div className="absolute top-1 bottom-1 w-[2px] bg-slate-400" style={{ left: `${wHigh}%` }} />
                {/* IQR Box */}
                <div
                  className="absolute top-0.5 bottom-0.5 rounded-[2px] border"
                  style={{
                    left: `${q1}%`,
                    width: `${boxWidth}%`,
                    backgroundColor: `${entry.color}33`,
                    borderColor: entry.color,
                  }}
                />
                {/* Median */}
                <div
                  className="absolute top-0 bottom-0 w-[2px] bg-white"
                  style={{ left: `${med}%` }}
                  title={`Median: ${fmtNum(b.median)}`}
                />
                {/* Mean diamond indicator */}
                <div
                  className="absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-2 h-2 rotate-45 bg-amber-300 border border-[#090e18]"
                  style={{ left: `${mean}%` }}
                  title={`Mean: ${fmtNum(b.mean)}`}
                />
                {/* Outlier dots */}
                {(b.outlier_values || []).slice(0, 20).map((ov, idx) => (
                  <div
                    key={`${entry.key}-out-${idx}`}
                    className="absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-1.5 h-1.5 rounded-full bg-rose-400/80"
                    style={{ left: `${Math.min(100, Math.max(0, toPct(ov)))}%` }}
                    title={`Outlier: ${fmtNum(ov)}`}
                  />
                ))}
              </div>
            </div>
          </div>
        );
      })}
      <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-500 pt-1">
        <span>Min {fmtNum(domainMin)}</span>
        <span className="font-sans">White line: median · Amber marker: mean · Rose dots: Tukey outliers</span>
        <span>Max {fmtNum(domainMax)}</span>
      </div>
    </div>
  );
}

function EvaluationArtifactPanel({ title, subtitle, chartType, available, reason, datasetId, feature, emptyTitle, emptyDescription }) {
  if (!available) {
    return (
      <Panel title={title} subtitle={subtitle}>
        <EmptyState title={emptyTitle} description={reason || emptyDescription} />
      </Panel>
    );
  }
  return (
    <Panel title={title} subtitle={subtitle}>
      <div className="p-4">
        <img
          src={getChartUrl(chartType, datasetId, feature)}
          alt={title}
          className="w-full h-auto rounded border border-[#1c2a3f] bg-[#090e18]"
        />
      </div>
    </Panel>
  );
}

export default function ModelAnalyticsPage({ refetchInterval, onNavigate }) {
  const [selectedDatasetId, setSelectedDatasetId] = useState('');
  const [selectedFeature, setSelectedFeature] = useState('url_length');
  const [distViewMode, setDistViewMode] = useState('interactive');

  const { data: overview } = useAnalyticsOverview(refetchInterval);
  const {
    data: profile,
    isLoading,
    isError,
    error,
  } = useAnalyticsProfile(selectedDatasetId || null, refetchInterval);
  const { data: evaluation } = useAnalyticsEvaluation();
  const { data: chartCatalog } = useAnalyticsCharts();

  const datasets = overview?.datasets || [];
  const caps = overview?.capabilities || profile?.engine || {};
  const matplotlibOk = Boolean(chartCatalog?.matplotlib_available || caps?.matplotlib_available);

  const featureOptions = useMemo(() => {
    return (profile?.feature_stats || []).map((row) => ({
      key: row.key,
      label: row.label,
    }));
  }, [profile]);

  const activeDist = profile?.distributions?.[selectedFeature] || null;
  const activeFeatureStats = (profile?.feature_stats || []).find((f) => f.key === selectedFeature) || null;

  const classCompData = useMemo(() => {
    if (!profile?.has_labels || !profile?.class_comparisons) return [];
    const classes = profile.active_classes || [];
    return (profile.feature_stats || []).map((row) => {
      const comp = profile.class_comparisons[row.key] || {};
      const entry = { feature: row.label.replace(' (chars)', '').replace(' (bits)', '') };
      for (const cls of classes) {
        entry[cls] = comp[cls]?.mean ?? 0;
      }
      return entry;
    });
  }, [profile]);

  const chartAvailability = useMemo(() => {
    const map = {};
    for (const c of chartCatalog?.charts || []) {
      map[c.type] = c;
    }
    return map;
  }, [chartCatalog]);

  if (isLoading) {
    return (
      <div>
        <PageHeader title="Model Analytics & Statistical Insights" />
        <div className="text-sm text-slate-400 py-8">Computing statistical feature profile...</div>
      </div>
    );
  }

  if (isError) {
    return (
      <div className="space-y-4">
        <PageHeader title="Model Analytics & Statistical Insights" />
        <div className="bg-rose-500/10 border border-rose-500/30 rounded-lg p-5 text-sm text-rose-300">
          Failed to load analytics data: {extractApiError(error)}
        </div>
      </div>
    );
  }

  const hasRecords = (profile?.valid_records || 0) > 0;
  const corr = profile?.correlations || { features: [], matrix: [], strongest_pairs: [] };
  const missingTotal = (profile?.missing_url_records || 0) + (profile?.invalid_records || 0);
  const protoData = profile?.protocol_distribution || [];
  const keywordData = (profile?.suspicious_keyword_frequency || []).slice(0, 12);
  const threatData = profile?.threat_distribution || [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <PageHeader
          title="Model Analytics & Statistical Insights"
          description="Empirical statistical profiling, correlation analysis, threat distributions, and verified model evaluation artifacts derived strictly from backend data."
        />
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <label className="text-xs text-slate-400 flex items-center gap-2">
            <span>Data source</span>
            <select
              value={selectedDatasetId}
              onChange={(e) => setSelectedDatasetId(e.target.value)}
              className="bg-[#0e1624] border border-[#24344d] rounded-md px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500/60"
            >
              <option value="">
                Live scan history ({overview?.scan_history_count ?? 0} URLs)
              </option>
              {datasets.map((ds) => (
                <option key={ds.dataset_id} value={ds.dataset_id}>
                  Dataset: {ds.file_name} ({ds.valid_urls} valid)
                </option>
              ))}
            </select>
          </label>
          {matplotlibOk && (
            <div className="flex items-center border border-[#24344d] rounded-md overflow-hidden text-xs">
              <button
                type="button"
                onClick={() => setDistViewMode('interactive')}
                className={`px-2.5 py-1.5 ${distViewMode === 'interactive' ? 'bg-cyan-500/20 text-cyan-300' : 'bg-[#0e1624] text-slate-400 hover:text-slate-200'}`}
              >
                Interactive
              </button>
              <button
                type="button"
                onClick={() => setDistViewMode('matplotlib')}
                className={`px-2.5 py-1.5 border-l border-[#24344d] ${distViewMode === 'matplotlib' ? 'bg-cyan-500/20 text-cyan-300' : 'bg-[#0e1624] text-slate-400 hover:text-slate-200'}`}
              >
                Matplotlib PNG
              </button>
            </div>
          )}
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">Profiled valid URLs</div>
          <div className="text-xl font-semibold text-white mt-1.5 tabular-nums font-display">
            {(profile?.valid_records ?? 0).toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {profile?.is_sampled
              ? `Reservoir sample: ${profile.sample_size.toLocaleString()}`
              : `Source: ${profile?.source_name || 'Live scan history'}`}
          </div>
        </div>
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">Missing / invalid rows</div>
          <div className="text-xl font-semibold text-slate-100 mt-1.5 tabular-nums font-display">
            {missingTotal.toLocaleString()}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {profile?.missing_url_records ?? 0} missing · {profile?.invalid_records ?? 0} invalid
          </div>
        </div>
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">Class labels</div>
          <div className={`text-xl font-semibold mt-1.5 font-display ${profile?.has_labels ? 'text-emerald-400' : 'text-slate-300'}`}>
            {profile?.has_labels ? `${profile.active_classes.length} classes` : 'Unlabeled'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {profile?.label_basis === 'actual_dataset_labels'
              ? `Column: ${profile.label_column}`
              : profile?.label_basis === 'verified_model_predictions'
                ? 'Verified ML predictions'
                : 'No ground-truth labels'}
          </div>
        </div>
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">Stats engine</div>
          <div className="text-lg font-semibold text-teal-400 mt-1.5 font-display truncate">
            {profile?.engine?.pandas_available ? 'Pandas + NumPy' : profile?.engine?.stats_backend || 'Standard'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            Matplotlib: {matplotlibOk ? 'Ready' : 'Python backend only'}
          </div>
        </div>
        <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
          <div className="text-xs text-slate-400">ML evaluation</div>
          <div className={`text-lg font-semibold mt-1.5 font-display ${evaluation?.available ? 'text-emerald-400' : 'text-amber-400'}`}>
            {evaluation?.available ? 'Verified' : 'Unavailable'}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {evaluation?.available ? `ROC-AUC ${fmtNum(evaluation.metrics?.roc_auc, 3)}` : 'No trained artifact loaded'}
          </div>
        </div>
      </div>

      {!hasRecords ? (
        <Panel title="No URL records available to profile" subtitle="Statistical insights require actual processed URLs or scanned records">
          <EmptyState
            title="Start by scanning URLs or processing a dataset"
            description="Analyze URLs in the URL Scanner or upload and process a CSV, JSONL, or TXT dataset in Dataset Intelligence, then return here to inspect real feature statistics and distributions."
            actionLabel="Open Dataset Intelligence"
            onAction={() => onNavigate('datasets')}
          />
        </Panel>
      ) : (
        <>
          {/* Summary Statistics Table */}
          <Panel
            title="Feature statistical summary"
            subtitle="Mean, median, standard deviation, quartiles (Q1, Q3), IQR, min, max, and Tukey 1.5×IQR outlier count"
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-[#1c2a3f] bg-[#0b121e]">
                  <tr>
                    <th className="px-5 py-3 font-medium">Feature</th>
                    <th className="px-3 py-3 font-medium text-right">Count</th>
                    <th className="px-3 py-3 font-medium text-right">Mean</th>
                    <th className="px-3 py-3 font-medium text-right">Median</th>
                    <th className="px-3 py-3 font-medium text-right">Std Dev</th>
                    <th className="px-3 py-3 font-medium text-right">Min</th>
                    <th className="px-3 py-3 font-medium text-right">Q1</th>
                    <th className="px-3 py-3 font-medium text-right">Q3</th>
                    <th className="px-3 py-3 font-medium text-right">IQR</th>
                    <th className="px-3 py-3 font-medium text-right">Max</th>
                    <th className="px-5 py-3 font-medium text-right">Outliers</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c2a3f]">
                  {(profile?.feature_stats || []).map((row) => (
                    <tr
                      key={row.key}
                      onClick={() => setSelectedFeature(row.key)}
                      className={`cursor-pointer transition-colors ${
                        selectedFeature === row.key ? 'bg-cyan-500/5' : 'hover:bg-[#131d2e]/60'
                      }`}
                    >
                      <td className="px-5 py-3 text-slate-200 font-medium">{row.label}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-400">{row.count}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-cyan-400">{fmtNum(row.mean)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-200">{fmtNum(row.median)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-400">{fmtNum(row.std)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-400">{fmtNum(row.min)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-300">{fmtNum(row.q1)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-300">{fmtNum(row.q3)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-400">{fmtNum(row.iqr)}</td>
                      <td className="px-3 py-3 text-right font-mono tabular-nums text-slate-400">{fmtNum(row.max)}</td>
                      <td className={`px-5 py-3 text-right font-mono tabular-nums ${row.outlier_count > 0 ? 'text-amber-400' : 'text-slate-500'}`}>
                        {row.outlier_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          {/* Feature Distribution Explorer */}
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Feature distribution charts</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Select a feature from the dropdown or click any row above to inspect its histogram and Tukey box plot.
                </p>
              </div>
              <select
                value={selectedFeature}
                onChange={(e) => setSelectedFeature(e.target.value)}
                className="bg-[#0e1624] border border-[#24344d] rounded-md px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500/60"
              >
                {featureOptions.map((opt) => (
                  <option key={opt.key} value={opt.key}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <Panel
                title={`${activeFeatureStats?.label || selectedFeature} — Histogram`}
                subtitle={`n=${activeFeatureStats?.count ?? 0} · P95=${fmtNum(activeFeatureStats?.p95)} · Missing/invalid=${activeFeatureStats?.missing_count ?? 0}`}
              >
                {distViewMode === 'matplotlib' && matplotlibOk ? (
                  <div className="p-4">
                    <img
                      src={getChartUrl('feature_histogram', selectedDatasetId || null, selectedFeature)}
                      alt="Feature histogram"
                      className="w-full h-auto rounded border border-[#1c2a3f]"
                    />
                  </div>
                ) : activeDist?.histogram?.length > 0 ? (
                  <div className="p-5 h-[270px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={activeDist.histogram} margin={{ top: 8, right: 12, left: -12, bottom: 24 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#1c2a3f" vertical={false} />
                        <XAxis
                          dataKey="label"
                          axisLine={false}
                          tickLine={false}
                          tick={{ fill: '#94a3b8', fontSize: 10 }}
                          angle={-25}
                          textAnchor="end"
                          interval={0}
                        />
                        <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                        <Tooltip cursor={{ fill: '#131d2e' }} contentStyle={TOOLTIP_STYLE} />
                        <Bar dataKey="count" name="URLs" fill="#22d3ee" radius={[3, 3, 0, 0]} maxBarSize={42} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                ) : (
                  <EmptyState title="No histogram data" description="No valid numeric records available." />
                )}
              </Panel>

              <Panel
                title={`${activeFeatureStats?.label || selectedFeature} — Box plot`}
                subtitle={profile?.has_labels ? 'Grouped by actual class labels' : 'Overall distribution (dataset is unlabeled)'}
              >
                {distViewMode === 'matplotlib' && matplotlibOk ? (
                  <div className="p-4">
                    <img
                      src={getChartUrl('feature_boxplot', selectedDatasetId || null, selectedFeature)}
                      alt="Feature box plot"
                      className="w-full h-auto rounded border border-[#1c2a3f]"
                    />
                  </div>
                ) : (
                  <BoxPlotView dist={activeDist} />
                )}
              </Panel>
            </div>

            {profile?.has_labels && classCompData.length > 0 && (
              <Panel
                title="Feature comparison across classes"
                subtitle="Mean feature values grouped by safe, suspicious, and malicious labels"
              >
                <div className="p-5 h-[280px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={classCompData} margin={{ top: 10, right: 16, left: -8, bottom: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1c2a3f" vertical={false} />
                      <XAxis dataKey="feature" axisLine={false} tickLine={false} tick={{ fill: '#94a3b8', fontSize: 10 }} />
                      <YAxis axisLine={false} tickLine={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                      <Tooltip cursor={{ fill: '#131d2e' }} contentStyle={TOOLTIP_STYLE} />
                      <Legend wrapperStyle={{ fontSize: '12px', color: '#cbd5e1' }} />
                      {(profile.active_classes || []).map((cls) => (
                        <Bar
                          key={cls}
                          dataKey={cls}
                          name={cls.charAt(0).toUpperCase() + cls.slice(1)}
                          fill={CLASS_COLORS[cls] || '#22d3ee'}
                          radius={[3, 3, 0, 0]}
                          maxBarSize={28}
                        />
                      ))}
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </Panel>
            )}
          </div>

          {/* Protocol, Keywords, and Threat Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <Panel title="HTTPS vs HTTP distribution" subtitle="Scheme usage across valid URLs">
              <div className="p-5 h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={protoData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1c2a3f" vertical={false} />
                    <XAxis dataKey="protocol" axisLine={false} tickLine={false} tick={{ fill: '#cbd5e1', fontSize: 11 }} />
                    <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                    <Tooltip cursor={{ fill: '#131d2e' }} contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="count" name="URLs" radius={[3, 3, 0, 0]} maxBarSize={56}>
                      {protoData.map((entry) => (
                        <Cell key={entry.protocol} fill={entry.protocol === 'HTTPS' ? '#10b981' : '#f59e0b'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="px-5 pb-4 flex items-center justify-between text-xs text-slate-400 font-mono tabular-nums">
                {protoData.map((p) => (
                  <span key={p.protocol}>
                    {p.protocol}: {p.count} ({fmtNum(p.pct, 1)}%)
                  </span>
                ))}
              </div>
            </Panel>

            <Panel
              title="Threat class distribution"
              subtitle={
                profile?.label_basis === 'actual_dataset_labels'
                  ? 'Based on actual dataset labels'
                  : profile?.label_basis === 'verified_model_predictions'
                    ? 'Based on verified model predictions'
                    : 'No verified labels available'
              }
            >
              <div className="p-5 h-[240px]">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={threatData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1c2a3f" vertical={false} />
                    <XAxis
                      dataKey="category"
                      axisLine={false}
                      tickLine={false}
                      tick={{ fill: '#cbd5e1', fontSize: 10 }}
                      tickFormatter={(v) => v.charAt(0).toUpperCase() + v.slice(1)}
                    />
                    <YAxis allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: '#94a3b8', fontSize: 11 }} />
                    <Tooltip cursor={{ fill: '#131d2e' }} contentStyle={TOOLTIP_STYLE} />
                    <Bar dataKey="count" name="URLs" radius={[3, 3, 0, 0]} maxBarSize={42}>
                      {threatData.map((entry) => (
                        <Cell key={entry.category} fill={CLASS_COLORS[entry.category] || '#64748b'} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Suspicious keyword frequency" subtitle="Occurrences across profiled URLs">
              {keywordData.length > 0 ? (
                <div className="p-5 h-[240px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={keywordData} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 4 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1c2a3f" horizontal={false} />
                      <XAxis type="number" allowDecimals={false} axisLine={false} tickLine={false} tick={{ fill: '#94a3b8', fontSize: 10 }} />
                      <YAxis type="category" dataKey="keyword" width={74} axisLine={false} tickLine={false} tick={{ fill: '#cbd5e1', fontSize: 11 }} />
                      <Tooltip cursor={{ fill: '#131d2e' }} contentStyle={TOOLTIP_STYLE} />
                      <Bar dataKey="count" name="Hits" fill="#2dd4bf" radius={[0, 3, 3, 0]} maxBarSize={18} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <EmptyState
                  title="No suspicious keywords detected"
                  description="None of the tracked credential or urgency keywords appeared in this sample."
                />
              )}
            </Panel>
          </div>

          {/* Correlation Matrix & Strongest Pairs */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
            <div className="xl:col-span-2">
              <Panel
                title="Pearson correlation matrix"
                subtitle={`Computed over n=${corr.sample_size ?? 0} valid observations; zero-variance features display —`}
              >
                {corr.matrix?.length > 0 ? (
                  <div className="overflow-x-auto p-4">
                    <table className="w-full text-[11px] border-separate border-spacing-1">
                      <thead>
                        <tr>
                          <th className="text-left text-slate-500 font-normal px-2 py-1" />
                          {corr.features.map((f) => (
                            <th
                              key={f.key}
                              className="text-slate-400 font-normal px-1 py-1 text-center whitespace-nowrap"
                              title={f.label}
                            >
                              {f.key.replace('_count', '').replace('_length', '_len').replace('suspicious_keyword', 'kw')}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {corr.features.map((rowF, i) => (
                          <tr key={rowF.key}>
                            <td className="text-slate-300 font-medium pr-2 py-1 whitespace-nowrap" title={rowF.label}>
                              {rowF.key}
                            </td>
                            {corr.matrix[i].map((val, j) => (
                              <td
                                key={`${rowF.key}-${j}`}
                                className="rounded px-1.5 py-2 text-center font-mono tabular-nums"
                                style={corrCellStyle(val)}
                                title={`${rowF.label} vs ${corr.features[j].label}: ${val === null ? 'undefined (zero variance)' : val.toFixed(4)}`}
                              >
                                {val === null ? '—' : val.toFixed(2)}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <EmptyState
                    title="Insufficient data for correlation matrix"
                    description="At least 2 valid URL records are required to compute Pearson correlations."
                  />
                )}
              </Panel>
            </div>

            <Panel title="Strongest feature correlations" subtitle="Ranked by |r| magnitude">
              {corr.strongest_pairs?.length > 0 ? (
                <div className="divide-y divide-[#1c2a3f]">
                  {corr.strongest_pairs.slice(0, 8).map((pair) => (
                    <div key={`${pair.feature_a}-${pair.feature_b}`} className="px-5 py-3 flex items-center justify-between gap-3 text-xs">
                      <div className="min-w-0">
                        <div className="text-slate-200 truncate">{pair.feature_a}</div>
                        <div className="text-slate-500 truncate">vs. {pair.feature_b}</div>
                      </div>
                      <div className={`font-mono tabular-nums font-medium shrink-0 ${pair.correlation >= 0 ? 'text-cyan-400' : 'text-rose-400'}`}>
                        {pair.correlation >= 0 ? '+' : ''}{pair.correlation.toFixed(3)}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <EmptyState
                  title="No correlated pairs yet"
                  description="Requires variance across at least two numerical features."
                />
              )}
            </Panel>
          </div>
        </>
      )}

      {/* Model Evaluation & Matplotlib Artifacts */}
      <div className="space-y-4 pt-2">
        <div>
          <h2 className="text-sm font-semibold text-white">Model evaluation & Matplotlib artifacts</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {evaluation?.available
              ? `Verified hold-out evaluation from ${evaluation.file_name || 'dataset'} (n=${evaluation.sample_size}).`
              : evaluation?.reason || 'Evaluation artifacts generate strictly from a trained Scikit-learn model on real labeled data.'}
          </p>
        </div>

        {evaluation?.available && evaluation?.metrics && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
            {[
              { label: 'Accuracy', value: evaluation.metrics.accuracy },
              { label: 'Precision', value: evaluation.metrics.precision },
              { label: 'Recall', value: evaluation.metrics.recall },
              { label: 'F1 Score', value: evaluation.metrics.f1_score },
              { label: 'ROC-AUC', value: evaluation.metrics.roc_auc },
              { label: 'Avg Precision', value: evaluation.metrics.average_precision },
            ].map((m) => (
              <div key={m.label} className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-4 py-3">
                <div className="text-[11px] text-slate-400">{m.label}</div>
                <div className="text-lg font-semibold text-cyan-400 font-mono tabular-nums mt-1">
                  {fmtNum(m.value, 4)}
                </div>
              </div>
            ))}
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <EvaluationArtifactPanel
            title="ROC curve"
            subtitle="True positive vs. false positive rate with real ROC-AUC"
            chartType="roc_curve"
            available={Boolean(chartAvailability.roc_curve?.available && evaluation?.roc_curve)}
            reason={chartAvailability.roc_curve?.reason || evaluation?.reason}
            datasetId={selectedDatasetId || null}
            feature={selectedFeature}
            emptyTitle="ROC curve unavailable"
            emptyDescription="Requires a trained Python model (ml/artifacts/model.pkl) evaluated against a real labeled dataset."
          />

          <EvaluationArtifactPanel
            title="Confusion matrix"
            subtitle="Actual TP, FP, TN, and FN counts"
            chartType="confusion_matrix"
            available={Boolean(chartAvailability.confusion_matrix?.available && evaluation?.confusion_matrix)}
            reason={chartAvailability.confusion_matrix?.reason || evaluation?.reason}
            datasetId={selectedDatasetId || null}
            feature={selectedFeature}
            emptyTitle="Confusion matrix unavailable"
            emptyDescription="No fabricated counts are shown. Run model evaluation on labeled data to generate real matrix counts."
          />

          <EvaluationArtifactPanel
            title="Precision-recall curve"
            subtitle="Threshold tradeoff with actual average precision"
            chartType="pr_curve"
            available={Boolean(chartAvailability.pr_curve?.available && evaluation?.pr_curve)}
            reason={chartAvailability.pr_curve?.reason || evaluation?.reason}
            datasetId={selectedDatasetId || null}
            feature={selectedFeature}
            emptyTitle="Precision-recall curve unavailable"
            emptyDescription="Generated automatically from predicted probabilities on a labeled hold-out split."
          />

          <EvaluationArtifactPanel
            title="Feature importance"
            subtitle="Actual model feature_importances_ or normalized |coef_| weights"
            chartType="feature_importance"
            available={Boolean(chartAvailability.feature_importance?.available && evaluation?.feature_importance)}
            reason={chartAvailability.feature_importance?.reason || evaluation?.reason}
            datasetId={selectedDatasetId || null}
            feature={selectedFeature}
            emptyTitle="Feature importance unavailable"
            emptyDescription="Never invented. Load a trained Scikit-learn model to inspect genuine feature contribution weights."
          />
        </div>
      </div>
    </div>
  );
}

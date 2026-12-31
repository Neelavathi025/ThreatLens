import React, { useState } from 'react';
import { extractApiError } from '../services/api';
import { useAnalyzeUrl } from '../hooks/useThreatLens';
import { formatConfidence, formatTimestamp, getLabelMeta, getRiskLevel } from '../utils/format';
import { FEATURE_GROUPS } from '../utils/riskBreakdown';
import { Panel } from './ui/Surface';

const SEVERITY_TEXT = {
  Critical: 'text-red-400',
  High: 'text-red-400',
  Elevated: 'text-orange-400',
  Warning: 'text-amber-300',
  Moderate: 'text-amber-400',
  Low: 'text-emerald-400',
};

export default function URLScanner({ onSelectScanForPage }) {
  const [url, setUrl] = useState('');
  const [showFeatures, setShowFeatures] = useState(true);
  const analyzeMutation = useAnalyzeUrl();

  const handleSubmit = (e) => {
    e.preventDefault();
    const trimmed = url.trim();
    if (!trimmed) return;
    analyzeMutation.mutate(trimmed);
  };

  const handleClear = () => {
    setUrl('');
    analyzeMutation.reset();
  };

  const result = analyzeMutation.data;
  const meta = result ? getLabelMeta(result.label) : null;
  const risk = result ? getRiskLevel(result.risk_score) : null;
  const lex = result?.lexical_features || {};
  const indicators = result?.indicators || [];
  const reasons = result?.reasons || [];
  const hasPrediction = Boolean(result?.prediction_available) && typeof result?.confidence === 'number';

  return (
    <div className="space-y-6">
      <Panel
        title="Single URL analysis"
        subtitle="Enter a URL (with or without http/https scheme). URLs are never visited or executed by the server."
      >
        <div className="p-5">
          <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="example.com/login or https://example.com/verify"
              aria-label="URL to analyze"
              autoComplete="off"
              spellCheck={false}
              className="flex-1 bg-[#090e18] border border-[#293b56] rounded-md px-4 py-2.5 text-sm text-white font-mono placeholder-slate-500 focus:outline-none focus:border-teal-400"
            />
            <div className="flex gap-2 shrink-0">
              <button
                type="submit"
                disabled={analyzeMutation.isPending || !url.trim()}
                className="px-6 py-2.5 bg-teal-400 hover:bg-teal-300 text-[#04101a] rounded-md text-sm font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
              >
                {analyzeMutation.isPending ? 'Analyzing...' : 'Analyze URL'}
              </button>
              <button
                type="button"
                onClick={handleClear}
                disabled={!url && !result && !analyzeMutation.isError}
                className="px-4 py-2.5 bg-[#131d2e] hover:bg-[#1a2840] text-slate-300 border border-[#1c2a3f] rounded-md text-sm font-medium transition-colors disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
              >
                Clear
              </button>
            </div>
          </form>

          {analyzeMutation.isError && (
            <div className="mt-4 p-3 bg-red-500/10 border border-red-500/30 text-red-300 rounded-md text-sm">
              {extractApiError(analyzeMutation.error)}
            </div>
          )}
        </div>
      </Panel>

      {result && meta && risk && (
        <>
          <Panel
            title="Assessment summary"
            subtitle={`Scanned ${formatTimestamp(result.timestamp)}`}
            action={
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSelectScanForPage(result, 'threat-intel')}
                  className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#131d2e] hover:bg-[#1a2840] border border-[#1c2a3f] rounded-md transition-colors whitespace-nowrap"
                >
                  Threat Intelligence
                </button>
                <button
                  type="button"
                  onClick={() => onSelectScanForPage(result, 'risk-analysis')}
                  className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#131d2e] hover:bg-[#1a2840] border border-[#1c2a3f] rounded-md transition-colors whitespace-nowrap"
                >
                  Risk Analysis
                </button>
              </div>
            }
          >
            <div className="p-5 space-y-5">
              <dl className="grid grid-cols-1 gap-3 text-xs">
                <div>
                  <dt className="text-slate-400">Submitted URL</dt>
                  <dd className="font-mono text-sm text-white break-all mt-0.5">
                    {result.submitted_url || result.url}
                  </dd>
                </div>
                <div>
                  <dt className="text-slate-400">
                    Normalised URL
                    {result.scheme_added ? ' (https:// added)' : ''}
                    {result.is_idn ? ' · IDN/Punycode' : ''}
                    {result.is_private_or_reserved ? ' · Private/Reserved (SSRF-guarded)' : ''}
                  </dt>
                  <dd className="font-mono text-slate-200 break-all mt-0.5">
                    {result.normalized_url || result.url}
                  </dd>
                </div>
                {result.decoded_url && result.decoded_url !== result.normalized_url && (
                  <div>
                    <dt className="text-amber-300">Decoded URL (obfuscation unwrapped)</dt>
                    <dd className="font-mono text-amber-200 break-all mt-0.5">
                      {result.decoded_url}
                    </dd>
                  </div>
                )}
              </dl>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-4 border-t border-[#1c2a3f]">
                <div>
                  <div className="text-xs text-slate-400">Threat classification</div>
                  <div className={`text-xl font-semibold mt-1 font-display ${meta.textClass}`}>
                    {hasPrediction ? meta.display : 'Prediction unavailable'}
                  </div>
                  <div className="text-xs text-slate-500 mt-1">
                    {result.prediction_status || 'ML prediction status unavailable.'}
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1.5">
                    <span className="text-slate-400">Model probability</span>
                    <span className="text-slate-200 font-medium tabular-nums">
                      {formatConfidence(result.confidence)}
                    </span>
                  </div>
                  <div className="h-2 bg-[#131d2e] rounded-sm overflow-hidden mt-2">
                    <div
                      className="h-full bg-cyan-400"
                      style={{ width: `${hasPrediction ? Math.min(100, Math.max(0, result.confidence * 100)) : 0}%` }}
                    />
                  </div>
                  <div className="text-xs text-slate-500 mt-2">
                    {hasPrediction ? `Source: ${result.mode}` : 'No fabricated probability generated'}
                  </div>
                </div>

                <div>
                  <div className="flex justify-between text-xs mb-1.5">
                    <span className="text-slate-400">
                      {hasPrediction ? 'Composite risk score' : 'Evidence-only risk score'}
                    </span>
                    <span className={`font-medium tabular-nums ${risk.textClass}`}>
                      {risk.label} · {(result.risk_score * 100).toFixed(1)} / 100
                    </span>
                  </div>
                  <div className="h-2 bg-[#131d2e] rounded-sm overflow-hidden mt-2">
                    <div
                      className={`h-full ${risk.barClass}`}
                      style={{ width: `${Math.min(100, Math.max(0, result.risk_score * 100))}%` }}
                    />
                  </div>
                  <div className="text-xs text-slate-500 mt-2">
                    CTI, domain age, and typosquatting evidence
                  </div>
                </div>
              </div>
            </div>
          </Panel>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Panel
              title="Assessment reasons"
              subtitle="Plain-language explanation derived from extracted URL characteristics"
            >
              <ul className="divide-y divide-[#1c2a3f] text-xs">
                {reasons.map((reason, idx) => (
                  <li key={idx} className="px-5 py-3 text-slate-200 leading-relaxed">
                    {reason}
                  </li>
                ))}
              </ul>
            </Panel>

            <Panel
              title={`Suspicious indicators (${indicators.length})`}
              subtitle="Triggered lexical, structural, brand, and CTI checks"
            >
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-[#1c2a3f]">
                    <tr>
                      <th className="px-5 py-3 font-medium">Signal</th>
                      <th className="px-4 py-3 font-medium">Value</th>
                      <th className="px-5 py-3 font-medium text-right">Severity</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c2a3f]">
                    {indicators.length > 0 ? (
                      indicators.map((ind, idx) => (
                        <tr key={`${ind.signal}-${idx}`}>
                          <td className="px-5 py-2.5 text-slate-200 font-medium">{ind.signal}</td>
                          <td className="px-4 py-2.5 text-slate-400 font-mono">{ind.value}</td>
                          <td className={`px-5 py-2.5 text-right whitespace-nowrap font-medium ${SEVERITY_TEXT[ind.severity] || 'text-slate-300'}`}>
                            {ind.severity}
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan={3} className="px-5 py-6 text-center text-slate-500">
                          No suspicious indicators triggered.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </Panel>
          </div>

          <Panel
            title="Lexical URL metrics"
            subtitle="Detailed structural characteristics extracted safely without visiting the URL"
          >
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 divide-y sm:divide-y-0 divide-[#1c2a3f] text-xs">
              {[
                { label: 'Total URL length', value: lex.url_length ?? result.features?.url_length },
                { label: 'Hostname length', value: lex.hostname_length ?? 'N/A' },
                { label: 'Apex domain length', value: lex.domain_length ?? 'N/A' },
                { label: 'Path length', value: lex.path_length ?? result.features?.path_length },
                { label: 'Query length', value: lex.query_length ?? 'N/A' },
                { label: 'URL parameters', value: lex.query_param_count ?? result.features?.query_param_count },
                { label: 'Dots', value: lex.num_dots ?? result.features?.num_dots },
                { label: 'Subdomains', value: lex.subdomain_count ?? result.features?.subdomain_count },
                { label: 'Hyphens', value: lex.num_hyphens ?? result.features?.num_hyphens },
                { label: 'Digits', value: lex.num_digits ?? result.features?.num_digits },
                { label: 'Special chars', value: lex.num_special ?? result.features?.num_special },
                { label: 'URL shortener', value: lex.is_shortened_url ? 'Yes' : 'No' },
              ].map((cell) => (
                <div key={cell.label} className="px-5 py-3.5 border-r border-b border-[#1c2a3f]">
                  <div className="text-slate-400">{cell.label}</div>
                  <div className="text-sm font-mono text-white tabular-nums mt-1">{cell.value}</div>
                </div>
              ))}
            </div>
          </Panel>

          <Panel
            title="Model feature vector (29)"
            subtitle="Exact numeric feature map compatible with trained Scikit-learn / XGBoost models"
            action={
              <button
                type="button"
                onClick={() => setShowFeatures((prev) => !prev)}
                className="text-xs text-teal-400 hover:text-teal-300 whitespace-nowrap"
              >
                {showFeatures ? 'Collapse' : 'Expand'}
              </button>
            }
          >
            {showFeatures && (
              <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-[#1c2a3f]">
                {FEATURE_GROUPS.map((group) => (
                  <div key={group.name} className="p-5">
                    <h3 className="text-xs font-semibold text-slate-300 mb-3">{group.name}</h3>
                    <dl className="space-y-2 text-xs">
                      {group.keys.map((key) => (
                        <div key={key} className="flex justify-between gap-3">
                          <dt className="text-slate-400 font-mono truncate">{key}</dt>
                          <dd className="text-slate-200 font-mono tabular-nums">
                            {result.features?.[key] ?? 'N/A'}
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </>
      )}
    </div>
  );
}

import React, { useState } from 'react';
import { Loader2, Search, X } from 'lucide-react';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import { useEnrichDomain, useScanHistory } from '../hooks/useThreatLens';
import { extractApiError } from '../services/api';
import {
  extractHostname,
  formatConfidence,
  formatTimestamp,
  getLabelMeta,
  getScanKey,
} from '../utils/format';

function severityTextClass(severity) {
  const s = (severity || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'text-red-400';
  if (s === 'elevated') return 'text-amber-400';
  if (s === 'moderate') return 'text-cyan-400';
  return 'text-slate-400';
}

function statusTextClass(status) {
  if (status === 'ok') return 'text-emerald-400';
  if (status === 'partial' || status === 'no_records') return 'text-amber-400';
  if (status === 'timeout' || status === 'error' || status === 'not_found') return 'text-red-400';
  return 'text-slate-400';
}

function formatAssessment(code) {
  switch (code) {
    case 'low_risk_signals':
      return { label: 'Low risk signals', cls: 'text-emerald-400' };
    case 'single_indicator_inconclusive':
      return { label: 'Inconclusive (single indicator)', cls: 'text-amber-400' };
    case 'mixed_indicators':
      return { label: 'Mixed indicators', cls: 'text-amber-400' };
    case 'elevated_risk_indicators':
      return { label: 'Elevated risk indicators', cls: 'text-red-400' };
    case 'ssrf_blocked':
      return { label: 'SSRF-guarded (skipped)', cls: 'text-amber-400' };
    case 'insufficient_evidence':
      return { label: 'Insufficient evidence', cls: 'text-slate-300' };
    default:
      return { label: 'Not assessed', cls: 'text-slate-400' };
  }
}

export default function ThreatIntelPage({
  refetchInterval,
  selectedScanId,
  onSelectScanId,
  onNavigate,
}) {
  const [domainInput, setDomainInput] = useState('');
  const [standaloneResult, setStandaloneResult] = useState(null);
  const [lookupError, setLookupError] = useState('');

  const { data: history = [], isLoading: historyLoading, isError: historyError } = useScanHistory(refetchInterval);
  const enrichMutation = useEnrichDomain();

  const handleEnrich = async (event) => {
    event.preventDefault();
    const trimmed = domainInput.trim();
    if (!trimmed) {
      setLookupError('Enter a domain name or URL to enrich.');
      return;
    }
    setLookupError('');
    try {
      const data = await enrichMutation.mutateAsync(trimmed);
      setStandaloneResult(data);
    } catch (err) {
      setStandaloneResult(null);
      setLookupError(extractApiError(err));
    }
  };

  const activeScan =
    !standaloneResult && history.length > 0
      ? history.find((item, idx) => getScanKey(item, idx) === selectedScanId) || history[0]
      : null;

  const domain = standaloneResult?.domain || (activeScan ? extractHostname(activeScan.url) : null);
  const apexDomain = standaloneResult?.apex_domain || null;
  const dns = standaloneResult?.dns_info || activeScan?.dns_info || {};
  const whois = standaloneResult?.whois_info || activeScan?.whois_info || {};
  const intel = standaloneResult?.risk_analysis || activeScan?.domain_intelligence || null;
  const assessment = formatAssessment(intel?.assessment);
  const indicators = intel?.indicators || [];
  const breakdown = intel?.contribution_breakdown || [];
  const layers = intel?.layers || null;
  const recordStatuses = dns.record_statuses || {};
  const dnsErrors = dns.errors || {};
  const vt = activeScan?.cti?.virustotal || {};
  const uh = activeScan?.cti?.urlhaus || {};
  const meta = activeScan ? getLabelMeta(activeScan.label) : null;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat &amp; Domain Intelligence"
        description="Enrich any domain with live DNS (A, AAAA, MX, NS, TXT, SPF, DMARC), authoritative WHOIS/RDAP registration records, and correlation-aware risk indicators."
        action={
          history.length > 0 ? (
            <select
              value={standaloneResult ? '__standalone__' : getScanKey(activeScan || history[0], 0)}
              onChange={(e) => {
                if (e.target.value !== '__standalone__') {
                  setStandaloneResult(null);
                  setLookupError('');
                  onSelectScanId(e.target.value);
                }
              }}
              aria-label="Select scanned URL from history"
              className="bg-[#0e1624] border border-[#293b56] rounded-md px-3 py-2 text-xs text-slate-200 font-mono max-w-xs focus:outline-none focus:border-teal-400"
            >
              {standaloneResult && (
                <option value="__standalone__">Live lookup: {standaloneResult.domain}</option>
              )}
              {history.map((item, idx) => (
                <option key={getScanKey(item, idx)} value={getScanKey(item, idx)}>
                  {extractHostname(item.url)} — {item.label}
                </option>
              ))}
            </select>
          ) : null
        }
      />

      <Panel
        title="Domain enrichment lookup"
        subtitle="Validates domains without visiting or executing URLs; private/loopback addresses are blocked from outbound lookups"
      >
        <form onSubmit={handleEnrich} className="p-5 flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1 min-w-0">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="Enter domain or URL (e.g., example.com or https://www.google.com)"
              className="w-full bg-[#090e18] border border-[#293b56] rounded-md pl-9 pr-9 py-2.5 text-sm font-mono text-white placeholder-slate-500 focus:outline-none focus:border-teal-400"
            />
            {domainInput && (
              <button
                type="button"
                aria-label="Clear domain input"
                onClick={() => {
                  setDomainInput('');
                  setLookupError('');
                }}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300"
              >
                <X className="w-4 h-4" />
              </button>
            )}
          </div>
          <button
            type="submit"
            disabled={enrichMutation.isPending}
            className="flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold text-[#04101a] bg-teal-400 hover:bg-teal-300 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            {enrichMutation.isPending && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {enrichMutation.isPending ? 'Enriching...' : 'Enrich Domain'}
          </button>
        </form>
        {lookupError && (
          <div className="mx-5 mb-5 p-3 bg-red-500/10 border border-red-500/30 rounded-md text-xs text-red-300">
            {lookupError}
          </div>
        )}
      </Panel>

      {enrichMutation.isPending ? (
        <Panel>
          <div className="px-5 py-12 text-center text-sm text-slate-400 flex items-center justify-center gap-2">
            <Loader2 className="w-4 h-4 animate-spin text-teal-400" />
            Querying DNS records and authoritative RDAP/WHOIS servers...
          </div>
        </Panel>
      ) : !domain ? (
        historyLoading ? (
          <div className="text-sm text-slate-400 py-6">Loading intelligence records...</div>
        ) : historyError ? (
          <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 text-sm text-red-300">
            Failed to retrieve scan intelligence from the API.
          </div>
        ) : (
          <Panel>
            <EmptyState
              title="No domain selected yet"
              description="Enter a domain above to inspect live A, AAAA, MX, NS, and TXT DNS records, WHOIS/RDAP registration details, domain age, and correlation-aware risk indicators—or scan a URL first."
              actionLabel="Go to URL Scanner"
              onAction={() => onNavigate('scanner')}
            />
          </Panel>
        )
      ) : (
        <>
          <Panel
            title={domain}
            subtitle={
              standaloneResult
                ? `Apex: ${apexDomain || domain} · Enriched ${formatTimestamp(standaloneResult.timestamp)}`
                : `URL: ${activeScan.url} · Scanned ${formatTimestamp(activeScan.timestamp)}`
            }
          >
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-[#1c2a3f]">
              <div className="px-5 py-4">
                <div className="text-xs text-slate-400">Domain assessment</div>
                <div className={`text-sm font-semibold mt-1 ${assessment.cls}`}>{assessment.label}</div>
                <div className="text-[11px] text-slate-500 mt-1">
                  {intel ? `${intel.distinct_elevated_groups} elevated group(s)` : '—'}
                </div>
              </div>
              <div className="px-5 py-4">
                <div className="text-xs text-slate-400">Domain age</div>
                <div className="text-base font-semibold text-slate-200 mt-1 tabular-nums">
                  {typeof whois.age_days === 'number' ? `${whois.age_days.toLocaleString()} days` : 'Unavailable'}
                </div>
                <div className={`text-[11px] mt-1 font-mono ${statusTextClass(whois.status)}`}>
                  WHOIS: {whois.status || 'unavailable'}
                </div>
              </div>
              <div className="px-5 py-4">
                <div className="text-xs text-slate-400">DNS resolution</div>
                <div className={`text-base font-semibold mt-1 font-mono ${statusTextClass(dns.status)}`}>
                  {dns.status || 'unavailable'}
                </div>
                <div className="text-[11px] text-slate-500 mt-1 tabular-nums">
                  {(dns.a_records?.length || 0)} A · {(dns.aaaa_records?.length || 0)} AAAA · {(dns.ns_records?.length || 0)} NS
                </div>
              </div>
              <div className="px-5 py-4">
                <div className="text-xs text-slate-400">
                  {activeScan ? 'URL Classification' : 'Enrichment score'}
                </div>
                {activeScan ? (
                  <div className={`text-base font-semibold mt-1 ${meta.textClass}`}>{meta.display}</div>
                ) : (
                  <div className="text-base font-semibold text-teal-400 mt-1 tabular-nums font-mono">
                    {typeof intel?.domain_enrichment_score === 'number'
                      ? `${(intel.domain_enrichment_score * 100).toFixed(1)} / 100`
                      : '0.0 / 100'}
                  </div>
                )}
                <div className="text-[11px] text-slate-500 mt-1">
                  Single-indicator verdicts disabled
                </div>
              </div>
            </div>
            {intel?.assessment_summary && (
              <div className="px-5 py-3 border-t border-[#1c2a3f] bg-[#0c1320] text-xs text-slate-300">
                {intel.assessment_summary}
              </div>
            )}
          </Panel>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Panel
              title="DNS records"
              subtitle={`A, AAAA, MX, NS, TXT, and DMARC${dns.cached ? ' · cached' : ''}${typeof dns.lookup_time_ms === 'number' ? ` · ${dns.lookup_time_ms} ms` : ''}`}
            >
              <div className="p-5 space-y-4 text-xs">
                {[
                  { key: 'A', label: 'A records (IPv4)', values: dns.a_records, sep: ', ' },
                  { key: 'AAAA', label: 'AAAA records (IPv6)', values: dns.aaaa_records, sep: ', ' },
                  { key: 'MX', label: 'MX records (mail exchangers)', values: dns.mx_records, sep: ' · ' },
                  { key: 'NS', label: 'NS records (nameservers)', values: dns.ns_records, sep: ' · ' },
                ].map((row, idx) => (
                  <div key={row.key} className={idx > 0 ? 'border-t border-[#1c2a3f] pt-3' : ''}>
                    <div className="flex justify-between gap-2 mb-1">
                      <span className="text-slate-400">{row.label}</span>
                      <span className={`font-mono text-[11px] ${statusTextClass(recordStatuses[row.key] || dns.status)}`}>
                        {recordStatuses[row.key] || (row.values?.length ? 'ok' : 'none')}
                      </span>
                    </div>
                    <div className="font-mono text-slate-200 break-all">
                      {row.values?.length ? row.values.join(row.sep) : dnsErrors[row.key] || 'None returned'}
                    </div>
                  </div>
                ))}

                <div className="border-t border-[#1c2a3f] pt-3">
                  <div className="flex justify-between gap-2 mb-1">
                    <span className="text-slate-400">TXT records</span>
                    <span className={`font-mono text-[11px] ${statusTextClass(recordStatuses.TXT || dns.status)}`}>
                      {recordStatuses.TXT || (dns.txt_records?.length ? 'ok' : 'none')}
                    </span>
                  </div>
                  {dns.txt_records?.length ? (
                    <ul className="space-y-1 font-mono text-slate-300 break-all max-h-36 overflow-y-auto">
                      {dns.txt_records.map((txt, i) => (
                        <li key={i} className="bg-[#090e18] border border-[#1c2a3f] rounded px-2.5 py-1.5">
                          {txt}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className="font-mono text-slate-400">{dnsErrors.TXT || 'None returned'}</div>
                  )}
                </div>

                <div className="border-t border-[#1c2a3f] pt-3 grid grid-cols-2 gap-4">
                  <div>
                    <div className="text-slate-400">SPF policy</div>
                    <div className={`font-medium mt-0.5 ${dns.has_spf ? 'text-emerald-400' : 'text-slate-400'}`}>
                      {dns.has_spf ? 'Present (v=spf1)' : 'Not detected'}
                    </div>
                  </div>
                  <div>
                    <div className="text-slate-400">DMARC policy</div>
                    <div className={`font-medium mt-0.5 ${dns.has_dmarc ? 'text-emerald-400' : 'text-slate-400'}`}>
                      {dns.has_dmarc ? 'Present (v=DMARC1)' : 'Not detected'}
                    </div>
                  </div>
                </div>
                {dns.error && (
                  <div className="p-2.5 bg-[#090e18] border border-[#1c2a3f] rounded text-amber-300">
                    {dns.error}
                  </div>
                )}
              </div>
            </Panel>

            <Panel
              title="WHOIS / RDAP registration"
              subtitle={`Source: ${whois.source || 'unavailable'}${whois.cached ? ' · cached' : ''}${typeof whois.lookup_time_ms === 'number' ? ` · ${whois.lookup_time_ms} ms` : ''}`}
            >
              <dl className="p-5 divide-y divide-[#1c2a3f] text-xs">
                <div className="pb-3 flex justify-between gap-4">
                  <dt className="text-slate-400">Lookup status</dt>
                  <dd className={`font-mono text-right ${statusTextClass(whois.status)}`}>
                    {whois.status || 'unavailable'}
                  </dd>
                </div>
                <div className="py-3 flex justify-between gap-4">
                  <dt className="text-slate-400">Registrar</dt>
                  <dd className="text-slate-200 text-right">{whois.registrar || 'Not returned'}</dd>
                </div>
                <div className="py-3 flex justify-between gap-4">
                  <dt className="text-slate-400">Creation date</dt>
                  <dd className="text-slate-200 font-mono text-right">{whois.creation_date || 'Not returned'}</dd>
                </div>
                <div className="py-3 flex justify-between gap-4">
                  <dt className="text-slate-400">Expiration date</dt>
                  <dd className="text-slate-200 font-mono text-right">{whois.expiry_date || 'Not returned'}</dd>
                </div>
                <div className="py-3 flex justify-between gap-4">
                  <dt className="text-slate-400">Domain age</dt>
                  <dd className="text-slate-200 tabular-nums text-right">
                    {typeof whois.age_days === 'number' ? `${whois.age_days.toLocaleString()} days` : 'Not returned'}
                  </dd>
                </div>
                <div className="py-3 flex justify-between gap-4">
                  <dt className="text-slate-400">Registrant country</dt>
                  <dd className="text-slate-200 text-right">{whois.registrant_country || 'Not returned'}</dd>
                </div>
                <div className="py-3">
                  <dt className="text-slate-400 mb-1">Registration status</dt>
                  <dd className="font-mono text-slate-200 break-words">
                    {whois.registration_status?.length
                      ? whois.registration_status.join(' · ')
                      : 'Not returned'}
                  </dd>
                </div>
                <div className="pt-3">
                  <dt className="text-slate-400 mb-1">Authoritative nameservers</dt>
                  <dd className="font-mono text-slate-200 break-all">
                    {whois.name_servers?.length ? whois.name_servers.join(' · ') : 'Not returned'}
                  </dd>
                </div>
              </dl>
              {whois.error && (
                <div className="mx-5 mb-5 p-3 bg-[#090e18] border border-[#1c2a3f] rounded text-xs text-slate-300">
                  {whois.error}
                </div>
              )}
            </Panel>
          </div>

          {layers && (
            <Panel
              title="Separated evidence layers"
              subtitle="Lexical structure, ML probability, and domain enrichment are kept distinguishable; Bayesian posterior requires calibrated training priors"
            >
              <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-[#1c2a3f] text-xs">
                <div className="p-5 space-y-1.5">
                  <div className="text-slate-400 font-medium">1. Lexical / Structural Layer</div>
                  <div className="text-lg font-semibold text-white tabular-nums font-display">
                    {layers.lexical_layer?.indicator_count ?? 0} signal(s)
                  </div>
                  <p className="text-slate-500">
                    TLD reputation, IDN/punycode, subdomain depth, IP literal, and brand typosquatting checks.
                  </p>
                </div>
                <div className="p-5 space-y-1.5">
                  <div className="text-slate-400 font-medium">2. ML Probability Layer</div>
                  <div className="text-lg font-semibold text-slate-200 font-display">
                    {layers.ml_layer?.prediction_available
                      ? `${layers.ml_layer.label} (${formatConfidence(layers.ml_layer.confidence)})`
                      : 'Unavailable'}
                  </div>
                  <p className="text-slate-500">
                    {layers.ml_layer?.status || 'No trained ML model artifact loaded.'}
                  </p>
                </div>
                <div className="p-5 space-y-1.5">
                  <div className="text-slate-400 font-medium">3. Domain Enrichment Layer</div>
                  <div className="text-lg font-semibold text-teal-400 tabular-nums font-display">
                    {layers.enrichment_layer?.indicator_count ?? 0} finding(s)
                  </div>
                  <p className="text-slate-500">
                    Bayesian status: <span className="font-mono text-slate-300">{intel?.bayesian_status || 'not_calibrated'}</span>. No synthetic probabilities displayed.
                  </p>
                </div>
              </div>
            </Panel>
          )}

          {intel && (
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <Panel
                title={`Domain risk indicators (${indicators.length})`}
                subtitle="Each finding includes its correlation group to avoid double-counting"
                className="lg:col-span-2"
              >
                {indicators.length === 0 ? (
                  <div className="px-5 py-8 text-xs text-slate-400 text-center">
                    No notable domain risk indicators observed.
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="text-slate-400 border-b border-[#1c2a3f] bg-[#0c1320]">
                        <tr>
                          <th className="px-5 py-2.5 font-medium">Signal</th>
                          <th className="px-4 py-2.5 font-medium">Layer / Group</th>
                          <th className="px-4 py-2.5 font-medium">Value</th>
                          <th className="px-5 py-2.5 font-medium text-right">Severity</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1c2a3f]">
                        {indicators.map((ind, idx) => (
                          <tr key={`${ind.signal}-${idx}`}>
                            <td className="px-5 py-3 align-top">
                              <div className="text-slate-200 font-medium">{ind.signal}</div>
                              <div className="text-slate-500 mt-0.5 leading-snug">{ind.explanation}</div>
                            </td>
                            <td className="px-4 py-3 align-top font-mono text-[11px] text-slate-400 whitespace-nowrap">
                              <div>{ind.layer}</div>
                              <div className="text-slate-500">{ind.correlation_group}</div>
                            </td>
                            <td className="px-4 py-3 align-top font-mono text-slate-300 break-all max-w-[200px]">
                              {ind.value}
                            </td>
                            <td className={`px-5 py-3 align-top text-right font-medium whitespace-nowrap ${severityTextClass(ind.severity)}`}>
                              {ind.severity}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Panel>

              <Panel
                title="Correlation group caps"
                subtitle="Prevents double-counting correlated DNS/WHOIS signals"
              >
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="text-slate-400 border-b border-[#1c2a3f]">
                      <tr>
                        <th className="px-5 py-2.5 font-medium">Group</th>
                        <th className="px-3 py-2.5 font-medium text-right">Raw</th>
                        <th className="px-3 py-2.5 font-medium text-right">Cap</th>
                        <th className="px-5 py-2.5 font-medium text-right">Applied</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1c2a3f] tabular-nums font-mono">
                      {breakdown.map((row) => (
                        <tr key={row.group}>
                          <td className="px-5 py-2.5 text-slate-300">{row.group}</td>
                          <td className="px-3 py-2.5 text-right text-slate-400">
                            {(row.raw_sum * 100).toFixed(1)}
                          </td>
                          <td className="px-3 py-2.5 text-right text-slate-500">
                            {(row.cap * 100).toFixed(1)}
                          </td>
                          <td className="px-5 py-2.5 text-right text-teal-400">
                            {(row.applied_contribution * 100).toFixed(1)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
            </div>
          )}

          {activeScan && (
            <Panel
              title="External threat intelligence indicators"
              subtitle="Live feed responses returned by the backend (never fabricated when keys are absent)"
            >
              <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[#1c2a3f]">
                <div className="p-5 text-xs space-y-2.5">
                  <h3 className="text-sm font-semibold text-slate-200">VirusTotal v3</h3>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Feed status</span>
                    <span className="font-mono text-slate-200">{vt.status || 'unavailable'}</span>
                  </div>
                  {vt.status === 'ok' ? (
                    <>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Malicious engines</span>
                        <span className={`tabular-nums ${vt.malicious > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                          {vt.malicious ?? 0}
                        </span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Suspicious engines</span>
                        <span className="tabular-nums text-amber-400">{vt.suspicious ?? 0}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Harmless / undetected</span>
                        <span className="tabular-nums text-slate-300">
                          {vt.harmless ?? 0} / {vt.undetected ?? 0}
                        </span>
                      </div>
                    </>
                  ) : (
                    <p className="text-slate-500 leading-relaxed pt-1">
                      Configure VIRUSTOTAL_API_KEY in the server environment to enable live VirusTotal lookups.
                    </p>
                  )}
                </div>

                <div className="p-5 text-xs space-y-2.5">
                  <h3 className="text-sm font-semibold text-slate-200">abuse.ch URLHaus</h3>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Feed status</span>
                    <span className="font-mono text-slate-200">{uh.status || 'unavailable'}</span>
                  </div>
                  {uh.status === 'ok' ? (
                    <>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Query status</span>
                        <span className="font-mono text-slate-200">{uh.query_status || 'N/A'}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">Threat classification</span>
                        <span className="text-slate-200">{uh.threat || 'None listed'}</span>
                      </div>
                      <div className="flex justify-between">
                        <span className="text-slate-400">URL status</span>
                        <span className="font-mono text-slate-200">{uh.url_status || 'N/A'}</span>
                      </div>
                    </>
                  ) : (
                    <p className="text-slate-500 leading-relaxed pt-1">
                      Configure URLHAUS_AUTH_KEY in the server environment to enable live URLHaus queries.
                    </p>
                  )}
                </div>
              </div>
            </Panel>
          )}
        </>
      )}
    </div>
  );
}

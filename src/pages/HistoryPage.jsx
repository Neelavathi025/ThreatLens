import React, { useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, ArrowUpDown, Search } from 'lucide-react';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import { useScanHistory } from '../hooks/useThreatLens';
import {
  formatConfidence,
  formatTimestamp,
  getLabelMeta,
  getRiskLevel,
  getScanKey,
} from '../utils/format';

export default function HistoryPage({
  refetchInterval,
  pageSize = 20,
  onInspectScan,
  onNavigate,
}) {
  const [searchTerm, setSearchTerm] = useState('');
  const [filterLabel, setFilterLabel] = useState('ALL');
  const [sortBy, setSortBy] = useState('timestamp');
  const [sortDir, setSortDir] = useState('desc');
  const [expandedId, setExpandedId] = useState(null);
  const [currentPage, setCurrentPage] = useState(1);

  const { data: history = [], isLoading, isError } = useScanHistory(refetchInterval);

  const handleSort = (column) => {
    if (sortBy === column) {
      setSortDir((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortBy(column);
      setSortDir(column === 'url' || column === 'label' ? 'asc' : 'desc');
    }
    setCurrentPage(1);
  };

  const processed = useMemo(() => {
    const query = searchTerm.toLowerCase().trim();
    const filtered = history.filter((item) => {
      const matchesSearch = !query || item.url.toLowerCase().includes(query);
      const matchesFilter = filterLabel === 'ALL' || (item.label || '').toUpperCase() === filterLabel;
      return matchesSearch && matchesFilter;
    });

    const sorted = [...filtered].sort((a, b) => {
      let cmp = 0;
      if (sortBy === 'timestamp') {
        cmp = new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime();
      } else if (sortBy === 'risk_score') {
        cmp = (a.risk_score || 0) - (b.risk_score || 0);
      } else if (sortBy === 'confidence') {
        const aVal = typeof a.confidence === 'number' ? a.confidence : -1;
        const bVal = typeof b.confidence === 'number' ? b.confidence : -1;
        cmp = aVal - bVal;
      } else if (sortBy === 'url') {
        cmp = (a.url || '').localeCompare(b.url || '');
      } else if (sortBy === 'label') {
        cmp = (a.label || '').localeCompare(b.label || '');
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });

    return sorted;
  }, [history, searchTerm, filterLabel, sortBy, sortDir]);

  const renderSortIcon = (column) => {
    if (sortBy !== column) return <ArrowUpDown className="w-3 h-3 text-slate-600" />;
    return sortDir === 'asc' ? (
      <ArrowUp className="w-3 h-3 text-teal-400" />
    ) : (
      <ArrowDown className="w-3 h-3 text-teal-400" />
    );
  };

  if (isLoading) {
    return (
      <div>
        <PageHeader title="Scan History" />
        <div className="text-sm text-slate-400 py-8">Loading scan history...</div>
      </div>
    );
  }

  if (isError) {
    return (
      <div>
        <PageHeader title="Scan History" />
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 text-sm text-red-300">
          Failed to load scan history from the API.
        </div>
      </div>
    );
  }

  const totalPages = Math.max(1, Math.ceil(processed.length / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const paginated = processed.slice((safePage - 1) * pageSize, safePage * pageSize);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Scan History"
        description="Search, filter, sort, and inspect previous URL analyses stored in the session history buffer."
      />

      <Panel
        title={`Recorded scans (${processed.length})`}
        subtitle="Click any column header to sort or any row to expand details"
        action={
          <div className="flex flex-col sm:flex-row gap-2 w-full sm:w-auto">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                placeholder="Search URLs..."
                value={searchTerm}
                onChange={(e) => {
                  setSearchTerm(e.target.value);
                  setCurrentPage(1);
                }}
                className="w-full sm:w-60 bg-[#090e18] border border-[#293b56] rounded-md pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-teal-400"
              />
            </div>
            <select
              value={filterLabel}
              onChange={(e) => {
                setFilterLabel(e.target.value);
                setCurrentPage(1);
              }}
              aria-label="Filter by classification"
              className="bg-[#090e18] border border-[#293b56] rounded-md px-3 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-teal-400"
            >
              <option value="ALL">All labels</option>
              <option value="BENIGN">Safe</option>
              <option value="PHISHING">Phishing</option>
              <option value="MALWARE">Malware</option>
              <option value="DEFACEMENT">Defacement</option>
              <option value="UNKNOWN">Unknown</option>
            </select>
          </div>
        }
      >
        {history.length === 0 ? (
          <EmptyState
            title="No scans recorded yet"
            description="Analyzed URLs will appear here with searchable, sortable history and expandable DNS/WHOIS/CTI evidence."
            actionLabel="Scan a URL"
            onAction={() => onNavigate('scanner')}
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs whitespace-nowrap">
                <thead className="text-slate-400 border-b border-[#1c2a3f] bg-[#0c1320]">
                  <tr>
                    <th className="px-5 py-3 font-medium">
                      <button
                        type="button"
                        onClick={() => handleSort('timestamp')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-200"
                      >
                        Timestamp {renderSortIcon('timestamp')}
                      </button>
                    </th>
                    <th className="px-5 py-3 font-medium w-full">
                      <button
                        type="button"
                        onClick={() => handleSort('url')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-200"
                      >
                        URL {renderSortIcon('url')}
                      </button>
                    </th>
                    <th className="px-5 py-3 font-medium">
                      <button
                        type="button"
                        onClick={() => handleSort('label')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-200"
                      >
                        Label {renderSortIcon('label')}
                      </button>
                    </th>
                    <th className="px-5 py-3 font-medium text-right">
                      <button
                        type="button"
                        onClick={() => handleSort('risk_score')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-200"
                      >
                        Risk {renderSortIcon('risk_score')}
                      </button>
                    </th>
                    <th className="px-5 py-3 font-medium text-right">
                      <button
                        type="button"
                        onClick={() => handleSort('confidence')}
                        className="inline-flex items-center gap-1.5 hover:text-slate-200"
                      >
                        Confidence {renderSortIcon('confidence')}
                      </button>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1c2a3f]">
                  {paginated.map((item, idx) => {
                    const rowKey = getScanKey(item, idx);
                    const meta = getLabelMeta(item.label);
                    const risk = getRiskLevel(item.risk_score);
                    const isExpanded = expandedId === rowKey;

                    return (
                      <React.Fragment key={rowKey}>
                        <tr
                          onClick={() => setExpandedId(isExpanded ? null : rowKey)}
                          className="hover:bg-[#131d2e]/70 cursor-pointer transition-colors"
                        >
                          <td className="px-5 py-3 text-slate-400 tabular-nums">
                            {formatTimestamp(item.timestamp)}
                          </td>
                          <td className="px-5 py-3 text-slate-200 font-mono truncate max-w-[300px] lg:max-w-lg" title={item.url}>
                            {item.url}
                          </td>
                          <td className={`px-5 py-3 font-medium ${meta.textClass}`}>
                            {meta.display}
                          </td>
                          <td className={`px-5 py-3 text-right tabular-nums font-medium ${risk.textClass}`}>
                            {(item.risk_score * 100).toFixed(1)}
                          </td>
                          <td className="px-5 py-3 text-right text-slate-400 tabular-nums">
                            {formatConfidence(item.confidence)}
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="bg-[#090e18]">
                            <td colSpan={5} className="px-6 py-4 whitespace-normal">
                              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                                <div className="space-y-1">
                                  <div className="text-slate-400 font-medium">Detection signals</div>
                                  <div className="text-slate-200">
                                    Obfuscated: {item.is_obfuscated ? 'Yes' : 'No'}
                                  </div>
                                  <div className="text-slate-200">
                                    Typosquat: {item.typosquat_matches?.length ? item.typosquat_matches.join(', ') : 'None'}
                                  </div>
                                  <div className="text-slate-400">
                                    Mode: {item.mode || 'unknown'}
                                    {item.prediction_status ? ` (${item.prediction_status})` : ''}
                                  </div>
                                </div>
                                <div className="space-y-1">
                                  <div className="text-slate-400 font-medium">DNS &amp; WHOIS</div>
                                  <div className="text-slate-200">
                                    A records: {item.dns_info?.a_records?.length || 0}
                                  </div>
                                  <div className="text-slate-200">
                                    SPF: {item.dns_info?.has_spf ? 'Yes' : 'No'} · DMARC: {item.dns_info?.has_dmarc ? 'Yes' : 'No'}
                                  </div>
                                  <div className="text-slate-200">
                                    Age: {typeof item.whois_info?.age_days === 'number' ? `${item.whois_info.age_days} days` : 'N/A'}
                                  </div>
                                </div>
                                <div className="flex flex-col justify-between gap-2">
                                  <div className="space-y-1">
                                    <div className="text-slate-400 font-medium">CTI status</div>
                                    <div className="text-slate-200 font-mono">
                                      VT: {item.cti?.virustotal?.status || 'unavailable'} · UH: {item.cti?.urlhaus?.status || 'unavailable'}
                                    </div>
                                  </div>
                                  <div className="flex items-center gap-3 pt-1">
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onInspectScan(item, 'threat-intel');
                                      }}
                                      className="text-teal-400 hover:text-teal-300 font-medium"
                                    >
                                      Inspect Threat Intel
                                    </button>
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onInspectScan(item, 'risk-analysis');
                                      }}
                                      className="text-cyan-400 hover:text-cyan-300 font-medium"
                                    >
                                      Risk Breakdown
                                    </button>
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                  {paginated.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-6 py-8 text-center text-slate-500">
                        No scans match your search or filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {processed.length > pageSize && (
              <div className="px-5 py-3 border-t border-[#1c2a3f] flex justify-between items-center text-xs">
                <span className="text-slate-400 tabular-nums">
                  Page {safePage} of {totalPages}
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                    disabled={safePage === 1}
                    className="px-3 py-1 bg-[#131d2e] text-slate-200 border border-[#1c2a3f] rounded disabled:opacity-40 hover:bg-[#1a2840]"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                    disabled={safePage === totalPages}
                    className="px-3 py-1 bg-[#131d2e] text-slate-200 border border-[#1c2a3f] rounded disabled:opacity-40 hover:bg-[#1a2840]"
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </Panel>
    </div>
  );
}

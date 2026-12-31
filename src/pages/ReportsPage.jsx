import React, { useMemo, useState } from 'react';
import { jsPDF } from 'jspdf';
import { EmptyState, PageHeader, Panel } from '../components/ui/Surface';
import { useScanHistory } from '../hooks/useThreatLens';
import {
  escapeCsvCell,
  formatConfidence,
  formatTimestamp,
  getLabelMeta,
  getRiskLevel,
  getScanKey,
} from '../utils/format';

export default function ReportsPage({ refetchInterval, onNavigate }) {
  const [selectedIds, setSelectedIds] = useState(new Set());
  const { data: history = [], isLoading, isError } = useScanHistory(refetchInterval);

  const keyedHistory = useMemo(
    () => history.map((scan, idx) => ({ key: getScanKey(scan, idx), scan })),
    [history],
  );

  const toggleSelect = (key) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const toggleAll = () => {
    const allKeys = keyedHistory.map((row) => row.key);
    const allSelected = allKeys.length > 0 && allKeys.every((k) => selectedIds.has(k));
    setSelectedIds(allSelected ? new Set() : new Set(allKeys));
  };

  const selectedScans = useMemo(
    () =>
      keyedHistory
        .filter((row) => selectedIds.has(row.key))
        .map((row) => row.scan)
        .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp)),
    [keyedHistory, selectedIds],
  );

  const downloadFile = (content, mimeType, fileName) => {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    link.click();
    URL.revokeObjectURL(url);
  };

  const exportCsv = () => {
    if (selectedScans.length === 0) return;
    const headers = [
      'id',
      'timestamp',
      'url',
      'label',
      'mode',
      'risk_score_100',
      'confidence_pct',
      'is_obfuscated',
      'typosquat_matches',
      'domain_age_days',
      'has_spf',
      'has_dmarc',
      'vt_status',
      'urlhaus_status',
    ];
    const rows = selectedScans.map((s) => [
      s.id || '',
      s.timestamp,
      s.url,
      s.label,
      s.mode || 'unknown',
      (s.risk_score * 100).toFixed(1),
      typeof s.confidence === 'number' && !Number.isNaN(s.confidence)
        ? (s.confidence * 100).toFixed(1)
        : 'Unavailable',
      s.is_obfuscated ? 'true' : 'false',
      (s.typosquat_matches || []).join('; '),
      s.whois_info?.age_days ?? '',
      s.dns_info?.has_spf ? 'true' : 'false',
      s.dns_info?.has_dmarc ? 'true' : 'false',
      s.cti?.virustotal?.status || '',
      s.cti?.urlhaus?.status || '',
    ]);
    const csv = [headers, ...rows].map((r) => r.map(escapeCsvCell).join(',')).join('\n');
    downloadFile(csv, 'text/csv;charset=utf-8;', `threatlens-report-${Date.now()}.csv`);
  };

  const exportJson = () => {
    if (selectedScans.length === 0) return;
    const payload = {
      platform: 'ThreatLens',
      generated_at: new Date().toISOString(),
      total_scans: selectedScans.length,
      scans: selectedScans,
    };
    downloadFile(
      JSON.stringify(payload, null, 2),
      'application/json;charset=utf-8;',
      `threatlens-report-${Date.now()}.json`,
    );
  };

  const exportPdf = () => {
    if (selectedScans.length === 0) return;
    const doc = new jsPDF();
    const pageWidth = doc.internal.pageSize.getWidth();
    const maxLineWidth = pageWidth - 28;

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(16);
    doc.setTextColor(15, 23, 42);
    doc.text('ThreatLens — URL Threat Intelligence Report', 14, 20);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(100, 116, 139);
    doc.text(`Generated: ${new Date().toLocaleString()}`, 14, 27);
    doc.text(`Selected scans: ${selectedScans.length}`, 14, 32);

    doc.setDrawColor(203, 213, 225);
    doc.line(14, 37, pageWidth - 14, 37);

    let yPos = 45;
    selectedScans.forEach((scan) => {
      if (yPos > 245) {
        doc.addPage();
        yPos = 20;
      }

      const urlLines = doc.splitTextToSize(`URL: ${scan.url}`, maxLineWidth);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(15, 23, 42);
      doc.text(urlLines, 14, yPos);
      yPos += urlLines.length * 5 + 1;

      doc.setFont('helvetica', 'normal');
      doc.setFontSize(9);
      const rawLabel = (scan.label || 'unknown').toLowerCase();
      const isHarmful = rawLabel === 'phishing' || rawLabel === 'malware';
      if (isHarmful) doc.setTextColor(185, 28, 28);
      else if (rawLabel === 'defacement') doc.setTextColor(180, 83, 9);
      else if (rawLabel === 'unknown') doc.setTextColor(71, 85, 105);
      else doc.setTextColor(15, 118, 110);

      const displayLabel =
        rawLabel === 'benign'
          ? 'SAFE'
          : rawLabel === 'unknown'
            ? 'UNKNOWN (PREDICTION UNAVAILABLE)'
            : rawLabel.toUpperCase();

      doc.text(
        `Classification: ${displayLabel} (${scan.mode || 'unknown'})`,
        14,
        yPos,
      );
      doc.setTextColor(71, 85, 105);
      doc.text(`Risk: ${(scan.risk_score * 100).toFixed(1)}/100`, 112, yPos);
      doc.text(`Confidence: ${formatConfidence(scan.confidence)}`, 148, yPos);
      yPos += 5;

      doc.text(`Scanned: ${formatTimestamp(scan.timestamp)}`, 14, yPos);
      yPos += 5;

      const evidence = [];
      if (scan.is_obfuscated) {
        evidence.push(`Obfuscated (${(scan.obfuscation_techniques || []).join(', ') || 'detected'})`);
      }
      if (scan.typosquat_matches?.length) {
        evidence.push(`Typosquat: ${scan.typosquat_matches.join(', ')}`);
      }
      if (scan.cti?.virustotal?.malicious > 0) {
        evidence.push(`VT Malicious: ${scan.cti.virustotal.malicious}`);
      }
      if (typeof scan.whois_info?.age_days === 'number') {
        evidence.push(`Domain Age: ${scan.whois_info.age_days}d`);
      }
      evidence.push(`SPF: ${scan.dns_info?.has_spf ? 'Yes' : 'No'}`);
      evidence.push(`DMARC: ${scan.dns_info?.has_dmarc ? 'Yes' : 'No'}`);

      const evidenceLines = doc.splitTextToSize(`Evidence: ${evidence.join(' | ')}`, maxLineWidth);
      doc.text(evidenceLines, 14, yPos);
      yPos += evidenceLines.length * 4.5 + 4;

      doc.setDrawColor(226, 232, 240);
      doc.line(14, yPos, pageWidth - 14, yPos);
      yPos += 6;
    });

    const pageCount = doc.internal.getNumberOfPages();
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(148, 163, 184);
    for (let i = 1; i <= pageCount; i++) {
      doc.setPage(i);
      const pageHeight = doc.internal.pageSize.getHeight();
      doc.text('ThreatLens Report', 14, pageHeight - 10);
      doc.text(`Page ${i} of ${pageCount}`, pageWidth - 14, pageHeight - 10, { align: 'right' });
    }

    doc.save(`threatlens-report-${Date.now()}.pdf`);
  };

  if (isLoading) {
    return (
      <div>
        <PageHeader title="Reports" />
        <div className="text-sm text-slate-400 py-8">Loading scan records...</div>
      </div>
    );
  }

  if (isError) {
    return (
      <div>
        <PageHeader title="Reports" />
        <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-5 text-sm text-red-300">
          Failed to retrieve scan records for reporting.
        </div>
      </div>
    );
  }

  const allSelected =
    keyedHistory.length > 0 && keyedHistory.every((row) => selectedIds.has(row.key));

  return (
    <div className="space-y-6">
      <PageHeader
        title="Reports"
        description="Select completed URL analyses to export wrapped PDF executive summaries, CSV spreadsheets, or structured JSON payloads."
        action={
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={exportJson}
              disabled={selectedScans.length === 0}
              className="px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0e1624] hover:bg-[#131d2e] border border-[#1c2a3f] rounded-md disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
            >
              Export JSON ({selectedScans.length})
            </button>
            <button
              type="button"
              onClick={exportCsv}
              disabled={selectedScans.length === 0}
              className="px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0e1624] hover:bg-[#131d2e] border border-[#1c2a3f] rounded-md disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
            >
              Export CSV ({selectedScans.length})
            </button>
            <button
              type="button"
              onClick={exportPdf}
              disabled={selectedScans.length === 0}
              className="px-4 py-2 text-xs font-semibold text-[#04101a] bg-teal-400 hover:bg-teal-300 rounded-md disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
            >
              Export PDF ({selectedScans.length})
            </button>
          </div>
        }
      />

      <Panel
        title="Selectable scan records"
        subtitle={`${selectedScans.length} of ${keyedHistory.length} selected for export`}
      >
        {keyedHistory.length === 0 ? (
          <EmptyState
            title="No scans available for reporting"
            description="Run one or more URL analyses to generate downloadable PDF, CSV, or JSON intelligence reports."
            actionLabel="Go to URL Scanner"
            onAction={() => onNavigate('scanner')}
          />
        ) : (
          <div className="overflow-x-auto max-h-[580px] overflow-y-auto">
            <table className="w-full text-left text-xs whitespace-nowrap">
              <thead className="bg-[#0c1320] text-slate-400 border-b border-[#1c2a3f] sticky top-0 z-10">
                <tr>
                  <th className="px-5 py-3 w-10">
                    <input
                      type="checkbox"
                      checked={allSelected}
                      onChange={toggleAll}
                      aria-label="Select all scans"
                      className="w-4 h-4 rounded border-slate-600 bg-slate-800 accent-teal-400"
                    />
                  </th>
                  <th className="px-5 py-3 font-medium">Timestamp</th>
                  <th className="px-5 py-3 font-medium w-full">URL</th>
                  <th className="px-5 py-3 font-medium">Label</th>
                  <th className="px-5 py-3 font-medium text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c2a3f]">
                {keyedHistory.map(({ key, scan }) => {
                  const meta = getLabelMeta(scan.label);
                  const risk = getRiskLevel(scan.risk_score);
                  return (
                    <tr key={key} className="hover:bg-[#131d2e]/70 transition-colors">
                      <td className="px-5 py-3">
                        <input
                          type="checkbox"
                          checked={selectedIds.has(key)}
                          onChange={() => toggleSelect(key)}
                          aria-label={`Select ${scan.url}`}
                          className="w-4 h-4 rounded border-slate-600 bg-slate-800 accent-teal-400"
                        />
                      </td>
                      <td className="px-5 py-3 text-slate-400 tabular-nums">
                        {formatTimestamp(scan.timestamp)}
                      </td>
                      <td className="px-5 py-3 text-slate-200 font-mono truncate max-w-[300px] lg:max-w-xl" title={scan.url}>
                        {scan.url}
                      </td>
                      <td className={`px-5 py-3 font-medium ${meta.textClass}`}>{meta.display}</td>
                      <td className={`px-5 py-3 text-right tabular-nums ${risk.textClass}`}>
                        {(scan.risk_score * 100).toFixed(1)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

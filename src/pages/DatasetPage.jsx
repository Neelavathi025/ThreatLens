import React, { useEffect, useRef, useState } from 'react';
import { Play, Trash2, Upload } from 'lucide-react';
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
import {
  useDatasets,
  useDeleteDataset,
  useProcessDataset,
  useUploadDataset,
} from '../hooks/useThreatLens';
import {
  extractApiError,
  getDatasetStatus,
  getDatasetSummary,
} from '../services/api';

const CHUNK_SIZE_OPTIONS = [250, 500, 1000, 2500, 5000, 10000];
const HASH_DIM_OPTIONS = [1024, 2048, 4096, 8192, 16384, 32768];
const ALLOWED_EXTS = ['.csv', '.jsonl', '.ndjson', '.txt'];

function formatBytes(bytes) {
  if (!bytes) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDuration(ms) {
  if (typeof ms !== 'number' || Number.isNaN(ms)) return '—';
  if (ms < 1000) return `${ms.toFixed(1)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

function getStatusClass(status) {
  if (status === 'completed') return 'text-emerald-400';
  if (status === 'failed') return 'text-red-400';
  if (status === 'processing' || status === 'queued') return 'text-cyan-400';
  return 'text-slate-300';
}

export default function DatasetPage({ datasetState, onDatasetLoaded, onClearDataset }) {
  const inputRef = useRef(null);
  const pollRef = useRef(null);

  const [chunkSize, setChunkSize] = useState(1000);
  const [hashDimensions, setHashDimensions] = useState(4096);
  const [extractFeatures, setExtractFeatures] = useState(true);
  const [uploadPct, setUploadPct] = useState(0);
  const [liveStatus, setLiveStatus] = useState(null);
  const [error, setError] = useState('');

  const { data: history = [], refetch: refetchHistory } = useDatasets(10000);
  const uploadMutation = useUploadDataset();
  const processMutation = useProcessDataset();
  const deleteMutation = useDeleteDataset();

  const stopPolling = () => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  };

  useEffect(() => () => stopPolling(), []);

  const pollDatasetUntilDone = (datasetId) => {
    stopPolling();
    pollRef.current = setInterval(async () => {
      try {
        const status = await getDatasetStatus(datasetId);
        setLiveStatus(status);
        if (status.status === 'completed' || status.status === 'failed') {
          stopPolling();
          const summary = await getDatasetSummary(datasetId);
          onDatasetLoaded(summary);
          refetchHistory();
          if (summary.status === 'failed') {
            setError(summary.error || 'Dataset processing failed.');
          }
        }
      } catch (err) {
        stopPolling();
        setError(extractApiError(err));
      }
    }, 350);
  };

  const triggerProcessing = async (datasetId) => {
    setError('');
    try {
      await processMutation.mutateAsync({
        datasetId,
        options: {
          chunk_size: chunkSize,
          hash_dimensions: hashDimensions,
          extract_features: extractFeatures,
          run_async: true,
        },
      });
      setLiveStatus((prev) => ({
        ...(prev || {}),
        dataset_id: datasetId,
        status: 'queued',
        progress_pct: 0,
      }));
      pollDatasetUntilDone(datasetId);
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const handleFile = async (file) => {
    if (!file) return;
    const lowerName = file.name.toLowerCase();
    if (!ALLOWED_EXTS.some((ext) => lowerName.endsWith(ext))) {
      setError(`Unsupported file format. Please upload ${ALLOWED_EXTS.join(', ')}.`);
      return;
    }

    stopPolling();
    setError('');
    setUploadPct(0);
    setLiveStatus(null);

    try {
      const uploaded = await uploadMutation.mutateAsync({
        file,
        onUploadProgress: (evt) => {
          if (evt.total) {
            setUploadPct(Math.round((evt.loaded / evt.total) * 100));
          }
        },
      });
      onDatasetLoaded(uploaded);
      await triggerProcessing(uploaded.dataset_id);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      if (inputRef.current) inputRef.current.value = '';
    }
  };

  const handleSelectHistory = async (datasetId) => {
    stopPolling();
    setError('');
    try {
      const summary = await getDatasetSummary(datasetId);
      onDatasetLoaded(summary);
      setLiveStatus(null);
      if (summary.status === 'processing' || summary.status === 'queued') {
        pollDatasetUntilDone(datasetId);
      }
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const handleDelete = async (datasetId) => {
    setError('');
    try {
      await deleteMutation.mutateAsync(datasetId);
      if (datasetState?.dataset_id === datasetId) {
        stopPolling();
        setLiveStatus(null);
        onClearDataset();
      }
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const active = datasetState;
  const isBusy =
    uploadMutation.isPending ||
    processMutation.isPending ||
    liveStatus?.status === 'queued' ||
    liveStatus?.status === 'processing' ||
    active?.status === 'queued' ||
    active?.status === 'processing';

  const progressPct =
    liveStatus?.dataset_id === active?.dataset_id && typeof liveStatus?.progress_pct === 'number'
      ? liveStatus.progress_pct
      : active?.progress_pct ?? 0;

  const displayedStatus =
    liveStatus?.dataset_id === active?.dataset_id ? liveStatus?.status : active?.status;

  const fe = active?.feature_extraction || {};
  const lexTotals = fe.top_lexical_counts || {};
  const numStats = fe.numeric_stats || {};
  const classDist = active?.class_distribution || [];
  const sampleRows = active?.sample_rows || [];
  const invalidSamples = active?.invalid_samples || [];
  const columns = active?.columns || [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Dataset Intelligence"
        description="Stream CSV, JSONL, or TXT URL datasets in configurable chunks with validation, duplicate detection, and out-of-core signed feature hashing."
      />

      <Panel
        title="Dataset upload &amp; chunked pipeline"
        subtitle="Files are stored inside a confined server workspace directory and streamed line-by-line to keep RAM usage bounded"
        action={
          active ? (
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={isBusy}
                onClick={() => triggerProcessing(active.dataset_id)}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-teal-300 bg-[#131d2e] hover:bg-[#1a2840] border border-[#293b56] rounded-md disabled:opacity-40 whitespace-nowrap"
              >
                <Play className="w-3 h-3" />
                Re-run pipeline
              </button>
              <button
                type="button"
                onClick={() => {
                  stopPolling();
                  setLiveStatus(null);
                  onClearDataset();
                }}
                className="px-3 py-1.5 text-xs font-medium text-slate-300 bg-[#131d2e] hover:bg-[#1a2840] border border-[#1c2a3f] rounded-md whitespace-nowrap"
              >
                Clear view
              </button>
            </div>
          ) : null
        }
      >
        <div className="p-5 space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <label className="block text-xs">
              <span className="text-slate-400">Chunk size (rows per batch)</span>
              <select
                value={chunkSize}
                onChange={(e) => setChunkSize(Number(e.target.value))}
                disabled={isBusy}
                className="mt-1.5 w-full bg-[#090e18] border border-[#293b56] rounded-md px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-teal-400"
              >
                {CHUNK_SIZE_OPTIONS.map((size) => (
                  <option key={size} value={size}>
                    {size.toLocaleString()} rows
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-xs">
              <span className="text-slate-400">Hash vector dimensions</span>
              <select
                value={hashDimensions}
                onChange={(e) => setHashDimensions(Number(e.target.value))}
                disabled={isBusy}
                className="mt-1.5 w-full bg-[#090e18] border border-[#293b56] rounded-md px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-teal-400"
              >
                {HASH_DIM_OPTIONS.map((dim) => (
                  <option key={dim} value={dim}>
                    {dim.toLocaleString()} buckets
                  </option>
                ))}
              </select>
            </label>

            <label className="flex items-center gap-2.5 text-xs text-slate-300 md:pt-6 cursor-pointer">
              <input
                type="checkbox"
                checked={extractFeatures}
                onChange={(e) => setExtractFeatures(e.target.checked)}
                disabled={isBusy}
                className="w-4 h-4 rounded border-slate-600 bg-slate-800 accent-teal-400"
              />
              Run out-of-core URL feature hashing
            </label>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-4 justify-between border border-dashed border-[#293b56] rounded-md p-5 bg-[#090e18]">
            <div className="min-w-0">
              <div className="text-sm font-medium text-slate-200">
                Upload CSV, JSONL, NDJSON, or TXT dataset
              </div>
              <div className="text-xs text-slate-400 mt-1">
                Auto-detects URL columns (<span className="font-mono">url</span>, <span className="font-mono">uri</span>, <span className="font-mono">link</span>, <span className="font-mono">domain</span>) and optional label columns (<span className="font-mono">label</span>, <span className="font-mono">type</span>, <span className="font-mono">class</span>).
              </div>
            </div>
            <div className="shrink-0">
              <input
                ref={inputRef}
                type="file"
                accept=".csv,.jsonl,.ndjson,.txt,text/csv,text/plain,application/x-ndjson"
                className="hidden"
                onChange={(e) => handleFile(e.target.files?.[0])}
              />
              <button
                type="button"
                disabled={isBusy}
                onClick={() => inputRef.current?.click()}
                className="flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#04101a] bg-teal-400 hover:bg-teal-300 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap"
              >
                <Upload className="w-3.5 h-3.5" />
                {uploadMutation.isPending
                  ? `Uploading ${uploadPct}%`
                  : isBusy
                    ? `Processing ${progressPct}%`
                    : 'Upload & Process'}
              </button>
            </div>
          </div>

          {(uploadMutation.isPending || isBusy) && (
            <div className="space-y-1.5">
              <div className="flex justify-between text-xs text-slate-400">
                <span>
                  {uploadMutation.isPending
                    ? 'Streaming file upload...'
                    : `Processing chunks (${liveStatus?.chunks_processed ?? active?.chunks_processed ?? 0} done, ${(liveStatus?.total_records ?? active?.total_records ?? 0).toLocaleString()} records)...`}
                </span>
                <span className="tabular-nums">
                  {uploadMutation.isPending ? uploadPct : progressPct}%
                </span>
              </div>
              <div className="h-1.5 bg-[#131d2e] rounded-sm overflow-hidden">
                <div
                  className="h-full bg-teal-400 transition-all duration-150"
                  style={{ width: `${uploadMutation.isPending ? uploadPct : progressPct}%` }}
                />
              </div>
            </div>
          )}

          {error && (
            <div className="p-3 bg-red-500/10 border border-red-500/30 rounded-md text-xs text-red-300">
              {error}
            </div>
          )}
        </div>
      </Panel>

      {active ? (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
            <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
              <div className="text-xs text-slate-400">Dataset / Format</div>
              <div className="text-sm font-semibold text-white mt-1.5 truncate" title={active.file_name}>
                {active.file_name}
              </div>
              <div className="text-xs text-slate-500 mt-1 flex justify-between">
                <span className="font-mono uppercase">{active.format} · {formatBytes(active.file_size_bytes)}</span>
                <span className={`font-medium capitalize ${getStatusClass(displayedStatus)}`}>
                  {displayedStatus}
                </span>
              </div>
            </div>

            <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
              <div className="text-xs text-slate-400">Records / Valid URLs</div>
              <div className="text-2xl font-semibold text-teal-400 mt-1.5 tabular-nums font-display">
                {(active.total_records ?? 0).toLocaleString()}
              </div>
              <div className="text-xs text-slate-500 mt-1 tabular-nums">
                {(active.valid_urls ?? 0).toLocaleString()} valid · {(active.invalid_urls ?? 0).toLocaleString()} invalid
              </div>
            </div>

            <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
              <div className="text-xs text-slate-400">Unique / Duplicates</div>
              <div className="text-2xl font-semibold text-white mt-1.5 tabular-nums font-display">
                {(active.unique_valid_urls ?? 0).toLocaleString()}
              </div>
              <div className="text-xs text-slate-500 mt-1 tabular-nums">
                {(active.duplicates ?? 0).toLocaleString()} duplicates · {(active.malformed_records ?? 0).toLocaleString()} malformed
              </div>
            </div>

            <div className="bg-[#0e1624] border border-[#1c2a3f] rounded-lg px-5 py-4">
              <div className="text-xs text-slate-400">Time / Peak Memory</div>
              <div className="text-2xl font-semibold text-white mt-1.5 tabular-nums font-display">
                {formatDuration(active.processing_time_ms)}
              </div>
              <div className="text-xs text-slate-500 mt-1 tabular-nums">
                {typeof active.peak_memory_mb === 'number'
                  ? `${active.peak_memory_mb.toFixed(2)} MB RSS peak`
                  : 'Memory measured on completion'}
                {typeof active.chunks_processed === 'number'
                  ? ` · ${active.chunks_processed} chunks`
                  : ''}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Panel
              title="Out-of-core feature hashing"
              subtitle={`Status: ${fe.status || 'pending'} · Tokenizer: ${fe.tokenizer_version || 'tl-url-hash-v1'}`}
            >
              <div className="p-5 space-y-4 text-xs">
                <div className="grid grid-cols-2 gap-x-6 gap-y-2.5">
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Engine</span>
                    <span className="text-slate-200 font-mono text-right">{fe.engine || 'Not run'}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Hash algorithm</span>
                    <span className="text-slate-200 font-mono">{fe.hash_algorithm || '—'}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Dimensions</span>
                    <span className="text-slate-200 tabular-nums font-mono">
                      {(fe.hash_dimensions ?? hashDimensions).toLocaleString()}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Vectors hashed</span>
                    <span className="text-teal-400 tabular-nums font-mono">
                      {(fe.total_vectors_hashed ?? 0).toLocaleString()}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Non-zero entries</span>
                    <span className="text-slate-200 tabular-nums font-mono">
                      {(fe.total_nonzero_features ?? 0).toLocaleString()}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Avg features / URL</span>
                    <span className="text-slate-200 tabular-nums font-mono">
                      {fe.avg_features_per_url ?? 0}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Matrix sparsity</span>
                    <span className="text-slate-200 tabular-nums font-mono">
                      {typeof fe.sparsity_pct === 'number' ? `${fe.sparsity_pct.toFixed(2)}%` : '—'}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Python ML stack</span>
                    <span className="text-slate-400 font-mono">
                      {fe.sklearn_available ? 'scikit-learn active' : 'Node stream runtime'}
                    </span>
                  </div>
                </div>

                {fe.collision_note && (
                  <div className="p-3 bg-[#090e18] border border-[#1c2a3f] rounded-md text-slate-400 leading-relaxed">
                    <span className="text-slate-300 font-medium">Collision limitation: </span>
                    {fe.collision_note}
                  </div>
                )}

                {numStats.url_length?.count > 0 && (
                  <div className="pt-2 border-t border-[#1c2a3f]">
                    <div className="text-slate-400 font-medium mb-2">Online numerical profiling (Welford O(1) RAM)</div>
                    <table className="w-full text-left text-xs">
                      <thead className="text-slate-500">
                        <tr>
                          <th className="py-1 font-medium">Metric</th>
                          <th className="py-1 text-right font-medium">Min</th>
                          <th className="py-1 text-right font-medium">Mean</th>
                          <th className="py-1 text-right font-medium">Std</th>
                          <th className="py-1 text-right font-medium">Max</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#1c2a3f] tabular-nums font-mono text-slate-300">
                        <tr>
                          <td className="py-1.5 font-sans text-slate-300">URL length</td>
                          <td className="py-1.5 text-right">{numStats.url_length.min}</td>
                          <td className="py-1.5 text-right text-teal-400">{numStats.url_length.mean}</td>
                          <td className="py-1.5 text-right">{numStats.url_length.std}</td>
                          <td className="py-1.5 text-right">{numStats.url_length.max}</td>
                        </tr>
                        <tr>
                          <td className="py-1.5 font-sans text-slate-300">Shannon entropy</td>
                          <td className="py-1.5 text-right">{numStats.entropy?.min ?? '—'}</td>
                          <td className="py-1.5 text-right text-teal-400">{numStats.entropy?.mean ?? '—'}</td>
                          <td className="py-1.5 text-right">{numStats.entropy?.std ?? '—'}</td>
                          <td className="py-1.5 text-right">{numStats.entropy?.max ?? '—'}</td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </Panel>

            <Panel
              title="Class distribution"
              subtitle={
                active.label_column
                  ? `Detected label column: "${active.label_column}" (valid URLs)`
                  : 'No label/type/class column detected'
              }
            >
              {classDist.length > 0 ? (
                <div className="p-5 space-y-4">
                  <div className="h-[180px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={classDist} margin={{ top: 6, right: 12, left: -16, bottom: 0 }}>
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
                        <Bar dataKey="count" fill="#14b8a6" radius={[3, 3, 0, 0]} maxBarSize={48} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                  <table className="w-full text-left text-xs">
                    <thead className="text-slate-400 border-b border-[#1c2a3f]">
                      <tr>
                        <th className="py-2 font-medium">Class</th>
                        <th className="py-2 font-medium text-right">Count</th>
                        <th className="py-2 font-medium text-right">Share</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1c2a3f]">
                      {classDist.map((entry) => (
                        <tr key={entry.name}>
                          <td className="py-2 text-slate-200 capitalize">{entry.name}</td>
                          <td className="py-2 text-right tabular-nums text-slate-300">
                            {entry.count.toLocaleString()}
                          </td>
                          <td className="py-2 text-right tabular-nums text-slate-400">
                            {active.valid_urls > 0
                              ? `${((entry.count / active.valid_urls) * 100).toFixed(2)}%`
                              : '0.00%'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="px-5 py-10 text-xs text-slate-400 text-center">
                  This dataset does not include class labels (unlabeled URL corpus).
                </div>
              )}
            </Panel>
          </div>

          {Object.keys(lexTotals).length > 0 && (
            <Panel
              title="Unique valid URL structural profile"
              subtitle={`URL column: "${active.url_column || 'none'}" · Deduplication cap: ${active.dedup_cap_reached ? '500k cap reached' : 'within limit'}`}
            >
              <div className="grid grid-cols-2 sm:grid-cols-4 divide-x divide-y divide-[#1c2a3f] text-xs">
                {[
                  ['HTTPS URLs', lexTotals.https_urls],
                  ['Plain HTTP URLs', lexTotals.http_urls],
                  ['Raw IP hosts', lexTotals.ip_literal_urls],
                  ['Shortened URLs', lexTotals.shortened_urls],
                  ['High-abuse TLDs', lexTotals.suspicious_tld_urls],
                  ['IDN / Punycode', lexTotals.idn_urls],
                  ['Private / Reserved', lexTotals.private_or_reserved_urls],
                  ['Keyword matches', lexTotals.with_suspicious_keywords],
                ].map(([label, val]) => (
                  <div key={label} className="px-5 py-3.5">
                    <div className="text-slate-400">{label}</div>
                    <div className="text-base font-semibold text-white mt-1 tabular-nums font-mono">
                      {(val ?? 0).toLocaleString()}
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          )}

          {invalidSamples.length > 0 && (
            <Panel
              title={`Invalid URL samples (first ${invalidSamples.length})`}
              subtitle="Rejected rows encountered during validation"
            >
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-[#1c2a3f]">
                    <tr>
                      <th className="px-5 py-2.5 font-medium">Row</th>
                      <th className="px-5 py-2.5 font-medium">Value</th>
                      <th className="px-5 py-2.5 font-medium">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c2a3f]">
                    {invalidSamples.map((item, idx) => (
                      <tr key={`${item.row}-${idx}`}>
                        <td className="px-5 py-2.5 tabular-nums text-slate-400">{item.row}</td>
                        <td className="px-5 py-2.5 font-mono text-slate-300 max-w-[320px] truncate">
                          {item.value || '(empty)'}
                        </td>
                        <td className="px-5 py-2.5 text-amber-300">{item.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}

          {sampleRows.length > 0 && columns.length > 0 && (
            <Panel
              title="Preview records"
              subtitle={`First ${sampleRows.length} rows parsed from ${active.file_name}`}
            >
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs whitespace-nowrap">
                  <thead className="text-slate-400 border-b border-[#1c2a3f]">
                    <tr>
                      {columns.map((col) => (
                        <th key={col} className="px-5 py-3 font-medium font-mono">
                          {col}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1c2a3f]">
                    {sampleRows.map((row, rIdx) => (
                      <tr key={rIdx}>
                        {columns.map((col) => (
                          <td
                            key={`${rIdx}-${col}`}
                            className="px-5 py-2.5 font-mono text-slate-300 max-w-[360px] truncate"
                            title={String(row[col] ?? '')}
                          >
                            {String(row[col] ?? '') || '—'}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          )}
        </>
      ) : (
        <Panel title="Processing pipeline status" subtitle="Current runtime capability">
          <EmptyState
            title="No dataset selected"
            description="Upload a CSV, JSONL, or TXT dataset above to validate URLs, count duplicates, measure processing time and RSS memory, and run out-of-core feature hashing."
          />
        </Panel>
      )}

      <Panel
        title={`Dataset history (${history.length})`}
        subtitle="Previously uploaded datasets stored in the current server session"
      >
        {history.length === 0 ? (
          <div className="px-5 py-8 text-xs text-slate-400 text-center">
            No datasets uploaded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs whitespace-nowrap">
              <thead className="text-slate-400 border-b border-[#1c2a3f] bg-[#0c1320]">
                <tr>
                  <th className="px-5 py-3 font-medium">Dataset</th>
                  <th className="px-4 py-3 font-medium">Format</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium text-right">Records</th>
                  <th className="px-4 py-3 font-medium text-right">Valid</th>
                  <th className="px-4 py-3 font-medium text-right">Duplicates</th>
                  <th className="px-4 py-3 font-medium text-right">Time</th>
                  <th className="px-5 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1c2a3f]">
                {history.map((item) => (
                  <tr
                    key={item.dataset_id}
                    onClick={() => handleSelectHistory(item.dataset_id)}
                    className={`hover:bg-[#131d2e]/70 cursor-pointer transition-colors ${
                      active?.dataset_id === item.dataset_id ? 'bg-[#131d2e]/50' : ''
                    }`}
                  >
                    <td className="px-5 py-3 text-slate-200 font-medium max-w-[240px] truncate" title={item.file_name}>
                      {item.file_name}
                    </td>
                    <td className="px-4 py-3 font-mono uppercase text-slate-400">{item.format}</td>
                    <td className={`px-4 py-3 capitalize font-medium ${getStatusClass(item.status)}`}>
                      {item.status}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-slate-300">
                      {(item.total_records ?? 0).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-teal-400">
                      {(item.valid_urls ?? 0).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-slate-400">
                      {(item.duplicates ?? 0).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right tabular-nums text-slate-400">
                      {formatDuration(item.processing_time_ms)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <button
                        type="button"
                        aria-label={`Delete ${item.file_name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDelete(item.dataset_id);
                        }}
                        className="inline-flex items-center gap-1 text-slate-400 hover:text-red-400 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}

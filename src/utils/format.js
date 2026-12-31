export const LABEL_META = {
  benign: {
    display: 'Safe',
    textClass: 'text-emerald-400',
    color: '#10b981',
  },
  defacement: {
    display: 'Defacement',
    textClass: 'text-amber-400',
    color: '#f59e0b',
  },
  malware: {
    display: 'Malware',
    textClass: 'text-orange-400',
    color: '#f97316',
  },
  phishing: {
    display: 'Phishing',
    textClass: 'text-red-400',
    color: '#ef4444',
  },
  unknown: {
    display: 'Unknown',
    textClass: 'text-slate-400',
    color: '#64748b',
  },
};

export const RISK_BUCKET_COLORS = {
  low: '#10b981',
  medium: '#f59e0b',
  high: '#f97316',
  critical: '#ef4444',
};

export function getLabelMeta(label) {
  return LABEL_META[(label || 'unknown').toLowerCase()] || LABEL_META.unknown;
}

export function getRiskLevel(score) {
  const value = typeof score === 'number' ? score : 0;
  if (value >= 0.75) return { key: 'critical', label: 'Critical', textClass: 'text-red-400', barClass: 'bg-red-500' };
  if (value >= 0.5) return { key: 'high', label: 'High', textClass: 'text-orange-400', barClass: 'bg-orange-500' };
  if (value >= 0.25) return { key: 'medium', label: 'Medium', textClass: 'text-amber-400', barClass: 'bg-amber-400' };
  return { key: 'low', label: 'Low', textClass: 'text-teal-400', barClass: 'bg-teal-400' };
}

export function getRiskBarClass(score) {
  return getRiskLevel(score).barClass;
}

export function getScanKey(item, fallbackIndex) {
  return item?.id || `${item?.url || 'scan'}-${item?.timestamp || fallbackIndex}`;
}

export function formatTimestamp(value) {
  if (!value) return 'N/A';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function extractHostname(rawUrl) {
  try {
    return new URL(rawUrl).hostname.replace(/^www\./i, '');
  } catch {
    return rawUrl || 'N/A';
  }
}

export function formatConfidence(value) {
  if (typeof value !== 'number' || Number.isNaN(value)) {
    return 'Unavailable';
  }
  return `${(value * 100).toFixed(1)}%`;
}

export function escapeCsvCell(value) {
  const str = value === null || value === undefined ? '' : String(value);
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

import axios from 'axios';

const baseURL = import.meta.env.VITE_API_BASE_URL || '/api';

const apiClient = axios.create({
  baseURL,
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json',
  },
});

export function extractApiError(error) {
  const detail = error?.response?.data?.detail;
  if (typeof detail === 'string' && detail.trim()) {
    return detail;
  }
  return error?.message || 'Unexpected API error.';
}

export const getHealth = async () => {
  const response = await apiClient.get('/health');
  return response.data;
};

export const analyzeURL = async (url) => {
  const response = await apiClient.post('/analyze', { url });
  return response.data;
};

export const getHistory = async () => {
  const response = await apiClient.get('/history');
  return response.data;
};

export const getStats = async () => {
  const response = await apiClient.get('/stats');
  return response.data;
};

export const uploadDataset = async (file, onUploadProgress) => {
  const formData = new FormData();
  formData.append('file', file);
  const response = await apiClient.post('/datasets/upload', formData, {
    timeout: 120000,
    headers: { 'Content-Type': 'multipart/form-data' },
    onUploadProgress,
  });
  return response.data;
};

export const processDataset = async (datasetId, options = {}) => {
  const response = await apiClient.post(`/datasets/${datasetId}/process`, options, {
    timeout: 120000,
  });
  return response.data;
};

export const getDatasetStatus = async (datasetId) => {
  const response = await apiClient.get(`/datasets/${datasetId}/status`);
  return response.data;
};

export const getDatasetSummary = async (datasetId) => {
  const response = await apiClient.get(`/datasets/${datasetId}/summary`);
  return response.data;
};

export const getDatasets = async () => {
  const response = await apiClient.get('/datasets');
  return response.data;
};

export const deleteDataset = async (datasetId) => {
  const response = await apiClient.delete(`/datasets/${datasetId}`);
  return response.data;
};

export const enrichDomain = async (domain) => {
  const response = await apiClient.post('/domain/enrich', { domain });
  return response.data;
};

export const lookupDns = async (domain) => {
  const response = await apiClient.get('/domain/dns', { params: { domain } });
  return response.data;
};

export const lookupWhois = async (domain) => {
  const response = await apiClient.get('/domain/whois', { params: { domain } });
  return response.data;
};

export const getDomainSummary = async (domain) => {
  const response = await apiClient.get('/domain/summary', { params: { domain } });
  return response.data;
};

export const getAnalyticsOverview = async () => {
  const response = await apiClient.get('/analytics/overview');
  return response.data;
};

export const getAnalyticsProfile = async (datasetId = null) => {
  const response = await apiClient.get('/analytics/profile', {
    params: datasetId ? { dataset_id: datasetId } : undefined,
    timeout: 60000,
  });
  return response.data;
};

export const getAnalyticsEvaluation = async () => {
  const response = await apiClient.get('/analytics/evaluation');
  return response.data;
};

export const getAnalyticsCharts = async () => {
  const response = await apiClient.get('/analytics/charts');
  return response.data;
};

export const getChartUrl = (chartType, datasetId = null, feature = 'url_length') => {
  const params = new URLSearchParams();
  if (datasetId) params.set('dataset_id', datasetId);
  if (feature) params.set('feature', feature);
  return `${baseURL}/analytics/charts/${encodeURIComponent(chartType)}?${params.toString()}`;
};


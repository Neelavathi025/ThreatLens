import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  analyzeURL,
  deleteDataset,
  enrichDomain,
  getAnalyticsCharts,
  getAnalyticsEvaluation,
  getAnalyticsOverview,
  getAnalyticsProfile,
  getDatasets,
  getHealth,
  getHistory,
  getStats,
  processDataset,
  uploadDataset,
} from '../services/api';

export const QUERY_KEYS = {
  health: ['health'],
  history: ['history'],
  stats: ['stats'],
  datasets: ['datasets'],
  analyticsOverview: ['analytics', 'overview'],
  analyticsProfile: (datasetId) => ['analytics', 'profile', datasetId || 'history'],
  analyticsEvaluation: ['analytics', 'evaluation'],
  analyticsCharts: ['analytics', 'charts'],
};

export function useHealth() {
  return useQuery({
    queryKey: QUERY_KEYS.health,
    queryFn: getHealth,
    staleTime: 30000,
  });
}

export function useScanHistory(refetchInterval = 10000) {
  return useQuery({
    queryKey: QUERY_KEYS.history,
    queryFn: getHistory,
    refetchInterval: refetchInterval > 0 ? refetchInterval : false,
  });
}

export function useStats(refetchInterval = 10000) {
  return useQuery({
    queryKey: QUERY_KEYS.stats,
    queryFn: getStats,
    refetchInterval: refetchInterval > 0 ? refetchInterval : false,
  });
}

export function useAnalyzeUrl() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: analyzeURL,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.history });
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.stats });
      queryClient.invalidateQueries({ queryKey: ['analytics'] });
    },
  });
}

export function useDatasets(refetchInterval = 10000) {
  return useQuery({
    queryKey: QUERY_KEYS.datasets,
    queryFn: getDatasets,
    refetchInterval: refetchInterval > 0 ? refetchInterval : false,
  });
}

export function useUploadDataset() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ file, onUploadProgress }) => uploadDataset(file, onUploadProgress),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.datasets });
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.analyticsOverview });
    },
  });
}

export function useProcessDataset() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ datasetId, options }) => processDataset(datasetId, options),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.datasets });
      queryClient.invalidateQueries({ queryKey: ['analytics'] });
    },
  });
}

export function useDeleteDataset() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: deleteDataset,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.datasets });
      queryClient.invalidateQueries({ queryKey: ['analytics'] });
    },
  });
}

export function useEnrichDomain() {
  return useMutation({
    mutationFn: enrichDomain,
  });
}

export function useAnalyticsOverview(refetchInterval = 15000) {
  return useQuery({
    queryKey: QUERY_KEYS.analyticsOverview,
    queryFn: getAnalyticsOverview,
    refetchInterval: refetchInterval > 0 ? refetchInterval : false,
  });
}

export function useAnalyticsProfile(datasetId = null, refetchInterval = 15000) {
  return useQuery({
    queryKey: QUERY_KEYS.analyticsProfile(datasetId),
    queryFn: () => getAnalyticsProfile(datasetId),
    refetchInterval: !datasetId && refetchInterval > 0 ? refetchInterval : false,
  });
}

export function useAnalyticsEvaluation() {
  return useQuery({
    queryKey: QUERY_KEYS.analyticsEvaluation,
    queryFn: getAnalyticsEvaluation,
    staleTime: 30000,
  });
}

export function useAnalyticsCharts() {
  return useQuery({
    queryKey: QUERY_KEYS.analyticsCharts,
    queryFn: getAnalyticsCharts,
    staleTime: 30000,
  });
}


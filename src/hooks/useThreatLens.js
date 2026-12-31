import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  analyzeURL,
  deleteDataset,
  enrichDomain,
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
    },
  });
}

export function useProcessDataset() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ datasetId, options }) => processDataset(datasetId, options),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.datasets });
    },
  });
}

export function useDeleteDataset() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: deleteDataset,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: QUERY_KEYS.datasets });
    },
  });
}

export function useEnrichDomain() {
  return useMutation({
    mutationFn: enrichDomain,
  });
}

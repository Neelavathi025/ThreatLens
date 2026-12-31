const STORAGE_KEY = 'threatlens_preferences_v1';

export const DEFAULT_PREFERENCES = {
  refetchIntervalMs: 10000,
  pageSize: 20,
  defaultView: 'overview',
};

export function loadPreferences() {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { ...DEFAULT_PREFERENCES };
    const parsed = JSON.parse(raw);
    return {
      refetchIntervalMs: [5000, 10000, 30000, 0].includes(Number(parsed.refetchIntervalMs))
        ? Number(parsed.refetchIntervalMs)
        : DEFAULT_PREFERENCES.refetchIntervalMs,
      pageSize: [10, 20, 50].includes(Number(parsed.pageSize))
        ? Number(parsed.pageSize)
        : DEFAULT_PREFERENCES.pageSize,
      defaultView: typeof parsed.defaultView === 'string' && parsed.defaultView
        ? parsed.defaultView
        : DEFAULT_PREFERENCES.defaultView,
    };
  } catch {
    return { ...DEFAULT_PREFERENCES };
  }
}

export function savePreferences(prefs) {
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage quota errors
  }
}

export function resetPreferences() {
  try {
    window.localStorage.removeItem(STORAGE_KEY);
  } catch {
    // Ignore storage errors
  }
  return { ...DEFAULT_PREFERENCES };
}

import React, { useState } from 'react';
import { PageHeader, Panel } from '../components/ui/Surface';
import { useHealth } from '../hooks/useThreatLens';
import { NAV_SECTIONS } from '../components/layout/Sidebar';
import { resetPreferences, savePreferences } from '../utils/preferences';

export default function SettingsPage({ preferences, onUpdatePreferences }) {
  const { data: health, isLoading } = useHealth();
  const [draft, setDraft] = useState(preferences);
  const [savedMessage, setSavedMessage] = useState('');

  const handleSave = (e) => {
    e.preventDefault();
    savePreferences(draft);
    onUpdatePreferences(draft);
    setSavedMessage('Preferences saved locally.');
    setTimeout(() => setSavedMessage(''), 2500);
  };

  const handleReset = () => {
    const defaults = resetPreferences();
    setDraft(defaults);
    onUpdatePreferences(defaults);
    setSavedMessage('Reset to defaults.');
    setTimeout(() => setSavedMessage(''), 2500);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        description="Read-only runtime integration status reported by the backend and local dashboard preferences. API keys are managed strictly server-side via environment variables."
      />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <Panel title="Backend &amp; integration status" subtitle="Live values from GET /api/health">
          {isLoading ? (
            <div className="p-5 text-xs text-slate-400">Checking backend status...</div>
          ) : (
            <dl className="p-5 divide-y divide-[#1c2a3f] text-xs">
              <div className="pb-3 flex justify-between gap-4">
                <dt className="text-slate-400">API base URL</dt>
                <dd className="text-slate-200 font-mono">
                  {import.meta.env.VITE_API_BASE_URL || '/api'}
                </dd>
              </div>
              <div className="py-3 flex justify-between gap-4">
                <dt className="text-slate-400">Backend status</dt>
                <dd className={health?.status === 'ok' ? 'text-emerald-400 font-medium' : 'text-red-400 font-medium'}>
                  {health?.status === 'ok' ? 'Reachable' : 'Unavailable'}
                </dd>
              </div>
              <div className="py-3 flex justify-between gap-4">
                <dt className="text-slate-400">Detection mode</dt>
                <dd className="text-slate-200 font-mono">{health?.mode || 'unknown'}</dd>
              </div>
              <div className="py-3 flex justify-between gap-4">
                <dt className="text-slate-400">ML model artifact loaded</dt>
                <dd className="text-slate-200">{health?.ml_ready ? 'Yes' : 'No'}</dd>
              </div>
              <div className="py-3 flex justify-between gap-4">
                <dt className="text-slate-400">VirusTotal API key (server env)</dt>
                <dd className={health?.virustotal_configured ? 'text-emerald-400' : 'text-slate-400'}>
                  {health?.virustotal_configured ? 'Configured' : 'Not set'}
                </dd>
              </div>
              <div className="pt-3 flex justify-between gap-4">
                <dt className="text-slate-400">URLHaus auth key (server env)</dt>
                <dd className={health?.urlhaus_configured ? 'text-emerald-400' : 'text-slate-400'}>
                  {health?.urlhaus_configured ? 'Configured' : 'Not set'}
                </dd>
              </div>
            </dl>
          )}
        </Panel>

        <Panel title="Dashboard preferences" subtitle="Stored locally in your browser">
          <form onSubmit={handleSave} className="p-5 space-y-4 text-xs">
            <div>
              <label htmlFor="pref-refresh" className="block text-slate-300 font-medium mb-1.5">
                Auto-refresh interval
              </label>
              <select
                id="pref-refresh"
                value={draft.refetchIntervalMs}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, refetchIntervalMs: Number(e.target.value) }))
                }
                className="w-full bg-[#090e18] border border-[#293b56] rounded-md px-3 py-2 text-slate-200 focus:outline-none focus:border-teal-400"
              >
                <option value={5000}>Every 5 seconds</option>
                <option value={10000}>Every 10 seconds</option>
                <option value={30000}>Every 30 seconds</option>
                <option value={0}>Manual only (off)</option>
              </select>
            </div>

            <div>
              <label htmlFor="pref-page-size" className="block text-slate-300 font-medium mb-1.5">
                Scan history rows per page
              </label>
              <select
                id="pref-page-size"
                value={draft.pageSize}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, pageSize: Number(e.target.value) }))
                }
                className="w-full bg-[#090e18] border border-[#293b56] rounded-md px-3 py-2 text-slate-200 focus:outline-none focus:border-teal-400"
              >
                <option value={10}>10 rows</option>
                <option value={20}>20 rows</option>
                <option value={50}>50 rows</option>
              </select>
            </div>

            <div>
              <label htmlFor="pref-default-view" className="block text-slate-300 font-medium mb-1.5">
                Default landing page
              </label>
              <select
                id="pref-default-view"
                value={draft.defaultView}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, defaultView: e.target.value }))
                }
                className="w-full bg-[#090e18] border border-[#293b56] rounded-md px-3 py-2 text-slate-200 focus:outline-none focus:border-teal-400"
              >
                {NAV_SECTIONS.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center justify-between pt-2">
              <span className="text-teal-400">{savedMessage}</span>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={handleReset}
                  className="px-3.5 py-2 text-slate-300 bg-[#131d2e] hover:bg-[#1a2840] border border-[#1c2a3f] rounded-md"
                >
                  Reset
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 font-semibold text-[#04101a] bg-teal-400 hover:bg-teal-300 rounded-md"
                >
                  Save preferences
                </button>
              </div>
            </div>
          </form>
        </Panel>
      </div>
    </div>
  );
}

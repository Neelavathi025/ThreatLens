import React, { useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import Sidebar from './components/layout/Sidebar';
import TopHeader from './components/layout/TopHeader';
import OverviewPage from './pages/OverviewPage';
import ScannerPage from './pages/ScannerPage';
import DatasetPage from './pages/DatasetPage';
import ThreatIntelPage from './pages/ThreatIntelPage';
import RiskAnalysisPage from './pages/RiskAnalysisPage';
import ModelAnalyticsPage from './pages/ModelAnalyticsPage';
import HistoryPage from './pages/HistoryPage';
import ReportsPage from './pages/ReportsPage';
import SettingsPage from './pages/SettingsPage';
import { useHealth } from './hooks/useThreatLens';
import { getScanKey } from './utils/format';
import { loadPreferences } from './utils/preferences';

const queryClient = new QueryClient();

function DashboardShell() {
  const [preferences, setPreferences] = useState(() => loadPreferences());
  const [activePage, setActivePage] = useState(() => preferences.defaultView || 'overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [selectedScanId, setSelectedScanId] = useState(null);
  const [datasetState, setDatasetState] = useState(null);

  const { data: health } = useHealth();

  const handleInspectScan = (scan, targetPage) => {
    setSelectedScanId(getScanKey(scan, 0));
    setActivePage(targetPage);
  };

  return (
    <div className="min-h-screen bg-[#090e18] text-slate-200 flex">
      <Sidebar
        activePage={activePage}
        onSelect={setActivePage}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        health={health}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopHeader
          activePage={activePage}
          onOpenMobile={() => setMobileMenuOpen(true)}
          onNavigateScan={() => setActivePage('scanner')}
        />

        <main className="flex-1 w-full max-w-[1440px] mx-auto px-4 sm:px-6 lg:px-8 py-6">
          {activePage === 'overview' && (
            <OverviewPage
              refetchInterval={preferences.refetchIntervalMs}
              datasetState={datasetState}
              onNavigate={setActivePage}
              onInspectScan={handleInspectScan}
            />
          )}
          {activePage === 'scanner' && (
            <ScannerPage onSelectScanForPage={handleInspectScan} />
          )}
          {activePage === 'dataset' && (
            <DatasetPage
              datasetState={datasetState}
              onDatasetLoaded={setDatasetState}
              onClearDataset={() => setDatasetState(null)}
            />
          )}
          {activePage === 'threat-intel' && (
            <ThreatIntelPage
              refetchInterval={preferences.refetchIntervalMs}
              selectedScanId={selectedScanId}
              onSelectScanId={setSelectedScanId}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'risk-analysis' && (
            <RiskAnalysisPage
              refetchInterval={preferences.refetchIntervalMs}
              selectedScanId={selectedScanId}
              onSelectScanId={setSelectedScanId}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'model-analytics' && (
            <ModelAnalyticsPage
              refetchInterval={preferences.refetchIntervalMs}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'history' && (
            <HistoryPage
              refetchInterval={preferences.refetchIntervalMs}
              pageSize={preferences.pageSize}
              onInspectScan={handleInspectScan}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'reports' && (
            <ReportsPage
              refetchInterval={preferences.refetchIntervalMs}
              onNavigate={setActivePage}
            />
          )}
          {activePage === 'settings' && (
            <SettingsPage
              preferences={preferences}
              onUpdatePreferences={setPreferences}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <DashboardShell />
    </QueryClientProvider>
  );
}

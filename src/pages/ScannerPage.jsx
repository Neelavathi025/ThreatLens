import React from 'react';
import URLScanner from '../components/URLScanner';
import { PageHeader } from '../components/ui/Surface';

export default function ScannerPage({ onSelectScanForPage }) {
  return (
    <div>
      <PageHeader
        title="URL Scanner"
        description="Inspect individual URLs with real-time lexical feature extraction, obfuscation decoding, brand impersonation checks, DNS/RDAP lookups, and CTI queries."
      />
      <URLScanner onSelectScanForPage={onSelectScanForPage} />
    </div>
  );
}

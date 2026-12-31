const HARMFUL_LABELS = new Set(['phishing', 'malware', 'defacement']);

/**
 * Computes exact composite score components matching the backend formula:
 * score = ml_component*0.5 + cti_hit*0.3 + age_penalty*0.1 + typosquat_hit*0.1
 */
export function computeScoreBreakdown(scan) {
  if (!scan) return null;

  const label = (scan.label || 'unknown').toLowerCase();
  const hasPrediction = Boolean(scan.prediction_available) && typeof scan.confidence === 'number';
  const confidence = hasPrediction ? scan.confidence : null;
  const mlRaw = hasPrediction
    ? (HARMFUL_LABELS.has(label) ? confidence : confidence * 0.05)
    : 0;

  const vtMalicious = scan.cti?.virustotal?.malicious;
  let ctiRaw = 0;
  if (typeof vtMalicious === 'number' && vtMalicious > 0) {
    ctiRaw = Math.min(vtMalicious / 10, 1);
  }
  if (scan.cti?.urlhaus?.url_status === 'online') ctiRaw = Math.max(ctiRaw, 0.9);
  if (scan.cti?.urlhaus?.query_status === 'is_listed') ctiRaw = Math.max(ctiRaw, 0.7);

  const ageDays = scan.whois_info?.age_days;
  let ageRaw = 0;
  if (typeof ageDays === 'number') {
    if (ageDays <= 30) ageRaw = 1.0;
    else if (ageDays <= 90) ageRaw = 0.8;
    else if (ageDays <= 180) ageRaw = 0.5;
    else if (ageDays <= 365) ageRaw = 0.2;
  }

  const typoRaw = scan.typosquat_matches?.length > 0 ? 1.0 : 0.0;

  return {
    total: Number(scan.risk_score) || 0,
    components: [
      {
        key: 'classifier',
        label: hasPrediction
          ? (label === 'benign' ? 'Classifier (safe dampened)' : 'Classifier confidence')
          : 'ML classifier (unavailable)',
        weight: 0.5,
        raw: mlRaw,
        contribution: mlRaw * 0.5,
        detail: hasPrediction
          ? `${label} at ${(confidence * 100).toFixed(1)}% probability (${scan.mode || 'ml'})`
          : (scan.prediction_status || 'No trained ML model artifact loaded; excluded from score'),
      },
      {
        key: 'cti',
        label: 'Threat intelligence hits',
        weight: 0.3,
        raw: ctiRaw,
        contribution: ctiRaw * 0.3,
        detail: `VirusTotal: ${scan.cti?.virustotal?.status || 'unavailable'} · URLHaus: ${scan.cti?.urlhaus?.status || 'unavailable'}`,
      },
      {
        key: 'age',
        label: 'Domain age penalty',
        weight: 0.1,
        raw: ageRaw,
        contribution: ageRaw * 0.1,
        detail:
          typeof ageDays === 'number'
            ? `Domain registered ${ageDays} days ago`
            : 'Registration age unavailable via RDAP/WHOIS',
      },
      {
        key: 'typosquat',
        label: 'Typosquatting / brand match',
        weight: 0.1,
        raw: typoRaw,
        contribution: typoRaw * 0.1,
        detail: scan.typosquat_matches?.length
          ? `Matches: ${scan.typosquat_matches.join(', ')}`
          : 'No brand impersonation match detected',
      },
    ],
  };
}

/**
 * Extracts honest, factual signal observations strictly from the returned feature vector.
 */
export function extractSignalFindings(scan) {
  if (!scan) return [];
  const f = scan.features || {};
  const findings = [];

  if (scan.is_obfuscated) {
    findings.push({
      signal: 'URL obfuscation detected',
      value: (scan.obfuscation_techniques || []).join(', ') || 'Encoded sequence',
      impact: 'Elevated',
    });
  }
  if (scan.typosquat_matches?.length > 0) {
    findings.push({
      signal: 'Brand impersonation candidate',
      value: scan.typosquat_matches.join(', '),
      impact: 'High',
    });
  }
  if (f.has_ip_address) {
    findings.push({
      signal: 'Raw IP host address',
      value: 'Hostname uses numeric IP',
      impact: 'High',
    });
  }
  if (f.has_suspicious_tld) {
    findings.push({
      signal: 'High-abuse TLD',
      value: 'Observed in suspicious TLD set',
      impact: 'Elevated',
    });
  }
  if (f.has_https === 0) {
    findings.push({
      signal: 'Unencrypted HTTP scheme',
      value: 'TLS/HTTPS not used',
      impact: 'Moderate',
    });
  }
  if (f.has_login_path) {
    findings.push({
      signal: 'Credential-related path keyword',
      value: 'Login/verify/account path term present',
      impact: 'Elevated',
    });
  }
  if (f.subdomain_is_brand) {
    findings.push({
      signal: 'Brand keyword in subdomain',
      value: 'Target brand used outside apex domain',
      impact: 'High',
    });
  }
  if (f.path_has_brand) {
    findings.push({
      signal: 'Brand keyword in URL path',
      value: 'Target brand appears in path only',
      impact: 'Elevated',
    });
  }
  if (f.has_redirect_param) {
    findings.push({
      signal: 'Open redirect parameter',
      value: 'redirect / return / next / url parameter',
      impact: 'Moderate',
    });
  }
  if (f.num_at > 0) {
    findings.push({
      signal: 'Authority separator (@) in URL',
      value: `${f.num_at} occurrence(s)`,
      impact: 'High',
    });
  }
  if (f.suspicious_keyword_count >= 2) {
    findings.push({
      signal: 'Multiple suspicious keywords',
      value: `${f.suspicious_keyword_count} keyword matches`,
      impact: 'Moderate',
    });
  }
  if (f.entropy > 4.2) {
    findings.push({
      signal: 'High character entropy',
      value: `${f.entropy} bits/char`,
      impact: 'Moderate',
    });
  }
  if (f.url_length > 75) {
    findings.push({
      signal: 'Extended URL length',
      value: `${f.url_length} characters`,
      impact: 'Moderate',
    });
  }
  if (f.has_https === 1 && !scan.is_obfuscated && !scan.typosquat_matches?.length && f.has_suspicious_tld === 0) {
    findings.push({
      signal: 'Standard HTTPS structure',
      value: 'No obfuscation, brand squat, or abuse TLD flags',
      impact: 'Low',
    });
  }

  return findings;
}

export const FEATURE_GROUPS = [
  {
    name: 'Structure & Protocol',
    keys: [
      'url_length',
      'domain_length',
      'path_length',
      'url_depth',
      'subdomain_count',
      'num_subdomains_gt3',
      'has_https',
      'has_port',
      'has_ip_address',
      'query_param_count',
    ],
  },
  {
    name: 'Lexical & Entropy',
    keys: [
      'num_dots',
      'num_hyphens',
      'num_slashes',
      'num_at',
      'num_digits',
      'num_special',
      'digit_ratio',
      'domain_digit_ratio',
      'has_hex_encoding',
      'entropy',
      'tld_encoded',
    ],
  },
  {
    name: 'Phishing & Brand Signals',
    keys: [
      'brand_impersonation_score',
      'typosquat_candidate',
      'suspicious_keyword_count',
      'has_suspicious_tld',
      'has_login_path',
      'path_has_brand',
      'subdomain_is_brand',
      'has_redirect_param',
    ],
  },
];

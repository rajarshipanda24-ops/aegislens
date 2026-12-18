import type {
  ForensicSignal,
  PdfForensics,
  RiskVerdict,
  ThreatIntelLookup,
  UrlForensics,
} from '../types/forensics';

const SUSPICIOUS_TLDS = new Set([
  'zip',
  'mov',
  'top',
  'xyz',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'click',
  'loan',
  'work',
  'buzz',
  'monster',
  'rest',
]);

const EXECUTABLE_EXTENSIONS = [
  '.exe',
  '.dll',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.hta',
  '.msi',
  '.apk',
  '.jar',
  '.iso',
  '.img',
  '.sh',
];

const PHISHING_KEYWORDS = [
  'verify-account',
  'login-update',
  'wallet-connect',
  'secure-billing',
  'account-suspended',
  'reset-password',
  'webscr',
  'signin-confirm',
  'auth-session',
  'invoice-portal',
  'credential',
];

const REDIRECT_PARAMS = ['redirect', 'next', 'url', 'returnurl', 'dest', 'target', 'continue'];

export function computeShannonEntropy(input: Uint8Array | string): number {
  const bytes =
    typeof input === 'string' ? new TextEncoder().encode(input) : input;
  if (bytes.length === 0) return 0;

  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }

  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return true;
  }

  const ipv4Match = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4Match) return false;

  const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

export function validateAndNormalizeUrl(rawInput: string): {
  valid: boolean;
  normalizedUrl?: string;
  parsed?: URL;
  error?: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a URL to inspect.' };
  }
  if (/\s/.test(trimmed)) {
    return { valid: false, error: 'URLs cannot contain whitespace.' };
  }

  const lower = trimmed.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:') ||
    lower.startsWith('file:')
  ) {
    return {
      valid: false,
      error: 'Unsupported URI scheme. Only http:// and https:// URLs are permitted.',
    };
  }

  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return { valid: false, error: 'Invalid URL syntax. Provide a valid domain or HTTP(S) URL.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      error: 'Only HTTP and HTTPS protocols are supported.',
    };
  }

  if (!parsed.hostname || (!parsed.hostname.includes('.') && !isPrivateOrLoopbackHost(parsed.hostname))) {
    return { valid: false, error: 'URL must include a valid hostname or IP address.' };
  }

  return {
    valid: true,
    normalizedUrl: parsed.toString(),
    parsed,
  };
}

export function verdictFromScore(score: number): RiskVerdict {
  if (score >= 60) return 'Malicious';
  if (score >= 25) return 'Suspicious';
  return 'Safe';
}

export function analyzeUrlStructure(rawInput: string): {
  valid: boolean;
  error?: string;
  riskScore: number;
  verdict: RiskVerdict;
  signals: ForensicSignal[];
  details?: UrlForensics;
} {
  const check = validateAndNormalizeUrl(rawInput);
  if (!check.valid || !check.parsed || !check.normalizedUrl) {
    return {
      valid: false,
      error: check.error,
      riskScore: 0,
      verdict: 'Safe',
      signals: [],
    };
  }

  const parsed = check.parsed;
  const hostname = parsed.hostname.toLowerCase();
  const hostLabels = hostname.split('.').filter(Boolean);
  const tld = hostLabels.length > 1 ? hostLabels[hostLabels.length - 1] : '';
  const isIpLiteral =
    /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':');
  const hasPunycode = hostLabels.some((label) => label.startsWith('xn--'));
  const pathAndQuery = `${parsed.pathname}${parsed.search}`;
  const pathEntropy = computeShannonEntropy(pathAndQuery);
  const queryParamCount = Array.from(parsed.searchParams.keys()).length;

  const signals: ForensicSignal[] = [];
  let score = 0;

  if (parsed.protocol === 'http:') {
    score += 12;
    signals.push({
      id: 'url-insecure-http',
      category: 'Transport',
      indicator: 'Unencrypted HTTP',
      severity: 'low',
      detail: 'Traffic uses plaintext HTTP without TLS transport encryption.',
      weight: 12,
    });
  } else {
    signals.push({
      id: 'url-tls-scheme',
      category: 'Transport',
      indicator: 'HTTPS Scheme',
      severity: 'info',
      detail: 'Endpoint specifies TLS-encrypted HTTPS transport.',
      weight: 0,
    });
  }

  if (parsed.username || parsed.password || rawInput.includes('@')) {
    score += 32;
    signals.push({
      id: 'url-userinfo-masking',
      category: 'Authority Obfuscation',
      indicator: 'Embedded @ Userinfo',
      severity: 'high',
      detail: 'Authority section contains embedded credentials or @ masking used in phishing redirects.',
      weight: 32,
    });
  }

  if (isIpLiteral) {
    score += 28;
    signals.push({
      id: 'url-ip-literal',
      category: 'Host Identity',
      indicator: `Raw IP Host (${hostname})`,
      severity: 'high',
      detail: 'Direct IP literal host bypasses domain reputation and DNS registrar controls.',
      weight: 28,
    });
  }

  if (hasPunycode) {
    score += 26;
    signals.push({
      id: 'url-punycode',
      category: 'Homoglyph Risk',
      indicator: 'IDN Punycode Label (xn--)',
      severity: 'high',
      detail: 'Internationalized domain name encoding may disguise visually deceptive lookalike characters.',
      weight: 26,
    });
  }

  const subdomainDepth = Math.max(0, hostLabels.length - 2);
  if (!isIpLiteral && subdomainDepth >= 3) {
    score += 16;
    signals.push({
      id: 'url-subdomain-depth',
      category: 'Domain Structure',
      indicator: `Deep Subdomain Chain (${subdomainDepth} levels)`,
      severity: 'medium',
      detail: 'Excessive subdomain nesting commonly accompanies disposable phishing infrastructure.',
      weight: 16,
    });
  }

  if (!isIpLiteral && SUSPICIOUS_TLDS.has(tld)) {
    score += 16;
    signals.push({
      id: 'url-tld-risk',
      category: 'Registrar Profile',
      indicator: `Elevated-Risk TLD (.${tld})`,
      severity: 'medium',
      detail: `Top-level domain .${tld} exhibits elevated abuse density in threat telemetry.`,
      weight: 16,
    });
  }

  const lowerPath = parsed.pathname.toLowerCase();
  const matchedExt = EXECUTABLE_EXTENSIONS.find((ext) => lowerPath.endsWith(ext));
  if (matchedExt) {
    score += 38;
    signals.push({
      id: 'url-executable-payload',
      category: 'Payload Vector',
      indicator: `Direct Binary Extension (${matchedExt})`,
      severity: 'critical',
      detail: `URL path terminates in an executable or archive dropper extension (${matchedExt}).`,
      weight: 38,
    });
  }

  const lowerFull = check.normalizedUrl.toLowerCase();
  const matchedLures = PHISHING_KEYWORDS.filter((kw) => lowerFull.includes(kw));
  if (matchedLures.length > 0) {
    const weight = Math.min(30, 14 + (matchedLures.length - 1) * 8);
    score += weight;
    signals.push({
      id: 'url-phishing-lures',
      category: 'Lexical Intent',
      indicator: `Credential Lure Tokens (${matchedLures.join(', ')})`,
      severity: weight >= 22 ? 'high' : 'medium',
      detail: 'Path or query strings mimic account verification, billing, or wallet-recovery workflows.',
      weight,
    });
  }

  const redirectKeys = Array.from(parsed.searchParams.keys()).filter((k) =>
    REDIRECT_PARAMS.includes(k.toLowerCase())
  );
  if (redirectKeys.length > 0) {
    score += 14;
    signals.push({
      id: 'url-open-redirect',
      category: 'Navigation Flow',
      indicator: `Redirect Parameter (${redirectKeys.join(', ')})`,
      severity: 'medium',
      detail: 'Query parameters contain redirect targets that can bounce users to secondary payloads.',
      weight: 14,
    });
  }

  if (pathAndQuery.length > 48 && pathEntropy >= 4.4) {
    score += 14;
    signals.push({
      id: 'url-high-entropy',
      category: 'Obfuscation',
      indicator: `High Path Entropy (${pathEntropy} bits)`,
      severity: 'medium',
      detail: 'Long, high-entropy path or query payload suggests encoded tracking or payload staging.',
      weight: 14,
    });
  }

  const boundedScore = Math.min(100, Math.max(0, score));
  const verdict = verdictFromScore(boundedScore);

  return {
    valid: true,
    riskScore: boundedScore,
    verdict,
    signals,
    details: {
      normalizedUrl: check.normalizedUrl,
      protocol: parsed.protocol.replace(':', ''),
      hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
      path: parsed.pathname || '/',
      queryParamCount,
      subdomainDepth,
      tld: isIpLiteral ? 'IP' : `.${tld}`,
      isIpLiteral,
      hasPunycode,
      pathEntropy,
    },
  };
}

function countToken(content: string, pattern: RegExp): number {
  const matches = content.match(pattern);
  return matches ? matches.length : 0;
}

function extractPdfMetaField(content: string, field: string): string | undefined {
  const regex = new RegExp(`/${field}\\s*\\(([^()]{1,140})\\)`);
  const match = content.match(regex);
  if (!match) return undefined;
  const cleaned = match[1].replace(/[^\x20-\x7E]/g, '').trim();
  return cleaned || undefined;
}

export function analyzePdfBuffer(
  bytes: Uint8Array,
  filename: string,
  sha256: string
): {
  valid: boolean;
  error?: string;
  riskScore: number;
  verdict: RiskVerdict;
  signals: ForensicSignal[];
  details?: PdfForensics;
} {
  if (!bytes || bytes.length === 0) {
    return {
      valid: false,
      error: 'Uploaded PDF file is empty.',
      riskScore: 0,
      verdict: 'Safe',
      signals: [],
    };
  }

  const ascii = new TextDecoder('latin1').decode(bytes);
  const headerSlice = ascii.slice(0, 1024);
  const headerMatch = headerSlice.match(/%PDF-(\d+\.\d+)/);
  const hasValidHeader = Boolean(headerMatch);

  if (!hasValidHeader) {
    return {
      valid: false,
      error: 'File does not start with a valid %PDF- magic header.',
      riskScore: 0,
      verdict: 'Safe',
      signals: [],
    };
  }

  const pdfVersion = headerMatch ? headerMatch[1] : 'Unknown';
  const hasEofMarker = ascii.slice(-2048).includes('%%EOF');
  const entropy = computeShannonEntropy(bytes);
  const objectCount = countToken(ascii, /\b\d+\s+\d+\s+obj\b/g);
  const streamCount = countToken(ascii, /\bstream\b/g);

  const keywordCounts = {
    javascript: countToken(ascii, /\/JavaScript\b/g) + countToken(ascii, /\/JS\b/g),
    openAction: countToken(ascii, /\/OpenAction\b/g),
    additionalActions: countToken(ascii, /\/AA\b/g),
    launch: countToken(ascii, /\/Launch\b/g),
    embeddedFile: countToken(ascii, /\/EmbeddedFile\b/g),
    uri: countToken(ascii, /\/URI\b/g),
    acroForm: countToken(ascii, /\/AcroForm\b/g),
    xfa: countToken(ascii, /\/XFA\b/g),
    objStm: countToken(ascii, /\/ObjStm\b/g),
    encrypt: countToken(ascii, /\/Encrypt\b/g),
    richMedia: countToken(ascii, /\/RichMedia\b/g),
  };

  const uriMatches = Array.from(
    ascii.matchAll(/\/URI\s*\((https?:\/\/[^)\s]{4,180})\)/gi)
  ).map((m) => m[1]);
  const extractedUris = Array.from(new Set(uriMatches)).slice(0, 12);

  const signals: ForensicSignal[] = [];
  let score = 0;

  if (!hasEofMarker) {
    score += 12;
    signals.push({
      id: 'pdf-missing-eof',
      category: 'Container Integrity',
      indicator: 'Missing %%EOF Trailer',
      severity: 'low',
      detail: 'PDF lacks a standard %%EOF trailer in the final bytes, suggesting truncation or appended payload.',
      weight: 12,
    });
  }

  if (keywordCounts.launch > 0) {
    score += 45;
    signals.push({
      id: 'pdf-launch-action',
      category: 'Execution Vector',
      indicator: `/Launch Action (${keywordCounts.launch})`,
      severity: 'critical',
      detail: 'Contains /Launch dictionary capable of invoking OS executables or shell commands.',
      weight: 45,
    });
  }

  if (keywordCounts.javascript > 0) {
    const weight = keywordCounts.javascript > 2 ? 38 : 30;
    score += weight;
    signals.push({
      id: 'pdf-javascript',
      category: 'Active Scripting',
      indicator: `/JavaScript / /JS (${keywordCounts.javascript})`,
      severity: 'high',
      detail: 'Embedded JavaScript actions found inside document objects.',
      weight,
    });
  }

  if (keywordCounts.openAction > 0 || keywordCounts.additionalActions > 0) {
    const totalAuto = keywordCounts.openAction + keywordCounts.additionalActions;
    const weight = keywordCounts.javascript > 0 ? 25 : 18;
    score += weight;
    signals.push({
      id: 'pdf-auto-action',
      category: 'Trigger Mechanism',
      indicator: `/OpenAction & /AA (${totalAuto})`,
      severity: weight >= 25 ? 'high' : 'medium',
      detail: 'Document defines automatic triggers that execute when the PDF opens or pages change.',
      weight,
    });
  }

  if (keywordCounts.embeddedFile > 0) {
    score += 22;
    signals.push({
      id: 'pdf-embedded-file',
      category: 'Embedded Dropper',
      indicator: `/EmbeddedFile (${keywordCounts.embeddedFile})`,
      severity: 'high',
      detail: 'Contains embedded file streams that may conceal secondary binaries or scripts.',
      weight: 22,
    });
  }

  if (keywordCounts.xfa > 0 || keywordCounts.richMedia > 0) {
    score += 18;
    signals.push({
      id: 'pdf-xfa-richmedia',
      category: 'Parser Surface',
      indicator: `/XFA (${keywordCounts.xfa}) · /RichMedia (${keywordCounts.richMedia})`,
      severity: 'medium',
      detail: 'Uses legacy XFA XML forms or RichMedia objects often targeted by reader exploits.',
      weight: 18,
    });
  }

  if (keywordCounts.objStm > 0) {
    score += 8;
    signals.push({
      id: 'pdf-objstm',
      category: 'Stream Structure',
      indicator: `/ObjStm (${keywordCounts.objStm})`,
      severity: 'low',
      detail: 'Compressed object streams present; can hide secondary dictionaries from naive scanners.',
      weight: 8,
    });
  }

  if (keywordCounts.encrypt > 0) {
    score += 15;
    signals.push({
      id: 'pdf-encrypt',
      category: 'Obfuscation',
      indicator: `/Encrypt (${keywordCounts.encrypt})`,
      severity: 'medium',
      detail: 'Encrypted PDF dictionaries prevent full static inspection of inner streams.',
      weight: 15,
    });
  }

  if (extractedUris.length > 0) {
    const uriWeight = extractedUris.some((u) => /\.(exe|ps1|bat|scr|zip)/i.test(u))
      ? 24
      : 8;
    score += uriWeight;
    signals.push({
      id: 'pdf-external-uris',
      category: 'Outbound Links',
      indicator: `${extractedUris.length} Embedded URI${extractedUris.length > 1 ? 's' : ''}`,
      severity: uriWeight >= 20 ? 'high' : 'low',
      detail: `Document references external endpoints: ${extractedUris.slice(0, 3).join(', ')}`,
      weight: uriWeight,
    });
  }

  if (entropy > 7.45) {
    score += 12;
    signals.push({
      id: 'pdf-high-entropy',
      category: 'Byte Distribution',
      indicator: `High Stream Entropy (${entropy} bits/byte)`,
      severity: 'medium',
      detail: 'Elevated Shannon entropy suggests densely packed, encrypted, or obfuscated stream data.',
      weight: 12,
    });
  }

  if (signals.length === 0) {
    signals.push({
      id: 'pdf-clean-structure',
      category: 'Container Integrity',
      indicator: 'Standard Static Structure',
      severity: 'info',
      detail: `PDF ${pdfVersion} contains ${objectCount} objects with no active scripting, launch, or embedded-file dictionaries.`,
      weight: 0,
    });
  }

  const boundedScore = Math.min(100, Math.max(0, score));
  const verdict = verdictFromScore(boundedScore);

  return {
    valid: true,
    riskScore: boundedScore,
    verdict,
    signals,
    details: {
      filename,
      fileSizeBytes: bytes.length,
      sha256,
      pdfVersion,
      hasValidHeader,
      hasEofMarker,
      entropy,
      objectCount,
      streamCount,
      keywordCounts,
      extractedUris,
      metadata: {
        title: extractPdfMetaField(ascii, 'Title'),
        author: extractPdfMetaField(ascii, 'Author'),
        creator: extractPdfMetaField(ascii, 'Creator'),
        producer: extractPdfMetaField(ascii, 'Producer'),
      },
    },
  };
}

export function mergeThreatIntelVerdict(
  baseScore: number,
  signals: ForensicSignal[],
  intel: ThreatIntelLookup
): { riskScore: number; verdict: RiskVerdict; signals: ForensicSignal[] } {
  if (intel.status === 'matched') {
    const vendorBonus = intel.stats?.malicious ? Math.min(10, intel.stats.malicious) : 0;
    const elevatedScore = Math.min(100, Math.max(baseScore, 90 + vendorBonus));
    const intelSignal: ForensicSignal = {
      id: 'intel-threat-match',
      category: 'Threat Intelligence',
      indicator: `${intel.provider} Threat Match`,
      severity: 'critical',
      detail: intel.summary,
      weight: Math.max(30, elevatedScore - baseScore),
    };
    return {
      riskScore: elevatedScore,
      verdict: 'Malicious',
      signals: [intelSignal, ...signals],
    };
  }

  if (intel.status === 'clean' && intel.stats && intel.stats.suspicious >= 2) {
    const elevatedScore = Math.min(100, Math.max(baseScore, 35));
    const weight = Math.max(15, elevatedScore - baseScore);
    const suspiciousSignal: ForensicSignal = {
      id: 'intel-threat-suspicious',
      category: 'Threat Intelligence',
      indicator: `${intel.provider} Suspicious Consensus`,
      severity: 'medium',
      detail: intel.summary,
      weight,
    };
    return {
      riskScore: elevatedScore,
      verdict: verdictFromScore(elevatedScore),
      signals: [suspiciousSignal, ...signals],
    };
  }

  return {
    riskScore: baseScore,
    verdict: verdictFromScore(baseScore),
    signals,
  };
}

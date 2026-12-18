export type RiskVerdict = 'Safe' | 'Suspicious' | 'Malicious';

export type ScanType = 'url' | 'pdf';

export type SignalSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface ForensicSignal {
  id: string;
  category: string;
  indicator: string;
  severity: SignalSeverity;
  detail: string;
  weight: number;
}

export interface ThreatIntelStats {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
}

export interface ThreatIntelLookup {
  provider: 'VirusTotal' | 'URLhaus' | 'MalwareBazaar' | 'Local Structural Engine';
  configured: boolean;
  status: 'matched' | 'clean' | 'unconfigured' | 'unavailable';
  referenceUrl?: string;
  threatType?: string;
  tags: string[];
  firstSeen?: string;
  summary: string;
  stats?: ThreatIntelStats;
}

export interface UrlForensics {
  normalizedUrl: string;
  protocol: string;
  hostname: string;
  port: string;
  path: string;
  queryParamCount: number;
  subdomainDepth: number;
  tld: string;
  isIpLiteral: boolean;
  hasPunycode: boolean;
  pathEntropy: number;
}

export interface PdfForensics {
  filename: string;
  fileSizeBytes: number;
  sha256: string;
  pdfVersion: string;
  hasValidHeader: boolean;
  hasEofMarker: boolean;
  entropy: number;
  objectCount: number;
  streamCount: number;
  keywordCounts: {
    javascript: number;
    openAction: number;
    additionalActions: number;
    launch: number;
    embeddedFile: number;
    uri: number;
    acroForm: number;
    xfa: number;
    objStm: number;
    encrypt: number;
    richMedia: number;
  };
  extractedUris: string[];
  metadata: {
    title?: string;
    author?: string;
    creator?: string;
    producer?: string;
  };
}

export interface ScanReport {
  id: string;
  type: ScanType;
  target: string;
  timestamp: string;
  verdict: RiskVerdict;
  riskScore: number;
  signals: ForensicSignal[];
  threatIntel: ThreatIntelLookup;
  aiSummary?: string;
  urlDetails?: UrlForensics;
  pdfDetails?: PdfForensics;
}

export interface CommunityReview {
  id: string;
  author: string;
  role: string;
  target: string;
  targetType: ScanType;
  verdict: RiskVerdict;
  confidence: number;
  comment: string;
  createdAt: string;
}

export interface IssueReport {
  id: string;
  category: 'False Positive' | 'False Negative' | 'Parser Bug' | 'Threat Intel Sync';
  severity: 'Low' | 'Medium' | 'High';
  target: string;
  description: string;
  reporterEmail?: string;
  status: 'Open' | 'Triaged';
  createdAt: string;
}

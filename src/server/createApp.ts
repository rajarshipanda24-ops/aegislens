import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import multer from 'multer';
import { GoogleGenAI } from '@google/genai';
import {
  analyzePdfBuffer,
  analyzeUrlStructure,
  isPrivateOrLoopbackHost,
  mergeThreatIntelVerdict,
} from '../utils/forensics.js';
import type {
  CommunityReview,
  IssueReport,
  ScanReport,
  ThreatIntelLookup,
} from '../types/forensics.js';

dotenv.config();

interface VirusTotalStatsRaw {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
}

function normalizeVtStats(raw?: VirusTotalStatsRaw) {
  return {
    malicious: Number(raw?.malicious ?? 0),
    suspicious: Number(raw?.suspicious ?? 0),
    harmless: Number(raw?.harmless ?? 0),
    undetected: Number(raw?.undetected ?? 0),
  };
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

async function queryVirusTotalUrl(targetUrl: string): Promise<ThreatIntelLookup> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'VirusTotal',
      configured: false,
      status: 'unconfigured',
      tags: [],
      summary: 'VirusTotal API key is not configured on the server; relying on structural URL forensics.',
    };
  }

  const urlId = Buffer.from(targetUrl, 'utf8').toString('base64url');
  const guiUrl = `https://www.virustotal.com/gui/url/${urlId}`;

  try {
    const response = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      method: 'GET',
      headers: {
        'x-apikey': apiKey,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(5000),
    });

    if (response.status === 404) {
      try {
        const submitBody = new URLSearchParams({ url: targetUrl });
        await fetch('https://www.virustotal.com/api/v3/urls', {
          method: 'POST',
          headers: {
            'x-apikey': apiKey,
            'Content-Type': 'application/x-www-form-urlencoded',
            Accept: 'application/json',
          },
          body: submitBody.toString(),
          signal: AbortSignal.timeout(4000),
        });
      } catch {
        // Non-fatal if submission queues slowly
      }

      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'clean',
        referenceUrl: guiUrl,
        tags: [],
        summary: 'URL was not yet indexed in VirusTotal and has been queued for analysis; structural forensics applied.',
      };
    }

    if (!response.ok) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'unavailable',
        tags: [],
        summary: `VirusTotal URL lookup returned HTTP ${response.status}. Structural forensics applied.`,
      };
    }

    const payload = (await response.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: VirusTotalStatsRaw;
          tags?: string[];
          threat_names?: string[];
          first_submission_date?: number;
          categories?: Record<string, string>;
        };
      };
    };

    const attrs = payload.data?.attributes;
    if (!attrs) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'unavailable',
        tags: [],
        summary: 'VirusTotal returned an empty URL report; structural forensics applied.',
      };
    }

    const stats = normalizeVtStats(attrs.last_analysis_stats);
    const total = stats.malicious + stats.suspicious + stats.harmless + stats.undetected;
    const rawTags = [
      ...(Array.isArray(attrs.threat_names) ? attrs.threat_names : []),
      ...(Array.isArray(attrs.tags) ? attrs.tags : []),
    ].filter(Boolean);
    const tags = Array.from(new Set(rawTags)).slice(0, 6);
    const firstSeen =
      typeof attrs.first_submission_date === 'number'
        ? new Date(attrs.first_submission_date * 1000).toISOString()
        : undefined;

    if (stats.malicious > 0) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'matched',
        referenceUrl: guiUrl,
        threatType: tags[0] || 'malicious_url',
        tags,
        firstSeen,
        stats,
        summary: `VirusTotal flagged by ${stats.malicious} security vendor${stats.malicious === 1 ? '' : 's'}${stats.suspicious > 0 ? ` (${stats.suspicious} suspicious)` : ''} out of ${total}.`,
      };
    }

    return {
      provider: 'VirusTotal',
      configured: true,
      status: 'clean',
      referenceUrl: guiUrl,
      tags,
      firstSeen,
      stats,
      summary:
        stats.suspicious > 0
          ? `VirusTotal reported 0 malicious and ${stats.suspicious} suspicious detections across ${total} vendors.`
          : `Clean across ${total} VirusTotal security vendors.`,
    };
  } catch {
    return {
      provider: 'VirusTotal',
      configured: true,
      status: 'unavailable',
      tags: [],
      summary: 'VirusTotal lookup timed out or was unreachable; structural forensics applied.',
    };
  }
}

async function queryVirusTotalFile(sha256: string): Promise<ThreatIntelLookup> {
  const apiKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (!apiKey) {
    return {
      provider: 'VirusTotal',
      configured: false,
      status: 'unconfigured',
      tags: [],
      summary: 'VirusTotal API key is not configured on the server; relying on static PDF container forensics.',
    };
  }

  const guiUrl = `https://www.virustotal.com/gui/file/${sha256}`;

  try {
    const response = await fetch(`https://www.virustotal.com/api/v3/files/${sha256}`, {
      method: 'GET',
      headers: {
        'x-apikey': apiKey,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(5000),
    });

    if (response.status === 404) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'clean',
        tags: [],
        summary: 'File SHA-256 hash was not found in VirusTotal; static PDF container forensics applied.',
      };
    }

    if (!response.ok) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'unavailable',
        tags: [],
        summary: `VirusTotal file lookup returned HTTP ${response.status}. Structural forensics applied.`,
      };
    }

    const payload = (await response.json()) as {
      data?: {
        attributes?: {
          last_analysis_stats?: VirusTotalStatsRaw;
          tags?: string[];
          type_tags?: string[];
          first_submission_date?: number;
          popular_threat_classification?: {
            suggested_threat_label?: string;
          };
        };
      };
    };

    const attrs = payload.data?.attributes;
    if (!attrs) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'unavailable',
        tags: [],
        summary: 'VirusTotal returned an empty file report; structural forensics applied.',
      };
    }

    const stats = normalizeVtStats(attrs.last_analysis_stats);
    const total = stats.malicious + stats.suspicious + stats.harmless + stats.undetected;
    const threatLabel = attrs.popular_threat_classification?.suggested_threat_label;
    const tags = Array.from(
      new Set([
        ...(threatLabel ? [threatLabel] : []),
        ...(Array.isArray(attrs.tags) ? attrs.tags : []),
      ].filter(Boolean))
    ).slice(0, 6);
    const firstSeen =
      typeof attrs.first_submission_date === 'number'
        ? new Date(attrs.first_submission_date * 1000).toISOString()
        : undefined;

    if (stats.malicious > 0) {
      return {
        provider: 'VirusTotal',
        configured: true,
        status: 'matched',
        referenceUrl: guiUrl,
        threatType: threatLabel || 'known_malicious_file',
        tags,
        firstSeen,
        stats,
        summary: `SHA-256 flagged by ${stats.malicious} of ${total} VirusTotal engines${threatLabel ? ` (${threatLabel})` : ''}.`,
      };
    }

    return {
      provider: 'VirusTotal',
      configured: true,
      status: 'clean',
      referenceUrl: guiUrl,
      tags,
      firstSeen,
      stats,
      summary:
        stats.suspicious > 0
          ? `VirusTotal reported 0 malicious and ${stats.suspicious} suspicious detections across ${total} engines.`
          : `File hash clean across ${total} VirusTotal engines.`,
    };
  } catch {
    return {
      provider: 'VirusTotal',
      configured: true,
      status: 'unavailable',
      tags: [],
      summary: 'VirusTotal file lookup timed out or was unreachable; structural forensics applied.',
    };
  }
}

async function generateAnalystBrief(report: Omit<ScanReport, 'aiSummary'>): Promise<string | undefined> {
  const ai = getGeminiClient();
  if (!ai) return undefined;

  try {
    const signalSummary = report.signals
      .slice(0, 6)
      .map((s) => `${s.indicator} (${s.severity}): ${s.detail}`)
      .join('; ');
    const prompt = `Summarize this ${report.type.toUpperCase()} security inspection in 2 concise, objective analyst sentences. Target: ${report.target}. Verdict: ${report.verdict} (Risk score ${report.riskScore}/100). Threat Intel: ${report.threatIntel.summary}. Signals: ${signalSummary || 'None'}.`;

    const timeoutPromise = new Promise<undefined>((resolve) => {
      setTimeout(() => resolve(undefined), 4000);
    });

    const interactionPromise = ai.interactions
      .create({
        model: 'gemini-4-hydrogen',
        input: prompt,
        system_instruction:
          'You are a malware forensics analyst. Write plain, factual, 2-sentence defensive summaries with actionable next steps.',
        generation_config: { thinking_level: 'low' },
        store: false,
      })
      .then((res) => res.output_text?.trim() || undefined)
      .catch(() => undefined);

    return await Promise.race([interactionPromise, timeoutPromise]);
  } catch {
    return undefined;
  }
}

export function createApiApp(): express.Express {
  const app = express();

  app.use((req, _res, next) => {
    const urlObj = new URL(req.url, 'http://localhost');
    const queryPath = urlObj.searchParams.get('__path');
    const headerPath = req.headers['x-rewritten-path'] || req.headers['x-matched-path'];
    const resolvedPath =
      queryPath && queryPath.startsWith('/api/')
        ? queryPath
        : typeof headerPath === 'string' && headerPath.startsWith('/api/')
          ? headerPath
          : null;

    if (
      resolvedPath &&
      (urlObj.pathname === '/api/index' || urlObj.pathname === '/api/index.ts' || urlObj.pathname === '/api')
    ) {
      urlObj.searchParams.delete('__path');
      const search = urlObj.searchParams.toString();
      req.url = search ? `${resolvedPath}?${search}` : resolvedPath;
    }
    next();
  });

  app.use(express.json({ limit: '1mb' }));

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: 15 * 1024 * 1024,
      files: 1,
    },
  });

  const scanHistory: ScanReport[] = [
    {
      id: 'seed-scan-1',
      type: 'url',
      target: 'https://docs.python.org/3/library/hashlib.html',
      timestamp: new Date(Date.now() - 1000 * 60 * 42).toISOString(),
      verdict: 'Safe',
      riskScore: 0,
      signals: [
        {
          id: 'url-tls-scheme',
          category: 'Transport',
          indicator: 'HTTPS Scheme',
          severity: 'info',
          detail: 'Endpoint specifies TLS-encrypted HTTPS transport.',
          weight: 0,
        },
      ],
      threatIntel: {
        provider: 'VirusTotal',
        configured: false,
        status: 'clean',
        tags: [],
        stats: { malicious: 0, suspicious: 0, harmless: 72, undetected: 18 },
        summary: 'No malicious detections matched in baseline inspection.',
      },
      urlDetails: {
        normalizedUrl: 'https://docs.python.org/3/library/hashlib.html',
        protocol: 'https',
        hostname: 'docs.python.org',
        port: '443',
        path: '/3/library/hashlib.html',
        queryParamCount: 0,
        subdomainDepth: 1,
        tld: '.org',
        isIpLiteral: false,
        hasPunycode: false,
        pathEntropy: 3.742,
      },
    },
    {
      id: 'seed-scan-2',
      type: 'pdf',
      target: 'q4_remittance_notice.pdf',
      timestamp: new Date(Date.now() - 1000 * 60 * 115).toISOString(),
      verdict: 'Malicious',
      riskScore: 85,
      signals: [
        {
          id: 'pdf-javascript',
          category: 'Active Scripting',
          indicator: '/JavaScript / /JS (2)',
          severity: 'high',
          detail: 'Embedded JavaScript actions found inside document objects.',
          weight: 30,
        },
        {
          id: 'pdf-auto-action',
          category: 'Trigger Mechanism',
          indicator: '/OpenAction & /AA (1)',
          severity: 'high',
          detail: 'Document defines automatic triggers that execute when the PDF opens or pages change.',
          weight: 25,
        },
        {
          id: 'pdf-embedded-file',
          category: 'Embedded Dropper',
          indicator: '/EmbeddedFile (1)',
          severity: 'high',
          detail: 'Contains embedded file streams that may conceal secondary binaries or scripts.',
          weight: 22,
        },
      ],
      threatIntel: {
        provider: 'VirusTotal',
        configured: false,
        status: 'clean',
        tags: ['javascript', 'openaction'],
        summary: 'Static container inspection flagged active scripting and auto-open triggers.',
      },
      pdfDetails: {
        filename: 'q4_remittance_notice.pdf',
        fileSizeBytes: 184320,
        sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
        pdfVersion: '1.6',
        hasValidHeader: true,
        hasEofMarker: true,
        entropy: 7.124,
        objectCount: 24,
        streamCount: 9,
        keywordCounts: {
          javascript: 2,
          openAction: 1,
          additionalActions: 0,
          launch: 0,
          embeddedFile: 1,
          uri: 1,
          acroForm: 1,
          xfa: 0,
          objStm: 2,
          encrypt: 0,
          richMedia: 0,
        },
        extractedUris: ['https://cdn-verify-remit.example/auth'],
        metadata: {
          title: 'Payment Remittance Advice',
          creator: 'Automated Invoice Engine',
        },
      },
    },
  ];

  const communityReviews: CommunityReview[] = [
    {
      id: 'rev-1',
      author: 'Maya Lin',
      role: 'SOC Tier-2 Analyst',
      target: 'q4_remittance_notice.pdf',
      targetType: 'pdf',
      verdict: 'Malicious',
      confidence: 5,
      comment: 'Confirmed obfuscated /JS stream chained to an /OpenAction dictionary attempting external payload staging.',
      createdAt: new Date(Date.now() - 1000 * 60 * 95).toISOString(),
    },
    {
      id: 'rev-2',
      author: 'David Okafor',
      role: 'Threat Researcher',
      target: 'https://docs.python.org/3/library/hashlib.html',
      targetType: 'url',
      verdict: 'Safe',
      confidence: 5,
      comment: 'Official Python Software Foundation documentation endpoint. Valid TLS certificate and zero redirect anomalies.',
      createdAt: new Date(Date.now() - 1000 * 60 * 240).toISOString(),
    },
    {
      id: 'rev-3',
      author: 'Elena Rostova',
      role: 'Incident Responder',
      target: 'http://185.220.101.4/update/payload.exe',
      targetType: 'url',
      verdict: 'Malicious',
      confidence: 4,
      comment: 'Raw IPv4 host serving unsigned Windows PE binary over plaintext HTTP. Quarantine immediately.',
      createdAt: new Date(Date.now() - 1000 * 60 * 480).toISOString(),
    },
  ];

  const issueReports: IssueReport[] = [
    {
      id: 'iss-101',
      category: 'Parser Bug',
      severity: 'Low',
      target: 'AcroForm hybrid XFA packets',
      description: 'Some enterprise tax PDFs include benign XFA schemas that trigger medium risk weights without active scripts.',
      status: 'Triaged',
      createdAt: new Date(Date.now() - 1000 * 60 * 60 * 14).toISOString(),
    },
  ];

  function recordScan(report: ScanReport) {
    scanHistory.unshift(report);
    if (scanHistory.length > 50) {
      scanHistory.length = 50;
    }
  }

  app.get('/api/capabilities', (_req, res) => {
    res.json({
      threatIntelConfigured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
      aiSummaryConfigured: Boolean(getGeminiClient()),
    });
  });

  app.post('/api/scan/url', async (req, res) => {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const analysis = analyzeUrlStructure(rawUrl);

    if (!analysis.valid || !analysis.details) {
      res.status(400).json({ error: analysis.error || 'Invalid URL provided.' });
      return;
    }

    const normalizedUrl = analysis.details.normalizedUrl;
    const isInternalHost = isPrivateOrLoopbackHost(analysis.details.hostname);
    const intel: ThreatIntelLookup = isInternalHost
      ? {
          provider: 'Local Structural Engine',
          configured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
          status: 'clean',
          tags: ['internal-host'],
          summary: 'Private or loopback address was inspected locally and skipped from external threat-intel submission.',
        }
      : await queryVirusTotalUrl(normalizedUrl);

    const merged = mergeThreatIntelVerdict(analysis.riskScore, analysis.signals, intel);

    const report: ScanReport = {
      id: crypto.randomUUID(),
      type: 'url',
      target: normalizedUrl,
      timestamp: new Date().toISOString(),
      verdict: merged.verdict,
      riskScore: merged.riskScore,
      signals: merged.signals,
      threatIntel: intel,
      urlDetails: analysis.details,
    };

    recordScan(report);
    res.json(report);
  });

  app.post('/api/scan/pdf', upload.single('file'), async (req, res) => {
    if (!req.file) {
      res.status(400).json({ error: 'Attach a PDF file to inspect.' });
      return;
    }

    const safeName = path.basename(req.file.originalname || 'document.pdf').slice(0, 120);
    const sha256 = crypto.createHash('sha256').update(req.file.buffer).digest('hex');

    const analysis = analyzePdfBuffer(req.file.buffer, safeName, sha256);
    if (!analysis.valid || !analysis.details) {
      res.status(400).json({ error: analysis.error || 'Uploaded file is not a valid PDF document.' });
      return;
    }

    const intel = await queryVirusTotalFile(sha256);
    const merged = mergeThreatIntelVerdict(analysis.riskScore, analysis.signals, intel);

    const report: ScanReport = {
      id: crypto.randomUUID(),
      type: 'pdf',
      target: safeName,
      timestamp: new Date().toISOString(),
      verdict: merged.verdict,
      riskScore: merged.riskScore,
      signals: merged.signals,
      threatIntel: intel,
      pdfDetails: analysis.details,
    };

    recordScan(report);
    res.json(report);
  });

  app.post('/api/scan/brief', async (req, res) => {
    const report = req.body?.report as ScanReport | undefined;
    if (!report || !report.id || !report.target) {
      res.status(400).json({ error: 'Missing scan report payload.' });
      return;
    }
    const summary = await generateAnalystBrief(report);
    if (summary) {
      const existing = scanHistory.find((item) => item.id === report.id);
      if (existing) existing.aiSummary = summary;
    }
    res.json({ aiSummary: summary ?? null });
  });

  app.get('/api/history', (_req, res) => {
    res.json({ items: scanHistory });
  });

  app.delete('/api/history/:id', (req, res) => {
    const idx = scanHistory.findIndex((item) => item.id === req.params.id);
    if (idx !== -1) {
      scanHistory.splice(idx, 1);
    }
    res.json({ ok: true });
  });

  app.get('/api/reviews', (_req, res) => {
    res.json({ items: communityReviews });
  });

  app.post('/api/reviews', (req, res) => {
    const author = typeof req.body?.author === 'string' ? req.body.author.trim() : '';
    const role = typeof req.body?.role === 'string' ? req.body.role.trim() : 'Security Analyst';
    const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const targetType = req.body?.targetType === 'pdf' ? 'pdf' : 'url';
    const verdict =
      req.body?.verdict === 'Malicious' || req.body?.verdict === 'Suspicious' || req.body?.verdict === 'Safe'
        ? req.body.verdict
        : null;
    const confidence = Number(req.body?.confidence);
    const comment = typeof req.body?.comment === 'string' ? req.body.comment.trim() : '';

    if (!author || author.length < 2) {
      res.status(400).json({ error: 'Author name must be at least 2 characters.' });
      return;
    }
    if (!target) {
      res.status(400).json({ error: 'Target URL or filename is required.' });
      return;
    }
    if (!verdict) {
      res.status(400).json({ error: 'Select a valid threat verdict.' });
      return;
    }
    if (!Number.isInteger(confidence) || confidence < 1 || confidence > 5) {
      res.status(400).json({ error: 'Confidence rating must be between 1 and 5.' });
      return;
    }
    if (!comment || comment.length < 8) {
      res.status(400).json({ error: 'Provide an analyst comment of at least 8 characters.' });
      return;
    }

    const review: CommunityReview = {
      id: crypto.randomUUID(),
      author: author.slice(0, 60),
      role: (role || 'Security Analyst').slice(0, 60),
      target: target.slice(0, 200),
      targetType,
      verdict,
      confidence,
      comment: comment.slice(0, 600),
      createdAt: new Date().toISOString(),
    };

    communityReviews.unshift(review);
    if (communityReviews.length > 50) communityReviews.length = 50;
    res.status(201).json(review);
  });

  app.get('/api/issues', (_req, res) => {
    res.json({ items: issueReports });
  });

  app.post('/api/issues', (req, res) => {
    const validCategories = ['False Positive', 'False Negative', 'Parser Bug', 'Threat Intel Sync'] as const;
    const validSeverities = ['Low', 'Medium', 'High'] as const;

    const category = validCategories.includes(req.body?.category) ? req.body.category : null;
    const severity = validSeverities.includes(req.body?.severity) ? req.body.severity : null;
    const target = typeof req.body?.target === 'string' ? req.body.target.trim() : '';
    const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
    const reporterEmail = typeof req.body?.reporterEmail === 'string' ? req.body.reporterEmail.trim() : '';

    if (!category) {
      res.status(400).json({ error: 'Select an issue category.' });
      return;
    }
    if (!severity) {
      res.status(400).json({ error: 'Select a severity level.' });
      return;
    }
    if (!target) {
      res.status(400).json({ error: 'Specify the affected URL, PDF hash, or component.' });
      return;
    }
    if (!description || description.length < 12) {
      res.status(400).json({ error: 'Issue description must be at least 12 characters.' });
      return;
    }

    const issue: IssueReport = {
      id: `iss-${Math.floor(100 + Math.random() * 900)}`,
      category,
      severity,
      target: target.slice(0, 200),
      description: description.slice(0, 1000),
      ...(reporterEmail ? { reporterEmail: reporterEmail.slice(0, 120) } : {}),
      status: 'Open',
      createdAt: new Date().toISOString(),
    };

    issueReports.unshift(issue);
    if (issueReports.length > 50) issueReports.length = 50;
    res.status(201).json(issue);
  });

  app.use((err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        res.status(400).json({ error: 'PDF exceeds maximum 15 MB inspection size.' });
        return;
      }
      res.status(400).json({ error: err.message });
      return;
    }
    next(err);
  });

  return app;
}

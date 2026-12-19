import { deflateSync } from 'node:zlib';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzePdfBuffer,
  analyzeUrlStructure,
  computeShannonEntropy,
  mergeThreatIntelVerdict,
  validateAndNormalizeUrl,
} from './forensics';

test('validateAndNormalizeUrl rejects unsafe schemes and whitespace', () => {
  assert.equal(validateAndNormalizeUrl('').valid, false);
  assert.equal(validateAndNormalizeUrl('javascript:alert(1)').valid, false);
  assert.equal(validateAndNormalizeUrl('data:text/html,hi').valid, false);
  assert.equal(validateAndNormalizeUrl('https://example.com/bad path').valid, false);

  const ok = validateAndNormalizeUrl('example.com/docs');
  assert.equal(ok.valid, true);
  assert.equal(ok.normalizedUrl, 'https://example.com/docs');
});

test('analyzeUrlStructure classifies benign HTTPS domain as Safe', () => {
  const res = analyzeUrlStructure('https://docs.python.org/3/library/hashlib.html');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Safe');
  assert.ok(res.riskScore < 25);
  assert.equal(res.details?.protocol, 'https');
  assert.equal(res.details?.isIpLiteral, false);
});

test('analyzeUrlStructure flags IP literal dropper URL as Malicious', () => {
  const res = analyzeUrlStructure('http://185.220.101.4/update/payload.exe?redirect=http://evil.xyz');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Malicious');
  assert.ok(res.riskScore >= 60);
  assert.equal(res.details?.isIpLiteral, true);
  assert.ok(res.signals.some((s) => s.id === 'url-executable-payload'));
});

test('analyzeUrlStructure flags punycode and phishing lure tokens', () => {
  const res = analyzeUrlStructure('https://xn--pple-43d.xyz/verify-account/login-update');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Malicious');
  assert.equal(res.details?.hasPunycode, true);
});

test('analyzePdfBuffer parses clean PDF without active scripts as Safe', () => {
  const cleanPdf = `%PDF-1.7
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Count 1 /Kids [3 0 R] >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R >>
endobj
%%EOF`;
  const bytes = new TextEncoder().encode(cleanPdf);
  const res = analyzePdfBuffer(bytes, 'quarterly-brief.pdf', 'abc123');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Safe');
  assert.equal(res.details?.pdfVersion, '1.7');
  assert.equal(res.details?.hasEofMarker, true);
  assert.equal(res.details?.objectCount, 3);
});

test('analyzePdfBuffer detects JavaScript, OpenAction, and Launch actions as Malicious', () => {
  const maliciousPdf = `%PDF-1.5
1 0 obj
<< /Type /Catalog /OpenAction 2 0 R /AcroForm 4 0 R >>
endobj
2 0 obj
<< /S /JavaScript /JS (app.alert('exec')) /Launch (cmd.exe) >>
endobj
3 0 obj
<< /Type /Filespec /EF << /F 5 0 R >> /EmbeddedFile /URI (http://198.51.100.2/dropper.exe) >>
endobj
%%EOF`;
  const bytes = new TextEncoder().encode(maliciousPdf);
  const res = analyzePdfBuffer(bytes, 'invoice_scan.pdf', 'deadbeef');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Malicious');
  assert.ok(res.riskScore >= 60);
  assert.equal(res.details?.keywordCounts.javascript, 2);
  assert.equal(res.details?.keywordCounts.openAction, 1);
  assert.equal(res.details?.keywordCounts.launch, 1);
  assert.deepEqual(res.details?.extractedUris, ['http://198.51.100.2/dropper.exe']);
});

test('analyzePdfBuffer inflates FlateDecode streams to catch hidden JS and OpenAction payloads', () => {
  const hiddenPayload = `<< /OpenAction << /S /JavaScript /JS (eval(unescape('%61%6c%65%72%74'))) >> >>`;
  const compressed = deflateSync(Buffer.from(hiddenPayload, 'latin1'));
  const prefix = Buffer.from(`%PDF-1.6\n1 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length ${compressed.length} >>\nstream\n`, 'latin1');
  const suffix = Buffer.from(`\nendstream\nendobj\n%%EOF`, 'latin1');
  const pdfBytes = Buffer.concat([prefix, compressed, suffix]);

  const res = analyzePdfBuffer(pdfBytes, 'compressed_exploit.pdf', 'deadcafe');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Malicious');
  assert.ok(res.riskScore >= 60);
  assert.ok(res.details?.keywordCounts.javascript && res.details.keywordCounts.javascript >= 2);
  assert.equal(res.details?.keywordCounts.openAction, 1);
});

test('analyzePdfBuffer catches #XX hex-obfuscated PDF dictionaries and phishing URIs', () => {
  const obfuscatedPdf = `%PDF-1.7
1 0 obj
<< /Type /Catalog /Op#65nAction 2 0 R >>
endobj
2 0 obj
<< /S /J#61vaScript /J#53 (app.launchURL('https://xn--pple-43d.xyz/verify-account/login-update')) >>
endobj
%%EOF`;
  const bytes = new TextEncoder().encode(obfuscatedPdf);
  const res = analyzePdfBuffer(bytes, 'obfuscated_lure.pdf', 'cafe01');
  assert.equal(res.valid, true);
  assert.equal(res.verdict, 'Malicious');
  assert.ok(res.signals.some((s) => s.id === 'pdf-hex-obfuscation'));
  assert.ok(res.signals.some((s) => s.id === 'pdf-external-uris'));
});

test('analyzePdfBuffer never marks EmbeddedFile or phishing-lure PDFs as Safe', () => {
  const phishingPdf = `%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Action /S /URI /URI (https://bit.ly/3xPhishCheck) >>
endobj
%%EOF`;
  const phishRes = analyzePdfBuffer(new TextEncoder().encode(phishingPdf), 'docusign_review.pdf', '111');
  assert.notEqual(phishRes.verdict, 'Safe');

  const dropperPdf = `%PDF-1.4
1 0 obj
<< /Type /Filespec /F (invoice_patch.ps1) /EmbeddedFile 2 0 R >>
endobj
%%EOF`;
  const dropRes = analyzePdfBuffer(new TextEncoder().encode(dropperPdf), 'patch.pdf', '222');
  assert.equal(dropRes.verdict, 'Malicious');
});

test('analyzePdfBuffer rejects non-PDF files', () => {
  const notPdf = new TextEncoder().encode('MZ\x90\x00This is not a PDF');
  const res = analyzePdfBuffer(notPdf, 'fake.pdf', '000');
  assert.equal(res.valid, false);
});

test('computeShannonEntropy and mergeThreatIntelVerdict behave deterministically', () => {
  assert.equal(computeShannonEntropy('aaaa'), 0);
  assert.ok(computeShannonEntropy('aB3$9xQz!2Kp7mL0') > 3.5);

  const merged = mergeThreatIntelVerdict(15, [], {
    provider: 'VirusTotal',
    configured: true,
    status: 'matched',
    tags: ['elf', 'mirai'],
    stats: { malicious: 14, suspicious: 2, harmless: 45, undetected: 10 },
    summary: 'VirusTotal flagged by 14 security vendors (2 suspicious).',
  });
  assert.equal(merged.verdict, 'Malicious');
  assert.ok(merged.riskScore >= 90);
  assert.equal(merged.signals[0].id, 'intel-threat-match');

  const suspiciousMerged = mergeThreatIntelVerdict(10, [], {
    provider: 'VirusTotal',
    configured: true,
    status: 'clean',
    tags: [],
    stats: { malicious: 0, suspicious: 3, harmless: 60, undetected: 8 },
    summary: 'VirusTotal reported 0 malicious and 3 suspicious detections across 71 vendors.',
  });
  assert.equal(suspiciousMerged.verdict, 'Suspicious');
  assert.ok(suspiciousMerged.riskScore >= 35);
  assert.equal(suspiciousMerged.signals[0].id, 'intel-threat-suspicious');
});

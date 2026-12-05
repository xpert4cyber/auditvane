import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

import vm from 'node:vm';
const engine = require(path.join(ROOT_DIR, 'assets', 'js', 'engine.js'));
const sandbox = { self: {} };
sandbox.self = sandbox;
vm.runInNewContext(fs.readFileSync(path.join(ROOT_DIR, 'assets', 'js', 'samples.js'), 'utf8'), sandbox);
const samples = sandbox.AuditVaneSamples;

// 1. Unit tests for M365/Entra forensic engine
console.log('Running AuditVane forensic engine unit tests...');

// Verify all 3 built-in sample presets parse and trigger detections
const becRes = engine.analyzeLogs(samples.bec.content);
assert.equal(becRes.summary.totalEvents, 7, 'BEC sample should contain 7 events');
assert.ok(becRes.findings.some((f) => f.rule.id === 'AV-001'), 'BEC sample must trigger AV-001');

const aitmRes = engine.analyzeLogs(samples.aitm.content);
assert.equal(aitmRes.summary.totalEvents, 6, 'AiTM sample should contain 6 events');
assert.ok(aitmRes.findings.some((f) => f.rule.id === 'AV-003'), 'AiTM sample must trigger AV-003');
assert.ok(aitmRes.findings.some((f) => f.rule.id === 'AV-004'), 'AiTM sample must trigger AV-004');

const exfilRes = engine.analyzeLogs(samples.exfil.content);
assert.equal(exfilRes.summary.totalEvents, 6, 'Exfil sample should contain 6 events');
assert.ok(exfilRes.findings.some((f) => f.rule.id === 'AV-010'), 'Exfil sample must trigger AV-010');
assert.ok(exfilRes.findings.some((f) => f.rule.id === 'AV-011'), 'Exfil sample must trigger AV-011');

// Test CSV with UTF-8 BOM, RFC 4180 quotes, port stripping, formula injection check
const sampleCsv = '\uFEFFRecordId,CreationDate,RecordType,Operation,UserId,AuditData\r\n' +
  'id-1,2026-12-01T08:00:00Z,1,New-InboxRule,alice@example.com,"{""CreationTime"":""2026-12-01T08:00:00Z"",""Operation"":""New-InboxRule"",""ClientIP"":""185.220.101.45:44321"",""Parameters"":[{""Name"":""Name"",""Value"":""=cmd|evil""},{""Name"":""MoveToFolder"",""Value"":""RSS Feeds""},{""Name"":""MarkAsRead"",""Value"":""True""}]}"\r\n' +
  'id-2,2026-12-01T08:05:00Z,2,SearchQueryInitiatedExchange,alice@example.com,"{""CreationTime"":""2026-12-01T08:05:00Z"",""Operation"":""SearchQueryInitiatedExchange"",""ClientIP"":""185.220.101.45"",""QueryText"":""wire invoice""}"\r\n' +
  'id-3,2026-12-01T08:10:00Z,6,FileDownloaded,alice@example.com,"{""CreationTime"":""2026-12-01T08:10:00Z"",""Operation"":""FileDownloaded"",""ClientIP"":""198.51.100.10"",""SourceFileName"":""a.xlsx""}"\r\n' +
  'id-4,2026-12-01T08:11:00Z,6,FileDownloaded,alice@example.com,"{""CreationTime"":""2026-12-01T08:11:00Z"",""Operation"":""FileDownloaded"",""ClientIP"":""203.0.113.20"",""SourceFileName"":""b.xlsx""}"\r\n' +
  'id-5,2026-12-01T08:12:00Z,14,AnonymousLinkCreated,alice@example.com,"{""CreationTime"":""2026-12-01T08:12:00Z"",""Operation"":""AnonymousLinkCreated"",""ClientIP"":""203.0.113.20""}"\r\n' +
  'id-6,2026-12-01T08:15:00Z,1,Set-AdminAuditLogConfig,admin@example.com,"{""CreationTime"":""2026-12-01T08:15:00Z"",""Operation"":""Set-AdminAuditLogConfig""}"\r\n' +
  'id-7,2026-12-01T08:20:00Z,1,Set-Mailbox,admin@example.com,"{""CreationTime"":""2026-12-01T08:20:00Z"",""Operation"":""Set-Mailbox"",""Parameters"":[{""Name"":""ForwardingSmtpAddress"",""Value"":""smtp:x@y.invalid""}]}"\r\n';

const sampleJson = JSON.stringify({
  value: [
    { createdDateTime: '2026-12-01T08:01:00Z', userPrincipalName: 'alice@example.com', clientAppUsed: 'IMAP4', userAgent: 'python-requests/2.32.3', ipAddress: '185.220.101.45', riskLevelDuringSignIn: 'high', conditionalAccessStatus: 'failure', location: { countryOrRegion: 'NL', city: 'Amsterdam' }, status: { errorCode: 50074 } },
    { createdDateTime: '2026-12-01T08:02:00Z', userPrincipalName: 'alice@example.com', clientAppUsed: 'Browser', userAgent: 'Edge/131', ipAddress: '198.51.100.10', riskLevelDuringSignIn: 'none', conditionalAccessStatus: 'success', location: { countryOrRegion: 'US', city: 'Chicago' }, status: { errorCode: 0 } },
    { activityDateTime: '2026-12-01T08:03:00Z', activityDisplayName: 'User registered security info', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '185.220.101.45' } } },
    { activityDateTime: '2026-12-01T08:04:00Z', activityDisplayName: 'Consent to application', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '185.220.101.45' } } },
    { activityDateTime: '2026-12-01T08:06:00Z', activityDisplayName: 'Add member to role', initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '185.220.101.45' } } }
  ]
});

const combinedResult = engine.analyzeLogs([sampleCsv, sampleJson]);
assert.equal(combinedResult.summary.totalEvents, 12, 'Should parse 7 CSV + 5 JSON merged records');

const firedIds = new Set(combinedResult.findings.map((f) => f.rule.id));
for (let i = 1; i <= 12; i++) {
  const id = 'AV-' + String(i).padStart(3, '0');
  assert.ok(firedIds.has(id), `Expected rule ${id} to fire on combined test dataset`);
}

// Check port stripped cleanly from IP
assert.ok(combinedResult.iocs.ips.some((x) => x.value === '185.220.101.45'), 'ClientIP port should be stripped cleanly');

// Check CSV formula injection escaping
const exportedCsv = engine.toFlattenedCsv(combinedResult.records);
assert.ok(exportedCsv.includes(`"'=cmd|evil"`), 'Leading = should be neutralized with single quote on CSV export');

// Check Markdown export
const md = engine.toMarkdownReport(combinedResult);
assert.ok(md.includes('AV-001') && md.includes('185.220.101.45'), 'Markdown report should include rule hits and IPs');
console.log('Engine unit tests passed: all 12 rules, flattening, multi-format merge, CSV safety, and Markdown export verified.');

// 2. Site Integrity, Link Resolution, SEO & Schema Checks
console.log('Auditing generated static site files...');

function walkHtml(dir, list = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('_') || entry.name === 'scripts' || entry.name === '.git' || entry.name === '.github') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkHtml(full, list);
    else if (entry.name.endsWith('.html')) list.push(full);
  }
  return list;
}

const htmlFiles = walkHtml(ROOT_DIR);
const guideDirs = fs.readdirSync(path.join(ROOT_DIR, 'guides'), { withFileTypes: true }).filter((d) => d.isDirectory());
assert.equal(guideDirs.length, 50, `Expected exactly 50 guide directories, found ${guideDirs.length}`);
assert.equal(htmlFiles.length, 61, `Expected 61 HTML files (1 home + 1 hub + 50 guides + 8 core/legal + 1 404), found ${htmlFiles.length}`);

const titles = new Set();
const descriptions = new Set();
let brokenLinks = 0;

for (const file of htmlFiles) {
  const rel = path.relative(ROOT_DIR, file);
  const content = fs.readFileSync(file, 'utf8');

  // Check unique titles/descriptions on indexed pages (exclude 404)
  if (rel !== '404.html') {
    const tMatch = content.match(/<title>([^<]+)<\/title>/);
    const dMatch = content.match(/<meta name="description" content="([^"]+)">/);
    assert.ok(tMatch && tMatch[1], `Missing <title> in ${rel}`);
    assert.ok(dMatch && dMatch[1], `Missing meta description in ${rel}`);
    assert.ok(!titles.has(tMatch[1]), `Duplicate title in ${rel}: ${tMatch[1]}`);
    assert.ok(!descriptions.has(dMatch[1]), `Duplicate description in ${rel}`);
    titles.add(tMatch[1]);
    descriptions.add(dMatch[1]);
    assert.ok(content.includes('<link rel="canonical"'), `Missing canonical in ${rel}`);
  }

  // Validate JSON-LD blocks
  const ldMatches = [...content.matchAll(/<script type="application\/ld\+json">\s*([\s\S]*?)\s*<\/script>/g)];
  for (const m of ldMatches) {
    const parsed = JSON.parse(m[1]);
    const serialized = JSON.stringify(parsed);
    assert.ok(!serialized.includes('FAQPage'), `Retired FAQPage JSON-LD found in ${rel}`);
    assert.ok(!serialized.includes('HowTo'), `Retired HowTo JSON-LD found in ${rel}`);
    assert.ok(!serialized.includes('TO CONFIRM'), `Placeholder token found in JSON-LD in ${rel}`);
  }

  // Validate canonical and verify no stale domain or old email URLs exist
  assert.ok(!content.includes('auditvane.github.io'), `Stale auditvane.github.io URL found in ${rel}`);
  assert.ok(!content.includes('security@xpert4cyber.github.io'), `Stale email found in ${rel}`);

  // Validate internal links & assets (for non-404 pages using relative paths)
  if (rel !== '404.html') {
    const attrMatches = [...content.matchAll(/(?:href|src)="([^"]+)"/g)];
    for (const m of attrMatches) {
      const target = m[1];
      if (/^(https?:|mailto:|#)/.test(target)) continue;
      const cleanPath = target.split('#')[0].split('?')[0];
      if (!cleanPath) continue;
      let resolved = path.resolve(path.dirname(file), cleanPath);
      if (cleanPath.endsWith('/') || fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
        resolved = path.join(resolved, 'index.html');
      }
      if (!fs.existsSync(resolved)) {
        console.error(`BROKEN LINK in ${rel}: ${target} -> ${resolved}`);
        brokenLinks++;
      }
    }
  }
}

assert.equal(brokenLinks, 0, `Found ${brokenLinks} broken internal links!`);

// Validate sitemap.xml and robots.txt
const sitemap = fs.readFileSync(path.join(ROOT_DIR, 'sitemap.xml'), 'utf8');
const urlCount = (sitemap.match(/<url>/g) || []).length;
assert.equal(urlCount, 60, `Expected 60 URLs in sitemap.xml (10 core + 50 guides), found ${urlCount}`);
assert.ok(!sitemap.includes('<priority>') && !sitemap.includes('<changefreq>'), 'Deprecated tags found in sitemap.xml');

const robots = fs.readFileSync(path.join(ROOT_DIR, 'robots.txt'), 'utf8');
assert.ok(robots.includes('OAI-SearchBot') && robots.includes('Claude-SearchBot') && robots.includes('PerplexityBot'), 'AI search crawlers missing from robots.txt');

const contactHtml = fs.readFileSync(path.join(ROOT_DIR, 'contact', 'index.html'), 'utf8');
assert.ok(contactHtml.includes('action="https://formsubmit.co/xpert4cyber@gmail.com"'), 'FormSubmit action missing in contact/index.html');
assert.ok(contactHtml.includes('name="name"') && contactHtml.includes('name="email"') && contactHtml.includes('name="topic"') && contactHtml.includes('name="message"'), 'Required FormSubmit input name attributes missing');

const guidesHtml = fs.readFileSync(path.join(ROOT_DIR, 'guides', 'index.html'), 'utf8');
for (const pid of ['purview-ual', 'bec-exchange', 'entra-aitm', 'oauth-identity', 'sharepoint-soc']) {
  assert.ok(guidesHtml.includes(`data-pillar="${pid}"`) && guidesHtml.includes(`id="${pid}"`), `Missing pillar tab ${pid} in guides/index.html`);
}
const siteJs = fs.readFileSync(path.join(ROOT_DIR, 'assets', 'js', 'site.js'), 'utf8');
assert.ok(siteJs.includes('hashchange') && siteJs.includes('syncFromHash'), 'Hash-based pillar filtering missing in site.js');
assert.ok(siteJs.includes('scroll-top-btn') && siteJs.includes('strokeDashoffset'), 'Scroll-to-top progress logic missing in site.js');

const homeHtml = fs.readFileSync(path.join(ROOT_DIR, 'index.html'), 'utf8');
assert.ok(homeHtml.includes('id="scroll-top-btn"') && homeHtml.includes('id="scroll-top-pct"') && homeHtml.includes('scroll-top-progress'), 'Go-to-top button missing in built HTML');
assert.ok(homeHtml.includes('href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G"') && homeHtml.includes('donate-btn-nav') && homeHtml.includes('donate-btn-footer'), 'PayPal Donate buttons missing in built HTML');
assert.ok(homeHtml.includes('href="https://github.com/xpert4cyber"') && homeHtml.includes('Developed by') && homeHtml.includes('Xpert4Cyber'), 'Developer credit footer missing in built HTML');
assert.ok(homeHtml.includes('<label id="btn-select-files" for="log-file-input"') && !homeHtml.includes('accept=".csv,.json,.jsonl'), 'Native file input label or non-blocking picker attribute missing');

console.log(`Site validation passed: ${htmlFiles.length} HTML files, 50 unique guides, ${urlCount} sitemap URLs, 0 broken links, 0 invalid JSON-LD blocks.`);

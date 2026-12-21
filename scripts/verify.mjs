import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const engine = require(path.join(ROOT_DIR, 'assets', 'js', 'engine.js'));
const sandbox = { self: {} };
sandbox.self = sandbox;
vm.runInNewContext(fs.readFileSync(path.join(ROOT_DIR, 'assets', 'js', 'samples.js'), 'utf8'), sandbox);
const samples = sandbox.AuditVaneSamples;

// 1. Unit tests for M365/Entra forensic engine
console.log('Running AuditVane forensic engine unit tests...');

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
assert.ok(combinedResult.iocs.ips.some((x) => x.value === '185.220.101.45'), 'ClientIP port should be stripped cleanly');
const exportedCsv = engine.toFlattenedCsv(combinedResult.records);
assert.ok(exportedCsv.includes(`"'=cmd|evil"`), 'Leading = should be neutralized with single quote on CSV export');
const md = engine.toMarkdownReport(combinedResult);
assert.ok(md.includes('AV-001') && md.includes('185.220.101.45'), 'Markdown report should include rule hits and IPs');
console.log('Engine unit tests passed: all 12 rules, flattening, multi-format merge, CSV safety, and Markdown export verified.');

// 2. Site Integrity, Link Resolution, SEO/GEO/AEO/AIO, Orphan & Uniqueness Checks
console.log('Auditing generated static site files...');

const PILLAR_IDS = [
  'purview-ual', 'bec-exchange', 'entra-aitm', 'oauth-identity', 'sharepoint-soc',
  'entra-roles-pim', 'purview-dlp-compliance', 'defender-xdr-kql', 'power-platform-intune', 'mitre-ir-playbooks'
];
const PILLAR_SET = new Set(PILLAR_IDS);

function walkHtml(dir, list = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('_') || entry.name === 'scripts' || entry.name === '.git' || entry.name === '.github') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkHtml(full, list);
    else if (entry.name.endsWith('.html')) list.push(full);
  }
  return list;
}

function stripTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<svg[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&[a-z#0-9]+;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

const htmlFiles = walkHtml(ROOT_DIR);
const allGuideSubdirs = fs.readdirSync(path.join(ROOT_DIR, 'guides'), { withFileTypes: true })
  .filter((d) => d.isDirectory())
  .map((d) => d.name);

const pillarDirs = allGuideSubdirs.filter((d) => PILLAR_SET.has(d));
const guideDirs = allGuideSubdirs.filter((d) => !PILLAR_SET.has(d));
const guideSet = new Set(guideDirs);

assert.equal(pillarDirs.length, 10, `Expected 10 pillar hub directories, found ${pillarDirs.length}`);
assert.ok(guideDirs.length >= 500, `Expected 500+ guide directories, found ${guideDirs.length}`);
assert.equal(htmlFiles.length, 11 + pillarDirs.length + guideDirs.length, `Unexpected HTML count: ${htmlFiles.length}`);

const titles = new Set();
const descriptions = new Set();
const h1s = new Set();
const directAnswers = new Set();
const articleInbound = new Map(guideDirs.map((s) => [s, 0]));

let brokenLinks = 0;
let titlesOver65 = [];
let descOutOfRange = [];
let headingJumpPages = 0;
let lowWordGuides = [];
let daOutOfRange = [];
let missingScopeTh = 0;
let invalidJsonLd = 0;
let duplicateTitles = [];
let duplicateDescs = [];
let wordCounts = [];

for (const file of htmlFiles) {
  const rel = path.relative(ROOT_DIR, file).replace(/\\/g, '/');
  const content = fs.readFileSync(file, 'utf8');

  if (rel !== '404.html') {
    const tMatch = content.match(/<title>([^<]+)<\/title>/);
    const dMatch = content.match(/<meta name="description" content="([^"]+)">/);
    assert.ok(tMatch && tMatch[1], `Missing <title> in ${rel}`);
    assert.ok(dMatch && dMatch[1], `Missing meta description in ${rel}`);
    if (titles.has(tMatch[1])) duplicateTitles.push(`${rel}: ${tMatch[1]}`);
    if (descriptions.has(dMatch[1])) duplicateDescs.push(`${rel}`);
    titles.add(tMatch[1]);
    descriptions.add(dMatch[1]);

    const tDecoded = tMatch[1].replace(/&amp;/g, '&').replace(/&#39;/g, "'").replace(/&quot;/g, '"');
    if (tDecoded.length > 68) titlesOver65.push(`${rel} (${tDecoded.length}): ${tDecoded}`);
    if (dMatch[1].length < 110 || dMatch[1].length > 165) descOutOfRange.push(`${rel} (${dMatch[1].length})`);
    assert.ok(content.includes('<link rel="canonical"'), `Missing canonical in ${rel}`);

    // Check OG PNG image
    assert.ok(content.includes('og-cover.png'), `Expected PNG og:image in ${rel}`);

    // Check <th scope="col">
    const badTh = [...content.matchAll(/<th(?:\s[^>]*)?>/gi)].filter((m) => !m[0].includes('scope="col"'));
    missingScopeTh += badTh.length;

    // Check heading hierarchy
    const mainMatch = content.match(/<main[^>]*>([\s\S]*?)<\/main>/i);
    if (mainMatch) {
      const hLevels = [...mainMatch[1].matchAll(/<(h[1-6])\b/gi)].map((m) => Number(m[1][1]));
      for (let i = 1; i < hLevels.length; i++) {
        if (hLevels[i] - hLevels[i - 1] > 1) {
          headingJumpPages++;
          break;
        }
      }
    }

    // Guide-specific checks
    const gMatch = rel.match(/^guides\/([^\/]+)\/index\.html$/);
    if (gMatch && guideSet.has(gMatch[1])) {
      const slug = gMatch[1];
      assert.ok(slug.length <= 80, `Slug > 80 chars: ${slug} (${slug.length})`);
      const h1Match = content.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
      const h1Text = h1Match ? stripTags(h1Match[1]) : '';
      assert.ok(h1Text && !h1s.has(h1Text), `Missing or duplicate H1 in ${rel}`);
      h1s.add(h1Text);

      const articleMatch = content.match(/<article class="article-main">([\s\S]*?)<\/article>/i);
      assert.ok(articleMatch, `Missing article-main in ${rel}`);
      const articleText = stripTags(articleMatch[1]);
      const wc = articleText.split(/\s+/).filter(Boolean).length;
      wordCounts.push(wc);
      if (wc < 450) lowWordGuides.push(`${slug} (${wc}w)`);

      const daMatch = articleMatch[1].match(/class="answer-box"[\s\S]*?<p[^>]*>([\s\S]*?)<\/p>/);
      const daText = daMatch ? stripTags(daMatch[1]) : '';
      const daWords = daText ? daText.split(/\s+/).filter(Boolean).length : 0;
      if (daText && directAnswers.has(daText)) {
        assert.fail(`Duplicate directAnswer in ${slug}`);
      }
      directAnswers.add(daText);
      if (daWords < 28 || daWords > 75) daOutOfRange.push(`${slug} (${daWords}w)`);

      // Count article-to-article related inbound links
      const relLinks = [...articleMatch[1].matchAll(/href="\.\.\/([^"\/]+)\/"/g)].map((m) => m[1]);
      for (const target of new Set(relLinks)) {
        if (articleInbound.has(target) && target !== slug) {
          articleInbound.set(target, articleInbound.get(target) + 1);
        }
      }
    }
  }

  // Validate JSON-LD blocks
  const ldMatches = [...content.matchAll(/<script type="application\/ld\+json">\s*([\s\S]*?)\s*<\/script>/g)];
  for (const m of ldMatches) {
    try {
      const parsed = JSON.parse(m[1]);
      const serialized = JSON.stringify(parsed);
      assert.ok(!serialized.includes('FAQPage'), `Retired FAQPage JSON-LD found in ${rel}`);
      assert.ok(!serialized.includes('HowTo'), `Retired HowTo JSON-LD found in ${rel}`);
      assert.ok(!serialized.includes('TO CONFIRM'), `Placeholder token found in JSON-LD in ${rel}`);
      assert.ok(parsed['@context'] === 'https://schema.org', `Missing @context in ${rel}`);
    } catch (err) {
      console.error(`INVALID JSON-LD in ${rel}: ${err.message}`);
      invalidJsonLd++;
    }
  }

  assert.ok(!content.includes('auditvane.github.io'), `Stale auditvane.github.io URL found in ${rel}`);
  assert.ok(!content.includes('security@xpert4cyber.github.io'), `Stale email found in ${rel}`);

  // Validate internal links & assets
  if (rel !== '404.html') {
    const attrMatches = [...content.matchAll(/(?:href|src)="([^"]+)"/g)];
    for (const m of attrMatches) {
      const target = m[1];
      if (/^(https?:|mailto:|#)/.test(target)) continue;
      const cleanPath = target.split('#')[0].split('?')[0];
      if (!cleanPath) continue;
      let resolved = path.resolve(path.dirname(file), cleanPath);
      if (cleanPath.endsWith('/') || (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory())) {
        resolved = path.join(resolved, 'index.html');
      }
      if (!fs.existsSync(resolved)) {
        console.error(`BROKEN LINK in ${rel}: ${target} -> ${resolved}`);
        brokenLinks++;
      }
    }
  }
}

assert.equal(duplicateTitles.length, 0, `Duplicate titles: ${duplicateTitles.slice(0, 5).join(', ')}`);
assert.equal(duplicateDescs.length, 0, `Duplicate descriptions: ${duplicateDescs.slice(0, 5).join(', ')}`);
assert.equal(brokenLinks, 0, `Found ${brokenLinks} broken internal links!`);
assert.equal(invalidJsonLd, 0, `Found ${invalidJsonLd} invalid JSON-LD blocks!`);
assert.equal(missingScopeTh, 0, `Found ${missingScopeTh} <th> missing scope="col"!`);

const orphans = [...articleInbound.entries()].filter(([, c]) => c === 0).map(([s]) => s);
const minInbound = Math.min(...articleInbound.values());
assert.equal(orphans.length, 0, `Orphan guides with 0 article inbound links: ${orphans.slice(0, 5).join(', ')}`);
assert.equal(titlesOver65.length, 0, `Titles > 68 chars (${titlesOver65.length}): ${titlesOver65.slice(0, 5).join(' | ')}`);
assert.equal(descOutOfRange.length, 0, `Descriptions outside 110-165 chars (${descOutOfRange.length}): ${descOutOfRange.slice(0, 5).join(', ')}`);
assert.equal(lowWordGuides.length, 0, `Thin guides < 450w (${lowWordGuides.length}): ${lowWordGuides.slice(0, 5).join(', ')}`);

// Validate search-index.json
const searchIndex = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'guides', 'search-index.json'), 'utf8'));
assert.equal(searchIndex.length, guideDirs.length, `search-index.json length mismatch (${searchIndex.length} vs ${guideDirs.length})`);

// Validate sitemap.xml
const sitemap = fs.readFileSync(path.join(ROOT_DIR, 'sitemap.xml'), 'utf8');
const urlCount = (sitemap.match(/<url>/g) || []).length;
const expectedSitemapCount = 10 + pillarDirs.length + guideDirs.length;
assert.equal(urlCount, expectedSitemapCount, `Expected ${expectedSitemapCount} URLs in sitemap.xml, found ${urlCount}`);
assert.ok(!sitemap.includes('<priority>') && !sitemap.includes('<changefreq>'), 'Deprecated tags found in sitemap.xml');
const lastmodMatches = [...sitemap.matchAll(/<lastmod>([^<]+)<\/lastmod>/g)].map((m) => m[1]);
assert.equal(lastmodMatches.length, expectedSitemapCount, 'Every sitemap URL must have <lastmod>');
const uniqueLastmods = new Set(lastmodMatches).size;
assert.ok(uniqueLastmods >= 3, `Sitemap lastmod dates should be authentically staggered (got ${uniqueLastmods})`);

// Validate RFC 9309 robots.txt (every group contains Disallow: /_src/ and /scripts/)
const robots = fs.readFileSync(path.join(ROOT_DIR, 'robots.txt'), 'utf8');
for (const bot of ['Googlebot', 'Bingbot', 'Applebot', 'OAI-SearchBot', 'Claude-SearchBot', 'PerplexityBot', '*']) {
  const re = new RegExp(`User-agent:\\s*${bot.replace('*', '\\*')}\\r?\\nAllow: /\\r?\\nDisallow: /_src/\\r?\\nDisallow: /scripts/`);
  assert.ok(re.test(robots), `RFC 9309 Disallow rules missing in robots.txt group for ${bot}`);
}

// Validate llms.txt & PNG assets
const llmsTxt = fs.readFileSync(path.join(ROOT_DIR, 'llms.txt'), 'utf8');
for (const lm of llmsTxt.matchAll(/\(https:\/\/www\.auditvane\.org([^)]*)\)/g)) {
  const lp = lm[1].replace(/^\//, '');
  let lf = lp === '' ? path.join(ROOT_DIR, 'index.html') : path.join(ROOT_DIR, lp);
  if (fs.existsSync(lf) && fs.statSync(lf).isDirectory()) lf = path.join(lf, 'index.html');
  assert.ok(fs.existsSync(lf), `Broken URL in llms.txt: ${lm[1]}`);
}
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'og-cover.png')), 'Missing og-cover.png');
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'logo-512.png')), 'Missing logo-512.png');
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'apple-touch-icon.png')), 'Missing apple-touch-icon.png');
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'favicon-192.png')), 'Missing favicon-192.png');

// Validate zero raw markdown leaks, duplicate DOM IDs, and SVG aria hygiene across all non-404 pages
for (const file of htmlFiles) {
  const rel = path.relative(ROOT_DIR, file).replace(/\\/g, '/');
  if (rel === '404.html') continue;
  const html = fs.readFileSync(file, 'utf8');
  const noSS = html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ');
  const ids = new Set();
  for (const m of noSS.matchAll(/\bid="([^"]+)"/g)) {
    assert.ok(!ids.has(m[1]), `Duplicate DOM id "${m[1]}" in ${rel}`);
    ids.add(m[1]);
  }
  const proseNoCode = noSS.replace(/<pre[\s\S]*?<\/pre>/gi, ' ').replace(/<code[\s\S]*?<\/code>/gi, ' ').replace(/<[^>]+>/g, ' ');
  assert.ok(!/`[^`]+`/.test(proseNoCode), `Raw backtick markdown leaked into HTML prose in ${rel}`);
  assert.ok(!/\*\*[^*]+\*\*/.test(proseNoCode), `Raw **bold** markdown leaked into HTML prose in ${rel}`);
  for (const m of noSS.matchAll(/<svg\b[^>]*>/gi)) {
    assert.ok(/aria-hidden="true"|aria-label="/i.test(m[0]), `SVG missing aria attribute in ${rel}`);
  }
}

// Validate Contact FormSubmit & Guides Hub pillar tabs & UI controls
const contactHtml = fs.readFileSync(path.join(ROOT_DIR, 'contact', 'index.html'), 'utf8');
assert.ok(contactHtml.includes('action="https://formsubmit.co/xpert4cyber@gmail.com"'), 'FormSubmit action missing');
assert.ok(contactHtml.includes('name="name"') && contactHtml.includes('name="email"') && contactHtml.includes('name="topic"') && contactHtml.includes('name="message"'), 'Required FormSubmit inputs missing');

const guidesHtml = fs.readFileSync(path.join(ROOT_DIR, 'guides', 'index.html'), 'utf8');
for (const pid of PILLAR_IDS) {
  assert.ok(guidesHtml.includes(`data-pillar="${pid}"`) && guidesHtml.includes(`id="${pid}"`), `Missing pillar tab ${pid}`);
}
const siteJs = fs.readFileSync(path.join(ROOT_DIR, 'assets', 'js', 'site.js'), 'utf8');
assert.ok(siteJs.includes('hashchange') && siteJs.includes('syncFromHash'), 'Hash filtering missing in site.js');
assert.ok(siteJs.includes('scroll-top-btn') && siteJs.includes('strokeDashoffset'), 'Scroll-to-top logic missing');
assert.ok(siteJs.includes('code-copy-btn'), 'Copy-code button logic missing in site.js');

const homeHtml = fs.readFileSync(path.join(ROOT_DIR, 'index.html'), 'utf8');
assert.ok(homeHtml.includes('id="scroll-top-btn"') && homeHtml.includes('donate-btn-nav') && homeHtml.includes('Xpert4Cyber'), 'Core home UI elements missing');
assert.ok(homeHtml.includes('<label id="btn-select-files" for="log-file-input"'), 'Native file input label missing');

const avgWords = Math.round(wordCounts.reduce((a, b) => a + b, 0) / wordCounts.length);
const minWords = Math.min(...wordCounts);
const maxWords = Math.max(...wordCounts);

console.log(JSON.stringify({
  status: 'PASSED',
  htmlFiles: htmlFiles.length,
  pillarHubs: pillarDirs.length,
  guides: guideDirs.length,
  sitemapUrls: urlCount,
  uniqueLastmods,
  avgWordsPerGuide: avgWords,
  wordRange: [minWords, maxWords],
  minArticleInboundLinks: minInbound,
  orphanGuides: orphans.length,
  headingJumpPages,
  directAnswersOutOfRange: daOutOfRange.length,
  brokenLinks,
  invalidJsonLd,
  missingScopeTh
}, null, 2));

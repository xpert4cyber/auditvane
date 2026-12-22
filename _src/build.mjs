import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { PILLARS, PILLAR_MAP, EXISTING_SEO_OVERRIDES } from './posts/pillar_meta.mjs';

import { PILLAR_1_POSTS } from './posts/pillar1.mjs';
import { PILLAR_1_EXT_A } from './posts/pillar1_ext_a.mjs';
import { PILLAR_1_EXT_B } from './posts/pillar1_ext_b.mjs';

import { PILLAR_2_POSTS } from './posts/pillar2.mjs';
import { PILLAR_2_EXT_A } from './posts/pillar2_ext_a.mjs';
import { PILLAR_2_EXT_B } from './posts/pillar2_ext_b.mjs';

import { PILLAR_3_POSTS } from './posts/pillar3.mjs';
import { PILLAR_3_EXT_A } from './posts/pillar3_ext_a.mjs';
import { PILLAR_3_EXT_B } from './posts/pillar3_ext_b.mjs';
import { PILLAR_3_EXT_C } from './posts/pillar3_ext_c.mjs';

import { PILLAR_4_POSTS } from './posts/pillar4.mjs';
import { PILLAR_4_EXT_A } from './posts/pillar4_ext_a.mjs';
import { PILLAR_4_EXT_B } from './posts/pillar4_ext_b.mjs';

import { PILLAR_5_POSTS } from './posts/pillar5.mjs';
import { PILLAR_5_EXT_A } from './posts/pillar5_ext_a.mjs';
import { PILLAR_5_EXT_B } from './posts/pillar5_ext_b.mjs';

import { PILLAR_6_A } from './posts/pillar6_a.mjs';
import { PILLAR_6_B } from './posts/pillar6_b.mjs';

import { PILLAR_7_A } from './posts/pillar7_a.mjs';
import { PILLAR_7_B } from './posts/pillar7_b.mjs';

import { PILLAR_8_A } from './posts/pillar8_a.mjs';
import { PILLAR_8_B } from './posts/pillar8_b.mjs';

import { PILLAR_9_A } from './posts/pillar9_a.mjs';
import { PILLAR_9_B } from './posts/pillar9_b.mjs';

import { PILLAR_10_A } from './posts/pillar10_a.mjs';
import { PILLAR_10_B } from './posts/pillar10_b.mjs';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const engine = require(path.join(ROOT_DIR, 'assets', 'js', 'engine.js'));
const DETECTION_RULES = engine.DETECTION_RULES;
const RULE_PACKS = engine.RULE_PACKS;
const TOTAL_RULES = DETECTION_RULES.length;
const TOTAL_PACKS = RULE_PACKS.length;
const LOG_SCHEMAS = ['Purview UAL', 'Entra Sign-In', 'Entra Audit', 'Defender XDR', 'Graph / Intune'];
const LAST_RULE_ID = DETECTION_RULES[DETECTION_RULES.length - 1].id;
const PACK_LABEL_MAP = new Map(RULE_PACKS.map((p) => [p.id, p.label]));

const config = JSON.parse(fs.readFileSync(path.join(__dirname, 'site.config.json'), 'utf8'));
const BASE_URL = config.baseUrl.replace(/\/+$/, '');
const DONATE_URL = config.donateUrl || 'https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G';
const DEV_NAME = config.developerName || 'Xpert4Cyber';
const DEV_URL = config.developerUrl || 'https://github.com/xpert4cyber';
const OG_IMAGE_URL = `${BASE_URL}/assets/images/og-cover.png`;
const LOGO_PNG_URL = `${BASE_URL}/assets/images/logo-512.png`;
const ORG_ID = `${BASE_URL}/#org`;
const WEBSITE_ID = `${BASE_URL}/#website`;

const RAW_POSTS = [
  ...PILLAR_1_POSTS, ...PILLAR_1_EXT_A, ...PILLAR_1_EXT_B,
  ...PILLAR_2_POSTS, ...PILLAR_2_EXT_A, ...PILLAR_2_EXT_B,
  ...PILLAR_3_POSTS, ...PILLAR_3_EXT_A, ...PILLAR_3_EXT_B, ...PILLAR_3_EXT_C,
  ...PILLAR_4_POSTS, ...PILLAR_4_EXT_A, ...PILLAR_4_EXT_B,
  ...PILLAR_5_POSTS, ...PILLAR_5_EXT_A, ...PILLAR_5_EXT_B,
  ...PILLAR_6_A, ...PILLAR_6_B,
  ...PILLAR_7_A, ...PILLAR_7_B,
  ...PILLAR_8_A, ...PILLAR_8_B,
  ...PILLAR_9_A, ...PILLAR_9_B,
  ...PILLAR_10_A, ...PILLAR_10_B
];

// Normalize metadata overrides (keeps original 50 slugs & body copy untouched while optimizing SERP lengths)
const ALL_POSTS = RAW_POSTS.map((raw) => {
  const ov = EXISTING_SEO_OVERRIDES[raw.slug];
  const pillarMeta = PILLAR_MAP.get(raw.pillar);
  const seoTitle = (ov && ov.seoTitle) || raw.seoTitle || raw.title;
  const description = String((ov && ov.description) || raw.description || '').replace(/`/g, '');
  return {
    ...raw,
    pillarLabel: (pillarMeta && pillarMeta.label) || raw.pillarLabel,
    seoTitle,
    description
  };
});

const POST_BY_SLUG = new Map(ALL_POSTS.map((p) => [p.slug, p]));
const POSTS_BY_PILLAR = new Map();
for (const p of PILLARS) POSTS_BY_PILLAR.set(p.id, []);
for (const post of ALL_POSTS) {
  if (!POSTS_BY_PILLAR.has(post.pillar)) {
    throw new Error(`Unknown pillar "${post.pillar}" on post "${post.slug}"`);
  }
  POSTS_BY_PILLAR.get(post.pillar).push(post);
}

const TOTAL_GUIDES = ALL_POSTS.length;

const STOPWORDS = new Set(['the', 'and', 'for', 'with', 'how', 'from', 'that', 'this', 'into', 'your', 'about', 'what', 'when', 'why', 'using', 'guide', 'audit', 'log', 'logs', 'm365', 'microsoft', 'entra', 'forensics', 'hunting', 'detection', 'analysis', 'investigation', 'triage', 'playbook']);

function esc(str) {
  return String(str === null || str === undefined ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escRich(str) {
  return esc(str)
    .replace(/`([^`\n]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
}

function truncateWord(str, maxLen) {
  const s = String(str || '').trim();
  if (s.length <= maxLen) return s;
  const cut = s.slice(0, maxLen);
  const lastSpace = cut.lastIndexOf(' ');
  return (lastSpace > maxLen * 0.5 ? cut.slice(0, lastSpace) : cut).trim() + '…';
}

function writeOut(relPath, content) {
  const full = path.join(ROOT_DIR, relPath);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content, 'utf8');
}

function homeHref(prefix) {
  return prefix || './';
}

function tokenizeKeywords(text) {
  return new Set(
    String(text || '')
      .toLowerCase()
      .split(/[^a-z0-9.]+/)
      .filter((t) => t.length >= 3 && !STOPWORDS.has(t))
  );
}

function extractMitreIds(mitreStr) {
  const matches = String(mitreStr || '').match(/\bT\d{4}(?:\.\d{3})?\b/g);
  return matches ? Array.from(new Set(matches)) : [];
}

function mitreUrl(id) {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}

function estimateArticleWords(post) {
  const chunks = [
    post.title,
    post.directAnswer,
    ...(Array.isArray(post.intro) ? post.intro : [post.intro || '']),
    ...(Array.isArray(post.deepDive) ? post.deepDive : [post.deepDive || '']),
    ...(Array.isArray(post.scenario) ? post.scenario : [post.scenario || '']),
    ...(post.fieldTable || []).flat(),
    post.comparisonTitle || '',
    ...(post.comparisonRows || []).flat(),
    post.jsonTitle || '',
    post.jsonSample || '',
    ...(Array.isArray(post.jsonWalkthrough) ? post.jsonWalkthrough : [post.jsonWalkthrough || '']),
    post.commandTitle || '',
    post.commandSample || '',
    post.commandOutputSample || '',
    ...(post.triageSteps || []),
    ...(post.verificationChecklist || []),
    ...(Array.isArray(post.pitfalls) ? post.pitfalls : [post.pitfalls || '']),
    ...(post.faqs || []).flatMap((f) => [f.q, f.a])
  ];
  return chunks.join(' ').split(/\s+/).filter(Boolean).length;
}

// Semantic Zero-Orphan Related-Guides Graph (6 links per guide, >= 3 inbound guarantee)
function buildRelatedGraph(posts) {
  const RELATED_COUNT = 6;
  const meta = posts.map((p) => ({
    post: p,
    slug: p.slug,
    pillar: p.pillar,
    tokens: tokenizeKeywords(`${p.primaryKeyword || ''} ${p.title || ''}`),
    mitres: extractMitreIds(p.mitreId),
    mitreParents: extractMitreIds(p.mitreId).map((m) => m.split('.')[0]),
    rules: new Set(p.relatedRules || []),
    explicit: new Set(p.relatedSlugs || [])
  }));

  const relatedMap = new Map();
  const inboundCount = new Map(posts.map((p) => [p.slug, 0]));

  for (let i = 0; i < meta.length; i++) {
    const a = meta[i];
    const scored = [];
    for (let j = 0; j < meta.length; j++) {
      if (i === j) continue;
      const b = meta[j];
      let score = 0;
      if (a.explicit.has(b.slug)) score += 100;
      if (a.pillar === b.pillar) score += 4;
      for (const m of a.mitres) if (b.mitres.includes(m)) score += 7;
      for (const mp of a.mitreParents) if (b.mitreParents.includes(mp)) score += 3;
      for (const r of a.rules) if (b.rules.has(r)) score += 3;
      for (const tok of a.tokens) if (b.tokens.has(tok)) score += 2;
      // Deterministic tiny tie-breaker so links spread across pillar rather than always picking first 6
      const spread = ((i * 7 + j * 13) % 11) * 0.05;
      scored.push({ slug: b.slug, pillar: b.pillar, score: score + spread });
    }
    scored.sort((x, y) => y.score - x.score);

    const picks = [];
    const seen = new Set();
    // Pick up to 4 top same-pillar matches first
    for (const s of scored) {
      if (picks.length >= 4) break;
      if (s.pillar === a.pillar && !seen.has(s.slug)) {
        picks.push(s.slug);
        seen.add(s.slug);
      }
    }
    // Add 1 cross-pillar bridge if scored well
    for (const s of scored) {
      if (picks.length >= 5) break;
      if (s.pillar !== a.pillar && s.score >= 3 && !seen.has(s.slug)) {
        picks.push(s.slug);
        seen.add(s.slug);
      }
    }
    // Fill remaining slots with highest scored overall
    for (const s of scored) {
      if (picks.length >= RELATED_COUNT) break;
      if (!seen.has(s.slug)) {
        picks.push(s.slug);
        seen.add(s.slug);
      }
    }

    relatedMap.set(a.slug, picks);
    for (const slug of picks) inboundCount.set(slug, (inboundCount.get(slug) || 0) + 1);
  }

  // Zero-orphan balancing pass: ensure EVERY guide receives >= 3 inbound contextual article links
  for (const target of posts) {
    const tSlug = target.slug;
    if ((inboundCount.get(tSlug) || 0) >= 3) continue;
    const peers = POSTS_BY_PILLAR.get(target.pillar) || [];
    // Sort donors by having the most replaceable 6th slot (target of slot 6 has high inbound count)
    const donors = peers
      .filter((p) => p.slug !== tSlug && !relatedMap.get(p.slug).includes(tSlug))
      .sort((a, b) => {
        const aLast = relatedMap.get(a.slug)[RELATED_COUNT - 1];
        const bLast = relatedMap.get(b.slug)[RELATED_COUNT - 1];
        return (inboundCount.get(bLast) || 0) - (inboundCount.get(aLast) || 0);
      });

    for (const donor of donors) {
      if ((inboundCount.get(tSlug) || 0) >= 3) break;
      const list = relatedMap.get(donor.slug);
      // Replace the highest-inbound non-explicit slot
      let replaceIdx = -1;
      let maxIn = 4;
      const explicitSet = new Set(donor.relatedSlugs || []);
      for (let k = list.length - 1; k >= 0; k--) {
        const cand = list[k];
        if (explicitSet.has(cand)) continue;
        const cIn = inboundCount.get(cand) || 0;
        if (cIn > maxIn) {
          maxIn = cIn;
          replaceIdx = k;
        }
      }
      if (replaceIdx !== -1) {
        const removed = list[replaceIdx];
        list[replaceIdx] = tSlug;
        inboundCount.set(removed, (inboundCount.get(removed) || 1) - 1);
        inboundCount.set(tSlug, (inboundCount.get(tSlug) || 0) + 1);
      }
    }
  }

  return relatedMap;
}

const RELATED_MAP = buildRelatedGraph(ALL_POSTS);

function orgNode() {
  return {
    '@type': 'Organization',
    '@id': ORG_ID,
    name: config.publisherName,
    url: `${BASE_URL}/`,
    sameAs: [config.githubRepo, DEV_URL],
    logo: {
      '@type': 'ImageObject',
      url: LOGO_PNG_URL,
      width: 512,
      height: 512
    }
  };
}

function websiteNode() {
  return {
    '@type': 'WebSite',
    '@id': WEBSITE_ID,
    name: config.siteName,
    url: `${BASE_URL}/`,
    inLanguage: 'en',
    publisher: { '@id': ORG_ID }
  };
}

function inlineLogoSvg(darkModeText) {
  const accent = darkModeText ? '#0ea5e9' : '#3b82f6';
  return `<svg width="28" height="28" viewBox="0 0 64 64" aria-hidden="true" style="flex-shrink:0">
    <rect x="3" y="3" width="58" height="58" rx="10" fill="#0d131c" stroke="#2c3a4f" stroke-width="2.5"/>
    <path d="M32 11L49 18.5V33C49 43.4 41.8 50.6 32 53.5C22.2 50.6 15 43.4 15 33V18.5L32 11Z" fill="#121a26" stroke="${accent}" stroke-width="2.6"/>
    <path d="M23.5 40.5L32 21L40.5 40.5L32 35.5L23.5 40.5Z" fill="#e6edf3"/>
    <circle cx="32" cy="31.5" r="2.3" fill="#0d131c" stroke="${accent}" stroke-width="1.6"/>
  </svg>`;
}

function renderDonateButton(variant, label = 'Support') {
  return `<a class="donate-btn donate-btn-${variant}" href="${esc(DONATE_URL)}" target="_blank" rel="noopener noreferrer" aria-label="${esc(label)} AuditVane via PayPal (opens in new tab)" title="Support open-source DFIR tooling via PayPal">
          <svg class="donate-heart" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>
          <span>${esc(label)}</span>
        </a>`;
}

function renderHeader(prefix, activeNav) {
  const nav = [
    { key: 'home', label: 'Workbench', href: homeHref(prefix) },
    { key: 'methodology', label: `Rules (${TOTAL_RULES})`, href: `${prefix}methodology/` },
    { key: 'guides', label: `Guides (${TOTAL_GUIDES})`, href: `${prefix}guides/` },
    { key: 'about', label: 'About', href: `${prefix}about/` },
    { key: 'contact', label: 'Contact', href: `${prefix}contact/` }
  ];

  const linksHtml = nav.map((n) => {
    const aria = n.key === activeNav ? ' aria-current="page"' : '';
    return `<a href="${n.href}"${aria}>${n.label}</a>`;
  }).join('\n          ');

  return `<a class="skip-link" href="#main-content">Skip to content</a>
  <header class="site-header">
    <div class="container header-inner">
      <a class="brand-link" href="${homeHref(prefix)}" aria-label="AuditVane Home">
        ${inlineLogoSvg(false)}
        <span class="brand-wordmark">
          <span class="brand-name">Audit<span>Vane</span></span>
          <span class="brand-sub">DFIR · SOC Console</span>
        </span>
      </a>
      <nav id="main-nav" class="main-nav" aria-label="Primary Navigation">
          ${linksHtml}
          ${renderDonateButton('nav', 'Support')}
      </nav>
      <div class="header-actions">
        <span class="zero-pill" title="All CSV and JSON processing stays in browser memory">
          <span class="zero-dot" aria-hidden="true"></span>0 B Uploaded
        </span>
        <button id="theme-toggle" class="btn-icon" type="button" aria-pressed="false" title="Switch to Light Brief Mode">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/></svg>
          <span class="theme-label">Light</span>
        </button>
        <button id="mobile-menu-btn" class="btn-icon mobile-menu-btn" type="button" aria-expanded="false" aria-controls="main-nav" aria-label="Open Navigation Menu">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
        </button>
      </div>
    </div>
  </header>`;
}

function renderFooter(prefix) {
  return `<footer class="site-footer">
    <div class="container">
      <div class="footer-grid">
        <div class="footer-col">
          <a class="brand-link" href="${homeHref(prefix)}" style="margin-bottom:10px;">
            ${inlineLogoSvg(true)}
            <span class="brand-wordmark">
              <span class="brand-name" style="color:#e6edf3;">Audit<span>Vane</span></span>
              <span class="brand-sub" style="color:#6b7e96;">Zero-Upload DFIR + SOC</span>
            </span>
          </a>
          <p style="font-size:0.82rem;color:#94a3b8;max-width:36ch;margin:8px 0 0;">
            Client-side forensics console normalizing ${LOG_SCHEMAS.length} Microsoft telemetry schemas with ${TOTAL_RULES} deterministic ATT&amp;CK rules across ${TOTAL_PACKS} packs and ${TOTAL_GUIDES} playbooks.
          </p>
          <div class="footer-donate-wrap">
            ${renderDonateButton('footer', 'Support via PayPal')}
          </div>
        </div>
        <div class="footer-col">
          <h4>Platform</h4>
          <ul>
            <li><a href="${homeHref(prefix)}">DFIR + SOC Workbench</a></li>
            <li><a href="${prefix}methodology/">${TOTAL_RULES} Detection Rules (${esc(DETECTION_RULES[0].id)}–${esc(LAST_RULE_ID)})</a></li>
            <li><a href="${prefix}guides/">${TOTAL_GUIDES} DFIR Guides Hub</a></li>
            <li><a href="${prefix}author/">Research Team</a></li>
            <li><a href="${prefix}sitemap.xml">XML Sitemap</a></li>
            <li><a href="${prefix}llms.txt">llms.txt Index</a></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>Guide Pillars</h4>
          <ul>
            ${PILLARS.map((p) => `<li><a href="${prefix}guides/${esc(p.id)}/">${esc(p.label)}</a></li>`).join('\n            ')}
          </ul>
        </div>
        <div class="footer-col">
          <h4>Trust &amp; Legal</h4>
          <ul>
            <li><a href="${prefix}about/">About AuditVane</a></li>
            <li><a href="${prefix}editorial-policy/">Editorial Policy</a></li>
            <li><a href="${prefix}privacy-policy/">Privacy Policy</a></li>
            <li><a href="${prefix}terms-of-service/">Terms of Service</a></li>
            <li><a href="${prefix}disclaimer/">Security Disclaimer</a></li>
            <li><a href="${prefix}contact/">Contact &amp; Disclosure</a></li>
          </ul>
        </div>
      </div>
      <div class="footer-bottom">
        <span>&copy; 2026 AuditVane Security Research. Independent open-source project; not affiliated with Microsoft Corporation.</span>
        <span>All log parsing runs 100% locally in browser memory.</span>
      </div>
      <div class="footer-credit">
        <span class="footer-credit-inner">
          <span>Developed by</span>
          <a class="dev-badge-link" href="${esc(DEV_URL)}" target="_blank" rel="noopener noreferrer" aria-label="Developed by ${esc(DEV_NAME)} on GitHub (opens in new tab)" title="Visit ${esc(DEV_NAME)} on GitHub">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55 0-.27-.01-1.17-.02-2.12-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.27-1.68-1.27-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.75 1.18 1.75 1.18 1.02 1.75 2.68 1.24 3.33.95.1-.74.4-1.24.73-1.53-2.55-.29-5.23-1.28-5.23-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .96-.31 3.15 1.18a10.96 10.96 0 0 1 5.74 0c2.19-1.49 3.15-1.18 3.15-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>
            <span>${esc(DEV_NAME)}</span>
          </a>
        </span>
      </div>
    </div>
  </footer>`;
}

function renderHead({ title, description, canonicalUrl, prefix, ogType = 'website', jsonLd = [], extraScripts = '' }) {
  const ldScripts = jsonLd.map((obj) => `<script type="application/ld+json">\n${JSON.stringify(obj, null, 2)}\n</script>`).join('\n  ');
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${esc(title)}</title>
  <meta name="description" content="${esc(description)}">
  <meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
  <link rel="canonical" href="${esc(canonicalUrl)}">
  <link rel="icon" type="image/svg+xml" href="${prefix}assets/images/favicon.svg">
  <link rel="icon" type="image/png" sizes="192x192" href="${prefix}assets/images/favicon-192.png">
  <link rel="apple-touch-icon" sizes="180x180" href="${prefix}assets/images/apple-touch-icon.png">
  <link rel="manifest" href="${prefix}manifest.webmanifest">
  <meta name="theme-color" content="#080c12">
  <meta property="og:type" content="${esc(ogType)}">
  <meta property="og:site_name" content="${esc(config.siteName)}">
  <meta property="og:locale" content="en_US">
  <meta property="og:title" content="${esc(title)}">
  <meta property="og:description" content="${esc(description)}">
  <meta property="og:url" content="${esc(canonicalUrl)}">
  <meta property="og:image" content="${OG_IMAGE_URL}">
  <meta property="og:image:type" content="image/png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta property="og:image:alt" content="AuditVane client-side M365 Unified Audit Log and Entra Sign-In forensics workbench">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="${esc(title)}">
  <meta name="twitter:description" content="${esc(description)}">
  <meta name="twitter:image" content="${OG_IMAGE_URL}">
  <link rel="stylesheet" href="${prefix}assets/css/styles.css">
  ${ldScripts}
  ${extraScripts}
</head>`;
}

function renderScrollTopButton() {
  return `<button id="scroll-top-btn" class="scroll-top-btn" type="button" aria-label="Scroll back to top (0%)" title="Back to top">
    <svg class="scroll-top-ring" viewBox="0 0 56 56" width="56" height="56" aria-hidden="true">
      <defs>
        <linearGradient id="av-scroll-grad" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop class="scroll-grad-start" offset="0%" stop-color="#0284c7"/>
          <stop class="scroll-grad-end" offset="100%" stop-color="#0f766e"/>
        </linearGradient>
      </defs>
      <circle class="scroll-top-track" cx="28" cy="28" r="24" fill="none" stroke-width="3.5"/>
      <circle class="scroll-top-progress" cx="28" cy="28" r="24" fill="none" stroke="url(#av-scroll-grad)" stroke-width="3.5" stroke-linecap="round"/>
    </svg>
    <span class="scroll-top-center" aria-hidden="true">
      <svg class="scroll-top-arrow" width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8 13V3M3.5 7.5L8 3l4.5 4.5"/></svg>
      <span id="scroll-top-pct" class="scroll-top-pct">0%</span>
    </span>
  </button>`;
}

function wrapPage(opts, bodyContent) {
  return `${renderHead(opts)}
<body>
  ${renderHeader(opts.prefix, opts.activeNav)}
  <main id="main-content">
    ${bodyContent}
  </main>
  ${renderFooter(opts.prefix)}
  ${renderScrollTopButton()}
  <script src="${opts.prefix}assets/js/site.js" defer></script>
  ${opts.pageScripts || ''}
</body>
</html>`;
}

const PILLAR_ICON_SVGS = {
  'purview-ual': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/><path d="M4 11.5v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/></svg>`,
  'bec-exchange': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/><circle cx="18.5" cy="6.5" r="2.2" fill="currentColor" stroke="none"/></svg>`,
  'entra-aitm': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3.5V12c0 4.8-3.4 8-8 9-4.6-1-8-4.2-8-9V6.5L12 3z"/><path d="M9.5 12h5M12 9.5v5"/></svg>`,
  'oauth-identity': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="15" r="4"/><path d="M11 12l8.5-8.5M16 7l2.5 2.5M13.5 9.5l2 2"/></svg>`,
  'sharepoint-soc': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/><path d="M12 16v-5m0 0l-2.5 2.5M12 11l2.5 2.5"/></svg>`,
  'entra-roles-pim': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/></svg>`,
  'purview-dlp-compliance': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.4" fill="currentColor" stroke="none"/></svg>`,
  'defender-xdr-kql': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7.5 9.5L10.5 12l-3 2.5M12.5 14.5h4"/></svg>`,
  'power-platform-intune': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M14 17.5h7M17.5 14v7"/></svg>`,
  'mitre-ir-playbooks': `<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/></svg>`
};

const PILLAR_TELEMETRY_TAGS = {
  'purview-ual': ['AuditData', 'RecordType'],
  'bec-exchange': ['InboxRule', 'MailItemsAccessed'],
  'entra-aitm': ['AADSTS', 'SessionId'],
  'oauth-identity': ['OAuth2Grant', 'ServicePrincipal'],
  'sharepoint-soc': ['FileDownloaded', 'Teams'],
  'entra-roles-pim': ['RoleAssign', 'PIM'],
  'purview-dlp-compliance': ['DLP', 'eDiscovery'],
  'defender-xdr-kql': ['EmailEvents', 'KQL'],
  'power-platform-intune': ['Copilot', 'Intune'],
  'mitre-ir-playbooks': ['AV-001–108', 'ATT&CK']
};

function renderPillarDistributionSvg() {
  const total = Math.max(1, TOTAL_GUIDES);
  const w = 1200;
  const gap = 3;
  const usable = w - gap * (PILLARS.length - 1);
  let x = 0;
  const segs = PILLARS.map((p) => {
    const count = (POSTS_BY_PILLAR.get(p.id) || []).length;
    const sw = Math.max(24, Math.round((count / total) * usable));
    const rect = `<g><title>${esc(p.label)}: ${count} guides (${Math.round((count / total) * 100)}%)</title><rect x="${x}" y="0" width="${sw}" height="10" rx="2" fill="${esc(p.accent)}" opacity="0.9"/></g>`;
    x += sw + gap;
    return rect;
  }).join('');
  return `<div class="pillar-dist-bar">
        <div class="pillar-dist-meta">
          <span class="mono"><strong>${TOTAL_GUIDES}</strong> Published Playbooks Across <strong>${PILLARS.length}</strong> Pillars</span>
          <span class="mono" style="color:var(--clean);">0 Orphan Guides · Min 3 Inbound Links</span>
        </div>
        <svg class="pillar-dist-svg" viewBox="0 0 ${Math.max(w, x)} 10" preserveAspectRatio="none" role="img" aria-label="Proportional distribution of ${TOTAL_GUIDES} guides across ${PILLARS.length} forensic pillars">${segs}</svg>
      </div>`;
}

function renderPillarHubGrid(linkPrefix, headingTag = 'h3') {
  const maxCount = Math.max(1, ...PILLARS.map((p) => (POSTS_BY_PILLAR.get(p.id) || []).length));
  return `<div class="pillar-hub-grid" aria-label="Topic Pillar Hubs">
        ${PILLARS.map((p, idx) => {
          const count = (POSTS_BY_PILLAR.get(p.id) || []).length;
          const pct = Math.max(18, Math.round((count / maxCount) * 100));
          const num = String(idx + 1).padStart(2, '0');
          const icon = PILLAR_ICON_SVGS[p.id] || PILLAR_ICON_SVGS['purview-ual'];
          const chips = PILLAR_TELEMETRY_TAGS[p.id] || [];
          return `
        <article class="pillar-hub-card" style="--pillar-accent:${esc(p.accent)};">
          <svg class="pillar-card-grid-bg" viewBox="0 0 96 64" aria-hidden="true">
            <path d="M24 0v64M48 0v64M72 0v64M0 24h96M0 48h96" stroke="currentColor" stroke-width="0.6" opacity="0.14"/>
          </svg>
          <div class="pillar-card-head">
            <span class="pillar-icon-box" aria-hidden="true">${icon}</span>
            <div class="pillar-card-titles">
              <div class="pillar-card-eyebrow">
                <span class="mono">PILLAR ${num}</span>
                <span class="pillar-count-pill">${count} Guides</span>
              </div>
              <${headingTag}><a href="${esc(linkPrefix + p.id)}/">${esc(p.label)}</a></${headingTag}>
            </div>
          </div>
          <p>${esc(p.description)}</p>
          <div class="pillar-card-meter">
            <svg viewBox="0 0 180 6" preserveAspectRatio="none" aria-hidden="true">
              <rect x="0" y="0" width="180" height="6" rx="1.5" fill="var(--surface-alt)"/>
              <rect x="0" y="0" width="${Math.round((pct / 100) * 180)}" height="6" rx="1.5" fill="${esc(p.accent)}"/>
            </svg>
            <span class="mono">${Math.round((count / TOTAL_GUIDES) * 100)}%</span>
          </div>
          <div class="pillar-card-foot">
            <div class="pillar-card-chips">${chips.map((c) => `<span>${esc(c)}</span>`).join('')}</div>
            <a class="pillar-open-link" href="${esc(linkPrefix + p.id)}/">Explore <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8h10M9 4l4 4-4 4"/></svg></a>
          </div>
        </article>`;
        }).join('')}
      </div>`;
}

function buildHomePage() {
  const featuredSlugs = [
    'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
    'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
    'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
    'entra-role-global-administrator-forensics',
    'defender-emailevents-phishing-bec-kql',
    'copilotinteraction-purview-audit-logs'
  ];
  const featuredGuides = featuredSlugs.map((s) => POST_BY_SLUG.get(s)).filter(Boolean);
  while (featuredGuides.length < 6 && ALL_POSTS[featuredGuides.length]) {
    featuredGuides.push(ALL_POSTS[featuredGuides.length]);
  }

  const graphLd = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'WebApplication',
        '@id': `${BASE_URL}/#app`,
        name: 'AuditVane',
        url: `${BASE_URL}/`,
        applicationCategory: 'SecurityApplication',
        operatingSystem: 'Any (Browser-Based)',
        browserRequirements: 'Requires JavaScript and Web Workers',
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        description: `Zero-upload DFIR and SOC browser workbench normalizing ${LOG_SCHEMAS.length} Microsoft telemetry schemas, evaluating ${TOTAL_RULES} deterministic ATT&CK rules across ${TOTAL_PACKS} packs, and linking ${TOTAL_GUIDES} technical playbooks.`,
        publisher: { '@id': ORG_ID },
        isPartOf: { '@id': WEBSITE_ID }
      }
    ]
  };

  const renderSeverityBarsSvg = (severities) => {
    const n = severities.length;
    const gap = 3;
    const w = Math.floor((184 - gap * (n - 1)) / n);
    const rects = severities.map((sev, idx) => {
      const fill = sev === 'critical' ? '#ef4444' : (sev === 'high' ? '#f59e0b' : '#3b82f6');
      const h = sev === 'critical' ? 12 : 8;
      const y = 13 - h;
      const x = idx * (w + gap);
      return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="1.5" fill="${fill}" opacity="${sev === 'critical' ? '0.95' : '0.8'}"/>`;
    }).join('');
    return `<svg class="preset-spark" viewBox="0 0 184 14" preserveAspectRatio="none" aria-hidden="true">${rects}</svg>`;
  };

  const presetMeta = [
    {
      key: 'bec', idx: '01', sevCls: 'critical', badge: '3 crit', title: 'BEC Inbox Rule',
      meta: 'Purview UAL · 7 ev · 6 rules', tags: ['AV-001', 'AV-002', 'AV-007', '+3'],
      sevs: ['critical', 'high', 'high', 'critical', 'high', 'high', 'critical'],
      icon: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="5" width="15" height="11" rx="2"/><path d="M2.5 7l7.5 5 7.5-5"/><path d="M15 16l4 4m0-4l-4 4" stroke="#ef4444" stroke-width="2"/><circle cx="19" cy="6" r="2.2" fill="#ef4444" stroke="none"/></svg>`
    },
    {
      key: 'aitm', idx: '02', sevCls: 'critical', badge: '6 crit', title: 'AiTM & Rogue MFA',
      meta: 'Entra Logs · 6 ev · 9 rules', tags: ['AV-003', 'AV-004', 'AV-044', '+6'],
      sevs: ['critical', 'critical', 'critical', 'critical', 'critical', 'critical'],
      icon: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="4.5" cy="12" r="2.2"/><circle cx="19.5" cy="12" r="2.2"/><path d="M7 12h2.5M14.5 12H17" stroke-dasharray="2 2"/><rect x="9.5" y="8.5" width="5" height="7" rx="1" stroke="#ef4444" fill="rgba(239,68,68,0.16)"/><path d="M12 4.5v2M12 17.5v2" stroke="#f59e0b"/></svg>`
    },
    {
      key: 'exfil', idx: '03', sevCls: 'high', badge: '2 crit', title: 'SP Exfil & Role Priv',
      meta: 'Purview UAL · 6 ev · 3 rules', tags: ['AV-010', 'AV-011', 'AV-029'],
      sevs: ['high', 'high', 'high', 'high', 'critical', 'critical'],
      icon: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z"/><path d="M12 15V9.5m0 0l-2.8 2.8M12 9.5l2.8 2.8" stroke="#f59e0b" stroke-width="2"/></svg>`
    },
    {
      key: 'xdr', idx: '04', sevCls: 'critical', badge: '6 crit', title: 'XDR, Graph & Intune',
      meta: 'XDR + Graph · 8 ev · 10 rules', tags: ['AV-091', 'AV-101', 'AV-103', '+7'],
      sevs: ['critical', 'critical', 'critical', 'critical', 'high', 'critical', 'high', 'critical'],
      icon: `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="4.5" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="18" r="2"/><path d="M10.8 6.2L6.2 16.2M13.2 6.2l4.6 10M7.2 18h9.6" stroke-opacity="0.75"/><circle cx="12" cy="13" r="2.6" stroke="#0ea5e9" fill="rgba(14,165,233,0.2)"/></svg>`
    }
  ];

  const presetCardsHtml = presetMeta.map((p) => {
    const isDefault = p.key === 'bec';
    return `<button class="preset-card sev-left-${p.sevCls}${isDefault ? ' is-active' : ''}" type="button" data-sample-key="${p.key}" aria-pressed="${isDefault ? 'true' : 'false'}">
              <svg class="preset-bg-grid" viewBox="0 0 120 72" aria-hidden="true">
                <path d="M24 0v72M48 0v72M72 0v72M96 0v72M0 24h120M0 48h120" stroke="currentColor" stroke-width="0.6" opacity="0.16"/>
                <rect x="94" y="2" width="24" height="20" fill="currentColor" opacity="0.06"/>
              </svg>
              <div class="preset-head">
                <span class="preset-svg-icon preset-icon-${p.sevCls}">${p.icon}</span>
                <div class="preset-heading">
                  <div class="preset-card-top">
                    <span class="preset-idx">SCENARIO ${p.idx}</span>
                    <span class="sev-badge ${p.sevCls}">${p.badge}</span>
                  </div>
                  <div class="preset-name">${esc(p.title)}</div>
                </div>
              </div>
              <div class="preset-meta">${esc(p.meta)}</div>
              <div class="preset-spark-wrap">
                <span class="preset-spark-label">Event Sev</span>
                ${renderSeverityBarsSvg(p.sevs)}
              </div>
              <div class="preset-foot">
                <div class="preset-tags">${p.tags.map((t) => `<span>${esc(t)}</span>`).join('')}</div>
                <span class="preset-btn-state">
                  <span class="preset-state-idle">Load <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8h10M9 4l4 4-4 4"/></svg></span>
                  <span class="preset-state-on"><svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 5"/></svg> Active</span>
                </span>
              </div>
            </button>`;
  }).join('\n            ');

  const heroPipelineSvg = `<svg class="hero-pipeline-svg" viewBox="0 0 560 212" width="560" height="212" role="img" aria-label="Animated architecture diagram showing 5 normalized Microsoft log schemas flowing into the local AuditVane 108-rule browser engine with zero network egress and exporting CSV, KQL, and Markdown evidence">
    <defs>
      <clipPath id="hero-core-clip">
        <rect x="224" y="48" width="114" height="104" rx="4"/>
      </clipPath>
    </defs>

    <!-- Subtle drafting background lines -->
    <g stroke="#1e293b" stroke-width="0.8" opacity="0.55">
      <line x1="0" y1="52" x2="560" y2="52"/><line x1="0" y1="100" x2="560" y2="100"/><line x1="0" y1="148" x2="560" y2="148"/>
      <line x1="140" y1="0" x2="140" y2="212"/><line x1="280" y1="0" x2="280" y2="212"/><line x1="420" y1="0" x2="420" y2="212"/>
    </g>

    <!-- Calibration orbit ring -->
    <g class="hero-orbit-ring">
      <circle cx="281" cy="100" r="65" fill="none" stroke="#38bdf8" stroke-width="1" stroke-dasharray="5 9" opacity="0.34"/>
      <circle cx="281" cy="35" r="2.2" fill="#0ea5e9" opacity="0.85"/>
      <circle cx="281" cy="165" r="2" fill="#14b8a6" opacity="0.75"/>
    </g>

    <!-- Data bus paths (Inputs -> Core) -->
    <g fill="none" stroke-width="1.35">
      <path id="hp-in-1" class="hero-flow-line" d="M154,32 C188,32 188,100 224,100" stroke="#3b82f6" opacity="0.8"/>
      <path id="hp-in-2" class="hero-flow-line" d="M154,66 C188,66 188,100 224,100" stroke="#0ea5e9" opacity="0.8"/>
      <path id="hp-in-3" class="hero-flow-line" d="M154,100 L224,100" stroke="#14b8a6" opacity="0.85"/>
      <path id="hp-in-4" class="hero-flow-line" d="M154,134 C188,134 188,100 224,100" stroke="#f59e0b" opacity="0.8"/>
      <path id="hp-in-5" class="hero-flow-line" d="M154,168 C188,168 188,100 224,100" stroke="#94a3b8" opacity="0.75"/>
    </g>

    <!-- Data bus paths (Core -> Outputs) -->
    <g fill="none" stroke-width="1.45">
      <path id="hp-out-1" class="hero-flow-line" d="M338,100 C372,100 372,52 404,52" stroke="#f59e0b" opacity="0.88"/>
      <path id="hp-out-2" class="hero-flow-line" d="M338,100 L404,100" stroke="#3b82f6" opacity="0.88"/>
      <path id="hp-out-3" class="hero-flow-line" d="M338,100 C372,100 372,148 404,148" stroke="#10b981" opacity="0.9"/>
    </g>

    <!-- Traveling telemetry packet dots -->
    <g class="hero-packets">
      <circle r="2.5" fill="#60a5fa"><animateMotion dur="2.6s" begin="0s" repeatCount="indefinite" path="M154,32 C188,32 188,100 224,100"/></circle>
      <circle r="2.5" fill="#38bdf8"><animateMotion dur="2.6s" begin="0.5s" repeatCount="indefinite" path="M154,66 C188,66 188,100 224,100"/></circle>
      <circle r="2.5" fill="#2dd4bf"><animateMotion dur="2.4s" begin="1.0s" repeatCount="indefinite" path="M154,100 L224,100"/></circle>
      <circle r="2.5" fill="#fbbf24"><animateMotion dur="2.6s" begin="1.4s" repeatCount="indefinite" path="M154,134 C188,134 188,100 224,100"/></circle>
      <circle r="2.5" fill="#cbd5e1"><animateMotion dur="2.8s" begin="1.9s" repeatCount="indefinite" path="M154,168 C188,168 188,100 224,100"/></circle>
      <circle r="2.6" fill="#fbbf24"><animateMotion dur="2.2s" begin="0.3s" repeatCount="indefinite" path="M338,100 C372,100 372,52 404,52"/></circle>
      <circle r="2.6" fill="#60a5fa"><animateMotion dur="2.2s" begin="0.9s" repeatCount="indefinite" path="M338,100 L404,100"/></circle>
      <circle r="2.6" fill="#34d399"><animateMotion dur="2.2s" begin="1.5s" repeatCount="indefinite" path="M338,100 C372,100 372,148 404,148"/></circle>
    </g>

    <!-- 5 Input Schema Nodes -->
    <g font-family="ui-monospace, Consolas, Menlo, monospace" font-size="9.8" font-weight="700">
      <rect x="12" y="18" width="142" height="28" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="12" y="18" width="3" height="28" rx="1" fill="#3b82f6"/>
      <text x="23" y="35.5" fill="#e6edf3">1. Purview UAL</text>

      <rect x="12" y="52" width="142" height="28" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="12" y="52" width="3" height="28" rx="1" fill="#0ea5e9"/>
      <text x="23" y="69.5" fill="#e6edf3">2. Entra Sign-In</text>

      <rect x="12" y="86" width="142" height="28" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="12" y="86" width="3" height="28" rx="1" fill="#14b8a6"/>
      <text x="23" y="103.5" fill="#e6edf3">3. Entra Audit</text>

      <rect x="12" y="120" width="142" height="28" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="12" y="120" width="3" height="28" rx="1" fill="#f59e0b"/>
      <text x="23" y="137.5" fill="#e6edf3">4. Defender XDR</text>

      <rect x="12" y="154" width="142" height="28" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="12" y="154" width="3" height="28" rx="1" fill="#94a3b8"/>
      <text x="23" y="171.5" fill="#e6edf3">5. Graph / Intune</text>
    </g>

    <!-- Local Engine Core -->
    <rect x="224" y="48" width="114" height="104" rx="4" fill="#111926" stroke="#3b82f6" stroke-width="1.6"/>
    <g clip-path="url(#hero-core-clip)">
      <rect class="hero-scan-bar" x="224" y="48" width="114" height="18" fill="#0ea5e9" opacity="0.14"/>
    </g>
    <path d="M281 59 L294 64.5 V75.5 C294 83.2 288.4 88.6 281 91 C273.6 88.6 268 83.2 268 75.5 V64.5 L281 59 Z" fill="#0d131c" stroke="#0ea5e9" stroke-width="1.5"/>
    <path d="M275.5 81 L281 67.5 L286.5 81 L281 77.6 L275.5 81 Z" fill="#e6edf3"/>
    <g font-family="ui-monospace, Consolas, Menlo, monospace" text-anchor="middle">
      <text x="281" y="108" font-size="9.2" font-weight="700" fill="#0ea5e9" letter-spacing="0.7">WEB WORKER</text>
      <text x="281" y="124" font-size="11.5" font-weight="700" fill="#e6edf3">${TOTAL_RULES} RULES</text>
      <rect x="242" y="131" width="78" height="14" rx="2" fill="rgba(16,185,129,0.14)" stroke="#10b981" stroke-width="0.8"/>
      <text x="281" y="141" font-size="7.6" font-weight="700" fill="#34d399">LOCAL RAM</text>
    </g>

    <!-- 3 SOC Output Nodes -->
    <g font-family="ui-monospace, Consolas, Menlo, monospace">
      <rect x="404" y="31" width="144" height="42" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="404" y="31" width="3" height="42" rx="1" fill="#f59e0b"/>
      <text x="415" y="49" font-size="9.2" font-weight="700" fill="#fbbf24">CORRELATE</text>
      <text x="415" y="64" font-size="8.8" fill="#94a3b8">Session · IP · UA</text>

      <rect x="404" y="79" width="144" height="42" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="404" y="79" width="3" height="42" rx="1" fill="#3b82f6"/>
      <text x="415" y="97" font-size="9.2" font-weight="700" fill="#60a5fa">ATT&amp;CK MAP</text>
      <text x="415" y="112" font-size="8.8" fill="#94a3b8">${TOTAL_PACKS} Packs · T-IDs</text>

      <rect x="404" y="127" width="144" height="42" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="404" y="127" width="3" height="42" rx="1" fill="#10b981"/>
      <text x="415" y="145" font-size="9.2" font-weight="700" fill="#34d399">EVIDENCE OUT</text>
      <text x="415" y="160" font-size="8.8" fill="#94a3b8">CSV · IOC · KQL · MD</text>
    </g>

    <line x1="12" y1="191" x2="548" y2="191" stroke="#1e293b" stroke-width="1"/>
    <text x="280" y="204" text-anchor="middle" font-family="ui-monospace, Consolas, Menlo, monospace" font-size="8.3" fill="#6b7e96" letter-spacing="0.8">UTC NORMALIZED  ·  SHA-256 LOCAL DIGEST  ·  ZERO SERVER UPLOADS</text>
  </svg>`;

  const body = `
  <section class="ops-hero">
    <div class="container ops-hero-grid">
      <div class="hero-copy">
        <div class="hero-badge">Local Browser DFIR + SOC Triage Console · Zero Telemetry Uploaded</div>
        <h1 class="hero-title">Microsoft 365, Entra ID, <span class="accent">Defender XDR &amp; Graph</span> Log Workbench</h1>
        <p class="hero-lead">
          Drop raw Purview UAL CSVs, Entra Sign-In/Audit JSON, Defender XDR exports, or Graph/Intune logs to flatten nested schemas, correlate UTC timelines, evaluate ${TOTAL_RULES} deterministic ATT&amp;CK rules across ${TOTAL_PACKS} packs, and export formula-safe CSV, IOCs, KQL hunting packs, and Markdown reports in memory.
        </p>
        <div class="hero-actions">
          <a class="btn-primary hero-btn" href="#workbench">Launch Workbench</a>
          <button class="btn-secondary hero-btn" type="button" data-sample-key="xdr">Load XDR + Graph Preset</button>
          <a class="btn-ghost hero-btn" href="methodology/">Browse ${TOTAL_RULES} Rules &rarr;</a>
        </div>
        <div class="hero-metrics">
          <span><strong>0 Bytes</strong> Uploaded</span>
          <span><strong>${TOTAL_RULES} Rules</strong> ATT&amp;CK Mapped</span>
          <span><strong>${LOG_SCHEMAS.length} Schemas</strong> Multi-Merge</span>
          <span><strong>${TOTAL_GUIDES} Guides</strong> ${PILLARS.length} Pillars</span>
        </div>
      </div>
      <div class="ops-spec-card ops-visual-card" aria-label="Live Telemetry Pipeline and Engine Specifications">
        <div class="ops-spec-head">
          <span>Telemetry Pipeline Architecture</span>
          <span class="hero-live-status"><span class="hero-live-dot" aria-hidden="true"></span>0 B Egress</span>
        </div>
        <div class="hero-svg-stage">
          ${heroPipelineSvg}
        </div>
        <div class="ops-spec-grid">
          <div class="ops-spec-cell"><div class="ops-spec-label">Detection Rules</div><div class="ops-spec-val">${TOTAL_RULES}</div></div>
          <div class="ops-spec-cell"><div class="ops-spec-label">Rule Packs</div><div class="ops-spec-val">${TOTAL_PACKS}</div></div>
          <div class="ops-spec-cell"><div class="ops-spec-label">Log Schemas</div><div class="ops-spec-val">${LOG_SCHEMAS.length}</div></div>
          <div class="ops-spec-cell"><div class="ops-spec-label">Network Egress</div><div class="ops-spec-val">0 B</div></div>
          <div class="ops-spec-cell"><div class="ops-spec-label">Integrity</div><div class="ops-spec-val">SHA-256</div></div>
          <div class="ops-spec-cell"><div class="ops-spec-label">DFIR Guides</div><div class="ops-spec-val">${TOTAL_GUIDES}</div></div>
        </div>
      </div>
    </div>
  </section>

  <section id="workbench" class="workbench-section">
    <div class="container">
      <div class="wb-shell">
        <div class="workbench-topbar">
          <div class="preset-head-row">
            <div class="preset-title-group">
              <span class="sample-label">Incident Scenario Presets</span>
              <span class="preset-subtitle">Load sanitized telemetry locally to test correlations &amp; exports immediately</span>
            </div>
            <span id="parse-status" class="parse-status">Initializing local parser...</span>
          </div>
          <div class="sample-bar preset-grid" role="group" aria-label="Sample incident scenarios">
            ${presetCardsHtml}
          </div>
        </div>

        <div class="dropzone-wrap">
          <div class="ingest-grid">
            <div id="log-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Drop Purview UAL CSV, Entra JSON, Defender XDR, or Graph/Intune log files">
              <div class="dropzone-icon-box" aria-hidden="true">
                <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
              </div>
              <div class="dropzone-copy">
                <h2>Drop Log Files Here or Select From Disk</h2>
                <p>Multi-file UTC merge with RFC 4180 <code>AuditData</code> JSON flattening inside a local Web Worker.</p>
                <div class="dropzone-cta-row">
                  <label id="btn-select-files" for="log-file-input" class="btn-upload-primary">
                    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="12" y1="18" x2="12" y2="12"/><polyline points="9 15 12 12 15 15"/></svg>
                    <span>Select Local Log Files</span>
                  </label>
                  <span class="dropzone-or">or drag &amp; drop multiple files anywhere in this box</span>
                </div>
                <div class="dropzone-formats">
                  <span class="ext-chip">.CSV</span>
                  <span class="ext-chip">.JSON</span>
                  <span class="ext-chip">.JSONL</span>
                  <span class="ext-chip">.TXT</span>
                  <span class="ext-chip">.LOG</span>
                  <span class="dropzone-trust">SHA-256 local digest · 0 bytes uploaded</span>
                </div>
              </div>
            </div>

            <aside class="ingest-side" aria-label="Supported Telemetry Schemas">
              <div class="ingest-side-head">
                <span>Normalized Schemas</span>
                <span class="mono" style="color:var(--clean);">5 Ready</span>
              </div>
              <ul class="ingest-schema-list">
                <li><strong>Purview UAL</strong><span>AuditData CSV / JSON</span></li>
                <li><strong>Entra Sign-In</strong><span>Interactive / AADSTS</span></li>
                <li><strong>Entra Audit</strong><span>Directory &amp; OAuth</span></li>
                <li><strong>Defender XDR</strong><span>Email, URL &amp; Attach</span></li>
                <li><strong>Graph / Intune</strong><span>Activity &amp; MDM</span></li>
              </ul>
              <div class="ingest-side-foot">Runs 100% in browser RAM. Confidential &amp; NDA exports never leave this device.</div>
            </aside>
          </div>
          <input id="log-file-input" class="sr-file-input" type="file" multiple aria-label="Select local M365, Entra, Defender XDR, or Graph log files">

          <details class="paste-panel">
            <summary>Paste raw CSV / AuditData JSON / Entra / Defender XDR / Graph JSONL snippet</summary>
            <label for="paste-log-input" class="skip-link">Paste M365 or Entra logs</label>
            <textarea id="paste-log-input" placeholder="Paste Purview UAL CSV rows, AuditData JSON, Entra Sign-In/Audit JSON, Defender XDR EmailEvents, or Graph activity logs..."></textarea>
            <div class="paste-actions">
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button id="btn-parse-paste" class="btn-primary" type="button">Analyze Snippet</button>
                <button id="btn-clear-workbench" class="btn-ghost" type="button">Clear Workspace</button>
              </div>
              <span class="sub-line">Exports automatically sanitize spreadsheet formula prefixes (=, +, -, @, tab, CR).</span>
            </div>
          </details>
        </div>

        <div id="workbench-results">
          <div class="meta-strip">
            <div class="meta-strip-left">
              <span class="meta-chip" id="evidence-sha256">SHA-256: local</span>
              <span class="meta-chip">Rules Active: <strong id="active-rules-count">${TOTAL_RULES}/${TOTAL_RULES}</strong></span>
              <div id="schema-pills" style="display:inline-flex;flex-wrap:wrap;gap:6px;"></div>
            </div>
            <div class="meta-strip-right">
              <label class="defang-toggle" for="toggle-defang">
                <input id="toggle-defang" type="checkbox">
                <span>Defang IOCs [.]</span>
              </label>
            </div>
          </div>

          <div class="kpi-strip">
            <div class="kpi-cell"><div class="kpi-label">Events Parsed</div><div id="kpi-total" class="kpi-value">0</div></div>
            <div class="kpi-cell"><div class="kpi-label">Flattened Keys</div><div id="kpi-keys" class="kpi-value">0</div></div>
            <div class="kpi-cell"><div class="kpi-label">Unique Actors</div><div id="kpi-actors" class="kpi-value">0</div></div>
            <div class="kpi-cell"><div class="kpi-label">Unique IPs</div><div id="kpi-ips" class="kpi-value">0</div></div>
            <div class="kpi-cell"><div class="kpi-label">Critical Hits</div><div id="kpi-critical" class="kpi-value is-critical">0</div></div>
            <div class="kpi-cell"><div class="kpi-label">Rules Fired</div><div id="kpi-rules" class="kpi-value is-high">0/${TOTAL_RULES}</div></div>
          </div>

          <div class="analytics-3">
            <div class="analytics-pane">
              <h3>Event Timeline (UTC) <span style="font-weight:500;text-transform:none;">Red: Crit · Amber: Flagged · Blue: Clean</span></h3>
              <div id="timeline-chart"></div>
            </div>
            <div class="analytics-pane">
              <h3>Top Client IPs</h3>
              <div id="ip-chart"></div>
            </div>
            <div class="analytics-pane">
              <h3>Top ATT&amp;CK Tactics</h3>
              <div id="tactic-chart"></div>
            </div>
          </div>

          <div class="wb-tabs" role="tablist" aria-label="Workbench Views">
            <button type="button" class="wb-tab is-active" role="tab" aria-selected="true" data-wb-tab="detections">Detections <span id="tab-count-detections" class="wb-tab-badge">0</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="events">Events <span id="tab-count-events" class="wb-tab-badge">0</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="iocs">IOCs <span id="tab-count-iocs" class="wb-tab-badge">0</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="packs">Rule Packs <span class="wb-tab-badge">${TOTAL_RULES}</span></button>
          </div>

          <div class="wb-pane" data-wb-pane="detections">
            <div class="pane-toolbar">
              <div id="finding-pack-filters" class="pack-filter-bar"></div>
              <a href="methodology/" class="row-link">Full ${TOTAL_RULES}-Rule Catalog &rarr;</a>
            </div>
            <div class="table-scroll">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">Rule ID</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Detection &amp; Logic</th>
                    <th scope="col">MITRE / Tactic</th>
                    <th scope="col">Pack</th>
                    <th scope="col">Hits</th>
                    <th scope="col">Guide</th>
                  </tr>
                </thead>
                <tbody id="findings-container"></tbody>
              </table>
            </div>
          </div>

          <div class="wb-pane" data-wb-pane="events" hidden>
            <div class="filter-bar">
              <input id="filter-search" type="search" placeholder="Search UPN, Operation, IP, Folder, SessionId, URL..." aria-label="Search parsed events">
              <select id="filter-severity" aria-label="Filter by severity">
                <option value="all">All Severities</option>
                <option value="flagged">Flagged Only</option>
                <option value="critical">Critical Only</option>
                <option value="high">High &amp; Critical</option>
                <option value="medium">Medium+</option>
              </select>
              <select id="filter-source" aria-label="Filter by log schema">
                <option value="all">All Schemas</option>
                ${LOG_SCHEMAS.map((sc) => `<option value="${esc(sc)}">${esc(sc)}</option>`).join('\n                ')}
              </select>
              <button id="btn-clear-rule-filter" class="mini-btn" type="button" hidden>Clear Rule Filter</button>
              <div class="export-bar">
                <button id="btn-export-csv" class="mini-btn" type="button">Flat CSV</button>
                <button id="btn-export-json" class="mini-btn" type="button">IOCs JSON</button>
                <button id="btn-export-kql" class="mini-btn" type="button">KQL Pack</button>
                <button id="btn-export-md" class="mini-btn" type="button">MD Report</button>
              </div>
            </div>
            <div class="filter-status-bar">
              <span id="table-filter-count">0 events</span>
              <span>Select any row to open the Case Inspector drawer</span>
            </div>
            <div class="table-scroll">
              <table class="data-table">
                <thead>
                  <tr>
                    <th scope="col">UTC</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Rules</th>
                    <th scope="col">Schema</th>
                    <th scope="col">Operation</th>
                    <th scope="col">Actor</th>
                    <th scope="col">IP / Geo</th>
                    <th scope="col">Target / Status</th>
                  </tr>
                </thead>
                <tbody id="events-tbody"></tbody>
              </table>
            </div>
          </div>

          <div class="wb-pane" data-wb-pane="iocs" hidden>
            <div id="ioc-matrix-body" class="ioc-matrix"></div>
          </div>

          <div class="wb-pane" data-wb-pane="packs" hidden>
            <div class="pane-toolbar">
              <span class="sub-line" style="margin:0;">Toggle individual rule packs to re-evaluate the loaded dataset live in local memory.</span>
              <a href="methodology/" class="row-link">Rule Engineering Specs &rarr;</a>
            </div>
            <div id="rule-packs-grid" class="pack-grid"></div>
          </div>
        </div>
      </div>

      <div class="ad-slot" data-ad-live="false" aria-label="Advertisement Slot">
        <span>AdSense-Ready Placement (Reserved 96px slot — zero CLS when activated)</span>
      </div>
    </div>
  </section>

  <section class="section-block section-block-alt">
    <div class="container">
      <div class="section-head">
        <div>
          <div class="ops-eyebrow">Knowledge Architecture · ${PILLARS.length} Topical Pillars</div>
          <h2>Telemetry Knowledge Pillars (${TOTAL_GUIDES} Guides)</h2>
          <p>Structured playbooks spanning Purview UAL, Exchange BEC, Entra AADSTS error codes, OAuth, SharePoint, Defender XDR KQL, Intune, Copilot, and MITRE ATT&amp;CK.</p>
        </div>
        <a class="btn-secondary" href="guides/">Open Guides Hub &rarr;</a>
      </div>
      ${renderPillarDistributionSvg()}
      ${renderPillarHubGrid('guides/', 'h3')}
    </div>
  </section>

  <section class="section-block">
    <div class="container">
      <div class="section-head">
        <div>
          <h2>Priority Investigation Playbooks</h2>
          <p>Reference runbooks covering JSON flattening, stealth InboxRules, AiTM replay, privileged roles, KQL hunting, and Copilot audits.</p>
        </div>
        <a class="btn-secondary" href="guides/">Browse All ${TOTAL_GUIDES} Guides &rarr;</a>
      </div>
      <div class="card-grid-3">
        ${featuredGuides.map((g) => `
        <article class="info-card">
          <span class="pillar-tag">${esc(g.pillarLabel)}</span>
          <h3><a href="guides/${esc(g.slug)}/">${esc(g.title)}</a></h3>
          <p>${esc(g.description)}</p>
          <span class="related-meta">${esc(g.mitreId)} · ${esc(g.readTime)}</span>
        </article>`).join('')}
      </div>
    </div>
  </section>

  <section class="section-block" style="padding-top:0;">
    <div class="container" style="max-width:960px;">
      <h2 style="margin:0 0 12px;font-size:1.15rem;">Technical FAQ</h2>
      <details class="faq-item" open>
        <summary>How does AuditVane protect confidential or NDA-covered logs?</summary>
        <p style="margin:6px 0 0;color:var(--text-muted);font-size:0.86rem;">AuditVane runs purely as a static client-side application. CSV/JSON parsing, SHA-256 hashing, all ${TOTAL_RULES} detection rules, and exports execute inside browser memory with zero bytes transmitted to any external server.</p>
      </details>
      <details class="faq-item">
        <summary>Which Microsoft telemetry schemas are normalized?</summary>
        <p style="margin:6px 0 0;color:var(--text-muted);font-size:0.86rem;">Five schemas: <code>Purview UAL</code> (CSV/JSON/JSONL), <code>Entra Sign-In</code>, <code>Entra Audit</code>, <code>Defender XDR</code> (<code>EmailEvents</code>, <code>UrlClickEvents</code>, <code>EmailAttachmentInfo</code>, <code>AlertEvidence</code>), and <code>Graph / Intune</code> (<code>MicrosoftGraphActivityLogs</code> and Intune audit actions).</p>
      </details>
      <details class="faq-item">
        <summary>Can I merge multiple heterogeneous exports into one timeline?</summary>
        <p style="margin:6px 0 0;color:var(--text-muted);font-size:0.86rem;">Yes. Drop or select multiple files simultaneously to merge across schemas, sort chronologically in UTC, correlate <code>sessionId</code> flips across IPs and OS families, and export a unified flattened CSV or KQL hunting pack.</p>
      </details>
    </div>
  </section>

  <div id="inspector-modal" class="drawer-backdrop" role="dialog" aria-modal="true" aria-labelledby="modal-title">
    <div class="drawer-card">
      <div class="drawer-head">
        <strong id="modal-title">Case Inspector</strong>
        <button id="modal-close-btn" class="mini-btn" type="button">Close (Esc)</button>
      </div>
      <div id="modal-body" class="drawer-body"></div>
    </div>
  </div>`;

  const html = wrapPage({
    title: 'AuditVane — M365 & Entra DFIR + SOC Workbench',
    description: `Free zero-upload DFIR and SOC browser workbench to parse ${LOG_SCHEMAS.length} M365, Entra, and XDR log schemas, run ${TOTAL_RULES} ATT&CK rules, and search ${TOTAL_GUIDES} guides.`,
    canonicalUrl: `${BASE_URL}/`,
    prefix: '',
    activeNav: 'home',
    jsonLd: [graphLd],
    pageScripts: `
  <script src="assets/js/engine.js" defer></script>
  <script src="assets/js/samples.js" defer></script>
  <script src="assets/js/app.js" defer></script>`
  }, body);

  writeOut('index.html', html);
}

function buildGuidesHub() {
  const pillars = [
    { id: 'all', label: `All Pillars (${TOTAL_GUIDES})` },
    ...PILLARS.map((p) => ({
      id: p.id,
      label: `${p.shortLabel} (${(POSTS_BY_PILLAR.get(p.id) || []).length})`
    }))
  ];

  const graphLd = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'CollectionPage',
        '@id': `${BASE_URL}/guides/#collection`,
        name: `Microsoft 365 & Entra ID Forensics Guides (${TOTAL_GUIDES} Playbooks)`,
        url: `${BASE_URL}/guides/`,
        inLanguage: 'en',
        isPartOf: { '@id': WEBSITE_ID },
        publisher: { '@id': ORG_ID },
        description: `Searchable ${TOTAL_GUIDES}-guide knowledge hub organized into ${PILLARS.length} technical pillars covering Purview UAL, Exchange BEC, Entra AADSTS error codes, OAuth, SharePoint, Teams, Defender KQL, Intune, Copilot, and MITRE ATT&CK.`,
        mainEntity: {
          '@type': 'ItemList',
          numberOfItems: PILLARS.length,
          itemListElement: PILLARS.map((p, idx) => ({
            '@type': 'ListItem',
            position: idx + 1,
            name: p.title,
            url: `${BASE_URL}/guides/${p.id}/`
          }))
        }
      },
      {
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'Workbench', item: `${BASE_URL}/` },
          { '@type': 'ListItem', position: 2, name: `${TOTAL_GUIDES} DFIR Guides`, item: `${BASE_URL}/guides/` }
        ]
      }
    ]
  };

  const body = `
  <section class="section-block">
    <div class="container">
      <div class="breadcrumbs">
        <a href="../">Workbench</a> / <span>${TOTAL_GUIDES} DFIR Guides</span>
      </div>
      <h1 style="margin:0 0 10px;font-size:clamp(1.8rem,3vw,2.4rem);">Microsoft 365 &amp; Entra ID Forensics Knowledge Hub (${TOTAL_GUIDES} Guides)</h1>
      <p style="color:var(--text-muted);max-width:74ch;margin:0 0 22px;">
        Searchable technical reference library organized across <strong>${PILLARS.length} topical pillars</strong>—covering Purview <code>AuditData</code> schemas, Exchange BEC cmdlets, Entra ID <code>AADSTS</code> error codes, AiTM replay, OAuth persistence, Defender XDR KQL, DLP, Copilot, Intune, and MITRE ATT&amp;CK playbooks.
      </p>

      <div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin-bottom:18px;">
        <input id="guides-search-input" type="search" data-index-url="search-index.json" data-link-prefix="" placeholder="Search ${TOTAL_GUIDES} guides by cmdlet, AADSTS code, RecordType, MITRE ID, or KQL table..." aria-label="Search all ${TOTAL_GUIDES} guides" style="flex:1 1 340px;min-height:44px;padding:8px 14px;border-radius:8px;border:1px solid var(--border-strong);background:var(--surface);color:var(--text);font-size:0.95rem;">
        <span style="font-family:var(--font-mono);font-size:0.86rem;color:var(--text-soft);">Showing <strong id="guides-visible-count">${TOTAL_GUIDES}</strong> of ${TOTAL_GUIDES} guides</span>
      </div>

      <div class="pillar-tabs" role="tablist" aria-label="Filter guides by pillar">
        ${pillars.map((p, idx) => `<button id="${esc(p.id)}" class="pillar-tab${idx === 0 ? ' is-active' : ''}" type="button" role="tab" aria-selected="${idx === 0 ? 'true' : 'false'}" data-pillar="${esc(p.id)}">${esc(p.label)}</button>`).join('\n        ')}
      </div>

      <div id="guides-search-results" class="search-results-panel" hidden>
        <div id="guides-search-grid" class="card-grid-3"></div>
        <div class="search-pager">
          <button id="guides-load-more" class="btn-secondary" type="button" hidden>Show More Guides</button>
        </div>
      </div>

      ${renderPillarDistributionSvg()}
      ${renderPillarHubGrid('', 'h2')}

      ${PILLARS.map((p) => {
        const list = POSTS_BY_PILLAR.get(p.id) || [];
        return `
      <section class="guide-dir-section" data-pillar="${esc(p.id)}" aria-labelledby="dir-${esc(p.id)}">
        <div class="guide-dir-head">
          <h2 id="dir-${esc(p.id)}">${esc(p.label)} (${list.length} Guides)</h2>
          <a href="${esc(p.id)}/" style="font-size:0.9rem;font-weight:600;">Open ${esc(p.shortLabel)} Hub &rarr;</a>
        </div>
        <ul class="guide-dir-list">
          ${list.map((post) => `
          <li class="guide-dir-item" data-search="${esc(`${post.title} ${post.primaryKeyword} ${post.mitreId} ${post.pillarLabel}`)}">
            <a href="${esc(post.slug)}/">${esc(post.title)}</a>
            <span class="guide-dir-sub">${esc(post.mitreId)} · ${esc(post.readTime)}</span>
          </li>`).join('')}
        </ul>
      </section>`;
      }).join('')}
    </div>
  </section>`;

  const html = wrapPage({
    title: `${TOTAL_GUIDES} M365 & Entra ID DFIR Guides | AuditVane`,
    description: `Browse ${TOTAL_GUIDES} technical guides across ${PILLARS.length} pillars covering Purview UAL, Exchange BEC, Entra AADSTS error codes, OAuth, Defender KQL, Intune, and MITRE.`,
    canonicalUrl: `${BASE_URL}/guides/`,
    prefix: '../',
    activeNav: 'guides',
    jsonLd: [graphLd]
  }, body);

  writeOut('guides/index.html', html);

  // Lightweight JSON index for instant client-side search across 500+ guides
  const searchIndex = ALL_POSTS.map((p) => ({
    s: p.slug,
    t: p.title,
    d: p.description,
    p: p.pillar,
    l: p.pillarLabel,
    k: p.primaryKeyword,
    m: p.mitreId,
    r: p.readTime
  }));
  writeOut('guides/search-index.json', JSON.stringify(searchIndex));
}

function buildPillarHubs() {
  for (const pillar of PILLARS) {
    const posts = POSTS_BY_PILLAR.get(pillar.id) || [];
    const pillarUrl = `${BASE_URL}/guides/${pillar.id}/`;

    const graphLd = {
      '@context': 'https://schema.org',
      '@graph': [
        orgNode(),
        websiteNode(),
        {
          '@type': 'CollectionPage',
          '@id': `${pillarUrl}#collection`,
          name: pillar.title,
          description: pillar.description,
          url: pillarUrl,
          inLanguage: 'en',
          isPartOf: { '@id': `${BASE_URL}/guides/#collection` },
          publisher: { '@id': ORG_ID },
          mainEntity: {
            '@type': 'ItemList',
            numberOfItems: posts.length,
            itemListElement: posts.map((post, idx) => ({
              '@type': 'ListItem',
              position: idx + 1,
              name: post.title,
              url: `${BASE_URL}/guides/${post.slug}/`
            }))
          }
        },
        {
          '@type': 'BreadcrumbList',
          itemListElement: [
            { '@type': 'ListItem', position: 1, name: 'Workbench', item: `${BASE_URL}/` },
            { '@type': 'ListItem', position: 2, name: 'Guides', item: `${BASE_URL}/guides/` },
            { '@type': 'ListItem', position: 3, name: pillar.label, item: pillarUrl }
          ]
        }
      ]
    };

  const body = `
  <section class="section-block">
    <div class="container">
      <div class="breadcrumbs">
        <a href="../../">Workbench</a> / <a href="../">Guides</a> / <span>${esc(pillar.label)}</span>
      </div>
      <span class="pillar-tag" style="margin-bottom:12px;">${posts.length} Technical Guides</span>
      <h1 style="margin:0 0 12px;font-size:clamp(1.75rem,3vw,2.35rem);">${esc(pillar.title)}</h1>

      <section class="answer-box" aria-label="Pillar Overview" style="max-width:960px;">
        <div class="answer-box-label">Pillar Forensic Summary</div>
        <p style="margin:0;">${esc(pillar.directAnswer)}</p>
      </section>

      <nav class="pillar-nav-strip" aria-label="Browse All Guide Pillars">
        ${PILLARS.map((other) => `<a class="pillar-nav-chip" href="../${esc(other.id)}/"${other.id === pillar.id ? ' aria-current="page"' : ''}>${esc(other.shortLabel)}</a>`).join('\n        ')}
      </nav>

      <div class="table-scroll" style="max-width:980px;">
        <table class="doc-table">
          <thead>
            <tr>
              <th scope="col">Focus Area</th>
              <th scope="col">Operational &amp; Forensic Guidance</th>
            </tr>
          </thead>
          <tbody>
            ${pillar.keyPoints.map((kp) => `<tr><td><strong>${esc(kp[0])}</strong></td><td>${esc(kp[1])}</td></tr>`).join('\n            ')}
          </tbody>
        </table>
      </div>

      <h2 style="margin:30px 0 14px;">All ${posts.length} ${esc(pillar.label)} Guides</h2>
      <div class="card-grid-3">
        ${posts.map((post) => `
        <article class="info-card guide-card">
          <span class="pillar-tag">${esc(post.mitreId)}</span>
          <h3><a href="../${esc(post.slug)}/">${esc(post.title)}</a></h3>
          <p>${escRich(post.description)}</p>
          <span class="related-meta">${esc(post.readTime)} · Updated ${esc(post.updated)}</span>
        </article>`).join('')}
      </div>

      <section style="max-width:920px;margin-top:38px;">
        <h2>Frequently Asked Questions</h2>
        ${pillar.faqs.map((f) => `
        <details class="faq-item">
          <summary>${escRich(f.q)}</summary>
          <p style="margin:8px 0 0;color:var(--text-muted);">${escRich(f.a)}</p>
        </details>`).join('')}
      </section>

      <section class="references-box" style="max-width:920px;">
        <h2>Primary Documentation &amp; References</h2>
        <ul>
          ${pillar.references.map((ref) => `<li><a href="${esc(ref.url)}" target="_blank" rel="noopener noreferrer">${esc(ref.label)}</a></li>`).join('\n          ')}
        </ul>
      </section>
    </div>
  </section>`;

    const html = wrapPage({
      title: `${pillar.seoTitle} | AuditVane`,
      description: pillar.description,
      canonicalUrl: pillarUrl,
      prefix: '../../',
      activeNav: 'guides',
      jsonLd: [graphLd]
    }, body);

    writeOut(`guides/${pillar.id}/index.html`, html);
  }
}

function renderParagraphs(val) {
  if (!val) return '';
  const items = Array.isArray(val) ? val : [val];
  return items.map((p) => `<p>${escRich(p)}</p>`).join('\n      ');
}

function renderGuideDiagramSvg(post) {
  const pillarColors = {
    'purview-ual': ['#0284c7', '#38bdf8'],
    'bec-exchange': ['#dc2626', '#f87171'],
    'entra-aitm': ['#d97706', '#fbbf24'],
    'oauth-identity': ['#7c3aed', '#a78bfa'],
    'sharepoint-soc': ['#0f766e', '#2dd4bf'],
    'entra-roles-pim': ['#4f46e5', '#818cf8'],
    'purview-dlp-compliance': ['#be185d', '#f472b6'],
    'defender-xdr-kql': ['#0369a1', '#38bdf8'],
    'power-platform-intune': ['#0d9488', '#2dd4bf'],
    'mitre-ir-playbooks': ['#b45309', '#fbbf24']
  };
  const [c1, c2] = pillarColors[post.pillar] || ['#0284c7', '#38bdf8'];
  const pMeta = PILLAR_MAP.get(post.pillar);
  const shortPillar = (pMeta && pMeta.shortLabel) || truncateWord(post.pillarLabel, 22);
  const kwShort = truncateWord(post.primaryKeyword || post.pillarLabel, 26);
  const mitreShort = truncateWord(post.mitreId || 'M365 Telemetry', 24);

  return `<figure style="margin:18px 0;background:#0d131c;border:1px solid #1e293b;border-radius:6px;padding:12px;">
    <svg viewBox="0 0 720 140" width="720" height="140" role="img" aria-label="${esc(post.title)} forensic pipeline diagram">
      <rect width="720" height="140" rx="4" fill="#0d131c"/>
      <line x1="194" y1="70" x2="262" y2="70" stroke="${c2}" stroke-width="1.5" stroke-dasharray="4 4"/>
      <line x1="454" y1="70" x2="522" y2="70" stroke="${c2}" stroke-width="1.5" stroke-dasharray="4 4"/>
      <rect x="18" y="26" width="176" height="88" rx="4" fill="#121a26" stroke="#2c3a4f"/>
      <text x="32" y="50" font-family="ui-monospace,Consolas,monospace" font-size="10" fill="${c2}" font-weight="700">01 · TELEMETRY</text>
      <text x="32" y="72" font-family="system-ui,sans-serif" font-size="12" fill="#e6edf3" font-weight="700">${esc(shortPillar)}</text>
      <text x="32" y="94" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#94a3b8">${esc(mitreShort)}</text>

      <rect x="262" y="22" width="192" height="96" rx="4" fill="#080c12" stroke="${c1}" stroke-width="1.5"/>
      <text x="358" y="46" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="10" fill="${c2}" font-weight="700">02 · LOCAL ENGINE</text>
      <text x="358" y="68" text-anchor="middle" font-family="system-ui,sans-serif" font-size="12.5" fill="#e6edf3" font-weight="700">AuditVane Web Worker</text>
      <text x="358" y="88" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#94a3b8">${esc(kwShort)}</text>
      <text x="358" y="105" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="9" fill="#10b981">0 Bytes Uploaded · ${TOTAL_RULES} Rules</text>

      <rect x="522" y="26" width="180" height="88" rx="4" fill="#121a26" stroke="#2c3a4f"/>
      <text x="536" y="50" font-family="ui-monospace,Consolas,monospace" font-size="10" fill="#10b981" font-weight="700">03 · TRIAGE OUTPUT</text>
      <text x="536" y="72" font-family="system-ui,sans-serif" font-size="12" fill="#e6edf3" font-weight="700">Scoped Containment</text>
      <text x="536" y="94" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#94a3b8">CSV · IOCs · KQL · MD</text>
    </svg>
    <figcaption style="font-size:0.76rem;color:#94a3b8;text-align:center;margin-top:6px;font-family:ui-monospace,Consolas,monospace;">Local browser DFIR workflow for ${esc(post.primaryKeyword)} (${esc(post.mitreId)})</figcaption>
  </figure>`;
}

function buildPostPage(post) {
  const postUrl = `${BASE_URL}/guides/${post.slug}/`;
  const pillarMeta = PILLAR_MAP.get(post.pillar);
  const pillarUrl = `${BASE_URL}/guides/${post.pillar}/`;
  const related = (RELATED_MAP.get(post.slug) || [])
    .map((s) => POST_BY_SLUG.get(s))
    .filter(Boolean);
  const wordCount = estimateArticleWords(post);
  const mitreIds = extractMitreIds(post.mitreId);

  const refs = [];
  if (pillarMeta && pillarMeta.references) {
    for (const r of pillarMeta.references) refs.push(r);
  }
  for (const mid of mitreIds.slice(0, 2)) {
    const url = mitreUrl(mid);
    if (!refs.some((x) => x.url === url)) {
      refs.push({ label: `MITRE ATT&CK Technique ${mid}`, url });
    }
  }

  const graphLd = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'TechArticle',
        '@id': `${postUrl}#article`,
        headline: post.title,
        description: post.description,
        url: postUrl,
        inLanguage: 'en',
        wordCount,
        articleSection: post.pillarLabel,
        keywords: [post.primaryKeyword, post.mitreId, post.pillarLabel, 'Microsoft 365 Forensics', 'Entra ID'].filter(Boolean).join(', '),
        datePublished: post.published,
        dateModified: post.updated,
        image: {
          '@type': 'ImageObject',
          url: OG_IMAGE_URL,
          width: 1200,
          height: 630
        },
        author: {
          '@type': 'Organization',
          name: config.author.name,
          url: config.author.url
        },
        publisher: { '@id': ORG_ID },
        isPartOf: { '@id': `${pillarUrl}#collection` },
        mainEntityOfPage: { '@type': 'WebPage', '@id': postUrl },
        about: [
          { '@type': 'Thing', name: post.primaryKeyword },
          ...mitreIds.slice(0, 2).map((mid) => ({ '@type': 'Thing', name: `MITRE ATT&CK ${mid}`, sameAs: mitreUrl(mid) }))
        ]
      },
      {
        '@type': 'BreadcrumbList',
        itemListElement: [
          { '@type': 'ListItem', position: 1, name: 'Workbench', item: `${BASE_URL}/` },
          { '@type': 'ListItem', position: 2, name: 'Guides', item: `${BASE_URL}/guides/` },
          { '@type': 'ListItem', position: 3, name: post.pillarLabel, item: pillarUrl },
          { '@type': 'ListItem', position: 4, name: post.title, item: postUrl }
        ]
      }
    ]
  };

  const variant = post.layoutVariant || 'playbook';

  const blockOverview = {
    id: 'overview',
    toc: variant === 'hunting' ? 'Detection Objective & Scope' : (variant === 'reference' ? 'Architecture & Telemetry Context' : 'Why This Artifact Matters'),
    html: `
      <h2 id="overview">${variant === 'hunting' ? 'Detection Objective &amp; Threat Scope' : (variant === 'reference' ? 'Architecture &amp; Telemetry Context' : 'Why This Artifact Matters in M365 Incident Response')}</h2>
      ${renderParagraphs(post.intro)}
      ${renderParagraphs(post.deepDive)}
      ${renderGuideDiagramSvg(post)}`
  };

  const blockScenario = post.scenario ? {
    id: 'scenario',
    toc: variant === 'walkthrough' ? 'Attack Reconstruction Timeline' : 'Incident Walkthrough',
    html: `
      <h2 id="scenario">${variant === 'walkthrough' ? 'Step-by-Step Attack Reconstruction Timeline' : 'Real-World Incident Walkthrough'}</h2>
      ${renderParagraphs(post.scenario)}`
  } : null;

  const blockFields = {
    id: 'fields',
    toc: 'Telemetry Field Reference',
    html: `
      <h2 id="fields">Forensic Telemetry Fields &amp; High-Signal Indicators</h2>
      <div class="table-scroll">
        <table class="doc-table">
          <thead>
            <tr>
              <th scope="col">Telemetry Field / Pattern</th>
              <th scope="col">Meaning in M365 / Entra</th>
              <th scope="col">High-Signal Threat Indicator</th>
            </tr>
          </thead>
          <tbody>
            ${post.fieldTable.map((row) => `<tr><td><code>${esc(String(row[0] || '').replace(/`/g, ''))}</code></td><td>${escRich(row[1])}</td><td>${escRich(row[2])}</td></tr>`).join('\n            ')}
          </tbody>
        </table>
      </div>`
  };

  const blockComparison = post.comparisonRows ? {
    id: 'comparison',
    toc: post.comparisonTitle || 'Comparison Matrix',
    html: `
      <h2 id="comparison">${escRich(post.comparisonTitle || 'Forensic Comparison Matrix')}</h2>
      <div class="table-scroll">
        <table class="doc-table">
          <thead>
            <tr>${(post.comparisonHeaders || ['Dimension', 'Normal / Baseline', 'Compromised / Malicious']).map((h) => `<th scope="col">${esc(h)}</th>`).join('')}</tr>
          </thead>
          <tbody>
            ${post.comparisonRows.map((row) => `<tr>${row.map((cell, idx) => idx === 0 ? `<td><strong>${escRich(cell)}</strong></td>` : `<td>${escRich(cell)}</td>`).join('')}</tr>`).join('\n            ')}
          </tbody>
        </table>
      </div>`
  } : null;

  const blockPayload = {
    id: 'payload',
    toc: 'Sample Log Payload',
    html: `
      <h2 id="payload">${escRich(post.jsonTitle)}</h2>
      <pre><code>${esc(post.jsonSample)}</code></pre>
      ${post.jsonWalkthrough ? renderParagraphs(post.jsonWalkthrough) : ''}`
  };

  const blockHunting = {
    id: 'hunting',
    toc: 'PowerShell & KQL Queries',
    html: `
      <h2 id="hunting">${escRich(post.commandTitle)}</h2>
      <pre><code>${esc(post.commandSample)}</code></pre>
      ${post.commandOutputSample ? `<h3>${esc(post.commandOutputTitle || 'Expected Output & Interpretation')}</h3><pre><code>${esc(post.commandOutputSample)}</code></pre>` : ''}`
  };

  const blockTriage = {
    id: 'triage',
    toc: 'Containment & Verification',
    html: `
      <h2 id="triage">How to Triage, Contain &amp; Verify Remediation</h2>
      <ol>
        ${post.triageSteps.map((step) => `<li style="margin-bottom:10px;">${escRich(step)}</li>`).join('\n        ')}
      </ol>
      ${post.verificationChecklist ? `<h3>Post-Containment Verification Checklist</h3><ul>${post.verificationChecklist.map((v) => `<li style="margin-bottom:6px;">${escRich(v)}</li>`).join('')}</ul>` : ''}`
  };

  const blockPitfalls = {
    id: 'pitfalls',
    toc: 'False Positives & Blind Spots',
    html: `
      <h2 id="pitfalls">Analyst Blind Spots, Licensing Quirks &amp; False Positives</h2>
      ${renderParagraphs(post.pitfalls)}`
  };

  const blockFaq = {
    id: 'faq',
    toc: 'Technical FAQ',
    html: `
      <h2 id="faq">Frequently Asked Questions</h2>
      ${post.faqs.map((f) => `
      <details class="faq-item">
        <summary>${escRich(f.q)}</summary>
        <p style="margin:8px 0 0;color:var(--text-muted);">${escRich(f.a)}</p>
      </details>`).join('')}`
  };

  const orderByVariant = {
    playbook: [blockOverview, blockScenario, blockFields, blockComparison, blockPayload, blockHunting, blockTriage, blockPitfalls, blockFaq],
    reference: [blockOverview, blockComparison, blockFields, blockPayload, blockHunting, blockScenario, blockTriage, blockPitfalls, blockFaq],
    walkthrough: [blockOverview, blockScenario, blockPayload, blockFields, blockHunting, blockComparison, blockTriage, blockPitfalls, blockFaq],
    hunting: [blockOverview, blockFields, blockHunting, blockComparison, blockPayload, blockScenario, blockTriage, blockPitfalls, blockFaq]
  };

  const orderedSections = (orderByVariant[variant] || orderByVariant.playbook).filter(Boolean);
  const tocItemsHtml = orderedSections.map((sec) => `<li><a href="#${sec.id}">${esc(sec.toc)}</a></li>`).join('\n          ');

  const pageTitle = `${post.seoTitle} | AuditVane`;

  const body = `
  <div class="container article-shell">
    <article class="article-main">
      <div class="breadcrumbs">
        <a href="../../">Workbench</a> / <a href="../">Guides</a> / <a href="../${esc(post.pillar)}/">${esc(post.pillarLabel)}</a>
      </div>
      <span class="pillar-tag" style="margin-bottom:12px;">${esc(post.pillarLabel)} · ${esc(post.mitreId)}</span>
      <h1>${esc(post.title)}</h1>
      <div class="article-meta">
        <span>By <a href="../../author/">${esc(config.author.name)}</a></span>
        <span>Published: <time datetime="${esc(post.published)}">${esc(post.published)}</time></span>
        <span>Updated: <time datetime="${esc(post.updated)}">${esc(post.updated)}</time></span>
        <span>${esc(post.readTime)}</span>
      </div>

      <section class="answer-box" aria-label="Quick Answer">
        <div class="answer-box-label">Direct Answer (Key Forensic Takeaway)</div>
        <p style="margin:0;">${escRich(post.directAnswer)}</p>
      </section>

      ${orderedSections[0].html}

      <div class="ad-slot" data-ad-live="false" aria-label="In-Article Advertisement Slot">
        <span>AdSense-Ready In-Article Placement</span>
      </div>

      ${orderedSections.slice(1).map((s) => s.html).join('\n')}

      <section class="references-box" aria-label="Primary Sources and References">
        <h2>Primary Sources &amp; Official Documentation</h2>
        <ul>
          ${refs.map((r) => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(r.label)}</a></li>`).join('\n          ')}
          <li><a href="../${esc(post.pillar)}/">More ${esc(post.pillarLabel)} Guides</a></li>
        </ul>
      </section>

      <div style="margin-top:32px;padding-top:20px;border-top:1px solid var(--border);">
        <h3 style="margin-top:0;">Related Forensics Guides</h3>
        <div class="card-grid-3">
          ${related.map((rel) => `
          <div class="info-card" style="padding:14px;">
            <span class="pillar-tag">${esc(rel.pillarLabel)}</span>
            <h4 style="margin:4px 0;"><a href="../${esc(rel.slug)}/">${esc(rel.title)}</a></h4>
            <span class="related-meta">${esc(rel.mitreId)}</span>
          </div>`).join('')}
        </div>
      </div>
    </article>

    <aside class="sidebar-stack" aria-label="Article Sidebar">
      <div class="cta-box">
        <h3>Analyze Logs Locally Now</h3>
        <p style="font-size:0.88rem;color:var(--text-muted);margin:0 0 12px;">
          Drop your Purview UAL CSV, Entra ID JSON, Defender XDR, or Graph logs into AuditVane to flatten nested fields and run all ${TOTAL_RULES} rules locally.
        </p>
        <a class="btn-primary" href="../../#workbench" style="width:100%;">Open AuditVane Workbench</a>
      </div>

      <nav class="toc-box" aria-label="Table of Contents">
        <h3>On This Page</h3>
        <ul>
          ${tocItemsHtml}
        </ul>
      </nav>

      <div class="author-card">
        <div style="font-size:0.74rem;font-family:var(--font-mono);color:var(--primary);font-weight:700;margin-bottom:4px;">AUTHOR &amp; REVIEWER</div>
        <strong><a href="../../author/">${esc(config.author.name)}</a></strong>
        <p style="font-size:0.85rem;color:var(--text-muted);margin:6px 0 0;">
          Verified against Microsoft Purview UAL &amp; Entra ID telemetry schemas. Read our <a href="../../editorial-policy/">Editorial Policy</a>.
        </p>
      </div>
    </aside>
  </div>`;

  const html = wrapPage({
    title: pageTitle,
    description: post.description,
    canonicalUrl: postUrl,
    prefix: '../../',
    activeNav: 'guides',
    ogType: 'article',
    jsonLd: [graphLd]
  }, body);

  writeOut(`guides/${post.slug}/index.html`, html);
}

function buildStaticPages() {
  // 1. Methodology / 108-Rule Detection Engineering Catalog
  const methGraph = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'TechArticle',
        headline: `AuditVane ${TOTAL_RULES}-Rule Detection Engineering Catalog`,
        url: `${BASE_URL}/methodology/`,
        inLanguage: 'en',
        datePublished: config.publishedDate,
        dateModified: config.modifiedDate,
        author: { '@type': 'Organization', name: config.author.name, url: config.author.url },
        publisher: { '@id': ORG_ID },
        isPartOf: { '@id': WEBSITE_ID }
      }
    ]
  };
  const sevCounts = DETECTION_RULES.reduce((acc, r) => { acc[r.severity] = (acc[r.severity] || 0) + 1; return acc; }, {});
  const methBody = `
  <section class="section-block">
    <div class="container">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Detection Rules (${TOTAL_RULES})</span></div>
      <h1 style="margin:0 0 8px;font-size:clamp(1.5rem,2.6vw,2.05rem);">${TOTAL_RULES}-Rule Detection Engineering Catalog (${esc(DETECTION_RULES[0].id)}–${esc(LAST_RULE_ID)})</h1>
      <p style="color:var(--text-muted);max-width:78ch;margin:0 0 16px;">
        Deterministic client-side rule catalog compiled directly from <code>assets/js/engine.js</code> across <strong>${TOTAL_PACKS} rule packs</strong> and <strong>${LOG_SCHEMAS.length} normalized log schemas</strong> (<code>Purview UAL</code>, <code>Entra Sign-In</code>, <code>Entra Audit</code>, <code>Defender XDR</code>, <code>Graph / Intune</code>): ${sevCounts.critical || 0} Critical, ${sevCounts.high || 0} High, ${sevCounts.medium || 0} Medium, and ${sevCounts.hunting || 0} Hunting.
      </p>

      <div class="method-pack-summary" aria-label="Rule Pack Distribution">
        ${RULE_PACKS.map((p) => {
          const cnt = DETECTION_RULES.filter((r) => r.pack === p.id).length;
          return `<div class="method-pack-item"><strong>${esc(p.label)}</strong><span class="mono" style="color:var(--accent);font-weight:700;">${cnt} rules</span></div>`;
        }).join('\n        ')}
      </div>

      <div class="method-toolbar" role="region" aria-label="Filter detection rules">
        <input id="method-search" type="search" placeholder="Search rule ID, title, MITRE T-ID, operation, or KQL..." aria-label="Search detection rules">
        <select id="method-severity" aria-label="Filter by severity">
          <option value="all">All Severities</option>
          <option value="critical">Critical (${sevCounts.critical || 0})</option>
          <option value="high">High (${sevCounts.high || 0})</option>
          <option value="medium">Medium (${sevCounts.medium || 0})</option>
          <option value="hunting">Hunting (${sevCounts.hunting || 0})</option>
        </select>
        <select id="method-pack" aria-label="Filter by rule pack">
          <option value="all">All Packs (${TOTAL_PACKS})</option>
          ${RULE_PACKS.map((p) => `<option value="${esc(p.id)}">${esc(p.label)}</option>`).join('\n          ')}
        </select>
        <select id="method-source" aria-label="Filter by log schema">
          <option value="all">All Schemas (${LOG_SCHEMAS.length})</option>
          ${LOG_SCHEMAS.map((sc) => `<option value="${esc(sc)}">${esc(sc)}</option>`).join('\n          ')}
        </select>
        <span class="mono" style="font-size:0.74rem;color:var(--text-soft);">Showing <strong id="method-visible-count">${TOTAL_RULES}</strong> / ${TOTAL_RULES}</span>
      </div>

      <div class="table-scroll" style="max-height:none;">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">Rule ID</th>
              <th scope="col">Severity</th>
              <th scope="col">MITRE / Tactic</th>
              <th scope="col">Pack &amp; Schemas</th>
              <th scope="col">Detection Logic, FP Notes &amp; Remediation</th>
              <th scope="col">Sentinel / XDR KQL</th>
            </tr>
          </thead>
          <tbody id="method-rules-tbody">
            ${DETECTION_RULES.map((r) => {
              const packLabel = PACK_LABEL_MAP.get(r.pack) || r.pack;
              const hay = `${r.id} ${r.title} ${r.description} ${r.mitre} ${r.tactic} ${packLabel} ${r.sources.join(' ')} ${r.kql} ${r.fpNote}`.toLowerCase();
              const titleHtml = POST_BY_SLUG.has(r.guide)
                ? `<a href="../guides/${esc(r.guide)}/"><strong>${esc(r.title)}</strong></a>`
                : `<strong>${esc(r.title)}</strong>`;
              return `
            <tr id="${esc(r.id.toLowerCase())}" class="sev-row-${esc(r.severity)}" data-rule-id="${esc(r.id)}" data-severity="${esc(r.severity)}" data-pack="${esc(r.pack)}" data-sources="${esc(r.sources.join('|'))}" data-search="${esc(hay)}">
              <td class="mono"><strong>${esc(r.id)}</strong></td>
              <td><span class="sev-badge ${esc(r.severity)}">${esc(r.severity)}</span></td>
              <td class="mono">${esc(r.mitre)}<div class="sub-line">${esc(r.tactic)}</div></td>
              <td><span class="pack-chip">${esc(packLabel)}</span><div class="sub-line">${esc(r.sources.join(', '))}</div></td>
              <td>${titleHtml}<div class="sub-line" style="color:var(--text-muted);margin-top:3px;">${esc(r.description)}</div><div class="sub-line"><strong>FP:</strong> ${esc(r.fpNote)}</div><div class="sub-line"><strong>Fix:</strong> ${esc(r.remediation)}</div></td>
              <td class="method-kql-cell"><code class="method-kql-code">${esc(r.kql)}</code><button type="button" class="mini-btn" data-copy-kql="${esc(r.kql)}">Copy KQL</button></td>
            </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>
    </div>
  </section>`;

  writeOut('methodology/index.html', wrapPage({
    title: `${TOTAL_RULES} Detection Rules (${DETECTION_RULES[0].id}–${LAST_RULE_ID}) | AuditVane`,
    description: `Complete enterprise catalog of ${TOTAL_RULES} deterministic M365, Entra ID, Defender XDR, and Graph detection rules with MITRE ATT&CK mappings, FP notes, and KQL.`,
    canonicalUrl: `${BASE_URL}/methodology/`,
    prefix: '../',
    activeNav: 'methodology',
    jsonLd: [methGraph]
  }, methBody));

  // 2. About Page
  const aboutGraph = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'AboutPage',
        name: 'About AuditVane',
        url: `${BASE_URL}/about/`,
        isPartOf: { '@id': WEBSITE_ID },
        about: { '@id': ORG_ID }
      }
    ]
  };
  const aboutBody = `
  <section class="section-block">
    <div class="container" style="max-width:900px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>About</span></div>
      <h1>About AuditVane</h1>
      <div class="answer-box">
        <div class="answer-box-label">Our Mission</div>
        <p style="margin:0;">Give SOC analysts, IT admins, and DFIR consultants an enterprise-grade, zero-upload browser workbench to inspect Microsoft 365 Unified Audit Logs and Entra ID Sign-Ins instantly—from any OS, without risking confidential log uploads.</p>
      </div>
      <h2>Why AuditVane Was Built</h2>
      <p>Investigating a Business Email Compromise (BEC) or Adversary-in-the-Middle (AiTM) intrusion in Microsoft 365 frequently hits an immediate bottleneck: Purview CSV exports trap dozens of critical fields inside escaped <code>AuditData</code> JSON strings, while Microsoft Entra Sign-In JSON exports use nested objects and numeric error codes.</p>
      <p>Analysts on macOS, Linux, or restricted jump hosts shouldn’t have to choose between writing fragile throwaway scripts or uploading confidential employee telemetry to opaque third-party cloud converters. AuditVane moves the entire parser, recursive flattener, MITRE-mapped rule engine, and CSV/Markdown exporter straight into your browser’s memory.</p>
      <h2>Independence &amp; Transparency</h2>
      <p>AuditVane is an independent open-source cybersecurity project and is not affiliated with, endorsed by, or sponsored by Microsoft Corporation. All ${TOTAL_RULES} deterministic rules across ${TOTAL_PACKS} packs and ${LOG_SCHEMAS.length} normalized log schemas are publicly documented in our <a href="../methodology/">Detection Rules Catalog</a>, backed by <a href="../guides/">${TOTAL_GUIDES} technical DFIR guides</a> and our <a href="../editorial-policy/">Editorial Policy</a>.</p>
    </div>
  </section>`;

  writeOut('about/index.html', wrapPage({
    title: 'About AuditVane | M365 Forensics',
    description: 'Learn about AuditVane, our privacy-first client-side architecture for M365 Unified Audit Log flattening, and our independent DFIR research mission.',
    canonicalUrl: `${BASE_URL}/about/`,
    prefix: '../',
    activeNav: 'about',
    jsonLd: [aboutGraph]
  }, aboutBody));

  // 3. Author / Team Profile Page (E-E-A-T)
  const authorSchema = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'ProfilePage',
        url: config.author.url,
        isPartOf: { '@id': WEBSITE_ID },
        mainEntity: {
          '@type': 'Organization',
          name: config.author.name,
          description: config.author.role,
          url: config.author.url,
          sameAs: [config.githubRepo, DEV_URL],
          knowsAbout: ['Microsoft 365 Unified Audit Logs', 'Microsoft Entra ID Sign-In Forensics', 'Business Email Compromise', 'AiTM Phishing Detection', 'KQL Threat Hunting']
        }
      }
    ]
  };
  const authorBody = `
  <section class="section-block">
    <div class="container" style="max-width:860px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Research Team</span></div>
      <h1>${esc(config.author.name)}</h1>
      <p style="font-size:1.08rem;color:var(--primary);font-weight:600;">${esc(config.author.role)}</p>
      <p>The AuditVane Threat Research Team documents practical, field-tested cloud incident response workflows across Microsoft Purview, Exchange Online, Microsoft Entra ID, SharePoint, OneDrive, Teams, Defender XDR, Power Platform, Intune, and Microsoft 365 Copilot telemetry.</p>
      <h2>Areas of Technical Focus</h2>
      <ul>
        <li>Deterministic client-side parsing of Purview <code>AuditData</code> JSON and RFC 4180 CSV edge cases.</li>
        <li>Cross-correlation of Entra ID Interactive and Non-Interactive sign-in logs during Evilginx, Tycoon 2FA, and Mamba 2FA AiTM intrusions.</li>
        <li>Exchange Online stealth Inbox Rule, EWS/MAPI hidden rule, and OAuth consent persistence remediation.</li>
        <li>Defender XDR and Microsoft Sentinel KQL threat hunting and detection engineering across ${PILLARS.length} telemetry pillars.</li>
      </ul>
      <p>Questions or rule feedback? Reach us via <a href="../contact/">Contact &amp; Disclosure</a> or review all <a href="../guides/">${TOTAL_GUIDES} published technical playbooks</a>.</p>
    </div>
  </section>`;

  writeOut('author/index.html', wrapPage({
    title: `${config.author.name} | AuditVane`,
    description: `Research team profile and cloud identity forensics expertise behind AuditVane detection rules and ${TOTAL_GUIDES} technical DFIR guides.`,
    canonicalUrl: `${BASE_URL}/author/`,
    prefix: '../',
    activeNav: 'about',
    jsonLd: [authorSchema]
  }, authorBody));

  // 4. Editorial Policy
  const editorialGraph = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      { '@type': 'WebPage', name: 'Editorial & Technical Accuracy Policy', url: `${BASE_URL}/editorial-policy/`, isPartOf: { '@id': WEBSITE_ID }, publisher: { '@id': ORG_ID } }
    ]
  };
  const editorialBody = `
  <section class="section-block">
    <div class="container" style="max-width:860px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Editorial Policy</span></div>
      <h1>Editorial &amp; Technical Accuracy Policy</h1>
      <p>Cybersecurity guidance during active incident response cannot rely on guesswork. Every guide and detection rule published on AuditVane follows four review standards:</p>
      <ol>
        <li><strong>Schema Verification:</strong> JSON examples, cmdlet names, RecordType mappings, and Entra AADSTS error codes are checked against documented Microsoft Purview, Graph, Defender XDR, and Exchange Online telemetry formats.</li>
        <li><strong>Actionable Verification:</strong> Every PowerShell and KQL snippet is written cleanly so SOC engineers can adapt it safely without destructive side effects.</li>
        <li><strong>Non-Alarmist Triage:</strong> Each article documents common false positives, licensing limits, and analyst blind spots alongside malicious indicators.</li>
        <li><strong>Prompt Corrections:</strong> When Microsoft renames an operation or updates retention defaults, pages display explicit updated dates and revisions are tracked publicly on GitHub.</li>
      </ol>
    </div>
  </section>`;

  writeOut('editorial-policy/index.html', wrapPage({
    title: 'Editorial Policy | AuditVane',
    description: 'How AuditVane validates Microsoft 365 Purview schemas, Entra ID error codes, PowerShell commands, and KQL hunting queries.',
    canonicalUrl: `${BASE_URL}/editorial-policy/`,
    prefix: '../',
    activeNav: 'about',
    jsonLd: [editorialGraph]
  }, editorialBody));

  // 5. Privacy Policy
  const privacyBody = `
  <section class="section-block">
    <div class="container" style="max-width:880px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Privacy Policy</span></div>
      <h1>Privacy Policy</h1>
      <p><em>Effective Date: December 20, 2026</em></p>
      <h2>1. Zero-Upload Log Processing Guarantee</h2>
      <p>AuditVane operates entirely as a static client-side web application. When you drop, select, or paste Microsoft 365 Unified Audit Logs, Entra ID Sign-In logs, or JSON files into the AuditVane Workbench, <strong>all parsing, rule evaluation, and export generation run strictly in your local browser memory</strong>. AuditVane never uploads, transmits, logs, or stores your input files or extracted IOCs on any server.</p>
      <h2>2. Browser Storage &amp; Preferences</h2>
      <p>AuditVane uses browser <code>localStorage</code> solely to remember your optional Light / Dark SOC display theme preference (<code>auditvane_theme</code>). No parsed incident records are written to cookies or persistent browser storage.</p>
      <h2>3. Static Hosting Logs (GitHub Pages)</h2>
      <p>This website is hosted via GitHub Pages. When your browser requests static HTML, CSS, SVG, PNG, or JavaScript assets, GitHub’s infrastructure may process standard HTTP connection metadata (such as IP address and User-Agent) in accordance with the GitHub Privacy Statement.</p>
      <h2>4. Advertising &amp; Third-Party Cookies (Google AdSense Notice)</h2>
      <p>To support free educational guides and tooling, AuditVane may display advertisements served by Google AdSense or similar compliant ad networks. When enabled, third-party vendors including Google may use cookies or device identifiers to serve ads based on prior visits. Users may opt out of personalized advertising by visiting Google Ads Settings or <a href="https://optout.aboutads.info/" target="_blank" rel="noopener noreferrer">aboutads.info</a>. Where required by law (EEA/UK/California), appropriate consent choices are presented prior to non-essential ad personalization cookies.</p>
      <h2>5. Contact Form &amp; Support Email</h2>
      <p>Voluntarily submitting the optional form on our <a href="../contact/">Contact page</a> posts the name, email, topic, and message you enter via <a href="https://formsubmit.co/" target="_blank" rel="noopener noreferrer">FormSubmit</a> solely to deliver your inquiry to <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a>. For privacy questions, email <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a> directly.</p>
    </div>
  </section>`;

  writeOut('privacy-policy/index.html', wrapPage({
    title: 'Privacy Policy | AuditVane',
    description: 'AuditVane Privacy Policy detailing 100% zero-upload browser log processing, minimal localStorage usage, GitHub Pages hosting, and advertising disclosures.',
    canonicalUrl: `${BASE_URL}/privacy-policy/`,
    prefix: '../',
    activeNav: 'about'
  }, privacyBody));

  // 6. Terms of Service
  const termsBody = `
  <section class="section-block">
    <div class="container" style="max-width:880px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Terms of Service</span></div>
      <h1>Terms of Service</h1>
      <p><em>Effective Date: December 20, 2026</em></p>
      <h2>1. Acceptance of Terms</h2>
      <p>By accessing AuditVane and its client-side analysis workbench or technical documentation, you agree to use the service lawfully and solely for authorized security monitoring, incident response, education, and system administration.</p>
      <h2>2. Authorized Use Only</h2>
      <p>You represent that any Microsoft 365 or Entra ID logs analyzed inside your browser are logs you are authorized to inspect under your organization’s policies or client engagement agreements.</p>
      <h2>3. Open-Source &amp; Informational Nature</h2>
      <p>AuditVane is provided "as is" without warranties of any kind. Detection rules (<code>${esc(DETECTION_RULES[0].id)}</code> through <code>${esc(LAST_RULE_ID)}</code>) and KQL/PowerShell examples are defensive heuristics intended to assist trained security practitioners and should be validated within your environment prior to production remediation.</p>
      <h2>4. Intellectual Property</h2>
      <p>Microsoft, Microsoft 365, Microsoft Purview, Microsoft Entra, Exchange Online, SharePoint, and Sentinel are trademarks of Microsoft Corporation. AuditVane is an independent community security tool.</p>
    </div>
  </section>`;

  writeOut('terms-of-service/index.html', wrapPage({
    title: 'Terms of Service | AuditVane',
    description: 'Terms of Service governing authorized defensive use of the AuditVane zero-upload browser workbench, detection rules, and Microsoft 365 DFIR guides.',
    canonicalUrl: `${BASE_URL}/terms-of-service/`,
    prefix: '../',
    activeNav: 'about'
  }, termsBody));

  // 7. Disclaimer
  const disclaimerBody = `
  <section class="section-block">
    <div class="container" style="max-width:880px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Security Disclaimer</span></div>
      <h1>Security &amp; Forensics Disclaimer</h1>
      <p>All content, detection rules, PowerShell scripts, and Sentinel KQL queries published on AuditVane are provided strictly for defensive cybersecurity, auditing, and educational incident response purposes.</p>
      <p><strong>No Guarantee of Completeness:</strong> Automated log heuristics help accelerate initial triage, yet absence of triggered rules inside AuditVane does not guarantee a tenant is uncompromised (for example, if Purview Audit Logging was disabled or logs were truncated at Microsoft’s 50,000-row export ceiling). Always preserve raw unmodified evidence and verify critical remediation steps—such as deleting inbox rules, revoking OAuth grants, or resetting MFA methods—directly against your tenant state.</p>
    </div>
  </section>`;

  writeOut('disclaimer/index.html', wrapPage({
    title: 'Security Disclaimer | AuditVane',
    description: 'Defensive scope, evidentiary verification guidelines, and automated heuristic limitations for AuditVane M365 and Entra ID incident forensics users.',
    canonicalUrl: `${BASE_URL}/disclaimer/`,
    prefix: '../',
    activeNav: 'about'
  }, disclaimerBody));

  // 8. Contact Page
  const contactGraph = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      { '@type': 'ContactPage', name: 'Contact AuditVane & Security Disclosure', url: `${BASE_URL}/contact/`, isPartOf: { '@id': WEBSITE_ID }, about: { '@id': ORG_ID } }
    ]
  };
  const contactBody = `
  <section class="section-block">
    <div class="container" style="max-width:860px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Contact</span></div>
      <h1>Contact AuditVane &amp; Security Disclosure</h1>
      <p style="color:var(--text-muted);">Report a parser edge case, suggest a new Microsoft 365 detection rule, or notify us of technical updates in Purview/Entra telemetry.</p>
      <div class="card-grid-2" style="margin:24px 0;">
        <div class="info-card">
          <h2 style="margin-top:0;font-size:1.15rem;">Direct Security &amp; Support Email</h2>
          <p><a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a></p>
          <p style="font-size:0.86rem;color:var(--text-soft);">Please never attach live unredacted client audit logs when reporting parser issues—sanitize sensitive UPNs and domains first.</p>
        </div>
        <div class="info-card">
          <h2 style="margin-top:0;font-size:1.15rem;">Open-Source Repository</h2>
          <p>Review source code, inspect detection rule regexes, or open feature requests directly on GitHub.</p>
          <p><a href="${esc(config.githubRepo)}" target="_blank" rel="noopener noreferrer">${esc(config.githubRepo)}</a></p>
        </div>
      </div>

      <div class="info-card">
        <h2 style="margin-top:0;font-size:1.15rem;">Send a Message</h2>
        <p style="font-size:0.86rem;color:var(--text-soft);margin:0;">Messages submit directly to <strong>${esc(config.contactEmail)}</strong> via FormSubmit.</p>
        <form id="static-contact-form" action="https://formsubmit.co/${esc(config.contactEmail)}" method="POST" style="display:flex;flex-direction:column;gap:12px;margin-top:8px;">
          <input type="hidden" name="_subject" value="AuditVane Contact Message">
          <input type="hidden" name="_template" value="table">
          <input type="hidden" name="_next" value="${esc(BASE_URL)}/contact/?sent=true">
          <input type="text" name="_honey" style="display:none" tabindex="-1" autocomplete="off" aria-hidden="true">
          <label for="contact-name" style="font-weight:600;font-size:0.9rem;">Your Name</label>
          <input id="contact-name" name="name" type="text" required placeholder="Alex Rivera, SOC Analyst" style="padding:9px 11px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--bg);color:var(--text);">
          <label for="contact-email" style="font-weight:600;font-size:0.86rem;">Reply Email</label>
          <input id="contact-email" name="email" type="email" required placeholder="analyst@example.com" style="padding:9px 11px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--bg);color:var(--text);">
          <label for="contact-topic" style="font-weight:600;font-size:0.86rem;">Topic</label>
          <input id="contact-topic" name="topic" type="text" required placeholder="New Detection Rule Suggestion / Parser Edge Case" style="padding:9px 11px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--bg);color:var(--text);">
          <label for="contact-message" style="font-weight:600;font-size:0.86rem;">Message (Sanitized Sample Only)</label>
          <textarea id="contact-message" name="message" rows="4" required placeholder="Describe your feedback..." style="padding:9px 11px;border:1px solid var(--border-strong);border-radius:var(--radius-sm);background:var(--bg);color:var(--text);"></textarea>
          <button class="btn-primary" type="submit" style="align-self:flex-start;">Send Message</button>
          <p id="contact-status" style="font-size:0.86rem;color:var(--clean);margin:0;"></p>
        </form>
      </div>
    </div>
  </section>`;

  writeOut('contact/index.html', wrapPage({
    title: 'Contact & Disclosure | AuditVane',
    description: 'Contact the AuditVane Threat Research Team to suggest Microsoft 365 detection rules, report parser bugs, or request documentation updates.',
    canonicalUrl: `${BASE_URL}/contact/`,
    prefix: '../',
    activeNav: 'contact',
    jsonLd: [contactGraph]
  }, contactBody));

  // 9. Self-contained 404.html
  const html404 = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Page Not Found (404) | AuditVane</title>
  <meta name="robots" content="noindex, follow">
  <link rel="icon" type="image/svg+xml" href="${BASE_URL}/assets/images/favicon.svg">
  <style>
    body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#080c12;color:#e6edf3;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px;text-align:center}
    .card{max-width:560px;background:#0d131c;border:1px solid #1e293b;border-radius:6px;padding:32px}
    a.btn{display:inline-block;margin:8px;padding:8px 16px;border-radius:4px;background:#3b82f6;color:#fff;text-decoration:none;font-weight:600;font-size:0.88rem}
    a.btn.sec{background:#121a26;border:1px solid #2c3a4f;color:#e6edf3}
  </style>
</head>
<body>
  <div class="card">
    <div style="font-family:ui-monospace,monospace;color:#0ea5e9;font-weight:700;font-size:0.82rem;margin-bottom:8px;">HTTP 404</div>
    <h1 style="margin:0 0 12px;font-size:1.5rem;">Resource Not Found</h1>
    <p style="color:#94a3b8;margin:0 0 20px;font-size:0.9rem;">The requested guide or URL could not be located on AuditVane. Return to the ${TOTAL_RULES}-rule DFIR + SOC workbench or browse all ${TOTAL_GUIDES} guides.</p>
    <div>
      <a class="btn" href="${BASE_URL}/">Open Workbench</a>
      <a class="btn sec" href="${BASE_URL}/methodology/">${TOTAL_RULES} Detection Rules</a>
      <a class="btn sec" href="${BASE_URL}/guides/">${TOTAL_GUIDES} Guides</a>
    </div>
  </div>
</body>
</html>`;
  writeOut('404.html', html404);
}

function buildSitemapRobotsAndLlms() {
  const staticPages = [
    { path: '/', lastmod: config.modifiedDate },
    { path: '/guides/', lastmod: config.modifiedDate },
    { path: '/methodology/', lastmod: config.modifiedDate },
    { path: '/about/', lastmod: config.publishedDate },
    { path: '/author/', lastmod: config.modifiedDate },
    { path: '/editorial-policy/', lastmod: config.publishedDate },
    { path: '/privacy-policy/', lastmod: config.modifiedDate },
    { path: '/terms-of-service/', lastmod: config.modifiedDate },
    { path: '/disclaimer/', lastmod: config.publishedDate },
    { path: '/contact/', lastmod: config.publishedDate }
  ];

  const pillarPages = PILLARS.map((p) => {
    const dates = (POSTS_BY_PILLAR.get(p.id) || []).map((x) => x.updated || config.modifiedDate).sort();
    return {
      path: `/guides/${p.id}/`,
      lastmod: dates[dates.length - 1] || config.modifiedDate
    };
  });

  const guidePages = ALL_POSTS.map((p) => ({
    path: `/guides/${p.slug}/`,
    lastmod: p.updated || config.modifiedDate
  }));

  const urls = [...staticPages, ...pillarPages, ...guidePages];

  // Clean 2026 XML Sitemap: ONLY <loc> and authentic W3C <lastmod>, zero deprecated priority/changefreq tags
  const sitemapXml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map((u) => `  <url>\n    <loc>${esc(BASE_URL + u.path)}</loc>\n    <lastmod>${esc(u.lastmod)}</lastmod>\n  </url>`).join('\n')}
</urlset>
`;
  writeOut('sitemap.xml', sitemapXml);

  // RFC 9309 compliant robots.txt: Disallow directives repeated inside EVERY named user-agent group
  // (per RFC 9309, bots matching a specific group ignore the wildcard '*' group).
  const basePath = new URL(BASE_URL).pathname.replace(/\/+$/, '');
  const disallowBlock = `Allow: /\nDisallow: ${basePath}/_src/\nDisallow: ${basePath}/scripts/`;
  const robotsTxt = `User-agent: Googlebot
${disallowBlock}

User-agent: Bingbot
${disallowBlock}

User-agent: Applebot
${disallowBlock}

User-agent: OAI-SearchBot
${disallowBlock}

User-agent: Claude-SearchBot
${disallowBlock}

User-agent: PerplexityBot
${disallowBlock}

User-agent: *
${disallowBlock}

Sitemap: ${BASE_URL}/sitemap.xml
`;
  writeOut('robots.txt', robotsTxt);

  // Optional /llms.txt index for non-Google AI developer/doc assistants
  // (Note: Google Search explicitly ignores llms.txt; included solely for optional agent discoverability.)
  const llmsLines = [
    '# AuditVane',
    '',
    `> Free, 100% client-side Microsoft 365 Unified Audit Log (UAL) flattener, Entra ID Sign-In BEC/AiTM incident workbench, and ${TOTAL_GUIDES}-guide DFIR knowledge base. Zero bytes uploaded to any server.`,
    '',
    '## Core Pages',
    `- [Live DFIR + SOC Workbench](${BASE_URL}/): Browser-based analyzer normalizing ${LOG_SCHEMAS.length} schemas (${LOG_SCHEMAS.join(', ')}) with ${TOTAL_RULES} deterministic ATT&CK rules across ${TOTAL_PACKS} packs.`,
    `- [All ${TOTAL_GUIDES} DFIR Guides](${BASE_URL}/guides/): Complete hub organized across ${PILLARS.length} topical pillars.`,
    `- [${TOTAL_RULES} Detection Rules (${DETECTION_RULES[0].id} to ${LAST_RULE_ID})](${BASE_URL}/methodology/): Trigger logic, FP notes, remediation, MITRE ATT&CK mappings, and Sentinel/XDR KQL queries.`,
    `- [Search Index JSON](${BASE_URL}/guides/search-index.json): Machine-readable index of all ${TOTAL_GUIDES} guide URLs, titles, descriptions, keywords, and MITRE IDs.`,
    `- [About AuditVane](${BASE_URL}/about/): Architecture, privacy guarantees, and open-source mission.`,
    `- [Editorial Policy](${BASE_URL}/editorial-policy/): Technical verification and accuracy standards.`,
    '',
    `## Guide Pillars (${PILLARS.length})`,
    ...PILLARS.map((p) => {
      const c = (POSTS_BY_PILLAR.get(p.id) || []).length;
      return `- [${p.label} (${c} guides)](${BASE_URL}/guides/${p.id}/): ${p.description}`;
    }),
    '',
    '## Key Flagship Guides',
    ...ALL_POSTS.filter((_, i) => i % Math.ceil(TOTAL_GUIDES / 15) === 0).slice(0, 15).map((g) => `- [${g.title}](${BASE_URL}/guides/${g.slug}/): ${g.description}`),
    '',
    '## Contact & Attribution',
    `- Publisher: ${config.publisherName} (${config.githubRepo})`,
    `- Contact: ${config.contactEmail}`,
    `- Last Updated: ${config.modifiedDate}`,
    ''
  ];
  writeOut('llms.txt', llmsLines.join('\n'));
}

// Validate uniqueness before writing
const seenSlugs = new Set();
for (const p of ALL_POSTS) {
  if (seenSlugs.has(p.slug)) throw new Error(`Duplicate guide slug detected: ${p.slug}`);
  seenSlugs.add(p.slug);
}

buildHomePage();
buildGuidesHub();
buildPillarHubs();
ALL_POSTS.forEach(buildPostPage);
buildStaticPages();
buildSitemapRobotsAndLlms();

console.log(`Built AuditVane static site successfully: ${TOTAL_GUIDES} guides + ${PILLARS.length} pillar hubs + 10 core/trust pages + search-index.json + sitemap.xml + robots.txt + llms.txt`);

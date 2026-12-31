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
const TOTAL_RECORD_TYPES = Object.keys(engine.RECORD_TYPES).length;
const TOTAL_AADSTS = Object.keys(engine.ENTRA_ERROR_CODES).length;
const LOG_SCHEMAS = ['Purview UAL', 'Entra Sign-In', 'Entra Audit', 'Defender XDR', 'Graph / Intune'];
const LAST_RULE_ID = DETECTION_RULES[DETECTION_RULES.length - 1].id;
const PACK_LABEL_MAP = new Map(RULE_PACKS.map((p) => [p.id, p.label]));

const config = JSON.parse(fs.readFileSync(path.join(__dirname, 'site.config.json'), 'utf8'));
const BASE_URL = config.baseUrl.replace(/\/+$/, '');
const DONATE_URL = config.donateUrl || 'https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G';
const ADSENSE_CLIENT = (config.adsenseClient || '').trim();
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
    publisher: { '@id': ORG_ID },
    potentialAction: {
      '@type': 'SearchAction',
      target: {
        '@type': 'EntryPoint',
        urlTemplate: `${BASE_URL}/guides/?q={search_term_string}`
      },
      'query-input': 'required name=search_term_string'
    }
  };
}

function inlineLogoSvg(uid = 'hdr') {
  const gId = `av-lg-${uid}`;
  const nId = `av-ln-${uid}`;
  return `<svg width="34" height="34" viewBox="0 0 64 64" aria-hidden="true" style="flex-shrink:0">
    <defs>
      <linearGradient id="${gId}" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stop-color="#0284c7"/>
        <stop offset="100%" stop-color="#0f766e"/>
      </linearGradient>
      <linearGradient id="${nId}" x1="0%" y1="100%" x2="100%" y2="0%">
        <stop offset="0%" stop-color="#38bdf8"/>
        <stop offset="100%" stop-color="#ffffff"/>
      </linearGradient>
    </defs>
    <rect x="4" y="4" width="56" height="56" rx="14" fill="#0b1120"/>
    <path d="M32 10L50 18V33C50 44.2 42.3 51.8 32 55C21.7 51.8 14 44.2 14 33V18L32 10Z" fill="url(#${gId})" fill-opacity="0.24" stroke="url(#${gId})" stroke-width="2.6"/>
    <circle cx="32" cy="32" r="12" fill="none" stroke="#38bdf8" stroke-opacity="0.38" stroke-width="1.5" stroke-dasharray="3 3"/>
    <path d="M23 41L31.5 20L40 41L32 36L23 41Z" fill="url(#${nId})"/>
    <circle cx="32" cy="32" r="2.6" fill="#0b1120" stroke="#38bdf8" stroke-width="1.5"/>
  </svg>`;
}

function renderDonateButton(variant, label = 'Support') {
  const cls = variant === 'nav'
    ? 'btn-nav-cyan donate-btn donate-btn-nav'
    : 'donate-btn donate-btn-' + variant;
  return `<a class="${cls}" href="${esc(DONATE_URL)}" target="_blank" rel="noopener noreferrer" aria-label="${esc(label)} AuditVane via PayPal (opens in new tab)" title="Support open-source DFIR tooling via PayPal">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>
          <span>${esc(label)}</span>
        </a>`;
}

const CHEVRON_DOWN_SVG = `<svg class="nav-chevron" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>`;

function renderHeader(prefix, activeNav) {
  const packCounts = RULE_PACKS.map((p) => ({
    ...p,
    count: DETECTION_RULES.filter((r) => r.pack === p.id).length
  }));
  const ruleGroups = [
    { title: 'Core, Exchange & Entra', items: packCounts.slice(0, 4) },
    { title: 'Cloud, DLP & Defender XDR', items: packCounts.slice(4, 8) },
    { title: 'Graph, Chains & AI / Passkeys', items: packCounts.slice(8, 11) }
  ];
  const pillarGroups = [
    { title: 'Telemetry & Email BEC', items: PILLARS.slice(0, 4) },
    { title: 'Collaboration, Roles & DLP', items: PILLARS.slice(4, 7) },
    { title: 'XDR, AI & IR Playbooks', items: PILLARS.slice(7, 10) }
  ];
  const wbUrl = homeHref(prefix);
  const rulesMegaHtml = ruleGroups.map((g) => `<div class="mega-col">
            <div class="mega-cat-title">${esc(g.title)}</div>
            ${g.items.map((p) => `<a class="mega-item" href="${prefix}methodology/?pack=${esc(p.id)}"><span>${esc(p.label)}</span><span class="mega-item-cnt">${p.count}</span></a>`).join('\n            ')}
          </div>`).join('\n          ');
  const guidesMegaHtml = pillarGroups.map((g) => `<div class="mega-col">
            <div class="mega-cat-title">${esc(g.title)}</div>
            ${g.items.map((p) => `<a class="mega-item" href="${prefix}guides/${esc(p.id)}/"><span>${esc(p.label)}</span><span class="mega-item-cnt">${(POSTS_BY_PILLAR.get(p.id) || []).length}</span></a>`).join('\n            ')}
          </div>`).join('\n          ');

  const isCurrent = (k) => (activeNav === k ? ' aria-current="page"' : '');

  return `<a class="skip-link" href="#main-content">Skip to content</a>
  <header class="site-header av-navbar">
    <div class="container header-inner">
      <a class="brand-link" href="${wbUrl}" aria-label="AuditVane Home">
        ${inlineLogoSvg('hdr')}
        <span class="brand-wordmark">
          <span class="brand-name">Audit<span>Vane</span></span>
          <span class="brand-sub">Zero-Upload · DFIR Console</span>
        </span>
      </a>
      <nav id="main-nav" class="main-nav" aria-label="Primary Navigation">
        <a class="nav-top-link" href="${wbUrl}"${isCurrent('home')}>Workbench</a>
        <div class="nav-dropdown is-mega">
          <a class="nav-top-link nav-drop-trigger" href="${prefix}methodology/"${isCurrent('methodology')} aria-haspopup="true" aria-expanded="false">Rules ${CHEVRON_DOWN_SVG}</a>
          <div class="mega-dropdown" role="menu">
            <div class="container mega-inner">
              <div class="mega-grid">${rulesMegaHtml}</div>
              <div class="mega-foot">
                <span class="mega-foot-note">All ${TOTAL_RULES} deterministic ATT&amp;CK rules run locally in browser RAM with zero log uploads.</span>
                <a class="mega-all-btn" href="${prefix}methodology/">All ${TOTAL_RULES} Detection Rules &rarr;</a>
              </div>
            </div>
          </div>
        </div>
        <div class="nav-dropdown is-mega">
          <a class="nav-top-link nav-drop-trigger" href="${prefix}guides/"${isCurrent('guides')} aria-haspopup="true" aria-expanded="false">Guides ${CHEVRON_DOWN_SVG}</a>
          <div class="mega-dropdown" role="menu">
            <div class="container mega-inner">
              <div class="mega-grid">${guidesMegaHtml}</div>
              <div class="mega-foot">
                <span class="mega-foot-note">${TOTAL_GUIDES} technical DFIR playbooks across ${PILLARS.length} pillars covering Purview, Entra, XDR, and Copilot.</span>
                <a class="mega-all-btn" href="${prefix}guides/">All ${TOTAL_GUIDES} DFIR Guides &rarr;</a>
              </div>
            </div>
          </div>
        </div>
        <div class="nav-dropdown">
          <button type="button" class="nav-top-link nav-drop-trigger" aria-haspopup="true" aria-expanded="false">Tools ${CHEVRON_DOWN_SVG}</button>
          <div class="std-dropdown" role="menu">
            <a href="${wbUrl}#workbench">Log Flattener &amp; Parser</a>
            <a href="${wbUrl}#tab-chains">Kill-Chain &amp; Risk Scorer <span class="nav-pill-new">New</span></a>
            <a href="${wbUrl}#tab-events">Event Timeline &amp; Exports</a>
            <a href="${wbUrl}#tab-iocs">IOC Defanger &amp; Matrix</a>
            <a href="${wbUrl}#tab-packs">Rule Pack Toggles (${TOTAL_RULES})</a>
            <a href="${wbUrl}#tab-lookups">AADSTS &amp; RecordType Lookup</a>
          </div>
        </div>
        <a class="nav-top-link" href="${prefix}about/"${isCurrent('about')}>About</a>
        <div class="nav-dropdown">
          <button type="button" class="nav-top-link nav-drop-trigger" aria-haspopup="true" aria-expanded="false">Resources ${CHEVRON_DOWN_SVG}</button>
          <div class="std-dropdown" role="menu">
            <a href="${prefix}author/">Research Team</a>
            <a href="${prefix}editorial-policy/">Editorial Policy</a>
            <a href="${prefix}privacy-policy/">Privacy Policy</a>
            <a href="${prefix}terms-of-service/">Terms of Service</a>
            <a href="${prefix}disclaimer/">Security Disclaimer</a>
            <a href="${prefix}sitemap.xml">XML Sitemap</a>
            <a href="${prefix}llms.txt">llms.txt Index</a>
            <a href="${esc(config.githubRepo)}" target="_blank" rel="noopener noreferrer">GitHub Source &#8599;</a>
          </div>
        </div>
      </nav>
      <div class="header-actions">
        <button id="header-search-btn" class="nav-icon-btn" type="button" aria-label="Search Guides and Rules" title="Search Guides & Rules (Ctrl+K)">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
        </button>
        ${renderDonateButton('nav', 'Support')}
        <a class="btn-nav-main" href="${prefix}contact/"${isCurrent('contact')}>
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2"/><path d="M6 16c.8-1.5 2-2 3-2s2.2.5 3 2M14 10h4M14 14h3"/></svg>
          <span>Contact Us</span>
        </a>
        <button id="mobile-menu-btn" class="mobile-menu-btn" type="button" aria-expanded="false" aria-controls="mobile-drawer" aria-label="Open Navigation Menu">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" aria-hidden="true"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/></svg>
        </button>
      </div>
    </div>
  </header>

  <div id="mobile-drawer-backdrop" class="mobile-drawer-backdrop" hidden></div>
  <aside id="mobile-drawer" class="mobile-drawer" aria-label="Mobile Navigation" hidden>
    <div class="mobile-drawer-head">
      <a class="brand-link" href="${wbUrl}">${inlineLogoSvg('mob')}<span class="brand-wordmark"><span class="brand-name">Audit<span>Vane</span></span><span class="brand-sub">DFIR Console</span></span></a>
      <button id="mobile-drawer-close" class="nav-icon-btn" type="button" aria-label="Close Menu">&times;</button>
    </div>
    <nav class="mobile-drawer-nav">
      <a href="${wbUrl}">Workbench</a>
      <a href="${prefix}methodology/">Detection Rules <span class="drawer-badge">${TOTAL_RULES}</span></a>
      <a href="${prefix}guides/">DFIR Guides <span class="drawer-badge drawer-badge-new">${TOTAL_GUIDES}</span></a>
      <a href="${wbUrl}#tab-chains">Kill-Chain &amp; Risk <span class="drawer-badge drawer-badge-hot">New</span></a>
      <a href="${wbUrl}#tab-lookups">AADSTS &amp; RecordType Lookup</a>
      <a href="${prefix}about/">About AuditVane</a>
      <a href="${prefix}author/">Research Team</a>
      <a href="${prefix}editorial-policy/">Editorial Policy</a>
      <a href="${prefix}privacy-policy/">Privacy Policy</a>
      <a href="${prefix}terms-of-service/">Terms of Service</a>
    </nav>
    <div class="mobile-drawer-foot">
      <a class="btn-nav-cyan" href="${esc(DONATE_URL)}" target="_blank" rel="noopener noreferrer">Support via PayPal</a>
      <a class="btn-nav-main" href="${prefix}contact/">Contact Us</a>
    </div>
  </aside>

  <div id="quick-search-modal" class="quick-search-backdrop" role="dialog" aria-modal="true" aria-labelledby="quick-search-title" hidden>
    <div class="quick-search-card">
      <div class="quick-search-head">
        <strong id="quick-search-title">Quick Search — AuditVane</strong>
        <button id="quick-search-close" class="mini-btn" type="button">Esc</button>
      </div>
      <form class="quick-search-form" action="${prefix}guides/" method="GET">
        <input id="quick-search-input" type="search" name="q" placeholder="Search 525 guides, AADSTS50076, New-InboxRule, KQL..." autocomplete="off">
        <button type="submit" class="av-footer-search-btn">Search</button>
      </form>
      <div class="quick-search-links">
        <a href="${prefix}methodology/?pack=identity_gov">Kill-Chain Rules</a>
        <a href="${prefix}guides/entra-aitm/">AiTM &amp; AADSTS</a>
        <a href="${prefix}guides/bec-exchange/">BEC Inbox Rules</a>
        <a href="${prefix}guides/defender-xdr-kql/">Defender KQL</a>
        <a href="${wbUrl}#tab-lookups">Offline Lookup Tables</a>
      </div>
    </div>
  </div>`;
}

function renderFooter(prefix) {
  const wbUrl = homeHref(prefix);
  const footPillars = PILLARS.slice(0, 10);
  return `<footer class="site-footer av-footer">
    <div class="av-footer-cta">
      <div class="container av-footer-cta-inner">
        <div>
          <div class="av-footer-cta-title">Investigate Faster with AuditVane</div>
          <p class="av-footer-cta-sub">Search ${TOTAL_GUIDES} Microsoft 365 &amp; Entra ID forensics guides, ${TOTAL_AADSTS} AADSTS codes, ${TOTAL_RECORD_TYPES} RecordTypes, and ${TOTAL_RULES} ATT&amp;CK rules—zero logs ever leave your browser.</p>
        </div>
        <form class="av-footer-search-form" action="${prefix}guides/" method="GET" role="search" aria-label="Search AuditVane guides">
          <input type="search" name="q" placeholder="Search 525 guides, AADSTS codes, KQL..." aria-label="Search guides">
          <button type="submit" class="av-footer-search-btn">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            <span>Search</span>
          </button>
        </form>
      </div>
    </div>

    <div class="av-footer-main">
      <div class="container av-footer-grid">
        <div class="av-footer-brand-col">
          <a class="av-footer-brand-card" href="${wbUrl}" aria-label="AuditVane Home">
            ${inlineLogoSvg('ftr')}
            <span class="av-footer-card-words">
              <span class="av-footer-card-name">Audit<span>Vane</span></span>
              <span class="av-footer-card-sub">Zero-Upload DFIR + SOC</span>
            </span>
          </a>
          <p class="av-footer-desc">
            Client-side forensics console normalizing ${LOG_SCHEMAS.length} Microsoft telemetry schemas with ${TOTAL_RULES} deterministic ATT&amp;CK rules across ${TOTAL_PACKS} packs, kill-chain correlation, and ${TOTAL_GUIDES} technical playbooks.
          </p>
          <div class="av-footer-trust">
            <div class="av-footer-trust-item"><span class="av-footer-trust-dot" aria-hidden="true"></span><span>100% Free &amp; Open-Source DFIR Tool</span></div>
            <div class="av-footer-trust-item"><span class="av-footer-trust-dot" aria-hidden="true"></span><span>Client-Side Processing (0 B Log Upload)</span></div>
            <div class="av-footer-trust-item"><span class="av-footer-trust-dot" aria-hidden="true"></span><span>${TOTAL_RULES} ATT&amp;CK Rules · ${LOG_SCHEMAS.length} Normalized Schemas</span></div>
          </div>
          <div class="av-footer-social-title">Connect &amp; Support</div>
          <div class="av-footer-social-list">
            <a class="av-social-btn" href="${esc(config.githubRepo)}" target="_blank" rel="noopener noreferrer" aria-label="AuditVane GitHub Repository" title="GitHub Repository">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55 0-.27-.01-1.17-.02-2.12-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.27-1.68-1.27-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.75 1.18 1.75 1.18 1.02 1.75 2.68 1.24 3.33.95.1-.74.4-1.24.73-1.53-2.55-.29-5.23-1.28-5.23-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .96-.31 3.15 1.18a10.96 10.96 0 0 1 5.74 0c2.19-1.49 3.15-1.18 3.15-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>
            </a>
            <a class="av-social-btn" href="${esc(DEV_URL)}" target="_blank" rel="noopener noreferrer" aria-label="Xpert4Cyber on GitHub" title="Developer Profile">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>
            </a>
            <a class="av-social-btn" href="mailto:${esc(config.contactEmail)}" aria-label="Email AuditVane" title="Email Security & Support">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><polyline points="22,6 12,13 2,6"/></svg>
            </a>
            <a class="av-social-btn" href="${esc(DONATE_URL)}" target="_blank" rel="noopener noreferrer" aria-label="Support AuditVane via PayPal" title="Support via PayPal">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>
            </a>
          </div>
        </div>

        <div class="av-footer-col">
          <div class="av-footer-col-title">Detection Rules</div>
          <ul>
            <li><a href="${prefix}methodology/" class="is-highlight-cyan">All ${TOTAL_RULES} Rules Catalog</a></li>
            ${RULE_PACKS.map((p) => p.id === 'identity_gov'
              ? `<li><a href="${prefix}methodology/?pack=${esc(p.id)}" class="is-highlight-purple">${esc(p.label)}</a> <span class="av-new-badge">New</span></li>`
              : `<li><a href="${prefix}methodology/?pack=${esc(p.id)}">${esc(p.label)}</a></li>`).join('\n            ')}
          </ul>
        </div>

        <div class="av-footer-col">
          <div class="av-footer-col-title">DFIR Tools &amp; Exports</div>
          <ul>
            <li><a href="${wbUrl}#workbench">Purview UAL Flattener</a></li>
            <li><a href="${wbUrl}#tab-chains">Kill-Chain &amp; Risk Scorer</a></li>
            <li><a href="${wbUrl}#tab-events">Event Timeline &amp; Filters</a></li>
            <li><a href="${wbUrl}#tab-iocs">IOC Defanger &amp; Matrix</a></li>
            <li><a href="${wbUrl}#tab-packs">Rule Pack Toggles</a></li>
            <li><a href="${wbUrl}#tab-lookups">AADSTS &amp; RecordTypes</a></li>
            <li><a href="${wbUrl}#tab-events">Sigma YAML &amp; STIX 2.1</a></li>
            <li><a href="${wbUrl}#tab-events">Sentinel / XDR KQL Pack</a></li>
          </ul>
        </div>

        <div class="av-footer-col">
          <div class="av-footer-col-title">Guides &amp; Learn</div>
          <ul>
            <li><a href="${prefix}guides/" class="is-strong-white">${TOTAL_GUIDES} Guides Hub</a> <span class="av-new-badge">Hub</span></li>
            ${footPillars.map((p) => `<li><a href="${prefix}guides/${esc(p.id)}/">${esc(p.shortLabel)}</a></li>`).join('\n            ')}
          </ul>
        </div>

        <div class="av-footer-col">
          <div class="av-footer-col-title">Project &amp; Legal</div>
          <ul>
            <li><a href="${prefix}about/">About AuditVane</a></li>
            <li><a href="${prefix}contact/">Contact &amp; Disclosure</a></li>
            <li><a href="${prefix}author/">Research Team</a></li>
            <li><a href="${prefix}editorial-policy/">Editorial Policy</a></li>
            <li><a href="${prefix}privacy-policy/">Privacy Policy</a></li>
            <li><a href="${prefix}terms-of-service/">Terms of Service</a></li>
            <li><a href="${prefix}disclaimer/">Security Disclaimer</a></li>
            <li><a href="${prefix}sitemap.xml">XML Sitemap</a></li>
            <li><a href="${prefix}llms.txt">llms.txt Index</a></li>
          </ul>
        </div>
      </div>
    </div>

    <div class="av-footer-bottom">
      <div class="container av-footer-bottom-inner">
        <div class="av-footer-copy">
          <span>&copy; 2027 AuditVane Security Research. Not affiliated with Microsoft.</span>
          <a class="dev-badge-link" href="${esc(DEV_URL)}" target="_blank" rel="noopener noreferrer" aria-label="Developed by ${esc(DEV_NAME)} on GitHub (opens in new tab)" title="Visit ${esc(DEV_NAME)} on GitHub">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55 0-.27-.01-1.17-.02-2.12-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.27-1.68-1.27-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.75 1.18 1.75 1.18 1.02 1.75 2.68 1.24 3.33.95.1-.74.4-1.24.73-1.53-2.55-.29-5.23-1.28-5.23-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .96-.31 3.15 1.18a10.96 10.96 0 0 1 5.74 0c2.19-1.49 3.15-1.18 3.15-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>
            <span>${esc(DEV_NAME)}</span>
          </a>
        </div>
        <div class="av-footer-status-wrap">
          <span class="av-footer-status"><span class="av-footer-status-dot" aria-hidden="true"></span>Zero-Upload Engine Ready</span>
        </div>
        <div class="av-footer-legal-links">
          <a href="${prefix}terms-of-service/">Terms</a>
          <a href="${prefix}privacy-policy/">Privacy</a>
          <a href="${prefix}disclaimer/">Disclaimer</a>
          <a href="${prefix}about/">About</a>
          <a href="${prefix}contact/">Contact</a>
        </div>
      </div>
    </div>
  </footer>`;
}

const INLINE_CURSOR_STYLE = `<style>:root{--av-cur:url("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAATGSURBVFhH7dZ9TFVlHAfwwwLuebkHpinp0LRbuRaba2G2NiuVctqczRiZrxkCwuQlCrzc93OvpqIJCkqBeIH0IggJFKBIEDJECVEREBFIL3IxQchr9z7n5TmXp0Fza+cPMwXWmp/t+eec3/P7nX3Ps7ODYf81OFOqkF6bMCPDPZhi5KHJ24v5+3tI74+/HeVTPY3FCDeeQIT2aD22Wv2ctGR8IeTmYSwe1v58HU7fVQIpg+WOx/rt86Rl44rcVnzPcuU3aGkf4uYerBAIwxEej9izDsMwN2ntuJBvL+lOa7SK5/pYLvuq3bkit14g9FmI+GJ/CoYtdJfWjznSVFT/VW2n2GV3CQWdTmdmq9255WQ7RxkOu8iEA2flK8N9pHvGlCfzfWHsqRax0y4K9bcF9lCL3Xmg5b5DeaYX+GzPgZQ61Uau3zp+50LGFKZ9cryB77rvEi4PunjTZcDFNLIwsgHA0DOD/MtJ+QKlSeGocP1a6d4x4WkoNAZk1XBXhkQhqQOK6kssiqq0ImWDHUXXDQ1vrr3LvpVRIZDqvYiKMSZhGPaMtMcTkTHHI/32l8E8qwg1zTxapk1H1KTZaOqLb6Ct5++h0HqHGFllA8ssDTyl3uOSx5tq6IANz0r7PDZPJv/jKTsK0eEuQdS1iGiW/9LRBxhZazJ+QlG/sK6wyj42uLwHLM9r5ibpkyCtNN2i1oS+Ju31WHB9/iLKmId+6OGhpsmBlihTR4e/+v5alHDBiTaddYibK/vAxvIesKrkBliW385OM6VBWsWw8pDIVdJ+/5qnLtdPZshFZ20OmNohQs0lHo0koWoCKPwcEDdV9XPhp3vBhlIrCCq+AZYXdIPFR6+xsxJzIZ2gHaYjP9/zROdCzpzwkRksqPqmXWgccPHp16FgbIXQ2MwJuobfQUx1HwiruAXWlVpBYNGv4IOCLrDQco19M7udVSSXC7RS5aJjY2vogJWPey6QG85Yhos7+mHbkChc7Idc3W2BO2Vl2ey2+8BQP+CIr7njiDjd6/y0rMcZeKIbLM3vBG8f6QCvH25jFclVvLdKC73iYnvkgav9pN0fCWW0DH13xQZbB0Xh4oDI1dp4ruwmy8ZXdwEvfQokNV8jSp2IKPUOJFdtQ3IVg2iVDtEJauSlVCIvZRzyVsYi77joP+gFAXOk/f8RbTrWmXy+C7YOicKFfsjV2gQuq83umLnTzFHK3VfJ0PgsMizOTIV9aaZCYsxUSLSZCtlipkMizHRwmJkODjHTwZ+Z6Y3rMwivF+ZT1Oxp0hkPJTda6piaq2LLIBQa70D+x5ss+DD3DE9q9kFiwYogknzenyBemkEQM3wfZWHYZC/pjIeSGY4URJU1jSZQd5vndp7vdZLaVBcRrt3njk9/hyB8Z0j3jCmZIedgUF4t33wXCkU3WIdi91GeSki+5k4pAmQy35F3Or6/a7g+h1mceZKrsfHshqJGjtQddOGLPlozEj2GKbyl9WNOps+OmJmYK3zbPOCU69NFPMp0aEKif4DQZwfiukw0N7WII1UpVvfJryyZkOgfwHXmdwldJiK06cPEe+siJyz6B2RMzhxcl4GI6F3HcPnMiYv+73DtN6GkYv68CY1e6q+PyBRaev2p/5U/AUjoeWHVuDVeAAAAAElFTkSuQmCC") 4 2,auto;--av-cur-ptr:url("data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAAATOSURBVFhH7ZZ7UBVVHMfP7r12wSsYk40zGhSI+Zi0csqmRCcMKHwkpNiUCVMpSuRMUpIBA+juvfISrqOWTl5NRFG08DGaPOW5u3d4yGN4SfcKgoC8JN5n95zdWpr+2ZlGEK7TH35mfv+c8/v9zvec+Z1zfgD876CK5ymHnhx6ZiFJsxIZdeswCDw+TTltfaJKnWQBah0rqaPySoB/4lyli3WJr9TKArbntmCHgyVIRRV3gcDTbko3q0LSLB9V1Y6PNIzy849VI5JmBBByORgAQCh9rYJax3aFlt7HxtZBlNSAofvFZkRQrESGZyYD710apf+UM03H1e8ovIdPdvRhQ6MA9bUIbs7sEqbpOUzuK6gCWw1OypgpRa3jCj7NMovGjoc41jwsfFXKCx+zPPLOGcBOp8xIpWd7QfA5T2XclEHQ7KU16Q04rrkfby0bFL+vEvC5u4KYbObFz4r68cIzFkxQDAJ7roTKJaOMnzQkzRxfnlovBJQPiclNUGrqF6Xs8kapqLZV4u4PSx/lP8Svp9QhgmZFIiIrHayPnq7MMSlIitEvPtOIQqpHRHnxPfuSJK3DS5Ldcy5SdoVF+ql+SFyb0YJWnjXxaprBZHR+HfjyhKsyz+NDcd86/lyHw2r+ETB/iduYANkMxjQpo2VU8sp4gDdd5qBHagHUxhQJJFU0AIJS1ypTPR40G2AbVyr5lw2LFZ1QCo85OrZ7Lx9/qbFXkIx3hkWvjDa0MZ2F69Ny4Hsp1+GshFxEUAwGe65GTr4uKGad/BruqBjAP9SMiJY/8VgdyHajeUTyze3GG35v4H1/K4LrLmRDzzPX4KqTl6Bj4jVE0IxIRORcB1ui7ZVpx89+09uygLg/evC2yiEceHtITLozIu683S965/XgjZkW3u9KCfT5tRCuSc2AHslXoZvxAlx+7DScl3iWV9GFiIjKt4BtRxcpU48PvellWYDuTjdKbOlDu+t6UUB5Dw4oaUfbuUZhy40K6HfFBD+8mAe9U29C91/S4YoT5+EbP56CrxqOQZfYI/AZKlsg9hcNga8v+CjTP5oDhQ6ygIjqB9jQ2ov0dztRWEMr2l1tEfyz66DjYdOwQwLb75BQPPBsXOHgzNiCIbuYWyMzDuSMavVZ0FaXyWvoDEHOQVCMBEIuhQAAVMpl/htJIgiKxSFl7fhQay/SmTvGBASbzPyi42UCQTOjRHRxGRGVf/uRFplXSQadj9TYL5Ov6fj7C5WO6wssbkOGlh6ks3SgvTUtwrrLtby8KxCZp7dZEbTSxsb5RVvbF+aO1wBwHf9HptJxlk+ym/Ch1h5Em9tQUHEzr43jeIJmy9Tvh7pr7BfNn9ixThC1jjVtuG7GhnvdKKyyXVhirBQIioVg52lf7WKf1wCYZaeMmVIIirm2Kq0Bx1u6kN/Nu7zcD4Dowhj1W1+4TZ/uOEfpP+WQFHvyFWO1EFLSydvFl0CCZquAx3fvajSucsdsvaP/F5Jm4mcmlMJlybUCQbMQ7ErZpF3wwVIAZmuVvtaB5vaSchsmV3147kH1m5+/o9U6z1a6WQ+aCxx7SKILasDqb1bb2CxwnvwnMxF0nCdBs4OqzXofrYvHEgDmTG3TMT5cNXazli6YMcP1eeXME8TK9/0pf/MX0QGj9lBcztEAAAAASUVORK5CYII=") 4 2,pointer}html,body{min-height:100vh;cursor:var(--av-cur) !important}html a,html a *,html button,html button *,html summary,html summary *,html label,html label *,html select,html option,html [role="button"],html [role="button"] *,html [role="tab"],html [role="tab"] *,html [role="menuitem"],html [role="menuitem"] *,html input[type="checkbox"],html input[type="radio"],html input[type="submit"],html input[type="button"],html input[type="file"],html .preset-card,html .preset-card *,html .dropzone,html .dropzone *,html .pack-card,html .pack-card *,html .data-table tbody tr,html .data-table tbody tr *,html .events-table tbody tr,html .events-table tbody tr *,html .faq-item summary,html .faq-item summary *,html .paste-panel summary,html .paste-panel summary *,html .defang-toggle,html .defang-toggle *,html .pillar-tab,html .pillar-nav-chip,html .code-copy-btn,html .scroll-top-btn,html .scroll-top-btn *,html .nav-top-link,html .nav-top-link *,html .nav-icon-btn,html .nav-icon-btn *,html .mobile-menu-btn,html .mobile-menu-btn *,html .ht-search-btn,html .av-footer-search-btn,html .av-footer-search-btn *{cursor:var(--av-cur-ptr) !important}html input[type="text"],html input[type="search"],html input[type="email"],html input[type="url"],html input[type="number"],html input[type="password"],html input:not([type]),html textarea,html [contenteditable="true"]{cursor:text !important}html button:disabled,html input:disabled,html select:disabled,html [aria-disabled="true"]{cursor:not-allowed !important}</style>`;

function renderHead({ title, description, canonicalUrl, prefix, ogType = 'website', jsonLd = [], extraScripts = '' }) {
  const ldScripts = jsonLd.map((obj) => `<script type="application/ld+json">\n${JSON.stringify(obj, null, 2)}\n</script>`).join('\n  ');
  const adsenseScript = ADSENSE_CLIENT
    ? `<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${esc(ADSENSE_CLIENT)}"\n     crossorigin="anonymous"></script>`
    : '';
  const headExtras = [INLINE_CURSOR_STYLE, ldScripts, extraScripts, adsenseScript].filter(Boolean).join('\n  ');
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
  <meta name="theme-color" content="#0284c7">
  <link rel="dns-prefetch" href="https://pagead2.googlesyndication.com">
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
  ${headExtras}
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
  'mitre-ir-playbooks': [`${DETECTION_RULES[0].id}–${LAST_RULE_ID.replace(/^AV-/, '')}`, 'ATT&CK']
};

function renderPillarDistributionSvg() {
  const shades = ['#0b1120', '#162d47', '#0c4a6e', '#0369a1', '#0284c7', '#0e7490', '#0f766e', '#115e59', '#334155', '#64748b'];
  const segs = PILLARS.map((p, i) => {
    const count = (POSTS_BY_PILLAR.get(p.id) || []).length;
    const pct = Math.round((count / Math.max(1, TOTAL_GUIDES)) * 100);
    return `<span class="pillar-dist-seg" style="flex-grow:${count};background:${shades[i % shades.length]};" title="${esc(p.label)}: ${count} guides (${pct}%)"></span>`;
  }).join('');
  return `<div class="pillar-dist-bar">
        <div class="pillar-dist-meta">
          <span><strong>${TOTAL_GUIDES}</strong> published playbooks across <strong>${PILLARS.length}</strong> pillars</span>
          <span class="pillar-dist-note">0 orphan guides · Min 3 inbound links</span>
        </div>
        <div class="pillar-dist-track" role="img" aria-label="Proportional distribution of ${TOTAL_GUIDES} guides across ${PILLARS.length} forensic pillars">${segs}</div>
      </div>`;
}

function renderPillarHubGrid(linkPrefix, headingTag = 'h3') {
  return `<div class="pillar-hub-grid" aria-label="Topic Pillar Hubs">
        ${PILLARS.map((p, idx) => {
          const count = (POSTS_BY_PILLAR.get(p.id) || []).length;
          const num = String(idx + 1).padStart(2, '0');
          const icon = PILLAR_ICON_SVGS[p.id] || PILLAR_ICON_SVGS['purview-ual'];
          const chips = PILLAR_TELEMETRY_TAGS[p.id] || [];
          return `
        <article class="pillar-hub-card">
          <div class="pillar-card-head">
            <span class="pillar-icon-box" aria-hidden="true">${icon}</span>
            <div class="pillar-card-titles">
              <div class="pillar-card-eyebrow">
                <span class="pillar-num">${num}</span>
                <span class="pillar-count-text">${count} guides</span>
              </div>
              <${headingTag}><a href="${esc(linkPrefix + p.id)}/">${esc(p.label)}</a></${headingTag}>
            </div>
          </div>
          <p>${esc(p.description)}</p>
          <div class="pillar-card-foot">
            <span class="pillar-card-topics">${chips.map((c) => esc(c)).join(' · ')}</span>
            <a class="pillar-open-link" href="${esc(linkPrefix + p.id)}/">Explore <svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8h10M9 4l4 4-4 4"/></svg></a>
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
        softwareVersion: '3.0.0',
        isAccessibleForFree: true,
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        featureList: [
          `Local browser Web Worker parsing across ${LOG_SCHEMAS.length} Microsoft log schemas`,
          `${TOTAL_RULES} deterministic MITRE ATT&CK rules across ${TOTAL_PACKS} toggleable packs`,
          'Multi-stage kill-chain correlation and 0–100 actor risk scoring',
          `Offline AADSTS error code decoder (${TOTAL_AADSTS} codes) and RecordType lookup (${TOTAL_RECORD_TYPES} types)`,
          'Formula-safe CSV, Case JSON v3.0, Sentinel KQL, Splunk SPL, Sigma YAML, STIX 2.1, Markdown, and printable HTML reports',
          'SHA-256 local evidence integrity hashing and IOC defanging'
        ],
        description: `Zero-upload DFIR and SOC browser workbench normalizing ${LOG_SCHEMAS.length} Microsoft telemetry schemas, evaluating ${TOTAL_RULES} deterministic ATT&CK rules across ${TOTAL_PACKS} packs, correlating multi-stage attack chains, and linking ${TOTAL_GUIDES} technical playbooks.`,
        publisher: { '@id': ORG_ID },
        isPartOf: { '@id': WEBSITE_ID }
      }
    ]
  };

  const presetMeta = [
    {
      key: 'bec',
      title: 'Email Hack (BEC)',
      desc: 'Hidden inbox rules',
      icon: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2"/><polyline points="2 6 12 13 22 6"/></svg>`
    },
    {
      key: 'aitm',
      title: 'MFA Phishing (AiTM)',
      desc: 'Stolen login & MFA',
      icon: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>`
    },
    {
      key: 'exfil',
      title: 'SharePoint Theft',
      desc: 'Mass downloads & roles',
      icon: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/><line x1="12" y1="11" x2="12" y2="17"/><polyline points="9 14 12 11 15 14"/></svg>`
    },
    {
      key: 'xdr',
      title: 'Defender & Intune',
      desc: 'Email, URL & devices',
      icon: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`
    },
    {
      key: 'killchain',
      title: 'Full Attack Chain',
      desc: 'All 5 log types',
      icon: `<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 12h4l2.5-6 3 12L16 12h4"/></svg>`
    }
  ];

  const presetCardsHtml = presetMeta.map((p) => {
    const isDefault = p.key === 'bec';
    return `<button class="preset-card${isDefault ? ' is-active' : ''}" type="button" data-sample-key="${p.key}" aria-pressed="${isDefault ? 'true' : 'false'}">
              <span class="preset-glass-icon" aria-hidden="true">${p.icon}</span>
              <span class="preset-glass-text">
                <span class="preset-glass-title">${esc(p.title)}</span>
                <span class="preset-glass-desc">${esc(p.desc)}</span>
              </span>
              <span class="preset-toggle-dot" aria-hidden="true">
                <svg width="11" height="11" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 8.5l3.2 3.2L13 5"/></svg>
              </span>
            </button>`;
  }).join('\n            ');

  const heroPipelineSvg = `<svg class="hero-pipeline-svg" viewBox="0 0 560 212" width="560" height="212" role="img" aria-label="Animated architecture diagram showing ${LOG_SCHEMAS.length} normalized Microsoft log schemas flowing into the local AuditVane ${TOTAL_RULES}-rule browser engine with zero log uploads and exporting CSV, KQL, Sigma YAML, STIX 2.1, and Markdown evidence">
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
      <text x="415" y="64" font-size="8.8" fill="#94a3b8">Kill Chains · Risk</text>

      <rect x="404" y="79" width="144" height="42" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="404" y="79" width="3" height="42" rx="1" fill="#3b82f6"/>
      <text x="415" y="97" font-size="9.2" font-weight="700" fill="#60a5fa">ATT&amp;CK MAP</text>
      <text x="415" y="112" font-size="8.8" fill="#94a3b8">${TOTAL_PACKS} Packs · T-IDs</text>

      <rect x="404" y="127" width="144" height="42" rx="3" fill="#0d131c" stroke="#2c3a4f"/>
      <rect x="404" y="127" width="3" height="42" rx="1" fill="#10b981"/>
      <text x="415" y="145" font-size="9.2" font-weight="700" fill="#34d399">EVIDENCE OUT</text>
      <text x="415" y="160" font-size="8.8" fill="#94a3b8">CSV·KQL·Sigma·STIX</text>
    </g>

    <line x1="12" y1="191" x2="548" y2="191" stroke="#1e293b" stroke-width="1"/>
    <text x="280" y="204" text-anchor="middle" font-family="ui-monospace, Consolas, Menlo, monospace" font-size="8.3" fill="#6b7e96" letter-spacing="0.8">UTC NORMALIZED  ·  SHA-256 LOCAL DIGEST  ·  ZERO LOGS UPLOADED</text>
  </svg>`;

  const body = `
  <section class="ht-hero">
    <div class="ht-hero-glow" aria-hidden="true"></div>
    <div class="container ht-hero-grid">
      <div class="ht-hero-copy">
        <div class="ht-hero-badge">${TOTAL_RULES} ATT&amp;CK Rules · ${TOTAL_GUIDES} DFIR Guides · Zero Log Uploads</div>
        <h1 class="ht-hero-title">Microsoft 365 &amp; Entra ID <span class="ht-hero-highlight">Forensics Workbench</span></h1>
        <p class="ht-hero-subtitle">
          Drop raw Purview UAL CSVs, Entra Sign-In/Audit JSON, Defender XDR exports, or Graph/Intune logs to flatten nested schemas, correlate UTC timelines &amp; multi-stage kill chains, score actor risk (0–100), and export KQL, Sigma YAML, STIX 2.1, CSV, and Markdown locally in RAM.
        </p>
        <form class="ht-search-box" action="guides/" method="GET" role="search" aria-label="Search AuditVane guides and detection playbooks">
          <svg class="ht-search-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
          <input type="search" name="q" placeholder="Search ${TOTAL_GUIDES} guides, AADSTS50076, New-InboxRule, KQL..." aria-label="Search DFIR guides">
          <button type="submit" class="ht-search-btn">Search</button>
        </form>
        <div class="ht-quick-tags" aria-label="Popular topics">
          <span class="ht-quick-label">Popular:</span>
          <a class="ht-quick-tag" href="guides/?q=AuditData">AuditData JSON</a>
          <a class="ht-quick-tag" href="guides/?q=New-InboxRule">New-InboxRule</a>
          <a class="ht-quick-tag" href="guides/entra-aitm/">AiTM Evilginx</a>
          <a class="ht-quick-tag" href="guides/?q=AADSTS">AADSTS Codes</a>
          <a class="ht-quick-tag" href="guides/defender-xdr-kql/">Defender KQL</a>
          <a class="ht-quick-tag" href="guides/oauth-identity/">OAuth Grants</a>
          <a class="ht-quick-tag" href="guides/?q=Copilot">Copilot Logs</a>
        </div>
        <div class="ht-hero-actions">
          <a class="ht-btn-light" href="#workbench">Launch Live Workbench</a>
          <a class="ht-btn-outline-light" href="methodology/">Browse ${TOTAL_RULES} Detection Rules</a>
        </div>
        <div class="ht-hero-stats">
          <div class="ht-stat"><div class="ht-stat-val">${TOTAL_RULES}</div><div class="ht-stat-lbl">ATT&amp;CK Rules</div></div>
          <div class="ht-stat"><div class="ht-stat-val">100%</div><div class="ht-stat-lbl">Local RAM Privacy</div></div>
          <div class="ht-stat"><div class="ht-stat-val">0 B</div><div class="ht-stat-lbl">Logs Uploaded</div></div>
          <div class="ht-stat"><div class="ht-stat-val">${TOTAL_GUIDES}</div><div class="ht-stat-lbl">DFIR Playbooks</div></div>
        </div>
      </div>

      <aside class="ht-dock-card" aria-label="Essential DFIR Quick Launch">
        <div class="ht-dock-head">
          <div class="ht-dock-head-copy">
            <span class="ht-dock-title">Essential DFIR Quick Launch</span>
            <span class="ht-dock-sub">Jump directly to any local module</span>
          </div>
          <span class="ht-live-pill"><span class="ht-live-dot" aria-hidden="true"></span>In-Browser</span>
        </div>
        <div class="ht-dock-list">
          <a class="ht-dock-item" href="#workbench">
            <span class="ht-dock-icon" aria-hidden="true"><svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg></span>
            <span class="ht-dock-text"><strong>Flatten Purview UAL CSV</strong><span>RFC 4180 JSON &amp; Name/Value collapse</span></span>
            <span class="ht-dock-tag">${LOG_SCHEMAS.length} schemas</span>
            <span class="ht-dock-arrow" aria-hidden="true"><svg aria-hidden="true" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3.5L10.5 8 6 12.5"/></svg></span>
          </a>
          <a class="ht-dock-item" href="#tab-chains">
            <span class="ht-dock-icon" aria-hidden="true"><svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12h4l2.5-6 3 12L16 12h4"/></svg></span>
            <span class="ht-dock-text"><strong>Kill-Chain &amp; Risk Scorer</strong><span>Multi-stage correlation · 0–100 score</span></span>
            <span class="ht-dock-tag">8 chains</span>
            <span class="ht-dock-arrow" aria-hidden="true"><svg aria-hidden="true" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3.5L10.5 8 6 12.5"/></svg></span>
          </a>
          <a class="ht-dock-item" href="#tab-lookups">
            <span class="ht-dock-icon" aria-hidden="true"><svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg></span>
            <span class="ht-dock-text"><strong>AADSTS &amp; RecordType Lookup</strong><span>${TOTAL_AADSTS} Entra codes · ${TOTAL_RECORD_TYPES} Purview types</span></span>
            <span class="ht-dock-tag">${TOTAL_AADSTS + TOTAL_RECORD_TYPES} codes</span>
            <span class="ht-dock-arrow" aria-hidden="true"><svg aria-hidden="true" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3.5L10.5 8 6 12.5"/></svg></span>
          </a>
          <a class="ht-dock-item" href="#tab-events">
            <span class="ht-dock-icon" aria-hidden="true"><svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg></span>
            <span class="ht-dock-text"><strong>KQL, SPL, Sigma, STIX &amp; Reports</strong><span>CSV, Case JSON, MD &amp; printable HTML</span></span>
            <span class="ht-dock-tag">8 exports</span>
            <span class="ht-dock-arrow" aria-hidden="true"><svg aria-hidden="true" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3.5L10.5 8 6 12.5"/></svg></span>
          </a>
        </div>
        <div class="ht-dock-meta" aria-label="Engine highlights">
          <span>${TOTAL_PACKS} Rule Packs</span>
          <i aria-hidden="true"></i>
          <span>SHA-256 Hash</span>
          <i aria-hidden="true"></i>
          <span>0 B Egress</span>
        </div>
        <a class="ht-dock-cta" href="methodology/">View Complete ${TOTAL_RULES}-Rule Suite &rarr;</a>
      </aside>
    </div>
  </section>

  <section id="workbench" class="workbench-section ht-section-alt">
    <div class="container">
      <div class="ht-wb-intro">
        <span class="ht-eyebrow-pill is-blue">Live Client-Side Console</span>
        <h2>Interactive M365 &amp; Entra DFIR Workbench</h2>
        <p>Load a sanitized incident preset or drop local logs below. Every byte stays in browser memory.</p>
      </div>
      <div class="wb-shell">
        <div class="workbench-topbar">
          <div class="preset-head-row">
            <div class="preset-title-group">
              <span class="sample-label">Try a Sample Incident</span>
              <span class="preset-subtitle">Click any example below to load sample logs instantly — nothing leaves your browser.</span>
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
              <span class="meta-chip exec-verdict-chip" id="exec-verdict-chip">Verdict: Ready</span>
              <span class="meta-chip" id="evidence-sha256">SHA-256: local</span>
              <span class="meta-chip">Rules Active: <strong id="active-rules-count">${TOTAL_RULES}/${TOTAL_RULES}</strong></span>
              <span class="meta-chip">Peak Risk: <strong id="peak-risk-score">0/100</strong></span>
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
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="chains">Risk &amp; Chains <span id="tab-count-chains" class="wb-tab-badge">0</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="events">Events <span id="tab-count-events" class="wb-tab-badge">0</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="iocs">IOCs <span id="tab-count-iocs" class="wb-tab-badge">0</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="packs">Rule Packs <span class="wb-tab-badge">${TOTAL_RULES}</span></button>
            <button type="button" class="wb-tab" role="tab" aria-selected="false" data-wb-tab="lookups">Lookups <span class="wb-tab-badge">${TOTAL_AADSTS + TOTAL_RECORD_TYPES}</span></button>
            <a href="methodology/" class="row-link wb-tabs-link">Full ${TOTAL_RULES}-Rule Catalog &rarr;</a>
          </div>

          <div class="wb-pane" data-wb-pane="detections">
            <div class="pane-toolbar">
              <div id="finding-pack-filters" class="pack-filter-bar"></div>
            </div>
            <div class="table-scroll">
              <table class="data-table table-detections">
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
                <button id="btn-export-json" class="mini-btn" type="button">Case JSON</button>
                <button id="btn-export-kql" class="mini-btn" type="button">KQL Pack</button>
                <button id="btn-export-splunk" class="mini-btn" type="button">Splunk SPL</button>
                <button id="btn-export-sigma" class="mini-btn" type="button">Sigma YAML</button>
                <button id="btn-export-stix" class="mini-btn" type="button">STIX 2.1</button>
                <button id="btn-export-md" class="mini-btn" type="button">MD Report</button>
                <button id="btn-export-html" class="mini-btn" type="button">HTML Report</button>
              </div>
            </div>
            <div class="filter-status-bar">
              <span id="table-filter-count">0 events</span>
              <span>Select any row to open the Case Inspector drawer</span>
            </div>
            <div class="table-scroll">
              <table class="data-table table-events">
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

          <div class="wb-pane" data-wb-pane="chains" hidden>
            <div class="pane-toolbar">
              <span class="sub-line" style="margin:0;">Deterministic 0–100 actor risk scoring, multi-stage kill chains, AiTM <code>SessionId</code> flips, and triggered MITRE ATT&amp;CK coverage.</span>
            </div>
            <div id="attack-chains-grid" class="intel-grid"></div>
            <div class="table-scroll">
              <table class="data-table table-risk">
                <thead>
                  <tr>
                    <th scope="col">Actor / Schemas</th>
                    <th scope="col">Risk Score</th>
                    <th scope="col">Tier</th>
                    <th scope="col">Rules Fired</th>
                    <th scope="col">Kill-Chain Stages Traversed</th>
                    <th scope="col">Blast Radius</th>
                  </tr>
                </thead>
                <tbody id="actor-risk-tbody"></tbody>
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

          <div class="wb-pane" data-wb-pane="lookups" hidden>
            <div class="filter-bar">
              <input id="lookup-search" type="search" placeholder="Search ${TOTAL_AADSTS} AADSTS codes or ${TOTAL_RECORD_TYPES} Purview RecordTypes (e.g. 53004, 261, Copilot)..." aria-label="Search offline AADSTS and RecordType lookup tables">
            </div>
            <div class="lookup-grid">
              <div class="table-scroll">
                <table class="data-table">
                  <thead>
                    <tr><th scope="col">AADSTS Code</th><th scope="col">Microsoft Entra Meaning (${TOTAL_AADSTS})</th></tr>
                  </thead>
                  <tbody id="lookup-aadsts-tbody"></tbody>
                </table>
              </div>
              <div class="table-scroll">
                <table class="data-table">
                  <thead>
                    <tr><th scope="col">RecordType</th><th scope="col">Purview Audit Schema (${TOTAL_RECORD_TYPES})</th></tr>
                  </thead>
                  <tbody id="lookup-rt-tbody"></tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div class="ad-slot" data-ad-live="false" aria-label="Advertisement Slot">
        <span>AdSense-Ready Placement (Reserved 96px slot — zero CLS when activated)</span>
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-white">
    <div class="container">
      <div class="ht-section-head-split">
        <div>
          <span class="ht-eyebrow-pill is-blue">Hands-On Triage Workflows</span>
          <h2>Accelerate Every M365 Investigation</h2>
          <p>Three focused workflows combining automated browser parsing with Microsoft Learn-backed detection rules.</p>
        </div>
        <a class="btn-secondary" href="methodology/">Explore All ${TOTAL_RULES} Rules &rarr;</a>
      </div>
      <div class="ht-practice-grid">
        <article class="ht-practice-card">
          <div class="ht-tool-icon" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><polyline points="2 7 12 13 22 7"/></svg></div>
          <h3>BEC &amp; Exchange Forensics</h3>
          <p>Detect stealth <code>New-InboxRule</code>, hidden forwarding, transport rules, and <code>MailItemsAccessed</code> reconnaissance in Purview UAL CSV exports.</p>
          <div class="ht-card-foot">
            <span class="ht-pill-badge">Exchange · UAL</span>
            <a class="ht-sm-btn" href="guides/bec-exchange/">Open Hub &rarr;</a>
          </div>
        </article>
        <article class="ht-practice-card">
          <div class="ht-tool-icon" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div>
          <h3>AiTM &amp; Entra AADSTS Triage</h3>
          <p>Spot Evilginx/Tycoon session cookie replay, legacy auth bypass, MFA registration abuse, and decode ${TOTAL_AADSTS} <code>AADSTS</code> codes offline.</p>
          <div class="ht-card-foot">
            <span class="ht-pill-badge">Entra · SessionId</span>
            <a class="ht-sm-btn" href="guides/entra-aitm/">Open Hub &rarr;</a>
          </div>
        </article>
        <article class="ht-practice-card">
          <div class="ht-tool-icon" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><line x1="10.7" y1="7.2" x2="6.3" y2="16.8"/><line x1="13.3" y1="7.2" x2="17.7" y2="16.8"/><line x1="7.5" y1="19" x2="16.5" y2="19"/></svg></div>
          <h3>Defender XDR &amp; Kill Chains</h3>
          <p>Correlate <code>EmailEvents</code>, <code>UrlClickEvents</code>, Intune scripts, and Graph logs across 8 cross-event attack chains with actor risk scoring.</p>
          <div class="ht-card-foot">
            <span class="ht-pill-badge">XDR · Graph</span>
            <a class="ht-sm-btn" href="methodology/?pack=identity_gov">View Chains &rarr;</a>
          </div>
        </article>
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-alt">
    <div class="container">
      <div class="ht-section-head-split">
        <div>
          <span class="ht-eyebrow-pill is-blue">Knowledge Architecture · ${PILLARS.length} Topical Pillars</span>
          <h2>Telemetry Knowledge Pillars (${TOTAL_GUIDES} Guides)</h2>
          <p>Structured playbooks spanning Purview UAL, Exchange BEC, Entra AADSTS codes, OAuth, SharePoint, Defender XDR KQL, Intune, Copilot, and MITRE ATT&amp;CK.</p>
        </div>
        <a class="btn-secondary" href="guides/">Open Guides Hub &rarr;</a>
      </div>
      ${renderPillarDistributionSvg()}
      ${renderPillarHubGrid('guides/', 'h3')}
    </div>
  </section>

  <section class="ht-section ht-section-white">
    <div class="container">
      <div class="ht-section-head-split">
        <div>
          <span class="ht-eyebrow-pill is-blue">Deep-Dive Blueprints</span>
          <h2>Priority Investigation Playbooks</h2>
          <p>Reference runbooks covering JSON flattening, stealth InboxRules, AiTM replay, privileged roles, KQL hunting, and Copilot audits.</p>
        </div>
        <a class="btn-secondary" href="guides/">Browse All ${TOTAL_GUIDES} Guides &rarr;</a>
      </div>
      <div class="ht-spotlight-grid">
        ${featuredGuides.map((g) => `
        <article class="ht-spotlight-card">
          <a class="ht-spotlight-banner" href="guides/${esc(g.slug)}/" aria-label="${esc(g.title)}">
            <span class="ht-spotlight-cat">${esc(g.pillarLabel)}</span>
            <span class="ht-spotlight-mitre">${esc(g.mitreId)}</span>
          </a>
          <div class="ht-spotlight-body">
            <h3><a href="guides/${esc(g.slug)}/">${esc(g.title)}</a></h3>
            <p>${esc(g.description)}</p>
            <div class="ht-spotlight-foot">
              <span>${esc(g.readTime)}</span>
              <a href="guides/${esc(g.slug)}/">Read Playbook &rarr;</a>
            </div>
          </div>
        </article>`).join('')}
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-alt">
    <div class="container">
      <div class="ht-section-head-center">
        <span class="ht-eyebrow-pill is-green">Zero-Trust Guarantee</span>
        <h2>Why AuditVane Runs 100% In-Browser</h2>
        <p>Built for sensitive IR engagements, NDA-covered exports, and locked-down analyst workstations.</p>
      </div>
      <div class="ht-privacy-grid">
        <div class="ht-privacy-box">
          <div class="ht-tool-icon is-green" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></svg></div>
          <h3>0 Bytes Log Egress</h3>
          <p>Uploaded CSV, JSON, and JSONL evidence stays strictly inside browser memory—never POSTed to any backend server.</p>
        </div>
        <div class="ht-privacy-box">
          <div class="ht-tool-icon is-blue" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></div>
          <h3>SHA-256 Digest</h3>
          <p>Every loaded dataset receives an instant local Web Crypto SHA-256 hash embedded in exported evidence reports.</p>
        </div>
        <div class="ht-privacy-box">
          <div class="ht-tool-icon is-indigo" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg></div>
          <h3>No Log Storage</h3>
          <p>Refresh or close the tab to wipe parsed events, actors, IPs, and tokens immediately from volatile RAM.</p>
        </div>
        <div class="ht-privacy-box">
          <div class="ht-tool-icon is-cyan" aria-hidden="true"><svg aria-hidden="true" width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg></div>
          <h3>Open-Source Code</h3>
          <p>Inspect all ${TOTAL_RULES} rule definitions, regexes, and exporters directly in <code>assets/js/engine.js</code> or on GitHub.</p>
        </div>
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-white">
    <div class="container">
      <div class="ht-section-head-center">
        <span class="ht-eyebrow-pill is-blue">Simple Workflow</span>
        <h2>How AuditVane Works</h2>
        <p>From raw Microsoft audit exports to containment-ready evidence in four deterministic steps.</p>
      </div>
      <div class="ht-steps-grid">
        <div class="ht-step"><span class="ht-step-num">01</span><h3>Drop Logs Locally</h3><p>Drag in one or more Purview UAL CSV, Entra JSON, XDR, or Graph exports—or pick a sanitized scenario preset.</p></div>
        <div class="ht-step"><span class="ht-step-num">02</span><h3>Flatten &amp; Normalize</h3><p>Unescape RFC 4180 quotes, collapse <code>{Name, Value}</code> arrays, and merge 5 schemas onto one UTC timeline.</p></div>
        <div class="ht-step"><span class="ht-step-num">03</span><h3>Correlate &amp; Score</h3><p>Run ${TOTAL_RULES} ATT&amp;CK rules across ${TOTAL_PACKS} packs, link 8 kill-chain rules, flag <code>SessionId</code> flips, and score risk 0–100.</p></div>
        <div class="ht-step"><span class="ht-step-num">04</span><h3>Export Evidence</h3><p>Download formula-safe CSV, Case JSON, KQL, Splunk SPL, Sigma YAML, STIX 2.1, Markdown, or printable HTML reports.</p></div>
      </div>

      <div class="ht-compare-wrap">
        <h2 style="text-align:center;margin:0 0 18px;">How AuditVane Compares for M365 &amp; Entra Triage</h2>
        <div class="table-scroll ht-card-table">
          <table class="doc-table">
            <thead>
              <tr>
                <th scope="col">Capability</th>
                <th scope="col">AuditVane v3.0 (Browser)</th>
                <th scope="col">Excel Power Query</th>
                <th scope="col">Generic Online Converters</th>
              </tr>
            </thead>
            <tbody>
              <tr><td><strong>Log File Privacy</strong></td><td>0 bytes of logs uploaded (local RAM)</td><td>Local, manual formula risk</td><td>Uploads sensitive UPNs &amp; IPs</td></tr>
              <tr><td><strong>Detection Rules &amp; Chains</strong></td><td>${TOTAL_RULES} ATT&amp;CK rules + 8 kill chains + 0–100 risk</td><td>None built in</td><td>None</td></tr>
              <tr><td><strong>Nested JSON &amp; Multi-Merge</strong></td><td>5 schemas + Name/Value collapse + UTC sort</td><td>32,767-char cell truncation</td><td>Flattens poorly; no schema merge</td></tr>
              <tr><td><strong>SOC Evidence Exports</strong></td><td>CSV, Case JSON, KQL, SPL, Sigma, STIX 2.1, MD, HTML</td><td>Raw CSV/XLSX only</td><td>Basic CSV/JSON only</td></tr>
              <tr><td><strong>Offline Reference</strong></td><td>${TOTAL_AADSTS} AADSTS + ${TOTAL_RECORD_TYPES} RecordTypes + ${TOTAL_GUIDES} guides</td><td>None</td><td>None</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-alt">
    <div class="container">
      <div class="ht-section-head-center">
        <span class="ht-eyebrow-pill is-blue">Enterprise Features</span>
        <h2>Built for Modern SOC &amp; DFIR Teams</h2>
        <p>Zero installs, zero API keys, and instant browser triage for jump hosts and executive briefings.</p>
      </div>
      <div class="ht-feature-grid">
        <div class="ht-feature-card"><div class="ht-tool-icon is-blue" aria-hidden="true"><svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg></div><h3>Multi-Schema UTC Merge</h3><p>Combine Purview, Entra Sign-In, Entra Audit, Defender XDR, and Graph logs in one sortable timeline.</p></div>
        <div class="ht-feature-card"><div class="ht-tool-icon is-rose" aria-hidden="true"><svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg></div><h3>${TOTAL_RULES} Deterministic Rules</h3><p>Transparent rule logic across ${TOTAL_PACKS} toggleable packs mapped to MITRE ATT&amp;CK IDs with FP notes.</p></div>
        <div class="ht-feature-card"><div class="ht-tool-icon is-amber" aria-hidden="true"><svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 12h4l2.5-6 3 12L16 12h4"/></svg></div><h3>Kill-Chain Correlation</h3><p>Automatically connect Initial Access, Recon, Persistence, and Exfiltration per actor with 0–100 risk.</p></div>
        <div class="ht-feature-card"><div class="ht-tool-icon is-indigo" aria-hidden="true"><svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg></div><h3>Offline Decoders</h3><p>Instant local lookup for ${TOTAL_AADSTS} Entra <code>AADSTS</code> error codes and ${TOTAL_RECORD_TYPES} Purview <code>RecordTypes</code>.</p></div>
        <div class="ht-feature-card"><div class="ht-tool-icon is-green" aria-hidden="true"><svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg></div><h3>Formula-Safe Exports</h3><p>Prefixes spreadsheet injection triggers (<code>= + - @</code>) and supports one-click IOC defanging (<code>[.]</code>).</p></div>
        <div class="ht-feature-card"><div class="ht-tool-icon is-cyan" aria-hidden="true"><svg aria-hidden="true" width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg></div><h3>SIEM &amp; Intel Ready</h3><p>Export ready-to-run Sentinel KQL packs, Sigma YAML rules, STIX 2.1 bundles, and Markdown incident reports.</p></div>
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-white">
    <div class="container">
      <div class="ht-cta-banner">
        <h2>Ready to Triage M365 Logs in Seconds?</h2>
        <p>Start immediately in your browser—no sign-up, no telemetry uploads, and ${TOTAL_GUIDES} playbooks at your fingertips.</p>
        <div class="ht-hero-actions" style="justify-content:center;margin-bottom:0;">
          <a class="ht-btn-light" href="#workbench">Launch Workbench</a>
          <a class="ht-btn-outline-light" href="guides/">Browse ${TOTAL_GUIDES} Guides</a>
        </div>
      </div>
    </div>
  </section>

  <section class="ht-section ht-section-alt">
    <div class="container" style="max-width:860px;">
      <div class="ht-section-head-center">
        <span class="ht-eyebrow-pill is-blue">Answers</span>
        <h2>Frequently Asked Questions</h2>
        <p>How AuditVane handles privacy, log schemas, and SOC evidence exports.</p>
      </div>
      <details class="faq-item" open>
        <summary>How does AuditVane protect confidential or NDA-covered logs?</summary>
        <p>AuditVane runs purely as a static client-side application. CSV/JSON parsing, SHA-256 hashing, all ${TOTAL_RULES} detection rules, risk scoring, and exports execute inside browser memory with zero log bytes transmitted to any external server. Refreshing or closing the tab clears parsed evidence immediately from volatile RAM.</p>
      </details>
      <details class="faq-item">
        <summary>Which Microsoft telemetry schemas are normalized?</summary>
        <p>Five schemas: <code>Purview UAL</code> (${TOTAL_RECORD_TYPES} <code>RecordType</code> mappings), <code>Entra Sign-In</code> (${TOTAL_AADSTS} <code>AADSTS</code> codes), <code>Entra Audit</code>, <code>Defender XDR</code> (<code>EmailEvents</code>, <code>UrlClickEvents</code>, <code>EmailAttachmentInfo</code>, <code>AlertEvidence</code>, <code>DeviceProcessEvents</code>, <code>IdentityQueryEvents</code>), and <code>Graph / Intune</code>.</p>
      </details>
      <details class="faq-item">
        <summary>Can I combine multiple log exports from different portals at once?</summary>
        <p>Yes. Drag and drop multiple <code>.csv</code>, <code>.json</code>, <code>.jsonl</code>, <code>.txt</code>, or <code>.log</code> files into the dropzone together. AuditVane auto-detects each schema and merges every event onto a single sorted UTC timeline for cross-source correlation.</p>
      </details>
      <details class="faq-item">
        <summary>How does AuditVane flatten nested Purview AuditData JSON?</summary>
        <p>The parser unescapes RFC 4180 double-quoted CSV fields, parses nested <code>AuditData</code> JSON strings recursively, and collapses Microsoft <code>{Name, Value}</code> parameter arrays into readable dot-path columns so values like <code>ClientIP</code>, <code>UserAgent</code>, and inbox rule flags become immediately searchable and exportable.</p>
      </details>
      <details class="faq-item">
        <summary>How do kill-chain correlation and actor risk scoring work?</summary>
        <p>Beyond individual rule hits, AuditVane tracks each actor across the merged UTC timeline to flag 8 cross-event attack chains (including BEC Persistence, Recon to Exfiltration, Rogue Device/PRT, Passkey/TAP Injection, and AI/Copilot Exfiltration), detects Entra <code>SessionId</code> IP/OS flips common in AiTM replay, and computes a deterministic <code>0–100</code> risk score with blast-radius metrics.</p>
      </details>
      <details class="faq-item">
        <summary>Can I customize which detection rules run during triage?</summary>
        <p>Yes. Open the <strong>Rule Packs</strong> tab to toggle any of the ${TOTAL_PACKS} packs on or off and re-evaluate the loaded dataset live in local memory. You can also filter findings by pack and click any rule row to inspect matching events, false-positive notes, and remediation guidance in the Case Inspector drawer.</p>
      </details>
      <details class="faq-item">
        <summary>Does AuditVane decode AADSTS error codes and Purview RecordTypes offline?</summary>
        <p>Yes. The built-in <strong>Lookups</strong> tab ships offline mappings for ${TOTAL_AADSTS} Microsoft Entra <code>AADSTS</code> error codes and ${TOTAL_RECORD_TYPES} Purview <code>RecordType</code> schemas. You can search them directly without leaving the page or reaching external documentation.</p>
      </details>
      <details class="faq-item">
        <summary>How does AuditVane handle CSV formula injection, IOC defanging, and integrity?</summary>
        <p>Every loaded dataset receives a local Web Crypto SHA-256 digest embedded in exported evidence reports. Flattened CSV exports neutralize spreadsheet formula-injection prefixes (<code>=</code>, <code>+</code>, <code>-</code>, <code>@</code>), and enabling <strong>Defang IOCs [.]</strong> safely formats IPs and URLs before sharing with ticket queues or stakeholders.</p>
      </details>
      <details class="faq-item">
        <summary>Can I export findings to Sentinel, Splunk, or Threat Intel platforms?</summary>
        <p>Yes. Export triggered rules as a ready-to-run <strong>Sentinel/XDR KQL Pack</strong> (with cross-table pivots, <code>SuspectActors</code>, <code>SuspectIPs</code>, and <code>SuspectSessions</code>), <strong>Splunk SPL Pack</strong>, <strong>Sigma YAML</strong> rules, full-graph <strong>STIX 2.1</strong> bundles, formula-safe <strong>Flattened CSV</strong>, structured <strong>Case JSON (v3.0)</strong>, <strong>Markdown Incident Report</strong>, or a self-contained printable <strong>HTML Executive Report</strong>.</p>
      </details>
      <details class="faq-item">
        <summary>Is AuditVane free to use without an account or installation?</summary>
        <p>Yes. AuditVane is completely free, open-source, and requires no sign-up, API key, or license. Open the workbench in any modern desktop or mobile browser and start triaging immediately—large exports run inside a local Web Worker over HTTP/HTTPS to keep the UI responsive.</p>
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
    description: `Free zero-upload M365 & Entra DFIR workbench with ${TOTAL_RULES} ATT&CK rules, kill-chain scoring, STIX 2.1, Sigma YAML, KQL exports, and ${TOTAL_GUIDES} guides.`,
    canonicalUrl: `${BASE_URL}/`,
    prefix: '',
    activeNav: 'home',
    jsonLd: [graphLd],
    extraScripts: `<meta name="msvalidate.01" content="E39E13B6B0AD0D65862EA58093B3AB7E" />
  <script type="text/javascript">
    (function(c,l,a,r,i,t,y){
        c[a]=c[a]||function(){(c[a].q=c[a].q||[]).push(arguments)};
        t=l.createElement(r);t.async=1;t.src="https://www.clarity.ms/tag/"+i;
        y=l.getElementsByTagName(r)[0];y.parentNode.insertBefore(t,y);
    })(window, document, "clarity", "script", "zowrmy2y06");
</script>
  <meta name="yandex-verification" content="0e9a764fca16c04c" />`,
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
  const kwShort = truncateWord(post.primaryKeyword || post.pillarLabel, 28);
  const mitreShort = truncateWord(post.mitreId || 'M365 Telemetry', 24);

  return `<figure style="margin:20px 0;background:#f8fafc;border:1px solid #cbd5e1;border-radius:10px;padding:12px;">
    <svg viewBox="0 0 720 144" width="720" height="144" role="img" aria-label="${esc(post.title)} forensic pipeline diagram">
      <rect width="720" height="144" rx="6" fill="#f8fafc"/>
      <line x1="194" y1="72" x2="258" y2="72" stroke="#0284c7" stroke-width="1.6" stroke-dasharray="4 4"/>
      <line x1="462" y1="72" x2="522" y2="72" stroke="#0f766e" stroke-width="1.6" stroke-dasharray="4 4"/>
      <rect x="16" y="24" width="178" height="96" rx="8" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
      <rect x="16" y="24" width="178" height="3.5" rx="1.5" fill="#0369a1"/>
      <text x="30" y="49" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#0369a1" font-weight="700">01 · TELEMETRY</text>
      <text x="30" y="72" font-family="system-ui,sans-serif" font-size="12" fill="#0f172a" font-weight="700">${esc(shortPillar)}</text>
      <text x="30" y="95" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#475569">${esc(mitreShort)}</text>

      <rect x="258" y="18" width="204" height="108" rx="8" fill="#f0f9ff" stroke="#0284c7" stroke-width="1.5"/>
      <text x="360" y="43" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#0369a1" font-weight="700">02 · LOCAL ENGINE</text>
      <text x="360" y="66" text-anchor="middle" font-family="system-ui,sans-serif" font-size="12.5" fill="#0b1120" font-weight="700">AuditVane v3.0 Engine</text>
      <text x="360" y="87" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="9.2" fill="#334155">${esc(kwShort)}</text>
      <text x="360" y="106" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="9" fill="#0f766e" font-weight="700">0 B Uploaded · ${TOTAL_RULES} Rules · ${TOTAL_PACKS} Packs</text>

      <rect x="522" y="24" width="182" height="96" rx="8" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.2"/>
      <rect x="522" y="24" width="182" height="3.5" rx="1.5" fill="#0f766e"/>
      <text x="536" y="49" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#0f766e" font-weight="700">03 · 8 EXPORTS OUT</text>
      <text x="536" y="71" font-family="system-ui,sans-serif" font-size="12" fill="#0f172a" font-weight="700">Scoped Containment</text>
      <text x="536" y="91" font-family="ui-monospace,Consolas,monospace" font-size="8.6" fill="#475569">CSV · JSON · KQL · SPL</text>
      <text x="536" y="105" font-family="ui-monospace,Consolas,monospace" font-size="8.6" fill="#475569">Sigma · STIX · MD · HTML</text>
    </svg>
    <figcaption style="font-size:0.76rem;color:#475569;text-align:center;margin-top:6px;font-family:ui-monospace,Consolas,monospace;">Local browser DFIR workflow for ${esc(post.primaryKeyword)} (${esc(post.mitreId)})</figcaption>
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
          Drop your Purview UAL CSV, Entra ID JSON, Defender XDR, or Graph logs into AuditVane v3.0 to flatten fields, run all ${TOTAL_RULES} rules &amp; kill chains, score risk, and export CSV, Case JSON, KQL, SPL, Sigma, STIX 2.1, MD, or HTML locally.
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
  // 1. Methodology / Detection Engineering Catalog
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
      <h1 style="margin:0 0 8px;font-size:clamp(1.5rem,2.6vw,2.05rem);">${TOTAL_RULES}-Rule Detection Engineering Catalog <span class="nowrap">(${esc(DETECTION_RULES[0].id)}–${esc(LAST_RULE_ID)})</span></h1>
      <p style="color:var(--text-muted);max-width:78ch;margin:0 0 16px;">
        Deterministic client-side rule catalog compiled directly from <code>assets/js/engine.js</code> across <strong>${TOTAL_PACKS} rule packs</strong> and <strong>${LOG_SCHEMAS.length} normalized log schemas</strong> (<code>Purview UAL</code>, <code>Entra Sign-In</code>, <code>Entra Audit</code>, <code>Defender XDR</code>, <code>Graph / Intune</code>): ${sevCounts.critical || 0} Critical, ${sevCounts.high || 0} High, ${sevCounts.medium || 0} Medium, and ${sevCounts.hunting || 0} Hunting.
      </p>

      <div class="method-pack-summary" aria-label="Rule Pack Distribution">
        ${RULE_PACKS.map((p) => {
          const cnt = DETECTION_RULES.filter((r) => r.pack === p.id).length;
          return `<div class="method-pack-item"><strong>${esc(p.label)}</strong><span class="mono method-pack-count">${cnt} rules</span></div>`;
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

      <div class="table-scroll">
        <table class="data-table table-methodology">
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
              <td class="mono cell-mitre">${esc(r.mitre)}<div class="sub-line">${esc(r.tactic)}</div></td>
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
      <p>Analysts on macOS, Linux, or restricted jump hosts shouldn’t have to choose between writing fragile throwaway scripts or uploading confidential employee telemetry to opaque third-party cloud converters. AuditVane v3.0 moves the entire parser, recursive flattener, MITRE-mapped ${TOTAL_RULES}-rule engine, kill-chain correlator, risk scorer (0–100), offline <code>AADSTS</code> (${TOTAL_AADSTS}) / <code>RecordType</code> (${TOTAL_RECORD_TYPES}) decoders, and exporters (formula-safe CSV, Case JSON v3.0, KQL, Splunk SPL, Sigma YAML, STIX 2.1, Markdown, and printable HTML reports) straight into your browser’s memory.</p>
      <h2>Independence, Scope &amp; Transparency</h2>
      <p>AuditVane is an independent open-source cybersecurity project maintained by Xpert4Cyber and is not affiliated with, endorsed by, or sponsored by Microsoft Corporation. All ${TOTAL_RULES} deterministic rules across ${TOTAL_PACKS} packs and ${LOG_SCHEMAS.length} normalized log schemas are publicly documented in our <a href="../methodology/">Detection Rules Catalog</a>, backed by <a href="../guides/">${TOTAL_GUIDES} technical DFIR guides</a> and reviewed against our <a href="../editorial-policy/">Editorial Policy</a>.</p>
      <h2>How AuditVane Is Designed for Sensitive Incident Work</h2>
      <ul>
        <li><strong>Static Architecture:</strong> The entire site is served as static HTML, CSS, SVG, and client-side JavaScript without a custom application backend, database, or user-account system.</li>
        <li><strong>Cross-Platform Accessibility:</strong> Analysts on Windows, macOS, Linux, or isolated incident-response jump hosts can parse Purview CSV, Entra Sign-In JSON, Entra Directory Audit, Defender XDR, and Microsoft Graph/Intune exports without installing PowerShell modules or runtime dependencies.</li>
        <li><strong>Verifiable Output:</strong> Detection logic, field normalizers, KQL/SPL hunting queries, Sigma YAML templates, and STIX 2.1 bundle generators are inspectable directly in source code on <a href="${esc(config.githubRepo)}" target="_blank" rel="noopener noreferrer">GitHub</a>.</li>
        <li><strong>Sustainable Free Access:</strong> Core workbench tooling and all ${TOTAL_GUIDES} guides remain free without paywalls or mandatory registration. Optional community support and clearly disclosed advertising help fund ongoing rule maintenance and documentation updates.</li>
      </ul>
      <h2>Who Uses AuditVane</h2>
      <p>AuditVane serves Tier-1 to Tier-3 SOC analysts, incident response consultants, Microsoft 365 administrators, and security engineers validating detections during Business Email Compromise (BEC), Adversary-in-the-Middle (AiTM), OAuth consent abuse, SharePoint/Teams exfiltration, and Copilot governance investigations.</p>
    </div>
  </section>`;

  writeOut('about/index.html', wrapPage({
    title: 'About AuditVane | M365 Forensics',
    description: `Learn about AuditVane v3.0, our privacy-first browser architecture with ${TOTAL_RULES} ATT&CK rules, kill-chain scoring, STIX 2.1/Sigma exports, and ${TOTAL_GUIDES} guides.`,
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
        <li>Deterministic client-side parsing of Purview <code>AuditData</code> JSON and RFC 4180 CSV edge cases, including embedded quotes, multiline values, and UTF-8 BOM handling.</li>
        <li>Cross-correlation of Entra ID Interactive and Non-Interactive sign-in logs during Evilginx, Tycoon 2FA, and Mamba 2FA AiTM intrusions, token replay, and device-code phishing.</li>
        <li>Exchange Online stealth Inbox Rule, EWS/MAPI hidden rule, transport rule, and OAuth consent persistence detection and safe remediation checklists.</li>
        <li>Defender XDR and Microsoft Sentinel KQL threat hunting, Splunk SPL translations, Sigma YAML / STIX 2.1 detection engineering, and ${TOTAL_RULES}-rule kill-chain correlation across ${PILLARS.length} telemetry pillars.</li>
        <li>Emerging Microsoft 365 Copilot, AI agent permission governance, and FIDO2/passkey registration auditing.</li>
      </ul>
      <h2>Verification &amp; Open-Source Accountability</h2>
      <p>Because AuditVane is published as an open-source security reference project by <strong>${esc(DEV_NAME)}</strong> (<a href="${esc(DEV_URL)}" target="_blank" rel="noopener noreferrer">github.com/xpert4cyber</a>), analysts can inspect every detection regex, sample payload, KQL query, and flattener edge case directly in the repository before relying on any output in production triage.</p>
      <h2>Editorial Independence &amp; Conflict-of-Interest Disclosure</h2>
      <p>AuditVane publishes independent, defensive cybersecurity guidance. Content and detection rankings are not paid placements, vendor sponsorships, or affiliate promotions, and AuditVane is not affiliated with Microsoft Corporation. All guidance assumes authorized administrative access and verified raw log preservation.</p>
      <p>Questions, errata, or rule suggestions? Reach us via <a href="../contact/">Contact &amp; Disclosure</a>, email <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a>, or browse all <a href="../guides/">${TOTAL_GUIDES} published technical playbooks</a>.</p>
    </div>
  </section>`;

  writeOut('author/index.html', wrapPage({
    title: `${config.author.name} | AuditVane`,
    description: `Research team profile and cloud identity forensics expertise behind AuditVane detection rules and ${TOTAL_GUIDES} technical DFIR guides.`,
    canonicalUrl: `${BASE_URL}/author/`,
    prefix: '../',
    activeNav: 'resources',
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
        <li><strong>Schema Verification:</strong> JSON examples, cmdlet names, all ${TOTAL_RECORD_TYPES} Purview <code>RecordType</code> mappings, and all ${TOTAL_AADSTS} Entra <code>AADSTS</code> status/error codes are checked against documented Microsoft Purview, Graph, Defender XDR, and Exchange Online telemetry formats.</li>
        <li><strong>Automated Rule &amp; Build Verification:</strong> Every PowerShell, KQL, Splunk SPL, Sigma YAML, and STIX 2.1 output is exercised through automated verification covering all ${TOTAL_RULES} rules, ${TOTAL_PACKS} rule packs, ${LOG_SCHEMAS.length} log schemas, ${TOTAL_GUIDES} guides, link integrity, structured data, and accessibility attributes.</li>
        <li><strong>Non-Alarmist Triage:</strong> Each article documents common false positives, licensing limits, retention windows, and analyst blind spots alongside malicious indicators so responders avoid disruptive containment mistakes.</li>
        <li><strong>Defensive-Only Standard:</strong> Guides never publish live exploit kits, stolen credentials, or actionable phishing deployment instructions. Sample IP addresses use RFC 5737 documentation ranges and sample domains use reserved <code>.invalid</code> placeholders.</li>
        <li><strong>Prompt Corrections &amp; Public Versioning:</strong> When Microsoft renames an operation, changes an API field, or updates retention defaults, pages display explicit published and updated dates and revisions are tracked publicly on GitHub.</li>
      </ol>
      <h2>Primary Reference Sources</h2>
      <p>Technical documentation on AuditVane cross-references publicly available standards and primary vendor documentation, including Microsoft Learn (Purview, Exchange Online, Entra ID, Microsoft Graph, Defender XDR, and Sentinel), the MITRE ATT&amp;CK Enterprise Matrix, the Sigma detection rule specification, and OASIS STIX 2.1.</p>
      <h2>Corrections, Errata &amp; Sponsorship Policy</h2>
      <p>Advertising and voluntary community donations never influence detection rule coverage, severity ratings, or editorial conclusions. If you spot a renamed cmdlet, updated error code, or parser edge case, submit a sanitized report through our <a href="../contact/">Contact &amp; Disclosure page</a> or open an issue on <a href="${esc(config.githubRepo)}" target="_blank" rel="noopener noreferrer">GitHub</a>.</p>
    </div>
  </section>`;

  writeOut('editorial-policy/index.html', wrapPage({
    title: 'Editorial Policy | AuditVane',
    description: 'How AuditVane validates Microsoft 365 Purview schemas, Entra ID error codes, PowerShell commands, and KQL hunting queries.',
    canonicalUrl: `${BASE_URL}/editorial-policy/`,
    prefix: '../',
    activeNav: 'resources',
    jsonLd: [editorialGraph]
  }, editorialBody));

  // 5. Privacy Policy
  const privacyBody = `
  <section class="section-block">
    <div class="container" style="max-width:880px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Privacy Policy</span></div>
      <h1>Privacy Policy</h1>
      <p><em>Effective Date: December 30, 2026</em></p>
      <h2>1. Zero-Upload Log Processing Guarantee</h2>
      <p>AuditVane operates entirely as a static client-side web application. When you drop, select, or paste Microsoft 365 Unified Audit Logs, Entra ID Sign-In logs, or JSON files into the AuditVane Workbench, <strong>all parsing, rule evaluation, and export generation run strictly in your local browser memory</strong>. AuditVane never uploads, transmits, logs, or stores your input files or extracted IOCs on any server. Standard page visits separately load the third-party hosting, analytics, and advertising scripts disclosed below—none of which receive your parsed log contents.</p>
      <h2>2. Browser Storage &amp; First-Party Application Behavior</h2>
      <p>AuditVane’s own client-side application code does not write parsed incident records, search inputs, or UI preferences to cookies, <code>localStorage</code>, or <code>sessionStorage</code>. Refreshing or closing the browser tab clears all in-memory log data immediately. Third-party advertising and analytics scripts loaded on standard page visits may set their own cookies as disclosed in Sections 4 and 5 below.</p>
      <h2>3. Static Hosting Logs (GitHub Pages)</h2>
      <p>This website is hosted via GitHub Pages. When your browser requests static HTML, CSS, SVG, PNG, or JavaScript assets, GitHub’s infrastructure may process standard HTTP connection metadata (such as IP address, browser User-Agent, and requested URL) for delivery, security, and reliability in accordance with the <a href="https://docs.github.com/en/site-policy/privacy-policies/github-privacy-statement" target="_blank" rel="noopener noreferrer">GitHub Privacy Statement</a>.</p>
      <h2>4. Advertising &amp; Third-Party Cookies (Google AdSense)</h2>
      <p>To support free educational guides and tooling, AuditVane loads Google AdSense (<code>ca-pub-8588411327340784</code>) across indexable pages. Third-party vendors, including Google, use cookies, web beacons, or device identifiers to serve ads based on a user’s prior visits to this website or other websites. Google’s use of advertising cookies enables Google and its partners to serve ads based on visits to AuditVane and other sites on the Internet. To learn how Google processes ad data and cookies, review <a href="https://policies.google.com/technologies/ads" target="_blank" rel="noopener noreferrer">Google’s Advertising Technologies Policy</a>.</p>
      <p>You may opt out of personalized advertising at any time via <a href="https://myadcenter.google.com/" target="_blank" rel="noopener noreferrer">Google My Ad Center / Ads Settings</a> or opt out of third-party vendor personalized ads at <a href="https://optout.aboutads.info/" target="_blank" rel="noopener noreferrer">aboutads.info</a>. When ad personalization is enabled for visitors in the EEA, UK, Switzerland, or applicable US states, consent choices are presented through a Google-certified Consent Management Platform (CMP) compliant with applicable privacy frameworks.</p>
      <h2>5. Usage Analytics (Microsoft Clarity)</h2>
      <p>The AuditVane workbench homepage loads Microsoft Clarity to collect aggregated page-interaction diagnostics (such as clicks, scrolls, and layout telemetry) so we can improve usability. Clarity may set first-party analytics cookies (such as <code>_clck</code> and <code>_clsk</code>) to distinguish sessions; it operates only on page DOM interactions and never receives uploaded or pasted log files parsed in memory. For details on how Microsoft processes analytics data, see the <a href="https://privacy.microsoft.com/privacystatement" target="_blank" rel="noopener noreferrer">Microsoft Privacy Statement</a>.</p>
      <h2>6. Regional Privacy Rights (GDPR / EEA / UK &amp; CCPA / CPRA)</h2>
      <p>Depending on your location, you may have rights to access, correct, delete, restrict, or object to processing of personal data, withdraw consent for advertising or analytics cookies, or opt out of the sale or sharing of personal information. Because AuditVane does not maintain user accounts, store submitted log files, or retain a backend database of visitors, most data rights regarding cookies or ad identifiers should be exercised through your browser settings, the applicable CMP banner, Google My Ad Center, or Microsoft’s privacy portal. AuditVane does not sell personal information collected through its workbench.</p>
      <h2>7. Data Retention, Children’s Privacy &amp; Policy Updates</h2>
      <p>Log files loaded into the Workbench remain strictly in volatile browser memory for the duration of your active tab session. AuditVane is intended for IT, security, and academic practitioners and is not directed at children under 13 (or under 16 in the EEA). We do not knowingly collect personal information from children. We may update this Privacy Policy periodically as services or legal requirements evolve; material changes will be reflected by updating the Effective Date above.</p>
      <h2>8. Contact Form &amp; Support Email</h2>
      <p>Voluntarily submitting the optional form on our <a href="../contact/">Contact page</a> posts the name, email, topic, and message you enter via <a href="https://formsubmit.co/" target="_blank" rel="noopener noreferrer">FormSubmit</a> solely to deliver your inquiry to <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a>. Messages are retained only as long as needed to respond to your request. For privacy inquiries or deletion requests regarding prior email correspondence, email <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a> directly.</p>
    </div>
  </section>`;

  writeOut('privacy-policy/index.html', wrapPage({
    title: 'Privacy Policy | AuditVane',
    description: 'AuditVane Privacy Policy covering zero-upload local log processing, browser storage, GitHub Pages, Google AdSense, and Microsoft Clarity.',
    canonicalUrl: `${BASE_URL}/privacy-policy/`,
    prefix: '../',
    activeNav: 'resources'
  }, privacyBody));

  // 6. Terms of Service
  const termsBody = `
  <section class="section-block">
    <div class="container" style="max-width:880px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Terms of Service</span></div>
      <h1>Terms of Service</h1>
      <p><em>Effective Date: December 30, 2026</em></p>
      <h2>1. Acceptance of Terms</h2>
      <p>By accessing AuditVane and its client-side analysis workbench or technical documentation, you agree to use the service lawfully and solely for authorized security monitoring, incident response, education, and system administration.</p>
      <h2>2. Authorized Use Only</h2>
      <p>You represent that any Microsoft 365 or Entra ID logs analyzed inside your browser are logs you are authorized to inspect under your organization’s policies or client engagement agreements.</p>
      <h2>3. Open-Source &amp; Informational Nature</h2>
      <p>AuditVane is provided "as is" without warranties of any kind. Detection rules (<code>${esc(DETECTION_RULES[0].id)}</code> through <code>${esc(LAST_RULE_ID)}</code>), multi-stage kill-chain correlations, 0–100 risk scores, and KQL/Sigma/STIX/PowerShell outputs are defensive heuristics intended to assist trained security practitioners and should be validated within your environment prior to production remediation.</p>
      <h2>4. Limitation of Liability</h2>
      <p>To the maximum extent permitted by applicable law, AuditVane and its maintainers shall not be liable for any direct, indirect, incidental, consequential, or special damages arising from your use of, or inability to use, the workbench, exported queries, scripts, or documentation—including missed detections, false positives, tenant configuration changes, or business interruption.</p>
      <h2>5. Acceptable Use &amp; Prohibited Conduct</h2>
      <p>You agree not to use AuditVane documentation or tooling for unauthorized access, unlawful surveillance, malware development, disruption of the website’s static hosting, automated scraping that degrades service availability, or any activity violating applicable laws.</p>
      <h2>6. Third-Party Links &amp; External Services</h2>
      <p>AuditVane links to external resources—such as Microsoft Learn, MITRE ATT&amp;CK, GitHub, PayPal, and FormSubmit—and may display third-party advertising via Google AdSense. AuditVane does not control and is not responsible for the availability, accuracy, security, or privacy practices of third-party websites.</p>
      <h2>7. Intellectual Property &amp; Trademarks</h2>
      <p>Microsoft, Microsoft 365, Microsoft Purview, Microsoft Entra, Exchange Online, SharePoint, Defender, Copilot, and Sentinel are trademarks of Microsoft Corporation. AuditVane is an independent community security tool and claims no affiliation with or endorsement by Microsoft Corporation.</p>
      <h2>8. Changes to Terms &amp; Contact</h2>
      <p>We may revise these Terms of Service as the workbench or applicable regulations evolve; continued use after updates constitutes acceptance of the revised terms. Questions regarding these terms may be sent to <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a>.</p>
    </div>
  </section>`;

  writeOut('terms-of-service/index.html', wrapPage({
    title: 'Terms of Service | AuditVane',
    description: 'Terms of Service governing authorized defensive use of the AuditVane zero-upload browser workbench, detection rules, and Microsoft 365 DFIR guides.',
    canonicalUrl: `${BASE_URL}/terms-of-service/`,
    prefix: '../',
    activeNav: 'resources'
  }, termsBody));

  // 7. Disclaimer
  const disclaimerBody = `
  <section class="section-block">
    <div class="container" style="max-width:880px;">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Security Disclaimer</span></div>
      <h1>Security &amp; Forensics Disclaimer</h1>
      <h2>Defensive &amp; Educational Scope Only</h2>
      <p>All content, detection rules, PowerShell scripts, Splunk SPL queries, Sigma YAML templates, STIX 2.1 bundles, and Sentinel KQL queries published on AuditVane are provided strictly for authorized defensive cybersecurity, security auditing, and educational incident response purposes.</p>
      <h2>No Guarantee of Detection Completeness</h2>
      <p>Automated log heuristics help accelerate initial triage, yet absence of triggered rules inside AuditVane does not guarantee a tenant is uncompromised. Common blind spots include disabled Purview Unified Audit Logging, Microsoft’s 50,000-row export ceiling, truncated JSON payloads, license-gated telemetry (such as Standard vs. Audit Premium retention windows), and delayed ingestion across Exchange, Entra ID, or Defender XDR.</p>
      <h2>Evidentiary &amp; Remediation Responsibility</h2>
      <p>Always preserve raw, unmodified source exports alongside cryptographic hashes before running any parsing or normalization workflow. Verify every remediation action—such as deleting inbox rules, revoking OAuth permission grants, disabling accounts, or resetting MFA methods—directly against your live tenant state and organizational change-control process.</p>
      <h2>Not Legal, Compliance, or Formal Certification Advice</h2>
      <p>Nothing on AuditVane constitutes legal advice, regulatory compliance certification (such as GDPR, HIPAA, PCI-DSS, or SOC 2), or a substitute for qualified incident response counsel. Third-party documentation links are provided for reference only; verify current parameter syntax and API behavior directly against official vendor documentation before production execution.</p>
    </div>
  </section>`;

  writeOut('disclaimer/index.html', wrapPage({
    title: 'Security Disclaimer | AuditVane',
    description: 'Defensive scope, evidentiary verification guidelines, and automated heuristic limitations for AuditVane M365 and Entra ID incident forensics users.',
    canonicalUrl: `${BASE_URL}/disclaimer/`,
    prefix: '../',
    activeNav: 'resources'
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
          <label for="contact-name" class="form-label">Your Name</label>
          <input id="contact-name" class="form-input" name="name" type="text" required placeholder="Alex Rivera, SOC Analyst">
          <label for="contact-email" class="form-label">Reply Email</label>
          <input id="contact-email" class="form-input" name="email" type="email" required placeholder="analyst@example.com">
          <label for="contact-topic" class="form-label">Topic</label>
          <input id="contact-topic" class="form-input" name="topic" type="text" required placeholder="New Detection Rule Suggestion / Parser Edge Case">
          <label for="contact-message" class="form-label">Message (Sanitized Sample Only)</label>
          <textarea id="contact-message" class="form-input" name="message" rows="4" required placeholder="Describe your feedback..."></textarea>
          <button class="btn-primary" type="submit" style="align-self:flex-start;">Send Message</button>
          <p id="contact-status" style="font-size:0.86rem;color:var(--clean);margin:0;"></p>
        </form>
      </div>

      <div class="info-card" style="margin-top:24px;">
        <h2 style="margin-top:0;font-size:1.15rem;">What You Can Contact Us About &amp; Response Expectations</h2>
        <ul>
          <li><strong>Parser Edge Cases &amp; Bugs:</strong> Include your browser name, log schema type (Purview UAL, Entra Sign-In, Entra Audit, Defender XDR, or Graph/Intune), and a sanitized 1–2 line sample with redacted domains, UPNs, and tokens.</li>
          <li><strong>New Rules &amp; Documentation Corrections:</strong> Suggest ATT&amp;CK-mapped detections, renamed Microsoft cmdlets, or updated <code>AADSTS</code> / <code>RecordType</code> entries.</li>
          <li><strong>Security Disclosures:</strong> Vulnerability reports affecting this static site or workbench JavaScript are published and tracked under <a href="../.well-known/security.txt">RFC 9116 security.txt</a>.</li>
          <li><strong>Privacy, Legal &amp; Advertising Inquiries:</strong> Reach <a href="mailto:${esc(config.contactEmail)}">${esc(config.contactEmail)}</a> directly for privacy questions, takedown requests, or general feedback.</li>
        </ul>
        <p style="font-size:0.88rem;color:var(--text-soft);margin-bottom:0;">As a community-maintained open-source project, inquiries are reviewed best-effort, typically within <strong>2–5 business days</strong>.</p>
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
  ${INLINE_CURSOR_STYLE}
  <style>
    body{box-sizing:border-box;margin:0;font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px;text-align:center}
    .card{max-width:560px;background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;padding:36px;box-shadow:0 12px 28px rgba(15,23,42,0.08)}
    a.btn{display:inline-block;margin:6px;padding:10px 18px;border-radius:8px;background:linear-gradient(135deg,#0284c7,#0f766e);color:#fff;text-decoration:none;font-weight:600;font-size:0.9rem}
    a.btn:hover{opacity:0.92}
    a.btn.sec{background:#f1f5f9;border:1px solid #cbd5e1;color:#0f172a}
    a.btn.sec:hover{border-color:#0284c7;color:#0369a1}
  </style>
</head>
<body>
  <div class="card">
    <div style="font-family:ui-monospace,monospace;color:#0284c7;font-weight:700;font-size:0.82rem;margin-bottom:8px;">HTTP 404</div>
    <h1 style="margin:0 0 12px;font-size:1.6rem;">Resource Not Found</h1>
    <p style="color:#475569;margin:0 0 22px;font-size:0.92rem;line-height:1.55;">The requested guide or URL could not be located on AuditVane. Return to the ${TOTAL_RULES}-rule DFIR + SOC workbench or browse all ${TOTAL_GUIDES} guides.</p>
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
    { path: '/', lastmod: '2026-12-30' },
    { path: '/guides/', lastmod: '2026-12-30' },
    { path: '/methodology/', lastmod: '2026-12-30' },
    { path: '/about/', lastmod: '2026-12-30' },
    { path: '/author/', lastmod: config.modifiedDate },
    { path: '/editorial-policy/', lastmod: config.publishedDate },
    { path: '/privacy-policy/', lastmod: '2026-12-30' },
    { path: '/terms-of-service/', lastmod: '2026-12-30' },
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

User-agent: Mediapartners-Google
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
    `> Free, 100% client-side Microsoft 365 Unified Audit Log (UAL) flattener, Entra ID Sign-In BEC/AiTM incident workbench (v3.0), and ${TOTAL_GUIDES}-guide DFIR knowledge base. Zero bytes of logs uploaded to any server.`,
    '',
    '## Core Pages',
    `- [Live DFIR + SOC Workbench](${BASE_URL}/): Browser-based analyzer normalizing ${LOG_SCHEMAS.length} schemas (${LOG_SCHEMAS.join(', ')}) with ${TOTAL_RULES} deterministic ATT&CK rules across ${TOTAL_PACKS} packs, 8 multi-stage kill-chain correlations, 0–100 actor risk scoring, offline ${TOTAL_AADSTS} AADSTS / ${TOTAL_RECORD_TYPES} RecordType lookups, and CSV/Case JSON/KQL/Splunk SPL/Sigma YAML/STIX 2.1/Markdown/HTML exports.`,
    `- [All ${TOTAL_GUIDES} DFIR Guides](${BASE_URL}/guides/): Complete hub organized across ${PILLARS.length} topical pillars with live \`?q=\` search.`,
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

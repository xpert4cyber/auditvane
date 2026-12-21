import fs from 'node:fs';
import path from 'node:path';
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

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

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

const DETECTION_RULES_DOC = [
  { id: 'AV-001', sev: 'Critical', mitre: 'T1114.003', title: 'Stealth or Forwarding Inbox Rule', trigger: 'New-InboxRule, Set-InboxRule, UpdateInboxRules with DeleteMessage, MarkAsRead, MoveToFolder (RSS Feeds / Conversation History / Deleted Items), ForwardTo, or RedirectTo.', kql: 'OfficeActivity | where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules") | project TimeGenerated, UserId, ClientIP, Parameters', guide: 'auditvane-rule-av-001-stealth-inboxrule' },
  { id: 'AV-002', sev: 'Critical', mitre: 'T1078.004', title: 'Legacy Auth Protocol Sign-In', trigger: 'clientAppUsed matching IMAP4, POP3, SMTP, Authenticated SMTP, Exchange ActiveSync, or Other clients.', kql: 'SigninLogs | where ClientAppUsed in ("IMAP4","POP3","SMTP","Authenticated SMTP","Exchange ActiveSync","Other clients")', guide: 'auditvane-rule-av-002-legacy-auth-tuning' },
  { id: 'AV-003', sev: 'Critical', mitre: 'T1550.001', title: 'Programmatic or Phishing-Kit User-Agent', trigger: 'python-requests, axios, node-fetch, Go-http-client, curl, Boto3, PostmanRuntime, PowerShell, or legacy Edge/18 spoofs.', kql: 'SigninLogs | where UserAgent has_any ("python","axios","curl","go-http","node-fetch","postman","powershell")', guide: 'auditvane-rule-av-003-scripted-user-agent' },
  { id: 'AV-004', sev: 'Critical', mitre: 'T1098.005', title: 'Unauthorized MFA or Security Info Change', trigger: 'User registered security info, Admin registered security info, User deleted security info, or StrongAuthenticationMethod mutations.', kql: 'AuditLogs | where OperationName has_any ("security info","StrongAuthentication")', guide: 'auditvane-rule-av-004-rogue-mfa-forensics' },
  { id: 'AV-005', sev: 'High', mitre: 'T1528', title: 'Illicit OAuth Consent or Service Principal Credential', trigger: 'Consent to application, Add OAuth2PermissionGrant, Add app role assignment to service principal, Add service principal credentials, Add application.', kql: 'AuditLogs | where OperationName in ("Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal","Add service principal credentials")', guide: 'auditvane-rule-av-005-oauth-consent-triage' },
  { id: 'AV-006', sev: 'High', mitre: 'T1110 / T1556', title: 'High-Risk or Conditional Access Anomaly Sign-In', trigger: 'riskLevelDuringSignIn/Aggregated = medium/high, conditionalAccessStatus = failure, or errorCodes 50126, 50074, 50076, 53003.', kql: 'SigninLogs | where RiskLevelDuringSignIn in ("high","medium") or ConditionalAccessStatus == "failure"', guide: 'auditvane-rule-av-006-risk-ca-anomaly' },
  { id: 'AV-007', sev: 'High', mitre: 'T1114.002', title: 'Mailbox Search & MailItemsAccessed Recon', trigger: 'MailItemsAccessed telemetry or SearchQueryInitiated queries matching wire, invoice, bank, ACH, IBAN, password, MFA, payroll.', kql: 'OfficeActivity | where Operation in ("MailItemsAccessed","SearchQueryInitiatedExchange","SearchQueryInitiatedSharePoint")', guide: 'auditvane-rule-av-007-mailbox-recon-triage' },
  { id: 'AV-008', sev: 'High', mitre: 'T1114.003', title: 'Transport Rule & Mailbox Auto-Forwarding', trigger: 'New-TransportRule, Set-TransportRule, Set-HostedOutboundSpamFilterPolicy, or Set-Mailbox with ForwardingSmtpAddress.', kql: 'OfficeActivity | where Operation in ("New-TransportRule","Set-TransportRule","Set-Mailbox","Set-HostedOutboundSpamFilterPolicy")', guide: 'auditvane-rule-av-008-transport-forwarding' },
  { id: 'AV-009', sev: 'High', mitre: 'T1078', title: 'Multi-Country / Rapid IP Hopping Geo-Velocity', trigger: 'Cross-event correlation flagging single actors operating across >=2 countries or >=3 distinct external IPs.', kql: 'SigninLogs | summarize Countries=make_set(LocationDetails.countryOrRegion), IPs=dcount(IPAddress) by UserPrincipalName | where IPs >= 3', guide: 'auditvane-rule-av-009-geo-velocity-hopping' },
  { id: 'AV-010', sev: 'High', mitre: 'T1530 / T1567', title: 'SharePoint / OneDrive Exfil & Anonymous Sharing', trigger: 'AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, SharingSet, or >=3 FileDownloaded/FileSyncDownloadedFull bursts per actor.', kql: 'OfficeActivity | where Operation in ("AnonymousLinkCreated","SharingSet","FileDownloaded","FileSyncDownloadedFull")', guide: 'auditvane-rule-av-010-sharepoint-exfil-rule' },
  { id: 'AV-011', sev: 'Critical', mitre: 'T1098.003', title: 'Privileged Role Escalation or Password Reset', trigger: 'Add member to role, Add eligible member to role, Update role setting, or Reset user password.', kql: 'AuditLogs | where OperationName has_any ("Add member to role","Add eligible member to role","Reset user password")', guide: 'auditvane-rule-av-011-role-escalation-reset' },
  { id: 'AV-012', sev: 'High', mitre: 'T1562.008', title: 'Audit Log or eDiscovery Tampering', trigger: 'Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, or HardDelete purge events.', kql: 'OfficeActivity | where Operation in ("Set-AdminAuditLogConfig","Remove-MailboxSearch","New-ComplianceSearchAction","HardDelete")', guide: 'auditvane-rule-av-012-audit-tampering-rule' }
];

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
  const textColor = darkModeText ? '#f8fafc' : 'currentColor';
  return `<svg width="36" height="36" viewBox="0 0 64 64" aria-hidden="true" style="flex-shrink:0">
    <defs>
      <linearGradient id="${darkModeText ? 'ftr-sh' : 'hdr-sh'}" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#0284c7"/><stop offset="100%" stop-color="#0f766e"/></linearGradient>
    </defs>
    <rect x="4" y="4" width="56" height="56" rx="14" fill="#0f172a"/>
    <path d="M32 10L50 18V33C50 44.2 42.3 51.8 32 55C21.7 51.8 14 44.2 14 33V18L32 10Z" fill="url(#${darkModeText ? 'ftr-sh' : 'hdr-sh'})" fill-opacity="0.25" stroke="#38bdf8" stroke-width="2.6"/>
    <path d="M23 41L32 20L41 41L32 35.5L23 41Z" fill="${textColor === 'currentColor' ? '#ffffff' : textColor}"/>
    <circle cx="32" cy="32" r="2.6" fill="#0b1120" stroke="#38bdf8" stroke-width="1.6"/>
  </svg>`;
}

function renderDonateButton(variant, label = 'Donate') {
  return `<a class="donate-btn donate-btn-${variant}" href="${esc(DONATE_URL)}" target="_blank" rel="noopener noreferrer" aria-label="${esc(label)} via PayPal (opens in new tab)" title="Support AuditVane open-source DFIR research via PayPal">
          <svg class="donate-heart" width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z"/></svg>
          <span>${esc(label)}</span>
        </a>`;
}

function renderHeader(prefix, activeNav) {
  const nav = [
    { key: 'home', label: 'Workbench', href: homeHref(prefix) },
    { key: 'guides', label: `${TOTAL_GUIDES} Guides`, href: `${prefix}guides/` },
    { key: 'methodology', label: 'Detection Rules', href: `${prefix}methodology/` },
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
          <span class="brand-sub">M365 · Entra Forensics</span>
        </span>
      </a>
      <nav id="main-nav" class="main-nav" aria-label="Primary Navigation">
          ${linksHtml}
          ${renderDonateButton('nav', 'Donate')}
      </nav>
      <div class="header-actions">
        <span class="zero-pill" title="All CSV and JSON processing stays in browser memory">
          <span class="zero-dot" aria-hidden="true"></span>0 Bytes Uploaded
        </span>
        <button id="theme-toggle" class="btn-icon" type="button" aria-pressed="false" title="Toggle Dark SOC Mode">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>
          <span class="theme-label" style="font-size:0.8rem;">Dark SOC</span>
        </button>
        <button id="mobile-menu-btn" class="btn-icon mobile-menu-btn" type="button" aria-expanded="false" aria-controls="main-nav" aria-label="Open Navigation Menu">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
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
          <a class="brand-link" href="${homeHref(prefix)}" style="margin-bottom:12px;">
            ${inlineLogoSvg(true)}
            <span class="brand-wordmark">
              <span class="brand-name" style="color:#f8fafc;">Audit<span>Vane</span></span>
              <span class="brand-sub" style="color:#94a3b8;">Zero-Upload Cloud DFIR</span>
            </span>
          </a>
          <p style="font-size:0.9rem;color:#94a3b8;max-width:34ch;margin:10px 0 0;">
            Client-side Microsoft 365 Unified Audit Log (UAL) flattener and Entra ID Sign-In BEC/AiTM workbench backed by ${TOTAL_GUIDES} technical DFIR guides.
          </p>
          <div class="footer-donate-wrap">
            ${renderDonateButton('footer', 'Donate via PayPal')}
          </div>
        </div>
        <div class="footer-col">
          <h4>Platform</h4>
          <ul>
            <li><a href="${homeHref(prefix)}">Live Log Workbench</a></li>
            <li><a href="${prefix}guides/">${TOTAL_GUIDES} DFIR Guides Hub</a></li>
            <li><a href="${prefix}methodology/">12 Detection Rules</a></li>
            <li><a href="${prefix}author/">Research Team</a></li>
            <li><a href="${prefix}sitemap.xml">XML Sitemap</a></li>
            <li><a href="${prefix}llms.txt">llms.txt Index</a></li>
          </ul>
        </div>
        <div class="footer-col">
          <h4>Guide Pillars</h4>
          <ul>
            ${PILLARS.slice(0, 5).map((p) => `<li><a href="${prefix}guides/${esc(p.id)}/">${esc(p.label)}</a></li>`).join('\n            ')}
            ${PILLARS.slice(5).map((p) => `<li><a href="${prefix}guides/${esc(p.id)}/">${esc(p.label)}</a></li>`).join('\n            ')}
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
        <span>All log parsing runs 100% locally in your browser.</span>
      </div>
      <div class="footer-credit">
        <span class="footer-credit-inner">
          <span>Developed by</span>
          <a class="dev-badge-link" href="${esc(DEV_URL)}" target="_blank" rel="noopener noreferrer" aria-label="Developed by ${esc(DEV_NAME)} on GitHub (opens in new tab)" title="Visit ${esc(DEV_NAME)} on GitHub">
            <svg class="dev-gh-icon" width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55 0-.27-.01-1.17-.02-2.12-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.27-1.68-1.27-1.68-1.04-.71.08-.7.08-.7 1.15.08 1.75 1.18 1.75 1.18 1.02 1.75 2.68 1.24 3.33.95.1-.74.4-1.24.73-1.53-2.55-.29-5.23-1.28-5.23-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .96-.31 3.15 1.18a10.96 10.96 0 0 1 5.74 0c2.19-1.49 3.15-1.18 3.15-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5z"/></svg>
            <span class="dev-badge-name">${esc(DEV_NAME)}</span>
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
  <meta name="theme-color" content="#0284c7">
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

function buildHomePage() {
  // Feature 1 flagship guide from 6 key pillars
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

  const heroSvg = `<svg viewBox="0 0 500 320" width="500" height="320" role="img" aria-label="Diagram showing Purview CSV and Entra Sign-In logs parsed inside the AuditVane browser sandbox with zero network uploads">
    <defs>
      <linearGradient id="hs-box" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#0f172a"/><stop offset="100%" stop-color="#1e293b"/></linearGradient>
      <linearGradient id="hs-core" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" stop-color="#0284c7"/><stop offset="100%" stop-color="#0f766e"/></linearGradient>
    </defs>
    <g stroke="#1e293b" stroke-width="1">
      <line x1="0" y1="64" x2="500" y2="64"/><line x1="0" y1="128" x2="500" y2="128"/>
      <line x1="0" y1="192" x2="500" y2="192"/><line x1="0" y1="256" x2="500" y2="256"/>
      <line x1="125" y1="0" x2="125" y2="320"/><line x1="250" y1="0" x2="250" y2="320"/>
      <line x1="375" y1="0" x2="375" y2="320"/>
    </g>
    <path d="M134 64 C180 64, 185 155, 224 155" fill="none" stroke="#38bdf8" stroke-width="2.2" class="svg-flow-line"/>
    <path d="M134 155 L224 155" fill="none" stroke="#2dd4bf" stroke-width="2.2" class="svg-flow-line"/>
    <path d="M134 246 C180 246, 185 155, 224 155" fill="none" stroke="#60a5fa" stroke-width="2.2" class="svg-flow-line"/>
    <path d="M276 155 C325 155, 325 82, 355 82" fill="none" stroke="#f87171" stroke-width="2.2" class="svg-flow-line"/>
    <path d="M276 155 L355 155" fill="none" stroke="#fbbf24" stroke-width="2.2" class="svg-flow-line"/>
    <path d="M276 155 C325 155, 325 228, 355 228" fill="none" stroke="#34d399" stroke-width="2.2" class="svg-flow-line"/>
    <g font-family="ui-monospace, Consolas, monospace" font-size="11" fill="#e2e8f0">
      <rect x="18" y="42" width="116" height="44" rx="8" fill="url(#hs-box)" stroke="#334155"/>
      <text x="30" y="61" fill="#38bdf8" font-weight="700">Purview UAL</text>
      <text x="30" y="76" fill="#94a3b8" font-size="9.5">AuditData.csv</text>
      <rect x="18" y="133" width="116" height="44" rx="8" fill="url(#hs-box)" stroke="#334155"/>
      <text x="30" y="152" fill="#2dd4bf" font-weight="700">Entra Sign-Ins</text>
      <text x="30" y="167" fill="#94a3b8" font-size="9.5">Interactive.json</text>
      <rect x="18" y="224" width="116" height="44" rx="8" fill="url(#hs-box)" stroke="#334155"/>
      <text x="30" y="243" fill="#60a5fa" font-weight="700">Entra Audit</text>
      <text x="30" y="258" fill="#94a3b8" font-size="9.5">DirectoryLogs</text>
    </g>
    <g>
      <circle cx="250" cy="155" r="52" fill="none" stroke="#14b8a6" stroke-opacity="0.45" stroke-width="1.6" stroke-dasharray="5 5" class="svg-radar-ring"/>
      <path d="M250 112L284 127V157C284 179 269 194 250 200C231 194 216 179 216 157V127L250 112Z" fill="url(#hs-core)" fill-opacity="0.28" stroke="#38bdf8" stroke-width="2.2"/>
      <path d="M236 172L250 135L264 172L250 164L236 172Z" fill="#ffffff"/>
      <circle cx="250" cy="158" r="3" fill="#0b1120"/>
      <rect x="195" y="218" width="110" height="22" rx="11" fill="#064e3b" stroke="#10b981"/>
      <text x="250" y="233" text-anchor="middle" font-family="ui-monospace, Consolas, monospace" font-size="10" font-weight="700" fill="#6ee7b7">0 B UPLOADED</text>
    </g>
    <g font-family="ui-monospace, Consolas, monospace" font-size="10.5">
      <g class="svg-alert-float">
        <rect x="355" y="58" width="130" height="46" rx="8" fill="#1e1b2e" stroke="#ef4444"/>
        <text x="366" y="77" fill="#fca5a5" font-weight="700">AV-001 CRITICAL</text>
        <text x="366" y="93" fill="#cbd5e1" font-size="9.5">Stealth InboxRule</text>
      </g>
      <g class="svg-alert-float-delay">
        <rect x="355" y="132" width="130" height="46" rx="8" fill="#1f1a17" stroke="#f59e0b"/>
        <text x="366" y="151" fill="#fcd34d" font-weight="700">AV-003 / AV-004</text>
        <text x="366" y="167" fill="#cbd5e1" font-size="9.5">AiTM UA + MFA Add</text>
      </g>
      <g class="svg-alert-float">
        <rect x="355" y="206" width="130" height="46" rx="8" fill="#0f2922" stroke="#10b981"/>
        <text x="366" y="225" fill="#6ee7b7" font-weight="700">EXPORT READY</text>
        <text x="366" y="241" fill="#cbd5e1" font-size="9.5">Flat CSV · IOCs · MD</text>
      </g>
    </g>
  </svg>`;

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
        description: `Zero-upload browser workbench to flatten Purview AuditData JSON CSVs, correlate Entra Sign-In logs, trigger 12 BEC/AiTM rules, and browse ${TOTAL_GUIDES} M365 DFIR guides.`,
        publisher: { '@id': ORG_ID },
        isPartOf: { '@id': WEBSITE_ID }
      }
    ]
  };

  const body = `
  <section class="hero-section">
    <div class="container hero-grid">
      <div>
        <div class="hero-badge">100% CLIENT-SIDE M365 &amp; ENTRA ID FORENSICS</div>
        <h1 class="hero-title">Flatten <span class="accent">AuditData JSON</span> &amp; Catch BEC / AiTM Attacks in Seconds</h1>
        <p class="hero-lead">
          AuditVane is a zero-upload browser forensics workbench for Microsoft Purview Unified Audit Logs (CSV/JSON) and Entra ID Sign-In logs. Unpack nested JSON, correlate stolen sessions, trigger 12 BEC/AiTM rules, and explore ${TOTAL_GUIDES} DFIR guides—without sending a single byte to any server.
        </p>
        <div class="hero-actions">
          <a class="btn-primary" href="#workbench">Open Live Workbench</a>
          <button class="btn-secondary" type="button" data-sample-key="aitm">Load AiTM Sample</button>
          <a class="btn-ghost" href="guides/">Explore ${TOTAL_GUIDES} DFIR Guides &rarr;</a>
        </div>
        <div class="hero-metrics">
          <span><strong>0 Bytes</strong> Uploaded</span>
          <span><strong>12 Rules</strong> ATT&amp;CK Mapped</span>
          <span><strong>CSV + JSON</strong> Multi-Merge</span>
          <span><strong>${TOTAL_GUIDES} Guides</strong> ${PILLARS.length} Pillars</span>
        </div>
      </div>
      <div class="hero-visual-card">
        ${heroSvg}
      </div>
    </div>
  </section>

  <section id="workbench" class="workbench-section">
    <div class="container">
      <div class="workbench-shell">
        <div class="workbench-topbar">
          <div class="sample-bar">
            <span class="sample-label">Try Incident Presets:</span>
            <button class="btn-ghost" type="button" data-sample-key="bec">Sample 1: BEC Inbox Rule (UAL CSV)</button>
            <button class="btn-ghost" type="button" data-sample-key="aitm">Sample 2: AiTM + Rogue MFA (Entra JSON)</button>
            <button class="btn-ghost" type="button" data-sample-key="exfil">Sample 3: SharePoint Exfil + Admin Role</button>
          </div>
          <span id="parse-status" style="font-family:var(--font-mono);font-size:0.8rem;color:var(--text-muted);">Initializing local parser...</span>
        </div>

        <div class="dropzone-wrap">
          <div id="log-dropzone" class="dropzone" tabindex="0" role="button" aria-label="Drop Purview UAL CSV or Entra Sign-In JSON files">
            <svg width="36" height="36" viewBox="0 0 24 24" fill="none" stroke="var(--primary)" stroke-width="1.8" aria-hidden="true"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
            <h2>Drop Microsoft Purview UAL CSV / JSON or Entra Sign-In JSON Files Here</h2>
            <p>Supports multi-file merge, RFC 4180 escaped <code>AuditData</code> JSON, Entra <code>value[]</code> arrays, and <code>.csv</code> / <code>.json</code> / <code>.jsonl</code> / <code>.txt</code> / <code>.log</code> exports. Runs locally in a Web Worker.</p>
            <label id="btn-select-files" for="log-file-input" class="btn-secondary">Select Local Log Files</label>
          </div>
          <input id="log-file-input" class="sr-file-input" type="file" multiple aria-label="Select local M365 or Entra log files">

          <details class="paste-panel">
            <summary style="cursor:pointer;font-weight:600;font-size:0.9rem;color:var(--primary);">Or paste raw CSV / AuditData JSON / Entra JSON snippet directly</summary>
            <label for="paste-log-input" class="skip-link">Paste M365 or Entra logs</label>
            <textarea id="paste-log-input" placeholder="Paste Purview CSV rows, raw AuditData JSON, or Entra ID Sign-In JSON..."></textarea>
            <div class="paste-actions">
              <div style="display:flex;gap:8px;flex-wrap:wrap;">
                <button id="btn-parse-paste" class="btn-primary" type="button">Analyze Pasted Logs</button>
                <button id="btn-clear-workbench" class="btn-ghost" type="button">Clear Workspace</button>
              </div>
              <span style="font-size:0.82rem;color:var(--text-soft);">CSV Export automatically sanitizes Excel formula injection (=, +, -, @).</span>
            </div>
          </details>
        </div>

        <div id="workbench-results">
          <div class="kpi-grid">
            <div class="kpi-card"><div class="kpi-label">Events Parsed</div><div id="kpi-total" class="kpi-value">0</div></div>
            <div class="kpi-card"><div class="kpi-label">Flattened Keys</div><div id="kpi-keys" class="kpi-value">0</div></div>
            <div class="kpi-card"><div class="kpi-label">Unique Actors</div><div id="kpi-actors" class="kpi-value">0</div></div>
            <div class="kpi-card"><div class="kpi-label">Unique IPs</div><div id="kpi-ips" class="kpi-value">0</div></div>
            <div class="kpi-card"><div class="kpi-label">Critical Hits</div><div id="kpi-critical" class="kpi-value is-critical">0</div></div>
            <div class="kpi-card"><div class="kpi-label">Rules Fired</div><div id="kpi-rules" class="kpi-value is-high">0</div></div>
          </div>

          <div class="analytics-grid">
            <div class="panel-card">
              <h3>Event &amp; Anomaly Spike Timeline (UTC) <span style="font-size:0.75rem;color:var(--text-soft);font-weight:500;">Red = Flagged | Blue = Clean</span></h3>
              <div id="timeline-chart"></div>
            </div>
            <div class="panel-card">
              <h3>Top Source Client IPs</h3>
              <div id="ip-chart"></div>
            </div>
          </div>

          <div class="findings-section">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
              <h3 style="margin:0;">Triggered Detection Findings (Click any card to filter timeline)</h3>
              <a href="methodology/" style="font-size:0.86rem;font-weight:600;">View Full Rule Logic &amp; KQL &rarr;</a>
            </div>
            <div id="findings-container" class="findings-grid"></div>
          </div>

          <div class="filter-bar">
            <input id="filter-search" type="search" placeholder="Search UPN, Operation, IP, Folder, QueryText, SessionId..." aria-label="Search parsed events">
            <select id="filter-severity" aria-label="Filter by severity">
              <option value="all">All Severities</option>
              <option value="flagged">Flagged Only</option>
              <option value="critical">Critical Only</option>
              <option value="high">High &amp; Critical</option>
            </select>
            <select id="filter-source" aria-label="Filter by source">
              <option value="all">All Sources</option>
              <option value="Purview UAL">Purview UAL</option>
              <option value="Entra Sign-In">Entra Sign-In</option>
              <option value="Entra Audit">Entra Audit</option>
            </select>
            <div class="export-bar">
              <button id="btn-export-csv" class="btn-secondary" type="button">Export Flattened CSV</button>
              <button id="btn-export-json" class="btn-ghost" type="button">Export IOCs JSON</button>
              <button id="btn-export-md" class="btn-ghost" type="button">Export Markdown Report</button>
            </div>
          </div>

          <div style="padding:8px 20px;background:var(--surface-alt);border-bottom:1px solid var(--border);font-size:0.82rem;color:var(--text-soft);">
            <span id="table-filter-count">0 events</span> — Click any event row to inspect all flattened <code>AuditData</code> keys and raw JSON.
          </div>

          <div class="table-scroll">
            <table class="events-table">
              <thead>
                <tr>
                  <th scope="col">Timestamp (UTC)</th>
                  <th scope="col">Detections</th>
                  <th scope="col">Source</th>
                  <th scope="col">Operation</th>
                  <th scope="col">Actor / UPN</th>
                  <th scope="col">Client IP &amp; Geo</th>
                  <th scope="col">Target / Status</th>
                </tr>
              </thead>
              <tbody id="events-tbody"></tbody>
            </table>
          </div>

          <div class="ioc-panel">
            <strong style="font-size:0.86rem;">Extracted Indicators &amp; Entities:</strong>
            <div id="ioc-chips" class="ioc-chips"></div>
          </div>
        </div>
      </div>

      <div class="ad-slot" data-ad-live="false" aria-label="Advertisement Slot">
        <span>AdSense-Ready Placement (Reserved 96px slot — zero CLS when activated)</span>
      </div>
    </div>
  </section>

  <section class="section-block" style="background:var(--surface);border-top:1px solid var(--border);border-bottom:1px solid var(--border);">
    <div class="container">
      <div class="section-head">
        <div>
          <h2>Browse ${PILLARS.length} Microsoft 365 &amp; Entra Forensics Knowledge Pillars (${TOTAL_GUIDES} Guides)</h2>
          <p>Structured hub-and-spoke playbooks spanning Purview UAL, Exchange BEC, Entra error codes, DLP, Defender XDR KQL, Intune, Copilot, and MITRE ATT&amp;CK.</p>
        </div>
        <a class="btn-secondary" href="guides/">Open Full Guides Hub &rarr;</a>
      </div>
      <div class="pillar-hub-grid">
        ${PILLARS.map((p) => {
          const count = (POSTS_BY_PILLAR.get(p.id) || []).length;
          return `
        <article class="pillar-hub-card" style="--pillar-accent:${esc(p.accent)};">
          <span class="pillar-tag">${count} Guides</span>
          <h3><a href="guides/${esc(p.id)}/">${esc(p.label)}</a></h3>
          <p>${esc(p.description)}</p>
        </article>`;
        }).join('')}
      </div>
    </div>
  </section>

  <section class="section-block">
    <div class="container">
      <div class="section-head">
        <div>
          <h2>Featured Microsoft 365 &amp; Entra ID Forensics Playbooks</h2>
          <p>Start with high-signal investigations covering JSON flattening, stealth InboxRules, AiTM replay, privileged roles, KQL, and Copilot audits.</p>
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
    <div class="container" style="max-width:920px;">
      <h2 style="margin-bottom:16px;">Frequently Asked Questions</h2>
      <details class="faq-item" open>
        <summary>What is AuditVane and how does it protect sensitive M365 logs?</summary>
        <p style="margin:8px 0 0;color:var(--text-muted);">AuditVane is a static client-side incident response workbench hosted on GitHub Pages. All CSV parsing, AuditData JSON flattening, BEC/AiTM rule matching, and CSV/Markdown exports run locally inside your browser’s memory with zero bytes sent to external servers.</p>
      </details>
      <details class="faq-item">
        <summary>Which Microsoft 365 and Entra ID export formats does AuditVane support?</summary>
        <p style="margin:8px 0 0;color:var(--text-muted);">AuditVane parses Microsoft Purview Audit Search CSV exports, <code>Search-UnifiedAuditLog</code> PowerShell CSV/JSON dumps, Entra ID Sign-In Logs JSON (<code>value[]</code> arrays), Entra Directory Audit JSON, and newline-delimited JSONL files.</p>
      </details>
      <details class="faq-item">
        <summary>Can I combine Entra Sign-In JSON and Purview UAL CSV in a single timeline?</summary>
        <p style="margin:8px 0 0;color:var(--text-muted);">Yes. Select or drag multiple CSV and JSON files onto the dropzone simultaneously to merge, sort chronologically in UTC, and correlate <code>SessionId</code>, <code>ClientIP</code>, and <code>UserAgent</code> indicators across workloads.</p>
      </details>
    </div>
  </section>

  <div id="inspector-modal" class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="modal-title">
    <div class="modal-card">
      <div class="modal-head">
        <strong id="modal-title">Event Inspector</strong>
        <button id="modal-close-btn" class="btn-ghost" type="button">Close</button>
      </div>
      <div id="modal-body" class="modal-body"></div>
    </div>
  </div>`;

  const html = wrapPage({
    title: 'AuditVane — M365 UAL & Entra Sign-In Forensics Workbench',
    description: `Free zero-upload browser workbench to flatten Purview AuditData JSON, detect BEC/AiTM attacks, and search ${TOTAL_GUIDES} Microsoft 365 DFIR guides.`,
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

      <div class="pillar-hub-grid" aria-label="Topic Pillar Hubs">
        ${PILLARS.map((p) => {
          const count = (POSTS_BY_PILLAR.get(p.id) || []).length;
          return `
        <article class="pillar-hub-card" style="--pillar-accent:${esc(p.accent)};">
          <span class="pillar-tag">${count} Guides</span>
          <h2><a href="${esc(p.id)}/">${esc(p.label)}</a></h2>
          <p>${esc(p.description)}</p>
          <div class="pillar-hub-meta">
            <span>Dedicated Pillar Hub</span>
            <a href="${esc(p.id)}/">Explore Pillar &rarr;</a>
          </div>
        </article>`;
        }).join('')}
      </div>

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

  return `<figure style="margin:22px 0;background:#0b1120;border:1px solid #1e293b;border-radius:12px;padding:14px;">
    <svg viewBox="0 0 720 150" width="720" height="150" role="img" aria-label="${esc(post.title)} forensic pipeline diagram">
      <rect width="720" height="150" rx="8" fill="#0b1120"/>
      <line x1="190" y1="75" x2="262" y2="75" stroke="${c2}" stroke-width="2" stroke-dasharray="5 4"/>
      <line x1="452" y1="75" x2="524" y2="75" stroke="${c2}" stroke-width="2" stroke-dasharray="5 4"/>
      <rect x="18" y="32" width="172" height="86" rx="10" fill="#111827" stroke="#334155"/>
      <text x="32" y="56" font-family="ui-monospace,Consolas,monospace" font-size="10.5" fill="${c2}" font-weight="700">1. RAW TELEMETRY</text>
      <text x="32" y="78" font-family="system-ui,sans-serif" font-size="12" fill="#f8fafc" font-weight="700">${esc(shortPillar)}</text>
      <text x="32" y="99" font-family="ui-monospace,Consolas,monospace" font-size="10" fill="#94a3b8">${esc(mitreShort)}</text>

      <rect x="262" y="24" width="190" height="102" rx="12" fill="#0f172a" stroke="${c1}" stroke-width="2"/>
      <text x="357" y="50" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="10.5" fill="${c2}" font-weight="700">2. CLIENT-SIDE PARSE</text>
      <text x="357" y="74" text-anchor="middle" font-family="system-ui,sans-serif" font-size="13" fill="#ffffff" font-weight="800">AuditVane Engine</text>
      <text x="357" y="96" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="10" fill="#cbd5e1">${esc(kwShort)}</text>
      <text x="357" y="114" text-anchor="middle" font-family="ui-monospace,Consolas,monospace" font-size="9.5" fill="#34d399">0 Bytes Uploaded</text>

      <rect x="524" y="32" width="178" height="86" rx="10" fill="#111827" stroke="#10b981"/>
      <text x="538" y="56" font-family="ui-monospace,Consolas,monospace" font-size="10.5" fill="#34d399" font-weight="700">3. SOC OUTCOME</text>
      <text x="538" y="78" font-family="system-ui,sans-serif" font-size="12.5" fill="#f8fafc" font-weight="700">Scoped Containment</text>
      <text x="538" y="99" font-family="ui-monospace,Consolas,monospace" font-size="10" fill="#94a3b8">IOCs · CSV · KQL</text>
    </svg>
    <figcaption style="font-size:0.8rem;color:#94a3b8;text-align:center;margin-top:6px;">Local browser DFIR workflow for ${esc(post.primaryKeyword)} (${esc(post.mitreId)})</figcaption>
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
          Drop your Purview UAL CSV or Entra ID Sign-In JSON into AuditVane to flatten <code>AuditData</code> and run all 12 rules in browser memory.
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
  // 1. Methodology / Detection Rules page
  const methGraph = {
    '@context': 'https://schema.org',
    '@graph': [
      orgNode(),
      websiteNode(),
      {
        '@type': 'TechArticle',
        headline: 'AuditVane Detection Engine & MITRE ATT&CK Methodology',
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
  const methBody = `
  <section class="section-block">
    <div class="container">
      <div class="breadcrumbs"><a href="../">Workbench</a> / <span>Detection Rules</span></div>
      <h1 style="margin:0 0 10px;">AuditVane Detection Engine &amp; MITRE ATT&amp;CK Methodology</h1>
      <p style="color:var(--text-muted);max-width:74ch;margin-bottom:24px;">
        Every rule runs deterministically inside a local browser Web Worker across both Microsoft Purview UAL CSV/JSON exports and Microsoft Entra ID Sign-In/Audit JSON files. Zero cloud models, zero telemetry transmission.
      </p>
      <div class="table-scroll">
        <table class="doc-table">
          <thead>
            <tr>
              <th scope="col">Rule ID</th>
              <th scope="col">Severity</th>
              <th scope="col">MITRE</th>
              <th scope="col">Detection Name &amp; Trigger Logic</th>
              <th scope="col">Sentinel KQL Equivalent</th>
            </tr>
          </thead>
          <tbody>
            ${DETECTION_RULES_DOC.map((r) => `
            <tr>
              <td><code>${esc(r.id)}</code></td>
              <td><span class="sev-badge ${esc(r.sev.toLowerCase())}">${esc(r.sev)}</span></td>
              <td><code>${esc(r.mitre)}</code></td>
              <td><strong>${POST_BY_SLUG.has(r.guide) ? `<a href="../guides/${esc(r.guide)}/">${esc(r.title)}</a>` : esc(r.title)}</strong><br><span style="color:var(--text-muted);font-size:0.85rem;">${esc(r.trigger)}</span></td>
              <td><code style="font-size:0.78rem;">${esc(r.kql)}</code></td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
    </div>
  </section>`;

  writeOut('methodology/index.html', wrapPage({
    title: 'Detection Rules AV-001 to AV-012 | AuditVane',
    description: 'Complete reference of AuditVane client-side M365 BEC, AiTM phishing, rogue MFA, OAuth consent, and SharePoint exfiltration detection rules.',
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
      <p>AuditVane is an independent open-source cybersecurity project and is not affiliated with, endorsed by, or sponsored by Microsoft Corporation. All rule definitions are publicly documented in our <a href="../methodology/">Detection Rules Reference</a>, backed by <a href="../guides/">${TOTAL_GUIDES} technical DFIR guides</a> and our <a href="../editorial-policy/">Editorial Policy</a>.</p>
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
      <p>AuditVane is provided "as is" without warranties of any kind. Detection rules (<code>AV-001</code> through <code>AV-012</code>) and KQL/PowerShell examples are defensive heuristics intended to assist trained security practitioners and should be validated within your environment prior to production remediation.</p>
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
          <input id="contact-name" name="name" type="text" required placeholder="Alex Rivera, SOC Analyst" style="padding:10px;border:1px solid var(--border-strong);border-radius:8px;background:var(--bg);color:var(--text);">
          <label for="contact-email" style="font-weight:600;font-size:0.9rem;">Reply Email</label>
          <input id="contact-email" name="email" type="email" required placeholder="analyst@example.com" style="padding:10px;border:1px solid var(--border-strong);border-radius:8px;background:var(--bg);color:var(--text);">
          <label for="contact-topic" style="font-weight:600;font-size:0.9rem;">Topic</label>
          <input id="contact-topic" name="topic" type="text" required placeholder="New Detection Rule Suggestion / Parser Edge Case" style="padding:10px;border:1px solid var(--border-strong);border-radius:8px;background:var(--bg);color:var(--text);">
          <label for="contact-message" style="font-weight:600;font-size:0.9rem;">Message (Sanitized Sample Only)</label>
          <textarea id="contact-message" name="message" rows="4" required placeholder="Describe your feedback..." style="padding:10px;border:1px solid var(--border-strong);border-radius:8px;background:var(--bg);color:var(--text);"></textarea>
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
    body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#f1f5f9;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:24px;text-align:center}
    .card{max-width:560px;background:#111827;border:1px solid #1e293b;border-radius:16px;padding:36px}
    a.btn{display:inline-block;margin:8px;padding:10px 18px;border-radius:8px;background:#0284c7;color:#fff;text-decoration:none;font-weight:600}
    a.btn.sec{background:#1e293b;border:1px solid #334155}
  </style>
</head>
<body>
  <div class="card">
    <div style="font-family:ui-monospace,monospace;color:#38bdf8;font-weight:700;margin-bottom:8px;">HTTP 404</div>
    <h1 style="margin:0 0 12px;">Forensic Page Not Found</h1>
    <p style="color:#94a3b8;margin:0 0 22px;">The requested guide or URL could not be located on AuditVane. Jump back to the client-side workbench or browse all ${TOTAL_GUIDES} M365 &amp; Entra guides.</p>
    <div>
      <a class="btn" href="${BASE_URL}/">Open Workbench</a>
      <a class="btn sec" href="${BASE_URL}/guides/">Browse ${TOTAL_GUIDES} Guides</a>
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
    `- [Live Log Workbench](${BASE_URL}/): Browser-based Purview UAL CSV/JSON and Entra Sign-In analyzer with 12 MITRE ATT&CK rules.`,
    `- [All ${TOTAL_GUIDES} DFIR Guides](${BASE_URL}/guides/): Complete hub organized across ${PILLARS.length} topical pillars.`,
    `- [Detection Rules (AV-001 to AV-012)](${BASE_URL}/methodology/): Trigger logic, MITRE ATT&CK mappings, and Sentinel KQL queries.`,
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

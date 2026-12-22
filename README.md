<div align="center">
  <a href="https://www.auditvane.org/" title="Open AuditVane — Live Zero-Upload M365 &amp; Entra ID Forensics Workbench">
    <img src="assets/images/readme-hero.svg" alt="AuditVane enterprise DFIR and SOC banner showing 5 normalized Microsoft log schemas, 108 MITRE ATT&amp;CK detection rules across 9 packs, and 525 DFIR guides with zero bytes uploaded" width="100%">
  </a>
</div>

<p align="center">
  <a href="https://www.auditvane.org/"><strong>Open Live Workbench</strong></a> &nbsp;·&nbsp;
  <a href="https://www.auditvane.org/guides/"><strong>Browse 525 DFIR Guides</strong></a> &nbsp;·&nbsp;
  <a href="https://www.auditvane.org/methodology/"><strong>108 Detection Rules</strong></a> &nbsp;·&nbsp;
  <a href="https://www.auditvane.org/guides/search-index.json"><strong>Search Index JSON</strong></a> &nbsp;·&nbsp;
  <a href="https://www.auditvane.org/llms.txt"><strong>llms.txt</strong></a> &nbsp;·&nbsp;
  <a href="https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G"><strong>Support / Donate</strong></a>
</p>

<p align="center">
  <a href="https://www.auditvane.org/"><img alt="Zero-Upload Processing" src="https://img.shields.io/badge/Upload-0%20Bytes%20(Client--Side)-059669?style=flat-square"></a>
  <a href="https://www.auditvane.org/methodology/"><img alt="MITRE ATT&amp;CK Detection Rules" src="https://img.shields.io/badge/Detection%20Rules-108%20(AV--001%E2%80%93AV--108)-1d4ed8?style=flat-square"></a>
  <a href="https://www.auditvane.org/guides/"><img alt="Technical DFIR Guides" src="https://img.shields.io/badge/DFIR%20Guides-525%20Across%2010%20Pillars-0f766e?style=flat-square"></a>
  <a href="https://www.auditvane.org/"><img alt="Log Schemas" src="https://img.shields.io/badge/Schemas-5%20Normalized-0369a1?style=flat-square"></a>
  <a href="https://www.auditvane.org/sitemap.xml"><img alt="Indexed Static URLs" src="https://img.shields.io/badge/Sitemap%20URLs-545%20Static%20HTTPS-4f46e5?style=flat-square"></a>
  <a href="https://github.com/xpert4cyber/auditvane"><img alt="Zero Dependencies" src="https://img.shields.io/badge/Build-Node.js%20Static%20Site-1e293b?style=flat-square"></a>
</p>

---

## What Is AuditVane?

**AuditVane** ([www.auditvane.org](https://www.auditvane.org/)) is a free, open-source, **enterprise DFIR + SOC browser console** for Microsoft 365 Unified Audit Logs (`AuditData` JSON), Entra ID Sign-In/Audit logs, Defender XDR exports, and Graph/Intune activity logs. Every CSV parse, SHA-256 local evidence digest, JSON flattening pass, rule evaluation (**108 rules: `AV-001`–`AV-108` across 9 rule packs**), UTC timeline, IOC defanging pass, and export runs locally inside a browser Web Worker with **zero bytes uploaded to any server**, backed by **525 technical DFIR guides** organized across **10 topical pillars**.

> **Who / How / Why:** Built and maintained by the [AuditVane Threat Research Team](https://www.auditvane.org/author/) ([Xpert4Cyber](https://github.com/xpert4cyber)) as an independent, privacy-first tool for SOC analysts, DFIR responders, and Microsoft 365 administrators who need instant triage of sensitive tenant exports on Windows, macOS, or Linux without exposing corporate logs to third-party servers. Not affiliated with Microsoft Corporation.

---

## How Does Zero-Upload M365 Log Flattening Work?

<div align="center">
  <img src="assets/images/readme-pipeline.svg" alt="AuditVane four-stage local Web Worker pipeline: Ingest 5 Microsoft Log Schemas, Flatten/Hash/Merge AuditData JSON, Run 108 MITRE ATT&amp;CK Rules across 9 packs, and Export Clean Evidence with zero server uploads" width="100%">
</div>

1. **Drop or paste local log files:** Select one or more exports across 5 normalized schemas: `Purview UAL`, `Entra Sign-In`, `Entra Audit`, `Defender XDR`, and `Graph / Intune` (`.csv`, `.json`, `.jsonl`, `.txt`, `.log`).
2. **Recursive `AuditData` JSON flattening, SHA-256 digest & UTC merge:** Computes a local SHA-256 evidence digest via Web Crypto, parses RFC 4180 escaped quotes, strips UTF-8 BOMs, normalizes ephemeral `:port` suffixes on `ClientIP`, collapses `{Name, Value}` arrays (`Parameters`, `ExtendedProperties`, `OperationProperties`), and sorts heterogeneous records chronologically in UTC.
3. **Deterministic rule evaluation (`AV-001`–`AV-108` across 9 packs):** Toggle individual rule packs live to evaluate Core BEC & AiTM (12), Exchange Online (18), Entra ID & AADSTS (16), OAuth & Persistence (16), SharePoint & Teams (13), DLP/Labels/eDiscovery (9), Power Platform & Copilot (6), Defender XDR (10), and Graph API & Intune (8) — including cross-event `sessionId` IP/OS flips, password spray, user enumeration, MFA fatigue, and mass download/sync correlations.
4. **Safe offline exports & optional defanging:** Neutralizes Excel CSV Formula Injection (`=`, `+`, `-`, `@`, `\t`, `\r`) and exports **Flattened CSV**, **IOCs JSON**, **Sentinel/XDR KQL Hunt Pack (`.kql`)**, and a **Markdown Incident Triage Report** (with optional `[.]` / `hxxp` defanging).

---

## Why Choose AuditVane Over Manual Excel or Online Converters?

| Method | Setup &amp; Speed | Handles `{Name, Value}` Arrays &amp; Multi-Log Merge | Log Privacy &amp; NDA Safety |
| :--- | :--- | :--- | :--- |
| **Excel Power Query** | Manual steps; breaks across mixed `RecordType` schemas | Truncates cells over 32,767 chars; rewrites ISO-8601 UTC dates | Local, but exposes unescaped formula injection |
| **Custom PowerShell Scripts** | Fast if pre-built; requires local terminal &amp; modules | Requires custom recursion per workload export | Local; harder to share visual timelines rapidly |
| **Generic Online CSV/JSON Tools** | Fast drag-and-drop | Leaves `Parameters[0].Name` unmerged; no M365 rules | Uploads sensitive UPNs, IPs &amp; queries to third parties |
| **AuditVane Workbench** | Instant drag-and-drop in browser Web Worker | Collapses `Parameters`/`ExtendedProperties`; merges UAL + Entra | **0 bytes uploaded**; sanitizes Excel formulas on export |

---

## Which Microsoft 365 &amp; Entra ID Log Formats Are Supported?

| Input / Output | Format | Forensic Role in AuditVane |
| :--- | :--- | :--- |
| **Microsoft Purview UAL Export** | `.csv` (RFC 4180 escaped `AuditData`) | Unpacks Exchange, SharePoint, OneDrive, Teams, DLP &amp; Discovery records |
| **`Search-UnifiedAuditLog` Dump** | `.csv` / `.json` / `.jsonl` | Multi-chunk merge, chronological UTC ordering, port stripping |
| **Entra ID Sign-In Logs** | `.json` (`value[]` or raw array) | Interactive/non-interactive sign-in error codes, risk levels, CA status &amp; User-Agents |
| **Entra Directory Audit Logs** | `.json` (`activityDisplayName`) | MFA changes, OAuth consents, service principal secrets &amp; role escalations |
| **Defender XDR Exports** | `.json` / `.jsonl` / `.csv` | `EmailEvents`, `UrlClickEvents`, `EmailAttachmentInfo`, `AlertEvidence` |
| **Graph &amp; Intune Logs** | `.json` / `.jsonl` | `MicrosoftGraphActivityLogs` scraping/role paths &amp; Intune scripts/policies |
| **Built-In Incident Presets** | 4 Interactive Samples | BEC Inbox Rule, AiTM + MFA, SP Exfil + Role, and XDR + Graph + Intune |
| **Exported Evidence** | `.csv` · `.json` · `.kql` · `.md` | Formula-safe spreadsheets, IOC blocklists, KQL hunt packs &amp; defanged reports |

---

## What Are AuditVane's 9 Rule Packs &amp; 108 Detection Rules (`AV-001`–`AV-108`)?

All 108 rules run deterministically in local browser memory with zero cloud AI dependencies. Search, filter by pack/severity/schema, copy KQL queries, and inspect FP notes &amp; remediation on the [108-Rule Detection Engineering Catalog](https://www.auditvane.org/methodology/).

| Rule Pack | Range | Rules | Telemetry Focus |
| :--- | :--- | :---: | :--- |
| **Core BEC &amp; AiTM** | `AV-001`–`AV-012` | **12** | Stealth InboxRules, legacy auth, scripted UAs, rogue MFA, OAuth consent, geo-velocity, exfil &amp; audit tamper |
| **Exchange Online** | `AV-013`–`AV-030` | **18** | Forwarding, SendAs/FullAccess, connectors, EWS/MAPI access, mailbox audit bypass &amp; transport drift |
| **Entra ID &amp; AADSTS** | `AV-031`–`AV-046` | **16** | User enumeration (`50034`), password spray (`50126`), MFA fatigue (`500121`), `sessionId` IP/OS flips &amp; CA |
| **OAuth &amp; Persistence** | `AV-047`–`AV-062` | **16** | App credentials, federation/PTA changes, privileged roles, PIM, device join &amp; high-risk Graph scopes |
| **SharePoint &amp; Teams** | `AV-063`–`AV-075` | **13** | Mass deletes/moves/previews, anonymous links, ransomware extensions, sync bursts &amp; Teams guest/bot risk |
| **DLP, Labels &amp; eDiscovery** | `AV-076`–`AV-084` | **9** | Label downgrades, DLP overrides, litigation holds, ComplianceSearch exports &amp; retention tampering |
| **Power Platform &amp; Copilot** | `AV-085`–`AV-090` | **6** | `CopilotInteraction`, Power Automate external flows, Power BI exports &amp; phishing Microsoft Forms |
| **Defender XDR** | `AV-091`–`AV-100` | **10** | `EmailEvents`, Safe Links `UrlClickEvents`, risky attachments, ZAP overrides &amp; XDR alert correlation |
| **Graph API &amp; Intune** | `AV-101`–`AV-108` | **8** | Graph `/messages` &amp; `/drive` scraping, role/policy API 403/writes, Intune scripts, wipe &amp; BitLocker/LAPS |

---

## 525 Technical DFIR Guides Across 10 Knowledge Pillars

<div align="center">
  <img src="assets/images/readme-pillars.svg" alt="Animated bar chart showing 525 technical DFIR guides distributed across 10 Microsoft 365 and Entra ID security pillars" width="100%">
</div>

Every guide is pre-rendered static HTML with an answer-first takeaway, telemetry field reference table, comparison matrix, valid sample JSON payload, copyable PowerShell/KQL hunting queries, containment checklist, blind spots/false positives, Q&amp;A section, and verified Microsoft Learn / MITRE ATT&amp;CK references.

| Pillar Hub | Guides | Core Telemetry &amp; Topics Covered |
| :--- | :---: | :--- |
| [Purview UAL &amp; Parsing](https://www.auditvane.org/guides/purview-ual/) | **50** | `RecordType` schemas, `AuditData` JSON flattening, `Search-UnifiedAuditLog`, Management Activity API &amp; Graph `auditLogQuery` |
| [BEC &amp; Exchange Forensics](https://www.auditvane.org/guides/bec-exchange/) | **60** | Stealth Inbox Rules, hidden EWS/MAPI rules, `MailItemsAccessed`, transport forwarding, connectors &amp; payment fraud timelines |
| [Entra ID &amp; AiTM Detection](https://www.auditvane.org/guides/entra-aitm/) | **70** | `AADSTS` error codes (`50053`, `50074`, `50076`, `50126`, `53003`+), Evilginx/Tycoon/Mamba/Sneaky 2FA &amp; token replay |
| [OAuth &amp; Identity Persistence](https://www.auditvane.org/guides/oauth-identity/) | **60** | Illicit OAuth grants, service principal credentials, Graph scopes, Conditional Access drift, hybrid sync &amp; B2B backdoors |
| [SharePoint, OneDrive &amp; Teams](https://www.auditvane.org/guides/sharepoint-soc/) | **60** | `FileDownloaded` spikes, anonymous/company links, OneDrive sync abuse, Teams phishing, bots &amp; external federation |
| [Entra Roles &amp; Governance](https://www.auditvane.org/guides/entra-roles-pim/) | **45** | Built-in Entra roles, indirect escalation paths, PIM governance, custom roles &amp; role-assignable groups |
| [Purview DLP &amp; eDiscovery](https://www.auditvane.org/guides/purview-dlp-compliance/) | **45** | DLP overrides, sensitivity label downgrades, MIP decryption, litigation hold tampering &amp; covert ComplianceSearch exports |
| [Defender XDR &amp; Sentinel KQL](https://www.auditvane.org/guides/defender-xdr-kql/) | **50** | `EmailEvents`, `SigninLogs`, `OfficeActivity`, `CloudAppEvents`, `parse_json`, `mv-expand`, UEBA &amp; DCR cost optimization |
| [Power Platform, Intune &amp; Copilot](https://www.auditvane.org/guides/power-platform-intune/) | **45** | `CopilotInteraction`, Power Automate webhooks, Power BI exports, Intune scripts, BitLocker/LAPS &amp; Graph Activity Logs |
| [MITRE ATT&amp;CK &amp; IR Playbooks](https://www.auditvane.org/guides/mitre-ir-playbooks/) | **40** | `AV-001`–`AV-012` rule tuning, cloud ATT&amp;CK technique guides, cyber insurance evidence packs &amp; executive briefings |
| **Total Published Library** | **525** | **546 static HTML pages · 10 pillar hubs · 545 XML sitemap URLs · 0 orphan guides** |

---

## Frequently Asked Questions

### Is AuditVane safe for confidential or NDA-covered Microsoft 365 logs?
Yes. AuditVane runs strictly as a static site in your local browser memory using a Web Worker. Input CSVs, JSON exports, and extracted IOCs are never uploaded, transmitted, logged, or stored on any server. Review the [Privacy Policy](https://www.auditvane.org/privacy-policy/) for full hosting and browser-storage disclosures (`localStorage` stores only your Light / Dark SOC theme preference).

### Can AuditVane combine Purview UAL CSV and Entra Sign-In JSON in one timeline?
Yes. Drop or select multiple CSV, JSON, and JSONL files simultaneously onto the workbench dropzone. AuditVane normalizes timestamps to UTC, strips ports from `ClientIP`, and merges all events chronologically so you can correlate `SessionId`, IP, and `UserAgent` pivots across workloads.

### Why are some `RecordType` numbers mislabeled in older scripts?
Microsoft Purview's official `AuditLogRecordType` enum maps `15` to `AzureActiveDirectoryStsLogon`, `24` to `Discovery`, `29` to `MailSubmission`, `50` to `ExchangeItemAggregated` (`MailItemsAccessed`), and `64` to `AirInvestigation`. AuditVane's `assets/js/engine.js` dictionary and `purview-ual` guides align with these documented mappings.

### How does AuditVane verify guide accuracy and SEO/agent accessibility?
Every build runs `scripts/verify.mjs`, executing forensic engine unit tests across all 108 rules (`AV-001`–`AV-108`) plus automated checks across all `546` HTML files for broken links, JSON-LD `@graph` validity (no retired `FAQPage` or `HowTo` markup), zero orphan guides (`>= 3` inbound article links each), heading hierarchy, `<th scope="col">`, SVG ARIA hygiene, `guides/search-index.json`, RFC 9309 `robots.txt`, and `sitemap.xml`. Read our [Editorial Policy](https://www.auditvane.org/editorial-policy/) for content review standards.

---

## Local Development, Domain Configuration &amp; Verification

Requires Node.js (no external npm dependencies).

```bash
# 1. Rebuild all 546 static HTML pages, 10 pillar hubs, search-index.json, sitemap.xml, robots.txt & llms.txt
node _src/build.mjs

# 2. Update the canonical domain across metadata, JSON-LD, robots.txt, llms.txt, 404.html & sitemap.xml
node scripts/set-domain.mjs https://your-custom-domain.com

# 3. Run unit tests (all 108 rules AV-001–AV-108, CSV safety, KQL/MD exports) + full 546-page SEO/integrity audit
node scripts/verify.mjs
```

### Deployment &amp; Search Console Checklist
1. Push **all** generated folders (especially all `535` subdirectories under `guides/` plus `guides/search-index.json`) via Git CLI or GitHub Desktop rather than browser drag-and-drop uploads.
2. Verify `https://www.auditvane.org/` and submit `https://www.auditvane.org/sitemap.xml` (`545` HTTPS URLs) in **Google Search Console** and **Bing Webmaster Tools** (keep **Search generative AI** set to *Include* in GSC).
3. Monitor *Page indexing* over 2–4 weeks before expanding further, and activate FormSubmit once via `/contact/` for `xpert4cyber@gmail.com`.
4. To enable Google AdSense later, verify `ads.txt`, inject the publisher script in `_src/build.mjs` (`renderHead`), toggle `.ad-slot` to `data-ad-live="true"`, and rebuild.

---

## Project Architecture

```text
auditvane/
├── index.html                   # Live zero-upload workbench & hero overview
├── guides/
│   ├── index.html               # 525-guide hub with instant client-side search
│   ├── search-index.json        # Machine-readable index of all 525 guides
│   ├── <pillar>/index.html      # 10 dedicated pillar hub pages
│   └── <slug>/index.html        # 525 static, answer-first DFIR guide pages
├── methodology/                 # Searchable 108-rule catalog (AV-001–AV-108) & KQL
├── about/ · author/ · contact/ · editorial-policy/ · privacy-policy/ · terms-of-service/ · disclaimer/
├── assets/
│   ├── css/styles.css           # Light / Dark SOC design system
│   ├── js/                      # engine.js · worker.js · app.js · samples.js · site.js
│   └── images/                  # Raster PNG OG/icons + animated README SVGs
├── _src/                        # build.mjs · site.config.json · 26 guide modules
├── scripts/                     # verify.mjs · set-domain.mjs
├── sitemap.xml                  # 545 HTTPS URLs with staggered W3C <lastmod>
├── robots.txt                   # RFC 9309 rules welcoming search & AI search bots
├── llms.txt                     # Optional index for non-Google AI assistants
├── manifest.webmanifest         # PWA metadata & icons
├── ads.txt · CNAME · 404.html   # AdSense, custom domain & custom error page
└── README.md
```

---

## Trust, Legal &amp; Contact

- **Website:** [https://www.auditvane.org/](https://www.auditvane.org/)
- **Editorial &amp; Accuracy Standards:** [Editorial Policy](https://www.auditvane.org/editorial-policy/)
- **Privacy &amp; Zero-Upload Guarantee:** [Privacy Policy](https://www.auditvane.org/privacy-policy/)
- **Authorized Defensive Use:** [Terms of Service](https://www.auditvane.org/terms-of-service/) &amp; [Security Disclaimer](https://www.auditvane.org/disclaimer/)
- **Contact &amp; Rule Feedback:** [Contact Page](https://www.auditvane.org/contact/) or `xpert4cyber@gmail.com` *(never send unredacted client audit logs)*
- **Support Open-Source DFIR Research:** [Donate via PayPal](https://www.paypal.com/ncp/payment/NC6X9GYLLUP7G)
- **Developer:** [Xpert4Cyber on GitHub](https://github.com/xpert4cyber)

<div align="center">
  <br>
  <a href="https://github.com/xpert4cyber" title="Visit Xpert4Cyber on GitHub">
    <img src="assets/images/readme-wave.svg" alt="Animated AuditVane footer wave — Developed by Xpert4Cyber, independent open-source cloud DFIR" width="100%">
  </a>
</div>

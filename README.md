# AuditVane — Zero-Upload Microsoft 365 & Entra ID Incident Forensics Workbench

**Live Website:** [https://www.auditvane.org/](https://www.auditvane.org/)

**AuditVane** is a 100% static, client-side cybersecurity workbench hosted on GitHub Pages. It unpacks Microsoft Purview Unified Audit Log (`AuditData` JSON inside CSV/JSON exports), merges Microsoft Entra ID Interactive/Non-Interactive Sign-In & Directory Audit logs chronologically in UTC, runs **12 MITRE ATT&CK detection rules (`AV-001`–`AV-012`)** in a browser Web Worker, and exports sanitized CSVs, IOC JSON bundles, and Markdown incident reports—with **0 bytes uploaded**.

---

## Core Capabilities

- **Recursive `AuditData` JSON Flattener:** Parses RFC 4180 escaped Purview CSV exports and promotes `{Name, Value}` arrays (`Parameters`, `ExtendedProperties`, `OperationProperties`) into filterable columns.
- **Multi-File Heterogeneous Merge:** Drop Purview UAL CSVs alongside Entra Sign-In JSON (`value[]`), Entra Directory Audit JSON, and JSONL dumps together into one unified timeline.
- **12 Built-In Detection Rules (`AV-001`–`AV-012`):** Detects stealth/forwarding Inbox Rules, legacy auth (`IMAP4`/`POP3`/`SMTP`), scripted AiTM User-Agents (`python-requests`/`axios`/`curl`), rogue MFA changes, illicit OAuth consents & Service Principal secret grants, Entra error code/risk anomalies (`50074`, `50076`, `53003`), `MailItemsAccessed`/keyword recon, transport forwarding, multi-country IP hopping, SharePoint exfiltration, privileged role escalation, and audit/eDiscovery tampering.
- **Safe Forensic Exports:** Neutralizes CSV Formula Injection (`=`, `+`, `-`, `@`) on export and generates clean IOC JSON and Markdown incident summaries.
- **525 DFIR Playbooks & Technical Reference Guides Across 10 Pillars:** Pre-rendered static guides with dedicated pillar hub pages, instant `search-index.json` search, copyable PowerShell/KQL snippets, semantic JSON-LD `@graph` schema, and zero-orphan internal cross-linking:
  1. Purview UAL & Parsing (50 guides)
  2. BEC & Exchange Forensics (60 guides)
  3. Entra ID Error Codes & AiTM Detection (70 guides)
  4. OAuth & Identity Persistence (60 guides)
  5. SharePoint, OneDrive & Teams (60 guides)
  6. Entra Roles & Governance (45 guides)
  7. Purview DLP & eDiscovery (45 guides)
  8. Defender XDR & Sentinel KQL (50 guides)
  9. Power Platform, Intune & Copilot (45 guides)
  10. MITRE ATT&CK & IR Playbooks (40 guides)

---

## Search Console & AdSense Launch Checklist

1. **Google Search Console & Bing Webmaster Tools:**
   - Verify `https://www.auditvane.org/` and submit `https://www.auditvane.org/sitemap.xml` (`545` indexed URLs: 10 core/trust pages, 10 pillar hub pages, and 525 technical guides).
   - Monitor indexing progress in batches over 2–4 weeks; check **Search generative AI** settings in Search Console.
2. **FormSubmit Contact Form:**
   - Submit one test message on `/contact/` and click the confirmation email sent to `xpert4cyber@gmail.com` to activate deliveries.
3. **Google AdSense Onboarding:**
   - Verify `ads.txt`, add the AdSense verification script inside `_src/build.mjs` (`renderHead`), enable `.ad-slot` containers (`data-ad-live="true"`), and rebuild.

---

## Local Development, Domain Updates & Verification

- Rebuild all static HTML pages, pillar hubs, `guides/search-index.json`, `sitemap.xml`, `robots.txt`, and `llms.txt`:
  ```bash
  node _src/build.mjs
  ```
- Update the live base URL / custom domain across canonicals, Open Graph tags, JSON-LD schemas, `robots.txt`, `404.html`, `llms.txt`, and `sitemap.xml`:
  ```bash
  node scripts/set-domain.mjs https://your-custom-domain.com
  ```
- Run parser & detection unit tests plus full 546-page HTML, link, schema, orphan, and metadata verification:
  ```bash
  node scripts/verify.mjs
  ```

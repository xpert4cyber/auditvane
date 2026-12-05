# AuditVane — Zero-Upload Microsoft 365 & Entra ID Incident Forensics Workbench

**Live Website:** [https://xpert4cyber.github.io/auditvane/](https://xpert4cyber.github.io/auditvane/)

**AuditVane** is a 100% static, client-side cybersecurity workbench hosted on GitHub Pages. It unpacks Microsoft Purview Unified Audit Log (`AuditData` JSON inside CSV/JSON exports), merges Microsoft Entra ID Interactive/Non-Interactive Sign-In & Directory Audit logs chronologically in UTC, runs **12 MITRE ATT&CK detection rules (`AV-001`–`AV-012`)** in a browser Web Worker, and exports sanitized CSVs, IOC JSON bundles, and Markdown incident reports—with **0 bytes uploaded**.

---

## Core Capabilities

- **Recursive `AuditData` JSON Flattener:** Parses RFC 4180 escaped Purview CSV exports and promotes `{Name, Value}` arrays (`Parameters`, `ExtendedProperties`, `OperationProperties`) into filterable columns.
- **Multi-File Heterogeneous Merge:** Drop Purview UAL CSVs alongside Entra Sign-In JSON (`value[]`), Entra Directory Audit JSON, and JSONL dumps together into one unified timeline.
- **12 Built-In Detection Rules (`AV-001`–`AV-012`):** Detects stealth/forwarding Inbox Rules, legacy auth (`IMAP4`/`POP3`/`SMTP`), scripted AiTM User-Agents (`python-requests`/`axios`/`curl`), rogue MFA changes, illicit OAuth consents & Service Principal secret grants, Entra error code/risk anomalies (`50074`, `50076`, `53003`), `MailItemsAccessed`/keyword recon, transport forwarding, multi-country IP hopping, SharePoint exfiltration, privileged role escalation, and audit/eDiscovery tampering.
- **Safe Forensic Exports:** Neutralizes CSV Formula Injection (`=`, `+`, `-`, `@`) on export and generates clean IOC JSON and Markdown incident summaries.
- **50 Deep DFIR Playbooks & Reference Guides:** Pre-rendered static guides organized across 5 Microsoft 365 & Entra ID security pillars.

---

## Search Console & AdSense Launch Checklist

1. **Google Search Console & Bing Webmaster Tools:**
   - Verify `https://xpert4cyber.github.io/auditvane/` and submit `https://xpert4cyber.github.io/auditvane/sitemap.xml` (`60` indexed URLs: tool workbench, 50 technical guides, guides hub, methodology, and trust/legal pages).
2. **FormSubmit Contact Form:**
   - Submit one test message on `/contact/` and click the confirmation email sent to `xpert4cyber@gmail.com` to activate deliveries.
3. **Google AdSense Onboarding:**
   - Uncomment your verified Publisher ID inside `ads.txt`.
   - Add your AdSense verification `<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-..." crossorigin="anonymous"></script>` inside `_src/build.mjs` (`renderHead`), enable `.ad-slot` containers (`data-ad-live="true"`), and rebuild.

---

## Local Development, Domain Updates & Verification

- Rebuild all static HTML pages, `sitemap.xml`, and `robots.txt`:
  ```bash
  node _src/build.mjs
  ```
- Update the live base URL / custom domain across canonicals, Open Graph tags, JSON-LD schemas, `robots.txt`, `404.html`, and `sitemap.xml`:
  ```bash
  node scripts/set-domain.mjs https://your-custom-domain.com
  ```
- Run parser & detection unit tests plus full 61-page HTML/link/JSON-LD verification:
  ```bash
  node scripts/verify.mjs
  ```

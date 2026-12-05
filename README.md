# AuditVane — Client-Side Microsoft 365 & Entra ID Incident Forensics Workbench

**AuditVane** is a 100% static, zero-upload browser tool built for GitHub Pages. It unpacks Microsoft Purview Unified Audit Log (`AuditData` JSON inside CSV/JSON exports), correlates Microsoft Entra ID Interactive/Non-Interactive Sign-In & Directory Audit logs, runs 12 MITRE ATT&CK detection rules (`AV-001`–`AV-012`), and exports sanitized CSVs, IOC JSONs, and Markdown incident reports locally in browser memory.

## Quick Deploy to GitHub Pages (Go Live in 2 Minutes)

1. Create a GitHub repository (e.g. `auditvane` or `yourusername.github.io`) and push this folder (`main` branch).
2. Update your exact live domain/subpath so canonicals, Open Graph tags, JSON-LD schemas, `robots.txt`, and `sitemap.xml` match your URL:
   ```bash
   node scripts/set-domain.mjs https://YOUR-USERNAME.github.io/YOUR-REPO
   ```
   *(If deploying to a root custom domain or `username.github.io`, pass `https://yourdomain.com` with no trailing slash.)*
3. Push the regenerated files to `main`. GitHub Actions (`.github/workflows/deploy-pages.yml`) automatically deploys to GitHub Pages—or simply set **Settings -> Pages -> Deploy from a branch (`main` / `/`)**.

## Search Console & AdSense Launch Checklist

1. **Google Search Console & Bing Webmaster Tools:**
   - Verify your domain/GitHub Pages property and submit `sitemap.xml` (`59` indexed URLs: tool workbench, 50 deep technical guides, detection methodology, and trust pages).
2. **Google AdSense Onboarding:**
   - Uncomment your real Publisher ID inside `ads.txt`.
   - Add your AdSense verification `<script async src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=ca-pub-..." crossorigin="anonymous"></script>` inside `_src/build.mjs` (`renderHead`), toggle `data-ad-live="false"` to `"true"` on `.ad-slot` containers (or insert `<ins class="adsbygoogle">`), and re-run `node _src/build.mjs`.
   - Core E-E-A-T & AdSense pages (`About`, `Research Team`, `Editorial Policy`, `Privacy Policy`, `Terms of Service`, `Disclaimer`, `Contact`) are already linked cleanly in the header and footer.

## Local Development & Verification

- Rebuild all static pages after editing `_src/`:
  ```bash
  node _src/build.mjs
  ```
- Run parser & detection unit tests + HTML/link integrity audit:
  ```bash
  node scripts/verify.mjs
  ```

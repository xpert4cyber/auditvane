export const PILLAR_8_A = [
  {
    slug: 'defender-emailevents-phishing-bec-kql',
    layoutVariant: 'playbook',
    seoTitle: 'EmailEvents Phishing & BEC Triage KQL Guide',
    title: 'EmailEvents Phishing and BEC Triage KQL Playbook for Defender XDR',
    description: 'Hunt phishing lures, sender spoofing, and Business Email Compromise campaigns in Microsoft Defender XDR EmailEvents using production-ready KQL queries.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'EmailEvents phishing KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-007', 'AV-008'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Use the Microsoft Defender XDR EmailEvents table to triage phishing and Business Email Compromise messages by correlating SenderFromDomain, SenderMailFromAddress, DeliveryLocation, ThreatTypes, and DetectionMethods per NetworkMessageId. Prioritize inbound messages delivered to the Inbox despite elevated sender anomalies, newly seen reply domains, or executive display-name spoofing, then pivot on NetworkMessageId to linked URL and attachment telemetry.',
    intro: [
      'EmailEvents is the central message-level ledger in Microsoft Defender for Office 365 Advanced Hunting, recording every inbound, outbound, and intra-org SMTP hop alongside verdict metadata and final delivery folder. When SOC analysts triage suspected phishing or Business Email Compromise (BEC), EmailEvents answers the three urgent scoping questions first: who sent it, who received it, and whether it landed in an Inbox.',
      'Relying only on automated Phish verdicts misses credential-free BEC lures such as invoice redirection, payroll changes, and gift-card pretexts that carry neither malware nor suspicious URLs. Combining delivery metadata with sender infrastructure anomalies surfaces those conversational threats before wire transfers clear.'
    ],
    deepDive: [
      'Every message entering Exchange Online Protection generates a unique NetworkMessageId shared across EmailEvents, EmailUrlInfo, EmailAttachmentInfo, and EmailPostDeliveryEvents. However, mail routing retries, distribution list expansions, and post-delivery routing can emit multiple rows for the same NetworkMessageId, so scoping queries should summarize by NetworkMessageId or filter EmailDirection == "Inbound".',
      'Distinguish SenderFromAddress (the RFC 5322 Header From displayed to employees) from SenderMailFromAddress (the SMTP MAIL FROM envelope sender). BEC operators routinely pair a spoofed partner domain in Header From with a cheap relay domain in the envelope sender, allowing KQL mismatch filters to catch lookalike billing threads even when ThreatTypes is empty.'
    ],
    scenario: [
      'An accounts payable specialist at contoso-demo.invalid receives an urgent wire-change request appearing to come from finance@contoso-demo.invalid while the envelope sender resolves to billing@vendor-portal-demo.invalid via 198.51.100.42. Running an EmailEvents sweep reveals 14 inbound messages sharing that SenderIPv4 delivered straight to Inbox folders across Finance within 11 minutes, enabling rapid containment and export into AuditVane for mailbox rule review.'
    ],
    fieldTable: [
      ['NetworkMessageId', 'Unique message correlation key across Defender email tables', 'Links EmailEvents rows to clicks, URLs, and ZAP actions'],
      ['SenderFromAddress / SenderMailFromAddress', 'Header From vs. SMTP envelope sender identity', 'Cross-domain mismatch signals spoofing or relay abuse'],
      ['DeliveryLocation', 'Final mailbox placement (Inbox, JunkFolder, Quarantine)', 'Inbox/Folder delivery of flagged threats needs urgent purge'],
      ['ThreatTypes', 'Defender verdict label (Phish, Malware, Spam)', 'Empty value with sender mismatch indicates pure BEC'],
      ['DetectionMethods', 'Engine trigger list (URL reputation, impersonation, heuristics)', 'Domain or user impersonation tags expose targeted lures'],
      ['SenderIPv4', 'Last external connecting MTA IPv4 address', 'Shared IP across multiple spoofed domains flags spray infra']
    ],
    comparisonTitle: 'EmailEvents Triage Signals: Legitimate Bulk vs. BEC Lure',
    comparisonHeaders: ['Signal', 'Benign Partner Mail', 'Suspected Phishing / BEC'],
    comparisonRows: [
      ['Header vs. Envelope From', 'Aligned organizational domains or known ESP', 'Unrelated newly seen domain mismatching brand'],
      ['DeliveryLocation', 'Inbox with clean AuthenticationDetails', 'Inbox followed by user report or Junk override'],
      ['Recipient Spread', 'Targeted business contacts over weeks', 'Sudden burst to Finance or HR executives'],
      ['Reply Behavior', 'Existing multi-message thread history', 'Zero prior correspondence with urgent payment ask']
    ],
    jsonTitle: 'Representative EmailEvents Record (Sanitized Demo Tenant)',
    jsonSample: '{\n  "Timestamp": "2026-12-06T14:22:11Z",\n  "NetworkMessageId": "f4c1a902-7b31-4e92-8d10-001122334455",\n  "EmailDirection": "Inbound",\n  "SenderFromAddress": "cfo-office@contoso-demo.invalid",\n  "SenderMailFromAddress": "bounce@mail-relay-demo.invalid",\n  "SenderIPv4": "198.51.100.42",\n  "RecipientEmailAddress": "ap.lead@contoso-demo.invalid",\n  "Subject": "Updated ACH Wire Instructions - Urgent",\n  "DeliveryAction": "Delivered",\n  "DeliveryLocation": "Inbox/Folder",\n  "ThreatTypes": "",\n  "DetectionMethods": "User impersonation"\n}',
    jsonWalkthrough: [
      'Notice ThreatTypes is empty while DetectionMethods still notes User impersonation and SenderFromAddress diverges from SenderMailFromAddress. Querying only ThreatTypes == "Phish" would have dropped this exact message from SOC triage queues.',
      'Preserving NetworkMessageId and SenderIPv4 lets responders immediately expand scope to every other employee who received mail from 198.51.100.42 inside the same campaign window.'
    ],
    commandTitle: 'KQL Query: Inbound Spoofed Sender & BEC Delivery Sweep',
    commandSample: 'EmailEvents\n| where Timestamp >= ago(7d)\n| where EmailDirection == "Inbound"\n| extend HeaderDomain = tolower(tostring(split(SenderFromAddress, "@")[1]))\n| extend EnvDomain = tolower(tostring(split(SenderMailFromAddress, "@")[1]))\n| where DeliveryLocation in ("Inbox/Folder", "OnPremises")\n| where ThreatTypes has "Phish" or DetectionMethods has "impersonation" or (HeaderDomain != EnvDomain and SenderFromAddress has "contoso")\n| summarize RecipientCount = dcount(RecipientEmailAddress), Recipients = make_set(RecipientEmailAddress, 25), Subjects = make_set(Subject, 10) by SenderFromAddress, EnvDomain, SenderIPv4, DetectionMethods\n| order by RecipientCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'SenderFromAddress                EnvDomain                SenderIPv4     DetectionMethods     RecipientCount\n-------------------------------- ------------------------ -------------- -------------------- --------------\ncfo-office@contoso-demo.invalid  mail-relay-demo.invalid  198.51.100.42  User impersonation   14',
    triageSteps: [
      'Execute the EmailEvents KQL sweep across 7 to 14 days to measure total recipient blast radius for the suspect SenderIPv4 and domain.',
      'Filter for DeliveryLocation == "Inbox/Folder" and cross-check EmailPostDeliveryEvents to verify whether Zero-hour Auto Purge removed copies.',
      'Submit confirmed malicious NetworkMessageId entries for tenant soft-delete or hard-delete remediation in Defender Threat Explorer.',
      'Export affected recipients UAL and Entra sign-in logs into AuditVane to verify no inbox rules (AV-001) or mailbox searches (AV-007) followed delivery.'
    ],
    verificationChecklist: [
      'All matching NetworkMessageId copies show Deleted or Quarantined in latest delivery telemetry.',
      'Sending IP 198.51.100.42 and abusive envelope domain are evaluated for Tenant Allow/Block List expiration rules.',
      'Every recipient who replied or opened links has clean Entra sign-in history with zero unauthorized rules.'
    ],
    pitfalls: [
      'Large marketing providers legally mismatch Header From and envelope MAIL FROM domains (for example, bounce subdomains), so exclude verified corporate ESP domains via an explicit allowlist rather than suppressing mismatch logic globally.',
      'EmailEvents captures delivery state at ingestion; always pair it with EmailPostDeliveryEvents or LatestDeliveryLocation before declaring a phishing message still present in user inboxes.'
    ],
    faqs: [
      { q: 'Does EmailEvents store the full email body?', a: 'No. EmailEvents stores metadata, subjects, sender addresses, delivery actions, and verdicts only; retrieve bodies through Microsoft Defender Threat Explorer or Purview Content Search with appropriate RBAC permissions.' },
      { q: 'Why do I see duplicate NetworkMessageId rows in EmailEvents?', a: 'Multiple recipients on the same message, mail-flow rule forks, or intra-org relays emit separate rows sharing the same NetworkMessageId; include RecipientEmailAddress when counting individual mailbox deliveries.' },
      { q: 'How far back does Defender Advanced Hunting retain EmailEvents?', a: 'Standard Defender XDR Advanced Hunting retains 30 days of rolling telemetry; stream EmailEvents into Microsoft Sentinel Log Analytics if you require 90 days to multi-year compliance retention.' }
    ],
    relatedSlugs: ['defender-emailurlinfo-phishing-url-kql', 'defender-emailpostdeliveryevents-zap-kql', 'defender-emailevents-spf-dkim-dmarc-kql']
  },
  {
    slug: 'defender-emailurlinfo-phishing-url-kql',
    layoutVariant: 'reference',
    seoTitle: 'EmailUrlInfo Redirect & URL Hunting KQL',
    title: 'Hunting Phishing URLs and Redirectors with EmailUrlInfo KQL Queries',
    description: 'Join Defender XDR EmailUrlInfo with EmailEvents and UrlClickEvents to identify credential-harvesting domains, open redirectors, and QR-code payloads.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'EmailUrlInfo KQL hunting',
    mitreId: 'T1566',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'EmailUrlInfo extracts every hyperlink discovered inside email bodies and attachments, exposing Url, UrlDomain, and UrlLocation keyed by NetworkMessageId. Joining EmailUrlInfo with EmailEvents filters to Inbox-delivered lures, while joining UrlClickEvents distinguishes passive background mail delivery from active user clicks that demand rapid Entra session revocation and password reset.',
    intro: [
      'Modern phishing kits rarely host credential portals directly on known malicious domains inside email bodies. Instead, operators embed links inside attached PDFs, abuse legitimate cloud storage hosts, or chain open redirectors so URL filters evaluate a benign first hop.',
      'Microsoft Defender for Office 365 parses HTML bodies, plain-text segments, and supported attachment types into EmailUrlInfo automatically. Using KQL to cluster low-prevalence domains and QR-extracted links reveals campaign infrastructure across dozens of distinct sender addresses.'
    ],
    deepDive: [
      'The UrlLocation column reveals where Defender extracted the link: Body, Attachment, or QRCode in supported Defender for Office 365 plans. Separating UrlLocation == "Attachment" or "QRCode" isolates evasion lures that try to hide URLs from basic HTML inspection.',
      'Remember that EmailUrlInfo contains one row per unique URL per message and lacks DeliveryLocation or RecipientEmailAddress. Always join EmailUrlInfo back to EmailEvents on NetworkMessageId (filtering EmailDirection == "Inbound") before counting impacted mailboxes or assessing Inbox exposure.'
    ],
    scenario: [
      'During a morning threat hunt at contoso-demo.invalid, an analyst clusters UrlDomain values seen for the first time in 30 days inside UrlLocation == "Attachment". A single domain, login-verify-demo.invalid, appears across 9 distinct PDF-attachment emails delivered to HR, and joining UrlClickEvents confirms 2 employees clicked through from 203.0.113.18.'
    ],
    fieldTable: [
      ['NetworkMessageId', 'Shared message ID joining EmailUrlInfo to EmailEvents', 'Required to resolve sender, subject, and recipient'],
      ['Url', 'Full extracted hyperlink including query parameters', 'Look for encoded victim emails or redirect tokens'],
      ['UrlDomain', 'Parsed registered or FQDN host from Url', 'First-seen domains with low tenant volume signal risk'],
      ['UrlLocation', 'Extraction source (Body, Attachment, QRCode)', 'Attachment or QRCode locations indicate link evasion'],
      ['Timestamp', 'UTC ingestion timestamp of the URL extraction', 'Aligns campaign bursts against Safe Links click spikes']
    ],
    comparisonTitle: 'URL Extraction Coverage Across Email Tables',
    comparisonHeaders: ['Table', 'Primary Telemetry', 'Best Investigation Question'],
    comparisonRows: [
      ['EmailUrlInfo', 'Static URLs parsed from body/attachments', 'Which mailboxes received this domain?'],
      ['EmailEvents', 'Envelope, subject, sender, and delivery folder', 'Was the lure delivered or quarantined?'],
      ['UrlClickEvents', 'Safe Links click verdict and user action', 'Who actually clicked through to the lure?']
    ],
    jsonTitle: 'Representative EmailUrlInfo Record',
    jsonSample: '{\n  "Timestamp": "2026-12-06T09:14:05Z",\n  "NetworkMessageId": "a112b223-c334-4d45-8e56-112233445566",\n  "Url": "https://login-verify-demo.invalid/auth?user=hr@contoso-demo.invalid",\n  "UrlDomain": "login-verify-demo.invalid",\n  "UrlLocation": "Attachment"\n}',
    jsonWalkthrough: [
      'Notice the recipient email embedded directly inside the query string (?user=hr@contoso-demo.invalid), a classic credential-harvesting personalization pattern that pre-fills spoofed login screens.',
      'Because UrlLocation is Attachment, standard body-only email rules miss this domain entirely—highlighting why querying EmailUrlInfo directly matters.'
    ],
    commandTitle: 'KQL Query: Rare Attachment/QR URLs Joined to Inbox Deliveries',
    commandSample: 'let RareDomains = EmailUrlInfo\n| where Timestamp >= ago(14d)\n| summarize MsgCount = dcount(NetworkMessageId), FirstSeen = min(Timestamp) by UrlDomain\n| where FirstSeen >= ago(2d) and MsgCount <= 25;\nEmailUrlInfo\n| where Timestamp >= ago(2d) and UrlLocation in ("Attachment", "QRCode", "Body")\n| join kind=inner RareDomains on UrlDomain\n| join kind=inner (\n    EmailEvents\n    | where Timestamp >= ago(2d) and EmailDirection == "Inbound" and DeliveryLocation == "Inbox/Folder"\n) on NetworkMessageId\n| project Timestamp, RecipientEmailAddress, SenderFromAddress, UrlDomain, UrlLocation, Url, Subject\n| take 100',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'RecipientEmailAddress       SenderFromAddress             UrlDomain                  UrlLocation\n--------------------------- ----------------------------- -------------------------- -----------\nhr.lead@contoso-demo.invalid notices@doc-share-demo.invalid login-verify-demo.invalid  Attachment',
    triageSteps: [
      'Run the rare-domain join across the past 14 days to isolate newly introduced UrlDomain clusters delivered to user inboxes.',
      'Pivot on matched UrlDomain values in UrlClickEvents to determine whether any recipient clicked or bypassed Safe Links warnings.',
      'Inspect URL query strings for base64 fragments or embedded corporate UPNs that indicate targeted credential harvesting.',
      'Block confirmed malicious domains in Defender Tenant Allow/Block List and check clicked users Entra logs in AuditVane (AV-003/AV-006).'
    ],
    verificationChecklist: [
      'All mailboxes matching the malicious UrlDomain are scoped via joined EmailEvents rows.',
      'Users with UrlClickEvents click-throughs have verified MFA integrity and revoked sessions.',
      'False-positive SaaS notification domains are excluded cleanly from scheduled hunting rules.'
    ],
    pitfalls: [
      'Safe Links wrapped URLs and marketing tracking domains generate high UrlDomain cardinality; exclude legitimate newsletter click-trackers and internal domains to keep rare-domain baselines actionable.',
      'EmailUrlInfo does not capture URLs embedded inside password-protected archives or rasterized images without OCR coverage.'
    ],
    faqs: [
      { q: 'Can EmailUrlInfo detect URLs inside QR codes?', a: 'Defender for Office 365 extracts URLs from many QR code images and populates UrlLocation, though heavily distorted images or password-gated files may evade static extraction.' },
      { q: 'Why does EmailUrlInfo lack RecipientEmailAddress?', a: 'Defender normalizes email telemetry to reduce storage duplication; join EmailUrlInfo with EmailEvents on NetworkMessageId whenever you need sender, subject, or recipient columns.' },
      { q: 'Should I join EmailUrlInfo using leftouter or inner join?', a: 'Use kind=inner when filtering specifically to delivered Inbound EmailEvents, so orphaned or blocked pre-delivery records do not inflate active exposure counts.' }
    ],
    relatedSlugs: ['defender-emailevents-phishing-bec-kql', 'defender-urlclickevents-safelinks-kql', 'defender-safe-attachments-audit-kql']
  },
  {
    slug: 'defender-emailattachmentinfo-malware-kql',
    layoutVariant: 'hunting',
    seoTitle: 'EmailAttachmentInfo Malware Hash Hunting KQL',
    title: 'EmailAttachmentInfo Malware Hash and Risky File Hunting in Defender XDR',
    description: 'Detect suspicious email attachments, archive lures, double extensions, and recurring SHA256 hashes inside Defender XDR EmailAttachmentInfo with KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'EmailAttachmentInfo KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-003', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'EmailAttachmentInfo catalogs every email attachment processed by Defender for Office 365, recording FileName, FileType, FileSize, SHA256, ThreatTypes, and DetectionMethods. Hunting anomalies such as HTML smuggling pages, ISO containers, OneNote notebooks, or double-extension names—joined with EmailEvents DeliveryLocation—pinpoints malicious payloads even before signature verdicts catch up.',
    intro: [
      'When attackers bypass macro restrictions, they turn to alternate delivery containers such as HTML files, SVG images, archives, shortcut files, and disk images. Signature scanners catch known hashes quickly, yet zero-day variations often pass initial reputation checks during the first hour of a campaign.',
      'EmailAttachmentInfo enables hash-independent behavioral hunting directly inside Advanced Hunting. By scanning FileName patterns, FileType mismatches, and recurring SHA256 hashes across distinct senders, defenders can halt campaigns before endpoints execute payloads.'
    ],
    deepDive: [
      'Pay close attention to the distinction between FileName extension and Defender-detected FileType. Attackers routinely rename executable scripts or HTML wrappers to resemble PDF invoices, creating glaring extension-to-FileType mismatches that KQL highlights effortlessly.',
      'SHA256 lets you pivot immediately from email telemetry to endpoint DeviceFileEvents or AlertEvidence in Microsoft Defender XDR. One matching hash confirms whether an attachment stopped in the Inbox or reached disk.'
    ],
    scenario: [
      'A logistics coordinator at contoso-demo.invalid reports an odd browser prompt after opening Shipment_Notice.pdf.html. Querying EmailAttachmentInfo finds the SHA256 hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 delivered to 7 mailboxes from 192.0.2.77, allowing instant blocklist submission and endpoint hash sweeping.'
    ],
    fieldTable: [
      ['SHA256', 'Cryptographic digest of the attachment binary', 'Pivots cleanly into AlertEvidence and endpoint tables'],
      ['FileName', 'Original attachment display filename', 'Double extensions (.pdf.html) or urgent lure keywords'],
      ['FileType', 'Defender true-content MIME/format detection', 'Mismatch vs. FileName extension indicates spoofing'],
      ['FileSize', 'Attachment byte size', 'Tiny HTML/SVG stubs (<25 KB) often carry redirectors'],
      ['ThreatTypes / DetectionMethods', 'Safe Attachments or malware verdict metadata', 'Blank verdict on risky file type warrants manual review']
    ],
    comparisonTitle: 'High-Risk Attachment Patterns to Prioritize in Triage',
    comparisonHeaders: ['Category', 'Typical Benign Profile', 'Suspicious Indicator'],
    comparisonRows: [
      ['HTML / SVG Files', 'Rare internal web reports from known apps', 'External unsolicited invoice/voicemail wrappers'],
      ['Archive Containers', 'Multi-file engineering deliverables', 'Password-protected zip sent from free webmail'],
      ['Double Extensions', 'Almost never legitimate in business email', 'Trailing .html, .lnk, .iso, or script extensions']
    ],
    jsonTitle: 'Representative EmailAttachmentInfo Record',
    jsonSample: '{\n  "Timestamp": "2026-12-06T16:40:22Z",\n  "NetworkMessageId": "b223c334-d445-4e56-8f67-223344556677",\n  "FileName": "Shipment_Notice.pdf.html",\n  "FileType": "html",\n  "FileSize": 18432,\n  "SHA256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",\n  "ThreatTypes": "",\n  "DetectionMethods": "",\n  "SenderFromAddress": "dispatch@freight-demo.invalid",\n  "RecipientEmailAddress": "ops@contoso-demo.invalid"\n}',
    jsonWalkthrough: [
      'Both ThreatTypes and DetectionMethods are empty, showing the zero-day HTML smuggling wrapper passed baseline filtering without triggering a malware block.',
      'Combining the tiny 18 KB FileSize with a spoofed double extension (.pdf.html) lets analysts prioritize this record out of thousands of daily PDF invoices.'
    ],
    commandTitle: 'KQL Query: Double-Extension & Risky Attachment Delivery Hunt',
    commandSample: 'EmailAttachmentInfo\n| where Timestamp >= ago(7d)\n| where FileName matches regex @"(?i)\\.(pdf|docx?|xlsx?)\\.(html?|svg|iso|img|zip|js|lnk)$"\n    or FileType in~ ("html", "svg", "iso", "lnk")\n| join kind=inner (\n    EmailEvents\n    | where Timestamp >= ago(7d) and EmailDirection == "Inbound" and DeliveryLocation == "Inbox/Folder"\n    | project NetworkMessageId, DeliveryLocation, SenderIPv4, Subject\n) on NetworkMessageId\n| summarize MsgCount = dcount(NetworkMessageId), Recipients = make_set(RecipientEmailAddress, 20) by FileName, FileType, SHA256, SenderFromAddress, SenderIPv4\n| order by MsgCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'FileName                  FileType SenderIPv4   MsgCount SHA256\n------------------------- -------- ------------ -------- ----------------\nShipment_Notice.pdf.html  html     192.0.2.77   7        9f86d081884c7d65...',
    triageSteps: [
      'Run the KQL attachment sweep and isolate rows with Inbox delivery and zero prior sender reputation.',
      'Cross-search discovered SHA256 hashes across endpoint telemetry and AlertEvidence to verify execution status.',
      'Quarantine all matching messages via Threat Explorer or purge actions and submit false-negative hashes to Microsoft.',
      'Add confirmed bad SHA256 indicators to Defender custom indicators while checking clicked users in AuditVane.'
    ],
    verificationChecklist: [
      'Zero remaining copies of the malicious SHA256 sit in active Inbox folders.',
      'Endpoint telemetry confirms no child downloads or archive extractions from the matched hash.',
      'Safe Attachments policy covers HTML, ISO, and archive types with Block or Dynamic Delivery mode.'
    ],
    pitfalls: [
      'Inline email signature logos often register as tiny image attachments; filter out common PNG/JPEG signature icons when computing rare FileName baselines.',
      'Nested encrypted archives prevent static FileType inspection inside inner layers, so correlate password-hint phrases in EmailEvents Subject lines separately.'
    ],
    faqs: [
      { q: 'Does EmailAttachmentInfo calculate SHA256 for password-protected ZIPs?', a: 'It computes SHA256 of the outer ZIP container itself, though inner encrypted contents cannot be hashed or unpacked without the password.' },
      { q: 'Are inline images included in EmailAttachmentInfo?', a: 'Yes, many inline CID images such as corporate logos appear in EmailAttachmentInfo, so filter by extension or FileType when hunting weaponized files.' },
      { q: 'Can I pivot from EmailAttachmentInfo to endpoint disk writes?', a: 'Yes. Reuse the SHA256 value directly in DeviceFileEvents or AlertEvidence inside Defender XDR to confirm whether a recipient saved or opened the attachment.' }
    ],
    relatedSlugs: ['defender-safe-attachments-audit-kql', 'defender-emailevents-phishing-bec-kql', 'defender-alertinfo-alertevidence-kql']
  },
  {
    slug: 'defender-emailpostdeliveryevents-zap-kql',
    layoutVariant: 'walkthrough',
    seoTitle: 'EmailPostDeliveryEvents ZAP Verification KQL',
    title: 'Verifying Zero-Hour Auto Purge (ZAP) with EmailPostDeliveryEvents KQL',
    description: 'Audit post-delivery phishing remediation, ZAP successes, failed purges, and user-exposure windows in Defender XDR EmailPostDeliveryEvents using KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'EmailPostDeliveryEvents ZAP KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-006', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'EmailPostDeliveryEvents tracks every action performed on a message after initial Inbox delivery, including Zero-hour Auto Purge (ZAP), manual admin remediation, and user submissions. Filter ActionType for Phish ZAP or Malware ZAP alongside ActionResult to confirm whether retroactive removals succeeded—and join EmailEvents and UrlClickEvents to measure exposure dwell time before removal.',
    intro: [
      'Even well-tuned email gateways occasionally deliver a newly launched phishing message before threat intelligence updates. Zero-hour Auto Purge (ZAP) closes that window by retroactively moving newly classified Phish, Malware, or high-confidence Spam messages out of user inboxes.',
      'During post-incident review, SOC teams must prove not only that ZAP fired, but also how long employees had access to the lure and whether any ZAP attempt ended in Error or already-deleted state.'
    ],
    deepDive: [
      'ActionTrigger distinguishes automated system protection (ActionTrigger == "ZAP") from analyst interventions ("AdminAction") and mailbox-level feedback. Combining ActionResult != "Success" with ThreatTypes instantly surfaces stalled purges—commonly caused by mailbox hold edge cases, moved messages, or user-created Inbox rules.',
      'Measuring DwellMinutes = datetime_diff("minute", ZapTime, DeliveryTime) gives leadership an objective SLA metric quantifying how rapidly cloud reputation closed an initial delivery gap.'
    ],
    scenario: [
      'A freshly registered credential phish slips into 19 inboxes at contoso-demo.invalid at 10:05 UTC before Microsoft reputation marks it Phish at 10:23 UTC. Querying EmailPostDeliveryEvents confirms 17 ZAP removals succeeded, 1 failed with ActionResult == "Error" because an inbox rule moved the email, and 1 recipient clicked at 10:12 UTC prior to purge.'
    ],
    fieldTable: [
      ['NetworkMessageId', 'Links post-delivery event back to original delivery row', 'Essential for calculating Inbox exposure dwell time'],
      ['ActionType', 'Remediation action (Phish ZAP, Malware ZAP, SoftDelete)', 'Distinguishes automated ZAP from manual SOC purge'],
      ['ActionTrigger', 'Originator of action (ZAP, AdminAction, User)', 'Separates autonomous defense from IR response'],
      ['ActionResult', 'Outcome status (Success, Error, AlreadyDeleted)', 'Error results mean phishing mail may still be readable'],
      ['DeliveryLocation', 'Target folder after post-delivery move', 'Quarantine confirms effective mailbox removal']
    ],
    comparisonTitle: 'Interpreting EmailPostDeliveryEvents ActionResult Outcomes',
    comparisonHeaders: ['ActionResult', 'Operational Meaning', 'Recommended SOC Follow-Up'],
    comparisonRows: [
      ['Success', 'Message moved out of Inbox cleanly', 'Verify no clicks occurred before ZAP Timestamp'],
      ['Error', 'Automated purge failed to relocate item', 'Manually soft-delete via Explorer and check mailbox rules'],
      ['AlreadyDeleted', 'User or rule deleted item prior to ZAP', 'Inspect Recoverable Items and rule targets (AV-001)']
    ],
    jsonTitle: 'Representative EmailPostDeliveryEvents ZAP Record',
    jsonSample: '{\n  "Timestamp": "2026-12-07T10:23:44Z",\n  "NetworkMessageId": "c334d445-e556-4f67-9a78-334455667788",\n  "RecipientEmailAddress": "sales@contoso-demo.invalid",\n  "Action": "Move to Quarantine",\n  "ActionType": "Phish ZAP",\n  "ActionTrigger": "ZAP",\n  "ActionResult": "Error",\n  "DeliveryLocation": "Inbox/Folder",\n  "ThreatTypes": "Phish",\n  "DetectionMethods": "URL reputation"\n}',
    jsonWalkthrough: [
      'Notice ActionResult is Error on an automated Phish ZAP triggered 18 minutes post-delivery. Leaving this unreviewed leaves a live credential lure accessible to sales@contoso-demo.invalid.',
      'Checking Inbox rules in Purview UAL via AuditVane often explains Error states when stealth rules or permissions relocate messages unexpectedly.'
    ],
    commandTitle: 'KQL Query: ZAP Dwell Time & Failed Purge Audit',
    commandSample: 'let Delivered = EmailEvents\n| where Timestamp >= ago(7d) and EmailDirection == "Inbound" and DeliveryLocation == "Inbox/Folder"\n| project NetworkMessageId, RecipientEmailAddress, DeliveryTime = Timestamp, Subject, SenderFromAddress;\nEmailPostDeliveryEvents\n| where Timestamp >= ago(7d) and ActionTrigger == "ZAP"\n| join kind=inner Delivered on NetworkMessageId, RecipientEmailAddress\n| extend DwellMinutes = datetime_diff("minute", Timestamp, DeliveryTime)\n| summarize Total = count(), Failed = countif(ActionResult == "Error"), AvgDwellMin = round(avg(DwellMinutes), 1) by ActionType, ActionResult, ThreatTypes\n| order by Failed desc, Total desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'ActionType  ActionResult ThreatTypes Total Failed AvgDwellMin\n----------- ------------ ----------- ----- ------ -----------\nPhish ZAP   Success      Phish       17    0      18.2\nPhish ZAP   Error        Phish       1     1      18.4',
    triageSteps: [
      'Run the ZAP dwell-time query weekly and after every reported phishing campaign to flag non-Success actions.',
      'Pivot on every ActionResult == "Error" NetworkMessageId and perform manual remediation in Threat Explorer.',
      'Cross-join all ZAP-removed NetworkMessageIds with UrlClickEvents to catch employees who clicked during DwellMinutes.',
      'Investigate recipients with AlreadyDeleted anomalies using AuditVane to rule out AV-001 stealth inbox rules or AV-012 deletions.'
    ],
    verificationChecklist: [
      'Every ActionResult == "Error" row is resolved via manual quarantine or documented deletion.',
      'No recipient recorded an uninvestigated UrlClickEvents click prior to Zap Timestamp.',
      'ZAP policies for Malware, Phish, and Spam remain enabled in Defender anti-malware and anti-spam settings.'
    ],
    pitfalls: [
      'Joining only on NetworkMessageId without RecipientEmailAddress inflates counts on multi-recipient distribution messages because EmailPostDeliveryEvents logs per mailbox action.',
      'High-volume Spam ZAP events can mask rarer Phish ZAP failures; always split summaries by ActionType and ThreatTypes.'
    ],
    faqs: [
      { q: 'Does ZAP work on messages already read by the user?', a: 'Yes, ZAP moves both read and unread messages when updated verdicts arrive, though it cannot undo clicks or credential submissions that already occurred.' },
      { q: 'Why does EmailPostDeliveryEvents show AdminAction triggers?', a: 'Manual purges initiated by SOC analysts from Defender Threat Explorer or Automated Investigation (AIR) remediation log under AdminAction.' },
      { q: 'Can ZAP operate on external IMAP/POP archived mail outside Exchange?', a: 'No. ZAP operates only inside Exchange Online mailboxes hosted within Microsoft 365.' }
    ],
    relatedSlugs: ['defender-emailevents-phishing-bec-kql', 'defender-urlclickevents-safelinks-kql', 'defender-air-pending-actions-triage']
  },
  {
    slug: 'defender-urlclickevents-safelinks-kql',
    layoutVariant: 'playbook',
    seoTitle: 'UrlClickEvents Safe Links Click Triage KQL',
    title: 'Safe Links Click Triage and Post-Click Containment via UrlClickEvents KQL',
    description: 'Identify employees who bypassed Safe Links warnings or clicked malicious URLs in Email and Teams using Defender XDR UrlClickEvents KQL queries.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'UrlClickEvents Safe Links KQL',
    mitreId: 'T1204',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'UrlClickEvents records every Safe Links evaluation across Exchange Email, Microsoft Teams, and Office documents, capturing AccountUpn, ActionType, IsClickedThrough, UrlChain, and IPAddress. Filter for ActionType in ("ClickAllowed", "UrlBlocked") and prioritize IsClickedThrough == true to isolate users who bypassed warning banners and immediately verify their Entra sign-in activity.',
    intro: [
      'A phishing email landing in an Inbox is a delivery event; an employee clicking that link is a potential compromise event. UrlClickEvents separates noise from genuine exposure by telling the SOC exactly who clicked, from what IP, across which Microsoft 365 workload, and whether Defender intercepted the destination.',
      'Crucially, UrlClickEvents covers not just Exchange email links but also Teams chats and Office desktop apps, giving responders unified click visibility during fast-moving lure campaigns.'
    ],
    deepDive: [
      'Check IsClickedThrough carefully: when Defender displays a yellow or red warning page and a user overrides it (where policy allows click-through), ActionType may record UrlBlocked or UrlErrorPage with IsClickedThrough == true. Allowing click-through dramatically elevates AiTM token-theft risk.',
      'Inspect UrlChain as a JSON array documenting HTTP 301/302 redirect hops. Even if the initial rewritten URL points to a legitimate newsletter or cloud link, UrlChain reveals the final landing host where credential forms actually rendered.'
    ],
    scenario: [
      'A Teams chat from an external partner tenant drops a document link at contoso-demo.invalid. UrlClickEvents records Workload == "Teams" and IsClickedThrough == true for eng.lead@contoso-demo.invalid from 198.51.100.91. Pivoting within 15 minutes to Entra SigninLogs reveals a suspicious foreign token request, triggering immediate session revocation and AuditVane log review.'
    ],
    fieldTable: [
      ['AccountUpn', 'Identity of the user clicking the Safe Link', 'Pivots directly into Entra SigninLogs and OfficeActivity'],
      ['ActionType', 'Safe Links verdict (ClickAllowed, UrlBlocked, UrlErrorPage)', 'ClickAllowed on late-flagged URLs signals exposure gap'],
      ['IsClickedThrough', 'Boolean indicating user overrode a warning screen', 'True demands immediate SOC outreach and token review'],
      ['UrlChain', 'Array of redirect hops followed from clicked URL', 'Exposes hidden final phishing domains behind redirectors'],
      ['Workload', 'App origin (Email, Teams, Office)', 'Teams clicks catch non-email initial-access vectors'],
      ['IPAddress', 'Client IP performing the HTTP click', 'Non-corporate IP flags remote/BYOD exposure outside VPN']
    ],
    comparisonTitle: 'Safe Links Click Verdicts & Incident Response Priority',
    comparisonHeaders: ['ActionType / Flag', 'Meaning', 'IR Priority'],
    comparisonRows: [
      ['UrlBlocked + IsClickedThrough == false', 'Safe Links stopped the click cleanly', 'Low (monitor campaign scope)'],
      ['UrlBlocked + IsClickedThrough == true', 'User bypassed warning screen to reach host', 'Critical (revoke tokens & reset)'],
      ['ClickAllowed (later ZAP-flagged)', 'Destination classified bad after user clicked', 'High (full Entra & UAL triage)']
    ],
    jsonTitle: 'Representative UrlClickEvents Record',
    jsonSample: '{\n  "Timestamp": "2026-12-07T13:05:19Z",\n  "AccountUpn": "eng.lead@contoso-demo.invalid",\n  "ActionType": "UrlBlocked",\n  "IsClickedThrough": true,\n  "Workload": "Teams",\n  "IPAddress": "198.51.100.91",\n  "Url": "https://redirect-demo.invalid/doc",\n  "UrlChain": ["https://redirect-demo.invalid/doc", "https://login-demo.invalid/sso"],\n  "ThreatTypes": "Phish"\n}',
    jsonWalkthrough: [
      'Even though ActionType logged UrlBlocked, IsClickedThrough == true proves the user actively bypassed the warning banner and reached the destination.',
      'The second entry in UrlChain exposes the final phishing portal domain (login-demo.invalid) hidden behind redirect-demo.invalid.'
    ],
    commandTitle: 'KQL Query: Warning Bypasses & Late-Classified Phish Clicks',
    commandSample: 'UrlClickEvents\n| where Timestamp >= ago(7d)\n| where IsClickedThrough == true or ThreatTypes has "Phish" or ThreatTypes has "Malware"\n| mv-expand Hop = parse_json(UrlChain)\n| summarize Hops = make_set(tostring(Hop), 10), Clicks = count() by Timestamp, AccountUpn, Workload, ActionType, IsClickedThrough, ThreatTypes, IPAddress, NetworkMessageId\n| order by IsClickedThrough desc, Timestamp desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'AccountUpn                     Workload ActionType  IsClickedThrough ThreatTypes Clicks\n------------------------------ -------- ----------- ---------------- ----------- ------\neng.lead@contoso-demo.invalid  Teams    UrlBlocked  true             Phish       1',
    triageSteps: [
      'Query UrlClickEvents for all IsClickedThrough == true clicks and Phish ThreatTypes across the past 7 days.',
      'Inspect UrlChain values to extract final landing domains and block them tenant-wide in TABL.',
      'Correlate every clicking AccountUpn with Entra SigninLogs and Non-Interactive sign-ins inside +/- 2 hours of click Timestamp.',
      'Revoke refresh tokens and drop user exports into AuditVane to screen for AV-003 scripted follow-on access and AV-006 risky sign-ins.'
    ],
    verificationChecklist: [
      'Safe Links policy disables "Let users click through to the original URL" for Phish and Malware categories.',
      'Every clicking account completed password reset, session revocation, and MFA device audit.',
      'Final redirect domains from UrlChain are checked across EmailUrlInfo for silent non-click recipients.'
    ],
    pitfalls: [
      'Email security scanners and link-prefetch bots can generate automated ClickAllowed events; verify IPAddress matches expected user egress before assuming interactive browser compromise.',
      'Teams and Office clicks have an empty NetworkMessageId, so avoid inner-joining UrlClickEvents exclusively to EmailEvents when auditing cross-workload clicks.'
    ],
    faqs: [
      { q: 'Does UrlClickEvents log clicks in Microsoft Teams?', a: 'Yes, when Safe Links for Microsoft Teams is enabled, click telemetry populates UrlClickEvents with Workload set to Teams.' },
      { q: 'What is the safest way to handle IsClickedThrough policies?', a: 'Disable user click-through in Defender Safe Links policies so blocked phishing URLs cannot be overridden during urgent business pretexts.' },
      { q: 'Why do some phishing clicks appear under ActionType UrlErrorPage?', a: 'Transient network failures or unreachable URLs return UrlErrorPage during Safe Links detonation; still inspect UrlChain and retry checks if ThreatTypes is non-empty.' }
    ],
    relatedSlugs: ['defender-emailurlinfo-phishing-url-kql', 'defender-emailevents-phishing-bec-kql', 'defender-safe-attachments-audit-kql']
  },
  {
    slug: 'defender-cloudappevents-m365-hunting-kql',
    layoutVariant: 'reference',
    seoTitle: 'CloudAppEvents MDA Activity Hunting KQL',
    title: 'Hunting M365 Activity and Admin Abuse in Defender CloudAppEvents with KQL',
    description: 'Query Microsoft Defender for Cloud Apps CloudAppEvents in Defender XDR to hunt inbox rules, OAuth grants, SharePoint downloads, and session anomalies.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'CloudAppEvents KQL hunting',
    mitreId: 'T1530',
    relatedRules: ['AV-001', 'AV-005', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'CloudAppEvents mirrors Microsoft 365, Entra ID, and connected SaaS audit actions inside Defender XDR Advanced Hunting with standardized AccountId, IPAddress, CountryCode, UserAgent, ActionType, and RawEventData fields. It delivers near-real-time M365 hunting without needing a separate Sentinel workspace, complementing deeper JSON forensics performed locally with AuditVane on exported Purview UAL CSVs.',
    intro: [
      'Teams licensed for Microsoft Defender for Cloud Apps gain a powerful shortcut in Advanced Hunting: CloudAppEvents normalizes SharePoint, Exchange Online, Teams, and Entra operations into one unified schema with built-in IP geolocation, ISP enrichment, and UserAgent parsing.',
      'Instead of waiting on slow Purview UI exports for rapid initial triage, responders can sweep CloudAppEvents directly inside Defender XDR in seconds—then export detailed evidence files into AuditVane for offline sharing and reporting.'
    ],
    deepDive: [
      'CloudAppEvents exposes high-value enriched columns such as CountryCode, ISP, IsAdminOperation, and ActivityType alongside RawEventData (the nested Purview JSON payload). Filtering on IsAdminOperation == true or targeted ActionType values like New-InboxRule and FileDownloaded eliminates huge background volumes cleanly.',
      'When inspecting Exchange rule modifications or OAuth permission grants, parse RawEventData with parse_json(RawEventData) to inspect nested Parameters arrays, matching the exact structures AuditVane flattens offline.'
    ],
    scenario: [
      'After an anomalous sign-in alert at contoso-demo.invalid, an analyst queries CloudAppEvents for the user over 24 hours. Within five seconds, results highlight FileDownloaded bursts from 203.0.113.55 using ISP "Demo Hosting VPS" and a New-InboxRule operation recorded in RawEventData with MoveToFolder set to RSS Feeds.'
    ],
    fieldTable: [
      ['Application', 'Source cloud service (Microsoft Exchange Online, SharePoint)', 'Scope hunts cleanly to prevent cross-SaaS noise'],
      ['ActionType', 'Normalized audit operation (New-InboxRule, FileDownloaded)', 'Directly mirrors Purview Operation names'],
      ['IPAddress / CountryCode / ISP', 'Enriched network egress context for the event', 'Hosting/VPS ISPs on user actions indicate replay'],
      ['UserAgent', 'HTTP client string captured with the action', 'Scripted tools (python, curl, axios) signal API abuse'],
      ['IsAdminOperation', 'Flag denoting privileged or admin-tier activity', 'Rapidly isolates tenant-wide policy or role edits'],
      ['RawEventData', 'Complete nested JSON payload from source workload', 'Carries Parameters and ModifiedProperties arrays']
    ],
    comparisonTitle: 'CloudAppEvents vs. Sentinel OfficeActivity vs. AuditVane',
    comparisonHeaders: ['Platform', 'Data Latency & Retention', 'Strongest Use Case'],
    comparisonRows: [
      ['Defender CloudAppEvents', 'Fast XDR ingestion; 30-day rolling retention', 'Instant cross-SaaS triage and Custom Detection rules'],
      ['Sentinel OfficeActivity', 'Workspace-configured retention (90d+)', 'Long-term historical correlation with Azure logs'],
      ['AuditVane Offline CSV/JSON', 'Zero upload; instant local browser processing', 'Air-gapped IR, legal packets, automatic AV-001..012']
    ],
    jsonTitle: 'Representative CloudAppEvents RawEventData Snippet',
    jsonSample: '{\n  "Timestamp": "2026-12-07T18:10:02Z",\n  "Application": "Microsoft Exchange Online",\n  "ActionType": "New-InboxRule",\n  "AccountDisplayName": "Finance Lead",\n  "IPAddress": "203.0.113.55",\n  "CountryCode": "NL",\n  "ISP": "Demo Hosting VPS",\n  "UserAgent": "python-requests/2.32",\n  "RawEventData": { "Operation": "New-InboxRule", "Parameters": [{ "Name": "MoveToFolder", "Value": "RSS Feeds" }] }\n}',
    jsonWalkthrough: [
      'Pre-enriched fields CountryCode, ISP, and UserAgent make CloudAppEvents faster to triage than raw CSVs when spotting automated hosting-provider activity.',
      'Inside RawEventData, the Parameters array matches Purview AuditData formatting verbatim, keeping detection logic portable across XDR and AuditVane.'
    ],
    commandTitle: 'KQL Query: Hosting/VPS Inbox Rules & Bulk Downloads in CloudAppEvents',
    commandSample: 'CloudAppEvents\n| where Timestamp >= ago(7d)\n| where ActionType in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "FileDownloaded", "AnonymousLinkCreated")\n| extend Raw = parse_json(RawEventData)\n| summarize Events = count(), Actions = make_set(ActionType, 10), UserAgents = make_set(UserAgent, 5) by AccountDisplayName, AccountId, IPAddress, CountryCode, ISP\n| where Actions has "InboxRule" or Events >= 25\n| order by Events desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'AccountDisplayName IPAddress     CountryCode ISP              Events Actions\n------------------ ------------- ----------- ---------------- ------ ----------------------------\nFinance Lead       203.0.113.55  NL          Demo Hosting VPS 31     ["New-InboxRule","FileDownloaded"]',
    triageSteps: [
      'Run the CloudAppEvents summary across 7 days to surface high-risk ActionTypes paired with unusual ISPs or UserAgents.',
      'Expand RawEventData for flagged records to confirm rule targets, sharing links, or OAuth scopes.',
      'Check AuditVane against exported Purview UAL CSVs when investigating incidents older than 30 days or preparing legal bundles.',
      'Contain confirmed abuse via session revocation, rule deletion, and removal of unauthorized sharing links.'
    ],
    verificationChecklist: [
      'High-risk ActionTypes match zero unauthorized external IP addresses or non-corporate ISPs.',
      'All flagged anonymous links and stealth inbox rules are removed and audited.',
      'Custom detection rule or Sentinel alert covers recurrence across the same ISP/UserAgent pattern.'
    ],
    pitfalls: [
      'CloudAppEvents requires Defender for Cloud Apps licensing and configured App Connectors; unlicensed tenants see zero rows even when Exchange auditing is active.',
      'Note that CloudAppEvents caps retention at 30 days inside XDR, so export CSV snapshots promptly during extended forensic investigations.'
    ],
    faqs: [
      { q: 'Does CloudAppEvents replace Purview Unified Audit Log exports?', a: 'Not completely. CloudAppEvents covers 30 days with Defender enrichment, while Purview UAL retains 180+ days and exports cleanly offline into AuditVane.' },
      { q: 'Why does RawEventData vary across ActionType values?', a: 'Each Microsoft 365 workload writes its own AuditData structure into RawEventData, so check Application and ActionType before projecting nested keys.' },
      { q: 'Can CloudAppEvents capture non-Microsoft SaaS apps?', a: 'Yes, connected SaaS apps integrated via Defender for Cloud Apps API connectors populate CloudAppEvents alongside Microsoft 365 workloads.' }
    ],
    relatedSlugs: ['sentinel-officeactivity-cross-join-kql', 'sentinel-parse-json-auditdata-kql-guide', 'defender-alertinfo-alertevidence-kql']
  },
  {
    slug: 'defender-identitylogonevents-hunting-kql',
    layoutVariant: 'hunting',
    seoTitle: 'IdentityLogonEvents Entra & AD Tracking KQL',
    title: 'IdentityLogonEvents Cross-Boundary Entra and AD Logon Hunting with KQL',
    description: 'Track hybrid Active Directory and Entra ID authentications, failed logon bursts, and legacy protocol use in Defender IdentityLogonEvents with KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'IdentityLogonEvents KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'IdentityLogonEvents unifies authentication telemetry from Microsoft Defender for Identity (on-premises Active Directory) and Entra ID cloud sign-ins in Defender XDR. Filtering ActionType, LogonType, Protocol, FailureReason, and ISP exposes hybrid password sprays, legacy protocol fallback, and lateral movement spanning domain controllers and cloud apps within a single KQL query.',
    intro: [
      'Attackers rarely stay purely on-premises or purely in the cloud. A compromised corporate laptop often triggers NTLM or Kerberos probing against domain controllers before replaying tokens into Microsoft 365.',
      'IdentityLogonEvents eliminates the split-brain view between Active Directory and Entra ID inside Advanced Hunting, allowing analysts to trace an identity across both control planes using AccountUpn and Timestamp.'
    ],
    deepDive: [
      'The Application column distinguishes "Active Directory" (from Defender for Identity sensors) from "Microsoft Entra ID" (or cloud O365 apps). Comparing LogonType and Protocol exposes unencrypted or legacy authentication methods alongside cloud Failed logon storms.',
      'Use FailureReason and AdditionalFields to separate benign stale cached passwords (one account, one device) from horizontal spray campaigns (one IPAddress targeting dozens of distinct AccountUpn values).'
    ],
    scenario: [
      'An external scanner at 192.0.2.120 fails logins against 42 usernames at contoso-demo.invalid over Entra ID before authenticating successfully against one legacy Active Directory service account. IdentityLogonEvents correlates both waves on the same AccountUpn timeline, guiding immediate lockout and conditional access hardening.'
    ],
    fieldTable: [
      ['Application', 'Origin control plane (Active Directory or Entra ID)', 'Separates hybrid on-prem hops from cloud sign-ins'],
      ['ActionType', 'Outcome label (LogonSuccess, LogonFailed)', 'High LogonFailed-to-Success ratio flags spraying'],
      ['Protocol', 'Auth protocol (Kerberos, NTLM, OAuth, Legacy)', 'NTLM spikes or legacy auth expose weak paths'],
      ['FailureReason', 'Specific rejection message returned by IdP', 'Distinguishes invalid password vs. MFA failure'],
      ['IPAddress / ISP', 'Source host or remote egress network', 'One IP hitting many accounts signals spray infra']
    ],
    comparisonTitle: 'Spray vs. Benign Lockout in IdentityLogonEvents',
    comparisonHeaders: ['Metric', 'Stale Cached Credential', 'Active Password Spray'],
    comparisonRows: [
      ['Distinct Target Accounts', '1 account repeatedly', '15+ distinct accounts in short window'],
      ['Source IP / Device', 'Known corporate endpoint IP', 'External VPS, proxy, or unknown subnet'],
      ['Protocol Pattern', 'Standard Kerberos or modern OAuth', 'Mixed legacy endpoints or NTLM fallback']
    ],
    jsonTitle: 'Representative IdentityLogonEvents Record',
    jsonSample: '{\n  "Timestamp": "2026-12-08T04:15:30Z",\n  "Application": "Microsoft Entra ID",\n  "ActionType": "LogonFailed",\n  "LogonType": "Logon with password",\n  "Protocol": "Legacy",\n  "FailureReason": "WrongPassword",\n  "AccountUpn": "ops.svc@contoso-demo.invalid",\n  "IPAddress": "192.0.2.120",\n  "Location": "DE",\n  "ISP": "Demo Transit Net"\n}',
    jsonWalkthrough: [
      'Protocol shows Legacy paired with LogonFailed from an external transit IP, mirroring the exact legacy-auth abuse patterns caught offline by AuditVane rule AV-002.',
      'Checking subsequent LogonSuccess rows for the same AccountUpn immediately verifies whether the spray guessed a valid credential.'
    ],
    commandTitle: 'KQL Query: Multi-Account Failed Logon Spray with Follow-On Success',
    commandSample: 'IdentityLogonEvents\n| where Timestamp >= ago(24h)\n| summarize Total = count(), Fails = countif(ActionType == "LogonFailed"), Successes = countif(ActionType == "LogonSuccess"), TargetUsers = dcount(AccountUpn), Apps = make_set(Application, 5) by IPAddress, ISP, Location\n| where Fails >= 15 and TargetUsers >= 10\n| order by Successes desc, TargetUsers desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'IPAddress     ISP              Location Total Fails Successes TargetUsers\n------------- ---------------- -------- ----- ----- --------- -----------\n192.0.2.120   Demo Transit Net DE       49    48    1         42',
    triageSteps: [
      'Run the spray summary across 24 hours to prioritize IPAddresses with both high TargetUsers and any Successes.',
      'Isolate every AccountUpn with LogonSuccess from flagged spray IPs and verify MFA challenge outcomes.',
      'Block the offending subnet temporarily while auditing legacy auth policies and NTLM fallback on domain controllers.',
      'Export Entra JSON logs into AuditVane to surface AV-002 legacy auth and AV-006 error code breakdowns cleanly.'
    ],
    verificationChecklist: [
      'All sprayed accounts with successful auth underwent password reset and session revocation.',
      'Legacy authentication protocols remain blocked in Entra Conditional Access.',
      'On-premises service accounts show zero anomalous NTLM logons after remediation.'
    ],
    pitfalls: [
      'NAT gateways at branch offices aggregate many legitimate employees behind a single corporate IPAddress; exclude known office egress CIDRs so routine morning typos do not trip spray alerts.',
      'IdentityLogonEvents omits granular Entra Conditional Access policy arrays; pivot to Sentinel SigninLogs or AuditVane JSON inspection for full policy-by-policy diagnostics.'
    ],
    faqs: [
      { q: 'Does IdentityLogonEvents require Defender for Identity sensors?', a: 'On-premises Active Directory telemetry requires Defender for Identity sensors on domain controllers, while cloud Entra ID data requires Defender for Identity/Entra integration.' },
      { q: 'How does it compare to SigninLogs in Sentinel?', a: 'IdentityLogonEvents unifies AD and Entra in a lighter XDR schema (30 days), whereas SigninLogs offers deeper JSON policy arrays and custom Sentinel retention.' },
      { q: 'Why do NTLM logons matter in cloud investigations?', a: 'Hybrid attackers who capture credentials via cloud phishing or spraying sometimes pivot internally over NTLM where MFA enforcement is absent.' }
    ],
    relatedSlugs: ['defender-identitydirectoryevents-kql', 'defender-identityqueryevents-recon-kql', 'kql-legacy-auth-bypass-hunting-rule']
  },
  {
    slug: 'defender-identitydirectoryevents-kql',
    layoutVariant: 'playbook',
    seoTitle: 'IdentityDirectoryEvents Sync Tampering KQL',
    title: 'Detecting Hybrid Directory and Entra Sync Tampering in IdentityDirectoryEvents',
    description: 'Hunt Active Directory privilege edits, password resets, and Entra Connect sync tampering in Defender IdentityDirectoryEvents using KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'IdentityDirectoryEvents KQL',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'IdentityDirectoryEvents records structural changes across Active Directory and Entra Connect synchronization, including group membership modifications, password resets, account unlocks, and directory replication requests. Hunt ActionType anomalies targeting privileged groups, unexpected MSOL sync identities, and off-hours resets to catch hybrid persistence linking on-premises domain controllers to cloud privileges.',
    intro: [
      'Even organizations with hardened Entra ID Conditional Access remain exposed if an intruder manipulates on-premises Active Directory or the Entra Connect synchronization bridge. Changing a synced attribute, resetting a privileged account, or modifying tier-0 group membership propagates directly into cloud access.',
      'IdentityDirectoryEvents turns those domain-controller modifications into searchable KQL rows, letting defenders spot tampering across hybrid boundaries before unauthorized cloud roles activate.'
    ],
    deepDive: [
      'Focus hunting efforts on ActionType categories representing directory replication, password/attribute resets, and group membership writes. Compare AccountUpn (who made the change) against TargetAccountUpn (who received access) to expose unauthorized delegation or self-promotion.',
      'Entra Connect sync service accounts (often prefixed MSOL_ or AAD_) legitimately perform bulk read/replication operations from designated sync servers. Any replication request coming from an unauthorized DeviceName or workstation IP signals severe hybrid compromise.'
    ],
    scenario: [
      'At 02:14 UTC, a compromised workstation 198.51.100.34 initiates directory attribute and group edits against a synced finance administrator account at contoso-demo.invalid. IdentityDirectoryEvents flags an unexpected group membership modification outside the standard identity-admin jump box, prompting rapid rollback and cloud PIM review.'
    ],
    fieldTable: [
      ['ActionType', 'Directory operation (Group Membership changed, Password reset)', 'Focus on privilege, delegation, and replication events'],
      ['AccountUpn', 'Actor initiating the directory modification', 'Non-admin or non-PAW actor flags tampering'],
      ['TargetAccountUpn', 'Account or group impacted by the mutation', 'Tier-0 admins, execs, or sync accounts need priority'],
      ['DestinationDeviceName', 'Domain controller receiving the directory change', 'Verifies which site and DC recorded the mutation'],
      ['AdditionalFields', 'JSON bag of modified attributes and group names', 'Inspect TARGET_OBJECT or FROM/TO attribute deltas']
    ],
    comparisonTitle: 'Authorized Admin Workflow vs. Hybrid Sync Tampering',
    comparisonHeaders: ['Attribute', 'Authorized Change', 'Suspicious Indicator'],
    comparisonRows: [
      ['Source Device / IP', 'Approved Privileged Access Workstation (PAW)', 'Ordinary user endpoint or unknown server IP'],
      ['Directory Actor', 'Dedicated Tier-0 admin or approved sync account', 'Helpdesk or compromised non-privileged account'],
      ['Timing & Change Ticket', 'Business hours matching approved ITSM ticket', 'Off-hours unscheduled mutation on Tier-0 target']
    ],
    jsonTitle: 'Representative IdentityDirectoryEvents Record',
    jsonSample: '{\n  "Timestamp": "2026-12-08T02:14:09Z",\n  "Application": "Active Directory",\n  "ActionType": "Group Membership changed",\n  "AccountUpn": "helpdesk.tmp@contoso-demo.invalid",\n  "TargetAccountUpn": "fin.admin@contoso-demo.invalid",\n  "DestinationDeviceName": "dc01.contoso-demo.invalid",\n  "IPAddress": "198.51.100.34",\n  "AdditionalFields": { "TO.GROUP": "Cloud-Synced-Admins" }\n}',
    jsonWalkthrough: [
      'A temporary helpdesk account adding a finance administrator to a cloud-synced admin group at 02:14 UTC directly bridges on-premises access into Entra privileges.',
      'Checking AdditionalFields exposes the exact target group name without querying raw domain-controller event logs manually.'
    ],
    commandTitle: 'KQL Query: Sensitive Directory Changes & Unexpected Replication',
    commandSample: 'IdentityDirectoryEvents\n| where Timestamp >= ago(7d)\n| where ActionType has_any ("Group Membership", "Password reset", "replication", "User Account Created", "delegation")\n| extend Details = parse_json(AdditionalFields)\n| where tostring(Details) has_any ("Admin", "Sync", "Domain", "MSOL") or ActionType has "replication"\n| project Timestamp, ActionType, AccountUpn, TargetAccountUpn, DeviceName, IPAddress, DestinationDeviceName, Details\n| order by Timestamp desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'Timestamp            ActionType                AccountUpn                         TargetAccountUpn\n-------------------- ------------------------- ---------------------------------- -----------------------------\n2026-12-08T02:14:09Z Group Membership changed  helpdesk.tmp@contoso-demo.invalid  fin.admin@contoso-demo.invalid',
    triageSteps: [
      'Run the query over 7 days and isolate group changes, password resets, or replication requests outside approved PAWs.',
      'Verify whether any affected TargetAccountUpn synchronizes into Entra privileged roles or Exchange Admin groups.',
      'Revert unauthorized directory mutations, rotate credentials for affected accounts, and verify Entra Connect server integrity.',
      'Audit resulting cloud Entra Directory Audit JSON in AuditVane for AV-004 MFA resets and AV-011 role escalations.'
    ],
    verificationChecklist: [
      'Only approved Entra Connect hosts perform directory replication operations.',
      'Unauthorized group memberships are removed on-premises and confirmed cleared in Entra ID.',
      'Password resets on Tier-0 or sync accounts follow documented dual-control break-glass procedures.'
    ],
    pitfalls: [
      'Automated IAM provisioning tools create noisy legitimate Group Membership changed traffic; exclude approved service accounts only when paired with verified source hostnames.',
      'Attribute-only mutations on proxyAddresses or mailNickName can hijack cloud mail routing without touching group membership, so review non-group attribute changes on VIP accounts.'
    ],
    faqs: [
      { q: 'What is the difference between IdentityDirectoryEvents and AuditLogs?', a: 'IdentityDirectoryEvents centers on on-premises AD and Defender for Identity directory changes, whereas Sentinel AuditLogs records cloud-native Entra ID directory writes.' },
      { q: 'Why monitor replication events specifically?', a: 'Directory replication outside legitimate domain controllers or Entra Connect servers can expose synchronized password hashes across the domain.' },
      { q: 'Can this table detect MFA changes in Entra?', a: 'Entra security-info changes appear in Entra AuditLogs and Purview UAL (AuditVane AV-004), while on-prem password and group changes appear here.' }
    ],
    relatedSlugs: ['defender-identitylogonevents-hunting-kql', 'defender-identityqueryevents-recon-kql', 'kql-pim-off-hours-activation-hunting']
  },
  {
    slug: 'defender-identityqueryevents-recon-kql',
    layoutVariant: 'reference',
    seoTitle: 'IdentityQueryEvents Recon Hunting KQL',
    title: 'Hunting LDAP and Directory Reconnaissance with IdentityQueryEvents KQL',
    description: 'Spot broad LDAP enumeration, privileged group discovery, and DNS/SAMR recon in Microsoft Defender IdentityQueryEvents using behavioral KQL queries.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'IdentityQueryEvents KQL recon',
    mitreId: 'T1087',
    relatedRules: ['AV-007', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'IdentityQueryEvents records directory discovery queries executed against Active Directory over LDAP, SAMR, and DNS protocols via Defender for Identity. Hunting high QueryTarget cardinality, repeated privileged-group lookups, and suspicious account enumeration from non-admin workstations catches reconnaissance early—before attackers move laterally toward cloud identity assets.',
    intro: [
      'Before targeting privileged accounts or Entra Connect infrastructure, intruders map the directory: enumerating users, admin groups, delegation permissions, and service principal names. Those discovery bursts produce distinctive footprints in IdentityQueryEvents.',
      'Unlike noisy endpoint process logs, IdentityQueryEvents isolates the directory query itself, letting defenders rank workstations by unique targets queried rather than raw connection counts.'
    ],
    deepDive: [
      'Legitimate HR apps, Outlook Global Address List lookups, and monitoring tools routinely issue repetitive single-target queries. Malicious reconnaissance stands out via distinct count spikes across QueryTarget and broad wildcard searches across QueryType == "LDAP" or "SAMR".',
      'Filtering out domain controllers, vulnerability scanners, and approved IAM appliances keeps discovery alerts sharp and immediately actionable.'
    ],
    scenario: [
      'A developer laptop at 203.0.113.88 queries 640 distinct AD objects over LDAP in four minutes at contoso-demo.invalid, including repeated lookups for privileged admin groups. IdentityQueryEvents surfaces the burst immediately, enabling endpoint isolation before lateral authentication begins.'
    ],
    fieldTable: [
      ['QueryType', 'Directory protocol used (LDAP, SAMR, DNS)', 'Broad LDAP/SAMR spikes indicate mapping tools'],
      ['QueryTarget', 'Specific user, group, or OU queried', 'High distinct QueryTarget counts signal sweeps'],
      ['ActionType', 'Summary classification of directory lookup', 'Highlights user, group, or domain discovery'],
      ['DeviceName / IPAddress', 'Originating endpoint performing enumeration', 'Unusual non-admin workstations merit triage'],
      ['AccountUpn', 'Identity authenticated to execute the query', 'Standard user account issuing admin sweeps']
    ],
    comparisonTitle: 'Normal Directory Lookups vs. Recon Sweeps',
    comparisonHeaders: ['Characteristic', 'Normal Client Lookup', 'Suspicious Enumeration'],
    comparisonRows: [
      ['Distinct Targets per 10m', '1-15 targets (mail/app lookup)', '100+ distinct users/groups rapidly'],
      ['Source Host Profile', 'Domain controller, HR app, mail client', 'Single workstation querying entire directory'],
      ['Target Selection', 'Specific coworkers or printers', 'Bulk admin groups and service accounts']
    ],
    jsonTitle: 'Representative IdentityQueryEvents Record',
    jsonSample: '{\n  "Timestamp": "2026-12-08T15:09:41Z",\n  "Application": "Active Directory",\n  "ActionType": "LDAP query",\n  "QueryType": "LDAP",\n  "QueryTarget": "Domain Admins",\n  "AccountUpn": "dev.user@contoso-demo.invalid",\n  "DeviceName": "ws-dev19.contoso-demo.invalid",\n  "IPAddress": "203.0.113.88"\n}',
    jsonWalkthrough: [
      'A single developer account probing Domain Admins is noteworthy; paired with hundreds of distinct LDAP targets from the same workstation inside 10 minutes, it confirms active directory mapping.',
      'Pivot on DeviceName and AccountUpn into IdentityLogonEvents immediately to determine whether credential abuse followed discovery.'
    ],
    commandTitle: 'KQL Query: High-Cardinality Directory Enumeration Burst',
    commandSample: 'IdentityQueryEvents\n| where Timestamp >= ago(24h)\n| where QueryType in ("LDAP", "SAMR")\n| summarize QueryCount = count(), UniqueTargets = dcount(QueryTarget), SampleTargets = make_set(QueryTarget, 10) by bin(Timestamp, 15m), DeviceName, IPAddress, AccountUpn, QueryType\n| where UniqueTargets >= 75\n| order by UniqueTargets desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'DeviceName                   IPAddress     AccountUpn                    QueryType UniqueTargets\n---------------------------- ------------- ----------------------------- --------- -------------\nws-dev19.contoso-demo.invalid 203.0.113.88 dev.user@contoso-demo.invalid LDAP      640',
    triageSteps: [
      'Run the 15-minute binned cardinality query and filter out documented IAM servers and approved scanners.',
      'Inspect SampleTargets for privileged group names, sync accounts, or sensitive executive OUs.',
      'Correlate flagged DeviceName and AccountUpn entries with IdentityLogonEvents for unusual follow-on authentication.',
      'Isolate confirmed rogue hosts and audit the user cloud activity in AuditVane for parallel mailbox or SharePoint recon (AV-007).'
    ],
    verificationChecklist: [
      'Authorized scanning and monitoring appliances are cleanly documented in an exclusion list.',
      'Flagged endpoint passed malware triage with no unauthorized enumeration utilities remaining.',
      'Targeted privileged accounts remain protected by phishing-resistant MFA and conditional access.'
    ],
    pitfalls: [
      'Global Address List syncs, email appliances, and IT asset tools routinely exceed 75 lookups; benchmark your environment 7-day baseline before activating automated alerts.',
      'LDAP queries over encrypted channels still register at domain controllers, though some unauthenticated DNS probes provide limited AccountUpn context.'
    ],
    faqs: [
      { q: 'Does IdentityQueryEvents capture Entra Graph API recon?', a: 'No, IdentityQueryEvents reflects on-premises Active Directory discovery. Monitor cloud enumeration using CloudAppEvents, Microsoft Graph Activity Logs, or Purview UAL (AV-007).' },
      { q: 'Why bin queries into 15-minute windows?', a: 'Binning distinguishes rapid automated sweeps from legitimate users slowly referencing 75 contacts spread across an entire workday.' },
      { q: 'What threshold fits most mid-size enterprises?', a: 'Start hunting at 75-150 unique targets per 15 minutes, then tune upward after removing known IT management servers.' }
    ],
    relatedSlugs: ['defender-identitylogonevents-hunting-kql', 'defender-identitydirectoryevents-kql', 'defender-alertinfo-alertevidence-kql']
  },
  {
    slug: 'defender-alertinfo-alertevidence-kql',
    layoutVariant: 'walkthrough',
    seoTitle: 'AlertInfo & AlertEvidence Correlation KQL',
    title: 'Correlating Multi-Entity Alerts Using AlertInfo and AlertEvidence KQL',
    description: 'Join Defender XDR AlertInfo and AlertEvidence tables to correlate impacted users, IPs, URLs, and email IDs across cross-domain security alerts.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'AlertInfo AlertEvidence KQL',
    mitreId: 'TA0006',
    relatedRules: ['AV-006', 'AV-009', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'AlertInfo supplies alert-level context—Title, Severity, Category, ServiceSource, and AttackTechniques—while AlertEvidence expands every involved user, IP address, file hash, URL, and NetworkMessageId tied to that AlertId. Joining both tables on AlertId lets SOC teams spot shared attacker infrastructure across separate Microsoft 365, Entra, and endpoint alerts instantly.',
    intro: [
      'A single Business Email Compromise or credential-theft campaign routinely fires separate alerts across Defender for Office 365, Entra ID Protection, and Defender for Cloud Apps. Reviewing those alerts one by one obscures the fact that the same IP address or account links them all.',
      'Joining AlertInfo with AlertEvidence inside Advanced Hunting collapses siloed alerts into entity-centric pivot tables, showing exactly which users, domains, and remote IPs appear across multiple distinct detections.'
    ],
    deepDive: [
      'AlertEvidence stores heterogeneous entity types in a vertical row model controlled by EntityType (User, Ip, Url, MailMessage, File) and EvidenceRole (Impacted, Related). Always filter EntityType explicitly before aggregating so RemoteIP strings never mingle with AccountUpn values.',
      'Deduplicating AlertInfo by AlertId with summarize arg_max(Timestamp, *) before joining prevents row inflation when updated alert revisions emit multiple AlertInfo snapshots.'
    ],
    scenario: [
      'Three separate alerts fire across two days at contoso-demo.invalid: one Medium phish alert, one High anonymous-IP sign-in alert, and one Medium suspicious inbox-rule alert. Joining AlertInfo and AlertEvidence groups all three under the single RemoteIP 203.0.113.45 and compromised user legal.ops@contoso-demo.invalid.'
    ],
    fieldTable: [
      ['AlertId', 'Primary join key linking AlertInfo to AlertEvidence', 'Deduplicate AlertInfo updates before joining'],
      ['ServiceSource', 'Product generating alert (MDO, MDI, Entra, MDCA)', 'Multiple sources hitting one user elevates priority'],
      ['Severity / Category', 'Risk tier and high-level attack category', 'Combine multiple Medium hits into one High case'],
      ['EntityType / EvidenceRole', 'Type (User, Ip, Url) and Impacted vs. Related role', 'Isolates victims from attacker infrastructure'],
      ['RemoteIP / NetworkMessageId', 'Network indicator or email correlation key', 'Pivots back to SigninLogs and EmailEvents cleanly']
    ],
    comparisonTitle: 'AlertInfo vs. AlertEvidence Schema Roles',
    comparisonHeaders: ['Table', 'Granularity', 'Key Columns'],
    comparisonRows: [
      ['AlertInfo', 'One summary row per alert update', 'AlertId, Title, Severity, ServiceSource'],
      ['AlertEvidence', 'Multiple rows per alert (one per entity)', 'AlertId, EntityType, AccountUpn, RemoteIP, SHA256'],
      ['Combined Join', 'Full entity-to-detection graph', 'Cross-workload alert counts per IP or user']
    ],
    jsonTitle: 'Representative AlertEvidence Entity Row',
    jsonSample: '{\n  "Timestamp": "2026-12-09T11:30:00Z",\n  "AlertId": "da123456-7890-4abc-8def-112233445566",\n  "EntityType": "Ip",\n  "EvidenceRole": "Related",\n  "RemoteIP": "203.0.113.45",\n  "Title": "Suspicious inbox manipulation rule",\n  "ServiceSource": "Microsoft Defender for Cloud Apps"\n}',
    jsonWalkthrough: [
      'Filtering EntityType == "Ip" isolates external infrastructure cleanly so analysts can count how many distinct AlertIds share 203.0.113.45.',
      'Combining ServiceSource across AlertIds quickly differentiates isolated single-engine noise from multi-product correlated intrusions.'
    ],
    commandTitle: 'KQL Query: Multi-Source Alert Correlation by User & IP',
    commandSample: 'let LatestAlerts = AlertInfo\n| where Timestamp >= ago(7d)\n| summarize arg_max(Timestamp, *) by AlertId\n| project AlertId, Title, Severity, ServiceSource, Category;\nAlertEvidence\n| where Timestamp >= ago(7d) and EntityType in ("User", "Ip")\n| join kind=inner LatestAlerts on AlertId\n| extend EntityValue = iff(EntityType == "User", AccountUpn, RemoteIP)\n| where isnotempty(EntityValue)\n| summarize AlertCount = dcount(AlertId), Sources = make_set(ServiceSource, 10), Titles = make_set(Title, 10) by EntityType, EntityValue\n| where AlertCount >= 2\n| order by array_length(Sources) desc, AlertCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'EntityType EntityValue                   AlertCount Sources\n---------- ----------------------------- ---------- --------------------------------------------\nUser       legal.ops@contoso-demo.invalid 3         ["Defender for Office 365","Entra ID","MDCA"]\nIp         203.0.113.45                  2          ["Entra ID","MDCA"]',
    triageSteps: [
      'Run the AlertInfo/AlertEvidence correlation query daily to prioritize entities appearing across two or more Defender ServiceSources.',
      'Open matching AlertIds in the Defender incident graph and verify exact Timeline sequencing.',
      'Pivot on extracted RemoteIP and AccountUpn values across EmailEvents, SigninLogs, and CloudAppEvents.',
      'Export complete Purview UAL and Entra JSON files into AuditVane to check offline for undetected persistence (AV-001 through AV-012).'
    ],
    verificationChecklist: [
      'All correlated AlertIds are merged into a single tracked incident with unified containment owner.',
      'Shared RemoteIP indicators are assessed for tenant-wide exposure across unrelated accounts.',
      'AlertInfo updates are deduplicated so SLA dashboards do not double-count resolved alerts.'
    ],
    pitfalls: [
      'AlertEvidence can store IPv6 or corporate proxy exit IPs alongside attacker IPs; verify EvidenceRole and ISP context before blocking any shared corporate egress.',
      'AlertInfo rows re-emit whenever severity or status changes, causing duplicate counts unless arg_max(Timestamp, *) deduplicates by AlertId.'
    ],
    faqs: [
      { q: 'Does AlertEvidence link to Defender for Office email tables?', a: 'Yes, email-related evidence rows populate NetworkMessageId, enabling direct joins back to EmailEvents, EmailUrlInfo, and EmailPostDeliveryEvents.' },
      { q: 'How is AlertInfo different from Sentinel SecurityAlert?', a: 'AlertInfo/AlertEvidence live natively in Defender XDR Advanced Hunting with normalized columns, whereas SecurityAlert resides in Sentinel Log Analytics with JSON-packed Entities.' },
      { q: 'Why filter for multiple ServiceSources?', a: 'An attacker triggering alerts in both email, identity, and cloud app sensors simultaneously carries dramatically higher confirmation than repeated single-rule chatter.' }
    ],
    relatedSlugs: ['defender-behaviorinfo-entities-hunting', 'sentinel-securityincident-soc-kpis-kql', 'defender-cloudappevents-m365-hunting-kql']
  },
  {
    slug: 'defender-behaviorinfo-entities-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'BehaviorInfo & BehaviorEntities Hunting KQL',
    title: 'Pre-Alert Threat Hunting with BehaviorInfo and BehaviorEntities KQL',
    description: 'Surface subtle low-severity anomalies before alerts fire by correlating Microsoft Defender XDR BehaviorInfo and BehaviorEntities with KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'BehaviorInfo BehaviorEntities KQL',
    mitreId: 'T1564',
    relatedRules: ['AV-001', 'AV-007', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'BehaviorInfo and BehaviorEntities capture lower-confidence behavioral observations inside Defender XDR that may not individually meet alert thresholds. Hunting clusters of multiple distinct ActionTypes or Categories tied to the same AccountUpn or DeviceName uncovers stealthy living-off-the-land activity, quiet mailbox browsing, and staged data collection before full alerts trigger.',
    intro: [
      'High-severity alerts are tuned to minimize false positives, which means isolated suspicious actions—such as a single unusual query, subtle rule edit, or minor download spike—often fall below alerting thresholds.',
      'Microsoft Defender XDR records those building blocks inside BehaviorInfo and BehaviorEntities. Chaining two or more distinct behaviors on a single identity turns weak standalone signals into high-conviction proactive hunting leads.'
    ],
    deepDive: [
      'BehaviorInfo mirrors AlertInfo without Severity or formal incident triage noise, providing BehaviorId, ActionType, Categories, ServiceSource, and AttackTechniques. BehaviorEntities maps each BehaviorId onto concrete users, devices, IPs, and files.',
      'Because individual behaviors fire frequently in active enterprises, the strongest KQL pattern counts distinct Categories or ActionTypes per AccountUpn inside a rolling 24-hour window rather than reviewing raw single rows.'
    ],
    scenario: [
      'An attacker at contoso-demo.invalid intentionally spaces reconnaissance over several hours so no single rule crosses critical threshold. BehaviorInfo records three separate low-level behaviors on payroll.mgr@contoso-demo.invalid from 198.51.100.64—mailbox search, folder enumeration, and external link creation—exposing the quiet chain early.'
    ],
    fieldTable: [
      ['BehaviorId', 'Join key connecting BehaviorInfo to BehaviorEntities', 'Links behavioral signals to concrete actors'],
      ['ActionType', 'Granular behavioral descriptor observed', 'Count distinct values per user to elevate signal'],
      ['Categories', 'High-level tactic grouping', 'Multiple categories within 24h signals staged intrusion'],
      ['ServiceSource', 'Sensor reporting behavior (MDO, MDI, MDCA, MDE)', 'Cross-sensor hits dramatically drop false positives'],
      ['EntityRole / AccountUpn', 'Role and user identity in BehaviorEntities', 'Separates targeted employee from related assets']
    ],
    comparisonTitle: 'Alert Tables vs. Behavior Tables in Defender XDR',
    comparisonHeaders: ['Dimension', 'AlertInfo / AlertEvidence', 'BehaviorInfo / BehaviorEntities'],
    comparisonRows: [
      ['Signal Strength', 'High-confidence, triage-ready alerts', 'Granular atomic building-block signals'],
      ['Daily Volume', 'Low (dozens to hundreds)', 'Higher (thousands in large tenants)'],
      ['Best SOC Workflow', 'Queue triage and automated incident response', 'Proactive KQL chaining and threat hunting']
    ],
    jsonTitle: 'Representative BehaviorInfo Record',
    jsonSample: '{\n  "Timestamp": "2026-12-09T19:42:10Z",\n  "BehaviorId": "beh-99887766-5544-4321-8abc-001122334455",\n  "ActionType": "UnusualMailboxSearch",\n  "Categories": "Collection",\n  "ServiceSource": "Microsoft Defender for Cloud Apps",\n  "Description": "User ran keyword search targeting financial terms"\n}',
    jsonWalkthrough: [
      'On its own, UnusualMailboxSearch rarely pages an on-call analyst, yet joining BehaviorEntities reveals whether the same AccountUpn simultaneously generated sharing or rule behaviors.',
      'This multi-behavior stacking logic mirrors AuditVane offline scoring across AV-001, AV-007, and AV-010.'
    ],
    commandTitle: 'KQL Query: Multi-Category Behavior Stacking per User',
    commandSample: 'BehaviorInfo\n| where Timestamp >= ago(48h)\n| join kind=inner (\n    BehaviorEntities\n    | where Timestamp >= ago(48h) and EntityType == "User" and isnotempty(AccountUpn)\n    | project BehaviorId, AccountUpn, EntityRole\n) on BehaviorId\n| summarize BehaviorCount = dcount(BehaviorId), DistinctActions = dcount(ActionType), Actions = make_set(ActionType, 10), Sources = make_set(ServiceSource, 5) by AccountUpn\n| where DistinctActions >= 3\n| order by array_length(Sources) desc, DistinctActions desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'AccountUpn                     BehaviorCount DistinctActions Sources\n------------------------------ ------------- --------------- ------------------------\npayroll.mgr@contoso-demo.invalid 4           3               ["MDCA","MDO"]',
    triageSteps: [
      'Execute the multi-category behavior stacking query daily to uncover quiet pre-alert identity clusters.',
      'Pull full ActionType timelines for top-ranked AccountUpn entries and inspect associated RemoteIPs in BehaviorEntities.',
      'Verify corresponding Entra SigninLogs and CloudAppEvents around the earliest behavior Timestamp.',
      'Export full UAL CSVs for flagged mailboxes into AuditVane to surface exact rule parameters or downloaded filenames.'
    ],
    verificationChecklist: [
      'Legitimate IT automation accounts generating routine multi-behavior clusters are clearly documented.',
      'High-scoring human users are verified against MFA, inbox rules, and SharePoint sharing logs.',
      'Confirmed multi-stage sequences are promoted into scheduled custom detection rules.'
    ],
    pitfalls: [
      'Avoid triggering paging alerts on single BehaviorInfo ActionTypes; reserve alerts for stacked multi-category or cross-sensor sequences to prevent SOC fatigue.',
      'Availability of specific BehaviorInfo ActionTypes depends on active Defender XDR workload licensing across Office, Identity, and Cloud Apps.'
    ],
    faqs: [
      { q: 'Are BehaviorInfo records billed separately in Defender XDR?', a: 'No, BehaviorInfo and BehaviorEntities are native Advanced Hunting tables included with supported Defender XDR plans.' },
      { q: 'Why join BehaviorEntities filtered to EntityType == "User"?', a: 'Without filtering EntityType, device rows, IP rows, and file rows double-count behaviors and complicate user-centric ranking.' },
      { q: 'Can BehaviorInfo uncover incidents that generated zero alerts?', a: 'Yes—that is its primary hunting strength, especially against slow, low-and-slow reconnaissance and collection campaigns.' }
    ],
    relatedSlugs: ['defender-alertinfo-alertevidence-kql', 'defender-cloudappevents-m365-hunting-kql', 'sentinel-anomalies-table-hunting-kql']
  },
  {
    slug: 'sentinel-aadnoninteractive-signin-kql',
    layoutVariant: 'playbook',
    seoTitle: 'AADNonInteractiveUserSignInLogs KQL Guide',
    title: 'Hunting Token Replay in Sentinel AADNonInteractiveUserSignInLogs with KQL',
    description: 'Detect stolen refresh tokens, session replay across countries, and scripted Graph calls inside Sentinel AADNonInteractiveUserSignInLogs using KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'AADNonInteractiveUserSignInLogs KQL',
    mitreId: 'T1550',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '8 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'AADNonInteractiveUserSignInLogs records silent OAuth token refreshes issued on behalf of users without displaying a login prompt—representing the vast majority of post-compromise attacker traffic after Adversary-in-the-Middle (AiTM) cookie theft. Hunt UserAgent shifts, sudden IPAddress or country hops sharing a single SessionId, and unauthorized ResourceDisplayName spikes to spot live token replay missed by interactive SigninLogs.',
    intro: [
      'SOC teams investigating only interactive SigninLogs frequently declare a tenant clean even while an attacker actively reads mail and downloads SharePoint documents. Once an intruder steals a session cookie or refresh token, every follow-on API access logs inside AADNonInteractiveUserSignInLogs instead.',
      'Because this table easily produces 10x to 50x the volume of interactive logins, efficient KQL queries must summarize by UserPrincipalName, SessionId, and AppDisplayName rather than scanning raw events.'
    ],
    deepDive: [
      'The highest-conviction token-replay signature compares two dimensions inside the same SessionId or CorrelationId window: a legitimate interactive login originating from a managed corporate IP, followed within minutes by non-interactive refreshes from an unfamiliar hosting ASN or foreign Location.',
      'Always evaluate ConditionalAccessStatus and ResultType alongside TokenIssuerType. Non-interactive bursts succeeding with ResultType == "0" against Microsoft Graph, Exchange Online, or SharePoint Online confirm active data access.'
    ],
    scenario: [
      'Following a phish click at contoso-demo.invalid, interactive SigninLogs looks calm. Querying AADNonInteractiveUserSignInLogs reveals the victim SessionId silently rotating tokens from both corporate IP 192.0.2.15 (US) and hosting IP 203.0.113.199 (NL) using curl-like UserAgent signatures targeting Microsoft Graph.'
    ],
    fieldTable: [
      ['SessionId', 'Identifier linking interactive sign-in to silent refreshes', 'Two distant IPs on one SessionId proves replay'],
      ['IPAddress / Location', 'Client egress network refreshing the token', 'Hosting/VPN jump outside corporate range'],
      ['UserAgent', 'HTTP agent presenting the refresh token', 'Shift from Edge/Windows to scripted client'],
      ['ResourceDisplayName', 'Target API (Microsoft Graph, Exchange, SharePoint)', 'Unusual API access reveals attacker objective'],
      ['ResultType', 'Entra numeric status code (0 = success)', '0 confirms active token issuance; 50126/53003 blocked']
    ],
    comparisonTitle: 'Interactive SigninLogs vs. Non-Interactive Token Telemetry',
    comparisonHeaders: ['Characteristic', 'SigninLogs (Interactive)', 'AADNonInteractiveUserSignInLogs'],
    comparisonRows: [
      ['User Interaction', 'Password/MFA prompt shown to user', 'Silent background refresh using token/cookie'],
      ['Ingestion Volume', 'Lower daily footprint', 'Very high (often 10x-50x interactive)'],
      ['Primary IR Value', 'Initial access & MFA method auditing', 'Post-phish replay & ongoing attacker dwell']
    ],
    jsonTitle: 'Representative AADNonInteractiveUserSignInLogs Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-10T09:41:18Z",\n  "UserPrincipalName": "exec.assistant@contoso-demo.invalid",\n  "AppDisplayName": "Office 365 Exchange Online",\n  "ResourceDisplayName": "Microsoft Graph",\n  "IPAddress": "203.0.113.199",\n  "Location": "NL",\n  "SessionId": "sess-11aa22bb-33cc-44dd-88ee-556677889900",\n  "UserAgent": "python-requests/2.32",\n  "ResultType": "0",\n  "ConditionalAccessStatus": "success"\n}',
    jsonWalkthrough: [
      'A successful ResultType "0" refresh on Microsoft Graph carrying a python-requests UserAgent confirms scripted replay bypassing fresh user login prompts.',
      'Cross-referencing SessionId back to SigninLogs pinpoints the exact minute and IP where the original session cookie was stolen.'
    ],
    commandTitle: 'KQL Query: Multi-Country Token Replay on Shared SessionId',
    commandSample: 'AADNonInteractiveUserSignInLogs\n| where TimeGenerated >= ago(7d) and ResultType == "0"\n| where isnotempty(SessionId) and isnotempty(Location)\n| summarize Countries = make_set(Location, 10), IPs = make_set(IPAddress, 10), UserAgents = make_set(UserAgent, 5), Apps = make_set(AppDisplayName, 5) by UserPrincipalName, SessionId\n| where array_length(Countries) >= 2\n| order by array_length(IPs) desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserPrincipalName                    SessionId                               Countries   IPs\n------------------------------------ --------------------------------------- ----------- ------------------------------\nexec.assistant@contoso-demo.invalid  sess-11aa22bb-33cc-44dd-88ee-556677889900 ["US","NL"] ["192.0.2.15","203.0.113.199"]',
    triageSteps: [
      'Run the SessionId multi-country query over 7 days and inspect any matched user with >= 2 countries or scripted UserAgents.',
      'Compare matched SessionIds against original interactive SigninLogs to verify whether corporate VPN split-tunneling caused benign dual IPs.',
      'Revoke all Entra refresh tokens for confirmed replayed users and audit MFA device registrations.',
      'Load exported Non-Interactive JSON into AuditVane to trigger offline AV-003, AV-006, and AV-009 correlations cleanly.'
    ],
    verificationChecklist: [
      'Revoked SessionIds show zero subsequent ResultType == "0" refreshes from foreign IPs.',
      'Continuous Access Evaluation (CAE) and token protection policies are validated for executives.',
      'Sentinel DCR filtering removes noisy zero-risk health traffic if log ingestion costs spike.'
    ],
    pitfalls: [
      'Users traveling across VPN hubs or mobile dual-stack IPv4/IPv6 cellular carriers occasionally produce two countries on a single SessionId; confirm distinct ISP/ASN or UserAgent changes before declaring theft.',
      'Enabling AADNonInteractiveUserSignInLogs in Sentinel increases ingestion volume noticeably—apply DCR filtering carefully rather than disabling the table altogether.'
    ],
    faqs: [
      { q: 'Why do AiTM compromises often hide from interactive SigninLogs?', a: 'Because attackers replay the captured session token directly, Microsoft Entra classifies subsequent mailbox and API requests as non-interactive refreshes.' },
      { q: 'Does AuditVane parse AADNonInteractiveUserSignInLogs JSON exports?', a: 'Yes—drop Entra Interactive and Non-Interactive JSON exports together into AuditVane to evaluate AV-003, AV-006, and AV-009 locally.' },
      { q: 'Is SessionId always populated?', a: 'Most browser and modern OAuth flows populate SessionId; fallback on CorrelationId or UserPrincipalName + AppId bins when empty.' }
    ],
    relatedSlugs: ['kql-geo-distance-impossible-travel-entra', 'sentinel-dcr-transform-m365-cost-guide', 'sentinel-signinlogs-mv-expand-kql-guide']
  },
  {
    slug: 'sentinel-aadserviceprincipal-signin-kql',
    layoutVariant: 'reference',
    seoTitle: 'AADServicePrincipalSignInLogs App Hunt KQL',
    title: 'Hunting Rogue OAuth Apps in AADServicePrincipalSignInLogs with KQL',
    description: 'Detect compromised app secrets, anomalous client IPs, and unexpected resource access in Sentinel AADServicePrincipalSignInLogs using KQL queries.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'AADServicePrincipalSignInLogs KQL',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'AADServicePrincipalSignInLogs records every non-human OAuth token acquisition made by Enterprise Applications and service principals using client secrets or certificates. Baseline each ServicePrincipalId by normal IPAddress, Location, and ServicePrincipalCredentialKeyId, then alert on newly minted credential keys, unfamiliar hosting ASNs, or sudden access to Microsoft Graph and Exchange Online APIs.',
    intro: [
      'Service principals are immune to user-targeted phishing and MFA prompts, making leaked client secrets or rogue OAuth consents attractive long-term persistence mechanisms. Even after resetting every compromised human password, an application holding Mail.Read or Directory.ReadWrite.All continues pulling data silently.',
      'Monitoring AADServicePrincipalSignInLogs inside Microsoft Sentinel exposes non-human authentications directly, tying every issued token back to the exact secret or certificate key thumbprint.'
    ],
    deepDive: [
      'Tracking ServicePrincipalCredentialKeyId or ServicePrincipalCredentialThumbprint detects silent backdoor credentials immediately. When an intruder injects an extra client secret onto an existing legitimate SaaS app, new sign-ins immediately display a KeyId absent from historical baselines.',
      'Pair AADServicePrincipalSignInLogs with Entra AuditLogs filtered for "Update application - Certificates and secrets management" so you connect the moment a credential was created to its first live usage.'
    ],
    scenario: [
      'An attacker compromises an application admin account at contoso-demo.invalid and appends a secondary secret to an existing reporting app. Two hours later, AADServicePrincipalSignInLogs records the app authenticating from 198.51.100.144 using a brand-new ServicePrincipalCredentialKeyId to access Microsoft Graph, triggering containment within minutes.'
    ],
    fieldTable: [
      ['ServicePrincipalName / AppId', 'Human-readable name and application GUID', 'Identify high-privilege backup or automation apps'],
      ['ServicePrincipalCredentialKeyId', 'Unique GUID of the secret or certificate used', 'Unseen KeyId signals potential rogue backdoor secret'],
      ['IPAddress / Location', 'Hosting IP requesting the app-only token', 'Sudden shift from Azure region to VPS IP flags theft'],
      ['ResourceDisplayName', 'Target API accessed with the app token', 'Unexpected Exchange/Graph access indicates abuse'],
      ['ResultType', 'Authentication status (0 = token granted)', 'Bursts of non-zero codes suggest secret guessing']
    ],
    comparisonTitle: 'Authorized Service Principal vs. Secret Theft Indicator',
    comparisonHeaders: ['Signal', 'Authorized Automation', 'Compromised / Rogue App'],
    comparisonRows: [
      ['Credential KeyId', 'Consistent pinned cert or rotated secret', 'Newly added secret key alongside existing key'],
      ['Egress Network', 'Expected Azure region or vendor CIDR', 'Unfamiliar foreign VPS or residential proxy IP'],
      ['Resource Target', 'Stable single API scope over 30 days', 'Sudden pivot to Graph, Mail, or Key Vault']
    ],
    jsonTitle: 'Representative AADServicePrincipalSignInLogs Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-10T21:11:04Z",\n  "ServicePrincipalName": "Contoso-Reporting-Sync",\n  "AppId": "11111111-2222-3333-4444-555555555555",\n  "ResourceDisplayName": "Microsoft Graph",\n  "IPAddress": "198.51.100.144",\n  "Location": "RO",\n  "ServicePrincipalCredentialKeyId": "9999aaaa-bbbb-cccc-dddd-eeeeffff0000",\n  "ResultType": "0"\n}',
    jsonWalkthrough: [
      'ServicePrincipalCredentialKeyId isolates the exact secret credential used, making revocation surgical without disrupting legitimate vendor integrations running on the primary certificate.',
      'Checking AuditLogs for who created 9999aaaa-bbbb-cccc-dddd-eeeeffff0000 closes the kill chain back to the initial human actor.'
    ],
    commandTitle: 'KQL Query: First-Seen Credential Keys & Anomalous IPs per App',
    commandSample: 'let Baseline = AADServicePrincipalSignInLogs\n| where TimeGenerated between (ago(30d) .. ago(2d)) and ResultType == "0"\n| summarize KnownIPs = make_set(IPAddress, 200), KnownKeys = make_set(ServicePrincipalCredentialKeyId, 50) by ServicePrincipalId, ServicePrincipalName;\nAADServicePrincipalSignInLogs\n| where TimeGenerated >= ago(2d) and ResultType == "0"\n| join kind=leftouter Baseline on ServicePrincipalId\n| where not(KnownKeys has ServicePrincipalCredentialKeyId) or not(KnownIPs has IPAddress)\n| summarize Hits = count(), NewIPs = make_set(IPAddress, 10), Keys = make_set(ServicePrincipalCredentialKeyId, 5), Resources = make_set(ResourceDisplayName, 5) by ServicePrincipalName, AppId, Location\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'ServicePrincipalName    AppId                                Location Hits NewIPs           Keys\n----------------------- ------------------------------------ -------- ---- ---------------- -----------------\nContoso-Reporting-Sync  11111111-2222-3333-4444-555555555555 RO       12   ["198.51.100.144"] ["9999aaaa-..."]',
    triageSteps: [
      'Execute the baseline diff query to flag newly seen CredentialKeyIds or unexpected egress IPs on privileged apps.',
      'Cross-reference flagged AppIds in Entra AuditLogs to confirm who created the secret or granted Graph permissions.',
      'Disable or remove unauthorized secrets immediately and evaluate Workload Identity Conditional Access policies.',
      'Export Entra Audit JSON into AuditVane to surface related AV-005 OAuth app risks and AV-011 role grants.'
    ],
    verificationChecklist: [
      'Unauthorized ServicePrincipalCredentialKeyId entries are deleted and verified absent from subsequent logs.',
      'Application permissions follow least privilege, shifting secrets to managed certificates or Workload Identity Federation.',
      'Alert rule monitors any future credential creation paired with non-baseline IP usage.'
    ],
    pitfalls: [
      'Planned vendor secret rotations and multi-region SaaS failovers legitimately introduce new KeyIds and IPs; maintain a lightweight watchlist of approved multi-tenant SaaS apps.',
      'Note that high-privilege delegated user-consented apps sometimes log inside AADNonInteractiveUserSignInLogs rather than AADServicePrincipalSignInLogs—monitor both tables.'
    ],
    faqs: [
      { q: 'Does AADServicePrincipalSignInLogs include Managed Identities?', a: 'No, Azure Managed Identities write to the dedicated AADManagedIdentitySignInLogs table to keep workload baselines clean.' },
      { q: 'Why inspect ServicePrincipalCredentialKeyId instead of just AppId?', a: 'Attackers often append a stealth second secret to an already-trusted AppId; monitoring KeyId distinguishes legitimate traffic from backdoor tokens on the very same app.' },
      { q: 'Can AuditVane analyze exported Service Principal JSON logs?', a: 'Yes, dropping Entra Service Principal JSON exports into AuditVane flags AV-005 credential and app anomalies offline alongside user sign-in logs.' }
    ],
    relatedSlugs: ['kql-service-principal-secret-added-kql', 'sentinel-aadmanagedidentity-signin-kql', 'kql-oauth-consent-burst-detection-rule']
  },
  {
    slug: 'sentinel-aadmanagedidentity-signin-kql',
    layoutVariant: 'hunting',
    seoTitle: 'AADManagedIdentitySignInLogs Exfil Hunt KQL',
    title: 'Hunting Managed Identity Abuse in AADManagedIdentitySignInLogs with KQL',
    description: 'Detect unexpected Azure resource access, foreign IPs, and privilege abuse in Sentinel AADManagedIdentitySignInLogs using KQL anomaly queries.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'AADManagedIdentitySignInLogs KQL',
    mitreId: 'T1550',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'AADManagedIdentitySignInLogs tracks OAuth tokens requested by Azure system-assigned and user-assigned Managed Identities without stored secrets. Although Azure restricts token issuance to attached compute resources, compromised VMs or automation runbooks can abuse those identities against Key Vault, Storage, or Microsoft Graph—making first-seen ResourceDisplayName and cross-tenant requests key KQL hunting indicators.',
    intro: [
      'Managed Identities eliminate hardcoded client secrets, yet they remain high-value targets once an attacker compromises an Azure VM, App Service, or Automation Account. Using the local metadata endpoint, the intruder pulls valid Entra tokens bearing the workload identity privileges.',
      'Monitoring AADManagedIdentitySignInLogs reveals whenever an Azure workload suddenly starts querying unfamiliar APIs such as Microsoft Graph, Azure Resource Manager, or Key Vault outside its normal behavior profile.'
    ],
    deepDive: [
      'Unlike user sign-ins, Managed Identities rarely change egress region or ResourceDisplayName after deployment settles. Comparing the last 48 hours against a 30-day rolling baseline isolates newly targeted APIs and rare cross-tenant ResourceOwnerTenantId hops quickly.',
      'Always correlate unexpected Managed Identity token spikes with AzureActivity logs or compute deployment telemetry to determine whether an approved CI/CD release or unauthorized runtime modification triggered access.'
    ],
    scenario: [
      'A web-tier VM managed identity at contoso-demo.invalid historically requests tokens only for Azure Storage. Overnight, AADManagedIdentitySignInLogs records 14 token requests for Microsoft Graph from 192.0.2.84 (matching the VM outbound NAT), prompting immediate isolation and RBAC scope review.'
    ],
    fieldTable: [
      ['ServicePrincipalName / ServicePrincipalId', 'Name and object ID of the Managed Identity', 'Maps back to owning Azure VM, Function, or App'],
      ['ResourceDisplayName', 'Target API requested by the identity token', 'Unexpected Graph or Key Vault calls signal abuse'],
      ['IPAddress', 'Egress Azure IP requesting token issuance', 'Sudden shift away from assigned Azure region'],
      ['ResourceOwnerTenantId', 'Tenant hosting the target API resource', 'External tenant ID flags suspicious cross-tenant access'],
      ['ResultType', 'Entra token response code (0 = granted)', 'Failures probe permissions; 0 confirms active grant']
    ],
    comparisonTitle: 'Baseline Managed Identity vs. Token Abuse Signals',
    comparisonHeaders: ['Dimension', 'Normal Workload Traffic', 'Suspicious Indicator'],
    comparisonRows: [
      ['ResourceDisplayName', 'Consistent single backend service (Storage, SQL)', 'First-seen call to Graph, ARM, or Key Vault'],
      ['Failure Profile', 'Near-zero ResultType errors', 'Sudden spikes probing unauthorized APIs'],
      ['Target Tenant', 'Home tenant ID exclusively', 'Unexpected external ResourceOwnerTenantId']
    ],
    jsonTitle: 'Representative AADManagedIdentitySignInLogs Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-11T03:18:45Z",\n  "ServicePrincipalName": "vm-web-prod01",\n  "ServicePrincipalId": "22223333-4444-5555-6666-777788889999",\n  "ResourceDisplayName": "Microsoft Graph",\n  "IPAddress": "192.0.2.84",\n  "Location": "US",\n  "ResultType": "0",\n  "ResourceOwnerTenantId": "00000000-0000-0000-0000-000000000001"\n}',
    jsonWalkthrough: [
      'A web VM managed identity requesting Microsoft Graph tokens at 03:18 UTC warrants immediate verification against its intended Azure RBAC and Graph app role assignments.',
      'Checking ResultType == "0" proves the identity actually holds granted permissions rather than encountering an access denied block.'
    ],
    commandTitle: 'KQL Query: First-Seen Target Resources per Managed Identity',
    commandSample: 'let KnownResources = AADManagedIdentitySignInLogs\n| where TimeGenerated between (ago(30d) .. ago(2d))\n| summarize SeenResources = make_set(ResourceDisplayName, 50) by ServicePrincipalId;\nAADManagedIdentitySignInLogs\n| where TimeGenerated >= ago(2d)\n| join kind=leftouter KnownResources on ServicePrincipalId\n| where not(SeenResources has ResourceDisplayName)\n| summarize Requests = count(), Statuses = make_set(ResultType, 10), IPs = make_set(IPAddress, 5) by ServicePrincipalName, ResourceDisplayName, Location\n| order by Requests desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'ServicePrincipalName ResourceDisplayName Location Requests Statuses IPs\n-------------------- ------------------- -------- -------- -------- ----------------\nvm-web-prod01        Microsoft Graph     US       14       ["0"]    ["192.0.2.84"]',
    triageSteps: [
      'Execute the baseline diff query to surface Managed Identities touching new ResourceDisplayName targets.',
      'Review recent code deployments, CI/CD pipelines, and AzureActivity RBAC changes for the owning resource.',
      'Trim overly broad Directory, Graph, or Key Vault permissions attached to the flagged Managed Identity.',
      'Inspect AuditVane Entra Audit exports for concurrent AV-005 app role grants or AV-011 privilege assignments.'
    ],
    verificationChecklist: [
      'Managed Identity RBAC and Graph app roles reflect strict least privilege.',
      'Underlying Azure host shows zero unauthorized command executions or rogue extensions.',
      'Sentinel alerts notify on any future first-seen ResourceDisplayName access.'
    ],
    pitfalls: [
      'Newly deployed VMs or Functions have no 30-day baseline and naturally fire first-seen alerts; filter against resource creation timestamps in AzureActivity when tuning.',
      'Microsoft Entra splits Managed Identity logins away from standard app sign-ins, so queries targeting only AADServicePrincipalSignInLogs will miss VM token theft.'
    ],
    faqs: [
      { q: 'Can attackers use a Managed Identity from outside Azure?', a: 'Tokens obtained inside the VM are normally issued from Azure compute, though leaked short-lived bearer tokens can sometimes be replayed briefly if network controls are absent.' },
      { q: 'Why inspect ResultType failures on Managed Identities?', a: 'Repeated permission-denied errors against ARM or Graph often indicate someone probing what an attached identity is allowed to reach.' },
      { q: 'Does Managed Identity telemetry appear in SigninLogs?', a: 'No, enable the Dedicated AADManagedIdentitySignInLogs diagnostic category in Entra ID to stream these events into Sentinel.' }
    ],
    relatedSlugs: ['sentinel-aadserviceprincipal-signin-kql', 'kql-service-principal-secret-added-kql', 'kql-summarize-arg-max-m365-hunting']
  },
  {
    slug: 'sentinel-aadprovisioninglogs-scim-kql',
    layoutVariant: 'playbook',
    seoTitle: 'AADProvisioningLogs SCIM Abuse Hunting KQL',
    title: 'Hunting SCIM and Provisioning Abuse in Sentinel AADProvisioningLogs KQL',
    description: 'Audit Entra ID SCIM synchronization, rogue SaaS account creation, and unexpected provisioning failures in AADProvisioningLogs using KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'AADProvisioningLogs KQL',
    mitreId: 'T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'AADProvisioningLogs records automated user and group lifecycle events pushed by Entra ID into connected SaaS applications via SCIM or inbound HR connectors. Monitor Action, ProvisioningAction, ModifiedProperties, and ResultType to catch unauthorized external user provisioning, privileged SaaS group promotions, or silent deprovisioning failures that leave terminated accounts active downstream.',
    intro: [
      'Security teams often focus on disabling Entra ID accounts during offboarding or incident containment while overlooking downstream SCIM-provisioned SaaS apps. Conversely, an intruder modifying group assignment rules can silently provision backdoor identities across payroll, code hosting, or CRM platforms.',
      'Sentinel AADProvisioningLogs brings automated SaaS lifecycle mutations into searchable KQL tables so defenders spot unauthorized grants and broken deprovisioning cycles rapidly.'
    ],
    deepDive: [
      'Inspect ModifiedProperties and TargetIdentity closely to distinguish harmless attribute syncs (such as office phone updates) from privilege-bearing transitions (accountEnabled toggling true or admin-group memberships syncing downstream).',
      'Filtering ResultType != "Success" on ProvisioningAction == "Deprovision" catches a subtle insider/persistence risk: Entra thinks an employee or compromised account is disabled, yet the downstream SaaS connector silently failed to revoke access.'
    ],
    scenario: [
      'A compromised identity job at contoso-demo.invalid triggers SCIM Create events provisioning three unrecognized external identities into a cloud ERP app, while two recent terminated contractors show failed Deprovision attempts in AADProvisioningLogs. Immediate triage closes both the active backdoor and stale-account exposure.'
    ],
    fieldTable: [
      ['SourceSystem / TargetSystem', 'Upstream source (Entra/HR) and destination SaaS app', 'Isolates sensitive ERP, CRM, or source-code targets'],
      ['Action / ProvisioningAction', 'Lifecycle verb (Create, Update, Disable, Deprovision)', 'Unexpected Create or failed Disable needs triage'],
      ['ResultType / ResultReason', 'Sync outcome status and error text', 'Failed Deprovision leaves revoked accounts live'],
      ['SourceIdentity / TargetIdentity', 'JSON objects identifying synced user or group', 'Highlights external domains or admin group names'],
      ['ModifiedProperties', 'Old vs. new attribute diff list', 'Exposes role or accountEnabled status flips']
    ],
    comparisonTitle: 'Routine SCIM Sync vs. Provisioning Risk Signals',
    comparisonHeaders: ['Event Type', 'Healthy Sync Pattern', 'High-Risk Anomaly'],
    comparisonRows: [
      ['Create / Update', 'Matches HR joiner workflow in business hours', 'Bulk creates or privileged SaaS group additions'],
      ['Deprovision', 'ResultType == Success within minutes', 'Repeated failures leaving account active downstream'],
      ['Source/Target Identity', 'Approved @contoso-demo.invalid domain', 'External or unexpected contractor domain synced']
    ],
    jsonTitle: 'Representative AADProvisioningLogs Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-11T15:04:12Z",\n  "SourceSystem": "Azure Active Directory",\n  "TargetSystem": "ERP-Cloud-Demo",\n  "ProvisioningAction": "Deprovision",\n  "ResultType": "Failure",\n  "ResultReason": "SCIM endpoint returned HTTP 403",\n  "TargetIdentity": { "displayName": "former.vendor@contoso-demo.invalid", "identityType": "User" }\n}',
    jsonWalkthrough: [
      'An HTTP 403 failure on Deprovision silently leaves former.vendor@contoso-demo.invalid enabled inside ERP-Cloud-Demo even after Entra disabled the corporate account.',
      'Scheduling daily KQL checks on failed Deprovision events eliminates orphaned access gaps automatically.'
    ],
    commandTitle: 'KQL Query: Failed Deprovisions & Unexpected External SCIM Creates',
    commandSample: 'AADProvisioningLogs\n| where TimeGenerated >= ago(7d)\n| extend TargetName = tostring(parse_json(TargetIdentity).displayName)\n| where (ProvisioningAction in ("Deprovision", "Disable") and ResultType != "Success")\n    or (ProvisioningAction == "Create" and TargetName !endswith "@contoso-demo.invalid")\n| summarize Events = count(), Reasons = make_set(ResultReason, 5) by TargetSystem, ProvisioningAction, ResultType, TargetName\n| order by Events desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'TargetSystem   ProvisioningAction ResultType TargetName                         Events\n-------------- ------------------ ---------- ---------------------------------- ------\nERP-Cloud-Demo Deprovision        Failure    former.vendor@contoso-demo.invalid 6',
    triageSteps: [
      'Run the provisioning query weekly and immediately after emergency offboarding or incident containment.',
      'Manually disable any downstream SaaS accounts showing failed Deprovision results.',
      'Verify who authorized any unexpected external Create or privileged group Update in Entra AuditLogs.',
      'Review AuditVane offline exports for concurrent AV-005 app connector changes and AV-011 role grants.'
    ],
    verificationChecklist: [
      'Zero unresolved Deprovision failures remain open for terminated or compromised users.',
      'SCIM scoping filters exclude external guest domains unless explicitly approved.',
      'Connector tokens rotate on schedule with least-privilege permissions inside target SaaS apps.'
    ],
    pitfalls: [
      'Transient SaaS rate-limits (HTTP 429) cause temporary retries before succeeding later; check whether a subsequent Success row cleared the same TargetIdentity before paging.',
      'Inbound HR-driven provisioning swaps SourceSystem and TargetSystem roles, so verify flow direction when filtering external domains.'
    ],
    faqs: [
      { q: 'Does AADProvisioningLogs cover Entra Connect on-prem sync?', a: 'No, it primarily records Entra ID cloud app provisioning (SCIM) and HR inbound connectors; monitor Defender IdentityDirectoryEvents for AD sync tampering.' },
      { q: 'Why do attackers care about SCIM provisioning?', a: 'Modifying a scoped group or provisioning token can create persistent accounts inside downstream SaaS platforms outside standard Entra sign-in visibility.' },
      { q: 'How long are provisioning logs kept natively in Entra?', a: 'Entra ID keeps 30 days by default (7 days on Free tiers); streaming AADProvisioningLogs to Sentinel extends retention for audit compliance.' }
    ],
    relatedSlugs: ['defender-identitydirectoryevents-kql', 'sentinel-aadserviceprincipal-signin-kql', 'kql-oauth-consent-burst-detection-rule']
  },
  {
    slug: 'sentinel-aadriskyusers-userriskevents-kql',
    layoutVariant: 'reference',
    seoTitle: 'AADRiskyUsers & AADUserRiskEvents KQL',
    title: 'Prioritizing Entra ID Protection Risks with AADRiskyUsers KQL Queries',
    description: 'Correlate Entra ID Protection AADUserRiskEvents and AADRiskyUsers with SigninLogs in Sentinel to triage leaked credentials and AiTM risk quickly.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'AADUserRiskEvents AADRiskyUsers KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'AADUserRiskEvents logs individual Entra ID Protection detections—such as anonymous IP usage, impossible travel, or leaked credentials—while AADRiskyUsers tracks each account aggregated RiskState and RiskLevel over time. Join the latest arg_max state from AADRiskyUsers with AADUserRiskEvents and SigninLogs to verify whether high-risk detections actually resulted in granted sessions.',
    intro: [
      'Entra ID Protection continuously scores sign-ins and leaked credentials using Microsoft threat intelligence, but individual alerts vary sharply in urgency. A dismissed leaked-credential notice differs completely from an active High-risk session bypassing Conditional Access.',
      'Querying AADRiskyUsers and AADUserRiskEvents together in Sentinel gives SOC teams real-time triage priority, eliminating stale already-remediated rows from incident queues.'
    ],
    deepDive: [
      'Always deduplicate AADRiskyUsers using summarize arg_max(TimeGenerated, *) by UserId because Entra writes a new snapshot row whenever RiskLevel or RiskState changes (atRisk, remediated, dismissed, confirmedCompromised).',
      'Watch DetectionTimingType in AADUserRiskEvents: "realtime" fires during authentication (allowing Conditional Access intervention), whereas "offline" arrives minutes to hours later—meaning the attacker may already hold an active session token.'
    ],
    scenario: [
      'Entra flags exec.vp@contoso-demo.invalid with an offline High-risk AADUserRiskEvents alert originating from 198.51.100.210. Joining latest AADRiskyUsers status (atRisk) with SigninLogs shows the offline event followed a successful login 40 minutes earlier, driving immediate token revocation and AuditVane log triage.'
    ],
    fieldTable: [
      ['RiskEventType', 'Detection class (anonymousIP, leakedCredentials, impossibleTravel)', 'Focus on token-anomaly and AiTM-linked risk types'],
      ['RiskLevel / RiskState', 'Severity tier and current lifecycle status', 'Filter RiskState == "atRisk" for active triage'],
      ['DetectionTimingType', 'Realtime vs. offline evaluation timing', 'Offline High alerts demand retroactive session hunt'],
      ['IpAddress / Location', 'Origin network linked to the risk detection', 'Pivot straight into Non-Interactive sign-in tables'],
      ['RiskDetail', 'Reason state changed (adminConfirmedCompromised, userPasswordChanged)', 'Confirms remediation closure status cleanly']
    ],
    comparisonTitle: 'AADUserRiskEvents vs. AADRiskyUsers Table Roles',
    comparisonHeaders: ['Table', 'Data Model', 'Best Operational Question'],
    comparisonRows: [
      ['AADUserRiskEvents', 'Individual risk signal events', 'Which IP and RiskEventType triggered detection?'],
      ['AADRiskyUsers', 'State transitions per user account', 'Is this account still actively atRisk right now?'],
      ['Joined with SigninLogs', 'Risk linked to auth outcome', 'Did the attacker receive ResultType == 0 access?']
    ],
    jsonTitle: 'Representative AADUserRiskEvents Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-12T08:19:40Z",\n  "UserPrincipalName": "exec.vp@contoso-demo.invalid",\n  "RiskEventType": "maliciousIPAddress",\n  "RiskLevel": "high",\n  "RiskState": "atRisk",\n  "DetectionTimingType": "offline",\n  "IpAddress": "198.51.100.210",\n  "Location": "NL",\n  "CorrelationId": "corr-01234567-89ab-cdef-0123-456789abcdef"\n}',
    jsonWalkthrough: [
      'DetectionTimingType set to offline tells responders that Conditional Access did not evaluate this high-risk signal live during login—making follow-up session revocation mandatory.',
      'Reusing CorrelationId inside SigninLogs pulls the exact UserAgent, MFA detail, and AppDisplayName used during that session.'
    ],
    commandTitle: 'KQL Query: Active High/Medium Risky Users with Latest Risk Events',
    commandSample: 'let ActiveRisky = AADRiskyUsers\n| where TimeGenerated >= ago(30d)\n| summarize arg_max(TimeGenerated, *) by UserId\n| where RiskState == "atRisk" and RiskLevel in ("high", "medium")\n| project UserId, UserPrincipalName, CurrentRisk = RiskLevel, RiskState;\nAADUserRiskEvents\n| where TimeGenerated >= ago(7d)\n| join kind=inner ActiveRisky on UserId\n| summarize EventTypes = make_set(RiskEventType, 10), IPs = make_set(IpAddress, 10), Timings = make_set(DetectionTimingType, 5), LastSeen = max(TimeGenerated) by UserPrincipalName, CurrentRisk\n| order by LastSeen desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserPrincipalName            CurrentRisk EventTypes             IPs                Timings\n---------------------------- ----------- ---------------------- ------------------ -----------\nexec.vp@contoso-demo.invalid high        ["maliciousIPAddress"] ["198.51.100.210"] ["offline"]',
    triageSteps: [
      'Execute the joined query daily to isolate currently atRisk users ignoring already remediated or dismissed noise.',
      'Join CorrelationId values to SigninLogs and AADNonInteractiveUserSignInLogs to confirm ResultType == "0" sessions.',
      'Force password reset, revoke refresh tokens, and verify MFA device integrity before marking Compromised or Dismissed.',
      'Inspect exported user logs locally in AuditVane to surface related AV-006 risky codes and AV-009 multi-country hops.'
    ],
    verificationChecklist: [
      'Every atRisk High user either has verified containment or documented false-positive dismissal.',
      'Risk-based Conditional Access enforces re-authentication or phishing-resistant MFA on High sign-in risk.',
      'Offline risk events trigger automated SOC triage tickets within SLA targets.'
    ],
    pitfalls: [
      'Forgetting arg_max on AADRiskyUsers surfaces historical remediated rows alongside active ones, inflating open risk counts dramatically.',
      'Certain Entra ID Protection detections require Microsoft Entra ID P2 licensing; P1/Free tenants only receive limited subsets of RiskEventTypes.'
    ],
    faqs: [
      { q: 'What is the difference between sign-in risk and user risk?', a: 'Sign-in risk measures the chance a single login request is fraudulent, while user risk estimates the likelihood the underlying identity credentials are compromised.' },
      { q: 'Why do offline detections still matter with Conditional Access?', a: 'Offline signals arrive after initial token grant, catching slow threat-intel matches or post-login session anomalies that real-time policy could not block upfront.' },
      { q: 'Should analysts dismiss risky users immediately after a password reset?', a: 'Confirm revoked tokens, clean inbox rules, and MFA registrations first—or mark Confirmed Compromised so Entra auto-clears safely through remediation.' }
    ],
    relatedSlugs: ['kql-summarize-arg-max-m365-hunting', 'sentinel-aadnoninteractive-signin-kql', 'kql-geo-distance-impossible-travel-entra']
  },
  {
    slug: 'sentinel-officeactivity-cross-join-kql',
    layoutVariant: 'walkthrough',
    seoTitle: 'OfficeActivity Cross-Workload Join KQL',
    title: 'Cross-Workload Correlation: Joining OfficeActivity and SigninLogs in KQL',
    description: 'Join Sentinel OfficeActivity with SigninLogs and AuditLogs using normalized IPs and user keys to trace phishing, inbox rules, and data exfiltration.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'OfficeActivity cross workload join KQL',
    mitreId: 'T1530',
    relatedRules: ['AV-001', 'AV-007', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Joining Sentinel OfficeActivity with SigninLogs connects the initial Entra authentication (IP, MFA, Conditional Access, UserAgent) directly to downstream Exchange mailbox rules and SharePoint downloads. Always normalize OfficeActivity.ClientIP by stripping appended ephemeral ports and lowercase both UPN fields before joining, preventing silent missed matches during Business Email Compromise investigations.',
    intro: [
      'A single table rarely tells the whole Microsoft 365 breach story. SigninLogs tells you how an intruder got past MFA, while OfficeActivity tells you what they read, searched, modified, or downloaded across Exchange Online and SharePoint.',
      'Correlating the two tables cleanly in KQL eliminates manual pivot delays—provided you handle the subtle string formatting quirks separating Entra ID and Purview UAL exports.'
    ],
    deepDive: [
      'Two formatting mismatches break naive joins constantly: OfficeActivity.ClientIP often appends ephemeral TCP ports (e.g., 203.0.113.14:51234 or bracketed IPv6), whereas SigninLogs.IPAddress stores bare IPs. Second, casing inconsistencies between UserId and UserPrincipalName drop valid matches unless normalized with tolower().',
      'Always constrain the right-hand table time window and select only needed columns before calling join kind=inner—reducing memory pressure in busy Sentinel workspaces.'
    ],
    scenario: [
      'An analyst at contoso-demo.invalid sees suspicious FileDownloaded activity in OfficeActivity carrying ClientIP 203.0.113.14:49812. Stripping the port and joining against SigninLogs links the download burst within 8 minutes to a risky sign-in lacking managed-device compliance, giving leadership one unbroken narrative.'
    ],
    fieldTable: [
      ['OfficeActivity.UserId / SigninLogs.UserPrincipalName', 'Normalized actor identity join key', 'Wrap both sides with tolower() before joining'],
      ['OfficeActivity.ClientIP', 'Source IP frequently carrying :port suffix', 'Strip trailing port with regex before IP matching'],
      ['OfficeActivity.Workload', 'Service source (Exchange, SharePoint, OneDrive)', 'Focus cross-joins on high-signal actions'],
      ['SigninLogs.ConditionalAccessStatus', 'CA verdict for the correlated login', 'Links policy gaps directly to data access'],
      ['SigninLogs.UserAgent', 'Browser or scripted client string from login', 'Spots tool reuse across auth and data theft']
    ],
    comparisonTitle: 'Key Normalization Fixes for OfficeActivity Joins',
    comparisonHeaders: ['Field', 'Raw OfficeActivity Format', 'Normalized Join Expression'],
    comparisonRows: [
      ['IPv4 + Port', '203.0.113.14:49812', 'extract(@"^\\[?([^\\]:]+)", 1, ClientIP)'],
      ['User Identity', 'Finance.User@Contoso-Demo.Invalid', 'tolower(UserId)'],
      ['Time Alignment', 'Seconds/minutes after login', 'bin(TimeGenerated, 1h) or timestamp diff filter']
    ],
    jsonTitle: 'Representative Normalized Cross-Workload Match',
    jsonSample: '{\n  "User": "finance.user@contoso-demo.invalid",\n  "NormalizedIP": "203.0.113.14",\n  "RawClientIP": "203.0.113.14:49812",\n  "OfficeOperation": "FileDownloaded",\n  "Workload": "SharePoint",\n  "SignInApp": "Office 365 SharePoint Online",\n  "ConditionalAccessStatus": "notApplied",\n  "RiskLevelDuringSignIn": "medium"\n}',
    jsonWalkthrough: [
      'Stripping :49812 from RawClientIP unlocked the exact match against SigninLogs, revealing ConditionalAccessStatus was notApplied when the download executed.',
      'AuditVane performs this exact port-stripping normalization automatically when merging Purview CSV and Entra JSON files offline.'
    ],
    commandTitle: 'KQL Query: Normalized Join Between SigninLogs and OfficeActivity',
    commandSample: 'let RiskyAuth = SigninLogs\n| where TimeGenerated >= ago(7d) and ResultType == "0"\n| where RiskLevelDuringSignIn in ("medium", "high") or ConditionalAccessStatus == "notApplied"\n| extend NormUser = tolower(UserPrincipalName), NormIP = IPAddress\n| project AuthTime = TimeGenerated, NormUser, NormIP, AppDisplayName, RiskLevelDuringSignIn, UserAgent;\nOfficeActivity\n| where TimeGenerated >= ago(7d)\n| where Operation in ("New-InboxRule", "Set-InboxRule", "FileDownloaded", "MailItemsAccessed")\n| extend NormUser = tolower(UserId), NormIP = replace_regex(ClientIP, @":\\d+$", "")\n| join kind=inner RiskyAuth on NormUser, NormIP\n| where TimeGenerated between (AuthTime .. (AuthTime + 4h))\n| summarize Ops = make_set(Operation, 10), Count = count() by NormUser, NormIP, RiskLevelDuringSignIn, AppDisplayName\n| order by Count desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'NormUser                           NormIP        RiskLevelDuringSignIn Count Ops\n---------------------------------- ------------- --------------------- ----- --------------------------------\nfinance.user@contoso-demo.invalid  203.0.113.14  medium                24    ["New-InboxRule","FileDownloaded"]',
    triageSteps: [
      'Run the normalized cross-join over 7 days to link risky or unprotected authentications with concrete mailbox or file actions.',
      'Validate timestamp ordering so OfficeActivity actions fall after AuthTime rather than pairing unrelated days.',
      'Expand Operation counts to review exact downloaded filenames or rule parameters.',
      'Verify offline parity by dropping exported Entra JSON and Purview UAL CSV together inside AuditVane.'
    ],
    verificationChecklist: [
      'Join regex safely strips ports from IPv4 strings and brackets when normalizing IPv6.',
      'Unmatched anonymous guest or service-account IDs do not silently skew risk summaries.',
      'Every correlated user session undergoes review for persistent rules, forwarding, or sharing links.'
    ],
    pitfalls: [
      'Joining only on NormUser without NormIP or tight time bounds pairs routine office work with unrelated old risky sign-ins, inflating false-positive counts.',
      'Some Microsoft 365 backend relay actions populate internal Microsoft IPv6 addresses inside OfficeActivity.ClientIP rather than the client IP.'
    ],
    faqs: [
      { q: 'Why does OfficeActivity ClientIP contain a port number?', a: 'Exchange Online and SharePoint record client socket information including ephemeral TCP source ports; strip trailing :digits before joining against SigninLogs.' },
      { q: 'Should I use a 4-hour join window?', a: 'Two to four hours after interactive sign-in covers most immediate post-compromise actions; widen to 24 hours only when joining Non-Interactive token logs.' },
      { q: 'Does AuditVane handle this cross-join without Sentinel?', a: 'Yes, AuditVane merges Entra JSON and Purview CSV exports locally in browser memory with zero uploads.' }
    ],
    relatedSlugs: ['kql-join-types-officeactivity-signin', 'sentinel-parse-json-auditdata-kql-guide', 'kql-multi-stage-bec-chain-detection']
  },
  {
    slug: 'sentinel-signinlogs-mv-expand-kql-guide',
    layoutVariant: 'reference',
    seoTitle: 'SigninLogs JSON mv-expand Parsing KQL',
    title: 'Parsing SigninLogs Conditional Access & Auth Arrays with mv-expand in KQL',
    description: 'Flatten nested ConditionalAccessPolicies and AuthenticationDetails arrays inside Sentinel SigninLogs using mv-expand and parse_json in KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'SigninLogs mv-expand KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-004', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Entra SigninLogs stores per-policy evaluations inside ConditionalAccessPolicies and step-by-step MFA challenges inside AuthenticationDetails as dynamic JSON arrays. Use mv-expand in KQL to unfold each array element into its own row—enabling precise auditing of Report-Only policy gaps, bypassed MFA prompts, and exact authentication methods executed per login.',
    intro: [
      'A single ConditionalAccessStatus summary column of "success" hides crucial nuance: did the tenant enforce phishing-resistant FIDO2, or did a broad legacy policy exclude an app in Report-Only mode? Those answers sit buried inside JSON arrays.',
      'Mastery of mv-expand lets Sentinel engineers audit every individual policy result and MFA challenge step cleanly without exporting gigabytes of raw JSON into external scripts.'
    ],
    deepDive: [
      'Always parse string columns cleanly with todynamic() or parse_json() only if the schema stores strings; in Sentinel native SigninLogs, ConditionalAccessPolicies and AuthenticationDetails are typically stored as dynamic or string depending on workspace ingestion path, so wrapping with parse_json() stays resilient.',
      'Because mv-expand multiplies row counts by the length of the array, apply all selective filters (TimeGenerated, ResultType, AppDisplayName) before expanding, and consider bag_unpack only after narrowing down columns.'
    ],
    scenario: [
      'During a post-incident audit at contoso-demo.invalid, leadership asks why a compromised user skipped MFA on an admin portal. Expanding ConditionalAccessPolicies with mv-expand immediately isolates Policy "CA-Require-MFA-Admins" logging result == "notApplied" alongside "CA-Baseline-ReportOnly" logging "reportOnlyNotApplied".'
    ],
    fieldTable: [
      ['ConditionalAccessPolicies', 'Array of evaluated CA policies with displayName and result', 'Check reportOnlyFailure and notApplied rows'],
      ['AuthenticationDetails', 'Step-by-step password, MFA, or FIDO2 challenge array', 'Verify succeeded method strength (SMS vs. FIDO2)'],
      ['DeviceDetail', 'Nested object for OS, browser, trustType, isCompliant', 'Spots unmanaged endpoints bypassing device controls'],
      ['MfaDetail', 'Legacy MFA method and authDetail fields', 'Tracks downgraded phone/voice approvals'],
      ['mv-expand operator', 'Expands each JSON array item into its own table row', 'Always pre-filter rows to preserve query performance']
    ],
    comparisonTitle: 'Key SigninLogs mv-expand Use Cases',
    comparisonHeaders: ['Target JSON Array', 'Audit Question Answered', 'Key Nested Property'],
    comparisonRows: [
      ['ConditionalAccessPolicies', 'Which policy blocked, allowed, or stayed Report-Only?', 'displayName, result'],
      ['AuthenticationDetails', 'Which exact MFA factor satisfied the prompt?', 'authenticationMethod, succeeded'],
      ['RiskEventTypes', 'Which risk flags combined on one login?', 'String value per array item']
    ],
    jsonTitle: 'Representative ConditionalAccessPolicies Array',
    jsonSample: '{\n  "TimeGenerated": "2026-12-13T10:12:00Z",\n  "UserPrincipalName": "cloud.ops@contoso-demo.invalid",\n  "ConditionalAccessPolicies": [\n    { "displayName": "CA-Require-MFA-Admins", "result": "notApplied", "enforcedGrantControls": ["Mfa"] },\n    { "displayName": "CA-Legacy-ReportOnly", "result": "reportOnlyFailure", "enforcedGrantControls": ["Block"] }\n  ]\n}',
    jsonWalkthrough: [
      'Without mv-expand, simple text matching struggles to correlate displayName and result within the same policy object.',
      'Expanding ConditionalAccessPolicies aligns each policy name directly beside its exact verdict for clean summarize counting.'
    ],
    commandTitle: 'KQL Query: Auditing Policy Gaps with mv-expand on SigninLogs',
    commandSample: 'SigninLogs\n| where TimeGenerated >= ago(7d) and ResultType == "0"\n| mv-expand Policy = parse_json(ConditionalAccessPolicies)\n| extend PolicyName = tostring(Policy.displayName), PolicyResult = tostring(Policy.result)\n| where PolicyResult in ("notApplied", "reportOnlyFailure", "failure")\n| summarize HitCount = count(), Users = dcount(UserPrincipalName), Apps = make_set(AppDisplayName, 8) by PolicyName, PolicyResult\n| order by HitCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'PolicyName             PolicyResult      HitCount Users Apps\n---------------------- ----------------- -------- ----- -----------------------------\nCA-Legacy-ReportOnly   reportOnlyFailure 19       4     ["Office 365 Exchange Online"]',
    triageSteps: [
      'Pre-filter SigninLogs to target time ranges and ResultType before calling mv-expand.',
      'Aggregate PolicyName and PolicyResult to expose policies failing in Report-Only or unintentionally excluded.',
      'Repeat mv-expand on AuthenticationDetails to audit which sign-ins used weaker SMS or password-only paths.',
      'Compare findings with AuditVane offline Entra JSON inspection for AV-004 MFA changes and AV-006 error diagnostics.'
    ],
    verificationChecklist: [
      'High-impact Report-Only policies are reviewed and transitioned to enforced mode safely.',
      'Excluded break-glass accounts remain monitored with dedicated high-severity alerting.',
      'Query execution completes rapidly thanks to pre-expand filtering.'
    ],
    pitfalls: [
      'Calling mv-expand without a prior where clause on large 30-day SigninLogs tables blows out row counts (20+ policies per row) and triggers query memory limits.',
      'Empty arrays drop the parent row under default mv-expand; use mv-expand kind=array or note that rows with zero policies disappear unless accounted for.'
    ],
    faqs: [
      { q: 'Does mv-expand mutate stored Sentinel logs?', a: 'No, mv-expand operates purely in memory at query time without changing ingested workspace tables.' },
      { q: 'What is the difference between reportOnlyFailure and notApplied?', a: 'reportOnlyFailure means conditions matched and the policy would have blocked/challenged if enabled; notApplied means scope/exclusions skipped the policy.' },
      { q: 'Can I expand two arrays in the same query?', a: 'Yes, though chaining two mv-expand calls creates a Cartesian product—summarize or filter between expansions to keep counts accurate.' }
    ],
    relatedSlugs: ['kql-conditional-access-gap-hunting', 'kql-mfa-method-downgrade-detection-kql', 'sentinel-parse-json-auditdata-kql-guide']
  },
  {
    slug: 'sentinel-parse-json-auditdata-kql-guide',
    layoutVariant: 'hunting',
    seoTitle: 'Parsing AuditData with parse_json in KQL',
    title: 'Parsing Nested AuditData and Name/Value Arrays with parse_json in KQL',
    description: 'Extract Parameters, ExtendedProperties, and nested M365 JSON attributes using parse_json and mv-apply in Microsoft Sentinel and Defender KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'parse_json AuditData KQL',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-008', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Microsoft 365 audit exports pack Exchange rule options, forwarding addresses, and operation metadata inside nested JSON arrays of {"Name": "...", "Value": "..."} pairs. Combine parse_json with mv-apply or bag_pack inside KQL to transform those opaque Name/Value lists into flat filterable columns—or drop CSV exports into AuditVane for instant zero-query flattening locally.',
    intro: [
      'Extracting specific Exchange Online cmdlet arguments such as MoveToFolder, MarkAsRead, or ForwardTo inside KQL frustrates analysts because Parameters is an array whose key position varies from event to event. Indexing Parameters[2].Value breaks immediately whenever a cmdlet omits an optional flag.',
      'Using parse_json alongside mv-apply and summarize make_bag() turns variable-order Name/Value arrays into deterministic key-value dictionaries, eliminating brittle array index assumptions.'
    ],
    deepDive: [
      'In Defender CloudAppEvents, the nested payload lives inside RawEventData; in Sentinel OfficeActivity, top-level Parameters, OperationProperties, and ExtendedProperties often carry JSON strings directly. Wrapping extraction in mv-apply safely scopes flattening row by row so separate events never bleed together.',
      'When summarizing inside mv-apply with make_bag(pack(tostring(p.Name), tostring(p.Value))), every parameter becomes directly addressable as Bag.MoveToFolder or Bag.ForwardTo regardless of array order.'
    ],
    scenario: [
      'During a BEC sweep at contoso-demo.invalid, New-InboxRule events place MoveToFolder at array index 1 on OWA rules and index 4 on PowerShell rules. Converting Parameters via mv-apply and make_bag extracts MoveToFolder == "RSS Feeds" reliably across every event.'
    ],
    fieldTable: [
      ['parse_json()', 'Converts JSON text string into dynamic object/array', 'Required when raw payload ingests as string'],
      ['mv-apply', 'Applies a mini subquery per parent row independently', 'Prevents cross-row mixing when flattening arrays'],
      ['make_bag(pack())', 'Turns Name/Value elements into flat JSON key dictionary', 'Enables Bag.MoveToFolder lookups regardless of index'],
      ['Parameters', 'Exchange cmdlet arguments Name/Value array', 'Contains ForwardTo, DeleteMessage, MoveToFolder'],
      ['ExtendedProperties', 'Entra and workload metadata Name/Value array', 'Stores UserAgent and RequestType fields']
    ],
    comparisonTitle: 'Three Approaches to Flattening M365 Name/Value Arrays',
    comparisonHeaders: ['Method', 'Handles Varying Array Order', 'Best Environment'],
    comparisonRows: [
      ['Fixed index (Params[1])', 'No (breaks when flags omit)', 'Never recommended for production rules'],
      ['KQL mv-apply + make_bag', 'Yes (order-independent dictionary)', 'Sentinel & Defender XDR scheduled queries'],
      ['AuditVane Browser Worker', 'Yes (automatic recursive flattening)', 'Offline Purview CSV triage with 0 bytes uploaded']
    ],
    jsonTitle: 'Representative Exchange Parameters Array Input',
    jsonSample: '{\n  "Operation": "New-InboxRule",\n  "UserId": "ap.clerk@contoso-demo.invalid",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "MarkAsRead", "Value": "True" },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" }\n  ]\n}',
    jsonWalkthrough: [
      'Packing each {"Name","Value"} pair into a dictionary converts the three-item array into {"Name":"..","MarkAsRead":"True","MoveToFolder":"RSS Feeds"}.',
      'Direct lookups like Params.MoveToFolder then stay clean, fast, and immune to future cmdlet parameter ordering changes.'
    ],
    commandTitle: 'KQL Query: Order-Independent Parameters Extraction with mv-apply',
    commandSample: 'OfficeActivity\n| where TimeGenerated >= ago(7d)\n| where Operation in ("New-InboxRule", "Set-InboxRule")\n| extend ParamArr = parse_json(Parameters)\n| mv-apply p = ParamArr on (\n    summarize Params = make_bag(pack(tostring(p.Name), tostring(p.Value)))\n)\n| extend RuleName = tostring(Params.Name), MoveToFolder = tostring(Params.MoveToFolder), ForwardTo = tostring(Params.ForwardTo), MarkAsRead = tostring(Params.MarkAsRead)\n| where isnotempty(ForwardTo) or MoveToFolder has_any ("RSS", "Conversation History", "Deleted Items", "Junk")\n| project TimeGenerated, UserId, ClientIP, Operation, RuleName, MoveToFolder, ForwardTo, MarkAsRead',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserId                         Operation     RuleName MoveToFolder MarkAsRead\n------------------------------ ------------- -------- ------------ ----------\nap.clerk@contoso-demo.invalid  New-InboxRule ..       RSS Feeds    True',
    triageSteps: [
      'Filter Operation before running parse_json and mv-apply so JSON parsing runs only on relevant records.',
      'Build order-independent bags using make_bag(pack(Name, Value)) rather than hardcoding array positions.',
      'Alert on sensitive rule keys such as ForwardTo, RedirectTo, DeleteMessage, and stealth MoveToFolder targets.',
      'Verify identical flattening offline by dropping exported CSVs into AuditVane (triggers AV-001 and AV-008 automatically).'
    ],
    verificationChecklist: [
      'Query handles empty or malformed Parameters arrays cleanly without runtime nulls.',
      'Extracted keys work identically regardless of whether rules were created via OWA or PowerShell.',
      'No hardcoded numeric array indices remain in production analytic rules.'
    ],
    pitfalls: [
      'make_bag enforces a default key count limit (1048576 bytes / key limits) and fails silently if non-scalar names are blank; guard empty p.Name entries when applying across custom apps.',
      'Remember that OWA rule edits sometimes log UpdateInboxRules with an escaped JSON string nested inside OperationProperties.RuleActions—requiring a second parse_json() call.'
    ],
    faqs: [
      { q: 'Why use mv-apply instead of mv-expand?', a: 'mv-apply keeps each event isolated inside its own subquery scope so summarize make_bag() returns one tidy flattened row per original event.' },
      { q: 'Does parse_json work on CloudAppEvents RawEventData?', a: 'Yes—replace Parameters with parse_json(RawEventData).Parameters to reuse the exact same flattening pattern inside Defender XDR.' },
      { q: 'Can I avoid writing KQL during urgent triage?', a: 'Yes, AuditVane automatically detects and flattens Name/Value arrays inside Purview CSV exports locally in your browser.' }
    ],
    relatedSlugs: ['kql-stealth-inboxrule-regex-detection', 'defender-cloudappevents-m365-hunting-kql', 'sentinel-signinlogs-mv-expand-kql-guide']
  },
  {
    slug: 'sentinel-behavioranalytics-ueba-kql',
    layoutVariant: 'playbook',
    seoTitle: 'BehaviorAnalytics UEBA Anomaly Hunting KQL',
    title: 'UEBA Anomaly Triage in Sentinel BehaviorAnalytics with KQL Queries',
    description: 'Use Microsoft Sentinel BehaviorAnalytics UEBA telemetry to spot first-time ISP logins, rare actions, and elevated InvestigationPriority scores.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'BehaviorAnalytics UEBA KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Microsoft Sentinel BehaviorAnalytics enriches raw identity and cloud logs with peer-group baselines inside UsersInsights, DevicesInsights, and ActivityInsights, scoring unusual events via InvestigationPriority (0-10). Filtering InvestigationPriority >= 5 alongside boolean insight flags like FirstTimeConnectionFromCountry surfaces compromised VIPs and insider drift with dramatically less manual baselining.',
    intro: [
      'Static threshold rules struggle when employees travel, change projects, or use SaaS tools inconsistently. Sentinel UEBA bridges that gap by learning each user and peer-group baseline continuously and emitting enriched BehaviorAnalytics records.',
      'Instead of building dozens of bespoke 30-day lookback joins, analysts can query BehaviorAnalytics directly to isolate actions never previously performed by the user, their peers, or the entire tenant.'
    ],
    deepDive: [
      'InvestigationPriority ranges from 0 (routine) to 10 (highly anomalous relative to historical peer baselines). Note that high InvestigationPriority does not automatically equal maliciousness—it quantifies statistical rarity, making it ideal as a triage ranker or fusion signal paired with ActionType.',
      'Unpack UsersInsights and ActivityInsights JSON objects to extract human-readable evidence tags such as IsNewAccount, FirstTimeISP, or FirstTimeActionPerformedInTenant for fast SOC handoff context.'
    ],
    scenario: [
      'A senior engineer at contoso-demo.invalid suddenly connects from a new country and ISP at 02:40 UTC and runs a privileged admin operation never seen in the tenant. BehaviorAnalytics scores InvestigationPriority 8 with ActivityInsights flagging FirstTimeUserPerformedAction, putting the event at the top of morning triage.'
    ],
    fieldTable: [
      ['InvestigationPriority', 'UEBA anomaly score from 0 (normal) to 10 (rare)', 'Rank >= 5 to focus hunting queues efficiently'],
      ['ActivityInsights', 'JSON flags for rare actions, ISPs, and locations', 'FirstTimeConnectionFromCountry exposes novel access'],
      ['UsersInsights', 'Blast-radius flags (IsAdmin, BlastRadius, VIP)', 'Elevates priority on high-privilege identities'],
      ['SourceIPAddress / SourceIPLocation', 'Enriched egress network metadata', 'Correlates directly to Entra SigninLogs'],
      ['ActionType / EventSource', 'Underlying operation and telemetry source', 'Shows whether alert reflects Auth, AD, or M365']
    ],
    comparisonTitle: 'BehaviorAnalytics vs. Raw SigninLogs Hunting',
    comparisonHeaders: ['Capability', 'Raw SigninLogs / OfficeActivity', 'BehaviorAnalytics (UEBA)'],
    comparisonRows: [
      ['Peer-Group Baselines', 'Manual KQL 30-day joins required', 'Built-in UsersInsights & ActivityInsights'],
      ['Privilege Context', 'Requires external Watchlist lookup', 'Pre-enriched blast-radius and role indicators'],
      ['Noise Reduction', 'Manual allowlists & thresholds', 'Pre-scored InvestigationPriority (0-10)']
    ],
    jsonTitle: 'Representative BehaviorAnalytics Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-14T02:40:15Z",\n  "UserPrincipalName": "sr.eng@contoso-demo.invalid",\n  "EventSource": "Azure Active Directory",\n  "ActionType": "Add member to role",\n  "SourceIPAddress": "198.51.100.18",\n  "SourceIPLocation": "NL",\n  "InvestigationPriority": 8,\n  "ActivityInsights": { "FirstTimeActionPerformedInTenant": true, "FirstTimeConnectionFromCountry": true },\n  "UsersInsights": { "BlastRadius": "High" }\n}',
    jsonWalkthrough: [
      'Two simultaneous FirstTime flags combined with BlastRadius High and an InvestigationPriority of 8 distinguish this single event cleanly from thousands of normal daily sign-ins.',
      'Even if the actor authenticated with valid credentials, the statistical deviation ensures SOC review happens promptly.'
    ],
    commandTitle: 'KQL Query: High-Priority UEBA Anomalies with Enriched Context',
    commandSample: 'BehaviorAnalytics\n| where TimeGenerated >= ago(7d)\n| where InvestigationPriority >= 5\n| extend NewCountry = tostring(ActivityInsights.FirstTimeConnectionFromCountry), NewAction = tostring(ActivityInsights.FirstTimeActionPerformedInTenant), BlastRadius = tostring(UsersInsights.BlastRadius)\n| project TimeGenerated, UserPrincipalName, EventSource, ActionType, SourceIPAddress, SourceIPLocation, InvestigationPriority, BlastRadius, NewCountry, NewAction\n| order by InvestigationPriority desc, TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserPrincipalName           ActionType          SourceIPLocation InvestigationPriority BlastRadius NewCountry\n--------------------------- ------------------- ---------------- --------------------- ----------- ----------\nsr.eng@contoso-demo.invalid Add member to role  NL               8                     High        true',
    triageSteps: [
      'Run the InvestigationPriority >= 5 query daily and prioritize rows marked BlastRadius High.',
      'Validate whether flagged FirstTime locations reflect approved business travel or VPN routing.',
      'Pivot on UserPrincipalName and SourceIPAddress into SigninLogs and OfficeActivity to inspect surrounding activity.',
      'Review AuditVane offline exports for matching AV-009 multi-country hops and AV-011 role edits.'
    ],
    verificationChecklist: [
      'Sentinel UEBA data sources (Entra, AuditLogs, OfficeActivity) remain enabled and ingesting smoothly.',
      'High-priority anomalies are triaged against verified change requests or travel records.',
      'Users confirmed compromised undergo password reset, session revocation, and MFA audit.'
    ],
    pitfalls: [
      'Brand-new tenants or freshly onboarded departments lack baseline history for the first few weeks, causing elevated InvestigationPriority scores on normal onboarding tasks.',
      'Note that BehaviorAnalytics is billed inside Sentinel only when UEBA entity behavior features are turned on, though it summarizes existing sources.'
    ],
    faqs: [
      { q: 'Does InvestigationPriority 10 guarantee a breach?', a: 'No, it signals extreme statistical rarity relative to prior peer behavior; always corroborate with underlying raw SigninLogs, OfficeActivity, or AuditLogs.' },
      { q: 'Can BehaviorAnalytics combine on-prem AD and Entra ID?', a: 'Yes, when Sentinel ingests both Defender/Windows security logs and Entra ID/OfficeActivity telemetry.' },
      { q: 'How does BehaviorAnalytics differ from Sentinel Anomalies?', a: 'BehaviorAnalytics focuses on user/entity behavioral baselines and scores, while Anomalies contains ML-driven rule outputs across broader log sources.' }
    ],
    relatedSlugs: ['sentinel-anomalies-table-hunting-kql', 'defender-behaviorinfo-entities-hunting', 'sentinel-watchlists-vip-asn-triage']
  },
  {
    slug: 'sentinel-anomalies-table-hunting-kql',
    layoutVariant: 'hunting',
    seoTitle: 'Anomalies Table Threat Hunting in Sentinel',
    title: 'Proactive Threat Hunting in the Microsoft Sentinel Anomalies Table KQL',
    description: 'Query Microsoft Sentinel ML-driven Anomalies table records, tune RuleStatus flighting, and enrich detections using Entities and Score in KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Sentinel Anomalies table KQL',
    mitreId: 'TA0006',
    relatedRules: ['AV-006', 'AV-009', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'The Microsoft Sentinel Anomalies table stores low-noise machine-learning findings generated by customizable anomaly rules—spanning anomalous SigninLogs velocity, unusual SharePoint downloads, and odd network volumes—without creating alert-queue noise. Filter RuleName, Score, and RuleStatus alongside Entities to stack multiple ML signals per user or correlate them inside higher-confidence scheduled analytic rules.',
    intro: [
      'Sentinel administrators often wonder why enabling Anomaly rules produces zero incidents in the SOC queue. By design, anomaly rules act as silent force multipliers writing to the Anomalies table so engineers can correlate weak ML outliers safely.',
      'Stacking two or more distinct Anomalies rows on the same UserPrincipalName or SourceIpAddress surfaces emerging attacks early while keeping alert fatigue near zero.'
    ],
    deepDive: [
      'Sentinel allows running modified anomaly rules in Flighting mode alongside Production mode (tracked via RuleStatus). Filtering RuleStatus == "Production" avoids mixing experimental tuned thresholds into active SOC triage reports.',
      'The AnomalyDetails JSON column explains why the ML engine flagged the row—exposing observed value versus baseline value so analysts evaluate significance transparently rather than trusting a black-box score.'
    ],
    scenario: [
      'Over 24 hours at contoso-demo.invalid, Sentinel logs two quiet ML rows for hr.ops@contoso-demo.invalid: an anomalous login location from 192.0.2.99 and an unusual OfficeActivity download burst. Querying Anomalies reveals both tied to the same account, catching silent data collection before any standalone high alert fired.'
    ],
    fieldTable: [
      ['RuleName', 'Name of the Sentinel ML anomaly template', 'Cluster distinct RuleNames per user for conviction'],
      ['Score', 'Numeric anomaly confidence score', 'Rank outliers above peer baseline scores'],
      ['RuleStatus', 'Production vs. Flighting evaluation state', 'Exclude Flighting duplicates from SOC metrics'],
      ['UserPrincipalName / SourceIpAddress', 'Extracted identity and egress indicators', 'Primary pivot keys to raw Sentinel logs'],
      ['AnomalyDetails', 'JSON breakdown of observed vs. expected metric', 'Explains exact statistical deviation transparently']
    ],
    comparisonTitle: 'Sentinel Anomalies vs. Scheduled Analytic Alerts',
    comparisonHeaders: ['Characteristic', 'Anomalies Table', 'SecurityAlert / Incident'],
    comparisonRows: [
      ['Queue Impact', 'Silent log table (zero alert fatigue)', 'Generates triage ticket in SOC queue'],
      ['Rule Tuning', 'Built-in Flighting A/B preview mode', 'Scheduled KQL edits go live directly'],
      ['Best Role', 'Signal stacking, enrichment & hunting', 'Actionable confirmed paging triggers']
    ],
    jsonTitle: 'Representative Sentinel Anomalies Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-14T16:10:00Z",\n  "RuleName": "Anomalous Sign-in location by user account",\n  "RuleStatus": "Production",\n  "Score": 0.85,\n  "UserPrincipalName": "hr.ops@contoso-demo.invalid",\n  "SourceIpAddress": "192.0.2.99",\n  "Tactics": "InitialAccess",\n  "AnomalyDetails": { "ObservedValue": "RO", "Baseline": "US" }\n}',
    jsonWalkthrough: [
      'Score 0.85 paired with AnomalyDetails comparing ObservedValue RO to Baseline US lets responders verify risk instantaneously.',
      'Stacking distinct RuleNames on hr.ops@contoso-demo.invalid eliminates the noise inherent to isolated location outliers.'
    ],
    commandTitle: 'KQL Query: Multi-Rule Anomaly Stacking per User',
    commandSample: 'Anomalies\n| where TimeGenerated >= ago(7d)\n| where RuleStatus == "Production"\n| summarize RuleCount = dcount(RuleName), TotalHits = count(), AvgScore = round(avg(Score), 2), Rules = make_set(RuleName, 10), IPs = make_set(SourceIpAddress, 5) by UserPrincipalName\n| where RuleCount >= 2\n| order by RuleCount desc, AvgScore desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserPrincipalName           RuleCount TotalHits AvgScore Rules\n--------------------------- --------- --------- -------- -------------------------------------------\nhr.ops@contoso-demo.invalid 2         3         0.81     ["Anomalous Sign-in location","Unusual DL"]',
    triageSteps: [
      'Run the Production anomaly stacking query daily to identify accounts firing two or more distinct ML templates.',
      'Inspect AnomalyDetails JSON to verify statistical magnitude before pulling raw logs.',
      'Correlate matched UserPrincipalName and SourceIpAddress with SigninLogs and OfficeActivity.',
      'Audit suspicious users offline in AuditVane to surface concrete inbox rules, shares, or risky sign-in codes.'
    ],
    verificationChecklist: [
      'Duplicate Flighting rules are cleaned up or promoted to Production after validation.',
      'Confirmed multi-anomaly chains inform new scheduled correlation rules.',
      'No anomalous users remain active with unverified MFA or external forwarding.'
    ],
    pitfalls: [
      'Anomalies rows appear free of charge in Sentinel analytics logs only for built-in anomaly rules; still inspect Entities parsing carefully since schema varies slightly by rule.',
      'Remember that Anomalies is never directly an incident—always build a scheduled analytic rule or hunt workbook if you want automated SOC escalation.'
    ],
    faqs: [
      { q: 'Why do I see both Flighting and Production rows?', a: 'When testing a customized anomaly rule in Sentinel, Flighting runs side-by-side so you can compare false positives before replacing Production.' },
      { q: 'Can Anomalies integrate with Sentinel Fusion?', a: 'Yes, Sentinel Fusion automatically ingests high-value signals from Anomalies to correlate multi-stage attacks silently.' },
      { q: 'Are Defender XDR BehaviorInfo and Sentinel Anomalies identical?', a: 'No. BehaviorInfo is generated natively inside Defender XDR, while Anomalies runs inside Microsoft Sentinel over workspace log tables.' }
    ],
    relatedSlugs: ['sentinel-behavioranalytics-ueba-kql', 'defender-behaviorinfo-entities-hunting', 'kql-series-decompose-anomalies-m365']
  },
  {
    slug: 'sentinel-securityincident-soc-kpis-kql',
    layoutVariant: 'reference',
    seoTitle: 'SecurityAlert & SecurityIncident SOC KPIs KQL',
    title: 'Measuring SOC MTTA, MTTR, and Noise in SecurityIncident with KQL',
    description: 'Calculate true SOC mean time to acknowledge, resolve, and false-positive rates in Sentinel SecurityIncident and SecurityAlert using arg_max KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'SecurityIncident MTTA MTTR KQL',
    mitreId: 'TA0006',
    relatedRules: ['AV-006', 'AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Microsoft Sentinel SecurityIncident writes a new append-only row on every status, owner, or severity update, so naive counts massively inflate incident metrics. Always deduplicate by IncidentNumber using summarize arg_max(TimeGenerated, *) before calculating Mean Time to Acknowledge (MTTA), Mean Time to Resolve (MTTR), True Positive ratios, and alert-to-incident compression via joined SecurityAlert records.',
    intro: [
      'SOC leaders depend on accurate response-time metrics to justify staffing, tune noisy rules, and validate cyber-insurance SLAs. Yet raw queries against SecurityIncident frequently double- or triple-count incidents because every owner assignment or comment generates a fresh log row.',
      'Deduplicating state history cleanly with arg_max turns SecurityIncident and SecurityAlert into reliable operational reporting tables free of dashboard distortion.'
    ],
    deepDive: [
      'Notice the difference between CreatedTime, FirstModifiedTime, and ClosedTime. MTTA relies on FirstModifiedTime minus CreatedTime (where an analyst or automation changed status from New to Active), while MTTR measures ClosedTime minus CreatedTime on Closed incidents.',
      'Separating Classification values (TruePositive, BenignPositive, FalsePositive) per analytic rule highlights exactly which Microsoft 365 detections burn analyst time without yielding genuine compromises.'
    ],
    scenario: [
      'A SOC manager at contoso-demo.invalid notices weekly reports claiming 180 closed incidents when only 62 occurred. Applying summarize arg_max(TimeGenerated, *) by IncidentNumber eliminates update duplicates immediately, revealing true MTTR of 44 minutes and pinpointing two noisy rules generating 60 percent of FalsePositive closures.'
    ],
    fieldTable: [
      ['IncidentNumber', 'Unique sequential incident identifier', 'Deduplicate strictly with arg_max before counting'],
      ['CreatedTime / FirstModifiedTime', 'Creation and initial triage timestamps', 'Difference estimates MTTA (acknowledge speed)'],
      ['ClosedTime / Status', 'Final closure time and lifecycle status', 'ClosedTime - CreatedTime measures MTTR'],
      ['Classification', 'TruePositive, BenignPositive, FalsePositive, Undetermined', 'Drives analytic rule tuning priorities'],
      ['AlertIds', 'Array linking incident to SystemAlertIds in SecurityAlert', 'Measures alert-to-incident grouping efficiency']
    ],
    comparisonTitle: 'Key Sentinel SOC KPI Formulas',
    comparisonHeaders: ['Metric', 'Required Filter', 'Calculation Formula'],
    comparisonRows: [
      ['MTTA (Minutes)', 'FirstModifiedTime > CreatedTime', 'datetime_diff("minute", FirstModifiedTime, CreatedTime)'],
      ['MTTR (Minutes)', 'Status == "Closed" and isnotnull(ClosedTime)', 'datetime_diff("minute", ClosedTime, CreatedTime)'],
      ['True Positive Rate', 'Status == "Closed" with Classification set', '100.0 * countif(Classification == "TruePositive") / count()']
    ],
    jsonTitle: 'Representative Deduplicated SecurityIncident Row',
    jsonSample: '{\n  "IncidentNumber": 4821,\n  "Title": "Multi-stage AiTM credential replay",\n  "Severity": "High",\n  "Status": "Closed",\n  "Classification": "TruePositive",\n  "CreatedTime": "2026-12-15T11:00:00Z",\n  "FirstModifiedTime": "2026-12-15T11:08:00Z",\n  "ClosedTime": "2026-12-15T11:44:00Z",\n  "AlertIds": ["al-001", "al-002", "al-003"]\n}',
    jsonWalkthrough: [
      'Using the latest snapshot row for IncidentNumber 4821 yields exact MTTA of 8 minutes and MTTR of 44 minutes across 3 grouped alerts.',
      'Tracking AlertIds array length exposes whether correlation rules effectively collapse related signals into single incidents.'
    ],
    commandTitle: 'KQL Query: Accurate Weekly MTTA, MTTR & Classification KPIs',
    commandSample: 'SecurityIncident\n| where TimeGenerated >= ago(30d)\n| summarize arg_max(TimeGenerated, *) by IncidentNumber\n| where Status == "Closed" and isnotnull(ClosedTime)\n| extend MTTA_Min = datetime_diff("minute", FirstModifiedTime, CreatedTime)\n| extend MTTR_Min = datetime_diff("minute", ClosedTime, CreatedTime)\n| summarize ClosedCount = count(), AvgMTTA = round(avg(MTTA_Min), 1), AvgMTTR = round(avg(MTTR_Min), 1), TP = countif(Classification == "TruePositive"), FP = countif(Classification == "FalsePositive") by Severity\n| order by ClosedCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'Severity ClosedCount AvgMTTA AvgMTTR TP FP\n-------- ----------- ------- ------- -- --\nHigh     12          7.4     46.2    4  1\nMedium   50          18.1    92.5    6  29',
    triageSteps: [
      'Always begin every SecurityIncident metric query with arg_max(TimeGenerated, *) by IncidentNumber.',
      'Separate automated SOAR triage touches from human analyst acknowledgements if playbooks update FirstModifiedTime instantly.',
      'Join AlertIds to SecurityAlert to rank specific analytic rules by FalsePositive count.',
      'Archive high-severity TruePositive post-mortems alongside AuditVane offline Markdown case summaries.'
    ],
    verificationChecklist: [
      'Incident totals match Sentinel portal Incidents blade counts identically.',
      'Automation-closed benign incidents do not distort human MTTR averages.',
      'Top FalsePositive rules have scheduled tuning tickets assigned.'
    ],
    pitfalls: [
      'Automated Logic Apps that post an enrichment comment within 10 seconds artificially drive FirstModifiedTime and make MTTA appear unrealistically instant unless human-assignment timestamps are tracked.',
      'Filtering TimeGenerated too narrowly can clip the original creation row of long-running multi-week incidents; evaluate CreatedTime across a wider lookback window.'
    ],
    faqs: [
      { q: 'Why does SecurityIncident repeat the same IncidentNumber?', a: 'Log Analytics tables are immutable append-only stores, so every status, owner, tag, or severity edit writes a new complete row.' },
      { q: 'Should I use median or average for MTTR?', a: 'Display both avg() and percentile(MTTR_Min, 50) because a single weekend incident left open 72 hours skews the average heavily.' },
      { q: 'How do I measure noise by rule name?', a: 'Expand RelatedAnalyticRuleIds with mv-expand on deduplicated Closed incidents and aggregate countif(Classification == "FalsePositive").' }
    ],
    relatedSlugs: ['defender-alertinfo-alertevidence-kql', 'kql-summarize-arg-max-m365-hunting', 'defender-air-pending-actions-triage']
  },
  {
    slug: 'defender-emailevents-spf-dkim-dmarc-kql',
    layoutVariant: 'walkthrough',
    seoTitle: 'EmailEvents SPF DKIM DMARC Header KQL',
    title: 'Auditing SPF, DKIM, and DMARC AuthenticationDetails in EmailEvents KQL',
    description: 'Parse AuthenticationDetails JSON inside Defender XDR EmailEvents to detect spoofing, unaligned DMARC failures, and weak third-party senders.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'EmailEvents SPF DKIM DMARC KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Defender XDR EmailEvents records SPF, DKIM, DMARC, and composite authentication (CompAuth) verdicts inside the AuthenticationDetails JSON column for every inbound email. Parsing AuthenticationDetails via parse_json reveals spoofing attempts delivered via overly permissive policies, misconfigured SaaS relays prior to DMARC reject rollout, and unauthorized IPv4 sources claiming your own domain.',
    intro: [
      'Moving a corporate domain to DMARC p=reject without breaking legitimate billing, HR, or marketing senders requires hard telemetry. Guessing which third-party services still fail SPF or DKIM leads to either painful mail outages or prolonged spoofing exposure.',
      'Querying AuthenticationDetails in EmailEvents gives mail administrators instant sender-by-sender visibility directly inside Defender XDR—both for pre-reject readiness and live spoofing detection.'
    ],
    deepDive: [
      'CompAuth summarizes Microsoft Defender overall spoof verdict (pass, fail, softpass, none) combining SPF, DKIM, DMARC, and internal override logic. Watch specifically for CompAuth == "fail" combined with DeliveryLocation == "Inbox/Folder", which immediately flags unsafe allow-list overrides bypassing authentication protection.',
      'Pay special attention to SenderFromDomain matching your own corporate domains on EmailDirection == "Inbound": genuine external relays sending on your behalf should achieve aligned DKIM or SPF pass consistently.'
    ],
    scenario: [
      'Before enforcing DMARC p=reject at contoso-demo.invalid, an engineer parses AuthenticationDetails across 30 days of EmailEvents. The query isolates 1 legacy ticketing relay at 203.0.113.71 passing SPF unaligned and 1 spoof campaign from 198.51.100.33 failing all three checks yet entering Inbox via an old IP allow rule.'
    ],
    fieldTable: [
      ['AuthenticationDetails', 'JSON string containing SPF, DKIM, DMARC, CompAuth verdicts', 'Parse with parse_json() to inspect sub-fields'],
      ['CompAuth', 'Composite spoof determination by Defender', 'fail + Inbox delivery signals bypass or override'],
      ['DMARC', 'Domain alignment and policy evaluation result', 'fail indicates unaligned or forged Header From'],
      ['SPF / DKIM', 'IP authorization and cryptographic signature check', 'Identify failing SaaS vendors before p=reject'],
      ['SenderIPv4 / SenderFromDomain', 'Source MTA IP and claimed sender domain', 'Map legitimate relays vs. rogue spoofers']
    ],
    comparisonTitle: 'Interpreting EmailEvents AuthenticationDetails Verdicts',
    comparisonHeaders: ['Verdict Combination', 'Likely Explanation', 'Action Required'],
    comparisonRows: [
      ['SPF=pass, DKIM=pass, DMARC=pass', 'Properly authenticated legitimate sender', 'Safe baseline'],
      ['SPF=fail, DKIM=pass, DMARC=pass', 'Forwarded mail preserving DKIM signature', 'Normal mail forwarding behavior'],
      ['DMARC=fail + CompAuth=fail in Inbox', 'Spoofed message bypassed blocking rule', 'Inspect Tenant Allow/Block & transport rules']
    ],
    jsonTitle: 'Representative AuthenticationDetails Payload',
    jsonSample: '{\n  "Timestamp": "2026-12-15T14:20:09Z",\n  "SenderFromDomain": "contoso-demo.invalid",\n  "SenderIPv4": "198.51.100.33",\n  "DeliveryLocation": "Inbox/Folder",\n  "AuthenticationDetails": { "SPF": "fail", "DKIM": "none", "DMARC": "fail", "CompAuth": "fail" }\n}',
    jsonWalkthrough: [
      'Every authentication check failed on an inbound message claiming contoso-demo.invalid, yet DeliveryLocation remained Inbox/Folder—classic proof of an unsafe mail-flow bypass rule or permissive anti-spoof setting.',
      'Checking SenderIPv4 198.51.100.33 isolates the exact rogue relay for blocking and override cleanup.'
    ],
    commandTitle: 'KQL Query: DMARC/CompAuth Failures Delivered to User Inboxes',
    commandSample: 'EmailEvents\n| where Timestamp >= ago(14d) and EmailDirection == "Inbound"\n| extend Auth = parse_json(AuthenticationDetails)\n| extend SPF = tostring(Auth.SPF), DKIM = tostring(Auth.DKIM), DMARC = tostring(Auth.DMARC), CompAuth = tostring(Auth.CompAuth)\n| where DMARC == "fail" or CompAuth == "fail"\n| where DeliveryLocation == "Inbox/Folder"\n| summarize MsgCount = count(), Subjects = make_set(Subject, 5) by SenderFromDomain, SenderIPv4, SPF, DKIM, DMARC, CompAuth\n| order by MsgCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'SenderFromDomain      SenderIPv4     SPF  DKIM DMARC CompAuth MsgCount\n--------------------- -------------- ---- ---- ----- -------- --------\ncontoso-demo.invalid  198.51.100.33  fail none fail  fail     9',
    triageSteps: [
      'Execute the AuthenticationDetails failure query across 14 to 30 days to uncover every Inbox-delivered auth failure.',
      'Separate legitimate forwarded mail (DKIM pass) from unauthenticated self-spoofing (all fail).',
      'Remove overly broad Exchange transport bypass rules or legacy IP allowlists letting CompAuth failures through.',
      'Verify compromised sender or recipient mail rules offline in AuditVane (AV-001/AV-008) when BEC is suspected.'
    ],
    verificationChecklist: [
      'Zero CompAuth == "fail" messages enter Inbox folders via unreviewed allow rules.',
      'All approved third-party SaaS senders emit aligned DKIM signatures consistently.',
      'DMARC policy progresses cleanly from monitoring toward quarantine and reject enforcement.'
    ],
    pitfalls: [
      'Legitimate mailing lists and auto-forwarders frequently break SPF while preserving valid DKIM signatures; evaluate DMARC and CompAuth jointly before blocking a relay.',
      'AuthenticationDetails captures inbound hop verification; intra-org messages carry different internal trust verdicts and should be excluded.'
    ],
    faqs: [
      { q: 'Why did a message fail DMARC yet still land in the Inbox?', a: 'Either the sender domain DMARC record uses p=none, or an Exchange transport rule / TABL allow entry overrode Defender anti-spoof handling.' },
      { q: 'What is CompAuth in Defender for Office 365?', a: 'CompAuth (Composite Authentication) blends SPF, DKIM, DMARC, and Microsoft implicit-auth intelligence into one pass/fail spoof verdict.' },
      { q: 'Can this query validate readiness for DMARC reject?', a: 'Yes, filter SenderFromDomain to your own corporate domains and review every failing SenderIPv4 before switching DNS to p=reject.' }
    ],
    relatedSlugs: ['defender-emailevents-phishing-bec-kql', 'defender-tabl-allow-block-list-auditing', 'defender-quarantine-release-audit-kql']
  },
  {
    slug: 'defender-quarantine-release-audit-kql',
    layoutVariant: 'playbook',
    seoTitle: 'Defender Quarantine Release Audit KQL',
    title: 'Auditing Risky Quarantine Releases in Defender XDR with KQL Queries',
    description: 'Detect unauthorized user or admin releases of Phish and Malware emails from Microsoft 365 Quarantine using EmailPostDeliveryEvents and CloudAppEvents.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Defender quarantine release KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-006', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'When an employee or helpdesk admin releases a quarantined message back into an Inbox, Exchange records audit entries in CloudAppEvents/OfficeActivity (ReleaseQuarantineMessage) and updates message state in Defender email tables. Correlating release actors with ThreatTypes reveals dangerous policy misconfigurations allowing Phish or Malware self-release before credential theft ensues.',
    intro: [
      'Quarantine protects users only while malicious mail stays inside it. Misconfigured quarantine policies granting self-release privileges—or hurried helpdesk staff clicking Release on urgent executive requests—reintroduce blocked lures directly back into production inboxes.',
      'Auditing quarantine release actions proactively catches high-risk releases fast enough to verify whether any recipient clicked links or entered credentials.'
    ],
    deepDive: [
      'Microsoft Defender quarantine policies distinguish user notification-only, request-release (admin approval), and direct self-release. High-confidence Phish and Malware should never allow end-user self-release.',
      'Pairing CloudAppEvents (ActionType == "ReleaseQuarantineMessage" or Purview equivalent) with EmailEvents ThreatTypes separates benign newsletter false positives from released credential phish or malicious attachments.'
    ],
    scenario: [
      'An operations manager at contoso-demo.invalid asks helpdesk to release a quarantined freight invoice. CloudAppEvents flags ReleaseQuarantineMessage tied to ThreatTypes == "Phish" from sender billing@demo-freight.invalid, letting SOC immediately pull the message back and verify zero clicks in UrlClickEvents.'
    ],
    fieldTable: [
      ['ActionType / Operation', 'ReleaseQuarantineMessage or DeleteQuarantineMessage', 'Confirms manual bypass of initial quarantine hold'],
      ['AccountDisplayName / UserId', 'Helpdesk or user identity releasing the email', 'Spotted spikes highlight training or policy gaps'],
      ['RawEventData / Parameters', 'Contains NetworkMessageId or message identity', 'Links released item back to EmailEvents verdict'],
      ['ThreatTypes', 'Original verdict (Phish, Malware, HighConfPhish)', 'Released Phish or Malware warrants urgent review'],
      ['RecipientEmailAddress', 'Target mailbox receiving released mail', 'Pivot immediately into UrlClickEvents for clicks']
    ],
    comparisonTitle: 'Quarantine Release Governance Review',
    comparisonHeaders: ['Category Released', 'Acceptable Policy', 'Risk Signal'],
    comparisonRows: [
      ['Bulk / Normal Spam', 'Self-release permitted by user', 'Rare incident impact'],
      ['Phish / Impersonation', 'SOC/Admin review required before release', 'Any user self-release or unverified rush release'],
      ['Malware / HighConfPhish', 'Admin-only restricted release policy', 'Any release bypassing sandbox review']
    ],
    jsonTitle: 'Representative Quarantine Release Audit Payload',
    jsonSample: '{\n  "Timestamp": "2026-12-16T11:12:40Z",\n  "Application": "Microsoft Exchange Online",\n  "ActionType": "ReleaseQuarantineMessage",\n  "AccountDisplayName": "Helpdesk Agent",\n  "IPAddress": "192.0.2.50",\n  "RawEventData": { "Operation": "ReleaseQuarantineMessage", "Identity": "f4c1a902-7b31-4e92-8d10-001122334455" }\n}',
    jsonWalkthrough: [
      'Linking RawEventData Identity back to EmailEvents confirms the exact ThreatTypes and original sender before assuming the release was harmless.',
      'Tracking which operators release Phish repeatedly guides targeted security awareness coaching and stricter RBAC separation.'
    ],
    commandTitle: 'KQL Query: Auditing Quarantine Releases Against Threat Verdicts',
    commandSample: 'CloudAppEvents\n| where Timestamp >= ago(14d)\n| where ActionType has "Quarantine" and ActionType has "Release"\n| extend Raw = parse_json(RawEventData)\n| project ReleaseTime = Timestamp, ReleasedBy = AccountDisplayName, ReleaseIP = IPAddress, ActionType, Raw\n| join kind=leftouter (\n    EmailPostDeliveryEvents\n    | where Timestamp >= ago(14d)\n    | project NetworkMessageId, RecipientEmailAddress, ThreatTypes, DetectionMethods\n) on $left.Raw.Identity == $right.NetworkMessageId\n| order by ReleaseTime desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'ReleaseTime          ReleasedBy      ActionType                ThreatTypes\n-------------------- --------------- ------------------------- -----------\n2026-12-16T11:12:40Z Helpdesk Agent  ReleaseQuarantineMessage  Phish',
    triageSteps: [
      'Run the quarantine release audit weekly and prioritize any released Phish, HighConfPhish, or Malware messages.',
      'Check UrlClickEvents and EmailAttachmentInfo for affected recipients to confirm whether lures were opened.',
      'Soft-delete confirmed malicious released copies immediately via Threat Explorer.',
      'Audit recipient UAL exports in AuditVane if a released phish was clicked or bypassed warnings.'
    ],
    verificationChecklist: [
      'Quarantine policies block user self-release for Phish, HighConfPhish, and Malware categories.',
      'Helpdesk roles require secondary SOC escalation prior to releasing impersonation holds.',
      'Zero unreviewed released Malware or Phish emails remain accessible in user mailboxes.'
    ],
    pitfalls: [
      'Quarantine event schemas vary slightly across Exchange versions (Identity formats can differ from NetworkMessageId); fallback to Subject and Recipient matching inside RawEventData if joins return blanks.',
      'Legitimate false-positive submissions to Microsoft often accompany admin releases—annotate approved tickets to avoid repeat triage.'
    ],
    faqs: [
      { q: 'Should regular users ever self-release High Confidence Phish?', a: 'No, Microsoft recommends restricting High Confidence Phish and Malware strictly to admin-only quarantine policies with notification disabled or tightly gated.' },
      { q: 'Where else do quarantine release actions appear?', a: 'Exchange Online writes the same operations into Purview Unified Audit Logs (OfficeActivity), accessible offline inside AuditVane.' },
      { q: 'Can released emails trigger ZAP again later?', a: 'Admins can apply a Tenant Allow/Block override or submit false positives to Microsoft; otherwise updated verdicts may re-quarantine the message.' }
    ],
    relatedSlugs: ['defender-tabl-allow-block-list-auditing', 'defender-emailpostdeliveryevents-zap-kql', 'defender-emailevents-spf-dkim-dmarc-kql']
  },
  {
    slug: 'defender-tabl-allow-block-list-auditing',
    layoutVariant: 'hunting',
    seoTitle: 'Tenant Allow Block List (TABL) Auditing KQL',
    title: 'Auditing Tenant Allow/Block List Changes and Overrides with KQL',
    description: 'Detect risky Tenant Allow/Block List additions, overly broad domain allows, and Defender bypasses using CloudAppEvents and OfficeActivity KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Tenant Allow Block List audit KQL',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'The Microsoft Defender Tenant Allow/Block List (TABL) overrides built-in email filtering for domains, senders, URLs, and file hashes. Monitoring TABL cmdlets (New-TenantAllowBlockListItems, Set-TenantAllowBlockListItems) in CloudAppEvents or OfficeActivity catches accidental broad allows—or malicious admin tampering that whitelists phishing domains and disables inbound protection silently.',
    intro: [
      'A compromised Exchange Admin or over-eager IT technician adding a broad domain entry to the Tenant Allow/Block List can effectively blind Defender for Office 365 against entire phishing campaigns. Worse, attackers who gain tenant admin access sometimes add allow entries explicitly to guarantee delivery of follow-on payloads.',
      'Auditing TABL mutations alongside email delivery logs ensures every bypass entry has documented business justification, narrow scope, and an automatic expiration date.'
    ],
    deepDive: [
      'Entries in TABL support Action values of Allow or Block alongside ExpirationDate and ListType (Sender, Url, FileHash, SpoofedSender). Prioritize Allow entries carrying extended expiration dates or broad root domains (rather than exact single URLs or hashes).',
      'Combine TABL audit alerts with EmailEvents DetectionMethods checks showing "Tenant Allow/Block List" to measure exactly how many bypassed messages entered user inboxes after each change.'
    ],
    scenario: [
      'An administrator account at contoso-demo.invalid adds an Allow entry for demo-partner.invalid lasting 90 days after a ticket complaint. Auditing New-TenantAllowBlockListItems flags the entry immediately; reviewing EmailEvents shows 6 unauthenticated spoofs slipping past CompAuth within 24 hours, prompting immediate rollback and MFA check.'
    ],
    fieldTable: [
      ['Operation / ActionType', 'New-TenantAllowBlockListItems or Set/Remove variants', 'Flags every modification to Defender override lists'],
      ['ListType', 'Sender, Url, FileHash, or SpoofedSender', 'Allow on Sender or Url carries highest bypass risk'],
      ['Action', 'Allow vs. Block verdict override', 'Focus alerts strictly on new Allow additions'],
      ['ExpirationDate', 'Auto-expiry timestamp on override rule', 'Permanent or 90+ day allows accumulate blind spots'],
      ['DetectionMethods (EmailEvents)', 'Shows override reason on delivered messages', 'Quantifies real inbox exposure caused by each allow']
    ],
    comparisonTitle: 'Safe TABL Hygiene vs. Risky Override Patterns',
    comparisonHeaders: ['Setting', 'Recommended Practice', 'High-Risk Configuration'],
    comparisonRows: [
      ['Allow Expiration', 'Short window (1-30 days) with false-positive report', 'Never expire / indefinite domain allow'],
      ['Scope Granularity', 'Exact false-positive URL or file hash', 'Wildcard or broad popular cloud/email domain'],
      ['Change Approval', 'Documented ticket & SOC review', 'Unapproved direct addition during off-hours']
    ],
    jsonTitle: 'Representative TABL Modification Payload',
    jsonSample: '{\n  "Timestamp": "2026-12-17T07:55:10Z",\n  "Application": "Microsoft Exchange Online",\n  "ActionType": "New-TenantAllowBlockListItems",\n  "AccountDisplayName": "Exchange Admin",\n  "RawEventData": { "Parameters": [{ "Name": "ListType", "Value": "Sender" }, { "Name": "Action", "Value": "Allow" }, { "Name": "Entries", "Value": "demo-partner.invalid" }] }\n}',
    jsonWalkthrough: [
      'Allowing an entire domain under ListType Sender bypasses filtering even if the external partner itself gets compromised later.',
      'Monitoring New-TenantAllowBlockListItems alongside Action == "Allow" surfaces every defense-impairing override in real time.'
    ],
    commandTitle: 'KQL Query: Auditing New Tenant Allow/Block List Allow Overrides',
    commandSample: 'OfficeActivity\n| where TimeGenerated >= ago(30d)\n| where Operation in ("New-TenantAllowBlockListItems", "Set-TenantAllowBlockListItems", "Remove-TenantAllowBlockListItems")\n| extend ParamArr = parse_json(Parameters)\n| mv-apply p = ParamArr on (\n    summarize Bag = make_bag(pack(tostring(p.Name), tostring(p.Value)))\n)\n| where tostring(Bag.Action) == "Allow" or Operation has "Remove"\n| project TimeGenerated, UserId, ClientIP, Operation, ListType = tostring(Bag.ListType), Action = tostring(Bag.Action), Entries = tostring(Bag.Entries)\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserId                         Operation                     ListType Action Entries\n------------------------------ ----------------------------- -------- ------ --------------------\nexch.admin@contoso-demo.invalid New-TenantAllowBlockListItems Sender   Allow  demo-partner.invalid',
    triageSteps: [
      'Run the TABL audit query weekly and trigger real-time alerts on Action == "Allow" or block-list removals.',
      'Confirm every Allow addition maps to an approved change ticket and false-positive submission to Microsoft.',
      'Query EmailEvents to measure how many delivered emails referenced the newly added override.',
      'Review the admin actor Entra sign-in history in AuditVane (AV-006/AV-011) if an override occurred off-hours.'
    ],
    verificationChecklist: [
      'No permanent indefinite Allow entries exist for high-risk broad sender or free-mail domains.',
      'Expired entries are pruned automatically and spoofed partner domains pass DMARC natively.',
      'Alerting covers both TABL additions and Exchange transport-rule bypasses.'
    ],
    pitfalls: [
      'Avoid alerting indiscriminately on Block additions—SOC teams routinely add IOC blocks during active phishing response, so filter specifically for Allow additions or unexpected removals of Blocks.',
      'Note that Exchange Online Transport Rules (SCL -1) can bypass filtering completely outside TABL; audit both mechanisms together.'
    ],
    faqs: [
      { q: 'Why are indefinite TABL Allows risky?', a: 'If a whitelisted partner or cloud storage domain is later compromised, Defender trusts incoming phishing links and skips protective detonation automatically.' },
      { q: 'Should I use TABL or Microsoft false-positive submissions?', a: 'Submit false positives to Microsoft first so global filtering improves; use short-lived TABL Allows only while Microsoft reviews the submission.' },
      { q: 'Can attackers tamper with TABL for defense evasion?', a: 'Yes—any compromised Exchange or Security Administrator can insert an Allow override or remove existing Block entries to enable payload delivery.' }
    ],
    relatedSlugs: ['defender-quarantine-release-audit-kql', 'defender-emailevents-spf-dkim-dmarc-kql', 'kql-defender-alert-suppression-abuse']
  }
];

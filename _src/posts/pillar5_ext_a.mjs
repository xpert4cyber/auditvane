export const PILLAR_5_EXT_A = [
  {
    slug: 'fileaccessed-sharepoint-onedrive-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'FileAccessed SharePoint & OneDrive Forensics',
    title: 'FileAccessed Audit Forensics for Read-Only SharePoint & OneDrive Recon',
    description: 'Detect silent read-only reconnaissance in SharePoint Online and OneDrive by baselining FileAccessed events, IP anomalies, and cross-site access bursts.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileAccessed SharePoint audit forensics',
    mitreId: 'T1213',
    relatedRules: ['AV-007', 'AV-009', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'FileAccessed records read-only document views inside SharePoint Online and OneDrive under Purview RecordType 6. Although it does not prove raw bytes were saved locally, abnormal FileAccessed spikes across Finance, Legal, or HR sites reveal reconnaissance before download or sharing, especially when correlated with unfamiliar ClientIP addresses, UserAgent strings, and Entra sign-in anomalies.',
    intro: [
      'Not every cloud intruder immediately triggers a bulk FileDownloaded alert. Careful business email compromise operators and departing insiders frequently browse repositories in read-only mode first—reading contract terms, salary bands, board decks, and bank wire instructions straight inside the browser viewer to map high-value folders without tripping download-volume thresholds.',
      'In Microsoft Purview Unified Audit Logs, each read view emits a FileAccessed record under RecordType 6 (SharePointFileOperation). Reviewing those reads chronologically separates harmless workspace browsing from targeted cross-department reconnaissance.'
    ],
    deepDive: [
      'A single FileAccessed entry exposes SiteUrl, SourceRelativeUrl, SourceFileName, ClientIP, UserAgent, and ItemType. Because browser preview panes and background Office integrations also emit read events, analysts should aggregate FileAccessed by distinct SiteUrl, distinct SourceFileName, and hour-of-day rather than chasing single hits. Pairing FileAccessed surges with AuditVane AV-007 search queries and AV-009 geo-velocity highlights turns noisy telemetry into a concise reconnaissance timeline.'
    ],
    scenario: [
      'At 02:18 UTC on a Sunday, compromised session tokens for finance.analyst@contoso-demo.invalid generated 147 FileAccessed events across /sites/BoardDocs, /sites/Treasury, and /sites/HR-Comp from 198.51.100.44. No FileDownloaded records fired during the first hour, yet pivoting in AuditVane tied the same ClientIP to an Entra sign-in anomaly and revealed targeted reads of Wire-Approval-Matrix.xlsx and Executive-NDA.pdf minutes before an external link request.'
    ],
    fieldTable: [
      ['Operation: FileAccessed', 'Read-only open or stream of a SharePoint or OneDrive item', 'High distinct-file velocity outside normal working hours'],
      ['SiteUrl / SourceRelativeUrl', 'Target site collection and folder path', 'Access to sites outside the user department role'],
      ['SourceFileName', 'Exact filename viewed by the actor', 'Reads targeting treasury, payroll, keys, or M&A files'],
      ['ClientIP', 'Source IPv4/IPv6 recorded by SharePoint', 'Unfamiliar VPN, hosting provider, or multi-country hops'],
      ['UserAgent', 'Client browser or script identifier', 'Non-standard HTTP clients or outdated browser spoofs'],
      ['IsManagedDevice', 'Whether SharePoint saw an Intune-compliant device', 'False values on sensitive Finance or Legal libraries']
    ],
    comparisonTitle: 'Routine Read Access vs. Reconnaissance Spikes',
    comparisonHeaders: ['Signal Dimension', 'Normal Daily Browsing', 'Read-Only Recon Pattern'],
    comparisonRows: [
      ['Site Breadth', '1 to 2 assigned team sites per day', '5 or more unrelated sites touched within 30 minutes'],
      ['Time Window', 'Business hours aligned to user timezone', 'Off-hours bursts or rapid overnight sweeps'],
      ['File Diversity', 'Repeated views of active project drafts', 'Sequential single views of sensitive .xlsx and .pdf files'],
      ['Follow-On Events', 'Edits, comments, or team meetings', 'Search queries, link creation, or subsequent downloads']
    ],
    jsonTitle: 'Sample FileAccessed AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T02:18:42Z",\n  "Operation": "FileAccessed",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "finance.analyst@contoso-demo.invalid",\n  "ClientIP": "198.51.100.44",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Treasury",\n  "SourceRelativeUrl": "Shared Documents/Controls",\n  "SourceFileName": "Wire-Approval-Matrix.xlsx",\n  "SourceFileExtension": "xlsx",\n  "IsManagedDevice": false,\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"\n}',
    jsonWalkthrough: [
      'Here IsManagedDevice is false and SiteUrl points to /sites/Treasury at 02:18 UTC, proving an unmanaged session inspected high-value controls even without a FileDownloaded entry.',
      'Cross-check ClientIP 198.51.100.44 against Entra ID sign-in logs to confirm whether the session originated from an adversary-in-the-middle proxy or an employee home network.'
    ],
    commandTitle: 'Hunt Cross-Site FileAccessed Bursts via PowerShell & KQL',
    commandSample: '# Purview UAL export for targeted account\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -UserIds "finance.analyst@contoso-demo.invalid" -Operations FileAccessed `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\FileAccessed_Recon.csv -NoTypeInformation\n\n// Sentinel KQL cross-site read burst detection\nOfficeActivity\n| where Operation == "FileAccessed"\n| summarize DistinctFiles=dcount(SourceFileName), DistinctSites=dcount(SiteUrl), IPs=make_set(ClientIP, 5) by UserId, bin(TimeGenerated, 1h)\n| where DistinctFiles >= 40 and DistinctSites >= 3\n| order by DistinctFiles desc',
    commandOutputTitle: 'Sample Cross-Site Reconnaissance Summary',
    commandOutputSample: 'UserId                                 TimeGenerated        DistinctFiles DistinctSites IPs\n------                                 -------------        ------------- ------------- ---\nfinance.analyst@contoso-demo.invalid   2026-12-06T02:00:00Z 147           4             ["198.51.100.44"]',
    triageSteps: [
      'Export 14 to 30 days of FileAccessed records for the actor alongside SearchQueryInitiatedSharePoint and Entra sign-in logs.',
      'Load the CSV into AuditVane and filter for SiteUrl values outside the employee normal department scope.',
      'Check IsManagedDevice, UserAgent, and ClientIP clustering to distinguish an unmanaged attacker token from a corporate workstation.',
      'Pivot on the same hour window for FileDownloaded, SecureLinkCreated, or AnonymousLinkCreated events to determine whether recon escalated into exfiltration.',
      'Revoke refresh tokens, reset credentials if compromise is confirmed, and document every sensitive SourceFileName viewed for legal and compliance review.'
    ],
    verificationChecklist: [
      'Distinct sensitive sites and filenames read during the anomaly window inventoried.',
      'Correlation completed between ClientIP values and Entra ID sign-in logs.',
      'Session revocation verified if unmanaged or foreign-IP token reuse was confirmed.'
    ],
    pitfalls: [
      'Automated Microsoft services, browser thumbnail prefetching, and SharePoint search indexing can emit low-volume FileAccessed events that look suspicious without examining UserAgent and AuthenticationType.',
      'Absence of FileDownloaded does not mean data was safe: screenshots, copy-paste, and browser print-to-PDF capture content exposed solely via FileAccessed.'
    ],
    faqs: [
      { q: 'Does FileAccessed prove an attacker downloaded the file?', a: 'No. It proves the file stream was opened or rendered for reading, which still exposes confidential text, spreadsheets, and credentials to scraping or screen capture.' },
      { q: 'Why do hundreds of FileAccessed rows appear in one minute?', a: 'Automated browser tabs, Graph scripts, or OneDrive metadata crawlers rapidly enumerate libraries, generating bursts that require UserAgent and AppAccessContext review.' },
      { q: 'Which AuditVane rule complements FileAccessed triage?', a: 'Combine AV-007 for SharePoint keyword search reconnaissance, AV-009 for rapid IP switching, and AV-010 to verify whether reads transitioned into downloads or external shares.' }
    ]
  },
  {
    slug: 'fileaccessedextended-appcontext-forensics',
    layoutVariant: 'reference',
    seoTitle: 'FileAccessedExtended AppContext Forensics',
    title: 'FileAccessedExtended & AppAccessContext Correlation in Purview UAL',
    description: 'Trace OAuth apps, API scripts, and Entra ID sessions reading SharePoint files using FileAccessedExtended and AppAccessContext telemetry.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileAccessedExtended AppAccessContext SharePoint',
    mitreId: 'T1528',
    relatedRules: ['AV-003', 'AV-005', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'FileAccessedExtended supplements standard FileAccessed telemetry in SharePoint Online by recording the AppAccessContext object, including ClientAppId, AADSessionId, CorrelationId, and UniqueTokenId. Investigators use those token identifiers to prove which OAuth application or stolen Entra session accessed sensitive documents programmatically without relying solely on IP address matching.',
    intro: [
      'IP addresses frequently shift across mobile networks, dual-stack proxies, and shared corporate gateways, making IP-only joins brittle during cloud investigations. When an attacker abuses a consented OAuth application or reuses a bearer token against Microsoft Graph, SharePoint logs need token-level linkage.',
      'Microsoft Purview emits FileAccessedExtended under RecordType 6 to expose that deeper context. Inside the JSON payload sits AppAccessContext, bridging SharePoint document reads directly back to Entra ID sign-in events and enterprise application service principals.'
    ],
    deepDive: [
      'Focus on four fields nested inside AppAccessContext: AADSessionId links straight to SigninLogs sessionId, ClientAppId exposes the OAuth app GUID accessing the document, UniqueTokenId ties multiple file reads to one bearer token, and IssuedAtTime reveals how long after authentication the read occurred. Auditing FileAccessedExtended alongside Entra consent logs reveals silent third-party apps scraping libraries long after initial authorization.'
    ],
    scenario: [
      'After HR revoked an employee laptop, an unrecognized third-party integration continued reading policy folders in /sites/Legal. Standard FileAccessed rows only showed a cloud egress IP 203.0.113.19, while FileAccessedExtended exposed AppAccessContext.ClientAppId 9f1c7a20-0000-4000-8000-112233445566 and a matching UniqueTokenId issued six days earlier. Matching that ClientAppId in Entra audit logs uncovered a rogue app grant approved by a phished manager.'
    ],
    fieldTable: [
      ['Operation: FileAccessedExtended', 'Extended SharePoint read event carrying session and app metadata', 'High volume under non-browser ClientAppId values'],
      ['AppAccessContext.ClientAppId', 'Entra application ID executing the file read', 'Unfamiliar GUID absent from approved enterprise apps'],
      ['AppAccessContext.AADSessionId', 'Entra ID session correlation identifier', 'Links SharePoint reads directly to risky SigninLogs rows'],
      ['AppAccessContext.UniqueTokenId', 'Token identifier for the access call', 'Single token reused across unrelated client IPs'],
      ['AppAccessContext.IssuedAtTime', 'UTC timestamp when the token was minted', 'Reads occurring hours after account password reset'],
      ['AuthenticationType', 'Auth mode such as OAuth or FormsAuth', 'Unexpected OAuth access on user-only team sites']
    ],
    comparisonTitle: 'FileAccessed vs. FileAccessedExtended Telemetry Depth',
    comparisonHeaders: ['Capability', 'FileAccessed', 'FileAccessedExtended'],
    comparisonRows: [
      ['Primary Purpose', 'Core audit trail for document opens and reads', 'Session and OAuth app attribution for reads'],
      ['Entra Session Linkage', 'Requires indirect IP and timestamp guessing', 'Direct AADSessionId and UniqueTokenId join'],
      ['OAuth App Visibility', 'Limited to UserAgent heuristics', 'Explicit AppAccessContext.ClientAppId GUID'],
      ['Typical Usage', 'Volume baselines and user activity timelines', 'Token-replay and illicit-app investigations']
    ],
    jsonTitle: 'Sample FileAccessedExtended Payload with AppAccessContext',
    jsonSample: '{\n  "CreationTime": "2026-12-06T14:07:11Z",\n  "Operation": "FileAccessedExtended",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "ops.lead@contoso-demo.invalid",\n  "ClientIP": "203.0.113.19",\n  "AuthenticationType": "OAuth",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Legal",\n  "SourceFileName": "Vendor-Master-Agreement.pdf",\n  "AppAccessContext": {\n    "AADSessionId": "a1b2c3d4-0000-4000-8000-010203040506",\n    "ClientAppId": "9f1c7a20-0000-4000-8000-112233445566",\n    "UniqueTokenId": "tok-demo-77821",\n    "IssuedAtTime": "2026-11-30T09:12:00Z"\n  }\n}',
    jsonWalkthrough: [
      'Notice the six-day gap between IssuedAtTime (2026-11-30) and CreationTime (2026-12-06), signaling a persistent refresh-derived session or app token.',
      'Query ClientAppId 9f1c7a20-0000-4000-8000-112233445566 in Entra Enterprise Applications to identify the publisher, consent owner, and granted permissions.'
    ],
    commandTitle: 'Extract AppAccessContext Fields from Purview & Sentinel',
    commandSample: '# PowerShell extraction of FileAccessedExtended records\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations FileAccessedExtended -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_Extended_Access.csv -NoTypeInformation\n\n// Sentinel KQL join on unfamiliar ClientAppId\nOfficeActivity\n| where Operation == "FileAccessedExtended"\n| extend Ctx = parse_json(tostring(AuditData))\n| summarize Reads=count(), Users=dcount(UserId) by ClientAppId=tostring(AppAccessContext.ClientAppId), SiteUrl\n| order by Reads desc',
    commandOutputTitle: 'Sample AppAccessContext Aggregation Output',
    commandOutputSample: 'ClientAppId                          SiteUrl                                       Reads Users\n-----------                          -------                                       ----- -----\n9f1c7a20-0000-4000-8000-112233445566 https://contoso-demo.sharepoint.com/sites/Legal 842   1',
    triageSteps: [
      'Collect FileAccessedExtended logs for the affected site or user across the suspect timeframe.',
      'Unpack AppAccessContext inside AuditVane Event Inspector to copy ClientAppId, AADSessionId, and UniqueTokenId.',
      'Look up ClientAppId in Entra ID Audit Logs for Consent to application or Add app role assignment events.',
      'Pivot on AADSessionId inside SigninLogs JSON to verify MFA claims, device compliance, and initial authentication IP.',
      'Disable or revoke the abusive service principal and revoke user sessions if token replay is confirmed.'
    ],
    verificationChecklist: [
      'Every non-Microsoft ClientAppId resolved to an approved or unapproved enterprise app.',
      'AADSessionId successfully matched against Entra Sign-In history.',
      'Unauthorized OAuth grants removed and affected refresh tokens revoked.'
    ],
    pitfalls: [
      'FileAccessedExtended is not emitted identically for every legacy client call and can carry higher volume on Microsoft Purview Audit (Standard vs Premium) retention plans; always export both FileAccessed and FileAccessedExtended.',
      'Known Microsoft first-party ClientAppIds (such as SharePoint Online Web Client or Microsoft Teams) appear constantly—build a verified allowlist before alerting on unknown GUIDs.'
    ],
    faqs: [
      { q: 'How is FileAccessedExtended different from FileAccessed?', a: 'FileAccessedExtended attaches AppAccessContext metadata such as ClientAppId, AADSessionId, and UniqueTokenId, enabling exact token and OAuth app attribution.' },
      { q: 'Which AuditVane rules pair with FileAccessedExtended?', a: 'AV-005 flags illicit OAuth consent, AV-003 flags programmatic UserAgents, and AV-010 flags broader SharePoint exfiltration patterns.' },
      { q: 'Can AppAccessContext expose an already revoked user session?', a: 'Yes. Checking IssuedAtTime against password-reset or token-revocation timestamps highlights stale or stolen tokens still accepted by SharePoint APIs.' }
    ]
  },
  {
    slug: 'filepreviewed-sharepoint-silent-recon-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'FilePreviewed Silent Recon Audit Logs',
    title: 'FilePreviewed Audit Logs: Detecting Silent SharePoint Reconnaissance',
    description: 'Investigate quiet document previews via FilePreviewed in Purview UAL to uncover stealthy intellectual property discovery before files are downloaded.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FilePreviewed SharePoint silent recon',
    mitreId: 'T1213',
    relatedRules: ['AV-007', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'FilePreviewed fires in Purview RecordType 6 whenever a user renders a thumbnail, hover card, or inline preview of a SharePoint or OneDrive file without opening the full editor. Because attackers use inline previews to screen spreadsheets and PDFs before downloading selective targets, clusters of FilePreviewed events frequently precede targeted exfiltration or unauthorized external sharing.',
    intro: [
      'When SOC teams configure detections strictly around FileDownloaded, patient insiders and cloud intruders adapt by browsing search result previews and quick-view panes inside SharePoint Online. Sensitive first-page summaries, executive signatures, and invoice totals are often readable inside a preview frame alone.',
      'Tracking FilePreviewed exposes that earlier stage of collection. It reveals what caught an actor attention, which folders were triaged rapidly, and which files were passed over before the final theft.'
    ],
    deepDive: [
      'Every FilePreviewed entry shares the standard SharePointFileOperation schema: UserId, ClientIP, SiteUrl, SourceRelativeUrl, SourceFileName, SourceFileExtension, and UserAgent. Because hovering across a search results page or opening a Teams file carousel can trigger multiple previews automatically, the highest forensic fidelity comes from correlating FilePreviewed bursts immediately after SearchQueryInitiatedSharePoint records.'
    ],
    scenario: [
      'An engineering contractor whose account was scheduled for deprovisioning executed six SharePoint searches for patent and pricing terms from 192.0.2.88, generating 63 FilePreviewed records across /sites/RD-Specs in nine minutes. Only four PDFs were later marked FileDownloaded, yet FilePreviewed proved which additional product roadmaps were screened via the inline viewer.'
    ],
    fieldTable: [
      ['Operation: FilePreviewed', 'Inline document preview or viewer thumbnail generated', 'Clusters following sensitive keyword searches'],
      ['SourceFileName', 'Document previewed inside browser or Teams card', 'High-value .pdf, .pptx, .docx, or .xlsx files'],
      ['SourceRelativeUrl', 'Parent folder location in library', 'Preview sweeps spanning restricted subdirectories'],
      ['ClientIP', 'Requesting endpoint IP address', 'Non-corporate ISP or sudden geolocation shift'],
      ['UserAgent', 'Browser or desktop app initiating preview', 'Headless browser markers or unusual OS builds']
    ],
    comparisonTitle: 'FilePreviewed vs. FileAccessed vs. FileDownloaded',
    comparisonHeaders: ['Audit Event', 'User Interaction', 'Data Exposure Level'],
    comparisonRows: [
      ['FilePreviewed', 'Inline preview, search card, or quick-view pane', 'Partial or rendered page exposure without local save'],
      ['FileAccessed', 'Full document opened in web viewer or reader', 'Complete content readable in session memory'],
      ['FileDownloaded', 'Raw file bytes pulled locally or via ZIP export', 'Full offline copy outside tenant controls']
    ],
    jsonTitle: 'Sample FilePreviewed AuditData JSON',
    jsonSample: '{\n  "CreationTime": "2026-12-06T18:44:05Z",\n  "Operation": "FilePreviewed",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "eng.contractor@contoso-demo.invalid",\n  "ClientIP": "192.0.2.88",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/RD-Specs",\n  "SourceRelativeUrl": "Shared Documents/2027-Roadmap",\n  "SourceFileName": "Pricing-Architecture-v4.pdf",\n  "SourceFileExtension": "pdf",\n  "UserAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) Safari/605.1"\n}',
    jsonWalkthrough: [
      'Pricing-Architecture-v4.pdf was previewed rather than downloaded, explaining why a download-only alert would miss exposure in /sites/RD-Specs.',
      'Timeline sorting FilePreviewed directly behind SearchQueryInitiatedSharePoint builds clear intent for HR or legal incident summaries.'
    ],
    commandTitle: 'Query FilePreviewed Sequences After SharePoint Searches',
    commandSample: '# PowerShell export for FilePreviewed\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -UserIds "eng.contractor@contoso-demo.invalid" -Operations FilePreviewed `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_Previews.csv -NoTypeInformation\n\n// Sentinel KQL correlation of previews and downloads\nOfficeActivity\n| where Operation in ("SearchQueryInitiatedSharePoint","FilePreviewed","FileDownloaded")\n| summarize SearchCount=countif(Operation=="SearchQueryInitiatedSharePoint"), PreviewCount=countif(Operation=="FilePreviewed"), DownloadCount=countif(Operation=="FileDownloaded") by UserId, bin(TimeGenerated, 1h)\n| where PreviewCount >= 20',
    commandOutputTitle: 'Sample Search-to-Preview Correlation',
    commandOutputSample: 'UserId                                TimeGenerated        SearchCount PreviewCount DownloadCount\n------                                -------------        ----------- ------------ -------------\neng.contractor@contoso-demo.invalid   2026-12-06T18:00:00Z 6           63           4',
    triageSteps: [
      'Export FilePreviewed, FileAccessed, FileDownloaded, and SearchQueryInitiatedSharePoint for the same actor and 7-day window.',
      'Sequence events chronologically in AuditVane to check whether previews immediately preceded selective downloads.',
      'Group previewed files by SiteUrl and SourceFileExtension to highlight executive decks, PDFs, or spreadsheets.',
      'Validate ClientIP and IsManagedDevice values against employee travel and corporate device inventory.',
      'Apply Purview sensitivity labels with watermarks or view restrictions if unapproved screening occurred.'
    ],
    verificationChecklist: [
      'Search-to-preview timeline reconstructed with exact UTC timestamps.',
      'All previewed files from confidential sites flagged for data-owner review.',
      'Follow-on sharing or download actions ruled out across matching ObjectIds.'
    ],
    pitfalls: [
      'Single-folder gallery views in modern SharePoint or Teams preload visible thumbnails, creating brief bursts of FilePreviewed rows for harmless images and decks.',
      'FilePreviewed does not capture which specific page numbers inside a multi-page PDF were viewed—treat the full document as exposed during risk scoping.'
    ],
    faqs: [
      { q: 'Can scrolling a SharePoint folder generate FilePreviewed events?', a: 'Yes, gallery and tile layouts prefetch previews automatically, so always correlate with search terms, off-hours timing, and site relevance.' },
      { q: 'Is FilePreviewed logged when a file is previewed inside Microsoft Teams?', a: 'Yes. Because Teams stores channel and chat files on SharePoint and OneDrive, preview operations are emitted under RecordType 6.' },
      { q: 'Why keep FilePreviewed when I already alert on FileDownloaded?', a: 'It uncovers early-stage target selection and exposes screenshots or inline-only reading that download-only rules completely ignore.' }
    ]
  },
  {
    slug: 'filemodified-sharepoint-integrity-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'FileModified Ransomware & Integrity Hunt',
    title: 'FileModified Audit Hunting for Cloud Ransomware & Data Tampering',
    description: 'Spot mass file encryption, payroll alteration, and unauthorized edits in SharePoint Online and OneDrive by monitoring FileModified burst patterns.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileModified SharePoint ransomware detection',
    mitreId: 'T1565',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'FileModified tracks content or metadata updates saved to SharePoint Online and OneDrive files under Purview RecordType 6. Defenders hunt FileModified for two distinct threats: high-velocity rewrite bursts caused by synced endpoint ransomware encrypting cloud libraries, and surgical single-file edits altering bank routing numbers, vendor invoices, or security runbooks inside business email compromise incidents.',
    intro: [
      'Cloud collaboration platforms accelerate recovery only when defenders notice unauthorized changes quickly. A single synced laptop hit by ransomware can overwrite hundreds of SharePoint documents per minute, pushing encrypted revisions straight up through OneDrive sync before endpoint EDR isolates the host.',
      'At the opposite extreme, financially motivated intruders make just one FileModified edit—swapping an IBAN or ACH account inside an approved vendor template—so downstream teams unknowingly wire funds to attacker-controlled accounts.'
    ],
    deepDive: [
      'Inspect FileModified alongside FileRenamed and FileSyncUploadedFull. Mass encryption waves typically manifest as hundreds of FileModified events within minutes from one ClientIP and UserId, often paired with changing extensions. Targeted integrity tampering shows single low-noise edits on templates or spreadsheets containing bank, vendor, or invoice terms—especially outside normal team editing cycles.'
    ],
    scenario: [
      'At 11:04 UTC, finance-clerk@contoso-demo.invalid generated 312 FileModified records in four minutes across /sites/Operations from 192.0.2.155 using the OneDrive sync client, immediately followed by FileRenamed events. Concurrent endpoint isolation halted spread before HR libraries synced, and SharePoint version history restored affected documents prior to the burst.'
    ],
    fieldTable: [
      ['Operation: FileModified', 'Saved content or property change to a stored file', 'Sudden burst (>50/min) or surgical edit on finance template'],
      ['SourceFileName', 'Filename at time of modification', 'Vendor master, payroll, wire, or policy files'],
      ['ClientIP', 'Origin IP performing the save', 'Unexpected external IP or synced infected workstation'],
      ['UserAgent', 'Client saving the modification', 'OneDrive sync client during rapid rewrite storms'],
      ['SiteUrl / SourceRelativeUrl', 'Affected library and folder path', 'Cross-library ripple across multiple synced sites']
    ],
    comparisonTitle: 'Collaborative Editing vs. Malicious Modification',
    comparisonHeaders: ['Characteristic', 'Normal Editing', 'Ransomware / BEC Tampering'],
    comparisonRows: [
      ['Rate per Minute', '1 to 5 saves over an hour', '50 to 500+ overwrites (ransomware) or 1–2 surgical saves (BEC)'],
      ['UserAgent', 'Browser editor or Office app', 'OneDrive desktop sync bursts or external browser session'],
      ['Target Files', 'Assigned working documents', 'All synced folders or invoice, wire, and vendor sheets'],
      ['Co-Occurring Events', 'Comments and co-author saves', 'FileRenamed / FileSyncUploadedFull or Entra sign-in anomaly']
    ],
    jsonTitle: 'Sample FileModified AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-07T11:04:19Z",\n  "Operation": "FileModified",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "finance-clerk@contoso-demo.invalid",\n  "ClientIP": "192.0.2.155",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Operations",\n  "SourceRelativeUrl": "Shared Documents/Q4-Vendors",\n  "SourceFileName": "Supplier-ACH-Schedule.xlsx",\n  "SourceFileExtension": "xlsx",\n  "UserAgent": "OneDriveSyncClient/24.210"\n}',
    jsonWalkthrough: [
      'The OneDriveSyncClient UserAgent separates local desktop sync overwrites from online browser co-authoring edits.',
      'Checking CreationTime clusters against surrounding FileRenamed rows establishes the exact blast-radius start time for Files Restore.'
    ],
    commandTitle: 'Detect High-Velocity FileModified Bursts via PowerShell & KQL',
    commandSample: '# PowerShell export for FileModified\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -Operations FileModified -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_Modified.csv -NoTypeInformation\n\n// Sentinel KQL encryption or mass-overwrite hunt\nOfficeActivity\n| where Operation == "FileModified"\n| summarize Edits=count(), Files=dcount(SourceFileName), Sites=make_set(SiteUrl, 10) by UserId, ClientIP, bin(TimeGenerated, 5m)\n| where Edits >= 60\n| order by Edits desc',
    commandOutputTitle: 'Sample Mass Modification Detection Table',
    commandOutputSample: 'UserId                                 ClientIP      TimeGenerated        Edits Files Sites\n------                                 --------      -------------        ----- ----- -----\nfinance-clerk@contoso-demo.invalid     192.0.2.155   2026-12-07T11:00:00Z 312   309   [".../sites/Operations"]',
    triageSteps: [
      'Isolate the originating workstation or revoke the user Entra session immediately if ransomware sync or unauthorized access is suspected.',
      'Export FileModified, FileRenamed, and FileSyncUploadedFull records covering 24 hours before the spike.',
      'Identify the earliest malicious CreationTime stamp inside AuditVane so site owners know the exact clean restore point.',
      'Check SharePoint File Versions or OneDrive Files Restore to roll back overwritten files cleanly.',
      'For surgical single-file edits on finance docs, notify Accounts Payable to pause disbursements pending independent out-of-band verification.'
    ],
    verificationChecklist: [
      'Infected endpoint unlinked from OneDrive sync and isolated.',
      'Exact earliest modification timestamp established for library rollback.',
      'Finance and document owners notified for integrity validation of sensitive templates.'
    ],
    pitfalls: [
      'AutoSave in Microsoft 365 desktop and web apps produces repeated FileModified rows while a user types legitimately—filter on distinct SourceFileName counts rather than raw event count alone.',
      'SharePoint version history limits can be exhausted if ransomware overwrites files hundreds of times, so capture affected URLs quickly before rolling retention expires older clean versions.'
    ],
    faqs: [
      { q: 'Can SharePoint FileModified prove which line inside a file changed?', a: 'No. UAL records that a save happened, plus file metadata and actor; use SharePoint version history comparison to diff actual document contents.' },
      { q: 'Why did OneDrive sync spread an endpoint encryption incident?', a: 'Because OneDrive continuously monitors local synced folders and mirrors overwritten files back to SharePoint unless halted or throttled by admin sync restrictions.' },
      { q: 'What complementary operation reveals mass ransomware renaming?', a: 'Correlate FileModified with FileRenamed to spot systematic extension changes across the same SiteUrl and time bucket.' }
    ]
  },
  {
    slug: 'filemodifiedextended-version-tampering-logs',
    layoutVariant: 'reference',
    seoTitle: 'FileModifiedExtended Version Tampering',
    title: 'FileModifiedExtended Logs for Version Tampering & App-Driven Edits',
    description: 'Attribute automated document edits and version overwrites in SharePoint Online using FileModifiedExtended and AppAccessContext metadata.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileModifiedExtended SharePoint audit log',
    mitreId: 'T1565',
    relatedRules: ['AV-005', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'FileModifiedExtended augments FileModified in Microsoft Purview RecordType 6 by attaching AppAccessContext, ClientAppId, and session identifiers to SharePoint and OneDrive write operations. Security teams use it to verify whether subtle document alterations came from legitimate browser sessions, authorized automation workflows, or compromised OAuth applications silently modifying records or overwriting version histories.',
    intro: [
      'When an audit trail shows an unexpected edit to a compliance register, invoice log, or configuration workbook, stakeholders immediately ask which client actually wrote the bytes—was it the employee in Excel Online, a Power Automate flow, or an external API integration using delegated permissions?',
      'FileModified alone frequently lacks the token provenance needed to answer that question conclusively. FileModifiedExtended bridges the gap by logging session and application context alongside the file change.'
    ],
    deepDive: [
      'Inspect AppAccessContext.ClientAppId to differentiate approved Microsoft apps from custom scripts or newly consented third-party service principals. Comparing AppAccessContext.AADSessionId across Entra ID SigninLogs confirms whether the write occurred inside a compliant Intune session or a hijacked token flow. Paired with FileModified, rapid sequences of FileModifiedExtended calls from one ClientAppId warrant immediate review for automated tampering or version-history flooding.'
    ],
    scenario: [
      'An internal audit discovered altered approval dates inside Procurement-Log.xlsx under /sites/Compliance, though the listed UserId was on vacation. FileModifiedExtended uncovered AuthenticationType OAuth and AppAccessContext.ClientAppId 4c8d1122-0000-4000-8000-99aabbccddee originating from 198.51.100.73—tracing back to an over-permissioned legacy workflow script whose secret had leaked into a repository.'
    ],
    fieldTable: [
      ['Operation: FileModifiedExtended', 'Extended write telemetry carrying token and app context', 'Writes while the attributed user is out of office'],
      ['AppAccessContext.ClientAppId', 'Application GUID executing the write', 'Unknown or over-permissioned custom app ID'],
      ['AppAccessContext.AADSessionId', 'Matching Entra session identifier', 'Correlates directly to SigninLogs risk or MFA state'],
      ['AuthenticationType', 'Auth method used during write call', 'Unexpected OAuth write on manual-only library'],
      ['ClientIP', 'Source IP address recorded by SharePoint', 'Data-center or cloud egress outside corp ranges']
    ],
    comparisonTitle: 'FileModified vs. FileModifiedExtended Forensic Scope',
    comparisonHeaders: ['Attribute', 'FileModified', 'FileModifiedExtended'],
    comparisonRows: [
      ['File Path & User', 'SiteUrl, SourceFileName, UserId', 'SiteUrl, SourceFileName, UserId'],
      ['App Attribution', 'UserAgent string only', 'Explicit AppAccessContext.ClientAppId GUID'],
      ['Token Provenance', 'Not included', 'AADSessionId, UniqueTokenId, IssuedAtTime'],
      ['Best IR Use Case', 'High-volume edit and ransomware timelines', 'OAuth write abuse and version-tampering attribution']
    ],
    jsonTitle: 'Sample FileModifiedExtended Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-07T06:51:03Z",\n  "Operation": "FileModifiedExtended",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "proc.manager@contoso-demo.invalid",\n  "ClientIP": "198.51.100.73",\n  "AuthenticationType": "OAuth",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Compliance",\n  "SourceFileName": "Procurement-Log.xlsx",\n  "AppAccessContext": {\n    "ClientAppId": "4c8d1122-0000-4000-8000-99aabbccddee",\n    "AADSessionId": "b9c8d7e6-0000-4000-8000-112233445566",\n    "UniqueTokenId": "tok-mod-44109"\n  }\n}',
    jsonWalkthrough: [
      'AuthenticationType set to OAuth plus ClientAppId 4c8d1122-0000-4000-8000-99aabbccddee proves an app integration—not manual typing—rewrote Procurement-Log.xlsx.',
      'Checking IssuedAtTime and AADSessionId verifies whether the token originated from a delegated user login or an unintended background service.'
    ],
    commandTitle: 'Audit App-Driven Writes via PowerShell & KQL',
    commandSample: '# Purview UAL export for FileModifiedExtended\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations FileModifiedExtended -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_ModExtended.csv -NoTypeInformation\n\n// Sentinel KQL summary by ClientAppId\nOfficeActivity\n| where Operation == "FileModifiedExtended"\n| summarize Writes=count(), Files=make_set(SourceFileName, 10) by UserId, ClientAppId=tostring(AppAccessContext.ClientAppId), ClientIP\n| order by Writes desc',
    commandOutputTitle: 'Sample App-Driven Modification Summary',
    commandOutputSample: 'UserId                               ClientAppId                          ClientIP      Writes\n------                               -----------                          --------      ------\nproc.manager@contoso-demo.invalid    4c8d1122-0000-4000-8000-99aabbccddee 198.51.100.73 19',
    triageSteps: [
      'Export FileModifiedExtended records for the impacted library and inspect AppAccessContext in AuditVane.',
      'Identify the owner and permission scope of every unfamiliar ClientAppId in Entra Enterprise Applications.',
      'Compare SharePoint file version history around each CreationTime timestamp to document exact content changes.',
      'Rotate leaked client secrets or downgrade broad Graph write scopes to Sites.Selected.',
      'Restore tampered files from verified clean versions after disabling the abusive app credential.'
    ],
    verificationChecklist: [
      'Responsible ClientAppId identified and owner interviewed.',
      'Compromised app secrets or delegated grants rotated and revoked.',
      'Clean document version verified and restored in SharePoint.'
    ],
    pitfalls: [
      'Some Microsoft background document-processing services emit FileModifiedExtended without representing human intent—confirm ClientAppId ownership before accusing a user.',
      'Repeated minor saves from automated flows can push legitimate clean snapshots past tight library version caps if version history limits are too low.'
    ],
    faqs: [
      { q: 'Does FileModifiedExtended log every single character typed?', a: 'No. SharePoint batches collaborative saves and records discrete extended write events with AppAccessContext metadata.' },
      { q: 'How do I tie a FileModifiedExtended record to an OAuth app name?', a: 'Copy AppAccessContext.ClientAppId and look it up inside Entra ID Enterprise Applications or AuditLogs consent history.' },
      { q: 'Why restrict apps from full SharePoint write access?', a: 'Moving from tenant-wide write grants to Sites.Selected limits how many libraries any compromised secret can tamper with.' }
    ]
  },
  {
    slug: 'filedeleted-sharepoint-mass-deletion-logs',
    layoutVariant: 'hunting',
    seoTitle: 'FileDeleted Mass Destruction Detection',
    title: 'FileDeleted SharePoint Logs: Detecting Mass Deletion & Sabotage',
    description: 'Identify malicious SharePoint Online and OneDrive deletions quickly by tracking FileDeleted bursts, affected SiteUrls, and off-hours actor patterns.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileDeleted SharePoint mass deletion',
    mitreId: 'T1485',
    relatedRules: ['AV-009', 'AV-010', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'FileDeleted fires in Purview RecordType 6 when files are permanently deleted from SharePoint Online or OneDrive, or removed via automated APIs and folder cascades. Sudden spikes in FileDeleted from one UserId or ClientIP indicate insider sabotage, ransomware cleanup, or misconfigured sync tools—requiring immediate session revocation, Recycle Bin validation, and retention-hold preservation checks.',
    intro: [
      'Deleting corporate libraries is one of the fastest ways for a disgruntled administrator, exiting employee, or destructive attacker to disrupt business operations. In SharePoint Online, removing a top-level folder or issuing scripted API calls can erase thousands of records inside a single lunch hour.',
      'Monitoring FileDeleted alongside recycle-bin purge operations tells incident responders whether items remain safely recoverable or whether an adversary deliberately tried to destroy evidence permanently.'
    ],
    deepDive: [
      'Differentiate FileRecycled (sent to first-stage Recycle Bin) from FileDeleted (direct or permanent removal event) and second-stage purge operations. In Sentinel or AuditVane, watch both raw volume per 10-minute window and library criticality—deleting 12 signed contracts in /sites/Legal matters far more than purging 400 temporary build caches. Always verify whether Microsoft Purview retention policies protected the files inside the Preservation Hold Library.'
    ],
    scenario: [
      'Twenty minutes before an offboarding meeting, sales.ops@contoso-demo.invalid generated 286 FileDeleted events in /sites/Proposals from 203.0.113.61, targeting closed-won SOW archives. SOC analysts caught the burst inside Sentinel, revoked Entra sessions, confirmed a 7-year Purview retention policy had mirrored copies into the Preservation Hold Library, and handed Legal the exact list of deleted SourceFileName entries.'
    ],
    fieldTable: [
      ['Operation: FileDeleted', 'File removed directly or permanently from a library', 'Sudden burst outside normal housekeeping windows'],
      ['SiteUrl / SourceRelativeUrl', 'Site and folder losing files', 'Critical Legal, Finance, HR, or Proposals libraries'],
      ['SourceFileName', 'Exact filename removed', 'Contracts, runbooks, logs, or backup archives'],
      ['ClientIP', 'Source IP executing deletions', 'Personal ISP or unusual VPN endpoint'],
      ['UserAgent', 'Client or automation tool issuing deletes', 'Non-browser script or desktop sync loop']
    ],
    comparisonTitle: 'Routine Cleanup vs. Malicious Mass Deletion',
    comparisonHeaders: ['Factor', 'Expected Library Cleanup', 'Malicious / Accidental Wipe'],
    comparisonRows: [
      ['Volume & Speed', 'Occasional single files during sprint reviews', 'Dozens or hundreds of files inside minutes'],
      ['Target Scope', 'Temp, Archive, or Draft subfolders', 'Active Production, Legal, or Finance roots'],
      ['Timing & Device', 'Work hours on managed corporate endpoint', 'After hours, post-notice, or unmanaged IP'],
      ['Follow-On Events', 'New uploads or folder reorganization', 'Recycle bin purges or sharing revocations']
    ],
    jsonTitle: 'Sample FileDeleted AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T16:22:10Z",\n  "Operation": "FileDeleted",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "sales.ops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.61",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Proposals",\n  "SourceRelativeUrl": "Shared Documents/2026-SOWs",\n  "SourceFileName": "Enterprise-Renewal-SOW.pdf",\n  "SourceFileExtension": "pdf",\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0"\n}',
    jsonWalkthrough: [
      'Inspect SourceRelativeUrl and SourceFileName to prioritize active contracts over transient working files during recovery.',
      'Check surrounding timestamps for FileDeletedFirstStageRecycleBin and FileDeletedSecondStageRecycleBin to gauge recoverability immediately.'
    ],
    commandTitle: 'Hunt Mass FileDeleted Events via PowerShell & KQL',
    commandSample: '# PowerShell export for FileDeleted\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations FileDeleted -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_FileDeleted.csv -NoTypeInformation\n\n// Sentinel KQL mass-deletion burst alert\nOfficeActivity\n| where Operation == "FileDeleted"\n| summarize DeletedCount=count(), SampleFiles=make_set(SourceFileName, 10) by UserId, ClientIP, SiteUrl, bin(TimeGenerated, 10m)\n| where DeletedCount >= 25\n| order by DeletedCount desc',
    commandOutputTitle: 'Sample Mass Deletion Alert Output',
    commandOutputSample: 'UserId                             ClientIP      SiteUrl                                            DeletedCount\n------                             --------      -------                                            ------------\nsales.ops@contoso-demo.invalid     203.0.113.61  https://contoso-demo.sharepoint.com/sites/Proposals 286',
    triageSteps: [
      'Revoke Entra sign-in sessions immediately if unauthorized insider sabotage or account takeover is suspected.',
      'Export FileDeleted, FileRecycled, and Recycle Bin purge operations for the affected SiteUrl.',
      'Confirm whether the deleted items still exist in the first-stage or second-stage Recycle Bin or Preservation Hold Library.',
      'Check if OneDrive sync client emitted a mass-delete storm from a wiped or reimaged local laptop.',
      'Restore affected files and verify retention policies cover high-value SharePoint sites before closing the case.'
    ],
    verificationChecklist: [
      'Originating actor sessions or malfunctioning sync clients stopped.',
      'Full inventory of deleted filenames exported for site-owner recovery.',
      'Recycle Bin and Preservation Hold Library availability confirmed for every affected site.'
    ],
    pitfalls: [
      'Users disconnecting an old computer or improperly resetting a local synced folder can trigger accidental mass-delete sync bursts that mimic sabotage—always confirm ClientIP and endpoint health.',
      'OneDrive displays a mass-delete prompt to end users after large local removals, yet automated scripts or impatient clicks bypass that safety net quickly.'
    ],
    faqs: [
      { q: 'Does FileDeleted mean a file is permanently gone forever?', a: 'Not necessarily. Check both Recycle Bin stages and Purview Preservation Hold Libraries, which preserve copies when retention policies apply.' },
      { q: 'Why do I see both FileRecycled and FileDeleted during investigations?', a: 'Normal UI deletes move files to the Recycle Bin (FileRecycled), whereas direct API deletes, purges, or expired items surface as FileDeleted.' },
      { q: 'How can AuditVane help during a mass-deletion review?', a: 'Dropping the Purview CSV into AuditVane flattens nested paths and exports a clean spreadsheet of deleted filenames, timestamps, and source IPs.' }
    ]
  },
  {
    slug: 'filedeletedfirststagerecyclebin-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'FileDeletedFirstStageRecycleBin Triage',
    title: 'Investigating FileDeletedFirstStageRecycleBin Purges in SharePoint UAL',
    description: 'Track deliberate emptying of SharePoint and OneDrive first-stage Recycle Bins using FileDeletedFirstStageRecycleBin audit telemetry in Purview.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileDeletedFirstStageRecycleBin SharePoint',
    mitreId: 'T1485',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'FileDeletedFirstStageRecycleBin logs when a user explicitly removes an item from the SharePoint Online or OneDrive first-stage Recycle Bin. Unlike an accidental delete into the bin, clearing the first stage signals deliberate cleanup that pushes files into the Site Collection second-stage Recycle Bin, which only site collection administrators can view and recover.',
    intro: [
      'Moving a sensitive document to the Recycle Bin can always be brushed off as an accidental click. Going into the Recycle Bin afterward and selecting Delete or Empty Recycle Bin is far harder to explain as a mistake.',
      'In Microsoft Purview Unified Audit Logs, FileDeletedFirstStageRecycleBin distinguishes routine deletions from intentional anti-forensic cleanup—alerting SOC teams while the deleted files are still reachable in the second-stage Recycle Bin.'
    ],
    deepDive: [
      'SharePoint Online maintains a 93-day combined Recycle Bin window across first and second stages. When FileDeletedFirstStageRecycleBin fires, ordinary library members lose self-service visibility, yet Site Collection Administrators retain access via Second-stage recycle bin unless FileDeletedSecondStageRecycleBin fires next. Tracking both operations as a sequence provides an early warning window before permanent data loss.'
    ],
    scenario: [
      'During a departure dispute, hr.coord@contoso-demo.invalid deleted 42 complaint dossiers (FileRecycled) at 17:10 UTC and returned at 17:16 UTC to emit 42 FileDeletedFirstStageRecycleBin records from 198.51.100.12. Because monitoring alerted immediately, a SharePoint Administrator recovered every dossier from the second-stage Recycle Bin before any permanent purge occurred.'
    ],
    fieldTable: [
      ['Operation: FileDeletedFirstStageRecycleBin', 'User purged item from first-stage Recycle Bin', 'Occurs minutes after initial FileRecycled event'],
      ['UserId', 'Actor emptying the first-stage bin', 'Departing employee or compromised admin account'],
      ['SiteUrl', 'Site collection hosting the Recycle Bin', 'HR, Legal, or executive OneDrive personal site'],
      ['SourceFileName', 'Item moved out of user Recycle Bin', 'Sensitive records or staging archive filenames'],
      ['ClientIP', 'Origin IP executing the bin purge', 'External or off-hours connection']
    ],
    comparisonTitle: 'SharePoint Deletion Stages & Recovery Visibility',
    comparisonHeaders: ['Stage / Event', 'Where Item Resides', 'Who Can Recover'],
    comparisonRows: [
      ['FileRecycled', 'First-stage site Recycle Bin', 'Site members with edit permission or owners'],
      ['FileDeletedFirstStageRecycleBin', 'Second-stage Site Collection Recycle Bin', 'Site Collection Administrators only'],
      ['FileDeletedSecondStageRecycleBin', 'Removed from Recycle Bins completely', 'Only Purview retention hold or backups']
    ],
    jsonTitle: 'Sample FileDeletedFirstStageRecycleBin Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T17:16:08Z",\n  "Operation": "FileDeletedFirstStageRecycleBin",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "hr.coord@contoso-demo.invalid",\n  "ClientIP": "198.51.100.12",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/HR-Cases",\n  "SourceRelativeUrl": "Shared Documents/2026",\n  "SourceFileName": "Case-Summary-44.docx",\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"\n}',
    jsonWalkthrough: [
      'A six-minute gap between FileRecycled and FileDeletedFirstStageRecycleBin demonstrates deliberate two-step cleanup rather than mistaken deletion.',
      'Checking SiteUrl shows the second-stage Recycle Bin location a Site Collection Administrator must open for recovery.'
    ],
    commandTitle: 'Track First-Stage Recycle Bin Purges in PowerShell & KQL',
    commandSample: '# PowerShell export for first-stage bin purges\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations FileDeletedFirstStageRecycleBin -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_FirstStage_Purge.csv -NoTypeInformation\n\n// Sentinel KQL paired recycle + purge detection\nOfficeActivity\n| where Operation in ("FileRecycled","FileDeletedFirstStageRecycleBin")\n| summarize Recycled=countif(Operation=="FileRecycled"), PurgedStage1=countif(Operation=="FileDeletedFirstStageRecycleBin") by UserId, SiteUrl, bin(TimeGenerated, 30m)\n| where PurgedStage1 >= 5',
    commandOutputTitle: 'Sample First-Stage Purge Correlation',
    commandOutputSample: 'UserId                            SiteUrl                                          Recycled PurgedStage1\n------                            -------                                          -------- ------------\nhr.coord@contoso-demo.invalid     https://contoso-demo.sharepoint.com/sites/HR-Cases 42       42',
    triageSteps: [
      'Pull FileDeletedFirstStageRecycleBin alongside preceding FileRecycled records for the matching SiteUrl and UserId.',
      'Escalate immediately to a Site Collection Administrator to snapshot or restore items from the second-stage Recycle Bin.',
      'Watch closely for follow-on FileDeletedSecondStageRecycleBin events from the same actor or an elevated admin.',
      'Verify whether the user also holds Site Collection Admin rights that would let them complete a permanent purge.',
      'Preserve the Purview audit export and verify Purview retention hold coverage on the affected site.'
    ],
    verificationChecklist: [
      'Second-stage Recycle Bin inspected and targeted items restored.',
      'Actor checked for Site Collection Admin escalation via AV-011.',
      'Timeline of FileRecycled to first-stage purge exported for Legal.'
    ],
    pitfalls: [
      'Quota pressure occasionally prompts well-meaning site owners to empty the Recycle Bin to reclaim SharePoint storage—verify intent and tickets before declaring malicious tampering.',
      'Second-stage Recycle Bin space has a storage cap relative to site quota, so huge files pushed rapidly out of stage one can automatically evict older deleted files.'
    ],
    faqs: [
      { q: 'Are files gone permanently after FileDeletedFirstStageRecycleBin?', a: 'No. Unless storage quota evicts them or a Site Collection Admin clears stage two, they move to the second-stage Recycle Bin.' },
      { q: 'Who can trigger FileDeletedFirstStageRecycleBin?', a: 'Any user deleting their own recycled items, or site owners clearing items inside the first-stage bin of their site.' },
      { q: 'Why alert on stage-one purges at all?', a: 'They provide an urgent early warning while data is still cleanly recoverable and prove deliberate cleanup intent.' }
    ]
  },
  {
    slug: 'filedeletedsecondstagerecyclebin-purge-logs',
    layoutVariant: 'playbook',
    seoTitle: 'FileDeletedSecondStageRecycleBin Purge',
    title: 'FileDeletedSecondStageRecycleBin: Detecting Permanent Evidence Purges',
    description: 'Alert on permanent SharePoint and OneDrive destruction by hunting FileDeletedSecondStageRecycleBin events and verifying Purview retention coverage.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileDeletedSecondStageRecycleBin audit',
    mitreId: 'T1485',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'FileDeletedSecondStageRecycleBin fires when a Site Collection Administrator or OneDrive owner permanently deletes an item from the second-stage Recycle Bin under Purview RecordType 6. Because normal Recycle Bin recovery ends immediately afterward, every unexpected occurrence demands critical triage to verify privilege escalation, check Preservation Hold Library coverage, and engage third-party backups.',
    intro: [
      'Most SharePoint users never see the second-stage Recycle Bin. Reaching it requires Site Collection Administrator privileges (or personal OneDrive ownership) and intentional navigation past the standard site Recycle Bin footer.',
      'Consequently, FileDeletedSecondStageRecycleBin is one of the highest-signal evidence-destruction events in Microsoft 365. When paired with SiteCollectionAdminAdded, it indicates an adversary actively trying to erase staging folders or corporate backups beyond normal recovery.'
    ],
    deepDive: [
      'Once purged from stage two, SharePoint removes the item from user- and admin-accessible Recycle Bins. Only three safety nets remain: a pre-existing Microsoft Purview retention policy keeping copies in the hidden Preservation Hold Library, an immutable third-party SaaS backup, or a brief Microsoft Support database restore window (typically up to 14 days for site/library recovery). Pair this alert with AuditVane AV-011 and AV-012 to catch tampering actors immediately.'
    ],
    scenario: [
      'An attacker operating as compromised admin backup.svc@contoso-demo.invalid added themselves as Site Collection Admin to /sites/Finance, staged ZIP archives during extraction, and then issued FileDeletedSecondStageRecycleBin across 18 temporary files from 203.0.113.104 to hide their staging trail. Purview retention held copies inside the Preservation Hold Library, allowing DFIR responders to inspect exact ZIP contents.'
    ],
    fieldTable: [
      ['Operation: FileDeletedSecondStageRecycleBin', 'Permanent purge from second-stage Recycle Bin', 'Any non-ticketed event on corporate sites'],
      ['UserId', 'Site Collection Admin or OneDrive owner executing purge', 'Recently escalated admin or exiting user'],
      ['SiteUrl', 'Affected SharePoint site or OneDrive URL', 'Personal OneDrive staging or critical team site'],
      ['SourceFileName', 'Permanently purged file name', 'ZIP bundles, CSV exports, or sensitive documents'],
      ['ClientIP', 'Source IP of the purging session', 'External or unfamiliar cloud/VPN address']
    ],
    comparisonTitle: 'Intentional Purge vs. Normal Lifecycle Expiration',
    comparisonHeaders: ['Indicator', 'Normal Retention Expiration', 'Manual Second-Stage Purge'],
    comparisonRows: [
      ['Trigger Actor', 'System account after 93-day window', 'Named UserId via browser or API'],
      ['Audit Operation', 'Automated expiration or quota cleanup', 'Explicit FileDeletedSecondStageRecycleBin'],
      ['Preceding Activity', 'Long idle time since FileRecycled', 'Minutes after FileDeletedFirstStageRecycleBin or staging upload'],
      ['Admin Role Changes', 'None', 'Often preceded by SiteCollectionAdminAdded']
    ],
    jsonTitle: 'Sample FileDeletedSecondStageRecycleBin Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T04:11:52Z",\n  "Operation": "FileDeletedSecondStageRecycleBin",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "backup.svc@contoso-demo.invalid",\n  "ClientIP": "203.0.113.104",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Finance",\n  "SourceRelativeUrl": "Shared Documents/Temp",\n  "SourceFileName": "FY26-Export-Bundle.zip",\n  "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0"\n}',
    jsonWalkthrough: [
      'A Linux Chrome UserAgent executing a second-stage purge on FY26-Export-Bundle.zip at 04:11 UTC strongly suggests post-exfiltration anti-forensic cleanup.',
      'Re-check FileUploaded and FileDownloaded for FY26-Export-Bundle.zip earlier in the timeline to capture the full staging lifecycle.'
    ],
    commandTitle: 'Alert on Second-Stage Purges via PowerShell & KQL',
    commandSample: '# PowerShell export for permanent second-stage purges\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations FileDeletedSecondStageRecycleBin -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SecondStage_Purge.csv -NoTypeInformation\n\n// Sentinel KQL high-severity purge detection\nOfficeActivity\n| where Operation == "FileDeletedSecondStageRecycleBin"\n| project TimeGenerated, UserId, ClientIP, SiteUrl, SourceFileName, UserAgent\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Permanent Purge Detection Row',
    commandOutputSample: 'TimeGenerated        UserId                            ClientIP      SiteUrl                                          SourceFileName\n-------------        ------                            --------      -------                                          --------------\n2026-12-09T04:11:52Z backup.svc@contoso-demo.invalid   203.0.113.104 https://contoso-demo.sharepoint.com/sites/Finance FY26-Export-Bundle.zip',
    triageSteps: [
      'Treat every unexpected FileDeletedSecondStageRecycleBin hit as high severity and immediately check Entra audit logs for recent admin role grants.',
      'Revoke the actor Entra sessions and remove unauthorized Site Collection Administrator assignments.',
      'Reconstruct the preceding FileUploaded, FileDownloaded, FileRecycled, and stage-one purge sequence in AuditVane.',
      'Query Purview eDiscovery Content Search against the Preservation Hold Library to recover preserved file copies if policies were active.',
      'Initiate backup restoration or a Microsoft Support emergency site restore ticket if no retention hold covered the site.'
    ],
    verificationChecklist: [
      'Actor Site Collection Admin privileges revoked and sessions terminated.',
      'Preservation Hold Library and SaaS backups queried for purged filenames.',
      'Full evidence-destruction timeline preserved outside the compromised tenant.'
    ],
    pitfalls: [
      'OneDrive owners inherently act as Site Collection Admins on their own personal site, meaning any employee can execute FileDeletedSecondStageRecycleBin inside OneDrive without prior role escalation.',
      'Do not rely solely on Recycle Bin length as a backup strategy—verify Purview retention policies actively cover both SharePoint sites and OneDrive accounts.'
    ],
    faqs: [
      { q: 'Can an attacker hide stolen staging ZIPs with second-stage purge?', a: 'They can remove them from Recycle Bins, yet Purview audit logs and Preservation Hold Libraries still record the metadata and preserved copies when enabled.' },
      { q: 'Why does a regular user appear in FileDeletedSecondStageRecycleBin?', a: 'Inside their own OneDrive personal site, every licensed user holds site-admin control and can empty both Recycle Bin stages.' },
      { q: 'What recovery options exist after a stage-two purge?', a: 'Check Purview Preservation Hold Library via eDiscovery, immutable third-party backups, or request Microsoft Support point-in-time recovery within the short service window.' }
    ]
  },
  {
    slug: 'filerecycled-vs-filedeleted-sharepoint-ual',
    layoutVariant: 'reference',
    seoTitle: 'FileRecycled vs FileDeleted in Purview UAL',
    title: 'FileRecycled vs FileDeleted: Interpreting SharePoint Deletion Events',
    description: 'Stop misreading SharePoint deletion audits by comparing FileRecycled, FileDeleted, and Recycle Bin purge events inside Microsoft Purview UAL.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileRecycled vs FileDeleted SharePoint',
    mitreId: 'T1485',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'FileRecycled logs reversible moves into the SharePoint Online or OneDrive first-stage Recycle Bin, whereas FileDeleted fires on direct deletion paths, API calls, folder cascades, or permanent removals. Separating these operations—plus stage-one and stage-two purge events—prevents false panic over ordinary cleanup while spotlighting true permanent destruction during incident investigations.',
    intro: [
      'Incident responders frequently export SharePoint logs searching only for FileDeleted and wonder why a confirmed missing spreadsheet never appeared. Conversely, teams alerting blindly on FileRecycled drown in tickets from employees clearing old meeting decks.',
      'Understanding Microsoft Purview deletion taxonomy clarifies both recoverability and user intent immediately, letting SOC teams build accurate severity tiers.'
    ],
    deepDive: [
      'During normal SharePoint browser or OneDrive client deletion, Microsoft writes FileRecycled first because the item lands in the first-stage Recycle Bin. FileDeleted commonly surfaces when retention jobs, API endpoints, list operations, or bypass paths delete an item directly, or when investigating legacy workflows. Always query all four operations together—FileRecycled, FileDeleted, FileDeletedFirstStageRecycleBin, and FileDeletedSecondStageRecycleBin—to guarantee zero blind spots.'
    ],
    scenario: [
      'A manager reported 18 missing quarterly forecasts from /sites/Sales. Initial searches strictly for FileDeleted returned zero results, causing confusion until the analyst widened the Purview query to include FileRecycled. AuditVane immediately displayed all 18 FileRecycled events executed by an accidental folder drag-and-delete from 192.0.2.21, confirming fast self-service recovery.'
    ],
    fieldTable: [
      ['FileRecycled', 'Item moved into first-stage site Recycle Bin', 'Recoverable; alert only on abnormal volume bursts'],
      ['FileDeleted', 'Direct deletion, API delete, or non-recycled removal', 'Check immediately for sabotage or retention gaps'],
      ['FileDeletedFirstStageRecycleBin', 'Explicit purge from first-stage Recycle Bin', 'Signals deliberate multi-step cleanup'],
      ['FileDeletedSecondStageRecycleBin', 'Permanent purge from second-stage Recycle Bin', 'Critical evidence-destruction indicator'],
      ['SourceRelativeUrl', 'Original folder prior to deletion', 'Confirms impacted business library path']
    ],
    comparisonTitle: 'Complete SharePoint Deletion Operation Matrix',
    comparisonHeaders: ['Purview Operation', 'Reversibility', 'Typical Trigger & Alert Tier'],
    comparisonRows: [
      ['FileRecycled', 'High (93-day bin window)', 'Browser or sync delete — Medium on burst'],
      ['FileDeleted', 'Varies (check retention hold)', 'API, bypass, or list delete — High on burst'],
      ['FileDeletedFirstStageRecycleBin', 'Admin only (stage two)', 'Manual bin clearing — High'],
      ['FileDeletedSecondStageRecycleBin', 'Hold/backup only', 'Manual permanent purge — Critical']
    ],
    jsonTitle: 'Sample FileRecycled AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T13:20:44Z",\n  "Operation": "FileRecycled",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "sales.rep@contoso-demo.invalid",\n  "ClientIP": "192.0.2.21",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Sales",\n  "SourceRelativeUrl": "Shared Documents/Forecasts",\n  "SourceFileName": "Q4-Pipeline-North.xlsx",\n  "ItemType": "File"\n}',
    jsonWalkthrough: [
      'Notice the identical schema between FileRecycled and FileDeleted—only the Operation name distinguishes safe Recycle Bin staging from direct removal.',
      'Querying all four deletion operations together avoids empty search results like the missing forecasts case.'
    ],
    commandTitle: 'Export All Four Deletion Operations Together',
    commandSample: '# Combined Purview sweep covering every deletion tier\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations FileRecycled,FileDeleted,FileDeletedFirstStageRecycleBin,FileDeletedSecondStageRecycleBin `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_All_Deletions.csv -NoTypeInformation\n\n// Sentinel KQL deletion-tier breakdown\nOfficeActivity\n| where Operation in ("FileRecycled","FileDeleted","FileDeletedFirstStageRecycleBin","FileDeletedSecondStageRecycleBin")\n| summarize Count=count() by Operation, UserId, SiteUrl\n| order by Count desc',
    commandOutputTitle: 'Sample Deletion Tier Breakdown',
    commandOutputSample: 'Operation     UserId                          SiteUrl                                        Count\n---------     ------                          -------                                        -----\nFileRecycled  sales.rep@contoso-demo.invalid  https://contoso-demo.sharepoint.com/sites/Sales 18',
    triageSteps: [
      'Never query FileDeleted alone—always include FileRecycled and both Recycle Bin purge operations.',
      'Group results by Operation and UserId inside AuditVane to distinguish single-step accidents from multi-stage wipes.',
      'Check elapsed time between FileRecycled and stage-one/stage-two purges to judge intent.',
      'Verify FileRestored rows afterward to confirm whether the user already corrected an accidental move.'
    ],
    verificationChecklist: [
      'All four SharePoint deletion operations included in the audit sweep.',
      'Recoverability tier confirmed for every missing business document.',
      'Follow-on FileRestored events checked before issuing incident escalations.'
    ],
    pitfalls: [
      'Alerts built exclusively on FileDeleted silently miss insiders who move entire libraries into the Recycle Bin using standard browser Delete actions.',
      'Retention-locked libraries block permanent deletion behind the scenes while still emitting user-facing FileRecycled entries—always verify Preservation Hold Library copies.'
    ],
    faqs: [
      { q: 'Why did my FileDeleted search come back empty for a missing file?', a: 'Standard UI deletions emit FileRecycled instead of FileDeleted, so querying both operations is mandatory.' },
      { q: 'Should SOC teams page on every FileRecycled event?', a: 'No. Page on rapid bursts, sensitive sites, or paired Recycle Bin purges while keeping single FileRecycled events for forensic correlation.' },
      { q: 'Does FileRecycled record folder deletions too?', a: 'Yes, SharePoint emits FileRecycled (or FolderRecycled variants) with ItemType indicating whether a file or folder container moved.' }
    ]
  },
  {
    slug: 'filerestored-sharepoint-recovery-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'FileRestored Post-Incident Recovery Audit',
    title: 'FileRestored Audit Verification for Post-Incident SharePoint Recovery',
    description: 'Validate recovery completeness and spot stealthy rollback tampering by auditing FileRestored records across SharePoint Online and OneDrive.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileRestored SharePoint recovery audit',
    mitreId: 'T1565',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'FileRestored records every file brought back from a SharePoint Online or OneDrive Recycle Bin under Purview RecordType 6. After mass-deletion or ransomware incidents, reconciling FileRestored counts against FileRecycled and FileDeleted inventories proves recovery completeness—while unexpected FileRestored hits can expose attackers reviving archived credentials or deprecated contracts.',
    intro: [
      'Recovery is rarely verified solely by asking site owners whether folders look right again. In regulated incidents, auditors and legal counsel expect quantitative proof that every impacted file was restored—or formally accounted for.',
      'FileRestored also serves an unexpected hunting role: an attacker probing an executive Recycle Bin can restore months-old drafts containing legacy API keys, bank statements, or terminated vendor contracts that nobody realized were still sitting in stage one.'
    ],
    deepDive: [
      'Match each restored SourceFileName and SourceRelativeUrl back against earlier FileRecycled events to compute an exact restoration delta. Watch closely when FileRestored originates from a user who did not delete the item—especially inside OneDrive or high-sensitivity HR sites—as attackers may recover previously discarded secrets just long enough to download and re-recycle them.'
    ],
    scenario: [
      'After containing a contractor deletion event touching 115 files in /sites/Contracts, IT reported recovery complete. Reconciling FileRestored against FileRecycled inside AuditVane caught 9 unrecovered PDFs tucked inside a nested Archive folder, enabling complete restoration prior to closing the compliance ticket.'
    ],
    fieldTable: [
      ['Operation: FileRestored', 'Item recovered from Recycle Bin to library', 'Unexpected restore of old credentials or drafts'],
      ['SourceFileName', 'Name of restored document', 'Compare 1:1 against incident deletion export'],
      ['SourceRelativeUrl', 'Destination path receiving restored file', 'Verify original path permissions remained intact'],
      ['UserId', 'Admin or user initiating recovery', 'Restore by unrelated user after hours'],
      ['ClientIP', 'IP executing restore action', 'Validate matches authorized responder network']
    ],
    comparisonTitle: 'Authorized Recovery vs. Suspicious Recycle Bin Revival',
    comparisonHeaders: ['Context', 'Authorized Incident Restore', 'Suspicious Archive Revival'],
    comparisonRows: [
      ['Initiating Actor', 'Ticketed Site Admin or responder', 'Non-owner or compromised account'],
      ['File Profile', 'Recently deleted active business records', 'Old password lists, M&A drafts, or tax filings'],
      ['Following Action', 'Verification reads and integrity check', 'Immediate FileDownloaded followed by FileRecycled']
    ],
    jsonTitle: 'Sample FileRestored AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T10:15:33Z",\n  "Operation": "FileRestored",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "sp.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.10",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Contracts",\n  "SourceRelativeUrl": "Shared Documents/Archive",\n  "SourceFileName": "Master-NDA-2025.pdf"\n}',
    jsonWalkthrough: [
      'Exporting FileRestored timestamps alongside ClientIP 192.0.2.10 produces an auditable chain of custody proving authorized administrative recovery.',
      'Left-joining FileRecycled SourceFileName values against FileRestored isolates any forgotten files immediately.'
    ],
    commandTitle: 'Reconcile FileRecycled vs. FileRestored in KQL',
    commandSample: '# PowerShell export for FileRestored\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations FileRestored -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_Restored.csv -NoTypeInformation\n\n// Sentinel KQL reconciliation gap check\nlet Deleted = OfficeActivity | where Operation == "FileRecycled" and SiteUrl has "/sites/Contracts" | distinct SourceFileName;\nlet Restored = OfficeActivity | where Operation == "FileRestored" and SiteUrl has "/sites/Contracts" | distinct SourceFileName;\nDeleted | where SourceFileName !in (Restored)',
    commandOutputTitle: 'Sample Missing Recovery Gap List',
    commandOutputSample: 'SourceFileName\n--------------\nVendor-Addendum-Q1.pdf\nEU-DPA-Signed-2025.pdf',
    triageSteps: [
      'Export FileRecycled, FileDeleted, and FileRestored covering both the incident window and recovery window.',
      'Compare distinct deleted filenames against restored filenames to catch overlooked nested folders.',
      'Confirm the restored files landed under expected site permissions without inheriting overly broad links.',
      'Hunt for unexpected FileRestored-then-FileDownloaded sequences outside approved recovery tickets.'
    ],
    verificationChecklist: [
      'Zero unexplained delta remains between deleted and restored file inventories.',
      'Authorized responder UserId and ClientIP confirmed on every recovery event.',
      'Spot-check confirms restored documents open cleanly without corruption.'
    ],
    pitfalls: [
      'FileRestored tracks Recycle Bin restores, whereas version rollbacks and full OneDrive point-in-time Files Restore may emit different modification telemetry—confirm recovery method before expecting counts to match.',
      'Restoring an item with the same name as a newly uploaded file can trigger suffix renaming or conflicts; verify exact filenames after restoration.'
    ],
    faqs: [
      { q: 'Can attackers abuse Recycle Bin restores?', a: 'Yes. Compromised accounts sometimes restore discarded spreadsheets or credential notes, download them, and recycle them again.' },
      { q: 'How do I prove every deleted file came back?', a: 'Run a set difference between incident-window FileRecycled/FileDeleted filenames and recovery-window FileRestored filenames.' },
      { q: 'Does restoring a file restore its old sharing links?', a: 'Always check existing sharing permissions after recovery and remove any unauthorized external or Anyone links.' }
    ]
  },
  {
    slug: 'filemoved-sharepoint-staging-exfil-logs',
    layoutVariant: 'hunting',
    seoTitle: 'FileMoved Cross-Site Staging Forensics',
    title: 'FileMoved Audit Hunting for Cross-Site Staging & Exfiltration Prep',
    description: 'Detect staging before theft by hunting FileMoved records across SharePoint Online sites, OneDrive libraries, and externally shared folders.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileMoved SharePoint staging exfiltration',
    mitreId: 'T1074',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'FileMoved logs when a SharePoint Online or OneDrive file relocates between folders or sites under Purview RecordType 6, capturing both source and destination paths. Attackers and insiders move confidential files into personal OneDrive staging folders or existing guest-accessible directories to consolidate data and inherit external permissions without creating suspicious new sharing links.',
    intro: [
      'Not all exfiltration leaves a noisy AnonymousLinkCreated event on a sensitive Finance folder. Savvy insiders instead move target spreadsheets into a folder already shared with an external partner—or into their own OneDrive root—where they can download or sync them quietly later.',
      'Because a move removes the file from its original library path, FileMoved can double as both staging preparation and sabotage when teams suddenly lose visibility into key operating files.'
    ],
    deepDive: [
      'Focus on SourceRelativeUrl versus DestinationRelativeUrl (and DestinationFileName or cross-site URLs). Moves leaving restricted departments (/sites/HR, /sites/Finance, /sites/Legal) toward personal OneDrive URLs or externally shared team sites warrant immediate triage. Pair FileMoved with SharingSet and FileDownloaded logs on the destination folder to catch quiet handoffs.'
    ],
    scenario: [
      'A departing product manager triggered 19 FileMoved entries relocating Q1 pricing models from /sites/Product-Restricted into a pre-existing /sites/Vendor-Portal/Shared-Drop folder already accessible to external guests, executing from 198.51.100.90. No new sharing links fired, yet tracking DestinationRelativeUrl caught the staging move before external downloads completed.'
    ],
    fieldTable: [
      ['Operation: FileMoved', 'Relocation of file between folders or sites', 'Cross-site move from restricted library to shared hub'],
      ['SourceRelativeUrl', 'Original folder holding the file', 'Protected HR, Legal, Finance, or R&D location'],
      ['DestinationRelativeUrl', 'New folder path receiving the file', 'Personal OneDrive or guest-enabled collaboration folder'],
      ['DestinationFileName', 'Filename after relocation', 'Renamed extension or disguised archive title'],
      ['ClientIP / UserId', 'Origin IP and account moving file', 'Off-hours or departing-employee activity']
    ],
    comparisonTitle: 'Routine Reorg vs. Staging-for-Exfiltration Moves',
    comparisonHeaders: ['Metric', 'Normal Library Cleanup', 'Exfiltration Staging Move'],
    comparisonRows: [
      ['Destination Scope', 'Subfolder inside the same team library', 'Different site, OneDrive, or guest-shared folder'],
      ['Permission Change', 'Equivalent internal access level', 'Moves from restricted group to broader/external ACL'],
      ['File Selection', 'Completed projects moving to Archive', 'Active high-value spreadsheets, keys, or contracts'],
      ['Follow-On Event', 'Quiet rest in Archive', 'Immediate FileDownloaded, sync, or guest access']
    ],
    jsonTitle: 'Sample FileMoved AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T19:33:14Z",\n  "Operation": "FileMoved",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "pm.lead@contoso-demo.invalid",\n  "ClientIP": "198.51.100.90",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Product-Restricted",\n  "SourceRelativeUrl": "Shared Documents/Pricing",\n  "SourceFileName": "2027-Tier-Model.xlsx",\n  "DestinationRelativeUrl": "/sites/Vendor-Portal/Shared-Drop",\n  "DestinationFileName": "2027-Tier-Model.xlsx"\n}',
    jsonWalkthrough: [
      'Comparing SourceRelativeUrl against DestinationRelativeUrl reveals a move straight out of Product-Restricted into Vendor-Portal/Shared-Drop.',
      'Always audit permissions on DestinationRelativeUrl rather than just checking whether a new sharing link was created on the source site.'
    ],
    commandTitle: 'Hunt Cross-Site FileMoved Staging via PowerShell & KQL',
    commandSample: '# PowerShell export for FileMoved events\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations FileMoved -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_FileMoved.csv -NoTypeInformation\n\n// Sentinel KQL cross-site move hunt\nOfficeActivity\n| where Operation == "FileMoved"\n| where isnotempty(DestinationRelativeUrl)\n| summarize Moves=count(), DestFolders=make_set(DestinationRelativeUrl, 10) by UserId, SiteUrl, bin(TimeGenerated, 1h)\n| where Moves >= 10\n| order by Moves desc',
    commandOutputTitle: 'Sample Cross-Site Move Detection Output',
    commandOutputSample: 'UserId                         SiteUrl                                                      Moves DestFolders\n------                         -------                                                      ----- -----------\npm.lead@contoso-demo.invalid   https://contoso-demo.sharepoint.com/sites/Product-Restricted 19    ["/sites/Vendor-Portal/Shared-Drop"]',
    triageSteps: [
      'Export FileMoved events alongside FileCopied and inspect DestinationRelativeUrl values in AuditVane.',
      'Flag moves leaving sensitive department sites toward /personal/ OneDrive URLs or guest-enabled sites.',
      'Check existing guest members and Anyone links on the destination folder to measure inherited exposure.',
      'Verify whether external accounts or departing users logged FileDownloaded against the destination copy.',
      'Return relocated files to protected libraries and review DLP/sensitivity-label policies blocking external sharing.'
    ],
    verificationChecklist: [
      'Every cross-site destination folder audited for pre-existing guest or public links.',
      'Moved files returned to authorized source libraries.',
      'Destination downloads ruled out for both source and renamed filenames.'
    ],
    pitfalls: [
      'Moving a file into a different site breaks old links and can look identical to missing files—investigate FileMoved whenever owners report vanished documents without FileRecycled hits.',
      'Some cross-site moves generate paired FileCopied and FileDeleted records internally depending on client workflow, so query both operations.'
    ],
    faqs: [
      { q: 'Can moving a file expose it externally without creating a new link?', a: 'Yes. Moving a file into a folder already shared externally lets existing guests or link holders read the file immediately.' },
      { q: 'Why do attackers stage files in OneDrive instead of SharePoint?', a: 'Personal OneDrive folders carry weaker departmental monitoring and simpler local sync paths for departing insiders.' },
      { q: 'Does Purview keep sensitivity labels after FileMoved?', a: 'Yes, Purview encryption labels travel with supported Office files, though unlabelled PDFs and CSVs lose folder-level ACL protection.' }
    ]
  },
  {
    slug: 'filecopied-sharepoint-onedrive-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'FileCopied Data Duplication Hunting',
    title: 'FileCopied Audit Logs: Hunting Shadow Duplication Across OneDrive & Sites',
    description: 'Spot quiet data duplication inside Microsoft 365 by hunting FileCopied events that replicate sensitive documents into unmonitored OneDrive libraries.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileCopied SharePoint OneDrive audit',
    mitreId: 'T1074',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'FileCopied records internal duplication of SharePoint Online or OneDrive files into another folder or site under Purview RecordType 6. Because originals stay untouched, teams rarely notice shadow copies quietly accumulating in personal OneDrive folders or guest-accessible sites where insiders later export, sync, or share them outside departmental oversight.',
    intro: [
      'A move attracts immediate complaints when colleagues cannot locate Monday morning budget sheets. A copy leaves the original file completely intact, giving insiders and compromised accounts a stealthy way to build a private mirror inside personal OneDrive storage.',
      'Reviewing FileCopied highlights unauthorized shadow repositories before bulk downloads ever occur, protecting sensitive assets that lack strict site-level monitoring.'
    ],
    deepDive: [
      'Inspect DestinationRelativeUrl and DestinationFileName to detect copies migrating out of restricted team sites into personal OneDrive URLs or broad collaboration hubs. Notice also that renaming during copy (for instance copying Customer-List.xlsx to notes.dat) attempts to evade filename-based DLP checks. Always pivot onto the destination path for follow-on FileDownloaded, FileSyncDownloadedFull, or sharing events.'
    ],
    scenario: [
      'An account executive preparing to join a competitor copied 74 account dossiers from /sites/Key-Accounts into their personal OneDrive /Documents/Personal-Notes using browser Copy To from 203.0.113.48. Original team files never disappeared, yet FileCopied telemetry exposed the full staging mirror two days prior to notice.'
    ],
    fieldTable: [
      ['Operation: FileCopied', 'Duplicate created inside SharePoint or OneDrive', 'Copy spikes from restricted sites into OneDrive'],
      ['SourceRelativeUrl', 'Source folder containing original asset', 'Sensitive CRM, HR, IP, or financial directory'],
      ['DestinationRelativeUrl', 'Folder holding the duplicate copy', 'Personal OneDrive or lower-trust site'],
      ['DestinationFileName', 'Filename assigned to duplicate', 'Renamed extension masking original document type'],
      ['ClientIP', 'Origin IP executing copy action', 'External or non-corporate workstation']
    ],
    comparisonTitle: 'FileCopied vs. FileMoved Operational Impact',
    comparisonHeaders: ['Factor', 'FileMoved', 'FileCopied'],
    comparisonRows: [
      ['Original File State', 'Removed from source folder', 'Remains intact (zero user disruption)'],
      ['Detection Visibility', 'Owners may report missing document', 'Silent until audit logs are reviewed'],
      ['Common Abuse Case', 'Bypassing ACLs or disrupting teams', 'Building persistent shadow exfil mirror'],
      ['Required Follow-Up', 'Restore file + audit destination ACL', 'Delete shadow copy + audit destination downloads']
    ],
    jsonTitle: 'Sample FileCopied AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T15:08:27Z",\n  "Operation": "FileCopied",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "acct.exec@contoso-demo.invalid",\n  "ClientIP": "203.0.113.48",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Key-Accounts",\n  "SourceRelativeUrl": "Shared Documents/EMEA",\n  "SourceFileName": "Enterprise-Renewal-List.xlsx",\n  "DestinationRelativeUrl": "/personal/acct_exec/Documents/Personal-Notes",\n  "DestinationFileName": "Enterprise-Renewal-List.xlsx"\n}',
    jsonWalkthrough: [
      'The destination path /personal/acct_exec/Documents/Personal-Notes signals cross-boundary staging from a shared corporate site into personal OneDrive.',
      'Re-run a Purview query targeting that exact destination folder to confirm whether downloads or Anyone links followed.'
    ],
    commandTitle: 'Hunt Copies into Personal OneDrive via PowerShell & KQL',
    commandSample: '# PowerShell export for FileCopied\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations FileCopied -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_FileCopied.csv -NoTypeInformation\n\n// Sentinel KQL shadow copies into OneDrive\nOfficeActivity\n| where Operation == "FileCopied" and DestinationRelativeUrl has "/personal/"\n| summarize Copies=count(), Sources=make_set(SourceFileName, 15) by UserId, DestinationRelativeUrl\n| where Copies >= 10\n| order by Copies desc',
    commandOutputTitle: 'Sample OneDrive Staging Discovery',
    commandOutputSample: 'UserId                           DestinationRelativeUrl                          Copies\n------                           ----------------------                          ------\nacct.exec@contoso-demo.invalid   /personal/acct_exec/Documents/Personal-Notes    74',
    triageSteps: [
      'Query FileCopied for copies originating in sensitive sites and landing in /personal/ or guest-enabled sites.',
      'Check if DestinationFileName altered extensions or scrubbed confidential keywords.',
      'Search AuditVane for FileDownloaded, FileSyncDownloadedFull, and sharing events on the destination copy.',
      'Purge confirmed unauthorized duplicates after preserving forensic metadata.',
      'Audit whether Purview DLP policies block copying labeled documents into unapproved libraries.'
    ],
    verificationChecklist: [
      'All shadow copies inventoried with source and destination URLs.',
      'External sharing and sync activity checked against destination paths.',
      'Unauthorized duplicates removed after legal hold approval.'
    ],
    pitfalls: [
      'Template libraries generate legitimate FileCopied traffic when project teams spin up new folders—exclude known boilerplate template paths when tuning alerts.',
      'Check both source-side and destination-side site logs when cross-tenant or cross-geo copying happens so no partial rows are dropped.'
    ],
    faqs: [
      { q: 'Why do insiders prefer FileCopied over FileMoved?', a: 'Because leaving the original file in place prevents colleagues from noticing anything missing while staging proceeds quietly.' },
      { q: 'Does FileCopied catch renamed duplicates?', a: 'Yes, comparing SourceFileName against DestinationFileName reveals extension swaps or obfuscated naming.' },
      { q: 'What follow-on log proves the shadow copy left the tenant?', a: 'Pivot onto DestinationRelativeUrl for FileDownloaded, FileSyncDownloadedFull, or AnonymousLinkUsed events.' }
    ]
  },
  {
    slug: 'filerenamed-sharepoint-ransomware-detection',
    layoutVariant: 'hunting',
    seoTitle: 'FileRenamed Ransomware Extension Hunting',
    title: 'FileRenamed Audit Hunting for Cloud Ransomware & Extension Masquerading',
    description: 'Catch synced ransomware encryption and disguised exfiltration staging early by monitoring FileRenamed extension changes in SharePoint Online.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileRenamed SharePoint ransomware',
    mitreId: 'T1486',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'FileRenamed fires in Purview RecordType 6 whenever a SharePoint Online or OneDrive file or extension changes, recording both SourceFileName and DestinationFileName. Defenders hunt it for two critical scenarios: mass extension append bursts synced from ransomware-infected endpoints, and covert masquerading where insiders rename spreadsheets or archives to benign extensions to evade filename-based exfiltration monitoring.',
    intro: [
      'When ransomware hits a Windows or macOS workstation linked to OneDrive sync, encryption almost always leaves a loud renaming trail—converting hundreds of .docx and .xlsx items into unfamiliar extensions within seconds as OneDrive dutifully mirrors changes to SharePoint.',
      'Even outside ransomware, attackers rename staging archives (for example changing payroll CSV files to .txt or generic draft names) to slip past casual log reviews. FileRenamed preserves both names side by side.'
    ],
    deepDive: [
      'Compare the extension of SourceFileName against DestinationFileName. Identical extension renames (Draft.docx to Final-v2.docx) are normal office work. Rapid mass shifts from common office extensions to one uniform unknown suffix (such as .locked or random strings) signal synced encryption immediately. Automated KQL checks for distinct original filenames mapping to a single new extension deliver near-zero false positives.'
    ],
    scenario: [
      'At 09:42 UTC, ops.user@contoso-demo.invalid generated 418 FileRenamed events in /sites/Logistics from 192.0.2.177, rewriting .pdf and .xlsx files to .encdemo via the OneDrive desktop sync client. Automated SOC alerting triggered endpoint isolation within six minutes, limiting blast radius to a single library recovered via SharePoint Files Restore.'
    ],
    fieldTable: [
      ['Operation: FileRenamed', 'Filename or extension changed in SharePoint/OneDrive', 'Mass uniform suffix changes across folders'],
      ['SourceFileName', 'Original name prior to rename', 'Normal office extensions (.docx, .xlsx, .pdf)'],
      ['DestinationFileName', 'New name after rename', 'Unknown locked extension or obfuscated alias'],
      ['UserAgent', 'Client issuing rename', 'OneDrive sync client during encryption wave'],
      ['ClientIP', 'Origin IP of rename burst', 'Infected office host or unusual remote IP']
    ],
    comparisonTitle: 'Normal Renaming vs. Malicious Extension Changes',
    comparisonHeaders: ['Pattern', 'Routine Work', 'Ransomware / Staging Masquerade'],
    comparisonRows: [
      ['Volume', '1 to 5 renames per session', '100+ renames in minutes or 3 to 20 targeted files'],
      ['Extension Change', 'Unchanged (.docx to .docx)', 'Uniform unknown suffix or .xlsx/.csv swapped to .txt/.log'],
      ['UserAgent', 'Browser or Office app', 'OneDrive sync client (encryption) or API/browser (masquerade)']
    ],
    jsonTitle: 'Sample FileRenamed AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T09:42:18Z",\n  "Operation": "FileRenamed",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "ops.user@contoso-demo.invalid",\n  "ClientIP": "192.0.2.177",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Logistics",\n  "SourceFileName": "Carrier-Manifest-Q4.xlsx",\n  "DestinationFileName": "Carrier-Manifest-Q4.xlsx.encdemo",\n  "UserAgent": "OneDriveSyncClient/24.210"\n}',
    jsonWalkthrough: [
      'Appending .encdemo onto Carrier-Manifest-Q4.xlsx via OneDriveSyncClient provides immediate proof of endpoint encryption syncing into the cloud.',
      'Collecting the earliest CreationTime across the burst sets the exact rollback target for OneDrive or SharePoint Files Restore.'
    ],
    commandTitle: 'Detect Extension-Change Storms via PowerShell & KQL',
    commandSample: '# PowerShell export for FileRenamed\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -Operations FileRenamed -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_FileRenamed.csv -NoTypeInformation\n\n// Sentinel KQL mass extension-change hunt\nOfficeActivity\n| where Operation == "FileRenamed"\n| extend OldExt=tolower(tostring(split(SourceFileName, ".")[-1])), NewExt=tolower(tostring(split(DestinationFileName, ".")[-1]))\n| where OldExt != NewExt\n| summarize RenamedFiles=count(), NewExts=make_set(NewExt, 5) by UserId, ClientIP, bin(TimeGenerated, 5m)\n| where RenamedFiles >= 30\n| order by RenamedFiles desc',
    commandOutputTitle: 'Sample Mass Extension Change Alert',
    commandOutputSample: 'UserId                         ClientIP      RenamedFiles NewExts\n------                         --------      ------------ -------\nops.user@contoso-demo.invalid  192.0.2.177   418          ["encdemo"]',
    triageSteps: [
      'Isolate the originating synced workstation via EDR and pause OneDrive sync immediately.',
      'Export FileRenamed and FileModified events to confirm every affected SiteUrl and folder.',
      'Identify the exact new suffix and check neighboring sites for spread via shared synced libraries.',
      'Verify whether any targeted single-file extension swaps mask spreadsheets or archives prior to download.',
      'Restore affected SharePoint libraries to the clean timestamp immediately preceding the first FileRenamed burst.'
    ],
    verificationChecklist: [
      'Source endpoint isolated and unlinked from OneDrive sync.',
      'All impacted SiteUrls and new file extensions cataloged.',
      'Clean restore point executed and verified by library owners.'
    ],
    pitfalls: [
      'Legacy migrations sometimes batch-rename extensions (such as .xls to .xlsx or .doc to .docx) via admin scripts—maintain a known-migration exclusion window.',
      'Double extensions like .pdf.locked need full split logic on the final dot so analytics do not misclassify them as unchanged.'
    ],
    faqs: [
      { q: 'Does OneDrive block ransomware extensions automatically?', a: 'Microsoft 365 includes built-in ransomware detection alerts and Files Restore, yet layered FileRenamed monitoring catches novel suffixes and staging masquerading earlier.' },
      { q: 'Why watch small FileRenamed counts too?', a: 'Attackers occasionally rename a single sensitive spreadsheet to a harmless extension right before creating a sharing link.' },
      { q: 'Can SharePoint revert renamed encrypted files?', a: 'Yes, Files Restore and item version history roll back libraries cleanly when invoked inside the retention window.' }
    ]
  },
  {
    slug: 'fileuploaded-sharepoint-malware-staging-logs',
    layoutVariant: 'playbook',
    seoTitle: 'FileUploaded Malware Staging Detection',
    title: 'FileUploaded SharePoint Logs: Detecting Malware Hosting & Phish Staging',
    description: 'Hunt malicious payloads, spoofed invoices, and credential-harvesters staged inside SharePoint Online and OneDrive via FileUploaded audit logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileUploaded SharePoint malware staging',
    mitreId: 'T1105',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'FileUploaded records new files written to SharePoint Online, OneDrive, or Teams storage under Purview RecordType 6. Attackers abuse trusted sharepoint.com URLs to host lure PDFs, HTML phishing pages, and malicious executables so outbound links bypass email reputation checks. Pairing FileUploaded with high-risk extensions and AnonymousLinkCreated events exposes internal malware staging immediately.',
    intro: [
      'Compromised employee OneDrive accounts double as high-reputation hosting platforms. Phishing messages linking to a legitimate tenant sharepoint.com address routinely earn higher user trust and slip past URL filters that block newly registered domains.',
      'Tracking FileUploaded reveals the exact moment an intruder drops a lure PDF, macro document, archive, or HTML attachment into cloud storage—often minutes before external sharing links fire.'
    ],
    deepDive: [
      'Prioritize uploads of unexpected executable, script, archive, or HTML/SVG lure extensions (.html, .htm, .svg, .iso, .lnk, .zip, .xlsm, .one) into OneDrive personal sites or shared Teams chat folders. Correlate FileUploaded with AnonymousLinkCreated, SecureLinkCreated, and Defender for Office 365 file alerts to trace both hosting creation and downstream distribution to internal colleagues or external victims.'
    ],
    scenario: [
      'Following an AiTM sign-in from 198.51.100.201, compromised account ap.specialist@contoso-demo.invalid generated FileUploaded for Remittance-Notice.html and Invoice-Scan.svg inside OneDrive /Documents/Microsoft Teams Chat Files, followed 90 seconds later by AnonymousLinkCreated. Rapid triage removed both payloads and revoked public URLs before external recipients clicked.'
    ],
    fieldTable: [
      ['Operation: FileUploaded', 'New file uploaded into SharePoint, OneDrive, or Teams', 'Lure extensions paired immediately with link creation'],
      ['SourceFileName / Extension', 'Uploaded filename and suffix', '.html, .svg, .iso, .zip, .xlsm, or double extensions'],
      ['SiteUrl / SourceRelativeUrl', 'Hosting site or Teams chat folder', 'Personal OneDrive or public-facing collaboration site'],
      ['ClientIP', 'Origin IP performing the upload', 'Known proxy, foreign ASN, or risky Entra session'],
      ['UserAgent', 'Client uploading payload', 'Scripted HTTP tool or non-standard browser']
    ],
    comparisonTitle: 'Routine Collaboration Upload vs. Malware / Lure Staging',
    comparisonHeaders: ['Factor', 'Routine Business Upload', 'Attacker Hosting Upload'],
    comparisonRows: [
      ['File Extension', '.docx, .xlsx, .pptx, benign .pdf', '.html, .svg, .iso, .lnk, .zip, .xlsm'],
      ['Subsequent Event', 'Team comments or edits', 'AnonymousLinkCreated or outbound email burst'],
      ['Upload Origin', 'Managed corp IP during work hours', 'Anomalous ClientIP matching risky Entra sign-in'],
      ['Folder Target', 'Active project document library', 'OneDrive root or Teams Chat Files folder']
    ],
    jsonTitle: 'Sample FileUploaded AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-12T08:19:02Z",\n  "Operation": "FileUploaded",\n  "RecordType": 6,\n  "Workload": "OneDrive",\n  "UserId": "ap.specialist@contoso-demo.invalid",\n  "ClientIP": "198.51.100.201",\n  "SiteUrl": "https://contoso-demo-my.sharepoint.com/personal/ap_specialist",\n  "SourceRelativeUrl": "Documents/Microsoft Teams Chat Files",\n  "SourceFileName": "Remittance-Notice.html",\n  "SourceFileExtension": "html",\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"\n}',
    jsonWalkthrough: [
      'An .html upload into Microsoft Teams Chat Files from an anomalous IP warrants immediate phishing-lure inspection even before Defender flags the hash.',
      'Checking AnonymousLinkCreated within the next ten minutes confirms whether the uploader actively distributed the URL.'
    ],
    commandTitle: 'Hunt High-Risk FileUploaded Extensions via PowerShell & KQL',
    commandSample: '# PowerShell export for FileUploaded events\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations FileUploaded -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_FileUploaded.csv -NoTypeInformation\n\n// Sentinel KQL risky upload paired with sharing link\nOfficeActivity\n| where Operation == "FileUploaded" and tolower(SourceFileExtension) in ("html","htm","svg","iso","lnk","zip","xlsm","exe","js")\n| project TimeGenerated, UserId, ClientIP, SourceFileName, SiteUrl, SourceRelativeUrl\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Risky Upload Alert',
    commandOutputSample: 'TimeGenerated        UserId                               ClientIP       SourceFileName        SiteUrl\n-------------        ------                               --------       --------------        -------\n2026-12-12T08:19:02Z ap.specialist@contoso-demo.invalid   198.51.100.201 Remittance-Notice.html https://contoso-demo-my.sharepoint.com/...',
    triageSteps: [
      'Quarantine or remove confirmed malicious payloads from OneDrive or SharePoint without opening them directly in a live browser.',
      'Revoke every sharing link created on the uploaded ObjectId and check AnonymousLinkUsed for downstream clicks.',
      'Pivot on ClientIP and UserId in Entra Sign-In JSON and Exchange mail logs to identify the initial takeover and outbound phishing blast.',
      'Block malicious URLs or hashes inside Defender for Office 365 Tenant Allow/Block Lists.',
      'Reset user credentials, revoke active refresh tokens, and review Safe Attachments / SharePoint malware policies.'
    ],
    verificationChecklist: [
      'Uploaded lure or payload deleted and purged from sharing access.',
      'AnonymousLinkUsed and Teams/email distribution audited for victim clicks.',
      'Compromised uploader session revoked and MFA re-verified.'
    ],
    pitfalls: [
      'Web developers legitimately upload .html, .js, and .zip bundles into engineering sites—baseline site paths so security focuses on OneDrive, Finance, HR, and Teams Chat Files first.',
      'Also inspect FileUploaded for stolen data staged in ZIP form prior to outbound extraction, not solely incoming malware.'
    ],
    faqs: [
      { q: 'Why do phishers upload HTML files to OneDrive?', a: 'Trusted tenant sharepoint.com URLs bypass domain-age checks and encourage victims to trust credential-harvest links sent via email or Teams.' },
      { q: 'Does FileUploaded cover Microsoft Teams attachments?', a: 'Yes. Files uploaded into Teams chats or channels write to OneDrive or SharePoint and emit RecordType 6 FileUploaded events.' },
      { q: 'Should I download the suspect file locally to inspect it?', a: 'No. Inspect metadata and Defender threat signals first, or retrieve safely only inside an isolated analysis sandbox.' }
    ]
  },
  {
    slug: 'filesyncuploadedfull-onedrive-sync-forensics',
    layoutVariant: 'reference',
    seoTitle: 'FileSyncUploadedFull Sync Abuse Forensics',
    title: 'FileSyncUploadedFull: Auditing OneDrive Sync Client Uploads & Abuse',
    description: 'Interpret FileSyncUploadedFull records in Purview UAL to detect shadow uploads, ransomware sync pushes, and unmanaged endpoint synchronization.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'FileSyncUploadedFull OneDrive sync audit',
    mitreId: 'T1567',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'FileSyncUploadedFull logs complete file uploads pushed from the OneDrive desktop sync client into SharePoint Online or OneDrive under Purview RecordType 6. It differs from browser FileUploaded events by confirming local disk-to-cloud synchronization—critical for uncovering unauthorized personal-PC uploads, malware synced off home laptops, and bulk encrypted files overwritten during ransomware incidents.',
    intro: [
      'Employees routinely install the OneDrive desktop client on secondary laptops, syncing local Desktop and Documents folders straight into corporate cloud libraries. While convenient, that bridge works both ways: corporate files flow down (FileSyncDownloadedFull), and local files—including personal archives, infected attachments, or encrypted documents—flow straight up.',
      'Monitoring FileSyncUploadedFull illuminates which endpoints actively write into SharePoint via sync rather than web browsers.'
    ],
    deepDive: [
      'Compare FileSyncUploadedFull against IsManagedDevice and ClientIP. Authorized sync uploads should arrive from Intune-compliant devices matching expected corporate or known remote subnets. Unmanaged personal endpoints emitting sudden sync upload storms—or pushing unexpected archives and unknown extensions—signal either shadow IT spillover or a compromised home machine syncing malicious content straight into shared team folders.'
    ],
    scenario: [
      'An employee synced a personal home laptop to corporate SharePoint without Intune enrollment, triggering 129 FileSyncUploadedFull events from 203.0.113.133 containing archived personal backups and two infected installer ZIPs into /sites/Marketing. AuditVane highlighted IsManagedDevice false alongside rapid sync bursts, prompting admins to enforce tenant sync domain restrictions.'
    ],
    fieldTable: [
      ['Operation: FileSyncUploadedFull', 'Full file uploaded by OneDrive desktop sync client', 'Bursts from unmanaged home laptops or scripts'],
      ['IsManagedDevice', 'Device compliance reported to SharePoint', 'False values uploading into shared team libraries'],
      ['UserAgent', 'OneDrive sync client version string', 'Outdated or unexpected client identifiers'],
      ['SourceFileName / Extension', 'Uploaded local filename and extension', 'Encrypted suffixes, installers, or personal backups'],
      ['ClientIP', 'Origin IP of synced machine', 'Residential ISP or foreign network outside baseline']
    ],
    comparisonTitle: 'FileUploaded vs. FileSyncUploadedFull Forensic Differences',
    comparisonHeaders: ['Dimension', 'FileUploaded', 'FileSyncUploadedFull'],
    comparisonRows: [
      ['Upload Mechanism', 'Browser, Teams UI, or direct REST/Graph API', 'Desktop OneDrive sync engine'],
      ['Endpoint Implication', 'May run without local persistent sync', 'Proves a local synced folder exists on disk'],
      ['Key Risk', 'Web lure hosting or script drops', 'Shadow home-PC sync & ransomware mirror'],
      ['Hardening Control', 'DLP, SharePoint access policies', 'Require domain-joined or compliant PCs for sync']
    ],
    jsonTitle: 'Sample FileSyncUploadedFull AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-12T20:11:40Z",\n  "Operation": "FileSyncUploadedFull",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "marketing.user@contoso-demo.invalid",\n  "ClientIP": "203.0.113.133",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Marketing",\n  "SourceRelativeUrl": "Shared Documents/Uploads",\n  "SourceFileName": "Home-Archive-Tools.zip",\n  "IsManagedDevice": false,\n  "UserAgent": "OneDriveSyncClient/24.205"\n}',
    jsonWalkthrough: [
      'IsManagedDevice set to false paired with OneDriveSyncClient confirms an unmanaged PC is actively syncing files straight into a shared team site.',
      'Checking surrounding FileSyncDownloadedFull rows shows whether the same personal laptop also pulled confidential libraries down locally.'
    ],
    commandTitle: 'Audit Unmanaged OneDrive Sync Uploads via PowerShell & KQL',
    commandSample: '# PowerShell export for FileSyncUploadedFull\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations FileSyncUploadedFull -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SyncUploaded.csv -NoTypeInformation\n\n// Sentinel KQL unmanaged sync upload hunt\nOfficeActivity\n| where Operation == "FileSyncUploadedFull"\n| summarize Uploads=count(), Extensions=make_set(SourceFileExtension, 10) by UserId, ClientIP, IsManagedDevice\n| where IsManagedDevice == false or Uploads >= 50\n| order by Uploads desc',
    commandOutputTitle: 'Sample Unmanaged Sync Upload Summary',
    commandOutputSample: 'UserId                                 ClientIP       IsManagedDevice Uploads Extensions\n------                                 --------       --------------- ------- ----------\nmarketing.user@contoso-demo.invalid    203.0.113.133  False           129     ["zip","pdf","docx"]',
    triageSteps: [
      'Review IsManagedDevice and ClientIP to confirm whether the uploading endpoint is corporate-owned.',
      'Check concurrent FileSyncDownloadedFull activity from the same IP to scope potential outbound data exposure.',
      'Scan newly uploaded executables, scripts, or archives in Defender before colleagues open them.',
      'Configure OneDrive Admin Center sync restrictions to block syncing from non-domain-joined or non-compliant devices.',
      'Unlink unauthorized devices and revoke Entra sessions if an account left the company or was compromised.'
    ],
    verificationChecklist: [
      'Unmanaged syncing device identified and unlinked.',
      'Shared libraries checked for malicious or personal files synced upward.',
      'FileSyncDownloadedFull volume reviewed for the same actor and IP.'
    ],
    pitfalls: [
      'Users enabling Known Folder Move (Desktop/Documents backup) legitimately trigger initial bursts of FileSyncUploadedFull—confirm enrollment dates and Intune status before escalating.',
      'Some SharePoint configurations omit IsManagedDevice on older client builds, so cross-check device state in Entra Sign-In logs.'
    ],
    faqs: [
      { q: 'Does FileSyncUploadedFull prove malware came from the endpoint?', a: 'It proves the desktop sync engine uploaded the file; pair it with file-extension inspection and Defender alerts to confirm malice.' },
      { q: 'How do I stop employees syncing SharePoint onto home PCs?', a: 'Enable SharePoint Admin Access Control for unmanaged devices and restrict OneDrive sync strictly to compliant or domain-joined machines.' },
      { q: 'Is FileSyncUploadedFull part of the same event family as FileSyncDownloadedFull?', a: 'Yes, both record full local-to-cloud or cloud-to-local synchronization transfers under RecordType 6.' }
    ]
  },
  {
    slug: 'companylinkcreated-sharepoint-oversharing',
    layoutVariant: 'hunting',
    seoTitle: 'CompanyLinkCreated Over-Sharing Hunt',
    title: 'CompanyLinkCreated Audit Logs: Stopping Internal SharePoint Over-Sharing',
    description: 'Find tenant-wide SharePoint and OneDrive links that expose HR, payroll, and M&A files to every employee via CompanyLinkCreated audit monitoring.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'CompanyLinkCreated SharePoint oversharing',
    mitreId: 'T1530',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'CompanyLinkCreated logs under Purview RecordType 14 whenever a user creates a "People in your organization" sharing link on SharePoint Online or OneDrive. Because company-wide links grant read or edit access to every licensed employee—and drastically amplify blast radius during phishing or Copilot discovery—hunting CompanyLinkCreated prevents accidental internal exposure of payroll, legal, and executive data.',
    intro: [
      'Teams often disable anonymous external sharing yet leave "People in your organization" set as the tenant default link type. With one hurried click, a manager shares an executive bonus sheet with literally thousands of coworkers—plus any single phished inbox inside the company.',
      'Even worse, enterprise search and AI assistants faithfully honor effective permissions, instantly surfacing overshared files generated through CompanyLinkCreated links across the entire tenant.'
    ],
    deepDive: [
      'AuditVane rule AV-010 automatically flags CompanyLinkCreated because broad internal links erase least-privilege boundaries on confidential libraries. Inspect ObjectId, TargetUserOrGroupType, and EventData (View vs. Edit permissions). Prioritize Edit-enabled company links on HR, Finance, Legal, Security, and OneDrive personal folders, where accidental exposure enables both mass internal reading and silent tampering.'
    ],
    scenario: [
      'An HR analyst meant to share Compensation-Review-2026.xlsx with three directors, yet the tenant default sharing selector emitted CompanyLinkCreated with Edit permission on /personal/hr_analyst/Documents. Within hours, CompanyLinkUsed fired from unrelated departments until SOC triage revoked the link and switched the tenant default to "Only people with existing access."'
    ],
    fieldTable: [
      ['Operation: CompanyLinkCreated', 'Organization-wide link generated on item or folder', 'Created on HR, Legal, Finance, or Security assets'],
      ['ObjectId', 'Full URL of overshared document or folder', 'Contains payroll, NDA, credential, or board keywords'],
      ['UserId', 'Employee generating the broad link', 'Non-communications staff sharing restricted files'],
      ['UniqueSharingId', 'GUID identifying the created link', 'Join key for matching CompanyLinkUsed hits'],
      ['EventData / Permission', 'Whether link grants View or Edit access', 'Edit links multiply internal tampering risk']
    ],
    comparisonTitle: 'SharePoint Default Link Settings & Exposure Risk',
    comparisonHeaders: ['Default Link Option', 'Who Gains Access', 'Recommended Use'],
    comparisonRows: [
      ['Anyone with the link', 'Unauthenticated internet', 'Disable tenant-wide or narrow exception site'],
      ['People in your organization', 'All tenant employees and guests if allowed', 'Avoid as default; allow only for intranet hubs'],
      ['Specific people', 'Named recipients only', 'Preferred for intentional cross-team shares'],
      ['People with existing access', 'No new permissions granted', 'Safest tenant-wide default link setting']
    ],
    jsonTitle: 'Sample CompanyLinkCreated AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-13T11:02:51Z",\n  "Operation": "CompanyLinkCreated",\n  "RecordType": 14,\n  "Workload": "OneDrive",\n  "UserId": "hr.analyst@contoso-demo.invalid",\n  "ClientIP": "192.0.2.34",\n  "ObjectId": "https://contoso-demo-my.sharepoint.com/personal/hr_analyst/Documents/Compensation-Review-2026.xlsx",\n  "UniqueSharingId": "comp-link-90211",\n  "EventData": "Edit"\n}',
    jsonWalkthrough: [
      'EventData indicating Edit paired with Compensation-Review-2026.xlsx shows every employee with the URL could both read and alter executive salaries.',
      'Pivot on UniqueSharingId comp-link-90211 to find every CompanyLinkUsed event before revoking.'
    ],
    commandTitle: 'Hunt Sensitive CompanyLinkCreated Events via PowerShell & KQL',
    commandSample: '# PowerShell export for organization-wide links\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations CompanyLinkCreated -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_CompanyLinks.csv -NoTypeInformation\n\n// Sentinel KQL sensitive internal oversharing hunt\nOfficeActivity\n| where Operation == "CompanyLinkCreated"\n| where OfficeObjectId has_any ("HR","Payroll","Comp","Salary","Board","M&A","Secret","Password","Legal")\n| project TimeGenerated, UserId, OfficeObjectId, ClientIP\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Oversharing Alert Output',
    commandOutputSample: 'TimeGenerated        UserId                            OfficeObjectId\n-------------        ------                            --------------\n2026-12-13T11:02:51Z hr.analyst@contoso-demo.invalid   .../Compensation-Review-2026.xlsx',
    triageSteps: [
      'Review AuditVane AV-010 findings for CompanyLinkCreated rows touching restricted site paths or sensitive keywords.',
      'Pivot on ObjectId and UniqueSharingId to determine whether unauthorized employees already triggered CompanyLinkUsed.',
      'Confirm business intent with the document owner and revoke overshared Edit or View links immediately.',
      'Replace broad links with named Specific People shares containing least-privilege membership.',
      'Change SharePoint Admin default sharing link type to "Only people with existing access" to eliminate accidental clicks.'
    ],
    verificationChecklist: [
      'Confirmed overshared company links revoked on affected documents.',
      'CompanyLinkUsed access reviewed and reported to data owners if accessed.',
      'Tenant default sharing link reviewed and hardened away from organization-wide.'
    ],
    pitfalls: [
      'Internal marketing flyers and onboarding handbooks legitimately use organization-wide links—focus alerts on OneDrive personal sites, Finance, HR, Legal, and Security repositories.',
      'Revoking a broad link removes future access, yet any employee who already opened it may still hold downloaded copies; review FileDownloaded too.'
    ],
    faqs: [
      { q: 'Does CompanyLinkCreated expose files to external users?', a: 'No, only authenticated accounts in your directory—yet a single compromised employee mailbox or insider gains instant access.' },
      { q: 'Why does AuditVane flag CompanyLinkCreated under AV-010?', a: 'Because organization-wide links silently expand blast radius ahead of internal recon, BEC, and enterprise search indexing.' },
      { q: 'What is the safest tenant default sharing link type?', a: 'Set default link type to "Only people with existing access" so users must explicitly choose broader scopes.' }
    ]
  },
  {
    slug: 'companylinkused-sharepoint-access-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'CompanyLinkUsed Tenant-Wide Access Hunt',
    title: 'CompanyLinkUsed Forensics: Tracking Who Accessed Overshared Internal Links',
    description: 'Scope internal data exposure accurately by correlating CompanyLinkUsed telemetry with ObjectId, UserId, and downstream FileDownloaded logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'CompanyLinkUsed SharePoint audit log',
    mitreId: 'T1213',
    relatedRules: ['AV-007', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'CompanyLinkUsed fires in Purview RecordType 14 whenever an authenticated employee redeems an organization-wide SharePoint or OneDrive sharing link. During oversharing incidents or account takeovers, pivoting on ObjectId across CompanyLinkUsed events proves exactly which coworkers—or compromised accounts—opened the exposed link, turning speculative exposure assessments into definitive HR and legal read logs.',
    intro: [
      'When someone accidentally posts a payroll workbook link across a large company channel, leadership immediately asks one urgent question: who actually clicked it? Discovering CompanyLinkCreated proves risk, yet CompanyLinkUsed proves actual exposure.',
      'Unlike anonymous links, organization-wide links require authentication—meaning every CompanyLinkUsed record names the exact UserId, ClientIP, and timestamp of the click.'
    ],
    deepDive: [
      'Use UniqueSharingId or ObjectId to link creation and consumption cleanly. Separate the intended recipient list from unexpected departments, and cross-check every unexpected UserId against FileDownloaded and FileCopied logs on that same ObjectId to distinguish a brief accidental click from deliberate retention of the document.'
    ],
    scenario: [
      'Following accidental distribution of Bonus-Pool-2026.xlsx via a company-wide link, Legal demanded an exact access list within two hours. Filtering CompanyLinkUsed on ObjectId inside AuditVane returned 11 distinct UserIds: 3 authorized executives, 7 brief viewers with no downloads, and 1 unrelated contractor from 203.0.113.16 who immediately emitted FileDownloaded.'
    ],
    fieldTable: [
      ['Operation: CompanyLinkUsed', 'Employee opened an organization-wide sharing link', 'Clicks from unrelated departments or contractors'],
      ['UserId', 'Authenticated tenant user redeeming the link', 'Flag contractors, guests, or compromised accounts'],
      ['ObjectId', 'Document URL opened via company link', 'Joins cleanly back to CompanyLinkCreated'],
      ['UniqueSharingId', 'GUID of the specific link instance', 'Isolates exact link version when multiple exist'],
      ['ClientIP', 'Source IP used during redemption', 'Detect unmanaged devices or VPN exits']
    ],
    comparisonTitle: 'Click-Only Exposure vs. Post-Link Exfiltration',
    comparisonHeaders: ['Observed Sequence', 'Risk Interpretation', 'Recommended Response'],
    comparisonRows: [
      ['CompanyLinkUsed only', 'Brief view or link previewed', 'Document viewer + revoke link'],
      ['CompanyLinkUsed + FileAccessed', 'Full document read online', 'Notify data owner + interview unexpected viewer'],
      ['CompanyLinkUsed + FileDownloaded', 'Offline copy left tenant control', 'Full HR/Legal escalation + copy deletion attestation']
    ],
    jsonTitle: 'Sample CompanyLinkUsed AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-13T14:27:09Z",\n  "Operation": "CompanyLinkUsed",\n  "RecordType": 14,\n  "Workload": "OneDrive",\n  "UserId": "ext.contractor@contoso-demo.invalid",\n  "ClientIP": "203.0.113.16",\n  "ObjectId": "https://contoso-demo-my.sharepoint.com/personal/hr_analyst/Documents/Bonus-Pool-2026.xlsx",\n  "UniqueSharingId": "comp-link-90211"\n}',
    jsonWalkthrough: [
      'Because UserId is always populated on CompanyLinkUsed, analysts can reliably distinguish unexpected contractor clicks from authorized HR readers.',
      'Re-check FileDownloaded for ext.contractor@contoso-demo.invalid against Bonus-Pool-2026.xlsx immediately after 14:27:09Z.'
    ],
    commandTitle: 'List Every User Who Redeemed an Overshared Company Link',
    commandSample: '# PowerShell export for CompanyLinkUsed\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations CompanyLinkUsed -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_CompanyLinkUsed.csv -NoTypeInformation\n\n// Sentinel KQL exposure audit by ObjectId\nOfficeActivity\n| where Operation == "CompanyLinkUsed" and OfficeObjectId has "Bonus-Pool-2026.xlsx"\n| summarize Hits=count(), FirstSeen=min(TimeGenerated), IPs=make_set(ClientIP, 5) by UserId\n| order by FirstSeen asc',
    commandOutputTitle: 'Sample CompanyLinkUsed Exposure Table',
    commandOutputSample: 'UserId                                FirstSeen            Hits IPs\n------                                ---------            ---- ---\next.contractor@contoso-demo.invalid   2026-12-13T14:27:09Z 2    ["203.0.113.16"]',
    triageSteps: [
      'Locate the UniqueSharingId or ObjectId from the original CompanyLinkCreated incident record.',
      'Export all CompanyLinkUsed hits across the entire lifetime of the link.',
      'Cross-reference unexpected UserIds against FileDownloaded, FileCopied, and forward-sharing records.',
      'Revoke the company link immediately and reissue a Specific People share strictly to authorized users.',
      'Deliver the flattened CSV access matrix from AuditVane to HR, Legal, and the file owner.'
    ],
    verificationChecklist: [
      'Complete list of unique CompanyLinkUsed viewers extracted.',
      'Follow-on downloads and re-shares checked for every unexpected viewer.',
      'Exposed link confirmed revoked and replaced with least-privilege permissions.'
    ],
    pitfalls: [
      'Search crawlers or automated DLP scanners do not typically fire CompanyLinkUsed, yet clicking a link already granted via direct ACL can emit FileAccessed without CompanyLinkUsed—check both.',
      'Link expiration stops future hits, not local downloads already taken before revocation.'
    ],
    faqs: [
      { q: 'Does CompanyLinkUsed identify the exact person who clicked?', a: 'Yes, unlike AnonymousLinkUsed, organization-wide links require authentication and always log UserId.' },
      { q: 'Can one link generate multiple CompanyLinkUsed rows?', a: 'Yes, each subsequent redemption or session open can log another event—summarize by distinct UserId for executive reporting.' },
      { q: 'How do I revoke a company link without deleting the file?', a: 'Use Manage Access in SharePoint or PowerShell link removal to drop the sharing link while keeping the document intact.' }
    ]
  },
  {
    slug: 'securelinkcreated-external-sharing-forensics',
    layoutVariant: 'reference',
    seoTitle: 'SecureLinkCreated External Share Audit',
    title: 'SecureLinkCreated Forensics: Auditing Specific-People SharePoint Links',
    description: 'Monitor "Specific people" external and internal links via SecureLinkCreated to catch unauthorized recipient additions and partner-domain sprawl.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SecureLinkCreated SharePoint external share',
    mitreId: 'T1567',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'SecureLinkCreated logs under Purview RecordType 14 when a SharePoint Online or OneDrive user creates a "Specific people" link requiring recipient verification via Microsoft account or one-time passcode. Even though it blocks anonymous internet scraping, attackers and insiders abuse secure links to share confidential folders directly with personal webmail, burner domains, or competitor email addresses.',
    intro: [
      'Many organizations disable "Anyone" links and assume external sharing risk is solved. Unfortunately, insiders rarely need public anonymous URLs when they can simply create a "Specific people" secure link addressed to their own personal webmail account.',
      'SecureLinkCreated establishes the birth of every targeted link—letting defenders track which files are scoped for external redemption, what permission level was assigned, and which recipients were later added.'
    ],
    deepDive: [
      'Pair SecureLinkCreated with AddedToSecureLink and SecureLinkUsed. Notice that SecureLinkCreated alone sets up the link container (UniqueSharingId), while AddedToSecureLink often carries the explicit TargetUserOrGroupName email invited to redeem it. Check whether the link grants Edit versus View access and whether tenant external-sharing domain allowlists are configured properly.'
    ],
    scenario: [
      'Although contoso-demo.invalid blocked Anyone links tenant-wide, exiting analyst dev.lead@contoso-demo.invalid generated SecureLinkCreated on /sites/Engineering/Source-Archives from 192.0.2.99 and paired it with AddedToSecureLink inviting dev.personal@webmail-demo.invalid. Reviewing RecordType 14 events caught the personal-account exfiltration channel before resignation day.'
    ],
    fieldTable: [
      ['Operation: SecureLinkCreated', 'Specific-people link generated on item or folder', 'Creation paired with personal email invites'],
      ['UniqueSharingId', 'GUID binding link lifecycle events', 'Correlate to AddedToSecureLink and SecureLinkUsed'],
      ['ObjectId', 'Shared file or folder path', 'Sensitive IP, source code, or finance folders'],
      ['EventData', 'Permission granted (View vs. Edit)', 'External Edit links elevate tampering risk'],
      ['UserId / ClientIP', 'Link creator and origin network', 'Departing employee or risky Entra sign-in IP']
    ],
    comparisonTitle: 'Anonymous vs. Secure Specific-People SharePoint Links',
    comparisonHeaders: ['Attribute', 'AnonymousLinkCreated', 'SecureLinkCreated'],
    comparisonRows: [
      ['Recipient Auth', 'None (public URL)', 'Required (Entra, MSA, or OTP passcode)'],
      ['Forwarding Risk', 'Anyone with URL can open', 'Bound strictly to named recipients'],
      ['Key Exfil Vector', 'Personal download without login', 'Direct share to personal webmail or competitor'],
      ['Lifecycle Correlation', 'AnonymousLinkUsed / Removed', 'AddedToSecureLink / SecureLinkUsed / Removed']
    ],
    jsonTitle: 'Sample SecureLinkCreated AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T17:45:02Z",\n  "Operation": "SecureLinkCreated",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "dev.lead@contoso-demo.invalid",\n  "ClientIP": "192.0.2.99",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Engineering/Shared Documents/Source-Archives",\n  "UniqueSharingId": "sec-link-55401",\n  "EventData": "View"\n}',
    jsonWalkthrough: [
      'Take UniqueSharingId sec-link-55401 and search AddedToSecureLink to reveal every email address authorized to redeem this link.',
      'Checking EventData confirms read-only View versus Edit capability during incident scoping.'
    ],
    commandTitle: 'Pair SecureLinkCreated with AddedToSecureLink in KQL',
    commandSample: '# PowerShell export for SecureLink lifecycle\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations SecureLinkCreated,AddedToSecureLink,SecureLinkUsed `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SecureLinks.csv -NoTypeInformation\n\n// Sentinel KQL external secure link creation hunt\nOfficeActivity\n| where Operation in ("SecureLinkCreated","AddedToSecureLink")\n| project TimeGenerated, Operation, UserId, TargetUserOrGroupName, OfficeObjectId, ClientIP\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Secure Link Pairing Output',
    commandOutputSample: 'TimeGenerated        Operation          UserId                           TargetUserOrGroupName\n-------------        ---------          ------                           ---------------------\n2026-12-14T17:45:02Z SecureLinkCreated  dev.lead@contoso-demo.invalid    \n2026-12-14T17:45:04Z AddedToSecureLink  dev.lead@contoso-demo.invalid    dev.personal@webmail-demo.invalid',
    triageSteps: [
      'Export SecureLinkCreated alongside AddedToSecureLink and SecureLinkUsed for complete attribution.',
      'Extract external recipient domains from TargetUserOrGroupName to highlight personal webmail or unapproved competitors.',
      'Confirm whether the recipient redeemed the link or downloaded files via SecureLinkUsed and FileDownloaded.',
      'Revoke unauthorized secure links and restrict external sharing via domain allowlists in SharePoint Admin Center.'
    ],
    verificationChecklist: [
      'All external domains invited via secure links verified against approved partners.',
      'Unauthorized links revoked and recipient guest objects reviewed.',
      'Tenant external sharing allowlist evaluated to block personal webmail domains.'
    ],
    pitfalls: [
      'Creating a link for internal coworkers also fires SecureLinkCreated—filter TargetUserOrGroupName domains so external shares stand out clearly.',
      'Because the recipient email often sits on the paired AddedToSecureLink row two seconds later, inspecting SecureLinkCreated alone misses who received access.'
    ],
    faqs: [
      { q: 'Are Specific People links completely safe against insiders?', a: 'No. Insiders can still share folders directly to personal webmail accounts unless domain restrictions block consumer providers.' },
      { q: 'Why didn’t SecureLinkCreated show the external email address?', a: 'SharePoint typically records invited recipients in the adjacent AddedToSecureLink event sharing the same UniqueSharingId and ObjectId.' },
      { q: 'Can external OTP users still bypass MFA?', a: 'Email one-time passcodes verify inbox possession only, so enable Entra B2B integration with Conditional Access for sensitive partner shares.' }
    ]
  },
  {
    slug: 'securelinkused-sharepoint-download-tracking',
    layoutVariant: 'walkthrough',
    seoTitle: 'SecureLinkUsed External Download Tracking',
    title: 'SecureLinkUsed Forensics: Tracking External Recipient Link Redemption',
    description: 'Prove whether external guests actually opened shared SharePoint and OneDrive links by investigating SecureLinkUsed and matching download events.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SecureLinkUsed SharePoint download tracking',
    mitreId: 'T1530',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'SecureLinkUsed fires in Purview RecordType 14 whenever an authenticated internal user or verified external guest redeems a Specific-People SharePoint Online or OneDrive link. Pairing SecureLinkUsed with external ClientIPs and FileDownloaded records confirms whether an unauthorized partner or personal email recipient actually accessed the exposed folder rather than merely receiving an unopened invite.',
    intro: [
      'Compliance teams and breach counsel treat an unclicked misdirected share very differently from a link redeemed and downloaded overseas. Confirming consumption is the turning point in external-sharing incident classification.',
      'SecureLinkUsed provides that evidentiary anchor for Specific-People links, tying an external account or OTP-verified guest identity directly to the redeemed URL, timestamp, and requesting IP.'
    ],
    deepDive: [
      'On external guest redemptions, UserId often displays the guest #EXT# UPN or an external verification token string. Match that identity against FileAccessed and FileDownloaded on the same ObjectId within the following hour to prove whether the external visitor simply previewed a document or pulled offline copies locally.'
    ],
    scenario: [
      'A manager mistakenly added vendor.wrong@partner-demo.invalid to a quarterly pricing folder. While IT scrambled to revoke access, Legal requested proof of whether the wrong recipient opened the folder. AuditVane showed SecureLinkUsed from 198.51.100.142 at 10:03 UTC followed by two FileDownloaded events—converting the ticket into a formal data-disclosure notification.'
    ],
    fieldTable: [
      ['Operation: SecureLinkUsed', 'Specific-people link redeemed by recipient', 'External #EXT# or unexpected email redemption'],
      ['UserId', 'Verified guest or internal account opening link', 'Unapproved personal webmail or wrong partner'],
      ['ClientIP', 'Origin IP of redeeming recipient', 'Foreign country or anonymized VPN'],
      ['ObjectId', 'Path of document or folder opened', 'Joins to FileDownloaded and SecureLinkCreated'],
      ['UniqueSharingId', 'GUID of the specific link redeemed', 'Confirms which link instance remained live']
    ],
    comparisonTitle: 'SecureLinkUsed Scenarios & Notification Impact',
    comparisonHeaders: ['Observed Telemetry', 'Meaning', 'Data-Breach Scoping Result'],
    comparisonRows: [
      ['AddedToSecureLink only', 'Invite sent; never redeemed', 'Exposure averted if revoked quickly'],
      ['SecureLinkUsed + FileAccessed', 'External recipient opened folder/view', 'Online disclosure confirmed'],
      ['SecureLinkUsed + FileDownloaded', 'External recipient saved local bytes', 'Full offline disclosure; legal review required']
    ],
    jsonTitle: 'Sample SecureLinkUsed AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T10:03:21Z",\n  "Operation": "SecureLinkUsed",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "vendor.wrong_partner-demo.invalid#EXT#@contoso-demo.onmicrosoft.com",\n  "ClientIP": "198.51.100.142",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Pricing/Shared Documents/Q4-Rates.xlsx",\n  "UniqueSharingId": "sec-link-71022"\n}',
    jsonWalkthrough: [
      'Notice the Entra guest #EXT# UserId format, which also links directly back to Entra ID Sign-In logs for geographic and MFA verification.',
      'Query FileDownloaded for that exact #EXT# UserId after 10:03:21Z to verify offline retrieval.'
    ],
    commandTitle: 'Trace External SecureLinkUsed & Downloads via KQL',
    commandSample: '# PowerShell export for external SecureLinkUsed\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations SecureLinkUsed,FileDownloaded -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SecureLink_Downloads.csv -NoTypeInformation\n\n// Sentinel KQL external guest redemptions\nOfficeActivity\n| where Operation == "SecureLinkUsed" and UserId has "#EXT#"\n| summarize Hits=count(), IPs=make_set(ClientIP, 5) by UserId, OfficeObjectId\n| order by Hits desc',
    commandOutputTitle: 'Sample External Redemption Output',
    commandOutputSample: 'UserId                                                              Hits IPs\n------                                                              ---- ---\nvendor.wrong_partner-demo.invalid#EXT#@contoso-demo.onmicrosoft.com 3    ["198.51.100.142"]',
    triageSteps: [
      'Search SecureLinkUsed by ObjectId or UniqueSharingId for the full lifetime of the misdirected share.',
      'Correlate every external UserId against FileAccessed and FileDownloaded within matching timestamps.',
      'Revoke the link via RemovedFromSecureLink / SharePoint UI and confirm no active guest session remains.',
      'Document exact IP, UTC timestamps, and filenames downloaded for legal disclosure assessment.'
    ],
    verificationChecklist: [
      'External guest UserId redemption history fully exported.',
      'Downstream FileDownloaded activity verified or ruled out.',
      'Secure link revoked and guest access removed from the site.'
    ],
    pitfalls: [
      'External users authenticating via email one-time passcode may log slightly differently from pre-existing Entra #EXT# guests—always filter by ObjectId as well as #EXT#.',
      'Filtering only by the internal sender UserId completely hides external SecureLinkUsed rows, because UserId belongs to the redeeming guest.'
    ],
    faqs: [
      { q: 'Why didn’t searching by the sender email show SecureLinkUsed?', a: 'SecureLinkUsed records the redeeming recipient UserId, so query by Operation and ObjectId instead.' },
      { q: 'Does SecureLinkUsed prove a download happened?', a: 'No, it proves link redemption; corroborate with FileDownloaded on the same ObjectId and timestamp window.' },
      { q: 'How long do external OTP guest sessions stay active?', a: 'By default SharePoint OTP sessions persist briefly in browser cookies unless revoked or constrained via Conditional Access session frequency.' }
    ]
  },
  {
    slug: 'addedtosecurelink-sharepoint-guest-expansion',
    layoutVariant: 'hunting',
    seoTitle: 'AddedToSecureLink Guest Access Expansion',
    title: 'AddedToSecureLink: Detecting Quiet External Guest Expansion on Links',
    description: 'Catch unauthorized third parties slipped onto existing SharePoint sharing links by auditing AddedToSecureLink and TargetUserOrGroupName fields.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'AddedToSecureLink SharePoint guest',
    mitreId: 'T1098',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'AddedToSecureLink fires in Purview RecordType 14 whenever a user adds another named email address onto an existing SharePoint Online or OneDrive Specific-People link. Because attackers and insiders silently append personal webmail or third-party accounts to legitimate partner links, monitoring TargetUserOrGroupName catches unauthorized guest expansion even without new link creation events.',
    intro: [
      'Alerts focused purely on link creation miss a quiet escalation trick: taking an already approved partner folder link and silently adding one more email address—such as a personal webmail account, an unvetted subcontractor, or an attacker-controlled inbox—via Manage Access.',
      'AuditVane rule AV-010 flags AddedToSecureLink explicitly because TargetUserOrGroupName exposes the exact added recipient domain in plain text.'
    ],
    deepDive: [
      'Check three indicators on every AddedToSecureLink row: TargetUserOrGroupName (flag consumer webmail domains and unexpected competitor suffixes), TargetUserOrGroupType (Guest versus Member), and whether the UserId performing the addition belongs to the document owner group. Unexpected additions across multiple sensitive ObjectIds by one actor warrant rapid investigation.'
    ],
    scenario: [
      'An insider with Edit access to an active M&A due-diligence link added adviser.shadow@webmail-demo.invalid using AddedToSecureLink from 203.0.113.77. Because no SecureLinkCreated or AnonymousLinkCreated event fired, creation-only monitoring stayed silent—until AuditVane AV-010 flagged the new recipient domain.'
    ],
    fieldTable: [
      ['Operation: AddedToSecureLink', 'New recipient appended to existing secure link', 'Personal webmail or unvetted external domain'],
      ['TargetUserOrGroupName', 'Exact email or UPN granted access', 'Consumer domains or unrelated competitor suffixes'],
      ['TargetUserOrGroupType', 'Classifies recipient as Guest or internal', 'Guest added to internal-only project link'],
      ['ObjectId', 'Shared folder or document gaining recipient', 'M&A, HR, Finance, or source code libraries'],
      ['UniqueSharingId', 'Parent link modified by actor', 'Joins to RemovedFromSecureLink and SecureLinkUsed']
    ],
    comparisonTitle: 'Routine Partner Addition vs. Covert Recipient Slip-In',
    comparisonHeaders: ['Signal', 'Expected Partner Invite', 'Covert Access Expansion'],
    comparisonRows: [
      ['Target Domain', 'Approved corporate partner domain', 'Consumer webmail or unknown newly created domain'],
      ['Actor Role', 'Project owner during onboarding', 'Non-owner editor or exiting employee'],
      ['Link Age', 'Brand-new project link', 'Long-standing sensitive link edited off-hours']
    ],
    jsonTitle: 'Sample AddedToSecureLink AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T21:14:09Z",\n  "Operation": "AddedToSecureLink",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "deal.analyst@contoso-demo.invalid",\n  "ClientIP": "203.0.113.77",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/MA-Project/Shared Documents/DataRoom",\n  "UniqueSharingId": "sec-link-88120",\n  "TargetUserOrGroupName": "adviser.shadow@webmail-demo.invalid",\n  "TargetUserOrGroupType": "Guest"\n}',
    jsonWalkthrough: [
      'TargetUserOrGroupName immediately exposes adviser.shadow@webmail-demo.invalid without digging into Entra guest directories.',
      'Re-check SecureLinkUsed against sec-link-88120 to confirm whether that added account already entered the data room.'
    ],
    commandTitle: 'Hunt External Guest Additions via PowerShell & KQL',
    commandSample: '# PowerShell export for AddedToSecureLink\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations AddedToSecureLink -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_AddedToSecureLink.csv -NoTypeInformation\n\n// Sentinel KQL consumer-domain share hunt\nOfficeActivity\n| where Operation == "AddedToSecureLink"\n| where TargetUserOrGroupName has_any ("gmail.","yahoo.","outlook.","hotmail.","proton.","webmail-demo.invalid")\n| project TimeGenerated, UserId, TargetUserOrGroupName, OfficeObjectId, ClientIP\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Unauthorized Guest Addition Alert',
    commandOutputSample: 'TimeGenerated        UserId                             TargetUserOrGroupName                 OfficeObjectId\n-------------        ------                             ---------------------                 --------------\n2026-12-15T21:14:09Z deal.analyst@contoso-demo.invalid  adviser.shadow@webmail-demo.invalid   .../DataRoom',
    triageSteps: [
      'Drop RecordType 14 logs into AuditVane and review AV-010 hits for AddedToSecureLink.',
      'Validate every external domain in TargetUserOrGroupName against approved vendor/partner lists.',
      'Check SecureLinkUsed and FileDownloaded for the newly added recipient email.',
      'Remove the unauthorized recipient immediately (verifying RemovedFromSecureLink) and tighten Edit sharing rights so only owners can re-share.',
      'Disable guest re-sharing in SharePoint site settings to prevent non-owner collaborators from inviting outsiders.'
    ],
    verificationChecklist: [
      'Unauthorized recipient removed and verified via RemovedFromSecureLink.',
      'Consumer webmail sharing restricted via tenant domain allowlist.',
      'SecureLinkUsed checked for the added guest address.'
    ],
    pitfalls: [
      'By default, users with Edit permissions on SharePoint items may forward-share links to new recipients unless site owners restrict "Allow members to share the site and individual files."',
      'Group additions can appear inside TargetUserOrGroupName as well—check nested security group membership when a group name appears instead of a single email.'
    ],
    faqs: [
      { q: 'Can non-owners add guests to an existing secure link?', a: 'Yes, if site sharing settings permit members with Edit access to invite external recipients.' },
      { q: 'Does AuditVane flag AddedToSecureLink automatically?', a: 'Yes, rule AV-010 explicitly flags AddedToSecureLink along with AnonymousLinkCreated and CompanyLinkCreated.' },
      { q: 'Why watch AddedToSecureLink instead of just link creation?', a: 'Because modifying an existing link bypasses creation alerts while granting full access to new outsiders.' }
    ]
  },
  {
    slug: 'removedfromsecurelink-sharepoint-revocation',
    layoutVariant: 'walkthrough',
    seoTitle: 'RemovedFromSecureLink Revocation Checks',
    title: 'RemovedFromSecureLink: Verifying External Access Revocation & Cleanup',
    description: 'Confirm unauthorized guests lost SharePoint access during containment—and spot attackers erasing audit trail links—using RemovedFromSecureLink logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'RemovedFromSecureLink SharePoint audit',
    mitreId: 'T1070',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'RemovedFromSecureLink records in Purview RecordType 14 when an email or user is stripped from a Specific-People SharePoint Online or OneDrive sharing link. It serves dual duty in incident response: proving containment removed an exposed guest cleanly, and alerting defenders when an insider removes their own personal account from a link after exfiltrating files to cover tracks.',
    intro: [
      'After discovering an unauthorized external guest added to a confidential data room, incident closure demands more than an IT ticket note saying "link cleaned up." Compliance officers want timestamped proof showing exactly when the recipient lost access.',
      'Conversely, insiders sometimes execute a quiet cleanup loop: add a personal email, download files overnight, and remove that personal email before morning—leaving RemovedFromSecureLink as a crucial indicator of intentional staging.'
    ],
    deepDive: [
      'Match TargetUserOrGroupName and UniqueSharingId across AddedToSecureLink and RemovedFromSecureLink to calculate total exposure duration in minutes or hours. If an actor both added and rapidly removed an external webmail address inside 60 minutes, immediately audit SecureLinkUsed and FileDownloaded inside that exact time window.'
    ],
    scenario: [
      'Audit review spotted a suspicious RemovedFromSecureLink event for tmp.drop@webmail-demo.invalid executed at 05:12 UTC from 198.51.100.63. Pivoting backward on UniqueSharingId sec-link-44901 exposed an AddedToSecureLink two hours earlier followed by 14 FileDownloaded calls—uncovering a hit-and-run personal drop account.'
    ],
    fieldTable: [
      ['Operation: RemovedFromSecureLink', 'Recipient removed from existing secure link', 'Fast add-download-remove cleanup pattern'],
      ['TargetUserOrGroupName', 'Removed recipient email or UPN', 'Personal webmail or previously flagged guest'],
      ['UserId', 'Actor executing the removal', 'Same insider who originally added the guest'],
      ['UniqueSharingId', 'Parent link GUID modified', 'Measures exact guest access window'],
      ['ObjectId', 'File or folder path involved', 'Verify sensitive library exposure window']
    ],
    comparisonTitle: 'Containment Revocation vs. Insider Track-Covering',
    comparisonHeaders: ['Pattern', 'IR Containment Cleanup', 'Covert Hit-and-Run Removal'],
    comparisonRows: [
      ['Removing Actor', 'Authorized admin or SOC analyst', 'Same non-admin who added the recipient'],
      ['Exposure Window', 'Triggered by ticket or alert', 'Short add-to-remove cycle off-hours'],
      ['Interim Downloads', 'None after alert fired', 'FileDownloaded burst before removal']
    ],
    jsonTitle: 'Sample RemovedFromSecureLink AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T05:12:44Z",\n  "Operation": "RemovedFromSecureLink",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "acct.mgr@contoso-demo.invalid",\n  "ClientIP": "198.51.100.63",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Clients/Shared Documents/Renewal-Deck.pptx",\n  "UniqueSharingId": "sec-link-44901",\n  "TargetUserOrGroupName": "tmp.drop@webmail-demo.invalid"\n}',
    jsonWalkthrough: [
      'Even though tmp.drop@webmail-demo.invalid no longer shows up in current SharePoint Manage Access UI, this audit record proves it once held access.',
      'Query UniqueSharingId sec-link-44901 across the prior 24 hours to recover the exact AddedToSecureLink and download interval.'
    ],
    commandTitle: 'Calculate External Link Exposure Windows via KQL',
    commandSample: '# PowerShell export for add/remove lifecycle\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations AddedToSecureLink,RemovedFromSecureLink `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_Link_AddRemove.csv -NoTypeInformation\n\n// Sentinel KQL short-lived external guest hunt\nOfficeActivity\n| where Operation in ("AddedToSecureLink","RemovedFromSecureLink")\n| summarize Added=minif(TimeGenerated, Operation=="AddedToSecureLink"), Removed=maxif(TimeGenerated, Operation=="RemovedFromSecureLink") by UniqueSharingId, TargetUserOrGroupName, OfficeObjectId\n| where isnotempty(Added) and isnotempty(Removed)\n| extend ExposureMins = datetime_diff("minute", Removed, Added)\n| where ExposureMins <= 240',
    commandOutputTitle: 'Sample Short-Lived Guest Window Output',
    commandOutputSample: 'UniqueSharingId TargetUserOrGroupName          ExposureMins\n--------------- ---------------------          ------------\nsec-link-44901  tmp.drop@webmail-demo.invalid  118',
    triageSteps: [
      'Match every RemovedFromSecureLink event to its corresponding AddedToSecureLink record via UniqueSharingId.',
      'During active containment, verify zero residual guest permissions remain via SharePoint UI or PnP audit.',
      'Flag short-lived add-and-remove cycles under four hours involving external webmail domains.',
      'Pivot inside that exposure window for SecureLinkUsed and FileDownloaded entries before closing the investigation.'
    ],
    verificationChecklist: [
      'Exact exposure duration computed between add and remove timestamps.',
      'Containment revocation verified in live SharePoint permissions.',
      'Interim guest downloads ruled out during the exposure window.'
    ],
    pitfalls: [
      'Removing a user from a secure link does not delete their tenant-level Entra B2B #EXT# guest account—disable or delete orphaned guest identities separately.',
      'Point-in-time SharePoint permission snapshots miss short-lived hit-and-run additions completely; Purview UAL is required.'
    ],
    faqs: [
      { q: 'Why investigate a link that was already removed?', a: 'Because insiders frequently add a personal email, download documents, and remove the recipient afterward to pass casual permission audits.' },
      { q: 'Does RemovedFromSecureLink delete the Entra guest account?', a: 'No. It only drops access on that specific sharing link; remove unneeded guest accounts separately in Entra ID.' },
      { q: 'How do I confirm containment stopped access permanently?', a: 'Pair RemovedFromSecureLink with verification of no subsequent SecureLinkUsed hits and confirm any guest OTP sessions expired or were revoked.' }
    ]
  },
  {
    slug: 'anonymouslinkused-unauthenticated-access',
    layoutVariant: 'hunting',
    seoTitle: 'AnonymousLinkUsed Unauth Access Hunting',
    title: 'AnonymousLinkUsed Forensics: Tracking Unauthenticated SharePoint Downloads',
    description: 'Catch unauthenticated data theft on public "Anyone" SharePoint and OneDrive links by hunting AnonymousLinkUsed records and external ClientIPs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'AnonymousLinkUsed SharePoint unauthenticated',
    mitreId: 'T1567',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'AnonymousLinkUsed fires in Purview RecordType 14 whenever an unauthenticated visitor accesses a public "Anyone with the link" SharePoint Online or OneDrive URL. Because UserId records as Anonymous or urn:spo:anon rather than a corporate account, user-filtered queries miss these downloads completely—requiring defenders to hunt Operations=AnonymousLinkUsed directly and extract every external ClientIP and ObjectId.',
    intro: [
      'A public "Anyone" link breaks identity-based security monitoring. Once leaked in a forwarded email, pasted into a chat, or created by an exiting employee, anyone on the internet can download the target files without signing in or passing MFA.',
      'Even after HR terminates the employee and locks Entra sign-ins, live anonymous links continue serving bytes until revoked. AnonymousLinkUsed is your sole record revealing whether an outsider actually walked through the open door.'
    ],
    deepDive: [
      'Inspect ClientIP, UserAgent, ObjectId, and EventData on every AnonymousLinkUsed row. Cluster hits by ObjectId and distinct external ClientIP: one link redeemed from residential ISPs or overseas hosting networks—or days after an employee departed—strongly confirms data theft or URL leakage. Note that unauthenticated viewers also generate separate FileDownloaded or FileAccessed events bearing anonymous UserId strings.'
    ],
    scenario: [
      'Three days after disabling terminated contractor temp.ops@contoso-demo.invalid, SOC sweeps for AnonymousLinkUsed uncovered 27 hits on /Documents/Customer-Export from 203.0.113.188 and 198.51.100.194. Searching by the contractor UPN returned zero results, yet pivoting on ObjectId linked straight back to an unrevoked AnonymousLinkCreated created prior to termination.'
    ],
    fieldTable: [
      ['Operation: AnonymousLinkUsed', 'Unauthenticated visitor opened an Anyone link', 'Any hit on confidential or post-termination URL'],
      ['UserId', 'Shows Anonymous or urn:spo:anon identifier', 'Never rely on UserIds filter to catch these'],
      ['ClientIP', 'External downloader IPv4/IPv6 address', 'Multiple countries, proxies, or residential ISPs'],
      ['ObjectId', 'Publicly exposed document or folder path', 'Match back to creator via AnonymousLinkCreated'],
      ['UserAgent', 'External browser or HTTP script string', 'Automated curl, Python, or headless downloaders']
    ],
    comparisonTitle: 'Authorized Public Brochure vs. Leaked / Exfiltrated Link',
    comparisonHeaders: ['Signal', 'Intentional Marketing PDF', 'Unauthorized Data Leak'],
    comparisonRows: [
      ['Folder Path', 'Dedicated /sites/Public-Collateral', 'Personal OneDrive or HR/Finance/Customer site'],
      ['Access Pattern', 'Broad organic reads across browsers', 'Burst hits from 1–2 residential IPs or scripts'],
      ['Creator Status', 'Active Marketing staff', 'Departing employee or compromised account']
    ],
    jsonTitle: 'Sample AnonymousLinkUsed AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T22:41:16Z",\n  "Operation": "AnonymousLinkUsed",\n  "RecordType": 14,\n  "Workload": "OneDrive",\n  "UserId": "urn:spo:anon#demo98765",\n  "ClientIP": "203.0.113.188",\n  "ObjectId": "https://contoso-demo-my.sharepoint.com/personal/temp_ops/Documents/Customer-Export",\n  "UniqueSharingId": "anon-link-66310",\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"\n}',
    jsonWalkthrough: [
      'Notice UserId starts with urn:spo:anon# instead of an employee email—which is why user-scoped UAL exports miss unauthenticated leaks.',
      'Re-query UniqueSharingId anon-link-66310 for AnonymousLinkCreated to identify the employee who generated the link, and AnonymousLinkRemoved to verify closure.'
    ],
    commandTitle: 'Hunt AnonymousLinkUsed Tenant-Wide via PowerShell & KQL',
    commandSample: '# PowerShell tenant-wide sweep (DO NOT filter by -UserIds!)\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations AnonymousLinkUsed,AnonymousLinkCreated,AnonymousLinkRemoved `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_Anonymous_Lifecycle.csv -NoTypeInformation\n\n// Sentinel KQL unauthenticated external hits\nOfficeActivity\n| where Operation == "AnonymousLinkUsed"\n| summarize Hits=count(), ExternalIPs=make_set(ClientIP, 10) by OfficeObjectId\n| order by Hits desc',
    commandOutputTitle: 'Sample Unauthenticated Access Discovery',
    commandOutputSample: 'OfficeObjectId                                                                   Hits ExternalIPs\n--------------                                                                   ---- -----------\nhttps://contoso-demo-my.sharepoint.com/personal/temp_ops/Documents/Customer-Export 27   ["203.0.113.188","198.51.100.194"]',
    triageSteps: [
      'Query Operations=AnonymousLinkUsed tenant-wide without passing -UserIds.',
      'Match ObjectId or UniqueSharingId back to AnonymousLinkCreated to identify the responsible employee or compromised session.',
      'Check AnonymousLinkRemoved to confirm whether the link is currently active or dead.',
      'Revoke active Anyone links immediately and capture every external ClientIP for threat-intel and legal reporting.',
      'Enforce tenant-wide expiration (for example 7 days), mandatory passwords, or full disablement of Anyone links in SharePoint Admin Center.'
    ],
    verificationChecklist: [
      'Every exposed Anyone link mapped back to its creator and revoked.',
      'All external ClientIPs and timestamps extracted for legal breach scoping.',
      'Offboarding checklist updated to revoke surviving OneDrive Anyone links.'
    ],
    pitfalls: [
      'Disabling a user account in Entra ID does NOT invalidate Anyone links hosted inside their OneDrive—explicit link revocation is mandatory.',
      'Always search by -Operations rather than -UserIds because anonymous viewers carry no tenant UPN.'
    ],
    faqs: [
      { q: 'Why does UserId show urn:spo:anon instead of an email?', a: 'Because Anyone links skip authentication completely, leaving SharePoint with only a synthetic anonymous identifier plus ClientIP.' },
      { q: 'Do Anyone links stop working when an employee is disabled?', a: 'No. They stay accessible until deleted, revoked, expired, or blocked by a tenant-level policy change.' },
      { q: 'Should every tenant disable Anyone links?', a: 'Most enterprises disable them globally and permit Anyone sharing only inside a strictly governed external-marketing site collection.' }
    ]
  },
  {
    slug: 'anonymouslinkremoved-remediation-verification',
    layoutVariant: 'playbook',
    seoTitle: 'AnonymousLinkRemoved Remediation Audit',
    title: 'AnonymousLinkRemoved: Auditing Public Link Containment & Cleanup',
    description: 'Prove every leaked "Anyone" SharePoint and OneDrive link was closed cleanly by tracking AnonymousLinkRemoved across incident timelines.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'AnonymousLinkRemoved SharePoint cleanup',
    mitreId: 'T1070',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'AnonymousLinkRemoved records under Purview RecordType 14 when a SharePoint Online or OneDrive public "Anyone" link is manually revoked or deleted. Incident responders reconcile AnonymousLinkCreated against AnonymousLinkRemoved by UniqueSharingId to prove every exposed public URL closed cleanly—and spot rogue actors recreating or removing short-lived public links after external exfiltration.',
    intro: [
      'Finding twenty unauthorized Anyone links during an insider investigation is only half the task. Regulators, executive boards, and cyber-insurance counsel ask for verifiable evidence proving all twenty public URLs were disabled and stayed dead.',
      'AnonymousLinkRemoved closes the loop on the anonymous sharing lifecycle, giving SOC teams timestamped containment proof and revealing suspicious rapid create-use-remove exfiltration cycles.'
    ],
    deepDive: [
      'Run a lifecycle reconciliation grouping AnonymousLinkCreated, AnonymousLinkUsed, and AnonymousLinkRemoved by UniqueSharingId. Any link showing Created without Removed (and lacking tenant expiry) remains a live internet exposure. Meanwhile, links showing Created, Used from an external IP, and Removed within a few hours reveal classic cover-your-tracks exfiltration.'
    ],
    scenario: [
      'During post-BEC remediation, IT closed 11 Anyone links created by a hijacked executive assistant account. Reconciling UniqueSharingId rows inside AuditVane confirmed 10 AnonymousLinkRemoved entries—exposing one surviving public link on /sites/Board-Prep that had been missed due to nested folder inheritance.'
    ],
    fieldTable: [
      ['Operation: AnonymousLinkRemoved', 'Public Anyone link revoked from item or folder', 'Missing removal record leaves public exposure open'],
      ['UniqueSharingId', 'GUID of revoked public link', '1:1 key matching AnonymousLinkCreated'],
      ['ObjectId', 'File or folder URL cleaned up', 'Verify nested child folders separately'],
      ['UserId', 'Admin or user revoking the link', 'Self-removal by compromised/exiting user warrants check'],
      ['ClientIP', 'Origin IP executing revocation', 'Confirm authorized admin address during IR']
    ],
    comparisonTitle: 'Lifecycle Reconciliation States for Anyone Links',
    comparisonHeaders: ['Observed Pattern', 'Current Status', 'Immediate Action'],
    comparisonRows: [
      ['Created -> Removed (no Used)', 'Closed before consumption', 'Archive evidence for audit trail'],
      ['Created -> Used -> Removed', 'Closed after external hit', 'Scope external ClientIP + legal review'],
      ['Created (no Removed)', 'Potentially STILL LIVE', 'Revoke immediately via Admin/PnP']
    ],
    jsonTitle: 'Sample AnonymousLinkRemoved AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T23:05:19Z",\n  "Operation": "AnonymousLinkRemoved",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "ir.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.5",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Board-Prep/Shared Documents/Deck.pptx",\n  "UniqueSharingId": "anon-link-66311"\n}',
    jsonWalkthrough: [
      'Matching anon-link-66311 against AnonymousLinkCreated confirms closure time at 23:05:19Z by authorized responder ir.admin@contoso-demo.invalid.',
      'Re-check AnonymousLinkUsed after 23:05:19Z to confirm zero trailing external access.'
    ],
    commandTitle: 'Reconcile Unclosed Anyone Links via KQL',
    commandSample: '// Sentinel KQL finding unrevoked AnonymousLinkCreated items\nlet Created = OfficeActivity | where Operation == "AnonymousLinkCreated" | project CreatedTime=TimeGenerated, Creator=UserId, OfficeObjectId, UniqueSharingId;\nlet Removed = OfficeActivity | where Operation == "AnonymousLinkRemoved" | project RemovedTime=TimeGenerated, UniqueSharingId;\nCreated\n| join kind=leftouter Removed on UniqueSharingId\n| where isempty(RemovedTime)\n| order by CreatedTime desc',
    commandOutputTitle: 'Sample Unclosed Public Link Gap',
    commandOutputSample: 'CreatedTime          Creator                           OfficeObjectId                         UniqueSharingId\n-----------          -------                           --------------                         ---------------\n2026-12-16T19:03:11Z ea.user@contoso-demo.invalid      .../sites/Board-Prep/Draft-Memo.docx   anon-link-66312',
    triageSteps: [
      'Export AnonymousLinkCreated, AnonymousLinkUsed, and AnonymousLinkRemoved across the full incident retention window.',
      'Join records by UniqueSharingId to flag every Created link lacking a matching Removed timestamp.',
      'Revoke every remaining live link via SharePoint Admin Center or PowerShell and capture post-remediation AnonymousLinkRemoved entries.',
      'Flag self-revoked links removed rapidly by non-admins after external AnonymousLinkUsed events.'
    ],
    verificationChecklist: [
      '100% of incident-related UniqueSharingId links confirmed closed.',
      'Zero AnonymousLinkUsed events recorded after final removal timestamp.',
      'Reconciliation summary exported for board and compliance sign-off.'
    ],
    pitfalls: [
      'Automatic link expiration does not always emit the same manual UserId pattern as admin deletion—double-check live link state inside SharePoint when closing critical cases.',
      'Deleting an account or file without checking parent folder links can miss sibling public URLs created on nearby documents.'
    ],
    faqs: [
      { q: 'Does AnonymousLinkRemoved stop cached browser copies?', a: 'No. It blocks future server requests immediately, yet files already downloaded by visitors remain outside tenant control.' },
      { q: 'Why do I need UniqueSharingId instead of just filename?', a: 'A single document can hold multiple links over time; UniqueSharingId guarantees the specific public URL was closed.' },
      { q: 'Can attackers delete their own Anyone link to hide evidence?', a: 'Yes, which is why flagging short Created-Used-Removed cycles surfaces hit-and-run exfiltration.' }
    ]
  },
  {
    slug: 'sharinginvitationcreated-guest-phishing-ual',
    layoutVariant: 'hunting',
    seoTitle: 'SharingInvitationCreated Guest Phishing',
    title: 'SharingInvitationCreated: Hunting Malicious Guest Invites & Share Phishing',
    description: 'Detect unauthorized outbound sharing invitations, external data leaks, and vendor impersonation via SharingInvitationCreated in Purview UAL.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SharingInvitationCreated SharePoint phishing',
    mitreId: 'T1566',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'SharingInvitationCreated records under Purview RecordType 14 whenever a SharePoint Online or OneDrive user dispatches an external guest sharing invitation email. Defenders hunt it for two threats: compromised accounts abusing Microsoft mail infrastructure to send trusted document-lure phishing invitations, and insiders inviting personal webmail or unapproved partner addresses into sensitive internal repositories.',
    intro: [
      'When an attacker compromises an employee account, sending phishing links directly through normal Exchange SMTP can trip outbound spam alerts. Sharing a file via OneDrive instead triggers Microsoft native sharing notification emails—stamped with valid DKIM/SPF and high sender reputation.',
      'At the same time, legitimate-looking sharing invites dispatched to personal webmail addresses remain one of the earliest indicators of quiet insider staging.'
    ],
    deepDive: [
      'Examine TargetUserOrGroupName for recipient domain reputation, burst counts from a single UserId, and the ObjectId file title being shared (such as Remittance, Bonus, or Secure-Message lures). Pair SharingInvitationCreated with SharingInvitationAccepted to separate unaccepted phishing blasts from invitations successfully redeemed by external targets.'
    ],
    scenario: [
      'After an AiTM session hijack, compromised mailbox project.mgr@contoso-demo.invalid generated 38 SharingInvitationCreated events in seven minutes sharing Payment-Update.pdf hosted in OneDrive to external customer addresses from 198.51.100.219. Catching the outbound invite surge halted further customer phishing and warned affected partners.'
    ],
    fieldTable: [
      ['Operation: SharingInvitationCreated', 'Guest sharing invitation generated and sent', 'Bulk external invites sent inside minutes'],
      ['TargetUserOrGroupName', 'Invited external recipient email', 'Customer lists, personal webmail, or unknown domains'],
      ['ObjectId', 'File or folder referenced in invite', 'Lure PDFs or confidential corporate assets'],
      ['UserId', 'Internal user sending the invitation', 'Compromised account or exiting staff'],
      ['ClientIP', 'IP initiating the share invite', 'Hosting/VPN IP mismatched to Entra baseline']
    ],
    comparisonTitle: 'Routine External Invite vs. Share-Phishing Blast',
    comparisonHeaders: ['Factor', 'Routine Business Share', 'Phishing / Exfil Abuse'],
    comparisonRows: [
      ['Invite Velocity', '1 to 3 recipients per project task', '15+ distinct external recipients in minutes'],
      ['Target Domains', 'Known ongoing partner org', 'Unrelated customer list or personal webmail'],
      ['Shared Asset', 'Active working doc or SOW', 'Invoice-Update lure or bulk archive']
    ],
    jsonTitle: 'Sample SharingInvitationCreated AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-17T12:04:55Z",\n  "Operation": "SharingInvitationCreated",\n  "RecordType": 14,\n  "Workload": "OneDrive",\n  "UserId": "project.mgr@contoso-demo.invalid",\n  "ClientIP": "198.51.100.219",\n  "ObjectId": "https://contoso-demo-my.sharepoint.com/personal/project_mgr/Documents/Payment-Update.pdf",\n  "TargetUserOrGroupName": "ap@customer-demo.invalid"\n}',
    jsonWalkthrough: [
      'TargetUserOrGroupName tracks each victim email receiving a Microsoft-authenticated sharing notification from your tenant.',
      'Export the full recipient list to notify external partners if a lure document went out from a compromised OneDrive.'
    ],
    commandTitle: 'Hunt Bulk SharingInvitationCreated Bursts via PowerShell & KQL',
    commandSample: '# PowerShell export for sharing invitations\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations SharingInvitationCreated,SharingInvitationAccepted `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SharingInvites.csv -NoTypeInformation\n\n// Sentinel KQL outbound share-phishing burst\nOfficeActivity\n| where Operation == "SharingInvitationCreated"\n| summarize Invites=count(), Targets=dcount(TargetUserOrGroupName), Files=make_set(OfficeObjectId, 5) by UserId, ClientIP, bin(TimeGenerated, 15m)\n| where Targets >= 10\n| order by Targets desc',
    commandOutputTitle: 'Sample Outbound Invite Burst Summary',
    commandOutputSample: 'UserId                               ClientIP       Invites Targets\n------                               --------       ------- -------\nproject.mgr@contoso-demo.invalid     198.51.100.219 38      38',
    triageSteps: [
      'Revoke active Entra sessions for the sender account immediately if ClientIP or invite velocity looks abnormal.',
      'Inspect the shared ObjectId metadata (never open unverified lure files locally) and revoke all active sharing links.',
      'Export every invited TargetUserOrGroupName for partner-notification triage if phishing lures were dispatched.',
      'Check SharingInvitationAccepted and SecureLinkUsed to determine which external recipients engaged.',
      'Review Exchange audit logs concurrently to confirm whether the attacker also sent direct SMTP phishing or created inbox hiding rules.'
    ],
    verificationChecklist: [
      'Compromised sender account locked and refresh tokens revoked.',
      'All lure files and outbound sharing invitations disabled.',
      'Affected external recipient list handed to Legal and Communications.'
    ],
    pitfalls: [
      'Because Microsoft dispatches SharePoint sharing notifications natively from SharePoint Online infrastructure, outbound Exchange Sent Items folders often contain zero copy of the phishing invite.',
      'Large legitimate webinar or vendor RFP shares can fire bursts—check recipient diversity and file naming before disabling accounts.'
    ],
    faqs: [
      { q: 'Why don’t SharePoint invite phishing emails show in Sent Items?', a: 'Microsoft dispatches sharing invitation emails directly from SharePoint notification infrastructure rather than the user Exchange mailbox.' },
      { q: 'How do attackers abuse SharingInvitationCreated?', a: 'They leverage high-reputation Microsoft share emails to deliver credential-harvesting PDFs or fake invoice links to customers and vendors.' },
      { q: 'Does AuditVane parse SharingInvitationCreated CSVs?', a: 'Yes, dropping RecordType 14 exports flattens ObjectId, TargetUserOrGroupName, and ClientIP cleanly for export.' }
    ]
  },
  {
    slug: 'sharinginvitationaccepted-external-pivot-ual',
    layoutVariant: 'walkthrough',
    seoTitle: 'SharingInvitationAccepted External Pivot',
    title: 'SharingInvitationAccepted: Tracking External Guest Onboarding & Pivots',
    description: 'Audit external guest acceptance inside SharePoint and OneDrive via SharingInvitationAccepted to spot insider personal shares and risky B2B entries.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SharingInvitationAccepted SharePoint guest',
    mitreId: 'T1199',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'SharingInvitationAccepted fires in Purview RecordType 14 the moment an external recipient completes verification and accepts a SharePoint Online or OneDrive sharing invitation. Correlating acceptance timestamps, external ClientIPs, and accepted ObjectIds with Entra B2B guest records proves exactly when an outsider gained active foothold access—turning passive invitation logs into verified external entry timelines.',
    intro: [
      'Sending an invitation opens a possibility; accepting it completes a trusted cross-tenant identity relationship. Once accepted, that external user holds an active foothold inside the target site or document folder until revoked.',
      'Investigating SharingInvitationAccepted confirms which outsiders actually crossed the boundary and reveals suspicious cases where an internal employee invites a second personal identity and accepts it from the same home IP.'
    ],
    deepDive: [
      'One standout insider-threat signal is IP overlap: compare the ClientIP recorded on SharingInvitationCreated (or Entra employee sign-ins) against the ClientIP on SharingInvitationAccepted. When an employee creates an external share and a personal webmail account accepts it from the identical residential IP minutes later, self-exfiltration is nearly unmistakable.'
    ],
    scenario: [
      'An employee working remotely invited external.advisor@webmail-demo.invalid to /sites/Strategy at 20:40 UTC from 203.0.113.52. Eight minutes later, SharingInvitationAccepted logged the external guest redeeming the invitation from that exact same IP 203.0.113.52—proving the user simply handed access to a personal account under their own control.'
    ],
    fieldTable: [
      ['Operation: SharingInvitationAccepted', 'External recipient redeemed sharing invite', 'Acceptance from same IP as internal inviter'],
      ['UserId', 'Accepted guest #EXT# or external identity', 'Consumer webmail or unapproved partner'],
      ['ClientIP', 'IP completing invitation acceptance', 'Matches inviter home IP or risky foreign ASN'],
      ['ObjectId', 'Shared resource now unlocked for guest', 'Restricted internal library or OneDrive folder'],
      ['UniqueSharingId', 'Link/invitation identifier', 'Pairs back to SharingInvitationCreated']
    ],
    comparisonTitle: 'Legitimate B2B Acceptance vs. Self-Exfiltration Overlap',
    comparisonHeaders: ['Check', 'Normal Partner Onboarding', 'Insider Self-Share'],
    comparisonRows: [
      ['IP Comparison', 'Different org ASN and geolocation', 'Identical IP as inviter session'],
      ['Time to Accept', 'Hours or business days', 'Within minutes late at night'],
      ['Target Domain', 'Approved corporate partner', 'Personal webmail provider']
    ],
    jsonTitle: 'Sample SharingInvitationAccepted AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-17T20:48:11Z",\n  "Operation": "SharingInvitationAccepted",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "external.advisor_webmail-demo.invalid#EXT#@contoso-demo.onmicrosoft.com",\n  "ClientIP": "203.0.113.52",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Strategy/Shared Documents/FY27-Plan.pdf",\n  "UniqueSharingId": "inv-link-33041"\n}',
    jsonWalkthrough: [
      'Matching ClientIP 203.0.113.52 back to the inviter session reveals self-acceptance instantly inside AuditVane timeline view.',
      'Re-check FileDownloaded and Entra guest sign-ins for external.advisor_webmail-demo.invalid#EXT# immediately afterward.'
    ],
    commandTitle: 'Correlate Invite Creation & Acceptance IPs in KQL',
    commandSample: '// Sentinel KQL same-IP self-invite exfiltration detection\nlet Invites = OfficeActivity | where Operation == "SharingInvitationCreated" | project InviteTime=TimeGenerated, Inviter=UserId, InviteIP=ClientIP, Target=tolower(TargetUserOrGroupName), OfficeObjectId;\nlet Accepts = OfficeActivity | where Operation == "SharingInvitationAccepted" | project AcceptTime=TimeGenerated, Guest=UserId, AcceptIP=ClientIP, OfficeObjectId;\nInvites\n| join kind=inner Accepts on OfficeObjectId\n| where InviteIP == AcceptIP\n| project InviteTime, AcceptTime, Inviter, Guest, InviteIP, OfficeObjectId',
    commandOutputTitle: 'Sample Same-IP Self-Invite Hit',
    commandOutputSample: 'InviteTime           AcceptTime           Inviter                          Guest                              InviteIP\n----------           ----------           -------                          -----                              --------\n2026-12-17T20:40:02Z 2026-12-17T20:48:11Z lead.dev@contoso-demo.invalid    external.advisor_webmail-demo...   203.0.113.52',
    triageSteps: [
      'Join SharingInvitationCreated and SharingInvitationAccepted by ObjectId or UniqueSharingId inside AuditVane or KQL.',
      'Flag identical ClientIP overlaps, off-hours acceptances under 15 minutes, and personal webmail domains.',
      'Audit all downstream FileAccessed, FileDownloaded, and Teams access performed by the accepted #EXT# account.',
      'Revoke site sharing permissions and disable or remove unauthorized guest accounts in Entra ID.'
    ],
    verificationChecklist: [
      'Same-IP and consumer-domain guest acceptances investigated.',
      'Downstream file downloads by newly accepted guests fully logged.',
      'Unauthorized B2B guest identities disabled in Entra ID and removed from SharePoint.'
    ],
    pitfalls: [
      'Employees testing legitimate partner workflows on VPN occasionally accept invites from the same egress NAT IP—confirm corporate NAT ranges before concluding self-exfiltration.',
      'Always verify whether the guest later gained access to additional sites beyond the original invitation ObjectId.'
    ],
    faqs: [
      { q: 'What is the strongest insider indicator in SharingInvitationAccepted?', a: 'When the external personal email accepts the invitation from the exact same residential IP address as the employee who created it.' },
      { q: 'Does revoking the file share delete the Entra guest?', a: 'No. Always disable or remove unneeded #EXT# guest accounts inside Entra ID to stop tenant-wide B2B reuse.' },
      { q: 'Can guests bypass MFA after accepting?', a: 'Only if Conditional Access omits All Guests / External Users policies—enforce MFA for external B2B accounts globally.' }
    ]
  }
];

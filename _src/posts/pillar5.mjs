export const PILLAR_5_POSTS = [
  {
    slug: 'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
    layoutVariant: 'hunting',
    title: 'Detecting Mass SharePoint & OneDrive FileDownloaded Exfiltration in UAL',
    description: 'Spot insider data theft and automated SharePoint/OneDrive downloads using FileDownloaded, SourceFileName, and burst thresholds in Purview logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'FileDownloaded SharePoint audit log exfiltration',
    mitreId: 'T1530 / T1567',
    readTime: '10 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'When departing employees or external intruders bulk-download SharePoint or OneDrive libraries, Purview RecordType 6 records FileDownloaded (browser/API downloads) and FileSyncDownloadedFull (OneDrive sync client downloads) containing SourceFileName, SiteUrl, ClientIP, and UserAgent. AuditVane rule AV-010 flags download bursts automatically and exports every downloaded filename.',
    intro: [
      'SharePoint Online and OneDrive for Business concentrate an enterprise’s intellectual property, M&A models, customer CRM dumps, and source archives in one cloud repository. Whether an insider gives two weeks’ notice and copies the Finance folder, or an external AiTM attacker runs a Graph/browser scrape after landing in an employee session, `FileDownloaded` telemetry is your primary proof of data loss.',
      'Unlike email attachments capped at 35 MB, a single SharePoint browser click on "Download" over a top-level folder can export gigabytes of corporate spreadsheets as a ZIP bundle in seconds.'
    ],
    deepDive: [
      'Inside Purview RecordType 6 (`SharePointFileOperation`), compare `FileAccessed` (viewing a document in the web viewer), `FileDownloaded` (pulling raw file bytes via browser, folder ZIP export, or Graph API), and `FileSyncDownloadedFull` (desktop OneDrive sync client writing offline copies locally). Each record exposes `SourceFileName`, `SourceRelativeUrl`, `SiteUrl`, `ClientIP`, and `UserAgent`.',
      'AuditVane rule `AV-010` aggregates `FileDownloaded` and `FileSyncDownloadedFull` counts per actor and alerts whenever download bursts or external sharing links appear—letting analysts export an instant CSV list of every touched file for HR, legal, and DLP review.'
    ],
    scenario: [
      'At 19:01 UTC—two days after submitting notice—an IT contractor downloads `Q4-M&A-Valuation-Model.xlsx` from `/sites/Finance`, `Executive-Compensation-2026.csv` from `/sites/HR`, and `AWS-Root-Recovery-Codes.txt` from OneDrive via `104.28.221.14`, then generates a public anonymous link on `Customer-DB-Export`.',
      'Dropping the contractor’s Purview CSV into AuditVane fires `AV-010` immediately, displaying every exact `SourceFileName` and `SiteUrl` in chronological order alongside `AV-011` role-escalation checks.'
    ],
    fieldTable: [
      ['FileDownloaded', 'Raw file downloaded via browser, ZIP, or Graph API', 'Flagged by AuditVane AV-010 during bursts'],
      ['FileSyncDownloadedFull', 'Full copy written locally by OneDrive sync client', 'Tracks personal-PC sync exfiltration'],
      ['FileAccessed', 'Document rendered in web previewer', 'High velocity indicates scripted scraping'],
      ['SourceFileName / SourceFileExtension', 'Exact file name & extension downloaded', 'Prioritize .xlsx, .csv, .zip, .pst, .sql, .pdf'],
      ['SiteUrl / SourceRelativeUrl', 'SharePoint site & folder hierarchy', 'Separates HR/Finance/Legal leaks from benign templates'],
      ['ClientIP / UserAgent', 'Network origin & client string', 'Watch personal ISPs, VPN exits, or curl/python scripts']
    ],
    commandTitle: 'Export FileDownloaded Bursts & Summarize Top Downloaders via PowerShell & KQL',
    commandSample: '# PowerShell Purview UAL extraction:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -UserIds "contractor@domain.com" `\n  -Operations FileDownloaded,FileSyncDownloadedFull -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SP_Downloads.csv -NoTypeInformation\n\n// Sentinel KQL burst hunt:\nOfficeActivity | where Operation in ("FileDownloaded","FileSyncDownloadedFull")\n| summarize FileCount=count(), Files=make_set(SourceFileName, 20), IPs=make_set(ClientIP) by UserId\n| where FileCount >= 25 | order by FileCount desc',
    commandOutputTitle: 'Sample SharePoint Exfiltration Summary',
    commandOutputSample: 'UserId                             FileCount Files                                                IPs\n------                             --------- -----                                                ---\nit.contractor@contoso.invalid      38        ["Q4-M&A-Valuation-Model.xlsx","Executive-Comp..."]  ["104.28.221.14"]',
    comparisonTitle: 'Normal Office Usage vs. SharePoint Data Exfiltration Bursts',
    comparisonHeaders: ['Behavioral Metric', 'Ordinary Daily Work', 'Insider / Attacker Exfiltration'],
    comparisonRows: [
      ['Access Timing & Volume', '5–15 files across user’s own department during work hours', 'Dozens/hundreds of files across Finance, HR & Legal after hours'],
      ['File Extensions', 'Routine working `.docx` / `.pptx` drafts', 'Mass `.xlsx`, `.csv`, `.zip`, `.sql`, `Recovery-Codes.txt`'],
      ['UserAgent / Device', 'Corporate Intune Windows/Mac Edge or Office desktop', 'Home ISP IP, unmanaged Chrome, or `FileSyncDownloadedFull` on personal PC'],
      ['Paired Sharing Events', 'Internal link shares to coworkers', 'Paired with `AnonymousLinkCreated` or `AddedToSecureLink`']
    ],
    jsonTitle: 'SharePoint FileDownloaded AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-03T19:01:28Z",\n  "Operation": "FileDownloaded",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "SourceFileName": "Executive-Compensation-2026.csv",\n  "SiteUrl": "https://contoso.sharepoint.com/sites/HR",\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"\n}',
    jsonWalkthrough: [
      'Notice how `SiteUrl` (`/sites/HR`) and `SourceFileName` (`Executive-Compensation-2026.csv`) immediately prove cross-department sensitive data access from external IP `104.28.221.14`.'
    ],
    triageSteps: [
      'Export 30–90 days of `FileDownloaded`, `FileSyncDownloadedFull`, and sharing events (`RecordType 6` and `14`) for the suspected account.',
      'Drop the CSV into AuditVane and click the `AV-010` finding card to isolate all download bursts and anonymous shares.',
      'Click **Export Flattened CSV** to hand HR, Legal, and site owners a clean spreadsheet listing every downloaded `SourceFileName` and `SiteUrl`.',
      'Correlate `ClientIP` values with Entra Sign-In JSON (`AV-009`) to identify whether downloads happened on an unmanaged personal laptop or a proxy.',
      'Revoke user access (`Revoke-MgUserSignInSession` + disable account) and strip external sharing links.',
      'Enforce Conditional Access App Enforced Restrictions (blocking downloads on unmanaged devices so employees can view via browser only).'
    ],
    verificationChecklist: [
      'Complete chronological list of downloaded filenames and SharePoint sites exported.',
      'Unmanaged-device download policies (`AppEnforcedRestrictions`) evaluated in Conditional Access.',
      'Account disabled and OneDrive sync devices unlinked if insider exit case.'
    ],
    pitfalls: [
      'Opening a Word or Excel file inside desktop Office ("Open in Desktop App") automatically emits a `FileDownloaded` event while Office fetches the editable copy! Differentiate desktop Office edits (which show `Microsoft Office` UserAgent and low counts) from browser ZIP downloads or `FileSyncDownloadedFull` bursts.',
      'When an employee clicks Download on a folder containing 200 files, SharePoint logs 200 individual `FileDownloaded` records sharing near-identical timestamps—make sure your export window doesn’t hit the 50,000-row ceiling.'
    ],
    faqs: [
      { q: 'Does FileDownloaded log when someone downloads an entire folder as a ZIP?', a: 'Yes! SharePoint emits individual FileDownloaded audit events for every file packaged into that ZIP download.' },
      { q: 'How does AuditVane flag SharePoint exfiltration?', a: 'Rule AV-010 flags bursts of FileDownloaded / FileSyncDownloadedFull operations per actor as well as any AnonymousLinkCreated or SharingSet sharing activity.' },
      { q: 'Can I extract a clean Excel list of every downloaded filename from AuditVane?', a: 'Yes—click Export Flattened CSV to unpack SourceFileName, SiteUrl, ClientIP, and Timestamp into clean spreadsheet columns.' },
      { q: 'How can I block downloads on unmanaged home laptops?', a: 'Configure SharePoint Admin -> Access Control -> Unmanaged Devices ("Allow limited, web-only access") paired with Entra Conditional Access App Enforced Restrictions.' }
    ],
    relatedSlugs: [
      'anonymous-link-created-and-external-sharing-audit-log-investigation',
      'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation',
      'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks'
    ]
  },
  {
    slug: 'anonymous-link-created-and-external-sharing-audit-log-investigation',
    layoutVariant: 'walkthrough',
    title: 'AnonymousLinkCreated & External Sharing Audit Log Investigation in M365',
    description: 'Hunt unauthorized "Anyone with the link" SharePoint/OneDrive shares via AnonymousLinkCreated, CompanyLinkCreated, and SharingSet events.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'AnonymousLinkCreated SharePoint audit log',
    mitreId: 'T1567.002',
    readTime: '9 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'When a compromised account or insider generates a public "Anyone with the link" SharePoint or OneDrive URL, Purview RecordType 14 logs AnonymousLinkCreated—and logs AnonymousLinkUsed with the downloader’s external ClientIP whenever anyone fetches it unauthenticated. AuditVane rule AV-010 flags AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet immediately.',
    intro: [
      'Downloading gigabytes of confidential files onto a corporate laptop monitored by DLP or EDR takes effort and leaves local disk traces. Instead, insiders and cloud intruders often generate a public "Anyone with the link" URL inside OneDrive or SharePoint, copy that URL, and pull the files later from an unmonitored personal device or external IP.',
      'Investigating SharePoint sharing events (`RecordType 14`) answers two vital questions: who exposed data externally, and did an external IP actually click and download from that public link?'
    ],
    deepDive: [
      'Microsoft Purview logs sharing lifecycle actions under `SharePointSharingOperation` (`RecordType 14`): `AnonymousLinkCreated` (Anyone link generated), `AnonymousLinkUsed` (unauthenticated external access!), `CompanyLinkCreated` (organization-wide access), `AddedToSecureLink` (specific external email address invited, such as a personal Gmail or competitor domain), and `SharingSet`.',
      'AuditVane rule `AV-010` flags sharing creation operations automatically, while filtering your UAL export for `AnonymousLinkUsed` on the matching `ObjectId` proves whether third parties accessed the exposed folder.'
    ],
    scenario: [
      'During an offboarding audit, an IT contractor creates a public Anyone link on `/Documents/Customer-DB-Export` at 19:03 UTC (`AnonymousLinkCreated`). Two hours later at 21:14 UTC—after the contractor’s corporate laptop was already returned—Purview records `AnonymousLinkUsed` on that exact `ObjectId` from a completely new home residential ISP IP.',
      'AuditVane flags `AnonymousLinkCreated` under `AV-010`, and pivoting on the `ObjectId` URL inside the Search box reveals the subsequent `AnonymousLinkUsed` exfiltration.'
    ],
    fieldTable: [
      ['AnonymousLinkCreated', 'Public "Anyone with the link" URL created', 'High risk unless intentionally public marketing asset'],
      ['AnonymousLinkUsed', 'Unauthenticated external user opened/downloaded link', 'Captures exact external downloader ClientIP & UserAgent!'],
      ['CompanyLinkCreated', 'Shareable link granting access to ALL employees', 'Risk of exposing HR/M&A/Salary data internally'],
      ['AddedToSecureLink', '"Specific people" external invite added', 'Inspect TargetUserOrGroupName for personal Gmail/Proton'],
      ['SharingSet / SharingInheritanceBroken', 'Direct permissions altered on folder/site', 'Tracks manual external guest grants'],
      ['ObjectId / UniqueSharingId', 'Exact SharePoint item path & link GUID', 'Pivot across Creation -> Used -> Revoked events']
    ],
    comparisonTitle: 'SharePoint Sharing Link Types & Security Risk Profiles',
    comparisonHeaders: ['Sharing Link Type', 'Purview Audit Operation', 'Risk Level & Recommended Tenant Policy'],
    comparisonRows: [
      ['Anyone with the link', 'AnonymousLinkCreated / AnonymousLinkUsed', 'Critical — Disable Anyone links tenant-wide or enforce 7-day expiry + Read-Only'],
      ['Specific external people', 'AddedToSecureLink', 'High — Restrict external sharing strictly to allowlisted partner domains'],
      ['People in your organization', 'CompanyLinkCreated', 'Medium — Never make Company-wide links the default sharing option!'],
      ['People with existing access', 'SharingSet (minimal)', 'Safe default — set as default link type in SharePoint Admin Center']
    ],
    jsonTitle: 'AnonymousLinkCreated AuditData Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-03T19:03:11Z",\n  "Operation": "AnonymousLinkCreated",\n  "RecordType": 14,\n  "Workload": "OneDrive",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "ObjectId": "https://contoso-my.sharepoint.com/personal/it_contractor/Documents/Customer-DB-Export",\n  "UniqueSharingId": "share-guid-88412"\n}',
    jsonWalkthrough: [
      'Observe `UniqueSharingId` and `ObjectId`—searching either string in Purview UAL uncovers every `AnonymousLinkUsed` event generated whenever anyone hits that link.'
    ],
    commandTitle: 'Hunt External Shares & Anonymous Link Usage in PowerShell & KQL',
    commandSample: '# PowerShell Purview sweep for external & anonymous sharing:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations AnonymousLinkCreated,AnonymousLinkUsed,AddedToSecureLink,CompanyLinkCreated `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_External_Shares.csv -NoTypeInformation\n\n// Sentinel KQL: pair AnonymousLinkCreated with AnonymousLinkUsed:\nOfficeActivity | where Operation in ("AnonymousLinkCreated","AnonymousLinkUsed","AddedToSecureLink")\n| project TimeGenerated, Operation, UserId, ClientIP, SourceFileName, OfficeObjectId, TargetUserOrGroupName',
    commandOutputTitle: 'Sample External Link Usage Discovery',
    commandOutputSample: 'TimeGenerated        Operation            UserId                   ClientIP       OfficeObjectId\n-------------        ---------            ------                   --------       --------------\n2026-12-03T19:03:11Z AnonymousLinkCreated it.contractor@contoso... 104.28.221.14  .../Customer-DB-Export\n2026-12-03T21:14:02Z AnonymousLinkUsed    Anonymous                73.162.40.19   .../Customer-DB-Export',
    triageSteps: [
      'Drop `RecordType 14` Purview CSVs into AuditVane and click AV-010 findings to isolate all sharing creations.',
      'For every `AnonymousLinkCreated` hit, search AuditVane (or Purview) by `ObjectId` / `UniqueSharingId` to see whether `AnonymousLinkUsed` fired.',
      'Inspect `AddedToSecureLink` rows inside the Event Inspector to read `TargetUserOrGroupName`—checking for personal `@gmail.com` or `@proton.me` addresses.',
      'Revoke active sharing links immediately on the affected SharePoint/OneDrive files via SharePoint Admin Center or PnP PowerShell (`Remove-PnPFileSharingLink`).',
      'Harden SharePoint Admin Center -> Policies -> Sharing: disable "Anyone" links (or enforce strict expiry + view-only), set default link type to "Specific people" or "Only people with existing access", and limit external sharing by domain allowlist.'
    ],
    verificationChecklist: [
      'All unauthorized Anyone and External Guest links revoked and confirmed inactive.',
      'AnonymousLinkUsed IPs checked to determine whether external download occurred.',
      'SharePoint tenant default sharing link changed away from "Anyone" and "Company-wide".'
    ],
    pitfalls: [
      'Terminating an employee or locking their Entra account does NOT deactivate an existing "Anyone with the link" SharePoint URL! Public sharing links stay live on SharePoint until explicitly revoked or expired.',
      'Remember that in `AnonymousLinkUsed` rows, `UserId` typically reads `Anonymous` or `urn:spo:anon#...`—so querying Purview solely by `-UserIds contractor@domain.com` will completely miss the later `AnonymousLinkUsed` download! Always search `AnonymousLinkUsed` by `-Operations` or `ObjectId`.'
    ],
    faqs: [
      { q: 'Does disabling an employee’s account automatically break their Anyone links?', a: 'No! "Anyone with the link" URLs work without user authentication and remain accessible until deleted, revoked, or expired.' },
      { q: 'Why didn’t UserIds filtering find AnonymousLinkUsed events?', a: 'Because unauthenticated link downloaders have no tenant UPN—their UserId logs as Anonymous, so you must filter by Operations=AnonymousLinkUsed or ObjectId.' },
      { q: 'What is AddedToSecureLink?', a: 'It logs when a user shares a file/folder with specific named external emails (often revealing data sent to personal Gmail/Yahoo accounts).' },
      { q: 'Does AuditVane flag AnonymousLinkCreated automatically?', a: 'Yes! AuditVane rule AV-010 flags AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet.' }
    ],
    relatedSlugs: [
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
      'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'microsoft-teams-audit-log-events-for-phishing-and-external-chat-abuse',
    layoutVariant: 'walkthrough',
    title: 'Microsoft Teams Audit Log Events for Phishing, External Chat & Malware Delivery',
    description: 'Investigate external Microsoft Teams social engineering (Black Basta / IT helpdesk impersonation) in Purview UAL RecordType 25 logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'Microsoft Teams audit log phishing events',
    mitreId: 'T1566 / T1204',
    readTime: '9 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'External Microsoft Teams social engineering—such as attackers using external M365 trial tenants to impersonate "IT Support" and initiate Quick Assist or RMM tool installations—emits ChatCreated, MemberAdded, and TeamsSessionStarted events under Purview RecordType 25 (MicrosoftTeams), exposing HasForeignTenantUsers=true and external ParticipatingTenantIds.',
    intro: [
      'Email security gateways and DMARC policies have grown strong enough that ransomware affiliates (including groups impersonating corporate Helpdesk staff) increasingly bypass email altogether—reaching employees directly inside Microsoft Teams via open external federation.',
      'By registering a generic Microsoft 365 developer/trial tenant named "Helpdesk Support" and messaging targets directly on Teams, attackers trigger immediate trust and avoid email filters completely. Purview RecordType 25 (`MicrosoftTeams`) gives defenders the exact metadata needed to trace external chat initiation.'
    ],
    deepDive: [
      'When analyzing Purview UAL exports, understand the boundary between **RecordType 25 (MicrosoftTeams)** and **RecordType 6 (SharePointFileOperation)**: Teams UAL records metadata (`ChatCreated`, `MemberAdded`, `AppInstalled`, `BotAddedToTeam`, `TeamsSessionStarted`) including `CommunicationType` (`OneOnOne` vs. `GroupChat`) and `ParticipantInfo.HasForeignTenantUsers` / `ParticipatingTenantIds`.',
      'Meanwhile, if someone sends or downloads a file inside a Teams chat, the underlying storage is SharePoint/OneDrive—generating `FileUploaded` or `FileDownloaded` under RecordType 6. Plaintext message text requires Purview eDiscovery Content Search rather than standard UAL.'
    ],
    scenario: [
      'An employee’s laptop launches Quick Assist followed by an unauthorized RMM agent after someone messaged them on Teams claiming to fix "an urgent MFA sync error." Checking Email Message Trace turns up zero suspicious emails.',
      'Pulling RecordType 25 (`MicrosoftTeams`) from Purview UAL into AuditVane and searching `HasForeignTenantUsers` instantly surfaces a `ChatCreated` event 18 minutes prior to Quick Assist launch—capturing the exact external tenant GUID inside `ParticipatingTenantIds` so the SOC blocks that tenant across Teams Admin Center.'
    ],
    fieldTable: [
      ['ChatCreated', 'New 1:1 or group Teams chat started', 'Inspect ParticipantInfo.HasForeignTenantUsers = true'],
      ['MemberAdded', 'User or external guest added to chat/team', 'Spot unexpected external users added to channels'],
      ['ParticipantInfo.ParticipatingTenantIds', 'External M365 tenant GUIDs in conversation', 'Extract rogue external tenant IDs for federation block'],
      ['AppInstalled / BotAddedToTeam', 'Third-party Teams app or webhook added', 'Verify authorized Teams integrations & bots'],
      ['TeamsSessionStarted', 'Desktop/Web/Mobile Teams auth session', 'Logs client IP, OS & version'],
      ['FileUploaded / FileDownloaded (RecordType 6)', 'File transferred inside Teams chat', 'Correlate alongside ChatCreated timestamps']
    ],
    comparisonTitle: 'Teams Federation Modes & Social Engineering Exposure',
    comparisonHeaders: ['Teams External Access Setting', 'Who Can Message Your Staff?', 'Recommended Security Posture'],
    comparisonRows: [
      ['Allow all external domains (Default!)', 'ANY Microsoft 365 tenant worldwide including attacker trial tenants', 'High Risk — Replace immediately unless public sales/support mandates it'],
      ['Allow only specific domains', 'Explicitly allowlisted partner/vendor domains only', 'Best Enterprise Default — eliminates random Teams phishing'],
      ['Block only specific domains', 'Everyone except known blocked tenants', 'Reactive — attackers spin up fresh trial domains in minutes'],
      ['Allow external unmanaged Teams users', 'Consumer free Teams accounts (Gmail/Outlook.com)', 'Disable (`AllowPublicUsers = False`) unless explicitly required']
    ],
    jsonTitle: 'External Teams ChatCreated AuditData Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-03T15:10:42Z",\n  "Operation": "ChatCreated",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "target.employee@contoso-demo.invalid",\n  "CommunicationType": "OneOnOne",\n  "ParticipantInfo": {\n    "HasForeignTenantUsers": true,\n    "HasUnauthenticatedUsers": false,\n    "ParticipatingTenantIds": ["ext-attacker-tenant-8821"]\n  }\n}',
    jsonWalkthrough: [
      'Notice `ParticipantInfo.HasForeignTenantUsers: true` and `ParticipatingTenantIds`—AuditVane flattens nested `ParticipantInfo` keys automatically so searching `HasForeignTenantUsers` or `true` filters external chats immediately.'
    ],
    commandTitle: 'Hunt External Teams Chats & Lock Down Open Federation in PowerShell',
    commandSample: '# 1. Pull external Teams chat creations from Purview UAL:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -RecordType MicrosoftTeams `\n  -Operations ChatCreated,MemberAdded,AppInstalled -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Where-Object { $_.AuditData -match \'"HasForeignTenantUsers":true\' } |\n  Export-Csv .\\Teams_External_Chats.csv -NoTypeInformation\n\n# 2. Check current Teams Tenant Federation Policy (MicrosoftTeams module):\nGet-CsTenantFederationConfiguration | Format-List AllowFederatedUsers, AllowPublicUsers, AllowedDomains',
    commandOutputTitle: 'Sample External Teams Federation Audit',
    commandOutputSample: 'AllowFederatedUsers : True\nAllowPublicUsers    : True   <-- Allows personal Teams/consumer accounts!\nAllowedDomains      : AllowAllKnownDomains  <-- OPEN FEDERATION RISK',
    triageSteps: [
      'Pull RecordType 25 (`MicrosoftTeams`) exports from Purview UAL whenever investigating Quick Assist, AnyDesk, or suspicious helpdesk social engineering.',
      'Drop the CSV into AuditVane and filter by `Workload = MicrosoftTeams` or search `HasForeignTenantUsers` in the search box.',
      'Extract `ParticipatingTenantIds` and external participant UPNs from flagged `ChatCreated` / `MemberAdded` events.',
      'Search Purview eDiscovery Content Search for the external participant’s UPN if you need the exact chat messages sent during the attack.',
      'Block the attacker’s domain/tenant immediately in Teams Admin Center -> Users -> External access, and strongly consider switching from Open Federation to **Allow only specific external domains** with `AllowPublicUsers = False`.'
    ],
    verificationChecklist: [
      'ParticipatingTenantIds from vishing attacks blocked in Teams Federation settings.',
      'Endpoint EDR checked for Quick Assist, AnyDesk, ScreenConnect, or RMM drops timed right after ChatCreated.',
      'Teams External Access reviewed for AllowPublicUsers and domain allowlisting.'
    ],
    pitfalls: [
      'By default, newly provisioned Microsoft 365 tenants leave Teams External Access open to ALL external domains (`AllowAllKnownDomains`) AND consumer Teams users (`AllowPublicUsers = True`)! Check `Get-CsTenantFederationConfiguration` proactively rather than waiting for an incident.',
      'Remember that UAL RecordType 25 does NOT store message bodies—only participant metadata and timestamps. Use Purview Content Search / eDiscovery when message text is needed.'
    ],
    faqs: [
      { q: 'Do Purview Unified Audit Logs record Teams message chat text?', a: 'No. Purview UAL logs metadata (ChatCreated, MemberAdded, AppInstalled, SessionStarted); actual chat message bodies require Purview Content Search / eDiscovery.' },
      { q: 'How can we stop external attackers impersonating Helpdesk on Microsoft Teams?', a: 'Switch Teams External Access from Open Federation to "Allow only specific domains" and disable communication with unmanaged consumer Teams accounts (`AllowPublicUsers = False`).' },
      { q: 'Does AuditVane flatten MicrosoftTeams RecordType 25 JSON?', a: 'Yes! AuditVane flattens nested ParticipantInfo and ParticipatingTenantIds keys cleanly into searchable columns.' },
      { q: 'Where are files shared inside Teams chats logged?', a: 'Files shared in 1:1/group chats use the sender’s OneDrive and channel files use SharePoint—emitting RecordType 6 FileUploaded/FileDownloaded events.' }
    ],
    relatedSlugs: [
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
      'understanding-recordtype-numbers-in-m365-unified-audit-log',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation',
    layoutVariant: 'reference',
    title: 'OneDrive Sync Client FileSyncDownloadedFull: Forensic Interpretation Guide',
    description: 'Interpret FileSyncDownloadedFull vs FileSyncUploadedFull in Purview UAL to track unmanaged endpoint OneDrive syncing during insider or breach cases.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'FileSyncDownloadedFull OneDrive audit log',
    mitreId: 'T1530',
    readTime: '9 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'FileSyncDownloadedFull logs whenever the OneDrive desktop sync client pulls complete file bytes onto a local Windows or macOS disk—triggered either by clicking "Always keep on this device", opening synced files, or connecting a corporate OneDrive/SharePoint shortcut onto an unmanaged personal laptop. Always cross-check ClientIP and the OneDrive Sync Engine AppId.',
    intro: [
      'Many organizations focus SharePoint monitoring strictly on browser `FileDownloaded` events—forgetting that the OneDrive desktop sync client uses an entirely separate operation name: `FileSyncDownloadedFull`.',
      'Whether a departing executive silently signs into OneDrive on a personal home MacBook and syncs an entire SharePoint library, or malware on an infected workstation bulk-reads synced OneDrive files (forcing Files On-Demand to hydrate locally), `FileSyncDownloadedFull` exposes exact file movement onto local disks.'
    ],
    deepDive: [
      'Understanding Windows/macOS OneDrive **Files On-Demand** makes `FileSyncDownloadedFull` dramatically easier to interpret: placeholders sitting in File Explorer emit ZERO `FileSyncDownloadedFull` logs until an application or user actually reads or downloads the file’s content bytes.',
      'As a result, a sudden burst of 500 `FileSyncDownloadedFull` records from a home IP address indicates either a brand-new sync partnership on an unmanaged device, the user clicking "Always keep on this device" to copy files offline, or local ransomware/infostealer scanning every synced corporate folder. Conversely, `FileSyncUploadedFull` spikes can indicate ransomware encrypting synced files and syncing `.locked` copies back up to SharePoint!'
    ],
    scenario: [
      'Two days before resigning, a VP of Sales signs into Microsoft OneDrive from an unmanaged MacBook at home (`73.162.40.19`) and clicks "Sync" on the corporate Proposals SharePoint site. Over 20 minutes, Purview logs 340 `FileSyncDownloadedFull` events with `UserAgent: Microsoft OneDrive`.',
      'Even though browser download telemetry shows zero `FileDownloaded` hits, dropping the UAL CSV into AuditVane fires `AV-010` on `FileSyncDownloadedFull` and flags the home IP—and checking Entra Sign-In JSON for AppId `ab9b8c07-8f02-4f72-87fa-80105867a763` (`Microsoft OneDriveSyncEngine`) confirms `deviceDetail.isCompliant: false`.'
    ],
    fieldTable: [
      ['FileSyncDownloadedFull', 'Complete file bytes written locally by sync client', 'Triggers AuditVane AV-010 during bursts'],
      ['FileSyncUploadedFull', 'Modified local file uploaded back to OneDrive/SPO', 'Watch for mass encrypted extensions (ransomware!)'],
      ['UserAgent = Microsoft OneDrive / SkyDriveSync', 'OneDrive desktop sync engine signature', 'Inspect version string & correlate IP to home vs. office'],
      ['ab9b8c07-8f02-4f72-87fa-80105867a763', 'OneDrive SyncEngine Entra AppId', 'Restrict to Intune-compliant devices via CA!'],
      ['SourceFileName / SiteUrl', 'Exact synced filename & source SharePoint URL', 'Quantifies exact intellectual property synced'],
      ['Set-SPOTenantSyncClientRestriction', 'SharePoint Admin PowerShell restriction', 'Blocks sync from non-domain-joined Windows/Macs']
    ],
    comparisonTitle: 'Browser Download vs. OneDrive Desktop Sync Telemetry',
    comparisonHeaders: ['Action', 'Purview UAL Operation', 'How to Restrict Unmanaged Endpoints'],
    comparisonRows: [
      ['Browser File / Folder ZIP Download', 'FileDownloaded', 'Conditional Access App Enforced Restrictions (web-only view)'],
      ['OneDrive Sync Client Hydration', 'FileSyncDownloadedFull', 'CA Compliant Device targeting SharePoint + `Set-SPOTenantSyncClientRestriction`'],
      ['Local Ransomware Encrypting Synced Files', 'FileSyncUploadedFull + FileRenamed / FileModified', 'Enable SharePoint Version History & OneDrive Ransomware Recovery']
    ],
    jsonTitle: 'FileSyncDownloadedFull AuditData Event',
    jsonSample: '{\n  "CreationTime": "2026-12-03T20:11:09Z",\n  "Operation": "FileSyncDownloadedFull",\n  "RecordType": 6,\n  "Workload": "OneDrive",\n  "UserId": "departing.vp@contoso-demo.invalid",\n  "ClientIP": "73.162.40.19",\n  "SourceFileName": "Customer-Renewal-Pricing-2026.xlsx",\n  "UserAgent": "Microsoft OneDrive (24.206.1013)"\n}',
    jsonWalkthrough: [
      'Notice the explicit `UserAgent` (`Microsoft OneDrive`) paired with residential IP `73.162.40.19`—allowing effortless correlation against Entra Sign-Ins for `OneDriveSyncEngine` (`ab9b8c07-8f02-4f72-87fa-80105867a763`).'
    ],
    commandTitle: 'Audit OneDrive Sync Activity & Block Unmanaged Sync Devices',
    commandSample: '# 1. Pull FileSyncDownloadedFull & FileSyncUploadedFull from Purview:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -UserIds "departing.vp@domain.com" `\n  -Operations FileSyncDownloadedFull,FileSyncUploadedFull -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000\n\n# 2. Restrict OneDrive sync strictly to Active Directory domain-joined PCs (SharePoint Online module):\nConnect-SPOService -Url "https://contoso-admin.sharepoint.com"\nSet-SPOTenantSyncClientRestriction -Enable -DomainGuids @("<Your-AD-Domain-GUID>")',
    commandOutputTitle: 'Sample FileSync Anomaly Check',
    commandOutputSample: 'CreationTime         Operation              ClientIP     SourceFileName\n------------         ---------              --------     --------------\n2026-12-03T20:11:09Z FileSyncDownloadedFull 73.162.40.19 Customer-Renewal-Pricing-2026.xlsx',
    triageSteps: [
      'Drop Purview UAL CSV exports into AuditVane and review `AV-010` detections including `FileSyncDownloadedFull`.',
      'Pivot on the `ClientIP` inside Entra Sign-In JSON (`OneDriveSyncEngine` / `Office 365 SharePoint Online`) to inspect `deviceDetail.isCompliant` and `deviceDetail.displayName`.',
      'Check `FileSyncUploadedFull` and `FileRenamed` spikes concurrently to rule out endpoint ransomware encrypting synced folders.',
      'Revoke sessions via `Revoke-MgUserSignInSession` and disable syncing on personal devices.',
      'Enable **Conditional Access requiring Compliant / Hybrid-Joined Devices** for Office 365 SharePoint Online (or configure `Set-SPOTenantSyncClientRestriction` + Mac MDM sync restriction).'
    ],
    verificationChecklist: [
      'Personal/unmanaged endpoint sync sessions terminated via Entra and OneDrive Admin.',
      'Downloaded filenames inventoried for Legal/HR exit interviews.',
      'Tenant sync restriction or Conditional Access Compliant-Device rule enforced.'
    ],
    pitfalls: [
      'Remember `Set-SPOTenantSyncClientRestriction -DomainGuids` only validates Active Directory domain join on Windows—macOS endpoints require Entra Conditional Access **Require device to be marked as compliant** (via Intune/Jamf) or explicit Jamf/Intune Mac `AllowedTenantList` MDM profiles.',
      'Also watch `FileSyncDownloadedFull` on ordinary corporate laptops after OS re-imaging—legitimate OneDrive setup hydrating a user’s desktop/documents creates normal initial download activity.'
    ],
    faqs: [
      { q: 'Does FileSyncDownloadedFull also catch ransomware touching synced OneDrive folders?', a: 'Yes—when ransomware reads cloud-only files it triggers FileSyncDownloadedFull, and when it writes encrypted copies back up to OneDrive it triggers massive FileSyncUploadedFull + FileRenamed bursts.' },
      { q: 'Does AuditVane alert on FileSyncDownloadedFull automatically?', a: 'Yes! AuditVane rule AV-010 evaluates FileSyncDownloadedFull alongside browser FileDownloaded bursts.' },
      { q: 'How do I block employees from syncing OneDrive onto personal home Windows and Mac PCs?', a: 'Use Entra Conditional Access requiring Compliant Devices for SharePoint Online (or App Enforced Restrictions blocking desktop sync on unmanaged endpoints).' },
      { q: 'What is the Entra AppId for OneDrive Sync?', a: 'Microsoft OneDriveSyncEngine uses AppId `ab9b8c07-8f02-4f72-87fa-80105867a763` (and sometimes Office 365 SharePoint Online flows).' }
    ],
    relatedSlugs: [
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
      'anonymous-link-created-and-external-sharing-audit-log-investigation',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'investigating-microsoft-365-ediscovery-and-compliance-search-abuse',
    layoutVariant: 'hunting',
    title: 'Investigating Microsoft 365 eDiscovery & ComplianceSearch Abuse in Audit Logs',
    description: 'Catch adversaries or malicious insiders using New-ComplianceSearch and eDiscovery exports to dump tenant mailboxes and Teams chats.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'New-ComplianceSearchAction audit log abuse',
    mitreId: 'T1114 / T1530',
    readTime: '9 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Compromised Compliance Administrators or Global Admins who elevate into eDiscovery Manager can query and export every mailbox, Teams chat, and SharePoint site across an entire tenant silently—emitting New-ComplianceSearch, New-ComplianceSearchAction (Export), and SearchExportDownloaded under Purview RecordType 50. AuditVane rule AV-012 flags ComplianceSearch tampering automatically.',
    intro: [
      'Why compromise ten executive accounts one by one when stealing a single eDiscovery Manager or Compliance Administrator credential lets an attacker search *all* company mailboxes, SharePoint sites, and Teams chats in one query and download a unified PST/ZIP archive?',
      'Worse, eDiscovery’s `-Purge` capability (`New-ComplianceSearchAction -Purge -PurgeType HardDelete`) has also been abused by attackers to silently delete security alerts or phishing warnings across hundreds of employee inboxes simultaneously.'
    ],
    deepDive: [
      'Purview RecordType 50 (`ComplianceSearch`) captures the complete lifecycle of administrative content searches: `New-ComplianceSearch` / `Set-ComplianceSearch` (showing `ExchangeLocation`, `SharePointLocation`, and `ContentMatchQuery` keywords), `New-ComplianceSearchAction` (recording `-Export` or `-Purge`), `SearchExportDownloaded` (proving the admin actually pulled the PST/ZIP onto disk), and `Remove-MailboxSearch` (deleting the search afterward to hide traces).',
      'AuditVane rule `AV-012` monitors `New-ComplianceSearchAction` and `Remove-MailboxSearch` so unauthorized bulk compliance exports surface immediately alongside `HardDelete` and `Set-AdminAuditLogConfig` tampering.'
    ],
    scenario: [
      'Following a contractor account takeover where the intruder escalated into Exchange/Compliance roles (`AV-011`), Purview RecordType 50 logs `New-ComplianceSearchAction` targeting `SearchName = "Board_Emails_Dump"` with `Export = True` from `104.28.221.14`.',
      'AuditVane immediately triggers `AV-012`, allowing the SOC to cancel the queued export job in Security & Compliance PowerShell and audit `Get-RoleGroupMember -Identity "eDiscovery Manager"` before PST extraction finishes.'
    ],
    fieldTable: [
      ['New-ComplianceSearch', 'Created tenant-wide content search query', 'Inspect ExchangeLocation & ContentMatchQuery'],
      ['New-ComplianceSearchAction', 'Executed Export or HardDelete Purge on results', 'Flagged High by AuditVane AV-012'],
      ['SearchExportDownloaded', 'Downloaded exported PST / ZIP archive locally', 'Critical proof of mass tenant-wide data theft'],
      ['Remove-MailboxSearch', 'Deleted compliance search to erase evidence', 'Anti-forensic defense evasion (AV-012)'],
      ['Add-RoleGroupMember (eDiscovery)', 'Added attacker into eDiscovery Manager/Admin', 'Watch alongside RecordType 1/18 admin logs'],
      ['PurgeType = HardDelete', 'Tenant-wide silent mailbox purge executed', 'Used to destroy phishing evidence across all users']
    ],
    commandTitle: 'Audit Active Compliance Searches, Exports & eDiscovery Role Holders',
    commandSample: 'Connect-IPPSSession\n# 1. List all existing eDiscovery / Content Searches:\nGet-ComplianceSearch | Format-Table Name, CreatedBy, LastModifiedTime, ExchangeLocation, SharePointLocation, Status\n# 2. List all pending/completed Export or Purge actions:\nGet-ComplianceSearchAction | Format-Table Name, SearchName, Action, CreatedBy, Status, JobEndTime\n# 3. Audit who currently holds eDiscovery Manager / Administrator permissions:\nGet-RoleGroupMember -Identity "eDiscovery Manager" | Select-Object Name, PrimarySmtpAddress, RecipientType',
    commandOutputTitle: 'Sample Rogue Compliance Search Discovery',
    commandOutputSample: 'Name                     SearchName         Action CreatedBy                         Status\n----                     ----------         ------ ---------                         ------\nBoard_Emails_Dump_Export Board_Emails_Dump  Export it.contractor@contoso.invalid      Completed',
    comparisonTitle: 'Standard User Mailbox Read vs. Purview eDiscovery Abuse',
    comparisonHeaders: ['Dimension', 'Single Compromised Mailbox', 'eDiscovery / ComplianceSearch Abuse'],
    comparisonRows: [
      ['Blast Radius', 'One mailbox + delegated folders', 'ALL tenant mailboxes, Teams chats & SharePoint sites'],
      ['Purview RecordType', '2 / 15 (`MailItemsAccessed`)', '50 (`ComplianceSearch`) + 18 (`SecurityComplianceCenter`)'],
      ['Default Global Admin Access', 'Must grant self FullAccess', 'Global Admin MUST add self to eDiscovery Manager first (leaves trace!)'],
      ['Silent Bulk Purge Capability', 'Single mailbox only', '`New-ComplianceSearchAction -Purge` wipes across ALL mailboxes']
    ],
    jsonTitle: 'New-ComplianceSearchAction Export Event in Purview AuditData',
    jsonSample: '{\n  "CreationTime": "2026-12-03T19:08:02Z",\n  "Operation": "New-ComplianceSearchAction",\n  "RecordType": 50,\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "Parameters": [\n    { "Name": "SearchName", "Value": "Board_Emails_Dump" },\n    { "Name": "Export", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice `RecordType: 50` (`SecurityComplianceCenter`) and `Parameters.Export: True`—confirming an export job was launched against `Board_Emails_Dump` from `104.28.221.14`.'
    ],
    triageSteps: [
      'Drop Purview UAL CSV exports (`RecordType 50` and `18`) into AuditVane and inspect all AV-012 findings.',
      'Connect via `Connect-IPPSSession` and run `Get-ComplianceSearch` + `Get-ComplianceSearchAction` to identify any unauthorized queries, exports, or purges.',
      'Immediately remove unauthorized searches (`Remove-ComplianceSearch`) and stop running export jobs.',
      'Audit `Get-RoleGroupMember` on **eDiscovery Manager**, **Compliance Administrator**, and **Organization Management**—stripping permanent members and moving eDiscovery access strictly into Entra PIM.',
      'Check `SearchExportDownloaded` in Purview UAL to verify whether the generated PST/ZIP archive was actually downloaded before cancellation.'
    ],
    verificationChecklist: [
      'Zero unauthorized Compliance Searches or active Export actions remaining.',
      'eDiscovery Manager and Compliance Administrator groups stripped of non-essential accounts.',
      'All eDiscovery exports audited against approved Legal/HR discovery tickets.'
    ],
    pitfalls: [
      'Even Global Administrators cannot export eDiscovery Content Search results by default without first adding themselves into **eDiscovery Manager**—which creates a noisy audit footprint (`Add-RoleGroupMember` / `Update role`) right before `New-ComplianceSearch` if you monitor both.',
      'If a legitimate SOC team uses `New-ComplianceSearchAction -Purge` to claw back phishing emails during an incident, document the exact search name and timestamp so future auditors don’t flag SOC remediation as attacker tampering.'
    ],
    faqs: [
      { q: 'Can a Global Administrator run eDiscovery exports silently without extra role grants?', a: 'No! By default, Global Admins must add themselves to eDiscovery Manager/Administrator in Purview Permissions first, generating an audit trail before exporting.' },
      { q: 'Which Purview RecordType logs eDiscovery searches and exports?', a: 'RecordType 50 (ComplianceSearch) logs New-ComplianceSearch, New-ComplianceSearchAction, SearchExportDownloaded, and Remove-MailboxSearch.' },
      { q: 'Does AuditVane flag ComplianceSearch abuse?', a: 'Yes! AuditVane rule AV-012 alerts on New-ComplianceSearchAction and Remove-MailboxSearch operations.' },
      { q: 'What is SearchExportDownloaded?', a: 'It proves that an admin or attacker actually clicked Download on the eDiscovery export tool and retrieved the PST/ZIP archive.' }
    ],
    relatedSlugs: [
      'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration'
    ]
  },
  {
    slug: 'kql-queries-for-microsoft-sentinel-m365-and-entra-threat-hunting',
    layoutVariant: 'hunting',
    title: '10 Essential KQL Queries for Microsoft Sentinel M365 & Entra Threat Hunting',
    description: 'Production-ready KQL hunting queries for SigninLogs, AuditLogs, and OfficeActivity covering AiTM, BEC inbox rules, OAuth grants, and exfiltration.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'KQL queries Microsoft Sentinel OfficeActivity SigninLogs',
    mitreId: 'Multiple MITRE Tactics',
    readTime: '12 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'Hunting Microsoft 365 intrusions in Microsoft Sentinel or Defender XDR relies on correlating four core KQL tables—SigninLogs, AADNonInteractiveUserSignInLogs, AuditLogs, and OfficeActivity—across AiTM user-agents, valid-password MFA stalls (50074), rogue security-info/OAuth changes, stealth Inbox Rules, and SharePoint bursts. AuditVane ships matching client-side rules (AV-001 to AV-012) when Sentinel isn’t available.',
    intro: [
      'SOC engineers running Microsoft Sentinel rely on Kusto Query Language (KQL) for live tenant-wide detection—yet during M&A assessments, customer IR retainers on Business Premium/E3, or standalone incident escalations where Sentinel wasn’t connected beforehand, analysts get handed raw Purview CSVs and Entra JSON downloads instead.',
      'Keeping identical detection logic across your Sentinel KQL hunting pack and AuditVane’s offline browser engine ensures zero blind spots regardless of whether a client has Log Analytics or only raw exports.'
    ],
    deepDive: [
      'Every AuditVane detection (`AV-001` through `AV-012`) maps cleanly onto standard Microsoft Sentinel and Defender XDR schemas (`OfficeActivity`, `SigninLogs`, `AADNonInteractiveUserSignInLogs`, and `AuditLogs`). Note one crucial syntax difference: Exchange `OfficeActivity` stores `UserId` in mixed case, whereas Entra `SigninLogs` stores `UserPrincipalName`—always join using case-insensitive `in~` or `tolower()`.',
      'Below are battle-tested KQL hunting queries covering the complete M365 attack chain—from initial AiTM replay through OAuth persistence and SharePoint exfiltration.'
    ],
    scenario: [
      'An MSSP runs weekly scheduled KQL hunts across 20 managed Sentinel tenants while carrying AuditVane on jump boxes for non-Sentinel IR engagements. When a KQL hunt spots `RiskLevelDuringSignIn == "high"` followed by `UpdateInboxRules` on an onboarding client without Sentinel retention, the responder pulls 90-day Purview CSV exports into AuditVane to finish the historical blast-radius timeline offline.'
    ],
    fieldTable: [
      ['OfficeActivity', 'Purview Unified Audit Log ingested into Sentinel', 'Covers InboxRules, MailItemsAccessed, SharePoint, Teams'],
      ['SigninLogs', 'Entra ID Interactive Sign-Ins', 'Covers IP, CA status, Risk, ResultType (50074/53003), UA'],
      ['AADNonInteractiveUserSignInLogs', 'Silent OAuth refresh token exchanges', 'Catches long-dwell AiTM cookie replay persistence'],
      ['AuditLogs', 'Entra Directory & Application Audit changes', 'Covers MFA registration, OAuth consent, PIM & role adds'],
      ['AADServicePrincipalSignInLogs', 'Daemon Service Principal authentications', 'Catches rogue client secret / certificate backdoors'],
      ['Case-Insensitive Joins (`in~`)', 'Essential when joining SigninLogs <-> OfficeActivity', 'Prevents missed joins due to UPN capitalization']
    ],
    commandTitle: 'Production Sentinel KQL Hunting Pack (AiTM, BEC, OAuth & Exfil)',
    commandSample: '// 1. AiTM -> MFA Change -> Inbox Rule Cross-Table Chain:\nlet SuspectUsers = SigninLogs | where TimeGenerated > ago(7d)\n  | where RiskLevelDuringSignIn == "high" or UserAgent has_any ("axios","python","curl","go-http")\n  | distinct tolower(UserPrincipalName);\nOfficeActivity | where TimeGenerated > ago(7d) and tolower(UserId) in (SuspectUsers)\n  | where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox")\n  | project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n// 2. Password Compromised Stopped at MFA / CA (50074 / 50076 / 53003):\nSigninLogs | where TimeGenerated > ago(7d) and ResultType in ("50074","50076","50079","53003")\n  | summarize Hits=count(), IPs=make_set(IPAddress) by UserPrincipalName, ResultType\n\n// 3. Illicit OAuth Consent & Service Principal Secret Backdoors:\nAuditLogs | where TimeGenerated > ago(14d)\n  | where OperationName in ("Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal","Add service principal credentials")\n  | project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\n// 4. SharePoint Anonymous Sharing & Mass Download Bursts:\nOfficeActivity | where TimeGenerated > ago(7d)\n  | where Operation in ("AnonymousLinkCreated","AnonymousLinkUsed","FileDownloaded","FileSyncDownloadedFull")\n  | summarize Count=count(), Files=make_set(SourceFileName, 10) by Operation, UserId, ClientIP',
    commandOutputTitle: 'Sample Sentinel Cross-Table KQL Output',
    commandOutputSample: 'TimeGenerated        UserId                            Operation     ClientIP        Parameters\n-------------        ------                            ---------     --------        ----------\n2026-12-01T08:18:55Z finance.director@contoso.invalid  New-InboxRule 185.220.101.45  [{"Name":"MoveToFolder","Value":"RSS Feeds"}]',
    comparisonTitle: 'Microsoft Sentinel KQL vs. AuditVane Offline Workbench',
    comparisonHeaders: ['Workflow Dimension', 'Microsoft Sentinel / Log Analytics', 'AuditVane Browser Workbench'],
    comparisonRows: [
      ['Best For', 'Continuous multi-month SIEM alerting across all users', 'Fast ad-hoc incident response on exported CSV/JSON files'],
      ['Setup & Cost', 'Requires Azure subscription, ingestion connectors & E5/ingest fees', 'Free static GitHub Pages site; zero tenant setup'],
      ['AuditData JSON Parsing', 'Requires `parse_json()` / `mv-expand` KQL expressions', 'Automatic recursive flattening + Name/Value expansion'],
      ['Data Locality', 'Stored in Azure Log Analytics workspace', '100% browser RAM (0 bytes transmitted)']
    ],
    jsonTitle: 'Rule Equivalence Map: Sentinel KQL -> AuditVane Engine',
    jsonSample: '{\n  "AV-001": "OfficeActivity | Stealth InboxRule Parameters",\n  "AV-002": "SigninLogs | Legacy ClientAppUsed (IMAP4/POP3/SMTP)",\n  "AV-003": "SigninLogs | Programmatic UserAgent (axios/python/curl)",\n  "AV-004": "AuditLogs  | Security Info / MFA Mutations",\n  "AV-005": "AuditLogs  | OAuth Consent & App Role / Secret Grants",\n  "AV-010": "OfficeActivity | SharePoint FileDownloaded & AnonymousLink"\n}',
    jsonWalkthrough: [
      'Every AuditVane detection card also displays its exact matching KQL hunting query inside the methodology reference so analysts can paste rules directly from offline triage back into Microsoft Sentinel.'
    ],
    triageSteps: [
      'Run the four Sentinel KQL hunting queries above weekly (or convert them into Scheduled Analytics Rules with 1-hour lookbacks).',
      'Always enable `AADNonInteractiveUserSignInLogs` ingestion in Entra Diagnostic Settings—it is frequently disabled by default to save ingestion cost, creating a fatal AiTM blind spot!',
      'Normalize UPNs with `tolower()` whenever joining `SigninLogs` against `OfficeActivity`.',
      'When responding to external clients or unmonitored tenants without Sentinel, export raw Purview CSV + Entra JSON and drop them into AuditVane to run all 12 rules offline.',
      'Feed newly discovered attacker IPs from AuditVane (`Export IOCs JSON`) directly into a Sentinel Watchlist for retrospective sweeping.'
    ],
    verificationChecklist: [
      'OfficeActivity, SigninLogs, AADNonInteractiveUserSignInLogs, and AuditLogs verified ingesting into Sentinel.',
      'Case-insensitive UPN matching used in all cross-table KQL joins.',
      'Matching KQL queries documented on AuditVane Detection Rules page.'
    ],
    pitfalls: [
      'A frequent Sentinel ingestion pitfall: `OfficeActivity` uses `OfficeObjectId` / `SourceFileName` and `RawEventData` (not `AuditData`), whereas raw Purview CSV exports name the column `AuditData`! Adapt column names when migrating KQL to local scripts.',
      'Also watch Sentinel cost surprises from `AADNonInteractiveUserSignInLogs` and noisy `MailItemsAccessed`—use Log Analytics Basic/Auxiliary tiers or targeted filtering if budget is tight, while retaining at least 30 days in hot storage.'
    ],
    faqs: [
      { q: 'Does AuditVane publish KQL queries for all 12 rules?', a: 'Yes! Visit the Detection Rules Methodology page on AuditVane to copy the Sentinel KQL equivalent for AV-001 through AV-012.' },
      { q: 'Why must I monitor AADNonInteractiveUserSignInLogs in Sentinel?', a: 'Because AiTM stolen cookies and refresh tokens renew silently inside Non-Interactive logs without ever creating new Interactive SigninLogs entries.' },
      { q: 'Can I run these detection checks without Microsoft Sentinel?', a: 'Yes—export your Entra JSON and Purview CSV files and drop them into AuditVane to execute the same 12 detections locally in your browser.' },
      { q: 'Why do joins between SigninLogs and OfficeActivity sometimes return zero rows?', a: 'Case sensitivity (User.Name@ vs. user.name@) or IP port suffixes (`1.2.3.4:51422` in OfficeActivity vs. `1.2.3.4` in SigninLogs). Always normalize both with `tolower()` and strip trailing ports!' }
    ],
    relatedSlugs: [
      'mitre-attck-mapping-for-microsoft-365-and-entra-id-audit-events',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs'
    ]
  },
  {
    slug: 'mitre-attck-mapping-for-microsoft-365-and-entra-id-audit-events',
    layoutVariant: 'reference',
    title: 'MITRE ATT&CK Mapping for Microsoft 365 & Entra ID Audit Events',
    description: 'Reference matrix mapping M365 Purview UAL operations and Entra ID events to MITRE ATT&CK Cloud Matrix techniques (T1078, T1114, T1098, T1528, T1550).',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'MITRE ATT&CK Microsoft 365 Entra ID mapping',
    mitreId: 'Cloud Matrix Reference',
    readTime: '9 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'Mapping Microsoft 365 and Entra ID audit events to MITRE ATT&CK organizes cloud incident investigations across six core techniques: T1078.004 (Valid Cloud Accounts / Legacy Auth), T1550.004 (Session Cookie / AiTM Replay), T1098.005 / .003 (Rogue MFA & Admin Role Escalation), T1528 (Illicit OAuth Consent), T1114.002 / .003 (MailItemsAccessed & Stealth Inbox Rules), and T1530 / T1567 (SharePoint Exfiltration).',
    intro: [
      'Raw Microsoft Purview cmdlet names (`UpdateInboxRules`, `Set-HostedOutboundSpamFilterPolicy`, `Add OAuth2PermissionGrant`) mean plenty to Exchange and Entra engineers—yet CISO briefings, purple-team scorecards, and SIEM coverage gap audits require a shared taxonomy.',
      'Mapping every M365 and Entra audit signal cleanly to **MITRE ATT&CK Enterprise (Cloud / Office 365 / Identity Provider)** turns raw event dumps into structured attack-chain reporting and reveals blind spots across Initial Access, Persistence, Collection, and Defense Evasion.'
    ],
    deepDive: [
      'AuditVane maps every one of its 12 detection engines (`AV-001` through `AV-012`) explicitly to MITRE ATT&CK sub-technique IDs. When you click **Export Markdown Report**, triggered findings automatically document the exact MITRE tactic/technique alongside affected actors, IPs, and remediation steps.',
      'Mapping logs to ATT&CK also exposes collection gaps during an incident: if your current dataset only proves Collection (`T1114.002 MailItemsAccessed`) and Defense Evasion (`T1564.008 RSS Feeds rule`), the ATT&CK kill chain reminds you to pull Entra Audit logs to check Persistence (`T1098.005` / `T1528`) before closing containment!'
    ],
    scenario: [
      'During a post-incident tabletop review, leadership asks which stage of the compromise went undetected longest. Grouping AuditVane findings by MITRE ATT&CK immediately shows that Initial Access (`T1557 / T1550.004` AiTM) and Persistence (`T1098.005` Pixel 8 MFA add) succeeded silently 6 hours before Collection (`T1114.002`) triggered an alert—justifying immediate budget for FIDO2 keys and CA Security-Info protection.'
    ],
    comparisonTitle: 'Complete MITRE ATT&CK Cloud Mapping Matrix for M365 & Entra ID',
    comparisonHeaders: ['MITRE ATT&CK Technique', 'M365 / Entra Operations & Artifacts', 'AuditVane Rule'],
    comparisonRows: [
      ['T1557 · Adversary-in-the-Middle', 'Evilginx/Tycoon proxy sign-in + My Sign-Ins + riskEvent anonymizedIPAddress', 'AV-003 / AV-006'],
      ['T1078.004 · Valid Accounts: Cloud', 'IMAP4/POP3/SMTP legacy logins, multi-country IP hops, break-glass logins', 'AV-002 / AV-009'],
      ['T1550.001 / .004 · Use Alternate Auth Material', 'Stolen ESTSAUTH cookie / PRT replay across ASNs, Graph CLI tokens', 'AV-003 / AV-009'],
      ['T1098.005 · Device Registration / MFA', 'User/Admin registered security info, StrongAuthenticationMethod edits', 'AV-004 Critical'],
      ['T1098.001 / .003 · App & Cloud Role Manipulation', 'Add member to role, PIM activation, Add service principal credentials', 'AV-005 / AV-011'],
      ['T1528 · Steal Application Access Token', 'Consent to application, Add OAuth2PermissionGrant, Device Code phishing', 'AV-005 High'],
      ['T1114.002 · Remote Email Collection', 'MailItemsAccessed (Bind/Sync), SearchQueryInitiatedExchange', 'AV-007 High'],
      ['T1114.003 / T1564.008 · Email Rules & Hiding', 'New-InboxRule, UpdateInboxRules (RSS Feeds/MarkAsRead), Set-Mailbox forwarding', 'AV-001 / AV-008'],
      ['T1530 / T1567.002 · Cloud Storage Exfiltration', 'FileDownloaded bursts, FileSyncDownloadedFull, AnonymousLinkCreated', 'AV-010 High'],
      ['T1562.008 / T1070 · Disable Cloud Logs / Wipe', 'Set-AdminAuditLogConfig, AuditBypassAssociation, HardDelete Sent Items', 'AV-012 High']
    ],
    fieldTable: [
      ['Initial Access (TA0001)', 'T1566 Phishing, T1557 AiTM, T1078.004 Valid Accounts', 'Correlate Entra Sign-In JSON (50074/risk/IP)'],
      ['Persistence (TA0003)', 'T1098.001/.002/.003/.005, T1114.003, T1528', 'Most critical stage to eradicate completely!'],
      ['Defense Evasion (TA0005)', 'T1564.008 Email Hiding, T1562.008 Disable Logs, T1070', 'RSS Feeds rules + HardDelete Sent Items'],
      ['Discovery (TA0007)', 'T1114.002 SearchQueryInitiated, T1087.004 Graph Enum', 'Inspect QueryText & Graph CLI 14d82eec'],
      ['Collection & Exfil (TA0009/TA0010)', 'T1114.002 MailItemsAccessed, T1530 FileDownloaded, T1567', 'Scope PII/financial exposure for legal team'],
      ['AuditVane Markdown Export', 'Organizes findings automatically by MITRE ID & Severity', 'Ready for executive & SIEM reporting']
    ],
    jsonTitle: 'MITRE ATT&CK Cloud Kill Chain Summary Example',
    jsonSample: '{\n  "InitialAccess": "T1557 / T1550.004 (Evilginx Proxy Replay)",\n  "Persistence": "T1098.005 (Rogue Authenticator) + T1528 (OAuth Consent) + T1114.003 (Forwarding)",\n  "Discovery": "T1114.002 (SearchQueryInitiatedExchange: wire OR invoice)",\n  "DefenseEvasion": "T1564.008 (MoveToFolder: RSS Feeds) + T1070 (HardDelete Sent Items)",\n  "Collection": "T1530 (SharePoint FileDownloaded Burst)"\n}',
    jsonWalkthrough: [
      'Mapping every log artifact across this 5-stage JSON model prevents responders from stopping after fixing only the visible symptom (like deleting an Inbox Rule while an OAuth app remains live).'
    ],
    commandTitle: 'Generate a MITRE-Tagged Incident Report Locally in AuditVane',
    commandSample: '# 1. Load your Entra Sign-In JSON + Entra Audit JSON + Purview UAL CSV into AuditVane\n# 2. Review triggered AV-001 through AV-012 findings (each displays its MITRE ID)\n# 3. Click "Export Markdown Report"\n# Output includes MITRE sub-technique tags, remediation steps, IOCs, and UTC timeline.',
    commandOutputTitle: 'Sample Exported Markdown MITRE Finding Block',
    commandOutputSample: '### [CRITICAL] AV-001: Stealth or Forwarding Inbox Rule (1 events)\n- **MITRE ATT&CK:** T1114.003 · Email Forwarding Rule\n- **Why it fired:** Inbox rule created or modified with stealth hiding...\n- **Remediation:** Run Get-InboxRule -Mailbox <UPN> -IncludeHidden...',
    triageSteps: [
      'Use the MITRE Cloud Matrix above as a forensic completeness checklist on every M365 incident.',
      'Confirm you collected log sources covering EVERY tactic: Entra Sign-In JSON (Initial Access), Entra Audit JSON (Persistence), and Purview UAL CSV (Defense Evasion, Discovery, Collection).',
      'Drop all logs together into AuditVane and click Export Markdown Report to produce a structured ATT&CK-tagged summary.',
      'Score your SIEM/Conditional Access posture against all 10 techniques quarterly during purple-team exercises.'
    ],
    verificationChecklist: [
      'Initial Access, Persistence, Defense Evasion, Discovery, and Collection stages all investigated.',
      'MITRE ATT&CK technique IDs included cleanly in final incident documentation.',
      'Preventive controls mapped to highest-impact gaps (e.g., FIDO2 for T1557, User Consent lock for T1528).'
    ],
    pitfalls: [
      'Treating MITRE mapping purely as an executive slide checkbox misses its real operational value: checking which tactics have ZERO coverage in your tenant telemetry (for instance, failing to ingest Non-Interactive logs blinds you to `T1550.004` dwell time!).'
    ],
    faqs: [
      { q: 'Which MITRE ATT&CK matrix covers Microsoft 365 and Entra ID?', a: 'MITRE ATT&CK Enterprise -> Cloud (Office 365, SaaS, and Identity Provider) covers Entra ID, Exchange Online, SharePoint, OneDrive, and Teams.' },
      { q: 'Does AuditVane tag detections with MITRE ATT&CK IDs?', a: 'Yes! Every rule card (AV-001 to AV-012) and exported Markdown report lists its corresponding MITRE ATT&CK technique ID.' },
      { q: 'What is the most frequently observed M365 BEC technique?', a: 'T1114.003 (Email Forwarding/Inbox Rule) paired with T1564.008 (Hiding Emails in RSS Feeds/Conversation History) and T1557 (AiTM Phishing).' },
      { q: 'Which MITRE technique covers rogue OAuth apps?', a: 'T1528 (Steal Application Access Token) and T1098.001 (Additional Cloud Credentials).' }
    ],
    relatedSlugs: [
      'kql-queries-for-microsoft-sentinel-m365-and-entra-threat-hunting',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'exporting-m365-unified-audit-logs-when-purview-ui-hits-50000-row-limit',
    layoutVariant: 'walkthrough',
    title: 'Exporting M365 Unified Audit Logs When Purview UI Hits the 50,000-Row Limit',
    description: 'Work around the Microsoft Purview Audit Search 50,000-row export ceiling using PowerShell time-chunking and Microsoft Graph auditLogQuery.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'Purview 50000 row limit export audit log',
    mitreId: 'DFIR Collection',
    readTime: '9 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'Both the Microsoft Purview web portal and Search-UnifiedAuditLog ReturnLargeSet cap a single search job at 50,000 records. To capture complete un-truncated logs in busy tenants, either run an adaptive PowerShell time-slicer checking ResultCount < 50000 or use the Microsoft Graph security/auditLog/queries async API—then drop all chunk CSVs together into AuditVane.',
    intro: [
      'A common and dangerous trap during enterprise-wide breach investigations is running a search in the Microsoft Purview Audit portal, clicking Export, opening the downloaded CSV, and never noticing that Microsoft silently stopped writing at exactly 50,000 rows.',
      'In organizations with more than a few hundred employees, SharePoint `FileAccessed` and `MailItemsAccessed` events alone easily exceed 50,000 rows in a single afternoon—meaning a truncated export can completely cut off the crucial hours when an attacker pivoted or downloaded files.'
    ],
    deepDive: [
      'The 50,000-row ceiling applies to both Purview Portal asynchronous Search jobs and single `Search-UnifiedAuditLog -SessionCommand ReturnLargeSet` sessions. How do you know if a Purview export truncated? First, check if the CSV contains 50,000 data rows (50,001 lines including header) or if the Purview UI status says "Showing partial results."',
      'To defeat the ceiling cleanly, either subdivide your PowerShell extraction into adaptive UTC slices (automatically halving the interval whenever `ResultCount >= 50000`), filter server-side by specific `-RecordType` or `-UserIds`, or migrate huge extractions to the Microsoft Graph `auditLogQuery` async API (`New-MgBetaSecurityAuditLogQuery` / `/security/auditLog/queries`), which pages millions of records without the 50k limit.'
    ],
    scenario: [
      'During a tenant-wide credential stuffing incident across 4,000 staff, a single 24-hour Purview Portal export freezes at 50,000 rows covering only 00:00 UTC to 13:15 UTC—missing an attacker’s OAuth consent grant at 17:40 UTC.',
      'Switching to an adaptive 2-hour PowerShell slicer (plus scoping `-RecordType AzureActiveDirectory,ExchangeAdmin`) yields 12 clean CSV chunks totaling 84,210 records with zero truncation. Dragging all 12 chunks onto AuditVane at once merges them locally into one complete timeline.'
    ],
    fieldTable: [
      ['50,001 lines in CSV', '50,000 data rows + 1 header row', 'Guaranteed silent truncation—must re-slice narrower!'],
      ['Purview Portal Search Job', 'UI async job capped at 50k rows per export', 'Split date ranges into 2h–6h slices or filter Users'],
      ['Search-UnifiedAuditLog ReturnLargeSet', '50k limit per SessionId GUID', 'Use fresh GUID per time-window slice'],
      ['Microsoft Graph auditLogQuery API', 'Async server query paging beyond 50k', 'Ideal for full-tenant multi-week forensic pulls'],
      ['-RecordType / -Operations filter', 'Shrinks volume server-side before 50k cap', 'Exclude noisy FileAccessed during initial BEC hunts'],
      ['AuditVane Multi-File Merge', 'Ingests multiple CSV slices simultaneously', 'Sorts merged chunks cleanly by UTC CreationTime']
    ],
    comparisonTitle: 'Methods to Bypass Microsoft’s 50,000-Row Purview Cap',
    comparisonHeaders: ['Approach', 'Max Rows Retrieved', 'Best Situation to Use'],
    comparisonRows: [
      ['Scoped -UserIds / -RecordType Filter', 'Up to 50k per focused query', 'Single-user BEC or tenant ExchangeAdmin/Entra sweeps'],
      ['Adaptive PowerShell Time Slicer', 'Unlimited across sliced CSV chunks', 'Fast multi-day exports using ExchangeOnlineManagement'],
      ['Microsoft Graph auditLogQuery API', 'Millions of records in paginated Graph response', 'Automated full-tenant forensic archiving']
    ],
    jsonTitle: 'Detecting Silent Truncation on Purview Query Windows',
    jsonSample: '{\n  "SliceStartUTC": "2026-12-01T00:00:00Z",\n  "SliceEndUTC": "2026-12-02T00:00:00Z",\n  "ResultCountReturned": 50000,\n  "Verdict": "TRUNCATED — Re-slice into 4-hour UTC blocks with fresh SessionIds"\n}',
    jsonWalkthrough: [
      'Any time ResultCount equals 50,000, treat that window as incomplete and automatically bisect it until every sub-slice returns strictly fewer than 50,000 rows.'
    ],
    commandTitle: 'Adaptive Recursive Time-Slicer Script (Zero Truncation Guarantee)',
    commandSample: 'Connect-ExchangeOnline -ShowBanner:$false\nfunction Export-UalSlice($Start, $End, $OutDir) {\n  $sid = [guid]::NewGuid().ToString()\n  $first = Search-UnifiedAuditLog -StartDate $Start -EndDate $End -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000\n  if (-not $first) { return }\n  if ($first[0].ResultCount -ge 50000 -and ($End - $Start).TotalMinutes -gt 15) {\n    $mid = $Start.AddTicks(($End - $Start).Ticks / 2)\n    Export-UalSlice $Start $mid $OutDir\n    Export-UalSlice $mid $End $OutDir\n    return\n  }\n  $all = [System.Collections.Generic.List[object]]::new()\n  $all.AddRange($first)\n  do {\n    $next = Search-UnifiedAuditLog -StartDate $Start -EndDate $End -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000\n    if ($next) { $all.AddRange($next) }\n  } while ($next.Count -gt 0)\n  $name = "UAL_$($Start.ToString(\'yyyyMMdd_HHmm\')).csv"\n  $all | Export-Csv (Join-Path $OutDir $name) -NoTypeInformation -Encoding utf8\n}\nExport-UalSlice (Get-Date).ToUniversalTime().AddDays(-3) (Get-Date).ToUniversalTime() ".\\UAL_Slices"',
    commandOutputTitle: 'Sample Adaptive Recursive Slice Execution',
    commandOutputSample: 'UAL_20261202_0000.csv (18,420 rows)\nUAL_20261202_1200.csv (31,115 rows)\nUAL_20261203_0000.csv (22,900 rows)\n-> Drop all slice CSVs into AuditVane together.',
    triageSteps: [
      'Check the line count of any Purview CSV handed to you—if it is exactly 50,000 data rows, flag it immediately as potentially truncated.',
      'Re-export dense periods using the adaptive recursive PowerShell time-slicer above (or scope by `-RecordType ExchangeAdmin,AzureActiveDirectory`).',
      'Select all resulting chunk CSVs and drop them simultaneously onto AuditVane’s dropzone to merge and sort everything chronologically in UTC.',
      'For future large-scale forensics, register an app or Graph PowerShell workflow using `/security/auditLog/queries` (`AuditLogsQuery.Read.All`).'
    ],
    verificationChecklist: [
      'Every exported CSV slice confirmed strictly below 50,000 rows (ResultCount < 50000).',
      'Continuous UTC coverage verified across the start and end of the incident window.',
      'All slices merged cleanly in AuditVane.'
    ],
    pitfalls: [
      'Never reuse the same `SessionId` when stepping into the next time window! Each recursive slice in the script above generates `[guid]::NewGuid()` fresh before querying.',
      'Watch out for Purview Web UI asynchronous searches quietly expiring or capping at 50k even when the UI took 20 minutes to finish—PowerShell or Graph `auditLogQuery` gives deterministic verification via `ResultCount`.'
    ],
    faqs: [
      { q: 'Can I drag multiple Purview CSV slices into AuditVane at once?', a: 'Yes! Select or drag multiple CSV and JSON files onto AuditVane at once and it merges and sorts all records chronologically in UTC.' },
      { q: 'How do I tell if a Purview Portal CSV hit the 50,000-row limit?', a: 'Check the total line count (50,000 data rows + 1 header = 50,001 lines) or verify whether the final CreationDate stops abruptly mid-day.' },
      { q: 'What permission does Microsoft Graph auditLogQuery require?', a: 'It requires `AuditLogsQuery.Read.All` (delegated or application permission) via Microsoft Graph Security API.' },
      { q: 'Why does excluding SharePoint FileAccessed prevent hitting 50k?', a: 'Because ordinary browser thumbnail previews and SharePoint page loads emit huge volumes of FileAccessed events—filtering by RecordType 1, 2, 3, 8, 9, 14, 15, 50 cuts noise by 80%+.' }
    ],
    relatedSlugs: [
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'microsoft-365-audit-log-retention-periods-standard-vs-premium'
    ]
  },
  {
    slug: 'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks',
    layoutVariant: 'playbook',
    title: 'Building a Clean IOC List from M365 Incident Logs for Firewall & CA Blocks',
    description: 'Extract deduplicated attacker IPs, User-Agents, AppIDs, and external forwarding targets from Microsoft 365 logs without leaking corporate IPs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'extract IOCs from M365 audit logs',
    mitreId: 'Threat Intelligence / Containment',
    readTime: '9 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Extracting clean Indicators of Compromise (IOCs) from Microsoft 365 incidents requires isolating verified attacker ClientIPs (stripping Purview ephemeral :port suffixes), rogue OAuth AppIds, scripted UserAgents, and external forwarding domains—while carefully excluding corporate VPN/SASE IPs and shared carrier CG-NAT ranges before pushing Entra Named Location blocks.',
    intro: [
      'In the middle of a live Business Email Compromise, SOC teams routinely rush to extract IP addresses from raw logs and shove them into an Entra Conditional Access Named Location block list or perimeter firewall deny list. Without clean deduplication and false-positive filtering, two disasters happen: Purview’s `185.220.101.45:51422` port syntax breaks firewall parsers, OR an analyst accidentally blocks their own company VPN gateway and locks out 500 employees!',
      'Building a clean, verified IOC bundle prevents self-inflicted outages while letting you pivot across SIEM watchlists and threat-intel feeds.'
    ],
    deepDive: [
      'Notice how Purview UAL formats IPv4 and IPv6 addresses inconsistently: `ClientIP` frequently appends an ephemeral TCP port (`185.220.101.45:51422` or `[2001:db8::1]:44312`), whereas Entra Sign-In logs omit ports. AuditVane automatically strips trailing port numbers cleanly during normalization, deduplicates every IP, UPN, UserAgent, and suspicious Target, and ranks them by frequency inside the Extracted IOCs panel and **Export IOCs JSON** download.'
    ],
    scenario: [
      'After triaging a merged BEC + AiTM incident across 3 Purview CSVs and 2 Entra Sign-In JSON exports, an analyst clicks **Export IOCs JSON** in AuditVane. They inspect the deduplicated list—confirming `194.26.135.210` (hosting ASN, tied to `python-requests`) and `45.155.205.19` (tied to `IMAP4` `curl`) are pure attacker infrastructure, while excluding `203.0.113.77` (the employee’s verified Austin home ISP)—and push those two IPs cleanly into an Entra Named Location Block.'
    ],
    fieldTable: [
      ['Confirmed Proxy / VPS IPs', 'IPs tied directly to AV-001/003/004 detections', 'Safe for Entra Named Location Block + SIEM Watchlist'],
      ['External Forwarding Targets', 'ForwardingSmtpAddress / ForwardTo / RedirectTo', 'Block outbound SMTP & alert email gateway'],
      ['Rogue OAuth AppIds', 'ClientId from AV-005 Consent / AppRole grants', 'Disable & delete Enterprise App tenant-wide'],
      ['Malicious Inbox Rule Names', 'Rule names & targeted keywords (".", "wire")', 'Feed into tenant-wide InboxRule sweep'],
      ['External Teams TenantIds', 'ParticipatingTenantIds from vishing chats', 'Block federated tenant GUID in Teams Admin'],
      ['Corporate SASE / Mobile CG-NAT', 'Shared carrier, Zscaler, Cloudflare or office IPs', 'NEVER block globally without ASN verification!']
    ],
    comparisonTitle: 'Safe IOCs to Block Globally vs. High-Collateral-Risk IPs',
    comparisonHeaders: ['Indicator Type', 'Safe for Tenant-Wide Block?', 'Verification Check First'],
    comparisonRows: [
      ['Dedicated VPS / Tor Exit tied to AV-003', 'Yes (Named Location Block + Firewall)', 'Confirm ASN is hosting/Tor and zero benign employees use it'],
      ['Rogue External OAuth AppId', 'Yes (Disable/Delete ServicePrincipal)', 'Verify AppId is not used by another department'],
      ['External Attacker Drop Email Domain', 'Yes (Exchange Transport Rule / Defender Block)', 'Verify not a shared consumer domain like gmail.com globally'],
      ['Domestic Mobile Carrier / Cloudflare IP', 'NO — High risk of blocking legitimate staff!', 'Revoke sessions & require FIDO2 instead of IP banning']
    ],
    jsonTitle: 'AuditVane Exported IOC Summary JSON Structure',
    jsonSample: '{\n  "summary": { "totalEvents": 7, "criticalEvents": 4, "uniqueIps": 3 },\n  "iocs": {\n    "ips": [\n      { "value": "185.220.101.45", "count": 5 },\n      { "value": "91.214.124.88", "count": 1 }\n    ],\n    "actors": [{ "value": "finance.director@contoso-demo.invalid", "count": 7 }],\n    "userAgents": [{ "value": "axios/1.7.7", "count": 1 }, { "value": "Boto3/1.34 Python/3.11", "count": 1 }],\n    "suspiciousTargets": ["..", "smtp:accounting-audit@external-drop.invalid"]\n  }\n}',
    jsonWalkthrough: [
      'Notice how `185.220.101.45:51422` normalized cleanly to `185.220.101.45` (`count: 5`), while `suspiciousTargets` isolated both the stealth rule name (`..`) and the external SMTP drop address.'
    ],
    commandTitle: 'Push Verified Attacker IPs into an Entra Named Location Block via Graph',
    commandSample: 'Connect-MgGraph -Scopes "Policy.ReadWrite.ConditionalAccess"\n# Always verify IPs exclude corporate VPN & shared CDNs first!\n$attackerIps = @("185.220.101.45/32", "194.26.135.210/32")\n$ranges = $attackerIps | ForEach-Object { @{ "@odata.type" = "#microsoft.graph.iPv4CidrRange"; cidrAddress = $_ } }\nNew-MgIdentityConditionalAccessNamedLocation -DisplayName "IR-Blocked-Attacker-IPs" -IsTrusted:$false `\n  -IpRanges $ranges -AdditionalProperties @{ "@odata.type" = "#microsoft.graph.ipNamedLocation" }',
    commandOutputTitle: 'Sample Entra Named Location Creation Output',
    commandOutputSample: 'Id                                   DisplayName             IsTrusted\n--                                   -----------             ---------\naa119988-7766-5544-3322-1100ffeeddcc IR-Blocked-Attacker-IPs False',
    triageSteps: [
      'Filter AuditVane to **Flagged Only** events before reviewing Extracted IOCs so clean employee home/office IPs don’t pollute your block list.',
      'Click **Export IOCs JSON** in AuditVane to download deduplicated IPs, UPNs, UserAgents, and suspicious targets.',
      'Cross-reference every candidate IP against your corporate SASE/VPN allowlist and ASN lookup (avoiding global blocks on T-Mobile/AT&T CG-NAT or Cloudflare ranges).',
      'Sweep all other users across your tenant for those confirmed attacker IPs (`SigninLogs | where IPAddress in (...)`) to verify no second victim clicked the same phishing kit!',
      'Push verified attacker IPs into an Entra Conditional Access **Blocked Named Location** policy (targeting All Users -> All Cloud Apps -> Block Access) and block external drop domains in Defender Tenant Allow/Block Lists.'
    ],
    verificationChecklist: [
      'Every candidate IP verified NOT to match corporate office, VPN, or legitimate employee ISP before blocking.',
      'Tenant-wide retrospective sweep completed across all users for every extracted attacker IP.',
      'External forwarding drop domains added to Microsoft Defender Tenant Block List.'
    ],
    pitfalls: [
      'Don’t rely solely on IP block lists as long-term remediation! Modern phishing kits rotate residential proxy IPs daily—so IP blocks only slow down an active operator for hours, whereas `Revoke-MgUserSignInSession` + Phishing-Resistant MFA + OAuth cleanup close the root vulnerability permanently.',
      'When sweeping IPs across Purview CSVs in Excel/PowerShell, always strip `:port` suffixes first (`$ip -replace ":\\d+$",""`).'
    ],
    faqs: [
      { q: 'Why does AuditVane strip port numbers from Purview ClientIP fields?', a: 'Purview frequently appends ephemeral TCP source ports like `185.220.101.45:51422`. Stripping ports ensures accurate deduplication, matching against Entra Sign-Ins, and firewall-ready CIDR formatting.' },
      { q: 'Can I export IOCs directly from AuditVane?', a: 'Yes! Click Export IOCs JSON or Export Markdown Report inside the workbench filter bar.' },
      { q: 'Should I block attacker IPs permanently in Entra Named Locations?', a: 'Use Named Location blocks for immediate tactical containment while monitoring churn, and enforce FIDO2/Compliant Device Conditional Access for durable protection.' },
      { q: 'What is the highest-value use of an extracted attacker IP?', a: 'Running a tenant-wide retrospective search across ALL employees’ Entra Sign-In logs—phishing campaigns almost always hit more than one recipient!' }
    ],
    relatedSlugs: [
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'post-incident-m365-tenant-hardening-checklist-after-account-takeover',
    layoutVariant: 'playbook',
    title: 'Post-Incident Microsoft 365 Tenant Hardening Checklist After Account Takeover',
    description: 'Actionable post-breach M365 & Entra ID hardening checklist: phishing-resistant FIDO2 MFA, Device Code block, OAuth consent lockdown, and audit verification.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'Microsoft 365 hardening checklist after breach',
    mitreId: 'Hardening & Recovery',
    readTime: '11 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'To stop repeat BEC and AiTM compromises permanently after an M365 incident, deploy six verified controls: move executives, finance, and admins onto Phishing-Resistant MFA (FIDO2/Passkeys/Windows Hello), block Legacy Auth and Device Code Flow in Conditional Access, require Admin Consent for third-party OAuth apps, turn External Auto-Forwarding Off, lock down Security-Info registration, and close open Teams external federation.',
    intro: [
      'Surviving an initial Microsoft 365 account takeover without fixing the underlying tenant misconfigurations guarantees a repeat breach within months. Attackers share compromised tenant blueprints rapidly across initial-access brokers: if Evilginx bypassed push MFA once, or Device Code phishing worked once, another operator will test the same door.',
      'This post-incident hardening checklist maps directly to the 12 attack surfaces monitored in AuditVane (`AV-001`–`AV-012`), turning breach lessons into durable architectural defense.'
    ],
    deepDive: [
      'Prioritize controls by blast radius: first eliminate AiTM cookie capture (`T1557`) and privilege escalation (`T1098`) by putting Tier-0 admins, Helpdesk, Finance, and Executives onto **Phishing-Resistant MFA** (`FIDO2` security keys, synced passkeys in Authenticator where supported, or Windows Hello for Business) paired with **Conditional Access Authentication Context** on PIM.',
      'Second, shut down zero-friction bypasses: block **Legacy Authentication** (`IMAP4`/`POP3`/`SMTP`) AND **Device Code Flow** in Conditional Access, restrict **User OAuth Consent** (`Mail.Read`/`Files.Read`), disable **External Auto-Forwarding** in Outbound Spam Filter Policies, lock **Teams Open Federation**, and require compliant devices/TAPs for **Register Security Information**.'
    ],
    scenario: [
      'After containing a three-mailbox AiTM BEC breach, a 450-seat healthcare firm executes this hardening roadmap over two weeks: rolling out YubiKey FIDO2 keys to Finance and Admins, blocking Device Code flow and IMAP4, locking down OAuth user consent, switching SharePoint default links off "Anyone", and verifying zero lingering findings in AuditVane across a 14-day post-remediation log sweep.'
    ],
    fieldTable: [
      ['1. Phishing-Resistant MFA (FIDO2 / WHfB)', 'Stops Evilginx/Tycoon AiTM proxies cryptographically', 'Closes AV-003 / AV-006 bypass vectors'],
      ['2. Block Legacy Auth & Device Code Flow', 'Stops non-MFA IMAP4/SMTP & devicelogin phishing', 'Closes AV-002 & Device Code abuse'],
      ['3. Lock Down User OAuth Consent', 'Admin Consent Workflow required for Mail/Files', 'Closes AV-005 illicit app persistence'],
      ['4. Disable External Auto-Forwarding', 'Outbound Spam Policy AutoForwardingMode = Off', 'Closes AV-008 silent SMTP diversion'],
      ['5. Guard Security-Info Registration', 'CA User Action requiring Compliant Device or TAP', 'Closes AV-004 rogue MFA enrollment'],
      ['6. Teams & SharePoint Lockdown', 'Allowlist Teams domains + block Anyone links', 'Closes Teams vishing & AV-010 anonymous leaks']
    ],
    comparisonTitle: 'Before vs. After Post-Incident Tenant Hardening',
    comparisonHeaders: ['Security Control', 'Default / Vulnerable Tenant State', 'Hardened Enterprise State'],
    comparisonRows: [
      ['Admin & Finance MFA', 'SMS, Voice, or Standard Push MFA (AiTM-vulnerable)', 'FIDO2 Hardware Key / Windows Hello for Business + Token Protection'],
      ['Device Code & Legacy Auth', 'Permitted or excluded for legacy groups', 'Blocked globally via Conditional Access + Exchange Auth Policy'],
      ['OAuth App User Consent', 'Users can self-approve third-party Mail.Read apps', 'Restricted to Verified Publishers (low-risk) or Admin Consent Only'],
      ['Teams External Federation', 'AllowAllKnownDomains + AllowPublicUsers = True', 'Domain Allowlist only + Consumer Teams accounts blocked'],
      ['Executive Account Resets', 'Any Tier-1 helpdesk tech can reset CEO password', 'Executives & Admins isolated inside Restricted Management AUs (RMAUs)']
    ],
    jsonTitle: 'Target Hardened Tenant Security Baseline Summary',
    jsonSample: '{\n  "AuthStrengthAdminsAndVIPs": "PhishingResistantMFA (FIDO2 / WHfB)",\n  "LegacyAuthAndDeviceCode": "Blocked via CA + Exchange AuthPolicy",\n  "RegisterSecurityInfoAction": "Restricted to Trusted Location / Compliant Device / TAP",\n  "UserOAuthConsent": "Admin Consent Required for High-Risk Scopes",\n  "OutboundAutoForwarding": "Off",\n  "SharePointAnyoneLinks": "Disabled"\n}',
    jsonWalkthrough: [
      'Implementing these six baseline controls eliminates over 90% of recurring cloud BEC, AiTM, and OAuth persistence vectors seen in real-world M365 incident response.'
    ],
    commandTitle: 'Verify Core Exchange & Tenant Hardening Controls via PowerShell',
    commandSample: 'Connect-ExchangeOnline\n# 1. Verify Unified Audit Logging & Mailbox Recovery:\nGet-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled\nGet-HostedOutboundSpamFilterPolicy | Format-Table Name, AutoForwardingMode\nGet-OrganizationConfig | Format-List OAuth2ClientProfileEnabled, DefaultAuthenticationPolicy\n# 2. Verify Teams External Access:\nGet-CsTenantFederationConfiguration | Format-List AllowFederatedUsers, AllowPublicUsers, AllowedDomains',
    commandOutputTitle: 'Sample Hardened Verification Output',
    commandOutputSample: 'UnifiedAuditLogIngestionEnabled : True\nName    AutoForwardingMode\n----    ------------------\nDefault Off',
    triageSteps: [
      'Confirm UnifiedAuditLogIngestionEnabled = True, SingleItemRecoveryEnabled = True, and RetainDeletedItemsFor = 30 across mailboxes.',
      'Enroll FIDO2 hardware keys / Passkeys / Windows Hello for Business on ALL admins, Helpdesk, Finance, HR, and Executives, and enforce via Conditional Access Authentication Strengths.',
      'Deploy Conditional Access rules blocking Legacy Authentication AND Device Code Authentication Flow globally.',
      'Configure Entra Conditional Access User Action: "Register security information" requiring an Intune-compliant device, corporate IP, or Temporary Access Pass.',
      'Restrict Entra User Consent Settings (`Enterprise Applications -> Consent and permissions`), enable the Admin Consent Workflow, and restrict `Microsoft Graph Command Line Tools` (`14d82eec`) via Assignment Required = Yes.',
      'Set Exchange Outbound Spam Policy `AutoForwardingMode = Off`, disable SharePoint Anyone links, restrict Teams External Access domains, and run a 14-day post-hardening verification sweep in AuditVane.'
    ],
    verificationChecklist: [
      'Conditional Access What-If verifies Phishing-Resistant MFA, Legacy Auth Block, Device Code Block, and Register Security Info rules evaluate cleanly.',
      '14-day post-containment Purview + Entra logs return zero AV-001 through AV-012 surprises.',
      'Break-glass FIDO2 emergency accounts verified exempt from CA lockout while actively monitored.'
    ],
    pitfalls: [
      'Never enable a tenant-wide "Require Compliant Device" or "Phishing-Resistant MFA" Conditional Access rule without testing in **Report-Only** mode first and verifying your two `.onmicrosoft.com` FIDO2 Break-Glass accounts are explicitly excluded from the policy!',
      'Also watch out when disabling `AutoForwardingMode`—confirm with IT whether any authorized external ticketing or CRM forwarding connector needs a narrow scoped exception via dedicated rule rather than leaving global forwarding open.'
    ],
    faqs: [
      { q: 'What is the single highest-impact fix to stop Evilginx / Tycoon AiTM phishing?', a: 'Enforcing Phishing-Resistant MFA (FIDO2 security keys, Passkeys, or Windows Hello for Business) via Conditional Access Authentication Strengths—because FIDO2 binds cryptographically to login.microsoftonline.com and fails on reverse-proxy domains.' },
      { q: 'Should small businesses on Business Premium use Conditional Access instead of Security Defaults?', a: 'Yes! Microsoft 365 Business Premium includes Entra ID P1, unlocking custom Conditional Access policies to block Device Code flow, restrict foreign countries, and guard security-info registration.' },
      { q: 'How can AuditVane help verify tenant cleanup?', a: 'Export fresh Purview UAL CSV and Entra Sign-In JSON logs 7–14 days after containment and run them locally in AuditVane to confirm zero lingering persistence indicators.' },
      { q: 'What are Restricted Management Administrative Units (RMAUs)?', a: 'An Entra ID feature preventing regular Helpdesk or User Administrators from resetting passwords or MFA on protected executives and Tier-0 admins.' }
    ],
    relatedSlugs: [
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs'
    ]
  }
];

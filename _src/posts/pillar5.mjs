export const PILLAR_5_POSTS = [
  {
    slug: 'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
    title: 'Detecting Mass SharePoint & OneDrive FileDownloaded Exfiltration in UAL',
    description: 'Spot insider data theft and automated SharePoint/OneDrive downloads using FileDownloaded, SourceFileName, and burst thresholds in Purview logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'FileDownloaded SharePoint audit log exfiltration',
    mitreId: 'T1530 / T1567',
    readTime: '7 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'When departing insiders or external attackers exfiltrate SharePoint or OneDrive repositories, Microsoft Purview RecordType 6 logs FileDownloaded (individual browser/API downloads) and FileSyncDownloadedFull (OneDrive sync client downloads). AuditVane rule AV-010 automatically detects FileDownloaded bursts per actor and exports every downloaded SourceFileName.',
    intro: 'SharePoint and OneDrive hold an organization’s highest-value intellectual property—board decks, source code archives, HR compensation spreadsheets, and customer CSV exports. Identifying what left the tenant before termination or breach containment relies squarely on RecordType 6 audit records.',
    deepDive: 'Check SourceFileName, SiteUrl, ObjectId, ClientIP, and UserAgent inside FileDownloaded events. Note that clicking Download on an entire SharePoint folder triggers a backend ZIP stream (or burst of FileDownloaded entries for every file inside that folder) within seconds.',
    fieldTable: [
      ['FileDownloaded', 'File downloaded via browser, API, or ZIP export', 'Includes exact SourceFileName & SiteUrl'],
      ['FileSyncDownloadedFull', 'Downloaded via OneDrive sync client', 'Inspect DeviceSync / MachineId context'],
      ['FileAccessed', 'Viewed online in browser/Office web', 'High volume can indicate scraping/screenshots'],
      ['SourceFileName / FileExtension', 'Exact file name & type exfiltrated', 'Prioritize .xlsx, .csv, .zip, .pdf, .sql']
    ],
    jsonTitle: 'SharePoint FileDownloaded Exfiltration Record',
    jsonSample: '{\n  "CreationTime": "2026-12-03T19:01:28Z",\n  "Operation": "FileDownloaded",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "SourceFileName": "Executive-Compensation-2026.csv",\n  "SiteUrl": "https://contoso.sharepoint.com/sites/HR"\n}',
    commandTitle: 'Export Every FileDownloaded by a Suspected Account',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -UserIds "contractor@domain.com" -Operations FileDownloaded,FileSyncDownloadedFull -ResultSize 5000 |\n  Export-Csv .\\SP_Downloads.csv -NoTypeInformation',
    triageSteps: [
      'Drop exported SharePoint/OneDrive Purview CSVs into AuditVane and click the AV-010 finding card.',
      'Export the Flattened CSV and inspect unique SiteUrl and SourceFileName paths accessed outside the user’s normal department.',
      'Correlate download timestamps with Entra Sign-In ClientIPs to check whether downloads came from personal devices or VPN exit nodes.'
    ],
    pitfalls: 'Opening a SharePoint document in desktop Word or Excel also emits FileDownloaded (to fetch the temporary editing copy)—correlate UserAgent (Office vs. Chrome/curl) and folder-wide burst counts to confirm intentional bulk exfiltration.',
    faqs: [
      { q: 'Does FileDownloaded log when someone downloads a whole folder as a ZIP?', a: 'Yes, SharePoint emits individual FileDownloaded events for the files included inside the folder ZIP download.' },
      { q: 'How does AuditVane flag FileDownloaded exfiltration?', a: 'Rule AV-010 flags actors with download bursts or anonymous sharing link activity in the loaded dataset.' },
      { q: 'Can I extract a full list of downloaded file names from AuditVane?', a: 'Yes—Export Flattened CSV places every SourceFileName and SiteUrl into clean Excel-ready columns.' }
    ],
    relatedSlugs: [
      'anonymous-link-created-and-external-sharing-audit-log-investigation',
      'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation',
      'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks'
    ]
  },
  {
    slug: 'anonymous-link-created-and-external-sharing-audit-log-investigation',
    title: 'AnonymousLinkCreated & External Sharing Audit Log Investigation in M365',
    description: 'Hunt unauthorized "Anyone with the link" SharePoint/OneDrive shares via AnonymousLinkCreated, CompanyLinkCreated, and SharingSet events.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'AnonymousLinkCreated SharePoint audit log',
    mitreId: 'T1567.002',
    readTime: '6 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'When a compromised user or insider generates a public "Anyone with the link" SharePoint or OneDrive URL, Purview RecordType 14 logs AnonymousLinkCreated (and AnonymousLinkUsed whenever an unauthenticated external IP fetches it). AuditVane rule AV-010 flags AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet immediately.',
    intro: 'Why download 10 GB of sensitive files onto a monitored corporate laptop when one click can generate an "Anyone with the link" URL that lets an attacker download the folder anonymously from a home browser or Tor node? Auditing SharePoint sharing operations closes this silent exfiltration channel.',
    deepDive: 'Inspect both sharing creation (AnonymousLinkCreated, SharingSet, AddedToSecureLink) and consumption (AnonymousLinkUsed)—because AnonymousLinkUsed exposes the exact external ClientIP address that fetched the unauthenticated link!',
    fieldTable: [
      ['AnonymousLinkCreated', 'Public "Anyone with link" URL generated', 'High risk unless explicit public marketing asset'],
      ['AnonymousLinkUsed', 'External party downloaded via anonymous URL', 'Reveals external downloader ClientIP'],
      ['CompanyLinkCreated', 'Link accessible to entire organization', 'Can leak HR/Finance files internally'],
      ['AddedToSecureLink', 'External guest email invited to file/folder', 'Inspect TargetUserOrGroupName for personal Gmail/Proton']
    ],
    jsonTitle: 'AnonymousLinkCreated AuditData Example',
    jsonSample: '{\n  "Operation": "AnonymousLinkCreated",\n  "RecordType": 14,\n  "Workload": "OneDrive",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "ObjectId": "https://contoso-my.sharepoint.com/personal/it_contractor/Documents/Customer-DB-Export"\n}',
    commandTitle: 'Hunt All Anonymous & External Sharing Operations',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -Operations AnonymousLinkCreated,AnonymousLinkUsed,AddedToSecureLink,SharingSet -ResultSize 5000',
    triageSteps: [
      'Check AV-010 detections in AuditVane for AnonymousLinkCreated and AddedToSecureLink.',
      'Follow up every AnonymousLinkCreated hit by querying AnonymousLinkUsed on the same ObjectId to see if external IPs accessed it.',
      'Revoke active sharing links in SharePoint Admin Center or via Remove-PnPFileSharingLink and disable Anyone links tenant-wide where unneeded.'
    ],
    pitfalls: 'Deleting a file or suspending a user does not automatically inform you whether an external party already downloaded the public link—always inspect AnonymousLinkUsed timestamps too.',
    faqs: [
      { q: 'Does AnonymousLinkUsed work even if external users don’t have Microsoft accounts?', a: 'Yes, Purview still logs AnonymousLinkUsed along with the external downloader’s ClientIP and UserAgent.' },
      { q: 'What is AddedToSecureLink?', a: 'It logs "Specific people" external guest sharing where an employee enters an external email address like Gmail or a personal domain.' },
      { q: 'Does AuditVane flag sharing operations?', a: 'Yes, rule AV-010 flags AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet.' }
    ],
    relatedSlugs: [
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
      'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'microsoft-teams-audit-log-events-for-phishing-and-external-chat-abuse',
    title: 'Microsoft Teams Audit Log Events for Phishing, External Chat & Malware Delivery',
    description: 'Investigate external Microsoft Teams social engineering (Black Basta / IT helpdesk impersonation) in Purview UAL RecordType 25 logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'Microsoft Teams audit log phishing events',
    mitreId: 'T1566 / T1204',
    readTime: '6 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'External Microsoft Teams social engineering—such as helpdesk impersonators messaging employees to start Quick Assist or Teams screen-sharing—generates ChatCreated, MemberAdded, and TeamsSessionStarted events under Purview RecordType 25 (MicrosoftTeams), revealing external CommunicationType threads and participant UPNs.',
    intro: 'Ransomware affiliates and initial-access brokers increasingly bypass email gateways entirely by calling or messaging employees directly on Microsoft Teams from external federated tenants, posing as IT Support to launch remote assistance tools.',
    deepDive: 'While Purview Standard UAL does not log the plaintext body of Teams chat messages without Purview eDiscovery/Communication Compliance, RecordType 25 logs who initiated external chats (ChatCreated, MemberAdded with external domain participants) and Teams app/bot additions (AppInstalled).',
    fieldTable: [
      ['ChatCreated', 'New 1:1 or group chat started', 'Check ParticipantInfo for external domains'],
      ['MemberAdded', 'User or external guest added to chat/team', 'Spot external tenant impersonators'],
      ['AppInstalled / BotAddedToTeam', 'Third-party app or bot installed', 'Verify authorized Teams integrations'],
      ['TeamsSessionStarted', 'Desktop/Web Teams session initiated', 'Tracks client OS, IP, and version']
    ],
    jsonTitle: 'External Teams ChatCreated AuditData Sample',
    jsonSample: '{\n  "Operation": "ChatCreated",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "target.employee@contoso-demo.invalid",\n  "CommunicationType": "OneOnOne",\n  "ParticipantInfo": { "HasForeignTenantUsers": true, "ParticipatingTenantIds": ["ext-attacker-tenant-id"] }\n}',
    commandTitle: 'Export Recent External Teams Chat & Member Events',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -RecordType MicrosoftTeams -Operations ChatCreated,MemberAdded,AppInstalled -ResultSize 5000 |\n  Where-Object { $_.AuditData -match "HasForeignTenantUsers.*true" }',
    triageSteps: [
      'Filter exported Purview CSVs in AuditVane by RecordType 25 / Workload MicrosoftTeams.',
      'Search AuditVane for HasForeignTenantUsers or external ParticipatingTenantIds during suspected Teams vishing attacks.',
      'Restrict External Access in Teams Admin Center from "Allow all external domains" to an explicit domain allowlist.'
    ],
    pitfalls: 'Leaving Teams External Access open to all domains lets any newly registered trial M365 tenant message your employees pretending to be "IT Helpdesk" with an almost identical display name.',
    faqs: [
      { q: 'Do Purview Unified Audit Logs contain Teams message chat text?', a: 'No, UAL logs metadata (ChatCreated, MemberAdded, FileUploaded). Actual chat message bodies require Purview Content Search / eDiscovery.' },
      { q: 'How can I stop external Teams phishing?', a: 'Switch Teams External Access from Open Federation to Allow Only Specific Domains in Teams Admin Center.' },
      { q: 'Can AuditVane flatten MicrosoftTeams RecordType 25 JSON?', a: 'Yes! AuditVane flattens all nested ParticipantInfo and Member keys cleanly for filtering.' }
    ],
    relatedSlugs: [
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
      'understanding-recordtype-numbers-in-m365-unified-audit-log',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation',
    title: 'OneDrive Sync Client FileSyncDownloadedFull: Forensic Interpretation Guide',
    description: 'Interpret FileSyncDownloadedFull vs FileSyncUploadedFull in Purview UAL to track unmanaged endpoint OneDrive syncing during insider or breach cases.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'FileSyncDownloadedFull OneDrive audit log',
    mitreId: 'T1530',
    readTime: '6 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'FileSyncDownloadedFull fires whenever the OneDrive desktop sync client pulls a complete file down onto an endpoint disk—whether triggered by the user clicking "Always keep on this device" or linking their corporate OneDrive to an unapproved personal Windows/Mac workstation. Always cross-check ClientIP and MachineDomainInfo.',
    intro: 'If an employee or attacker installs the OneDrive desktop client on a personal home laptop and clicks "Add shortcut to OneDrive" on a corporate SharePoint library, thousands of sensitive documents automatically mirror onto an unmanaged personal disk—generating FileSyncDownloadedFull instead of browser FileDownloaded events.',
    deepDive: 'Check UserAgent (typically Microsoft SkyDriveSync or OneDrive), ClientIP, and MachineId/DeviceDisplayName in Entra Sign-In logs for the OneDrive Sync Engine app (`ab9b8c07-8f02-4f72-87fa-80105867a763`) to spot syncing onto unmanaged personal machines.',
    fieldTable: [
      ['FileSyncDownloadedFull', 'Full file written locally by sync engine', 'Flags offline disk exfiltration (AV-010)'],
      ['FileSyncUploadedFull', 'Local file synced back up to cloud', 'Watch for ransomware encrypting synced folders!'],
      ['UserAgent = OneDrive / SkyDriveSync', 'Desktop sync agent signature', 'Correlate ClientIP with home vs corporate network'],
      ['ab9b8c07-8f02-4f72-87fa-80105867a763', 'Microsoft OneDriveSyncEngine AppId', 'Restrict to Intune-compliant devices via CA']
    ],
    jsonTitle: 'FileSyncDownloadedFull Event in Purview UAL',
    jsonSample: '{\n  "Operation": "FileSyncDownloadedFull",\n  "RecordType": 6,\n  "Workload": "OneDrive",\n  "UserId": "departing.vp@contoso-demo.invalid",\n  "ClientIP": "73.162.40.19",\n  "SourceFileName": "Customer-Renewal-Pricing-2026.xlsx",\n  "UserAgent": "Microsoft OneDrive (24.206.1013)"\n}',
    commandTitle: 'Check Sync Activity & Restrict Sync to Domain-Joined PCs',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -Operations FileSyncDownloadedFull -UserIds "departing.vp@domain.com" -ResultSize 5000\n# Restrict SharePoint/OneDrive sync in SPO Admin:\nSet-SPOTenantSyncClientRestriction -Enable -DomainGuids @("<Allowed-AD-Domain-GUID>")',
    triageSteps: [
      'Filter AuditVane for FileSyncDownloadedFull and inspect ClientIPs for home ISP addresses.',
      'Cross-reference the OneDriveSyncEngine AppId in Entra Sign-In JSON to confirm whether the endpoint was Intune-compliant or personal.',
      'Enable SharePoint Tenant Sync Client Restrictions (or Conditional Access App Enforced Restrictions) to block unmanaged syncing.'
    ],
    pitfalls: 'OneDrive "Files On-Demand" only emits FileSyncDownloadedFull when bytes actually hydrate locally—meaning a sudden burst of hundreds of FileSyncDownloadedFull hits signals someone explicitly chose "Always keep on this device" or copied the folder.',
    faqs: [
      { q: 'Does FileSyncDownloadedFull also detect ransomware on a synced PC?', a: 'Indirectly—ransomware encrypting synced files generates massive bursts of FileModified, FileRenamed, and FileSyncUploadedFull events.' },
      { q: 'Does AuditVane treat FileSyncDownloadedFull as potential exfiltration?', a: 'Yes, rule AV-010 counts FileSyncDownloadedFull alongside FileDownloaded bursts.' },
      { q: 'How do I prevent employees from syncing OneDrive to home PCs?', a: 'Require Compliant/Hybrid-Joined devices via Entra Conditional Access targeting Office 365 SharePoint Online.' }
    ],
    relatedSlugs: [
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration',
      'anonymous-link-created-and-external-sharing-audit-log-investigation',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'investigating-microsoft-365-ediscovery-and-compliance-search-abuse',
    title: 'Investigating Microsoft 365 eDiscovery & ComplianceSearch Abuse in Audit Logs',
    description: 'Catch adversaries or malicious insiders using New-ComplianceSearch and eDiscovery exports to dump tenant mailboxes and Teams chats.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'New-ComplianceSearchAction audit log abuse',
    mitreId: 'T1114 / T1530',
    readTime: '6 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Compromised Global Admins or Compliance Administrators can search and export every mailbox, Teams chat, and SharePoint site in the entire tenant silently via Purview eDiscovery—generating New-ComplianceSearch, New-ComplianceSearchAction (Export), and SearchExportDownloaded under RecordType 50. AuditVane rule AV-012 alerts on ComplianceSearch tampering automatically.',
    intro: 'Why hack ten separate executive accounts when one compromised Compliance Admin role lets an attacker run an eDiscovery Content Search across All Mailboxes + All SharePoint Sites and download a single PST archive containing years of company secrets?',
    deepDive: 'Purview RecordType 50 (ComplianceSearch) tracks who created a compliance search, which target mailboxes or SharePoint locations were scoped, whether Export was triggered (`New-ComplianceSearchAction`), and when `SearchExportDownloaded` pulled the resulting PST/ZIP bundle.',
    fieldTable: [
      ['New-ComplianceSearch', 'Created tenant-wide content query', 'Inspect ExchangeLocation & ContentMatchQuery'],
      ['New-ComplianceSearchAction', 'Executed Export or Purge action', 'Flagged by AuditVane AV-012'],
      ['SearchExportDownloaded', 'PST/ZIP archive downloaded locally', 'Critical proof of mass exfiltration'],
      ['Remove-MailboxSearch', 'Deleted search to cover tracks', 'Anti-forensic defense evasion']
    ],
    jsonTitle: 'ComplianceSearch Export Event in Purview UAL',
    jsonSample: '{\n  "Operation": "New-ComplianceSearchAction",\n  "RecordType": 50,\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "Parameters": [{ "Name": "SearchName", "Value": "Board_Emails_Dump" }, { "Name": "Export", "Value": "True" }]\n}',
    commandTitle: 'Audit Active Compliance Searches & Roles in Security & Compliance PowerShell',
    commandSample: 'Connect-IPPSSession\nGet-ComplianceSearch | Format-Table Name, CreatedBy, LastModifiedTime, ExchangeLocation, Status\nGet-RoleGroupMember -Identity "eDiscovery Manager"',
    triageSteps: [
      'Inspect AV-012 alerts in AuditVane for any New-ComplianceSearchAction or Remove-MailboxSearch operations.',
      'Audit all members of eDiscovery Manager, Organization Management, and Compliance Administrator.',
      'Ensure Global Administrators do NOT hold standing eDiscovery export permissions without PIM approval.'
    ],
    pitfalls: 'Note that Compliance Search also supports `-Purge -PurgeType HardDelete`, which attackers have abused to bulk-wipe security alerts across user mailboxes simultaneously.',
    faqs: [
      { q: 'Can Global Admins automatically run eDiscovery exports?', a: 'No—by default even Global Admins must add themselves to eDiscovery Manager/Administrator first (leaving an Add member to role audit trail) before exporting.' },
      { q: 'What RecordType holds eDiscovery actions?', a: 'RecordType 50 (ComplianceSearch).' },
      { q: 'Does AuditVane flag ComplianceSearch abuse?', a: 'Yes, rule AV-012 detects New-ComplianceSearchAction and Remove-MailboxSearch.' }
    ],
    relatedSlugs: [
      'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration'
    ]
  },
  {
    slug: 'kql-queries-for-microsoft-sentinel-m365-and-entra-threat-hunting',
    title: '10 Essential KQL Queries for Microsoft Sentinel M365 & Entra Threat Hunting',
    description: 'Production-ready KQL hunting queries for SigninLogs, AuditLogs, and OfficeActivity covering AiTM, BEC inbox rules, OAuth grants, and exfiltration.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'KQL queries Microsoft Sentinel OfficeActivity SigninLogs',
    mitreId: 'Multiple MITRE Tactics',
    readTime: '8 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'When hunting Microsoft 365 intrusions in Microsoft Sentinel or Defender XDR, combining SigninLogs, AuditLogs, and OfficeActivity KQL tables catches multi-stage BEC and AiTM compromises—and every AuditVane detection rule (AV-001 through AV-012) ships with a matching copy-ready KQL query for both live Sentinel hunting and offline CSV triage.',
    intro: 'Whether you run a 24/7 Microsoft Sentinel SOC or only get handed raw Purview CSV exports during external DFIR engagements, translating detection logic cleanly between KQL and offline browser triage keeps your hunting coverage consistent.',
    deepDive: 'Notice how OfficeActivity in Sentinel maps directly to Purview UAL flattened fields (`Operation`, `UserId`, `ClientIP`, `Parameters`), while `SigninLogs` and `AuditLogs` mirror Entra JSON exports. Below are battle-tested queries for rapid hunting.',
    fieldTable: [
      ['OfficeActivity', 'Purview UAL ingested into Sentinel', 'Covers InboxRules, MailItemsAccessed, SharePoint'],
      ['SigninLogs', 'Entra Interactive Sign-Ins', 'Covers IP, CA status, Risk, ErrorCode, UserAgent'],
      ['AADNonInteractiveUserSignInLogs', 'Silent OAuth token refreshes', 'Essential for AiTM cookie replay persistence'],
      ['AuditLogs', 'Entra Directory & App changes', 'Covers MFA, OAuth consent, PIM & Roles']
    ],
    jsonTitle: 'Mapped Rule Equivalence: Sentinel KQL vs. AuditVane',
    jsonSample: '{\n  "AV-001": "OfficeActivity | InboxRule Stealth Parameters",\n  "AV-003": "SigninLogs | Scripted UserAgent (axios/python/curl)",\n  "AV-004": "AuditLogs | Security Info MFA Mutation",\n  "AV-005": "AuditLogs | OAuth2PermissionGrant & App Consent"\n}',
    commandTitle: 'Multi-Table Sentinel KQL Query: AiTM -> MFA -> InboxRule Chain',
    commandSample: 'let SuspiciousActors = SigninLogs\n| where TimeGenerated > ago(7d) and (RiskLevelDuringSignIn == "high" or UserAgent has_any ("axios","python","curl"))\n| distinct UserPrincipalName;\nOfficeActivity\n| where TimeGenerated > ago(7d) and UserId in~ (SuspiciousActors)\n| where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules","Set-Mailbox")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters',
    triageSteps: [
      'Use Sentinel KQL queries above to sweep across your whole tenant when connected to Log Analytics.',
      'When triaging external client tenants or standalone exports without Sentinel, load the raw CSV/JSON directly into AuditVane to run the same 12 rules instantly offline.',
      'Export the resulting AuditVane Markdown summary and IOC JSON to feed back into Sentinel Watchlists.'
    ],
    pitfalls: 'Be careful with case sensitivity in KQL (`UserId in` vs. `UserId in~`)—UPN casing differs frequently between Entra SigninLogs and Exchange OfficeActivity.',
    faqs: [
      { q: 'Does AuditVane provide KQL queries for each rule?', a: 'Yes! Visit the Detection Methodology page or inspect any rule inside AuditVane to copy its corresponding Sentinel KQL hunting query.' },
      { q: 'Why do I need AADNonInteractiveUserSignInLogs in KQL?', a: 'AiTM token replays and automated mailbox scripts refresh tokens silently inside Non-Interactive logs without hitting SigninLogs.' },
      { q: 'Can I use these KQL logic patterns without Sentinel?', a: 'Yes—all 12 detection rules run client-side inside AuditVane on exported CSV/JSON files without needing Sentinel.' }
    ],
    relatedSlugs: [
      'mitre-attck-mapping-for-microsoft-365-and-entra-id-audit-events',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs'
    ]
  },
  {
    slug: 'mitre-attck-mapping-for-microsoft-365-and-entra-id-audit-events',
    title: 'MITRE ATT&CK Mapping for Microsoft 365 & Entra ID Audit Events',
    description: 'Reference matrix mapping M365 Purview UAL operations and Entra ID events to MITRE ATT&CK Cloud Matrix techniques (T1078, T1114, T1098, T1528, T1550).',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'MITRE ATT&CK Microsoft 365 Entra ID mapping',
    mitreId: 'Cloud Matrix Reference',
    readTime: '7 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'Mapping Microsoft 365 and Entra ID audit events to MITRE ATT&CK organizes cloud incident timelines into six core techniques: T1078.004 (Valid Cloud Accounts / Legacy Auth), T1550.004 (Session Cookie / AiTM Replay), T1098.005 (Rogue MFA / Device Registration), T1528 (Illicit OAuth Consent), T1114.003 (Email Forwarding & Stealth Rules), and T1530 (Cloud Storage Exfiltration).',
    intro: 'Executive incident reports and purple-team gap assessments require translating raw Microsoft cmdlet names (`UpdateInboxRules`, `Add OAuth2PermissionGrant`) into standardized MITRE ATT&CK techniques so leadership and detection engineering share a common language.',
    deepDive: 'AuditVane tags every one of its 12 detection engines (`AV-001` through `AV-012`) with explicit MITRE ATT&CK sub-technique IDs, automatically organizing your exported Markdown incident report around the Cloud Kill Chain.',
    fieldTable: [
      ['T1078.004 · Valid Accounts: Cloud', 'IMAP4/POP3, Geo-Velocity, Break-Glass', 'AV-002, AV-009'],
      ['T1550.001 / .004 · Use Alternate Auth', 'AiTM UserAgent, PRT/Cookie Replay', 'AV-003, AV-006'],
      ['T1098.001 / .003 / .005 · Account Manipulation', 'Rogue MFA, Global Admin, SP Secrets', 'AV-004, AV-005, AV-011'],
      ['T1528 · Steal Application Access Token', 'OAuth Consent, AppRoleAssignment', 'AV-005'],
      ['T1114.002 / .003 · Email Collection & Rules', 'MailItemsAccessed, Search, InboxRule', 'AV-001, AV-007, AV-008'],
      ['T1562.008 · Disable Cloud Logs', 'AdminAuditLogConfig, HardDelete, eDiscovery', 'AV-012']
    ],
    jsonTitle: 'MITRE Cloud Kill Chain Correlation Example',
    jsonSample: '{\n  "InitialAccess": "T1557/T1550.004 (AiTM Cookie Capture)",\n  "Persistence": "T1098.005 (MFA Info) + T1528 (OAuth App)",\n  "Collection": "T1114.002 (MailItemsAccessed) + T1530 (FileDownloaded)",\n  "DefenseEvasion": "T1114.003 (RSS Feeds InboxRule)"\n}',
    commandTitle: 'Export MITRE-Tagged Incident Report Directly from AuditVane',
    commandSample: '# 1. Load Purview UAL CSV + Entra JSON in AuditVane\n# 2. Click "Export Markdown Report"\n# Result: Structured findings grouped by Severity + MITRE ATT&CK ID + IOC list.',
    triageSteps: [
      'Load available M365 logs into AuditVane to view triggered rules alongside MITRE sub-techniques.',
      'Use MITRE coverage gaps to verify you did not skip Entra Audit or SharePoint logs during collection.',
      'Document every stage—from Initial Access through Persistence and Collection—before closing containment.'
    ],
    pitfalls: 'Stopping investigation at Collection (`T1114`) without checking Persistence (`T1098` / `T1528`) causes recurring re-compromises days later.',
    faqs: [
      { q: 'Which MITRE ATT&CK matrix covers Microsoft 365?', a: 'MITRE ATT&CK Enterprise -> Cloud (Office 365 / SaaS / Identity Provider) covers Entra ID, Exchange, and SharePoint.' },
      { q: 'Does AuditVane include MITRE ATT&CK IDs in exports?', a: 'Yes, both the on-screen Detection Cards and exported Markdown Incident Report list exact MITRE ATT&CK technique IDs.' },
      { q: 'What is the most common BEC MITRE technique?', a: 'T1114.003 (Email Forwarding Rule) paired with T1564.008 (Email Hiding Rules).' }
    ],
    relatedSlugs: [
      'kql-queries-for-microsoft-sentinel-m365-and-entra-threat-hunting',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'exporting-m365-unified-audit-logs-when-purview-ui-hits-50000-row-limit',
    title: 'Exporting M365 Unified Audit Logs When Purview UI Hits the 50,000-Row Limit',
    description: 'Work around the Microsoft Purview Audit Search 50,000-row export ceiling using PowerShell time-chunking and Microsoft Graph auditLogQuery.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'Purview 50000 row limit export audit log',
    mitreId: 'DFIR Collection',
    readTime: '6 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'Both the Microsoft Purview web portal and Search-UnifiedAuditLog ReturnLargeSet cap a single query at 50,000 events. To capture every log without truncation in high-volume tenants, either split PowerShell queries into adaptive 1-to-6 hour UTC slices checking ResultCount < 50000, or use the Microsoft Graph security/auditLog/queries async API.',
    intro: 'During major tenant-wide incidents, clicking Export in Microsoft Purview Portal often produces an incomplete 50,000-row CSV that stops mid-day—potentially missing the exact hour an attacker downloaded SharePoint archives or added an Exchange rule.',
    deepDive: 'Using an adaptive PowerShell time-slicer script automatically halves any time bucket whose ResultCount hits 50,000, writing clean CSV chunks that you can drop together as multiple files directly into AuditVane for unified timeline correlation.',
    fieldTable: [
      ['Purview Portal UI Search', '50,000 rows max per search job', 'Check total result banner before trusting export'],
      ['Search-UnifiedAuditLog ReturnLargeSet', '50,000 rows per SessionId', 'Use adaptive hourly slicing in PowerShell'],
      ['Microsoft Graph auditLogQuery', 'Async cloud query job (millions of rows)', 'Best for multi-week enterprise extractions'],
      ['AuditVane Multi-File Merge', 'Drag multiple CSV slices at once', 'Auto-deduplicates/sorts chronologically']
    ],
    jsonTitle: 'Detecting Silent Truncation in Purview Exports',
    jsonSample: '{\n  "QueryWindow": "2026-12-01T00:00Z -> 2026-12-02T00:00Z",\n  "ResultCount": 50000,\n  "Status": "TRUNCATED — Subdivide window into 2-hour intervals"\n}',
    commandTitle: 'Adaptive Hourly UAL Slice Script (Zero Truncation)',
    commandSample: '$start = (Get-Date).AddDays(-3).ToUniversalTime()\n$end = (Get-Date).ToUniversalTime()\nwhile ($start -lt $end) {\n  $sliceEnd = $start.AddHours(4)\n  $sid = [guid]::NewGuid().ToString()\n  $batch = Search-UnifiedAuditLog -StartDate $start -EndDate $sliceEnd -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000\n  $batch | Export-Csv (".\\UAL_" + $start.ToString("yyyyMMdd_HH") + ".csv") -NoTypeInformation\n  $start = $sliceEnd\n}',
    triageSteps: [
      'Always check the row count of exported Purview CSV files—if a file contains exactly 50,000 rows, assume truncation occurred.',
      'Re-export truncated days in 2-hour or 4-hour intervals using PowerShell or Graph auditLogQuery.',
      'Drag all exported CSV slice files onto AuditVane’s dropzone simultaneously to merge them into one unified forensic timeline.'
    ],
    pitfalls: 'Be cautious of Purview Portal asynchronous Search jobs timing out on broad wildcard queries; scoping by specific target Users or RecordTypes yields dramatically faster and cleaner results.',
    faqs: [
      { q: 'Can I drag multiple CSV and JSON files into AuditVane at once?', a: 'Yes! AuditVane accepts multiple selected or dragged files, merges them locally in browser memory, and sorts all events by UTC timestamp.' },
      { q: 'How do I know if my Purview Portal CSV hit the limit?', a: 'Check the row count—if you hit 50,000 data rows (50,001 lines with header) or see a partial-results banner in Purview, split the date range.' },
      { q: 'Does Microsoft Graph auditLogQuery require specific permissions?', a: 'Yes, AuditLogsQuery.Read.All delegated or application permission.' }
    ],
    relatedSlugs: [
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'microsoft-365-audit-log-retention-periods-standard-vs-premium'
    ]
  },
  {
    slug: 'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks',
    title: 'Building a Clean IOC List from M365 Incident Logs for Firewall & CA Blocks',
    description: 'Extract deduplicated attacker IPs, User-Agents, AppIDs, and external forwarding targets from Microsoft 365 logs without leaking corporate IPs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'extract IOCs from M365 audit logs',
    mitreId: 'Threat Intelligence / Containment',
    readTime: '6 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Extracting Indicators of Compromise (IOCs) from Microsoft 365 incidents means isolating confirmed attacker ClientIPs, malicious OAuth AppIds, scripted UserAgents, and external forwarding addresses while excluding corporate VPNs and employee home ISPs before pushing Conditional Access Named Location blocks or firewall rules.',
    intro: 'During fast-moving BEC containment, analysts frequently dump every IP from an affected user’s audit log into a Conditional Access block list—accidentally locking out their own corporate VPN or Zscaler egress IP. Clean IOC validation prevents self-inflicted outages.',
    deepDive: 'AuditVane automatically deduplicates and frequency-ranks every ClientIP, UPN, UserAgent, and suspicious Target across your merged logs inside its Extracted IOCs panel and Export IOCs JSON button—letting you review counts before deploying Named Location blocks.',
    fieldTable: [
      ['Malicious Proxy / VPS IPs', 'IPs tied to AV-001/003/004 detections', 'Safe for Entra Named Location Block + Watchlist'],
      ['External Forwarding Domains', 'ForwardingSmtpAddress / RedirectTo', 'Block outbound SMTP & report abuse domain'],
      ['Rogue OAuth AppIds', 'ClientId from AV-005 Consent events', 'Disable & delete Enterprise App tenant-wide'],
      ['Legitimate Corporate/ISP IPs', 'High-frequency clean office/home IPs', 'Exclude carefully before bulk blocking']
    ],
    jsonTitle: 'AuditVane Exported IOC JSON Structure',
    jsonSample: '{\n  "summary": { "totalEvents": 7, "criticalEvents": 4 },\n  "iocs": {\n    "ips": [{ "value": "185.220.101.45", "count": 5 }],\n    "actors": [{ "value": "finance.director@contoso-demo.invalid", "count": 7 }],\n    "userAgents": [{ "value": "axios/1.7.7", "count": 1 }]\n  }\n}',
    commandTitle: 'Create an Entra Named Location Block List from Verified Attacker IPs',
    commandSample: '$ipRanges = @(@{ "@odata.type" = "#microsoft.graph.iPv4CidrRange"; cidrAddress = "185.220.101.45/32" })\nNew-MgIdentityConditionalAccessNamedLocation -DisplayName "IR-Blocked-Attacker-IPs" -IsTrusted:$false -IpRanges $ipRanges -AdditionalProperties @{"@odata.type"="#microsoft.graph.ipNamedLocation"}',
    triageSteps: [
      'Filter AuditVane to Flagged Events Only before reviewing the Extracted IOCs summary.',
      'Cross-verify each candidate IP against corporate VPN egress lists and reputable ASN/IP reputation tools.',
      'Click Export IOCs JSON in AuditVane to hand a structured indicator feed to firewall, SIEM, and Entra teams.'
    ],
    pitfalls: 'Be careful blocking shared mobile carrier CG-NAT IPs or Cloudflare proxy IPs (`104.x`) globally across your whole tenant; prefer revoking sessions and enforcing phishing-resistant MFA over overly broad IP bans.',
    faqs: [
      { q: 'Why does AuditVane strip port numbers from ClientIP like 185.220.101.45:51422?', a: 'Purview frequently appends ephemeral TCP source ports to IPv4/IPv6 strings; stripping ports ensures clean deduplication and firewall-ready IOCs.' },
      { q: 'Can I export IOCs straight from AuditVane?', a: 'Yes, click Export IOCs JSON or Export Markdown Report inside the AuditVane toolbar.' },
      { q: 'Should I block attacker IPs permanently?', a: 'Because attackers rotate residential proxies daily, Named Location blocks help during active response, while phishing-resistant MFA and session revocation provide durable protection.' }
    ],
    relatedSlugs: [
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'post-incident-m365-tenant-hardening-checklist-after-account-takeover',
    title: 'Post-Incident Microsoft 365 Tenant Hardening Checklist After Account Takeover',
    description: 'Actionable post-breach M365 & Entra ID hardening checklist: phishing-resistant FIDO2 MFA, Device Code block, OAuth consent lockdown, and audit verification.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, Teams & SOC Playbooks',
    primaryKeyword: 'Microsoft 365 hardening checklist after breach',
    mitreId: 'Hardening & Recovery',
    readTime: '8 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'To stop repeat AiTM and BEC compromises after an M365 incident, enforce six durable controls: migrate high-risk roles and executives to phishing-resistant FIDO2/Passkey MFA, block legacy authentication and Device Code flow in Conditional Access, restrict user OAuth consent, disable external auto-forwarding, enforce Token Protection where licensed, and audit break-glass accounts.',
    intro: 'Every incident response engagement ends with the same crucial phase: moving from emergency fire-fighting to eliminating the exact configuration gaps that let the intruder in. Hardening these six areas permanently raises the cost of attacking your tenant.',
    deepDive: 'Each control below directly neutralizes one or more of the twelve detection vectors monitored inside AuditVane (`AV-001`–`AV-012`), closing both initial access and stealth persistence loops.',
    fieldTable: [
      ['Phishing-Resistant MFA (FIDO2 / WHfB)', 'Neutralizes AiTM reverse-proxy phishing', 'Closes AV-003 / AV-006 bypasses'],
      ['Block Legacy Auth + Device Code Flow', 'Stops IMAP4/POP3 & devicelogin phishing', 'Closes AV-002'],
      ['Restrict User OAuth Consent', 'Admin Consent Workflow for all third-party apps', 'Closes AV-005'],
      ['Outbound Spam Policy: AutoForward Off', 'Blocks unauthorized ForwardingSmtpAddress', 'Closes AV-008'],
      ['Restrict SharePoint Anyone Links', 'Prevents unauthenticated public data leaks', 'Closes AV-010'],
      ['Protect Register Security Info Action', 'Requires compliant device/TAP for MFA adds', 'Closes AV-004 persistence']
    ],
    jsonTitle: 'Post-Incident Hardening Baseline Summary',
    jsonSample: '{\n  "AuthStrength": "PhishingResistantMFA (FIDO2 / Windows Hello)",\n  "LegacyProtocols": "Blocked via CA + AuthenticationPolicy",\n  "DeviceCodeFlow": "Blocked via CA Authentication Flows",\n  "UserOAuthConsent": "Admin Consent Required",\n  "ExternalAutoForwarding": "Off"\n}',
    commandTitle: 'Verify Core Exchange & Tenant Hardening Controls via PowerShell',
    commandSample: 'Get-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled\nGet-HostedOutboundSpamFilterPolicy | Format-Table Name, AutoForwardingMode\nGet-OrganizationConfig | Format-List OAuth2ClientProfileEnabled',
    triageSteps: [
      'Verify UnifiedAuditLogIngestionEnabled is True and SingleItemRecoveryEnabled is active across all mailboxes.',
      'Enable Conditional Access blocking Legacy Auth AND Device Code flow tenant-wide.',
      'Lock down User Consent Settings in Entra ID -> Enterprise Applications -> Consent and permissions.',
      'Schedule recurring monthly AuditVane spot-checks on executive sign-ins and Exchange rule exports.'
    ],
    pitfalls: 'Leaving "Security Info Registration" unprotected lets any attacker who steals a single session cookie register their own Authenticator app—always guard security-info registration with Conditional Access User Actions.',
    faqs: [
      { q: 'What is the single highest-impact fix against AiTM phishing?', a: 'Enforcing Phishing-Resistant MFA (FIDO2 passkeys, hardware keys, or Windows Hello for Business) via Conditional Access Authentication Strengths.' },
      { q: 'Should small businesses on Business Premium use Conditional Access instead of Security Defaults?', a: 'Yes—Business Premium includes Entra ID P1, enabling granular Conditional Access blocking legacy auth, device code flow, and risky countries.' },
      { q: 'Can I verify my cleanup logs locally before closing the incident?', a: 'Yes—export post-containment Entra and Purview logs into AuditVane to verify zero lingering AV-001 through AV-012 findings.' }
    ],
    relatedSlugs: [
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs'
    ]
  }
];

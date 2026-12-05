export const PILLAR_1_POSTS = [
  {
    slug: 'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
    title: 'How to Flatten AuditData JSON in Microsoft 365 Unified Audit Log CSV Exports',
    description: 'Learn how to unpack nested AuditData JSON inside Microsoft Purview Unified Audit Log CSV exports locally in your browser without PowerShell timeouts or server uploads.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'flatten AuditData JSON',
    mitreId: 'T1530 / T1078',
    readTime: '7 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'Microsoft Purview Unified Audit Log CSV exports store crucial forensic fields—such as ClientIP, UserAgent, Parameters, and Target objects—inside a single escaped JSON string column named AuditData. Flattening AuditData recursively turns every nested key and Name/Value pair into filterable columns so SOC analysts can spot attacker IPs and inbox rules in seconds.',
    intro: 'Anyone who has opened a Microsoft Purview Audit Search export in Excel knows the immediate friction: five narrow metadata columns followed by an unreadable wall of escaped JSON inside the AuditData cell. Crucial evidence like the attacker IP address, OAuth application ID, or hidden MoveToFolder parameter sits buried inside nested objects and Name/Value arrays.',
    deepDive: 'Unlike standard flat CSV logs, Exchange and Entra events embed dynamic schemas inside AuditData depending on RecordType. For example, Parameters and ExtendedProperties are serialized as arrays of {Name, Value} objects rather than plain dictionaries. Naive JSON flatteners leave you with Parameters[0].Name instead of readable Parameters.MoveToFolder columns.',
    fieldTable: [
      ['AuditData.ClientIP', 'Source IP (often includes :port)', 'Non-corporate ASN or Tor/proxy exit node'],
      ['AuditData.ExtendedProperties.UserAgent', 'HTTP user-agent captured by Entra/OWA', 'python-requests, axios, curl, or legacy Edge/18'],
      ['AuditData.Parameters.*', 'Cmdlet arguments passed to Exchange', 'MoveToFolder=RSS Feeds, MarkAsRead=True'],
      ['AuditData.ResultStatus', 'Execution outcome of operation', 'Succeeded/True from unexpected geo']
    ],
    jsonTitle: 'Raw AuditData Cell vs. Flattened Key Structure',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:18:55Z",\n  "Operation": "New-InboxRule",\n  "ClientIP": "185.220.101.45:51422",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" },\n    { "Name": "MarkAsRead", "Value": "True" }\n  ]\n}',
    commandTitle: 'PowerShell Quick-Flatten Alternative (When Running Locally)',
    commandSample: '$rows = Import-Csv .\\PurviewExport.csv\n$rows | ForEach-Object {\n  $ad = $_.AuditData | ConvertFrom-Json\n  [PSCustomObject]@{\n    Time = $ad.CreationTime; User = $ad.UserId; Op = $ad.Operation; IP = $ad.ClientIP\n  }\n} | Export-Csv .\\Flattened.csv -NoTypeInformation',
    triageSteps: [
      'Export the target user and timeframe from Microsoft Purview Audit or Search-UnifiedAuditLog as CSV or JSON.',
      'Drop the raw CSV file directly into AuditVane so AuditData JSON and Name/Value arrays unpack automatically in browser RAM.',
      'Sort by Timestamp and filter for critical detections or export the sanitized Flattened CSV for Excel/SIEM pivot tables.',
      'Cross-check extracted ClientIP and UserAgent values against Entra ID Sign-In logs for correlation.'
    ],
    pitfalls: 'Be careful when opening raw third-party flattened CSVs in Excel: unescaped values starting with =, +, -, or @ (for instance in crafted subject lines or rule names) can trigger Excel formula injection. AuditVane automatically neutralizes leading formula characters on CSV export.',
    faqs: [
      { q: 'Why does AuditData use double-double quotes in Purview CSV exports?', a: 'RFC 4180 CSV encoding escapes literal double quotes inside quoted JSON fields by doubling them (""), which breaks naive comma-splitters and text editors.' },
      { q: 'Is it safe to upload M365 Unified Audit Logs to an online flattener?', a: 'Never upload corporate audit logs to server-backed websites because they expose user UPNs, file paths, IP addresses, and email search terms. Use a 100% client-side browser tool like AuditVane or run PowerShell locally.' },
      { q: 'How does AuditVane flatten Name/Value arrays?', a: 'When an array contains objects with Name and Value properties—such as Parameters or ExtendedProperties—AuditVane promotes each entry directly to Parameters.<Name> for instant filtering.' }
    ],
    relatedSlugs: [
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir',
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs'
    ]
  },
  {
    slug: 'search-unifiedauditlog-powershell-export-guide-for-incident-response',
    title: 'Search-UnifiedAuditLog PowerShell Export Guide for Incident Response',
    description: 'Export complete, non-truncated Microsoft 365 Unified Audit Logs using Search-UnifiedAuditLog with SessionId pagination and large-tenant slicing.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Search-UnifiedAuditLog export',
    mitreId: 'T1530 / Collection',
    readTime: '8 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'To export complete Microsoft 365 audit logs without silent truncation, call Search-UnifiedAuditLog with -SessionCommand ReturnLargeSet, a shared -SessionId GUID, and a -ResultSize of 5000 inside a loop until ResultCount reaches zero. Keep each time slice under 50,000 events—the hard per-session limit.',
    intro: 'During an active Business Email Compromise or SharePoint exfiltration investigation, relying on default Search-UnifiedAuditLog parameters without pagination returns at most 100 rows and silently drops the rest of the attacker timeline. Learning clean time-sliced extraction ensures zero missing evidence.',
    deepDive: 'Exchange Online caps any single ReturnLargeSet session at 50,000 records. In busy enterprise tenants, a single day of MailItemsAccessed or FileDownloaded events can exceed 50,000 rows in minutes. Splitting queries into 6-hour or 1-hour UTC intervals and filtering by -UserIds or -Operations prevents silent data gaps.',
    fieldTable: [
      ['-SessionCommand ReturnLargeSet', 'Enables paged iteration up to 50k rows', 'Failing to loop until empty truncates logs'],
      ['-ResultSize 5000', 'Maximum page size per API call', 'Default is 100 if omitted'],
      ['-SessionId', 'Tracks server-side cursor state', 'Reuse same GUID per time window only'],
      ['ResultIndex / ResultCount', 'Cursor position and total estimated hits', 'Verify ResultCount <= 50,000 per slice']
    ],
    jsonTitle: 'Sample Exported Row Metadata Header',
    jsonSample: '{\n  "RecordType": 2,\n  "CreationDate": "2026-12-01T08:16:40Z",\n  "UserIds": "finance.director@contoso-demo.invalid",\n  "Operations": "MailItemsAccessed",\n  "ResultIndex": 1,\n  "ResultCount": 428\n}',
    commandTitle: 'Paginated Search-UnifiedAuditLog Loop (ExchangeOnlineManagement)',
    commandSample: 'Connect-ExchangeOnline\n$sid = [guid]::NewGuid().ToString()\n$all = @()\ndo {\n  $batch = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -UserIds "victim@domain.com" -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000\n  $all += $batch\n} while ($batch.Count -gt 0)\n$all | Export-Csv .\\Victim_UAL_7d.csv -NoTypeInformation',
    triageSteps: [
      'Connect with ExchangeOnlineManagement v3+ using an account assigned View-Only Audit Logs or Audit Logs role.',
      'Always pass UTC timestamps explicitly and record ResultCount on the first batch to check whether the 50,000 ceiling was hit.',
      'If ResultCount equals 50,000, subdivide StartDate/EndDate into smaller hourly intervals.',
      'Load the exported CSV straight into AuditVane to flatten AuditData and trigger automated BEC/AiTM rules.'
    ],
    pitfalls: 'Using ReturnNextPreviewPage can skip or misorder events under heavy write load. ReturnLargeSet guarantees complete retrieval within the 50,000-row cap, though rows arrive unsorted—which AuditVane automatically re-sorts chronologically by CreationTime.',
    faqs: [
      { q: 'Why did my Search-UnifiedAuditLog loop stop at 50,000 rows?', a: 'Exchange Online enforces a hard 50,000-record limit per SessionId. Reduce your StartDate and EndDate range or filter by UserIds and Operations.' },
      { q: 'Should I use Unified Audit Log Graph API instead of PowerShell?', a: 'Yes, Microsoft Graph auditLogQuery endpoints handle async exports >50,000 rows cleanly, though PowerShell remains fastest for targeted single-user incident triage.' },
      { q: 'Do I need to parse AuditData in PowerShell before using AuditVane?', a: 'No. Export the raw Search-UnifiedAuditLog output via Export-Csv -NoTypeInformation and drop it directly into AuditVane.' }
    ],
    relatedSlugs: [
      'exporting-m365-unified-audit-logs-when-purview-ui-hits-50000-row-limit',
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'm365-ual-timestamps-utc-conversion-and-clock-skew-in-dfir'
    ]
  },
  {
    slug: 'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained',
    title: 'MailItemsAccessed Forensic Analysis: Bind vs. Sync Access Types Explained',
    description: 'Understand Microsoft Purview MailItemsAccessed telemetry, Bind vs Sync operations, throttling thresholds, and how to prove whether an attacker read emails.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'MailItemsAccessed forensic analysis',
    mitreId: 'T1114.002',
    readTime: '8 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'MailItemsAccessed is Microsoft 365’s primary telemetry event proving which specific email messages or folders were read (Bind) or synchronized (Sync) during an intrusion. A Bind event records individual message InternetMessageIds viewed in OWA, Graph, or EWS, whereas Sync captures folder-level bulk synchronization by desktop or IMAP/Exchange clients.',
    intro: 'When an attacker compromises an account, legal and compliance teams immediately ask a high-stakes question: did the intruder actually open or download customer PII, invoices, or HR spreadsheets? MailItemsAccessed (available in Purview Audit Standard and E5/Audit Premium) is the definitive forensic artifact to answer that question.',
    deepDive: 'Inspecting OperationProperties inside AuditData reveals MailAccessType (Bind or Sync), IsThrottled, and Folders containing InternetMessageId lists. Note Microsoft’s throttling behavior: if a mailbox experiences more than 1,000 MailItemsAccessed Bind events within 24 hours, Exchange stops logging additional Bind events for that mailbox for the remainder of the 24-hour period—marking IsThrottled=True.',
    fieldTable: [
      ['OperationProperties.MailAccessType = Bind', 'Single message opened or fetched via Graph/REST/OWA', 'Lists specific InternetMessageId entries accessed'],
      ['OperationProperties.MailAccessType = Sync', 'Client synchronized folder contents', 'Often correlates with Outlook OST or third-party sync'],
      ['OperationProperties.IsThrottled = True', 'Exceeded 1,000 Bind events in 24h', 'Indicates automated scraping or missing visibility after limit'],
      ['ClientInfoString', 'Client protocol & app identifier', 'Look for EWS, Microsoft Graph, or unfamiliar REST clients']
    ],
    jsonTitle: 'MailItemsAccessed AuditData Payload Example',
    jsonSample: '{\n  "Operation": "MailItemsAccessed",\n  "UserId": "cfo@contoso-demo.invalid",\n  "ClientIPAddress": "185.220.101.45",\n  "ClientInfoString": "Client=REST;Client=Microsoft.Exchange.WebServices",\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Bind" },\n    { "Name": "IsThrottled", "Value": "False" }\n  ],\n  "Folders": [{ "Path": "\\\\Inbox", "FolderItems": [{ "InternetMessageId": "<wire-req-882@bank.invalid>" }] }]\n}',
    commandTitle: 'Filter MailItemsAccessed by Attacker IP in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-11-25 -EndDate 2026-12-05 -UserIds "cfo@domain.com" -Operations "MailItemsAccessed" -ResultSize 5000 |\n  Where-Object { $_.AuditData -match "185\\.220\\.101\\.45" } |\n  Export-Csv .\\Attacker_MailAccess.csv -NoTypeInformation',
    triageSteps: [
      'Filter UAL records for MailItemsAccessed tied to the suspicious ClientIP or SessionId identified in Entra Sign-In logs.',
      'Check OperationProperties.IsThrottled; if True, treat the entire mailbox as potentially exposed after the throttle timestamp.',
      'Extract InternetMessageId values from Bind events and resolve message subjects in eDiscovery or Get-MessageTrace.',
      'Audit AppId in AppAccessContext to detect OAuth applications pulling messages over Graph API without interactive browser login.'
    ],
    pitfalls: 'Sync events do not list every individual email InternetMessageId in the folder; instead they prove folder synchronization occurred at that ClientIP. Combine Sync hits with Entra IP logs to establish whether an attacker synced the Inbox via IMAP or a rogue mail client.',
    faqs: [
      { q: 'Is MailItemsAccessed enabled by default in Microsoft 365?', a: 'Yes, Microsoft enables mailbox auditing by default for E3/E5/Business tenants, including MailItemsAccessed on modern tenants, though historical tenants should verify AuditEnabled is True via Get-Mailbox.' },
      { q: 'What does IsThrottled mean in MailItemsAccessed?', a: 'When more than 1,000 Bind operations happen in 24 hours on one mailbox, Exchange logs IsThrottled=True and pauses granular Bind logging for 24 hours—a common indicator of scripted email harvesting.' },
      { q: 'How can I tell legitimate Outlook reads from attacker Graph scraping?', a: 'Pivot on ClientIP, ClientInfoString, AppAccessContext.ClientAppId, and SessionId rather than Operation alone.' }
    ],
    relatedSlugs: [
      'clientinfostring-values-in-exchange-online-audit-logs-explained',
      'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
      'searchqueryinitiatedexchange-spotting-attacker-mailbox-keyword-searches'
    ]
  },
  {
    slug: 'microsoft-365-audit-log-retention-periods-standard-vs-premium',
    title: 'Microsoft 365 Audit Log Retention Periods: Standard (180 Days) vs. Purview Premium',
    description: 'Reference guide for Microsoft Purview Audit Standard 180-day retention vs Audit Premium 1-year and 10-year retention across Exchange, Entra, and SharePoint.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Microsoft 365 audit log retention',
    mitreId: 'T1562.008',
    readTime: '6 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'Microsoft Purview Audit (Standard) retains Unified Audit Log events for 180 days, while Purview Audit (Premium) retains core Exchange, SharePoint, OneDrive, and Entra audit records for 1 year by default and up to 10 years with an add-on license. Entra ID interactive sign-in logs retain only 30 days on P1/P2 unless streamed to Sentinel or Log Analytics.',
    intro: 'One of the costliest surprises during a breach investigation is discovering that Microsoft Entra ID Sign-In logs only go back 30 days while Purview UAL holds 180 days. Understanding retention boundaries across every M365 log source prevents blind spots and helps SOC teams export evidence before roll-off.',
    deepDive: 'Purview UAL stores Exchange, SharePoint, Teams, and Entra directory audit events, whereas detailed Entra ID interactive and non-interactive sign-in telemetry lives in Entra ID (7 days for Free, 30 days for P1/P2). Note that Purview Audit Standard raised retention from 90 days to 180 days starting in late 2023—making UAL your fallback source for UserLoggedIn events beyond day 30.',
    fieldTable: [
      ['Purview Audit (Standard)', '180 days', 'Included with E3 / Business Standard+'],
      ['Purview Audit (Premium)', '1 year default (10-year add-on)', 'Requires E5 or Audit Premium add-on'],
      ['Entra ID Sign-In Logs', '30 days (7 days Free)', 'Stream to Sentinel / Storage for longer'],
      ['Exchange Message Trace', '10 days live / 90 days historical CSV', 'Historical trace queued async']
    ],
    jsonTitle: 'Entra Sign-In vs. Purview UserLoggedIn Fields',
    jsonSample: '{\n  "Source": "Purview UAL (180d+)",\n  "Operation": "UserLoggedIn",\n  "ClientIP": "198.51.100.24",\n  "ExtendedProperties": [{ "Name": "RequestType", "Value": "OAuth2:Token" }]\n}',
    commandTitle: 'Verify Audit Policy & Retention Configuration',
    commandSample: 'Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled\nGet-UnifiedAuditLogRetentionPolicy | Format-Table Name, RecordTypes, RetentionDuration, Priority',
    triageSteps: [
      'Immediately export Entra Sign-In JSON logs on Day 1 of an incident so the 30-day rolling window does not expire during investigation.',
      'Check Get-UnifiedAuditLogRetentionPolicy to confirm custom retention policies cover Exchange, AzureActiveDirectory, and SharePoint.',
      'Use Purview UAL UserLoggedIn events as historical fallback when probing compromises older than 30 days.',
      'Archive immutable raw CSV/JSON exports in evidence storage and inspect subsets locally in AuditVane.'
    ],
    pitfalls: 'Enabling Purview Audit Premium only retains records generated after the license and retention policy are active—it does not retroactively resurrect purged events older than 180 days.',
    faqs: [
      { q: 'Why are Entra Sign-In logs missing from 45 days ago?', a: 'Entra ID Sign-In logs expire after 30 days on P1/P2 unless exported to Microsoft Sentinel, Log Analytics, or an archive Storage Account.' },
      { q: 'Does AuditVane store any uploaded logs after the 180-day window?', a: 'No. AuditVane runs completely inside your browser memory and retains zero data on any server.' },
      { q: 'Can I recover purged MailItemsAccessed events older than 180 days on E3?', a: 'Not from Purview directly if no SIEM export existed; check local endpoint logs or Exchange Recoverable Items.' }
    ],
    relatedSlugs: [
      'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations',
      'search-unifiedauditlog-powershell-export-guide-for-incident-response'
    ]
  },
  {
    slug: 'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
    title: 'How to Check If Unified Audit Logging Was Disabled or Tampered With in M365',
    description: 'Detect adversary defense evasion in Microsoft 365 by hunting Set-AdminAuditLogConfig, mailbox AuditBypassAssociation, and missing audit gaps.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'check if unified audit logging disabled',
    mitreId: 'T1562.008',
    readTime: '6 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Sophisticated attackers with Exchange or Global Admin access disable telemetry via Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false or bypass single accounts with Set-MailboxAuditBypassAssociation -AuditBypassEnabled $true. AuditVane rule AV-012 flags Set-AdminAuditLogConfig and eDiscovery tampering immediately.',
    intro: 'Disabling cloud audit logging (MITRE T1562.008) lets threat actors operate silently inside an Exchange Online tenant without generating subsequent inbox rule or mail access records. Fortunately, the cmdlet that disables logging itself leaves a high-priority audit footprint before ingestion halts.',
    deepDive: 'Beyond tenant-wide ingestion, attackers also target individual compromised mailboxes using Set-Mailbox -AuditEnabled $false or Set-MailboxAuditBypassAssociation so one specific user stops recording MailItemsAccessed and SendAs actions while the rest of the tenant appears normal.',
    fieldTable: [
      ['Set-AdminAuditLogConfig', 'Tenant audit ingestion toggled', 'UnifiedAuditLogIngestionEnabled = False'],
      ['Set-MailboxAuditBypassAssociation', 'Account exempted from mailbox audit', 'AuditBypassEnabled = True'],
      ['Set-Mailbox', 'Per-mailbox auditing altered', 'AuditEnabled = False or AuditLogAgeLimit = 0'],
      ['Remove-MailboxSearch', 'Compliance/eDiscovery search deleted', 'Hiding investigation history']
    ],
    jsonTitle: 'Audit Tampering Detection Event in Purview UAL',
    jsonSample: '{\n  "Operation": "Set-AdminAuditLogConfig",\n  "Workload": "Exchange",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "Parameters": [\n    { "Name": "UnifiedAuditLogIngestionEnabled", "Value": "False" }\n  ]\n}',
    commandTitle: 'Verify Tenant & Mailbox Audit Bypass State',
    commandSample: 'Get-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled\nGet-MailboxAuditBypassAssociation -ResultSize Unlimited | Where-Object { $_.AuditBypassEnabled -eq $true }\nGet-Mailbox -ResultSize Unlimited | Where-Object { $_.AuditEnabled -eq $false }',
    triageSteps: [
      'Run Get-AdminAuditLogConfig and verify UnifiedAuditLogIngestionEnabled returns True.',
      'Check Get-MailboxAuditBypassAssociation for unexpected user or service accounts exempted from logging.',
      'Filter UAL exports in AuditVane for AV-012 hits (Set-AdminAuditLogConfig, HardDelete bursts, Remove-MailboxSearch).',
      'If a gap exists in UAL, pivot immediately to Entra ID Sign-In logs and Exchange Message Trace, which remain independent.'
    ],
    pitfalls: 'Disabling UnifiedAuditLogIngestionEnabled via PowerShell can take up to 60 minutes to propagate across Exchange Online shards, and re-enabling it does not backfill events missed during the blind window.',
    faqs: [
      { q: 'Does disabling Unified Audit Logging stop Entra ID Sign-In logs?', a: 'No. Entra ID Sign-In and Entra Audit logs are collected by a separate identity pipeline and remain unaffected by Exchange AdminAuditLogConfig.' },
      { q: 'Can attackers hide an individual mailbox without disabling tenant auditing?', a: 'Yes, by using Set-Mailbox -AuditEnabled $false or Set-MailboxAuditBypassAssociation.' },
      { q: 'Does AuditVane alert on audit tampering automatically?', a: 'Yes, rule AV-012 flags Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, and HardDelete events.' }
    ],
    relatedSlugs: [
      'investigating-softdelete-and-harddelete-mailbox-tampering-events',
      'investigating-microsoft-365-ediscovery-and-compliance-search-abuse',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'understanding-recordtype-numbers-in-m365-unified-audit-log',
    title: 'Understanding RecordType Numbers in Microsoft 365 Unified Audit Logs',
    description: 'Complete cheat sheet mapping Microsoft Purview RecordType integers (1, 2, 4, 6, 8, 9, 14, 15, 25, 50) to workloads for faster DFIR triage.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'RecordType numbers M365 unified audit log',
    mitreId: 'All Cloud Tactics',
    readTime: '6 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'The RecordType integer in Microsoft 365 Unified Audit Log CSV exports identifies the exact service and schema used inside AuditData—for example, 1 is ExchangeAdmin, 2 is ExchangeItem, 6 is SharePointFileOperation, 8 is AzureActiveDirectory, 15 is ExchangeItemAggregated (MailItemsAccessed/Logins), and 25 is MicrosoftTeams.',
    intro: 'When reviewing raw Purview CSV exports, analysts frequently see opaque numbers in the RecordType column without human-readable labels. Knowing which RecordType integers map to Exchange admin cmdlets, Entra ID directory changes, or SharePoint downloads speeds up filtering and PowerShell query scoping.',
    deepDive: 'Passing -RecordType directly into Search-UnifiedAuditLog lets you drastically shrink export size during large investigations. AuditVane automatically decodes common RecordType integers alongside the Workload field so your flattened timeline displays readable workload context.',
    fieldTable: [
      ['1 (ExchangeAdmin)', 'Transport rules, inbox rules, mailbox cmdlets', 'New-InboxRule, Set-Mailbox'],
      ['2 / 3 (ExchangeItem / Group)', 'Folder/item creation, deletion, binds', 'SoftDelete, HardDelete, SearchQueryInitiated'],
      ['6 / 14 (SharePointFile / Sharing)', 'File downloads, uploads, external shares', 'FileDownloaded, AnonymousLinkCreated'],
      ['8 / 9 (AzureActiveDirectory)', 'Entra role grants, OAuth consent, logins', 'UserLoggedIn, Consent to application'],
      ['15 (ExchangeItemAggregated)', 'Batched MailItemsAccessed & Send events', 'MailItemsAccessed'],
      ['50 (ComplianceSearch)', 'eDiscovery search & export operations', 'New-ComplianceSearchAction']
    ],
    jsonTitle: 'RecordType Mapping Inside AuditData',
    jsonSample: '{\n  "RecordType": 8,\n  "Workload": "AzureActiveDirectory",\n  "Operation": "Add member to role",\n  "UserId": "attacker-admin@contoso-demo.invalid"\n}',
    commandTitle: 'Filter Search-UnifiedAuditLog by Specific RecordType',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -RecordType ExchangeAdmin,AzureActiveDirectory -ResultSize 5000',
    triageSteps: [
      'Scope initial BEC sweeps to RecordType 1 (ExchangeAdmin), 2 (ExchangeItem), 8/9 (AzureActiveDirectory), and 15 (ExchangeItemAggregated).',
      'Use RecordType 6 and 14 when investigating suspected insider IP theft or SharePoint data leakage.',
      'Drop mixed exports into AuditVane to automatically map RecordType IDs to human-readable workload labels.'
    ],
    pitfalls: 'Do not filter strictly for RecordType 15 expecting all logins; failed logins and STS token events frequently log under RecordType 9 (AzureActiveDirectoryAccountLogon) or RecordType 8 (AzureActiveDirectory).',
    faqs: [
      { q: 'Why does UserLoggedIn sometimes appear under RecordType 15 instead of 8?', a: 'Different Entra/Exchange authentication endpoints emit UserLoggedIn or UserLoginFailed events across RecordType 8, 9, and 15 depending on protocol flow.' },
      { q: 'Does AuditVane resolve RecordType numbers automatically?', a: 'Yes, AuditVane maps common RecordType codes to their Microsoft service names during normalization.' },
      { q: 'Which RecordType captures Microsoft Teams file and channel activity?', a: 'RecordType 25 logs MicrosoftTeams operations, while Teams file downloads in the background generate SharePoint RecordType 6 events.' }
    ],
    relatedSlugs: [
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained'
    ]
  },
  {
    slug: 'clientinfostring-values-in-exchange-online-audit-logs-explained',
    title: 'ClientInfoString Values in Exchange Online Audit Logs Explained',
    description: 'Decode Exchange Online ClientInfoString tags (Client=OWA, REST, EWS, ActiveSync, MSExchangeRPC) to distinguish normal Outlook users from attacker tooling.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'ClientInfoString Exchange Online',
    mitreId: 'T1114 / T1078',
    readTime: '6 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'ClientInfoString in Exchange Online AuditData identifies the exact client interface or API used to interact with a mailbox—such as Client=OWA for webmail, Client=REST;Client=Microsoft.Exchange.WebServices for EWS/REST access, or Client=MSExchangeRPC for Outlook desktop. Unexpected EWS or REST strings from residential proxy IPs strongly indicate automated BEC scraping.',
    intro: 'Exchange Online audit records often omit standard browser UserAgent strings and instead populate ClientInfoString inside AuditData. Analysts who misread these strings miss crucial clues distinguishing an employee’s Outlook mobile client from an attacker’s Python EWS script or Graph-based exfiltration app.',
    deepDive: 'When investigating UpdateInboxRules or MailItemsAccessed, comparing ClientInfoString across baseline days vs. the compromise window instantly highlights anomalies. For instance, an executive who strictly uses macOS Outlook (Client=MacOutlook) suddenly showing Client=OWA or Client=REST from a Dutch VPS IP is high-confidence evidence of session hijacking.',
    fieldTable: [
      ['Client=OWA;Action=...', 'Outlook on the Web (Browser / AiTM)', 'Common in Evilginx session replay & BEC'],
      ['Client=REST;Client=Microsoft.Exchange.WebServices', 'EWS / legacy REST script', 'Used by automated mailbox dumpers'],
      ['Client=REST;Client=Microsoft.Graph', 'Microsoft Graph API token call', 'Check AppAccessContext.ClientAppId'],
      ['Client=ActiveSync', 'Mobile mail client sync', 'Verify against approved MDM devices'],
      ['Client=Hub / Client=Transport', 'Internal Exchange routing/service', 'Normal system action—do not blame user']
    ],
    jsonTitle: 'ClientInfoString Inside Exchange AuditData',
    jsonSample: '{\n  "Operation": "UpdateInboxRules",\n  "ClientIPAddress": "185.220.101.45",\n  "ClientInfoString": "Client=OWA;Action=ViaScript",\n  "InternalLogonType": 0\n}',
    commandTitle: 'Group Mailbox Operations by ClientInfoString',
    commandSample: '$ual = Import-Csv .\\Victim_UAL.csv\n$ual | ForEach-Object { ($_.AuditData | ConvertFrom-Json).ClientInfoString } | Group-Object | Sort-Object Count -Descending',
    triageSteps: [
      'Inspect AuditData.ClientInfoString inside the AuditVane Flattened Inspector modal for flagged Exchange events.',
      'Establish the user’s 30-day baseline clients (e.g., NewOutlook, MacOutlook, ActiveSync).',
      'Flag rare Client=REST, Client=EWS, or Client=OWA events tied to anomalous external ClientIPs.'
    ],
    pitfalls: 'Automated Microsoft backend services (like Substrate/Compliance or retention workers) emit Client=Hub or system UserIds. Always check LogonType alongside ClientInfoString before escalating.',
    faqs: [
      { q: 'Does Client=OWA mean the attacker did not use an automated script?', a: 'Not necessarily. Attackers using stolen OWA session cookies or headless Playwright/Puppeteer scripts still generate Client=OWA telemetry.' },
      { q: 'Where does AuditVane show ClientInfoString?', a: 'AuditVane normalizes ClientInfoString into the UserAgent/Client column when no HTTP UserAgent is present, and displays the full key in the Inspector.' },
      { q: 'What LogonType indicates an interactive mailbox owner vs. delegate?', a: 'LogonType 0 indicates Owner, while LogonType 1 (Admin) or 2 (Delegate) indicates someone else accessed the mailbox.' }
    ],
    relatedSlugs: [
      'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained',
      'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs'
    ]
  },
  {
    slug: 'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
    title: 'Decoding SessionId and CorrelationId Across Purview UAL and Entra ID Logs',
    description: 'Correlate stolen session cookies and AiTM token replays across Entra Sign-In logs and Microsoft Purview Exchange/SharePoint activity using SessionId.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'SessionId CorrelationId M365 logs',
    mitreId: 'T1550.001 / T1550.004',
    readTime: '7 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'SessionId (in Purview AppAccessContext.CorrelationId / SessionId and Entra Sign-In sessionId) links an initial compromised authentication directly to every downstream Exchange email read, inbox rule creation, and SharePoint download performed using that stolen token—even if the attacker switches proxy IPs mid-session.',
    intro: 'In modern Adversary-in-the-Middle (AiTM) intrusions, threat actors frequently route the initial phishing capture through one residential proxy IP and replay the stolen session cookie from a different VPS IP minutes later. Relying solely on IP matching breaks the timeline—SessionId restores it.',
    deepDive: 'Entra ID emits a unique SessionId GUID when a primary authentication establishes a session. Downstream Exchange Online MailItemsAccessed and SharePoint FileDownloaded records log that same SessionId inside AuditData.SessionId or AppAccessContext.CorrelationId, letting investigators pivot seamlessly across workloads.',
    fieldTable: [
      ['Entra sessionId', 'Unique GUID for authentication session', 'Match across non-interactive token refreshes'],
      ['Entra correlationId', 'Tracks single login request transaction', 'Groups MFA prompt + CA evaluation steps'],
      ['Purview AuditData.SessionId', 'User session identifier in workload logs', 'Connects login IP to later mailbox actions'],
      ['AppAccessContext.UniqueTokenId', 'Specific OAuth access token identifier', 'Traces exact token replay across IPs']
    ],
    jsonTitle: 'Cross-Log SessionId Pivot Example',
    jsonSample: '{\n  "Operation": "MailItemsAccessed",\n  "SessionId": "d91c4e12-8b30-4f88-a2b1-901234abcdef",\n  "ClientIPAddress": "185.220.101.45",\n  "AppAccessContext": {\n    "ClientAppId": "00000002-0000-0ff1-ce00-000000000000",\n    "UniqueTokenId": "tok_88a9bc10"\n  }\n}',
    commandTitle: 'Pivot on SessionId Across All Loaded Events',
    commandSample: 'SigninLogs | where SessionId == "d91c4e12-8b30-4f88-a2b1-901234abcdef"\n| union (OfficeActivity | where AuditData has "d91c4e12-8b30-4f88-a2b1-901234abcdef")',
    triageSteps: [
      'Identify the initial suspicious Entra sign-in or AiTM replay event and copy its sessionId / UniqueTokenId.',
      'Paste that GUID into AuditVane’s Search box while both Entra JSON and Purview UAL CSV files are dropped together.',
      'Review every Exchange, SharePoint, and Entra change sharing that session—even from different IP addresses.',
      'Revoke all sessions via Revoke-MgUserSignInSession so the SessionId can no longer mint tokens.'
    ],
    pitfalls: 'Not all legacy Exchange Admin cmdlets include SessionId; older PowerShell or EWS paths may populate only RequestId or ClientIP. Always pivot on both SessionId and the active time window.',
    faqs: [
      { q: 'Can I load both Entra Sign-In JSON and Purview UAL CSV into AuditVane at once?', a: 'Yes! Select or drag multiple CSV and JSON files simultaneously and AuditVane merges, sorts, and indexes them together in one timeline.' },
      { q: 'What is the difference between CorrelationId and SessionId?', a: 'CorrelationId scopes one single auth request/flow, whereas SessionId persists across the lifecycle of the authenticated session and downstream token refreshes.' },
      { q: 'Does revoking sessions kill an existing SessionId?', a: 'Revoking sign-in sessions invalidates refresh tokens; short-lived access tokens remain valid until expiry (typically ~60 minutes) unless Continuous Access Evaluation (CAE) enforces instant revocation.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations'
    ]
  },
  {
    slug: 'm365-ual-timestamps-utc-conversion-and-clock-skew-in-dfir',
    title: 'M365 UAL Timestamps: UTC Conversion, Local Excel Traps, and Clock Skew in DFIR',
    description: 'Avoid critical incident timeline mistakes caused by Purview Portal local timezone exports vs. UTC CreationTime inside AuditData JSON.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'M365 audit log timestamps UTC',
    mitreId: 'Timeline Analysis',
    readTime: '5 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Always normalize Microsoft 365 incident timelines to AuditData.CreationTime (UTC ISO-8601) rather than the top-level CreationDate column when exported from the Purview web portal—because Purview UI exports may format CreationDate in the analyst’s browser timezone without an offset suffix, whereas CreationTime inside AuditData is always UTC.',
    intro: 'A classic rookie error in cloud incident response is comparing Entra ID timestamps (strictly UTC) against a Purview CSV exported by an analyst in EST or IST, causing attacker actions to look like they occurred five hours before the initial phishing click.',
    deepDive: 'Purview CSVs also arrive out of chronological order because Search-UnifiedAuditLog collects records across distributed regional Exchange and SharePoint microservices with variable ingestion latency (typically 5–30 minutes, occasionally up to several hours for SharePoint/Teams).',
    fieldTable: [
      ['AuditData.CreationTime', 'Exact UTC event time (Z)', 'Authoritative timestamp for DFIR timelines'],
      ['CSV CreationDate', 'Sometimes localized by browser UI', 'Never assume UTC without checking Z suffix'],
      ['Entra createdDateTime', 'Strict UTC ISO-8601', 'Safe to correlate directly with CreationTime'],
      ['Ingestion Delay', '5 min – 90 min typical lag', 'Check recent gaps before declaring clean']
    ],
    jsonTitle: 'CreationTime vs. CreationDate Comparison',
    jsonSample: '{\n  "CSV_CreationDate_BrowserLocal": "12/01/2026 03:18:55 AM",\n  "AuditData_CreationTime_UTC": "2026-12-01T08:18:55Z"\n}',
    commandTitle: 'Force Strict ISO-8601 UTC Formatting in PowerShell',
    commandSample: '$ual | Select-Object @{N="UTC";E={($_.AuditData | ConvertFrom-Json).CreationTime}}, Operation, UserIds | Sort-Object UTC',
    triageSteps: [
      'Verify whether your CSV export originated from Search-UnifiedAuditLog (UTC) or the Purview web portal.',
      'Prefer AuditData.CreationTime for every timeline merge; AuditVane automatically prioritizes AuditData.CreationTime and sorts ascending.',
      'Wait at least 60–90 minutes after containment before running a final UAL sweep to catch delayed ingestion records.'
    ],
    pitfalls: 'Opening a Purview CSV in Microsoft Excel and hitting Save permanently strips seconds or rewrites timestamps into MM/DD/YYYY local format. Always analyze raw unmodified exports.',
    faqs: [
      { q: 'Which timestamp does AuditVane use when sorting events?', a: 'AuditVane prioritizes AuditData.CreationTime, followed by CreationTime, CreationDate, and createdDateTime, normalizing all charts to UTC.' },
      { q: 'Why do Purview events sometimes appear hours late?', a: 'Microsoft 365 ingestion pipelines batch certain SharePoint, Teams, and MailItemsAccessed telemetry asynchronously.' },
      { q: 'Can Excel corrupt Purview CSVs?', a: 'Yes—re-saving in Excel alters date formats and can truncate long strings or execute formula payloads.' }
    ],
    relatedSlugs: [
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir',
    title: 'Why Client-Side M365 Log Analysis Matters for SOC Privacy & Zero-Upload DFIR',
    description: 'Learn why uploading Microsoft 365 Unified Audit Logs and Entra sign-ins to third-party servers violates client confidentiality and how browser-local tools solve it.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'offline client-side M365 log analyzer',
    mitreId: 'DFIR Governance',
    readTime: '6 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Microsoft 365 Unified Audit Logs contain sensitive corporate PII, internal executive email search queries, confidential SharePoint file names, and employee home IP addresses. Client-side browser analyzers run parsing and rule evaluation strictly in local browser memory with zero network transmission—eliminating third-party breach exposure and NDA violations.',
    intro: 'During an active incident, SOC analysts and consultants frequently need to flatten a 20 MB Purview CSV quickly without spinning up an entire SIEM or writing custom Python on a locked-down jump host. Pasting those logs into random server-side web converters creates a secondary data breach risk.',
    deepDive: 'Modern browsers execute CSV parsing, recursive JSON flattening, Web Workers, and WebCrypto directly on the analyst’s workstation CPU. You can verify zero-upload behavior yourself in seconds by opening Browser DevTools -> Network tab before dropping a log file: zero XHR or fetch requests occur during parsing or export.',
    fieldTable: [
      ['UserId / UPNs', 'Employee directory & executive identities', 'High-value spear-phishing target list'],
      ['QueryText', 'Internal mailbox search terms', 'May expose M&A, legal, or financial terms'],
      ['SourceFileName / SiteUrl', 'Confidential SharePoint document titles', 'Trade secret & intellectual property risk'],
      ['ClientIP & Location', 'Employee home IPs & travel patterns', 'GDPR / privacy regulation exposure']
    ],
    jsonTitle: 'Sensitive Fields Present in Standard Purview Exports',
    jsonSample: '{\n  "UserId": "legal.counsel@company.invalid",\n  "ClientIP": "203.0.113.77",\n  "SourceFileName": "2026_Acquisition_Term_Sheet_FINAL.pdf",\n  "QueryText": "wire instructions"\n}',
    commandTitle: 'Verify Zero Network Upload in Browser DevTools',
    commandSample: '# 1. Open AuditVane in Chrome/Edge/Firefox\n# 2. Press F12 -> Network Tab -> Clear & Filter Fetch/XHR\n# 3. Drop your Purview CSV or Entra JSON file\n# Result: 0 outbound bytes transmitted during parsing, rule matching, or export.',
    triageSteps: [
      'Review company NDA and GDPR rules before ever uploading IR logs to external web utilities.',
      'Use zero-upload static tools like AuditVane on air-gapped or restricted triage VMs (can even run after page load with Wi-Fi disabled).',
      'Sanitize IOCs and redact UPNs before sharing Markdown incident summaries outside your IR team.'
    ],
    pitfalls: 'Be wary of websites claiming "private upload" while still sending your file via POST to a cloud backend for "30-minute temporary processing." True client-side processing makes zero network requests once the static page finishes loading.',
    faqs: [
      { q: 'Does AuditVane ever transmit my CSV or JSON logs to a server?', a: 'Never. AuditVane is hosted as static files on GitHub Pages with no backend database or API; all parsing happens inside your browser RAM via a local Web Worker.' },
      { q: 'Can I use AuditVane offline once loaded?', a: 'Yes. Once the page loads, you can disconnect from the internet completely and continue analyzing files and exporting CSV/Markdown reports.' },
      { q: 'Does AuditVane save logs in browser localStorage?', a: 'No. Only your Light/Dark UI theme preference is saved in localStorage; parsed log records stay strictly in volatile memory and clear on refresh.' }
    ],
    relatedSlugs: [
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks'
    ]
  }
];

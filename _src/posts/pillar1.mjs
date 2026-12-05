export const PILLAR_1_POSTS = [
  {
    slug: 'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
    layoutVariant: 'walkthrough',
    title: 'How to Flatten AuditData JSON in Microsoft 365 Unified Audit Log CSV Exports',
    description: 'Learn how to unpack nested AuditData JSON inside Microsoft Purview Unified Audit Log CSV exports locally in your browser without PowerShell timeouts or server uploads.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'flatten AuditData JSON',
    mitreId: 'T1530 / T1078',
    readTime: '11 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'Microsoft Purview Unified Audit Log CSV exports store crucial forensic fields—such as ClientIP, UserAgent, Parameters, and Target objects—inside a single escaped JSON string column named AuditData. Flattening AuditData recursively promotes every nested key and {Name, Value} array into clean tabular columns so SOC analysts can sort, filter, and pivot on attacker infrastructure in seconds without risking confidential uploads.',
    intro: [
      'Anyone who has opened a Microsoft Purview Audit Search export inside Excel hits an immediate wall of friction: five narrow top-level columns (RecordId, CreationDate, RecordType, Operation, UserId) followed by a massive, multi-kilobyte blob of escaped JSON inside the AuditData column. The actual evidence needed to prove or disprove an intrusion—the source IP address, port number, HTTP User-Agent, client application ID, target folder path, and cmdlet arguments—sits locked inside that single cell.',
      'During high-pressure Business Email Compromise (BEC) or Adversary-in-the-Middle (AiTM) triage, analysts rarely have time to debug multi-line PowerShell loops on a locked-down jump box or fight Excel Power Query parsing errors when double-double quotes break row boundaries. Worse, pasting corporate audit exports containing employee emails, search terms, and internal document names into random cloud CSV tools creates a secondary confidentiality leak.'
    ],
    deepDive: [
      'Unlike flat syslog files, Exchange Online, SharePoint, Teams, and Entra ID emit completely different JSON sub-schemas inside AuditData depending on RecordType. Exchange Admin cmdlets (RecordType 1) pack command arguments into a Parameters array of {"Name":"...","Value":"..."} objects. Entra logins (RecordType 8, 9, and 15) bury UserAgent inside ExtendedProperties arrays, while MailItemsAccessed telemetry nests message IDs inside Folders and OperationProperties arrays.',
      'Generic JSON flatteners treat those Name/Value lists as opaque array indices like Parameters[0].Name="MoveToFolder" and Parameters[0].Value="RSS Feeds"—forcing you to still write complex pivot rules just to read what changed. An M365-aware flattener detects Name/Value pair arrays automatically and collapses them directly into semantic keys like AuditData.Parameters.MoveToFolder and AuditData.ExtendedProperties.UserAgent, transforming messy telemetry into an instant SOC investigation grid.'
    ],
    scenario: [
      'Consider a real-world Friday afternoon BEC alert: a helpdesk engineer exports 4,200 Purview UAL rows covering seven days of an executive’s mailbox into Purview_Exec_7d.csv and opens it in Excel. Searching Excel for "RSS Feeds" matches 14 lines, yet Excel renders the entire AuditData cell as one unreadable paragraph and truncates display past 32,767 characters if an affected folder list is huge.',
      'By dropping that unmodified Purview_Exec_7d.csv straight into AuditVane’s client-side browser worker, RFC 4180 quote unescaping runs locally in under 150 milliseconds, unfolding 48 distinct AuditData keys across every row. Immediately, AuditData.Parameters.MoveToFolder reveals a stealth rule named ".." created from 185.220.101.45 using axios/1.7.7—and exporting the Flattened CSV strips Excel formula risks while handing management a clean spreadsheet ready for legal review.'
    ],
    fieldTable: [
      ['AuditData.ClientIP / ClientIPAddress', 'Source IPv4 or IPv6 (often suffixed with :port)', 'Unfamiliar VPS, Tor exit, or residential proxy ASN'],
      ['AuditData.ExtendedProperties.UserAgent', 'HTTP user-agent captured during Entra token grant', 'python-requests, axios, curl, Go-http-client, Edge/18'],
      ['AuditData.Parameters.*', 'Promoted Exchange cmdlet flags and arguments', 'MoveToFolder=RSS Feeds, MarkAsRead=True, ForwardTo'],
      ['AuditData.OperationProperties.*', 'Exchange telemetry metadata (MailAccessType, IsThrottled)', 'MailAccessType=Bind or IsThrottled=True spikes'],
      ['AuditData.AppAccessContext.ClientAppId', 'OAuth client application GUID calling Graph/REST', 'Unexpected Azure CLI or Graph PowerShell GUIDs'],
      ['AuditData.ResultStatus', 'Execution verdict recorded by M365 microservice', 'Succeeded/True from unapproved foreign geography']
    ],
    comparisonTitle: 'Comparison: Purview AuditData Flattening Methods',
    comparisonHeaders: ['Method', 'Speed & Setup', 'Handles Name/Value Arrays & Privacy'],
    comparisonRows: [
      ['Excel Power Query', 'Slow; manual JSON steps break across RecordTypes', 'Local, but strips timestamps & fails on mixed schemas'],
      ['PowerShell ConvertFrom-Json', 'Requires local terminal & custom flattening recursion', 'Local; manual scripting required for Name/Value pairs'],
      ['Generic Online CSV/JSON Converters', 'Fast, but requires uploading logs to third-party servers', 'High NDA/GDPR risk; leaves Parameters[0].Name unmerged'],
      ['AuditVane Client-Side Flattener', 'Instant drag-and-drop in browser Web Worker', '0 bytes uploaded; collapses Parameters/ExtendedProperties cleanly']
    ],
    jsonTitle: 'Raw Escaped AuditData Cell vs. Flattened Key Structure',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:18:55Z",\n  "Operation": "New-InboxRule",\n  "ClientIP": "185.220.101.45:51422",\n  "Workload": "Exchange",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" },\n    { "Name": "MarkAsRead", "Value": "True" },\n    { "Name": "StopProcessingRules", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice how Microsoft Purview encodes ClientIP with an appended ephemeral source port (:51422), which prevents straightforward IP pivot matching against Entra Sign-In logs unless stripped cleanly. Inside Parameters, each rule attribute sits inside its own object rather than a flat JSON property—meaning recursive flattening must inspect array elements before building column headers.',
      'Once flattened, those four array items become dedicated columns: AuditData.Parameters.Name, AuditData.Parameters.MoveToFolder, AuditData.Parameters.MarkAsRead, and AuditData.Parameters.StopProcessingRules—while AuditData.ClientIP normalizes to 185.220.101.45 for effortless IOC deduplication.'
    ],
    commandTitle: 'PowerShell Recursive Flattening Script (When Scripting Locally)',
    commandSample: '$rows = Import-Csv .\\PurviewExport.csv\n$flattened = foreach ($r in $rows) {\n  $ad = $r.AuditData | ConvertFrom-Json\n  $h = [ordered]@{ TimeUtc = $ad.CreationTime; Operation = $ad.Operation; User = $ad.UserId; ClientIP = ($ad.ClientIP -replace ":\\d+$","") }\n  if ($ad.Parameters) { foreach ($p in $ad.Parameters) { $h["Param_" + $p.Name] = $p.Value } }\n  if ($ad.ExtendedProperties) { foreach ($e in $ad.ExtendedProperties) { $h["Ext_" + $e.Name] = $e.Value } }\n  [PSCustomObject]$h\n}\n$flattened | Export-Csv .\\Flattened_UAL.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Flattened Output Table',
    commandOutputSample: 'TimeUtc              Operation     User                            ClientIP        Param_Name Param_MoveToFolder Param_MarkAsRead\n-------              ---------     ----                            --------        ---------- ------------------ ----------------\n2026-12-01T08:18:55Z New-InboxRule finance.director@contoso.invalid 185.220.101.45  ..         RSS Feeds          True',
    triageSteps: [
      'Export the target mailbox or tenant activity window from Microsoft Purview Audit Search or Search-UnifiedAuditLog using Export-Csv -NoTypeInformation so quotes remain RFC 4180 compliant.',
      'Open AuditVane and drag one or multiple CSV files directly onto the browser dropzone; verify the green 0 Bytes Uploaded indicator in the header.',
      'Inspect the KPI strip to confirm total events and total unique flattened AuditData keys discovered across your dataset.',
      'Click any triggered finding card (such as AV-001 or AV-003) or type a specific operation into the search box to isolate suspect records.',
      'Click any event row to open the Flattened AuditData Inspector modal showing every nested key/value alongside the raw JSON payload.',
      'Click Export Flattened CSV to save an Excel-safe spreadsheet where formula injection prefixes (=, +, -, @) are automatically neutralized.'
    ],
    verificationChecklist: [
      'Confirm row count in AuditVane matches the raw CSV line count (verifying no truncated rows or 50,000-row Purview ceiling cutoffs).',
      'Verify timestamps are sorted chronologically by AuditData.CreationTime (UTC) rather than browser-localized CreationDate strings.',
      'Confirm exported Flattened CSV opens cleanly in Excel without column misalignment or formula warnings.'
    ],
    pitfalls: [
      'A dangerous and frequently overlooked risk when opening raw or third-party flattened CSV files in Microsoft Excel is CSV Formula Injection (CWE-1236). Attackers routinely craft malicious inbox rule names, email subjects, or search queries starting with =, +, -, or @—if opened unescaped in Excel, spreadsheet formulas can execute unexpectedly.',
      'Additionally, never open a raw Purview CSV in Excel, edit a column, and hit Ctrl+S before running forensic scripts: Excel silently converts ISO-8601 UTC timestamps into regional MM/DD/YYYY strings and drops sub-second precision, breaking correlation against Entra ID logs.'
    ],
    faqs: [
      { q: 'Why does AuditData use double-double quotes in Purview CSV exports?', a: 'Under RFC 4180 CSV rules, literal double quotes inside a quoted string field must be escaped as "". Naive split-on-comma scripts break immediately on embedded commas and doubled quotes inside JSON.' },
      { q: 'Is it safe to upload M365 Unified Audit Logs to an online flattener?', a: 'Never upload corporate audit logs to server-backed websites because they expose employee UPNs, sensitive SharePoint file names, home IP addresses, and search terms. Use a 100% client-side browser tool like AuditVane or local PowerShell.' },
      { q: 'How does AuditVane flatten Name/Value arrays like Parameters?', a: 'When AuditVane encounters an array whose items all share Name and Value fields—common in Parameters, ExtendedProperties, and OperationProperties—it promotes each entry directly to a named dotted key such as AuditData.Parameters.MoveToFolder.' },
      { q: 'Can I merge multiple Purview CSV chunks at the same time?', a: 'Yes. Select or drag multiple CSV and Entra JSON files simultaneously onto AuditVane and they will be parsed, merged, and sorted chronologically in browser memory.' }
    ],
    relatedSlugs: [
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir',
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs'
    ]
  },
  {
    slug: 'search-unifiedauditlog-powershell-export-guide-for-incident-response',
    layoutVariant: 'playbook',
    title: 'Search-UnifiedAuditLog PowerShell Export Guide for Incident Response',
    description: 'Export complete, non-truncated Microsoft 365 Unified Audit Logs using Search-UnifiedAuditLog with SessionId pagination and large-tenant slicing.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Search-UnifiedAuditLog export',
    mitreId: 'T1530 / Collection',
    readTime: '11 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'To export complete Microsoft 365 audit logs without silent truncation, invoke Search-UnifiedAuditLog with -SessionCommand ReturnLargeSet, a unique -SessionId GUID per time slice, and -ResultSize 5000 inside a loop until zero rows return. Always subdivide StartDate and EndDate intervals if ResultCount approaches 50,000—the hard per-session limit.',
    intro: [
      'During an active Business Email Compromise or SharePoint data exfiltration incident, calling Search-UnifiedAuditLog with default parameters is one of the fastest ways to miss critical attacker evidence. Without explicit pagination flags, Exchange Online returns at most 100 records and silently drops every earlier or later event in that window.',
      'Even worse, Exchange Online enforces strict throttling and a hard 50,000-record cap per ReturnLargeSet session. Understanding how SessionId cursors, UTC date boundaries, and adaptive interval slicing work guarantees your incident response team captures a forensically complete timeline.'
    ],
    deepDive: [
      'Search-UnifiedAuditLog supports two session commands: ReturnNextPreviewPage and ReturnLargeSet. While ReturnNextPreviewPage sorts sequentially, it caps at 5,000 total records and can skip rows under concurrent cloud writes. ReturnLargeSet unlocks up to 50,000 records per SessionId by paging unordered shards from Exchange Online search indexes—meaning you must sort the final CSV chronologically by AuditData.CreationTime.',
      'In medium to large tenants (1,000+ users), running a blanket 30-day tenant query easily exceeds 50,000 SharePoint FileAccessed or Exchange MailItemsAccessed events within hours. Always scope incident exports first by suspected -UserIds or high-signal -RecordType filters, and check the ResultCount property on the very first batch returned.'
    ],
    scenario: [
      'An IR team responds to a suspected compromised HR account at a 3,500-employee firm. A junior admin runs a quick Search-UnifiedAuditLog query covering 14 days across the entire tenant without pagination, sees 100 rows, and concludes no InboxRule was created.',
      'A senior responder re-runs the collection scoped directly to -UserIds hr.lead@company.com with ReturnLargeSet and -ResultSize 5000, recovering 3,840 events—followed by a tenant-wide RecordType 1 (ExchangeAdmin) and RecordType 8 (AzureActiveDirectory) sweep split into 12-hour slices. Dropping all resulting CSVs into AuditVane instantly orders every slice chronologically and flags an UpdateInboxRules event hidden in the previously truncated batch.'
    ],
    fieldTable: [
      ['-SessionCommand ReturnLargeSet', 'Enables full paged retrieval up to 50,000 events', 'Omitting it caps output to 100–5,000 rows'],
      ['-ResultSize 5000', 'Maximum page size per PowerShell round-trip', 'Reduces API calls and throttling risk vs. default 100'],
      ['-SessionId <GUID>', 'Tracks server-side search cursor across loop iterations', 'Must be fresh GUID per time window/query'],
      ['ResultIndex / ResultCount', 'Current page offset and estimated total matching events', 'If ResultCount == 50000, slice time range smaller'],
      ['-Formatted', 'Applies human formatting (do NOT use for exports)', 'Can alter AuditData JSON—omit for raw exports'],
      ['-RecordType / -Operations', 'Server-side filter shrinking massive tenant pulls', 'Ideal for targeted ExchangeAdmin or OAuth sweeps']
    ],
    comparisonTitle: 'Purview Extraction Methods Compared',
    comparisonHeaders: ['Method', 'Max Rows per Job', 'Best Use Case in DFIR'],
    comparisonRows: [
      ['Purview Audit Web UI', '50,000 rows per search job', 'Ad-hoc single-user review when UI export suffices'],
      ['Search-UnifiedAuditLog (No Session)', '100 rows default (5,000 max)', 'Quick smoke check only—never use for evidence'],
      ['Search-UnifiedAuditLog (ReturnLargeSet)', '50,000 per SessionId (loopable by time slice)', 'Fastest scriptable PowerShell export per user/window'],
      ['Microsoft Graph auditLogQuery API', 'Millions of rows (async paged job)', 'Large multi-week full-tenant forensic acquisitions']
    ],
    jsonTitle: 'Sample Metadata Columns Returned by Search-UnifiedAuditLog',
    jsonSample: '{\n  "RecordType": 2,\n  "CreationDate": "2026-12-01T08:16:40Z",\n  "UserIds": "finance.director@contoso-demo.invalid",\n  "Operations": "MailItemsAccessed",\n  "ResultIndex": 4995,\n  "ResultCount": 14820,\n  "AuditData": "{...escaped JSON string...}"\n}',
    jsonWalkthrough: [
      'Pay close attention to ResultIndex and ResultCount on every returned batch object. When ResultCount is 14,820 (safely under 50,000), looping ReturnLargeSet with the same SessionId retrieves all 14,820 records cleanly across three pages of 5,000.',
      'If ResultCount ever reads 50,000, Exchange Online hit its ceiling and discarded everything beyond 50,000—making narrower time slices mandatory.'
    ],
    commandTitle: 'Production-Ready Paginated Search-UnifiedAuditLog Export Script',
    commandSample: 'Connect-ExchangeOnline -ShowBanner:$false\n$start = (Get-Date).ToUniversalTime().AddDays(-14)\n$end   = (Get-Date).ToUniversalTime()\n$sid   = [guid]::NewGuid().ToString()\n$all   = [System.Collections.Generic.List[object]]::new()\ndo {\n  $batch = Search-UnifiedAuditLog -StartDate $start -EndDate $end -UserIds "victim@domain.com" -SessionId $sid -SessionCommand ReturnLargeSet -ResultSize 5000\n  if ($batch) {\n    if ($all.Count -eq 0 -and $batch[0].ResultCount -ge 50000) { Write-Warning "Hit 50,000 ceiling! Narrow time slice." }\n    $all.AddRange($batch)\n  }\n} while ($batch.Count -gt 0)\n$all | Export-Csv .\\Victim_UAL_14d.csv -NoTypeInformation -Encoding utf8',
    commandOutputTitle: 'Sample Console Progress & Verification Check',
    commandOutputSample: 'WARNING: (only shown if ResultCount >= 50000)\nTotal rows exported: 14,820 | Unique RecordIds: 14,820\nReady to drop Victim_UAL_14d.csv into AuditVane.',
    triageSteps: [
      'Install and connect with ExchangeOnlineManagement v3+ using an account assigned View-Only Audit Logs or Audit Logs.',
      'Always convert StartDate and EndDate explicitly to UTC (.ToUniversalTime()) so local workstation timezones never skew boundaries.',
      'Use a fresh [guid]::NewGuid().ToString() for every distinct query or time chunk.',
      'Check $batch[0].ResultCount immediately; if it equals 50,000, halve your time window and re-run.',
      'Export with -NoTypeInformation -Encoding utf8 and deduplicate on Identity/RecordId if overlapping slices were used.',
      'Drop the exported CSV files into AuditVane to sort chronologically, flatten AuditData, and evaluate all 12 BEC/AiTM rules.'
    ],
    verificationChecklist: [
      'Verify exported CSV contains a RecordId/Identity count matching ResultCount from the first batch.',
      'Check earliest and latest AuditData.CreationTime values in AuditVane to confirm full date coverage without mid-day drops.',
      'Store raw unmodified CSVs in read-only forensic evidence storage before any analyst filtering.'
    ],
    pitfalls: [
      'Reusing the same -SessionId GUID after changing -StartDate or -UserIds causes Exchange Online to silently return stale cached results from the previous query. Always generate a brand-new GUID for every query iteration.',
      'Do not omit -NoTypeInformation in Windows PowerShell 5.1; otherwise Export-Csv writes a #TYPE header on line 1 that breaks standard CSV parsers.'
    ],
    faqs: [
      { q: 'Why did my Search-UnifiedAuditLog loop stop at 50,000 rows?', a: 'Exchange Online enforces a hard 50,000-record ceiling per SessionId. Reduce StartDate/EndDate into 2-hour or 6-hour increments or filter specifically by UserIds or Operations.' },
      { q: 'Should I use Microsoft Graph auditLogQuery instead of PowerShell?', a: 'Yes, for huge enterprise-wide pulls exceeding 50,000 rows per hour, the Microsoft Graph security/auditLog/queries async API avoids the 50k session ceiling—while Search-UnifiedAuditLog remains fastest for targeted user investigations.' },
      { q: 'Why are ReturnLargeSet rows out of chronological order?', a: 'ReturnLargeSet streams pages directly from multiple backend search partitions for speed. AuditVane automatically re-sorts all rows ascending by UTC CreationTime on import.' },
      { q: 'Can AuditVane handle multiple time-sliced CSV exports at once?', a: 'Yes—drag all hourly or daily CSV files onto AuditVane together to build one unified timeline.' }
    ],
    relatedSlugs: [
      'exporting-m365-unified-audit-logs-when-purview-ui-hits-50000-row-limit',
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'm365-ual-timestamps-utc-conversion-and-clock-skew-in-dfir'
    ]
  },
  {
    slug: 'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained',
    layoutVariant: 'reference',
    title: 'MailItemsAccessed Forensic Analysis: Bind vs. Sync Access Types Explained',
    description: 'Understand Microsoft Purview MailItemsAccessed telemetry, Bind vs Sync operations, throttling thresholds, and how to prove whether an attacker read emails.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'MailItemsAccessed forensic analysis',
    mitreId: 'T1114.002',
    readTime: '11 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'MailItemsAccessed is Microsoft 365’s authoritative audit event for determining whether an intruder viewed or synchronized emails. Bind records log specific InternetMessageIds opened via OWA, EWS, or Graph API, whereas Sync captures folder-level client synchronization—and if over 1,000 Bind events occur in 24 hours, Exchange flags IsThrottled=True and temporarily pauses granular logging.',
    intro: [
      'When an organization suffers an email compromise, executives, legal counsel, and cyber insurers immediately ask one critical breach-notification question: did the attacker simply use the inbox to send phishing links, or did they open and read confidential contracts, HR files, or customer PII?',
      'Before MailItemsAccessed was introduced into Purview Audit, defenders often had to assume worst-case total mailbox exposure. Today, decoding MailItemsAccessed inside AuditData provides granular, message-level evidence proving exactly which InternetMessageIds were touched—provided you understand Bind vs. Sync mechanics and Microsoft’s 24-hour throttling cap.'
    ],
    deepDive: [
      'Inside MailItemsAccessed AuditData JSON, OperationProperties specifies MailAccessType as either Bind or Sync. A Bind event fires when a client requests a specific email body or attachment (common in Outlook on the Web, mobile apps, EWS, and Graph REST scraping), embedding an array of Folders and FolderItems containing individual InternetMessageId strings.',
      'By contrast, Sync fires when desktop Outlook (Cached Exchange Mode), Apple Mail, or IMAP clients synchronize an entire folder state—recording the folder path and timestamp without enumerating every single message inside. Crucially, if a mailbox exceeds 1,000 Bind accesses within 24 hours, Exchange sets IsThrottled=True and suspends detailed Bind logging for that mailbox for the remainder of the 24-hour window to protect service performance.'
    ],
    scenario: [
      'During an incident affecting a healthcare finance director, investigators correlate an Evilginx AiTM sign-in from IP 185.220.101.45 at 08:12 UTC with Purview MailItemsAccessed records at 08:16 UTC. Inspecting AuditData in AuditVane shows MailAccessType=Bind tied to ClientInfoString="Client=REST;Client=Microsoft.Exchange.WebServices" and six specific InternetMessageIds inside \\Inbox and \\Sent Items.',
      'Resolving those six InternetMessageIds via eDiscovery confirms the attacker opened two vendor ACH instructions and one tax invoice—but never touched the separate \\Patient-Billing subfolder or exceeded the 1,000-item throttle—giving legal counsel defensible forensic scope instead of declaring a full-mailbox HIPAA breach.'
    ],
    fieldTable: [
      ['OperationProperties.MailAccessType = Bind', 'Single item opened/fetched by browser, REST, or EWS', 'Includes Folders[].FolderItems[].InternetMessageId'],
      ['OperationProperties.MailAccessType = Sync', 'Client synchronized folder state (OST/IMAP)', 'Proves folder sync occurred at ClientIP without item list'],
      ['OperationProperties.IsThrottled = True', 'Mailbox exceeded 1,000 Bind accesses in 24h', 'Warning: subsequent reads hidden until 24h reset'],
      ['ClientInfoString', 'Protocol/API string accessing Exchange', 'Look for REST, EWS, Microsoft.Graph vs. MacOutlook'],
      ['AppAccessContext.ClientAppId', 'OAuth App GUID making Graph/REST call', 'Identifies illicit third-party OAuth apps scraping mail'],
      ['SessionId / CorrelationId', 'Links mailbox reads back to Entra login', 'Proves stolen token replay even across IP hops']
    ],
    comparisonTitle: 'Bind vs. Sync vs. Throttled Telemetry Behavior',
    comparisonHeaders: ['Access State', 'Granularity Logged', 'Forensic Breach-Notification Impact'],
    comparisonRows: [
      ['Bind (IsThrottled = False)', 'Lists exact InternetMessageIds & Folder Path', 'Proves precisely which individual messages were accessed'],
      ['Sync', 'Logs folder-level synchronization & ClientIP', 'Assume every message inside the synced folder was exposed'],
      ['Bind (IsThrottled = True)', 'Item logging paused after 1,000 Binds / 24h', 'Assume full-mailbox exposure after throttle timestamp']
    ],
    jsonTitle: 'MailItemsAccessed AuditData Payload with Bind & FolderItems',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:16:40Z",\n  "Operation": "MailItemsAccessed",\n  "RecordType": 15,\n  "UserId": "cfo@contoso-demo.invalid",\n  "ClientIPAddress": "185.220.101.45",\n  "ClientInfoString": "Client=REST;Client=Microsoft.Exchange.WebServices",\n  "SessionId": "d91c4e12-8b30-4f88-a2b1-901234abcdef",\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Bind" },\n    { "Name": "IsThrottled", "Value": "False" }\n  ],\n  "Folders": [{ "Path": "\\\\Inbox", "FolderItems": [{ "InternetMessageId": "<wire-req-882@bank.invalid>" }] }]\n}',
    jsonWalkthrough: [
      'Look at three elements together in this JSON: ClientIPAddress confirms external proxy origin, OperationProperties confirms non-throttled Bind access, and Folders[0].FolderItems gives the exact InternetMessageId (<wire-req-882@bank.invalid>) you can pass straight to eDiscovery or Get-MessageTrace.',
      'Also note SessionId—searching that GUID inside AuditVane across merged Entra Sign-In JSON links this EWS read straight back to the compromised login.'
    ],
    commandTitle: 'Extract All MailItemsAccessed Events & InternetMessageIds via PowerShell',
    commandSample: '$events = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -UserIds "cfo@domain.com" -Operations MailItemsAccessed -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000\n$events | ForEach-Object {\n  $ad = $_.AuditData | ConvertFrom-Json\n  [PSCustomObject]@{\n    Time = $ad.CreationTime; IP = $ad.ClientIPAddress; Client = $ad.ClientInfoString;\n    Throttled = ($ad.OperationProperties | Where-Object Name -eq "IsThrottled").Value;\n    MsgIds = ($ad.Folders.FolderItems.InternetMessageId) -join "; "\n  }\n} | Format-Table -AutoSize',
    commandOutputTitle: 'Sample Extracted MailItemsAccessed Summary',
    commandOutputSample: 'Time                 IP             Client                                    Throttled MsgIds\n----                 --             ------                                    --------- ------\n2026-12-01T08:16:40Z 185.220.101.45 Client=REST;Client=Microsoft.Exchange...  False     <wire-req-882@bank.invalid>',
    triageSteps: [
      'Confirm mailbox auditing is active across your tenant (Get-Mailbox -ResultSize Unlimited | Where AuditEnabled -eq $false) and check AuditOwner includes MailItemsAccessed.',
      'Export the compromised user’s UAL CSV and drop it into AuditVane alongside Entra Sign-In JSON.',
      'Filter AuditVane for Operation = MailItemsAccessed and isolate rows matching attacker ClientIP, SessionId, or unfamiliar ClientInfoString.',
      'Check AuditData.OperationProperties.IsThrottled on every row; if True, escalate scope to full-mailbox exposure from that point forward.',
      'Collect all InternetMessageId values from Bind items and look up their subjects/attachments inside Purview eDiscovery Content Search.',
      'Audit AppAccessContext.ClientAppId to verify no illicit OAuth app continued reading messages via Graph API after password reset.'
    ],
    verificationChecklist: [
      'All MailItemsAccessed events during the attacker SessionId window accounted for and cross-checked.',
      'Any IsThrottled=True window flagged clearly in legal/compliance scope documentation.',
      'ClientAppId permissions audited and unauthorized tokens revoked.'
    ],
    pitfalls: [
      'A classic misconception is thinking MailItemsAccessed always requires E5 / Audit Premium. While Microsoft initially tied MailItemsAccessed to Advanced Auditing, modern E3/Business Premium tenants also receive MailItemsAccessed under Purview Audit Standard (180-day retention)—yet legacy mailboxes created years ago can still have AuditOwner missing MailItemsAccessed unless updated.',
      'Also watch out for legitimate internal security tools (like email DLP scanners or third-party backup connectors) generating high-volume Bind traffic and exhausting the 1,000/day throttle limit on executive mailboxes.'
    ],
    faqs: [
      { q: 'Does Outlook desktop preview pane trigger a Bind event?', a: 'When Outlook desktop runs in Cached Exchange Mode, it primarily emits Sync events during folder sync; OWA, mobile apps, EWS, and Graph REST reads emit Bind events.' },
      { q: 'What happens when IsThrottled becomes True?', a: 'Once a mailbox hits 1,000 Bind accesses in 24 hours, Exchange logs IsThrottled=True on the boundary event and suppresses further MailItemsAccessed Bind logs for that mailbox until 24 hours elapse.' },
      { q: 'Can I filter MailItemsAccessed by InternetMessageId inside AuditVane?', a: 'Yes. AuditVane flattens nested Folders and FolderItems keys into searchable fields and shows the full message array inside the Event Inspector modal.' },
      { q: 'What if an attacker used IMAP instead of OWA?', a: 'IMAP downloads typically register as Sync events or legacy IMAP4 sign-ins (flagged by AuditVane rule AV-002), indicating bulk mailbox folder exposure.' }
    ],
    relatedSlugs: [
      'clientinfostring-values-in-exchange-online-audit-logs-explained',
      'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
      'searchqueryinitiatedexchange-spotting-attacker-mailbox-keyword-searches'
    ]
  },
  {
    slug: 'microsoft-365-audit-log-retention-periods-standard-vs-premium',
    layoutVariant: 'reference',
    title: 'Microsoft 365 Audit Log Retention Periods: Standard (180 Days) vs. Purview Premium',
    description: 'Reference guide for Microsoft Purview Audit Standard 180-day retention vs Audit Premium 1-year and 10-year retention across Exchange, Entra, and SharePoint.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Microsoft 365 audit log retention',
    mitreId: 'T1562.008',
    readTime: '9 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'Microsoft Purview Audit (Standard) retains Unified Audit Log records for 180 days, while Purview Audit (Premium) retains core Exchange, SharePoint, OneDrive, and Entra audit records for 1 year by default and up to 10 years with an add-on license. Crucially, Entra ID Sign-In logs expire after just 30 days on P1/P2 (7 days on Entra Free) unless archived externally.',
    intro: [
      'Nothing derails a breach investigation faster than discovering critical login telemetry vanished two weeks ago due to silent rolling retention cutoffs. Microsoft 365 stores security evidence across multiple independent pipelines—each governed by completely different licensing tiers and expiration windows.',
      'Defenders investigating long-dwell intrusions (such as quiet forwarding rules planted 60 or 120 days prior to a wire fraud attempt) need an exact map of which artifact survives where, so Day-1 forensic collection prioritizes the shortest-lived logs first.'
    ],
    deepDive: [
      'Microsoft increased Purview Audit (Standard) retention from 90 days to 180 days globally in late 2023—covering Exchange, SharePoint, OneDrive, Teams, and Entra directory audit logs inside Unified Audit Logs. Organizations licensed for E5 or Purview Audit (Premium) automatically receive a default 1-year retention policy for core workloads and can assign custom policies up to 10 years with the 10-Year Audit Log Retention add-on.',
      'However, Entra ID’s dedicated Sign-In Logs blade (Interactive, Non-Interactive, Service Principal) is NOT governed by Purview Audit retention. Entra Sign-In logs purge strictly at 30 days (Entra ID P1/P2) or 7 days (Entra ID Free). When probing logins older than 30 days without a SIEM, Purview UAL UserLoggedIn and UserLoginFailed events become your primary fallback evidence.'
    ],
    scenario: [
      'A mid-market manufacturer discovers on December 1 that a vendor payment was diverted in mid-October (48 days earlier). Opening the Entra ID Sign-In logs blade shows records only back to November 1—everything from October has already rolled off the 30-day Entra window.',
      'Rather than declaring the root cause unknowable, the analyst exports 180 days of Purview Unified Audit Logs via Search-UnifiedAuditLog for the affected finance account. Loading the CSV into AuditVane surfaces UserLoggedIn (RecordType 15) and New-InboxRule events from October 14 complete with ClientIP and ExtendedProperties.UserAgent—recovering the exact attacker entry point.'
    ],
    fieldTable: [
      ['Purview Audit (Standard)', '180 days rolling retention', 'E3 / Business Standard / Business Premium'],
      ['Purview Audit (Premium)', '1 year default (10 years w/ add-on)', 'Microsoft 365 E5 or Audit Premium add-on'],
      ['Entra ID Sign-In Logs', '30 days (7 days on Entra Free)', 'Stream Diagnostic Settings to Log Analytics/Storage'],
      ['Entra Directory Audit Logs', '30 days in Entra blade (180d in Purview UAL)', 'Always check Purview UAL RecordType 8 beyond 30d'],
      ['Exchange Message Trace', '10 days live / 90 days historical downloadable CSV', 'Historical trace queued async via Exchange Admin'],
      ['Exchange Recoverable Items', '14 days default (configurable up to 30 days)', 'Preserves Soft/HardDeleted emails unless Litigation Hold set']
    ],
    comparisonTitle: 'Microsoft 365 Forensic Log Retention Comparison Matrix',
    comparisonHeaders: ['Log Source', 'Default Window', 'Extended Option & Fallback Source'],
    comparisonRows: [
      ['Entra Interactive & Non-Interactive Sign-Ins', '30 days (P1/P2) / 7 days (Free)', 'Sentinel / Log Analytics / Blob Archive; fallback: UAL UserLoggedIn (180d)'],
      ['Purview Unified Audit Log (UAL)', '180 days (Standard)', '1 year (E5/Audit Premium) or 10 years (Add-on)'],
      ['Exchange Message Trace', '10 days instant / 90 days Extended', 'Export CSV before day 90; archive SMTP logs to SIEM'],
      ['Deleted Mailbox Items (Single Item Recovery)', '14 days default', 'Raise RetainDeletedItemsFor to 30 days or enable Litigation Hold']
    ],
    jsonTitle: 'Purview UserLoggedIn Event Surviving Beyond Entra 30-Day Cutoff',
    jsonSample: '{\n  "CreationTime": "2026-10-14T11:22:08Z",\n  "RecordType": 15,\n  "Workload": "AzureActiveDirectory",\n  "Operation": "UserLoggedIn",\n  "ResultStatus": "Success",\n  "UserId": "ap@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "ExtendedProperties": [\n    { "Name": "RequestType", "Value": "OAuth2:Token" },\n    { "Name": "UserAgent", "Value": "axios/1.7.7" }\n  ]\n}',
    jsonWalkthrough: [
      'Even 48 days after the intrusion—long after Entra Sign-In JSON expired—this Purview UAL record preserves CreationTime, ClientIP, ResultStatus, and UserAgent inside ExtendedProperties.',
      'AuditVane normalizes RecordType 15 UserLoggedIn records seamlessly alongside newer Entra JSON exports so multi-month investigations stay unified.'
    ],
    commandTitle: 'Check Active Retention Policies & Mailbox Deletion Retention',
    commandSample: 'Get-AdminAuditLogConfig | Format-List UnifiedAuditLogIngestionEnabled\nGet-UnifiedAuditLogRetentionPolicy | Format-Table Name, RecordTypes, Operations, RetentionDuration, Priority\nGet-Mailbox -ResultSize Unlimited | Select-Object UserPrincipalName, RetainDeletedItemsFor, SingleItemRecoveryEnabled, LitigationHoldEnabled',
    commandOutputTitle: 'Sample Retention Policy Inspection Output',
    commandOutputSample: 'Name                  RecordTypes             RetentionDuration Priority\n----                  -----------             ----------------- --------\nDefault-Audit-Policy  Exchange,AzureAD,SharePoint SixMonths        10000',
    triageSteps: [
      'On Day 1 of any suspected compromise, export Entra Sign-In JSON logs and Extended Message Trace CSVs immediately—both expire fastest (30 and 90 days).',
      'Check whether the tenant holds E3 (180-day UAL) or E5/Audit Premium (1-year/10-year UAL) using Get-UnifiedAuditLogRetentionPolicy.',
      'For compromises older than 30 days, extract UserLoggedIn and UserLoginFailed operations from Purview UAL via Search-UnifiedAuditLog.',
      'Raise RetainDeletedItemsFor to 30 days across sensitive finance/executive mailboxes to protect deleted email evidence.',
      'Configure Entra ID Diagnostic Settings to stream SigninLogs, AADNonInteractiveUserSignInLogs, and AuditLogs to Log Analytics or immutable Azure Storage for future incidents.',
      'Drop preserved CSV/JSON snapshots into AuditVane locally whenever revisiting historical case evidence.'
    ],
    verificationChecklist: [
      'Entra Sign-In logs exported locally before the 30-day rolling expiration window passes.',
      'Extended Message Trace queued for up to 90 days on compromised senders.',
      'Diagnostic Settings verified streaming Entra + OfficeActivity logs to long-term storage.'
    ],
    pitfalls: [
      'Upgrading a tenant to Microsoft 365 E5 or creating a 1-year Purview Retention Policy does NOT magically restore events that already aged past 180 days prior to the policy change. Retention clocks only apply forward from policy activation.',
      'Another common surprise: non-interactive sign-ins and Risk Detections in Entra ID also follow the 30-day window (or shorter on Free tier), even if Purview UAL holds 180 days of UserLoggedIn events.'
    ],
    faqs: [
      { q: 'Why did my Entra ID Sign-In logs stop showing data 31 days ago?', a: 'Entra ID Sign-In Logs retain 30 days on Entra P1/P2 (and only 7 days on Entra Free). Export them on Day 1 or check Purview UAL UserLoggedIn events up to 180 days back.' },
      { q: 'How long are Purview Unified Audit Logs kept on Business Premium or E3?', a: 'Purview Audit (Standard)—included in E3, E1, and Business Standard/Premium—retains logs for 180 days.' },
      { q: 'Does Purview Audit Premium extend Entra Sign-In blade retention?', a: 'No! Audit Premium extends Purview Unified Audit Log retention to 1 year (or 10 years with add-on), whereas the Entra Sign-In blade still requires Azure Monitor Diagnostic Settings for >30-day archiving.' },
      { q: 'Does AuditVane retain any logs I inspect past Microsoft’s window?', a: 'No. AuditVane stores zero logs on any server; keep raw exported CSV/JSON files safely in your own encrypted evidence vault.' }
    ],
    relatedSlugs: [
      'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations',
      'search-unifiedauditlog-powershell-export-guide-for-incident-response'
    ]
  },
  {
    slug: 'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
    layoutVariant: 'hunting',
    title: 'How to Check If Unified Audit Logging Was Disabled or Tampered With in M365',
    description: 'Detect adversary defense evasion in Microsoft 365 by hunting Set-AdminAuditLogConfig, mailbox AuditBypassAssociation, and missing audit gaps.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'check if unified audit logging disabled',
    mitreId: 'T1562.008',
    readTime: '9 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Adversaries holding compromised Exchange or Global Admin access blind defenders by running Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $false or exempting specific mailboxes with Set-MailboxAuditBypassAssociation -AuditBypassEnabled $true. AuditVane rule AV-012 immediately flags Set-AdminAuditLogConfig, Remove-MailboxSearch, and HardDelete tampering.',
    intro: [
      'Cloud defense evasion (MITRE ATT&CK T1562.008) is rare compared to everyday BEC phishing, yet when it strikes, it signals a sophisticated intruder or insider deliberately trying to erase forensic footprints before pivoting across mailboxes or eDiscovery.',
      'Even if an attacker pauses tenant-wide auditing, Exchange Online logs the cmdlet that disabled ingestion right before the telemetry stream shuts off—and parallel independent channels like Entra ID Sign-In logs and Exchange Message Trace continue recording untouched.'
    ],
    deepDive: [
      'Beyond toggling tenant-wide ingestion via Set-AdminAuditLogConfig, stealthier attackers leave global logging turned on so SIEM health monitors look normal while quietly disabling auditing on a single target executive mailbox using Set-Mailbox -AuditEnabled $false or Set-MailboxAuditBypassAssociation -AuditBypassEnabled $true.',
      'Another tampering technique involves purging Exchange search history (Remove-MailboxSearch) or lowering mailbox AuditLogAgeLimit to zero. Verifying both tenant-wide config AND per-mailbox audit flags ensures no silent blind spot survives containment.'
    ],
    scenario: [
      'During an insider-threat investigation involving a departing IT administrator, Purview UAL exports show normal activity up until Tuesday at 16:04 UTC—followed by complete silence on the CEO’s mailbox despite confirmed emails being sent.',
      'Checking AuditVane AV-012 findings reveals Set-MailboxAuditBypassAssociation executed by the IT admin at 16:03 UTC targeting the CEO’s identity, while Entra Sign-In logs and Exchange Message Trace remained fully intact and proved unauthorized reads and forwards.'
    ],
    fieldTable: [
      ['Set-AdminAuditLogConfig', 'Modified tenant-wide UAL ingestion setting', 'UnifiedAuditLogIngestionEnabled = False'],
      ['Set-MailboxAuditBypassAssociation', 'Exempted specific user/admin from mailbox auditing', 'AuditBypassEnabled = True'],
      ['Set-Mailbox (AuditEnabled)', 'Disabled auditing on one specific mailbox', 'AuditEnabled = False or AuditLogAgeLimit = 0'],
      ['Remove-MailboxSearch', 'Deleted existing compliance/eDiscovery search', 'Hiding investigation or prior exports'],
      ['Set-OrganizationConfig', 'Tenant-level Exchange setting modified', 'Inspect Parameters for audit overrides'],
      ['HardDelete bursts', 'Purged emails past Deleted Items', 'Anti-forensic cleanup of Sent Items lures']
    ],
    commandTitle: 'Audit Tenant Ingestion State, Mailbox Bypasses & Tampering in PowerShell',
    commandSample: 'Connect-ExchangeOnline\nGet-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled\nGet-MailboxAuditBypassAssociation -ResultSize Unlimited | Where-Object { $_.AuditBypassEnabled -eq $true } | Select-Object Identity, AuditBypassEnabled\nGet-Mailbox -ResultSize Unlimited | Where-Object { $_.AuditEnabled -eq $false -or $_.AuditLogAgeLimit -lt 90 } | Select-Object UserPrincipalName, AuditEnabled, AuditLogAgeLimit',
    commandOutputTitle: 'Sample Tampering Sweep Output',
    commandOutputSample: 'UnifiedAuditLogIngestionEnabled : True\n\nIdentity               AuditBypassEnabled\n--------               ------------------\nsvc-legacylinker       True  <-- VERIFY IMMEDIATELY',
    comparisonTitle: 'What Remains Logged Even If Purview UAL Is Disabled',
    comparisonHeaders: ['Telemetry Pipeline', 'Affected by Set-AdminAuditLogConfig?', 'Forensic Fallback Value'],
    comparisonRows: [
      ['Purview Exchange/SharePoint UAL', 'Yes — halts after propagation delay (~60m)', 'Blind window until re-enabled'],
      ['Entra ID Sign-In Logs', 'No — completely independent identity plane', 'Preserves all logins, IPs, UserAgents, MFA/CA verdicts'],
      ['Entra Directory Audit Logs (Blade)', 'No — Entra portal logs survive 30 days', 'Preserves role grants, OAuth consents, password resets'],
      ['Exchange Message Trace', 'No — transport pipeline logs independently', 'Proves external senders, subjects, and recipients (90d)']
    ],
    jsonTitle: 'Set-AdminAuditLogConfig Tampering Event in Purview UAL',
    jsonSample: '{\n  "CreationTime": "2026-12-01T16:03:22Z",\n  "Operation": "Set-AdminAuditLogConfig",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "Parameters": [\n    { "Name": "UnifiedAuditLogIngestionEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice the Parameters array explicitly captures UnifiedAuditLogIngestionEnabled = False along with the initiating administrator UserId and ClientIP.',
      'AuditVane rule AV-012 flags Set-AdminAuditLogConfig automatically regardless of parameter order so any tenant audit toggle rises straight to the top of your triage list.'
    ],
    triageSteps: [
      'Run Get-AdminAuditLogConfig immediately to confirm UnifiedAuditLogIngestionEnabled is True.',
      'Sweep all mailboxes for AuditEnabled=$false or AuditBypassEnabled=$true via PowerShell.',
      'Load available Purview UAL CSVs into AuditVane and check AV-012 findings for Set-AdminAuditLogConfig, Remove-MailboxSearch, and HardDelete.',
      'If a blind gap exists in UAL, immediately export Entra ID Sign-In JSON, Entra Directory Audit JSON, and Exchange Extended Message Trace before they expire.',
      'Re-enable ingestion (`Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true`) and strip unauthorized AuditBypass associations.',
      'Investigate the admin account that triggered the change for AiTM compromise or insider misconduct.'
    ],
    verificationChecklist: [
      'UnifiedAuditLogIngestionEnabled confirmed True across the tenant.',
      'Zero unauthorized accounts listed under Get-MailboxAuditBypassAssociation.',
      'Parallel Entra Sign-In and Message Trace logs collected for any identified UAL gap.'
    ],
    pitfalls: [
      'Legacy Exchange migration tools or third-party backup appliances sometimes legitimately enable AuditBypassEnabled on a single dedicated service account. Never whitelist those accounts blindly—verify whether the bypassed account is a human user or shared mailbox.',
      'Remember that disabling Unified Audit Logging takes up to ~60 minutes to propagate across Exchange Online backend shards, and re-enabling it never backfills missed events.'
    ],
    faqs: [
      { q: 'Does disabling Unified Audit Logging stop Entra ID Sign-In logs?', a: 'No. Entra ID Sign-In and Entra Directory Audit logs run on an independent identity plane unaffected by Exchange AdminAuditLogConfig.' },
      { q: 'Can attackers hide one mailbox without turning off tenant auditing?', a: 'Yes, via Set-Mailbox -AuditEnabled $false or Set-MailboxAuditBypassAssociation -AuditBypassEnabled $true.' },
      { q: 'Does AuditVane alert on audit tampering automatically?', a: 'Yes, rule AV-012 flags Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, and HardDelete events.' },
      { q: 'Can standard users run Set-AdminAuditLogConfig?', a: 'No—only Organization Management or Audit Logs administrators can alter tenant audit settings, making any unexpected AV-012 hit an admin-level incident.' }
    ],
    relatedSlugs: [
      'investigating-softdelete-and-harddelete-mailbox-tampering-events',
      'investigating-microsoft-365-ediscovery-and-compliance-search-abuse',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'understanding-recordtype-numbers-in-m365-unified-audit-log',
    layoutVariant: 'reference',
    title: 'Understanding RecordType Numbers in Microsoft 365 Unified Audit Logs',
    description: 'Complete cheat sheet mapping Microsoft Purview RecordType integers (1, 2, 4, 6, 8, 9, 14, 15, 25, 50) to workloads for faster DFIR triage.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'RecordType numbers M365 unified audit log',
    mitreId: 'All Cloud Tactics',
    readTime: '9 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'The RecordType integer in Microsoft 365 Unified Audit Log CSV exports identifies the exact cloud workload and AuditData schema—for example, 1 is ExchangeAdmin, 2 is ExchangeItem, 3 is ExchangeItemGroup, 6 is SharePointFileOperation, 8 is AzureActiveDirectory, 9 is AccountLogon, 14 is SharePointSharingOperation, 15 is ExchangeItemAggregated, 25 is MicrosoftTeams, and 50 is ComplianceSearch.',
    intro: [
      'When opening a raw Purview CSV export for the first time, the third column—RecordType—contains mysterious integers like 1, 2, 6, 8, 15, or 50 instead of readable service names. Unless you keep Microsoft’s enumeration memorized, filtering millions of tenant events or scoping targeted Search-UnifiedAuditLog extractions becomes slow trial and error.',
      'Knowing which RecordType values map to Exchange rules, Entra directory modifications, SharePoint downloads, and eDiscovery searches lets incident responders shrink noisy multi-gigabyte exports down to high-signal forensic subsets in seconds.'
    ],
    deepDive: [
      'Passing explicit -RecordType enum names into Search-UnifiedAuditLog executes server-side filtering before records ever hit the 50,000-row return cap. For instance, filtering strictly on ExchangeAdmin (1) and AzureActiveDirectory (8) pulls every inbox rule, transport rule, MFA change, role escalation, and OAuth consent across an entire tenant while skipping millions of noisy SharePoint FileAccessed events.',
      'AuditVane maps over 20 Purview RecordType integers automatically during log normalization so the Workload column always shows readable names like ExchangeAdmin, SharePointFileOperation, or ComplianceSearch even when the raw JSON omits Workload.'
    ],
    scenario: [
      'A SOC responder needs to check whether any of 2,000 employees received a stealth Inbox Rule or granted an illicit OAuth app consent over the last 30 days. Pulling ALL Purview events across 2,000 users would exceed 800,000 noisy SharePoint and Teams events.',
      'Instead, the responder scopes two rapid Search-UnifiedAuditLog passes: one with -RecordType ExchangeAdmin (1) and one with -RecordType AzureActiveDirectory (8)—yielding just 1,900 focused administrative and identity events. Dropping both CSVs into AuditVane immediately resolves every RecordType label and triggers AV-001, AV-004, and AV-005 in under half a second.'
    ],
    comparisonTitle: 'High-Priority Purview RecordType Reference Table',
    comparisonHeaders: ['RecordType Integer & Name', 'Primary Operations Covered', 'DFIR Investigation Priority'],
    comparisonRows: [
      ['1 · ExchangeAdmin', 'New-InboxRule, Set-Mailbox, New-TransportRule, Set-AdminAuditLogConfig', 'Critical — BEC rules, forwarding & audit tampering'],
      ['2 / 3 · ExchangeItem / Group', 'Send, SendAs, SoftDelete, HardDelete, SearchQueryInitiatedExchange', 'High — Phishing sent items & anti-forensic purges'],
      ['6 · SharePointFileOperation', 'FileDownloaded, FileSyncDownloadedFull, FileAccessed, FileUploaded', 'High — Data exfiltration & OneDrive syncing'],
      ['8 / 9 · AzureActiveDirectory', 'Consent to application, Add member to role, Security Info, UserLoginFailed', 'Critical — OAuth apps, MFA, roles & logins'],
      ['14 · SharePointSharingOperation', 'AnonymousLinkCreated, AnonymousLinkUsed, AddedToSecureLink', 'High — Public/external link exfiltration'],
      ['15 · ExchangeItemAggregated', 'MailItemsAccessed (Bind/Sync), UserLoggedIn', 'Critical — Proof of email reads & 180d fallback logins'],
      ['25 · MicrosoftTeams', 'ChatCreated, MemberAdded, AppInstalled, TeamsSessionStarted', 'Medium/High — External Teams vishing & bots'],
      ['50 · ComplianceSearch', 'New-ComplianceSearch, New-ComplianceSearchAction, Remove-MailboxSearch', 'High — Tenant-wide eDiscovery PST exports']
    ],
    fieldTable: [
      ['RecordType = 1', 'ExchangeAdmin PowerShell/cmdlet log', 'Watch Parameters array for rules & forwarding'],
      ['RecordType = 6', 'SharePoint/OneDrive file operations', 'Inspect SourceFileName, SiteUrl, UserAgent'],
      ['RecordType = 8', 'Entra ID Directory & App changes', 'Watch ModifiedProperties for Role/Scope'],
      ['RecordType = 14', 'SharePoint/OneDrive external sharing', 'Inspect TargetUserOrGroupName & ObjectId'],
      ['RecordType = 15', 'Aggregated Exchange/Login events', 'Watch MailAccessType=Bind & IsThrottled'],
      ['RecordType = 50', 'Purview eDiscovery compliance actions', 'Verify who exported SearchName archives']
    ],
    jsonTitle: 'RecordType 8 (AzureActiveDirectory) Inside AuditData JSON',
    jsonSample: '{\n  "CreationTime": "2026-12-03T19:05:44Z",\n  "RecordType": 8,\n  "Workload": "AzureActiveDirectory",\n  "Operation": "Add member to role",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "Target": [{ "ID": "svc-backup-sync@contoso-demo.invalid" }],\n  "ModifiedProperties": [{ "Name": "Role.DisplayName", "NewValue": "Exchange Administrator" }]\n}',
    jsonWalkthrough: [
      'Here RecordType 8 signals the AzureActiveDirectory schema, meaning Target and ModifiedProperties arrays carry the elevated account and granted directory role name.',
      'AuditVane displays AzureActiveDirectory in the Workload column and flags the record as AV-011 Critical.'
    ],
    commandTitle: 'Targeted Multi-RecordType PowerShell Sweep for Tenant Triage',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType ExchangeAdmin,AzureActiveDirectory,SharePointSharingOperation,ComplianceSearch `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Tenant_HighSignal_30d.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Workload Count Distribution',
    commandOutputSample: 'RecordType Workload                    Count\n---------- --------                    -----\n1          ExchangeAdmin                 412\n8          AzureActiveDirectory          980\n14         SharePointSharingOperation    315\n50         ComplianceSearch                4',
    triageSteps: [
      'Always begin full-tenant sweeps with targeted high-signal RecordTypes (1, 8, 14, 50) to avoid drowning in SharePoint FileAccessed noise.',
      'Once an affected user UPN is identified, run a second unrestricted sweep filtered by -UserIds to recover RecordType 2, 3, 6, 9, and 15 events.',
      'Drop all exported CSVs into AuditVane so RecordType codes automatically translate to readable workload names.',
      'Use AuditVane’s search box to filter by specific workloads (e.g., ComplianceSearch or SharePointSharingOperation).',
      'Always pair RecordType 8 and 9 Purview exports with Entra Sign-In JSON exports when within the 30-day Entra window.'
    ],
    verificationChecklist: [
      'Confirmed ExchangeAdmin (1) and AzureActiveDirectory (8) swept across the entire suspected breach timeframe.',
      'Confirmed SharePoint FileOperation (6) and Sharing (14) collected for users showing risky logins.',
      'All RecordType integers resolved cleanly in AuditVane’s Workload column.'
    ],
    pitfalls: [
      'Do not filter solely for RecordType 8 expecting to capture every user login. Successful UserLoggedIn events frequently emit under RecordType 15 (ExchangeItemAggregated) while failed logins appear under RecordType 9 (AzureActiveDirectoryAccountLogon).',
      'Likewise, Teams file downloads in the background generate SharePointFileOperation (RecordType 6) events rather than RecordType 25.'
    ],
    faqs: [
      { q: 'Why does UserLoggedIn appear under RecordType 15 instead of 8?', a: 'Microsoft batches certain authentication and token-issuance telemetry under RecordType 15 and 9 depending on endpoint flow.' },
      { q: 'Does AuditVane resolve RecordType numbers automatically?', a: 'Yes, AuditVane includes a lookup table mapping Purview RecordType integers to human-readable Microsoft service names.' },
      { q: 'Which RecordType captures Microsoft Teams channel and chat events?', a: 'RecordType 25 logs MicrosoftTeams events (ChatCreated, MemberAdded), while file downloads inside Teams chats emit RecordType 6.' },
      { q: 'Which RecordType covers eDiscovery PST exports?', a: 'RecordType 50 (ComplianceSearch) logs content search creation, export actions, and archive downloads.' }
    ],
    relatedSlugs: [
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained'
    ]
  },
  {
    slug: 'clientinfostring-values-in-exchange-online-audit-logs-explained',
    layoutVariant: 'reference',
    title: 'ClientInfoString Values in Exchange Online Audit Logs Explained',
    description: 'Decode Exchange Online ClientInfoString tags (Client=OWA, REST, EWS, ActiveSync, MSExchangeRPC) to distinguish normal Outlook users from attacker tooling.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'ClientInfoString Exchange Online',
    mitreId: 'T1114 / T1078',
    readTime: '9 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'ClientInfoString in Exchange Online AuditData reveals the exact protocol or application API used to touch a mailbox—such as Client=OWA (webmail), Client=REST;Client=Microsoft.Exchange.WebServices (EWS/REST automation), or Client=MacOutlook. Unexpected EWS, REST, or OWA strings tied to unfamiliar IPs strongly indicate session cookie replay or automated BEC scraping.',
    intro: [
      'Unlike Entra ID Sign-In logs, Exchange Online mailbox audit records often leave standard HTTP UserAgent headers blank and instead embed protocol provenance inside ClientInfoString. Analysts who gloss over ClientInfoString miss one of the sharpest behavioral fingerprints in Exchange DFIR.',
      'Because corporate employees tend to follow predictable mail client habits—using New Outlook for Windows, MacOutlook, or Outlook Mobile—suddenly seeing Client=REST;Client=Microsoft.Exchange.WebServices or an unusual Client=OWA;Action=ViaScript string from a foreign IP instantly separates attacker automation from normal workday activity.'
    ],
    deepDive: [
      'ClientInfoString uses semicolon-delimited tags describing both the primary client layer and sometimes the sub-action triggered inside Exchange. For example, Client=OWA indicates Outlook on the Web (standard browsers or AiTM cookie-replay scripts), Client=REST;Client=Microsoft.Graph reveals Graph API mailbox reads, and Client=ActiveSync tracks mobile EAS devices.',
      'Crucially, ClientInfoString also distinguishes human actions from internal Exchange Online background workers: strings containing Client=Hub, Client=Transport, or Client=Substrate reflect Microsoft backend indexing, DLP, and mail-routing services rather than interactive human access.'
    ],
    scenario: [
      'An executive uses Microsoft Outlook on macOS exclusively (`Client=MacOutlook`) from corporate and home US IPs. After clicking a tax-themed lure, Purview logs show `SearchQueryInitiatedExchange` (`Client=OWA;Action=Search`) and `MailItemsAccessed` (`Client=REST;Client=Microsoft.Exchange.WebServices`) originating from 185.220.101.45.',
      'Loading the CSV into AuditVane surfaces both `ClientInfoString` anomalies cleanly inside the Client/UserAgent column and ties them directly to `New-InboxRule` executed minutes later.'
    ],
    fieldTable: [
      ['Client=OWA;Action=...', 'Outlook on the Web browser/session access', 'Common when replaying stolen AiTM ESTSAUTH cookies'],
      ['Client=REST;Client=Microsoft.Exchange.WebServices', 'Exchange Web Services or REST script call', 'Frequently seen in automated BEC mail dumpers'],
      ['Client=REST;Client=Microsoft.Graph', 'Microsoft Graph API mailbox request', 'Cross-check AppAccessContext.ClientAppId for OAuth abuse'],
      ['Client=MSExchangeRPC / MacOutlook', 'Outlook Desktop Windows or macOS MAPI/RPC', 'Normal desktop baseline if matching corporate IP'],
      ['Client=ActiveSync', 'Mobile mail sync (iOS Mail / Samsung / Outlook)', 'Verify device against Intune MDM inventory'],
      ['Client=Hub / Client=Transport / Substrate', 'Internal Exchange routing/compliance service', 'System baseline—always check LogonType before alerting']
    ],
    comparisonTitle: 'Baseline ClientInfoString vs. Suspicious Anomaly Patterns',
    comparisonHeaders: ['ClientInfoString Pattern', 'Typical Legitimate Owner', 'When to Treat as Compromise'],
    comparisonRows: [
      ['Client=OWA', 'Browser OWA users on Windows/Mac', 'User never uses OWA, or IP/ASN mismatches workstation'],
      ['Client=REST;Client=Microsoft.Exchange.WebServices', 'Approved migration/calendar sync tools', 'Standard employee mailbox from proxy/VPS IP'],
      ['Client=REST;Client=Microsoft.Graph', 'Authorized enterprise Graph integrations', 'Tied to illicit OAuth consent (AV-005) or Graph CLI'],
      ['Client=ActiveSync', 'Approved corporate iOS/Android mail', 'Unrecognized device ID or foreign ISP bypassing CA']
    ],
    jsonTitle: 'ClientInfoString Inside Exchange UpdateInboxRules AuditData',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:19:10Z",\n  "Operation": "UpdateInboxRules",\n  "UserId": "exec@contoso-demo.invalid",\n  "ClientIPAddress": "185.220.101.45",\n  "ClientInfoString": "Client=OWA;Action=Options",\n  "LogonType": 0\n}',
    jsonWalkthrough: [
      'Here Client=OWA;Action=Options reveals the attacker navigated directly into OWA Settings to alter inbox rules, while LogonType 0 confirms they authenticated directly as the mailbox owner rather than an Exchange delegate.',
      'AuditVane automatically extracts ClientInfoString into the normalized UserAgent/Client column whenever no separate HTTP UserAgent property exists.'
    ],
    commandTitle: 'Profile ClientInfoString Baseline vs. Anomalies in PowerShell',
    commandSample: '$rows = Import-Csv .\\Exec_UAL_30d.csv\n$rows | ForEach-Object {\n  $ad = $_.AuditData | ConvertFrom-Json\n  if ($ad.ClientInfoString) {\n    [PSCustomObject]@{ Client = $ad.ClientInfoString; IP = $ad.ClientIPAddress; Op = $ad.Operation }\n  }\n} | Group-Object Client, IP | Sort-Object Count -Descending | Format-Table Count, Name -AutoSize',
    commandOutputTitle: 'Sample ClientInfoString Baseline Grouping',
    commandOutputSample: 'Count Name\n----- ----\n 1420 Client=MacOutlook, 203.0.113.77\n    8 Client=OWA;Action=Search, 185.220.101.45  <-- ANOMALY\n    4 Client=REST;Client=Microsoft.Exchange.WebServices, 185.220.101.45  <-- ANOMALY',
    triageSteps: [
      'Pull 30 days of Exchange UAL logs for the suspected mailbox to establish the employee’s legitimate ClientInfoString baseline.',
      'Drop the CSV into AuditVane and inspect the normalized Client/UserAgent field alongside ClientIP.',
      'Highlight rare Client=REST, Client=EWS, or Client=OWA events colliding with non-corporate IPs.',
      'Cross-check LogonType (0 = Owner, 1 = Admin, 2 = Delegate) to determine whether the owner token or a delegate account accessed the mailbox.',
      'When Client=Microsoft.Graph appears, extract AppAccessContext.ClientAppId to identify which OAuth application made the request.',
      'Block unauthorized EWS/ActiveSync protocols per mailbox via Set-CASMailbox if needed during hardening.'
    ],
    verificationChecklist: [
      '30-day normal ClientInfoString profile compared against incident window.',
      'All anomalous EWS/REST/OWA ClientIPs correlated against Entra Sign-In logs.',
      'Unexpected ClientAppIds audited in Entra Enterprise Applications.'
    ],
    pitfalls: [
      'Seeing Client=OWA does NOT rule out automated scripting. Attackers routinely pass stolen OWA cookies into Python/Playwright scripts that emit Client=OWA while harvesting emails at high speed.',
      'Do not panic over Client=Hub or Client=Substrate; those represent Microsoft’s own backend routing and search indexing infrastructure.'
    ],
    faqs: [
      { q: 'Does Client=OWA always mean a real human clicked inside Edge or Chrome?', a: 'No. Headless browser automation and stolen OWA cookie replay tools both generate Client=OWA entries.' },
      { q: 'Where does AuditVane display ClientInfoString?', a: 'AuditVane normalizes ClientInfoString into the UserAgent/Client column when no UserAgent exists and prints the exact AuditData.ClientInfoString key in the Event Inspector.' },
      { q: 'What LogonType value indicates a delegate vs. owner?', a: 'LogonType 0 means Mailbox Owner, 1 means Administrator, and 2 means Delegate.' },
      { q: 'How do I disable EWS or ActiveSync for a compromised mailbox?', a: 'Use Set-CASMailbox -Identity user@domain.com -EwsEnabled $false -ActiveSyncEnabled $false.' }
    ],
    relatedSlugs: [
      'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained',
      'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs'
    ]
  },
  {
    slug: 'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
    layoutVariant: 'walkthrough',
    title: 'Decoding SessionId and CorrelationId Across Purview UAL and Entra ID Logs',
    description: 'Correlate stolen session cookies and AiTM token replays across Entra Sign-In logs and Microsoft Purview Exchange/SharePoint activity using SessionId.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'SessionId CorrelationId M365 logs',
    mitreId: 'T1550.001 / T1550.004',
    readTime: '10 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'SessionId (found in Entra Sign-In sessionId and Purview AuditData.SessionId / AppAccessContext.CorrelationId) cryptographically stitches an initial login directly to every downstream Exchange email read, Inbox Rule change, and SharePoint download performed using that stolen token—even when an attacker switches proxy IPs mid-session.',
    intro: [
      'Modern Adversary-in-the-Middle phishing kits rarely stay on a single static IP address. Frequently, the initial phishing capture happens on a reverse proxy in Frankfurt while the attacker imports the captured cookies into a residential proxy in Chicago or London minutes later.',
      'Investigators who pivot strictly by ClientIP lose the trail the moment the attacker rotates proxies. Pivoting on Entra’s SessionId and AppAccessContext.UniqueTokenId reconnects the entire multi-IP kill chain back to the exact stolen authentication.'
    ],
    deepDive: [
      'Understanding the two primary GUIDs avoids dead ends: CorrelationId scopes a single isolated authentication transaction (grouping the password check, MFA prompt, and Conditional Access verdict of one sign-in). SessionId, by contrast, is the persistent session identifier minted upon login and carried forward across Non-Interactive refresh tokens, Exchange Online MailItemsAccessed, and SharePoint FileDownloaded records.',
      'In Purview AuditData, SessionId sits either directly at AuditData.SessionId or inside AuditData.AppAccessContext.CorrelationId depending on the workload. Loading both Entra Sign-In JSON and Purview UAL CSV together into AuditVane lets you type one SessionId into the Search bar and isolate every cross-workload action.'
    ],
    scenario: [
      'An analyst spots a suspicious Non-Interactive sign-in from a Bucharest proxy IP (`45.155.205.19`) accessing Exchange Online. Searching solely for `45.155.205.19` in Purview UAL shows zero hits—because the attacker actually ran `New-InboxRule` earlier from `194.26.135.210` using the same stolen session.',
      'Grabbing the `sessionId` GUID (`d91c4e12-8b30-4f88-a2b1-901234abcdef`) from the Bucharest Entra log and searching it inside AuditVane immediately links the Frankfurt AiTM cookie capture, the My Sign-Ins MFA tampering, the Exchange InboxRule edit, and the Bucharest IMAP sync into one undeniable session timeline.'
    ],
    fieldTable: [
      ['Entra sessionId', 'Persistent authentication session GUID', 'Links interactive login -> non-interactive refreshes -> mail reads'],
      ['Entra correlationId', 'Tracks single login transaction / ceremony', 'Groups MFA prompt + Conditional Access results for 1 login'],
      ['Purview AuditData.SessionId', 'Session GUID forwarded to Exchange/SharePoint', 'Proves two different IPs used the exact same stolen cookie'],
      ['AppAccessContext.CorrelationId', 'Workload correlation token inside Purview', 'Trace Graph/REST calls back to Entra tokens'],
      ['AppAccessContext.UniqueTokenId', 'Unique identifier of issued OAuth access token', 'Detects replay of one exact access token across endpoints'],
      ['RequestId', 'Exchange/Graph per-API request ID', 'Used primarily when escalating tickets to Microsoft Support']
    ],
    comparisonTitle: 'CorrelationId vs. SessionId vs. UniqueTokenId in DFIR',
    comparisonHeaders: ['Identifier', 'Lifespan Scope', 'Primary DFIR Pivot Use'],
    comparisonRows: [
      ['correlationId (Entra)', 'Single login attempt (~seconds)', 'Pair Entra Interactive login with Directory Audit consent'],
      ['sessionId (Entra & Purview)', 'Entire authenticated session (hours/days)', 'Trace stolen AiTM cookie across IP hops & workloads'],
      ['UniqueTokenId', 'Single access token (~60 minutes)', 'Prove exact access-token replay across REST/Graph calls']
    ],
    jsonTitle: 'Cross-Workload SessionId Inside Purview MailItemsAccessed',
    jsonSample: '{\n  "CreationTime": "2026-12-02T14:16:04Z",\n  "Operation": "MailItemsAccessed",\n  "UserId": "hr.lead@contoso-demo.invalid",\n  "ClientIPAddress": "194.26.135.210",\n  "SessionId": "d91c4e12-8b30-4f88-a2b1-901234abcdef",\n  "AppAccessContext": {\n    "ClientAppId": "00000002-0000-0ff1-ce00-000000000000",\n    "CorrelationId": "d91c4e12-8b30-4f88-a2b1-901234abcdef",\n    "UniqueTokenId": "tok_88a9bc10"\n  }\n}',
    jsonWalkthrough: [
      'Here both SessionId and AppAccessContext.CorrelationId preserve the session GUID generated during the earlier Entra Sign-In ceremony, while UniqueTokenId fingerprints the exact short-lived OAuth token.',
      'Even if the attacker swaps proxy IPs for their next API call, SessionId stays constant until the session is revoked or expires.'
    ],
    commandTitle: 'Cross-Table Sentinel KQL & Graph Pivot by SessionId',
    commandSample: 'let TargetSession = "d91c4e12-8b30-4f88-a2b1-901234abcdef";\nSigninLogs | where SessionId == TargetSession\n| union (AADNonInteractiveUserSignInLogs | where SessionId == TargetSession)\n| union (OfficeActivity | where AuditData has TargetSession)\n| sort by TimeGenerated asc',
    commandOutputTitle: 'Sample Multi-Table SessionId Timeline Output',
    commandOutputSample: 'TimeGenerated        Table                           IPAddress       Action / App\n-------------        -----                           ---------       ------------\n2026-12-02T14:11:18Z SigninLogs                      194.26.135.210  My Sign-Ins (Success)\n2026-12-02T14:16:04Z OfficeActivity                  194.26.135.210  MailItemsAccessed\n2026-12-02T14:18:33Z AADNonInteractiveUserSignInLogs 45.155.205.19   Exchange Online (Token Refresh)',
    triageSteps: [
      'Export both Entra Sign-In JSON (Interactive + Non-Interactive) and Purview UAL CSV for the target user.',
      'Drop all exported files simultaneously into AuditVane so they merge into a single UTC timeline.',
      'Click any suspicious Entra sign-in or AV-003/AV-004 flagged row and copy the SessionId value from the Event Inspector.',
      'Paste that SessionId into AuditVane’s Search box to filter every Exchange, SharePoint, and Entra event sharing that session.',
      'Run Revoke-MgUserSignInSession to invalidate every refresh token tied to that SessionId.',
      'Wait 60 minutes (or verify Continuous Access Evaluation enforcement) to ensure zero trailing access tokens remain active.'
    ],
    verificationChecklist: [
      'All distinct ClientIPs sharing the compromised SessionId documented and blocked if external proxies.',
      'Revoke-MgUserSignInSession executed and confirmed via Entra Audit log ("Revoke user sign-in sessions").',
      'Zero further Non-Interactive refreshes observed under that SessionId post-revocation.'
    ],
    pitfalls: [
      'Older Exchange Admin cmdlets (RecordType 1) and some basic-auth IMAP flows do not always populate SessionId inside AuditData—so always pivot using both SessionId AND the active compromise time window.',
      'Remember that simply resetting a user password does NOT kill an active SessionId refresh token reliably unless Revoke-MgUserSignInSession is run.'
    ],
    faqs: [
      { q: 'Can I load Entra Sign-In JSON and Purview UAL CSV into AuditVane together?', a: 'Yes! Drag or select multiple CSV and JSON files together and AuditVane merges, sorts in UTC, and indexes every field including SessionId.' },
      { q: 'What is the difference between CorrelationId and SessionId?', a: 'CorrelationId tracks a single login request or API call, whereas SessionId spans the entire life of the authenticated user session across multiple token refreshes.' },
      { q: 'Does Revoke-MgUserSignInSession kill an attacker’s active SessionId immediately?', a: 'Refresh tokens invalidate immediately, blocking future token renewals; existing short-lived access tokens expire within ~60 minutes (or faster under Continuous Access Evaluation).' },
      { q: 'Why does AppAccessContext show a GUID for ClientAppId?', a: 'It records the Entra Application ID (for example, Outlook Web, Exchange Online, or Graph CLI) that requested the token.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations'
    ]
  },
  {
    slug: 'm365-ual-timestamps-utc-conversion-and-clock-skew-in-dfir',
    layoutVariant: 'hunting',
    title: 'M365 UAL Timestamps: UTC Conversion, Local Excel Traps, and Clock Skew in DFIR',
    description: 'Avoid critical incident timeline mistakes caused by Purview Portal local timezone exports vs. UTC CreationTime inside AuditData JSON.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'M365 audit log timestamps UTC',
    mitreId: 'Timeline Analysis',
    readTime: '8 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Always build Microsoft 365 incident timelines from AuditData.CreationTime (strict UTC ISO-8601) rather than the top-level CreationDate column when exported from the Purview web portal—because Purview UI exports often render CreationDate in the exporting analyst’s local browser timezone without an offset tag, whereas CreationTime inside AuditData is universally UTC.',
    intro: [
      'One of the easiest ways to embarrass an incident response team in front of leadership or external counsel is presenting a timeline that claims an attacker created an inbox rule five hours before the victim even clicked the phishing link. Almost every time this happens, the culprit is an un-normalized timezone mismatch between Purview UI CSV exports and Entra ID logs.',
      'Understanding how Microsoft Purview formats dates across the web portal vs. PowerShell, why Excel silently rewrites UTC strings, and how cloud microservice ingestion latency creates perceived delays keeps your forensic chronology rock-solid.'
    ],
    deepDive: [
      'When an analyst clicks Export inside the Microsoft Purview web console, the browser UI frequently formats the top-level CreationDate CSV column using the browser’s local timezone (e.g., 12/01/2026 03:18:55 AM EST) with no timezone indicator—yet the nested AuditData JSON string inside that exact same row preserves CreationTime in strict UTC ("2026-12-01T08:18:55Z"). Meanwhile, Entra ID Sign-In JSON exports use strict UTC ISO-8601 exclusively.',
      'Additionally, Purview UAL ingestion is asynchronous across globally distributed Exchange, SharePoint, and Teams shards. While Entra and Exchange Admin events typically appear within 5–15 minutes, SharePoint and MailItemsAccessed batches can lag 30–90 minutes (and occasionally several hours during service peaks).'
    ],
    scenario: [
      'An analyst in New York (UTC-5) exports a Purview CSV via the web portal while a colleague in London (UTC+0) exports Entra Sign-In JSON. Merging them using CreationDate makes the New-InboxRule appear 5 hours earlier than the Entra login that enabled it.',
      'Dropping both raw exports into AuditVane eliminates the bug immediately: AuditVane always prioritizes AuditData.CreationTime (and Entra createdDateTime) over top-level CreationDate, sorting every merged event onto one unified UTC axis.'
    ],
    fieldTable: [
      ['AuditData.CreationTime', 'Strict ISO-8601 UTC inside JSON payload', 'Authoritative primary DFIR timestamp'],
      ['CSV CreationDate (Purview UI)', 'May reflect analyst browser timezone without offset', 'Never rely on it when merging multi-region exports'],
      ['CSV CreationDate (PowerShell)', 'Returned in UTC by Search-UnifiedAuditLog', 'Still cross-check against AuditData.CreationTime'],
      ['Entra createdDateTime', 'Strict ISO-8601 UTC from Entra ID', 'Correlates 1:1 with AuditData.CreationTime'],
      ['Ingestion Delay', '5 min – 90 min cloud shard batching lag', 'Wait 60–90 min post-containment for final log sweep'],
      ['Excel Auto-Reformat Risk', 'Strips seconds / Z suffix on Save', 'Keep unmodified raw CSV as read-only evidence']
    ],
    commandTitle: 'Force Clean UTC Extraction & Sorting in PowerShell',
    commandSample: '$ual = Import-Csv .\\Purview_UI_Export.csv\n$ual | ForEach-Object {\n  $ad = $_.AuditData | ConvertFrom-Json\n  [PSCustomObject]@{\n    CreationTimeUTC = [datetime]::Parse($ad.CreationTime).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")\n    BrowserCol      = $_.CreationDate\n    Operation       = $ad.Operation\n    User            = $ad.UserId\n  }\n} | Sort-Object CreationTimeUTC | Format-Table -AutoSize',
    commandOutputTitle: 'Sample Timezone Discrepancy Caught by PowerShell',
    commandOutputSample: 'CreationTimeUTC      BrowserCol              Operation     User\n---------------      ----------              ---------     ----\n2026-12-01T08:18:55Z 12/01/2026 03:18:55 AM  New-InboxRule finance.director@contoso.invalid',
    comparisonTitle: 'Timestamp Reliability Across Microsoft 365 Export Paths',
    comparisonHeaders: ['Export Source & Column', 'Timezone Format', 'Safe for Multi-Source Correlation?'],
    comparisonRows: [
      ['AuditData.CreationTime (Any CSV/JSON)', 'Strict UTC (Z)', 'Yes — Authoritative event time'],
      ['Entra Sign-In createdDateTime', 'Strict UTC (Z)', 'Yes — Correlates cleanly with CreationTime'],
      ['Purview Portal CSV CreationDate', 'Browser local time (often no offset)', 'No — Causes timezone shift errors'],
      ['Modified CSV re-saved in Excel', 'Local Excel date string (seconds lost)', 'No — Corrupts forensic precision']
    ],
    jsonTitle: 'Side-by-Side Timestamp Mismatch Example',
    jsonSample: '{\n  "Purview_UI_CreationDate_Column": "12/01/2026 03:18:55 AM",\n  "AuditData_CreationTime_UTC": "2026-12-01T08:18:55Z",\n  "Entra_SignIn_createdDateTime": "2026-12-01T08:12:04Z"\n}',
    jsonWalkthrough: [
      'Comparing Purview_UI_CreationDate_Column (03:18 AM) against Entra_SignIn_createdDateTime (08:12 AM) creates a false 5-hour inversion—whereas AuditData_CreationTime_UTC (08:18:55Z) places the inbox rule accurately 6 minutes and 51 seconds after login.'
    ],
    triageSteps: [
      'Never overwrite or re-save original exported Purview CSV files inside Microsoft Excel.',
      'Standardize every forensic spreadsheet and timeline explicitly on UTC (ISO-8601) derived from AuditData.CreationTime.',
      'Drop raw exports directly into AuditVane, which prioritizes AuditData.CreationTime automatically across all charts and tables.',
      'Remember ingestion lag: if containment happened 10 minutes ago, re-pull UAL logs 90 minutes later to verify delayed SharePoint or MailItemsAccessed records.',
      'Document timezone UTC explicitly on every exported report, chart, and legal summary.'
    ],
    verificationChecklist: [
      'Every event timestamp in the incident report confirmed in UTC.',
      'Original unmodified CSV/JSON exports preserved with SHA-256 hashes.',
      'Post-containment log sweep repeated after 90-minute ingestion buffer.'
    ],
    pitfalls: [
      'Excel’s default CSV double-click import strips trailing seconds and drops UTC Z suffixes, silently shifting rows into the analyst’s workstation clock. Always use raw CSVs in AuditVane or PowerShell Import-Csv.',
      'Remember also that Search-UnifiedAuditLog -StartDate / -EndDate interprets unspecified DateTime strings in the local PowerShell session’s timezone unless .ToUniversalTime() is passed!'
    ],
    faqs: [
      { q: 'Which timestamp field does AuditVane use for sorting and charts?', a: 'AuditVane prioritizes AuditData.CreationTime first, then CreationTime, CreationDate, createdDateTime, and activityDateTime, plotting everything in UTC.' },
      { q: 'Why do Purview logs sometimes show up an hour after an event happened?', a: 'Microsoft Purview ingests events asynchronously from Exchange, SharePoint, and Teams shards—lag varies from 5 minutes up to ~90 minutes (and rarely longer).' },
      { q: 'Does opening a Purview CSV in Excel corrupt it?', a: 'Opening and viewing does not alter disk bytes, but clicking Save overwrites ISO timestamps and triggers Excel formula re-formatting.' },
      { q: 'Should PowerShell scripts always convert dates to UTC?', a: 'Yes—always use (Get-Date).ToUniversalTime() or explicit UTC DateTime values when querying Search-UnifiedAuditLog.' }
    ],
    relatedSlugs: [
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'search-unifiedauditlog-powershell-export-guide-for-incident-response',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir',
    layoutVariant: 'playbook',
    title: 'Why Client-Side M365 Log Analysis Matters for SOC Privacy & Zero-Upload DFIR',
    description: 'Learn why uploading Microsoft 365 Unified Audit Logs and Entra sign-ins to third-party servers violates client confidentiality and how browser-local tools solve it.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'offline client-side M365 log analyzer',
    mitreId: 'DFIR Governance',
    readTime: '9 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Microsoft 365 Unified Audit Logs expose sensitive employee UPNs, executive email search queries, confidential SharePoint file names, and home IP addresses. Client-side browser analyzers execute CSV parsing, JSON flattening, and detection rules solely inside your browser’s local RAM with zero outbound network transmission—protecting NDAs, GDPR obligations, and air-gapped IR workflows.',
    intro: [
      'When an incident responder receives a 15 MB Purview CSV export from a client or HR team on Friday night, convenience tempts many people to search "online JSON flattener" or "CSV parser online" and paste confidential rows into a random web utility. That single shortcut can create a reportable secondary data exposure.',
      'Unlike synthetic dummy payloads, real M365 and Entra logs contain rich corporate intelligence: who works in M&A, what legal search terms executives type, every external vendor email domain, employee home IP addresses, and exact SharePoint document names.'
    ],
    deepDive: [
      'Server-side "free online analyzers" typically POST uploaded files to backend containers or third-party cloud functions—leaving your client’s breach evidence sitting in temporary disk caches, analytics logs, or AI training pipelines outside your control. True client-side tools hosted statically on GitHub Pages work on a completely different security model: the browser downloads static HTML/JS once, and every parsing instruction executes locally via JavaScript and Web Workers.',
      'Even better, analysts can verify zero-upload behavior empirically in seconds: open Browser DevTools (F12) -> Network tab, clear history, and drop a multi-megabyte log file into AuditVane. Zero fetch, XHR, or WebSocket requests leave your machine during parsing, rule evaluation, chart rendering, or CSV/Markdown export.'
    ],
    scenario: [
      'An external DFIR consultant operates inside a tightly locked-down client VDI jump box with no Python installed and strict outbound firewall filtering. Using an approved static browser tool like AuditVane, they load the Purview UAL CSV and Entra Sign-In JSON exports directly inside Edge, disconnect outbound access if required by engagement policy, run all 12 BEC/AiTM rules locally, and export a sanitized Markdown report straight into the client’s case folder.',
      'No third-party SaaS contract, no SIEM onboarding delay, and zero unvetted data egress.'
    ],
    fieldTable: [
      ['UserId / userPrincipalName', 'Full employee & executive directory', 'High-value spear-phishing target intelligence'],
      ['QueryText', 'Internal SearchQueryInitiated keywords', 'Exposes confidential M&A, HR, or legal terms'],
      ['SourceFileName / SiteUrl', 'Confidential SharePoint & OneDrive paths', 'Trade secret, financial & IP leakage risk'],
      ['ClientIP & Location', 'Employee home IPs and travel patterns', 'Regulated PII under GDPR / privacy statutes'],
      ['AuditData.Item.Subject', 'Email subject lines sent or purged', 'Reveals active business negotiations & wire fraud'],
      ['Browser DevTools Proof', '0 outbound XHR/Fetch bytes during parse', 'Empirically verifiable zero-upload architecture']
    ],
    comparisonTitle: 'Server-Side Web Parsers vs. Client-Side Static Workbench',
    comparisonHeaders: ['Security Dimension', 'Typical Server-Backed Converter', 'AuditVane (Client-Side GitHub Pages)'],
    comparisonRows: [
      ['Where CSV/JSON Is Parsed', 'Uploaded over HTTPS to remote backend', 'Parsed 100% locally inside browser Web Worker RAM'],
      ['Server Log / Retention Risk', 'Depends on vendor promise & logs', 'Impossible—no backend server or database exists'],
      ['Works Offline / Air-Gapped?', 'No — breaks without backend API', 'Yes — works offline once page finishes loading'],
      ['CSV Formula Injection Defense', 'Rarely escapes leading =, +, -, @', 'Automatically neutralizes formula prefixes on export']
    ],
    jsonTitle: 'Examples of Confidential Corporate Data Inside Standard UAL Records',
    jsonSample: '{\n  "UserId": "legal.counsel@company.invalid",\n  "ClientIP": "203.0.113.77",\n  "Workload": "SharePoint",\n  "SourceFileName": "2026_Project_Apex_Acquisition_Term_Sheet_FINAL.pdf",\n  "QueryText": "wire instructions"\n}',
    jsonWalkthrough: [
      'Just one ordinary log entry reveals legal counsel’s identity, home/office IP, a confidential acquisition filename, and financial keywords—demonstrating why M365 logs must never be sent to unverified online servers.'
    ],
    commandTitle: 'How to Independently Verify Zero-Upload Processing in Your Browser',
    commandSample: '# 1. Open AuditVane in Chrome, Edge, or Firefox\n# 2. Press F12 -> select Network Tab -> filter by Fetch/XHR\n# 3. Click Clear Network Log, then drop your CSV/JSON file\n# 4. Observe: 0 requests sent, 0 bytes uploaded across parse & export\n# 5. (Optional) Toggle Airplane Mode / Offline in DevTools and re-test!',
    commandOutputTitle: 'Expected DevTools Network Observation',
    commandOutputSample: 'Requests transmitted after file drop: 0\nBytes uploaded: 0 B\nParsed local records: 100% in browser RAM',
    triageSteps: [
      'Never upload raw unredacted client M365 logs to server-hosted file conversion websites.',
      'Inspect open-source static tools (or verify via F12 DevTools Network tab) before using any browser-based parser in an incident.',
      'Ensure raw exports are cleared by refreshing/closing the browser tab after saving your sanitized reports.',
      'Use AuditVane’s Export Flattened CSV (which neutralizes =, +, -, @ formula cells) before sharing tables with non-technical stakeholders.',
      'Redact internal UPNs and corporate domains before sharing sample snippets externally or in bug reports.'
    ],
    verificationChecklist: [
      'Verified 0 outbound requests in browser DevTools Network tab during log ingestion.',
      'No parsed log data stored in persistent browser localStorage or cookies.',
      'Extracted IOCs and Markdown reports stored securely in authorized case management.'
    ],
    pitfalls: [
      'Watch out for websites that advertise "privacy-first" while still posting your file to a cloud API endpoint "for parsing and auto-deletion after 1 hour." True client-side processing makes zero network calls during analysis.',
      'Also remember that while AuditVane keeps log data purely in volatile RAM, your browser’s download folder will hold any Flattened CSV or Markdown report you explicitly click to export—manage those local evidence files securely.'
    ],
    faqs: [
      { q: 'Does AuditVane transmit or log any file I drop into the workbench?', a: 'Never. AuditVane is a static HTML/JS site with no backend server, API, or database; all CSV and JSON parsing happens exclusively in your browser’s local RAM.' },
      { q: 'Can AuditVane run completely offline once loaded?', a: 'Yes. Once the static page loads in your browser, you can disable Wi-Fi or turn on DevTools Offline mode and continue parsing files and exporting reports.' },
      { q: 'Does AuditVane store my logs in cookies or localStorage?', a: 'No. Only your Light/Dark SOC theme preference (auditvane_theme) is stored in localStorage; parsed logs vanish the moment you close or refresh the tab.' },
      { q: 'Why does AuditVane escape =, +, -, @ characters in CSV exports?', a: 'To defend analysts against CSV Formula Injection (CWE-1236) in case an attacker planted spreadsheet formulas inside an email subject or inbox rule name.' }
    ],
    relatedSlugs: [
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks'
    ]
  }
];

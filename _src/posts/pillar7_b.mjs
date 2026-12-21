export const PILLAR_7_B = [
  {
    slug: 'new-compliancecase-shadow-case-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'New-ComplianceCase Shadow Case Hunt',
    title: 'Hunting Unauthorized New-ComplianceCase Shadow eDiscovery Cases in M365',
    description: 'Detect covert shadow eDiscovery cases created via New-ComplianceCase in Microsoft Purview Unified Audit Logs to stop unauthorized tenant-wide data access.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'New-ComplianceCase shadow case',
    mitreId: 'T1530',
    relatedRules: ['AV-012', 'AV-011', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'New-ComplianceCase logs the creation of a Microsoft Purview eDiscovery case capable of searching, holding, purging, and exporting content across Exchange, SharePoint, OneDrive, and Teams. Defenders hunt unapproved case names, non-legal creators, and off-hours creation to uncover shadow cases built for covert reconnaissance or bulk exfiltration.',
    intro: [
      'A legitimate eDiscovery case requires legal authorization and ticketed governance. To an adversary holding a compromised Compliance Administrator or eDiscovery Manager role, however, creating a shadow case provides a built-in native search-and-export platform.',
      'Monitoring New-ComplianceCase catches covert investigations at step one—before custodians are added, searches execute, or PST archives leave the tenant.'
    ],
    deepDive: [
      'AuditData captures CaseType, Name, Description, UserId, ClientIP, and Parameters under SecurityComplianceCenter telemetry. Rogue operators often disguise cases with bland IT names such as "Migration Test", "Mailbox Cleanup", or "Archive Sync" to blend into routine queues.'
    ],
    scenario: [
      'At 03:40 UTC on a Saturday, compromised admin account it.ops@contoso-demo.invalid created a case named "Sync_Diag_2026" from 198.51.100.91. Reviewing New-ComplianceCase against legal docket IDs revealed zero authorization, letting SOC freeze the account before any review set export completed.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Case creation cmdlet (New-ComplianceCase)', 'Any case without matching legal ticket'],
      ['AuditData.Parameters.Name', 'Display name of the new case', 'Generic names like "test" or "cleanup"'],
      ['AuditData.Parameters.CaseType', 'Standard vs. Premium eDiscovery case', 'Unexpected case tier for team norms'],
      ['AuditData.UserId', 'Creator identity UPN', 'Non-legal IT admin or service account'],
      ['AuditData.ClientIP', 'Request source IP address', 'Foreign IP, VPS, or residential proxy'],
      ['AuditData.CreationTime', 'UTC creation timestamp', 'Weekend or off-hours activity']
    ],
    comparisonTitle: 'Authorized Legal Case vs. Shadow Case Signals',
    comparisonHeaders: ['Attribute', 'Authorized Legal Case', 'Shadow Case Indicator'],
    comparisonRows: [
      ['Creator Role', 'Dedicated Legal / eDiscovery team member', 'IT helpdesk, vendor, or escalated admin'],
      ['Naming Convention', 'Structured matter ID (e.g., LGL-2026-042)', 'Vague label ("temp", "audit", "test1")'],
      ['Creation Timing', 'Business hours aligned with legal intake', 'Off-hours burst after suspicious sign-in'],
      ['Follow-On Actions', 'Scoped custodians and documented review', 'Immediate broad search and export/purge']
    ],
    jsonTitle: 'Sample New-ComplianceCase Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-06T03:40:15Z",\n  "Operation": "New-ComplianceCase",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "it.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.91",\n  "Parameters": [\n    { "Name": "Name", "Value": "Sync_Diag_2026" },\n    { "Name": "CaseType", "Value": "eDiscovery" }\n  ]\n}',
    jsonWalkthrough: [
      'A non-legal creator launching an eDiscovery case named Sync_Diag_2026 at 03:40 UTC from an unfamiliar IP warrants immediate verification and session containment.'
    ],
    commandTitle: 'Audit New Compliance Cases in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-07 -Operations New-ComplianceCase -ResultSize 1000 |\n  Select-Object CreationDate, UserIds, AuditData',
    commandOutputTitle: 'Sample Shadow Case Hit',
    commandOutputSample: 'CreationDate         UserIds                      CaseName        ClientIP\n2026-12-06 03:40:15  it.ops@contoso-demo.invalid  Sync_Diag_2026  198.51.100.91',
    triageSteps: [
      'Cross-check every New-ComplianceCase record against approved Legal matter tracking IDs.',
      'Enumerate all members, holds, searches, and export actions linked to unrecognized cases.',
      'Inspect the creator’s Entra ID sign-in session and recent role activations.',
      'Revoke case permissions, preserve audit exports, and close the shadow case only after evidence capture.'
    ],
    verificationChecklist: [
      'Unapproved case ownership transferred to Legal/IR leads for preservation.',
      'All associated compliance searches and export jobs audited.',
      'Creator privileged roles reviewed and rotated where unauthorized.'
    ],
    pitfalls: [
      'An eDiscovery Administrator can view all cases, whereas eDiscovery Managers only see their own; shadow cases stay invisible to peers unless audited centrally via Unified Audit Logs.'
    ],
    faqs: [
      { q: 'Can an eDiscovery Manager hide a case from Legal?', a: 'They can omit Legal from case membership, making the case invisible to other Managers—only eDiscovery Administrators and UAL monitoring see it.' },
      { q: 'Does deleting a shadow case remove New-ComplianceCase logs?', a: 'No, the creation record persists immutably inside the Unified Audit Log retention window.' },
      { q: 'Should New-ComplianceCase alert in real time?', a: 'Yes, case creation is low-volume in most tenants, making every unscheduled event high-signal.' }
    ]
  },
  {
    slug: 'set-compliancecase-permission-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Set-ComplianceCase Permission Audits',
    title: 'Auditing Set-ComplianceCase and eDiscovery Case Permission Escalations',
    description: 'Monitor Set-ComplianceCase and Add-ComplianceCaseMember events to detect unauthorized access to sensitive legal holds and eDiscovery searches.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Set-ComplianceCase permissions',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'Set-ComplianceCase and Add-ComplianceCaseMember record modifications to eDiscovery case settings and membership rosters in Microsoft Purview. Auditing these events exposes privilege creep, unauthorized observers gaining visibility into executive investigations, and attackers joining existing legal cases to inherit broad content search, hold, or export capabilities.',
    intro: [
      'Creating a new case draws immediate scrutiny, so sophisticated attackers sometimes piggyback onto legitimate open legal cases by modifying settings or adding compromised accounts as case members.',
      'Tracking case membership and configuration updates safeguards attorney-client privilege and blocks silent lateral movement into compliance data.'
    ],
    deepDive: [
      'Inspect Add-ComplianceCaseMember, Remove-ComplianceCaseMember, and Set-ComplianceCase inside SecurityComplianceCenter telemetry. Adding an external guest, non-legal admin, or service principal to an active executive investigation case breaks strict least-privilege isolation.'
    ],
    scenario: [
      'During an internal HR inquiry case, audit alerts caught helpdesk.mgr@contoso-demo.invalid adding a secondary account via Add-ComplianceCaseMember from 203.0.113.64. Immediate review prevented unauthorized reading of executive chat transcripts held inside the case.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Case membership or setting cmdlet', 'Add-ComplianceCaseMember or Set-ComplianceCase'],
      ['AuditData.Parameters.Case', 'Target case name or GUID', 'Sensitive HR, Board, or M&A case'],
      ['AuditData.Parameters.Member', 'Added or removed principal UPN', 'Account outside Legal/HR roster'],
      ['AuditData.Parameters.Status', 'Case Active vs. Closed shift', 'Reopening a closed historic case'],
      ['AuditData.UserId', 'Admin executing permission edit', 'Unexpected role elevation actor'],
      ['AuditData.ClientIP', 'Origin IP of change', 'Non-corporate or foreign network']
    ],
    comparisonTitle: 'eDiscovery Case Membership Risk Matrix',
    comparisonHeaders: ['Action', 'Risk Description', 'Verification Step'],
    comparisonRows: [
      ['Add External / Guest', 'Direct privilege breach into case', 'Remove immediately and revoke token'],
      ['Add Non-Legal Admin', 'Breaks need-to-know isolation', 'Confirm legal counsel sign-off'],
      ['Reopen Closed Case', 'Exposes stale search/hold scope', 'Review follow-on search or export'],
      ['Remove Legal Auditor', 'Possible cover-up of case abuse', 'Reinstate auditor and investigate']
    ],
    jsonTitle: 'Sample Add-ComplianceCaseMember Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T18:22:09Z",\n  "Operation": "Add-ComplianceCaseMember",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "helpdesk.mgr@contoso-demo.invalid",\n  "ClientIP": "203.0.113.64",\n  "Parameters": [\n    { "Name": "Case", "Value": "LGL-2026-042" },\n    { "Name": "Member", "Value": "contractor.temp@contoso-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Parameters clearly identifies both the protected matter ID and the unauthorized principal added, enabling rapid case-level containment.'
    ],
    commandTitle: 'Audit Case Membership Changes',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-07 -Operations Set-ComplianceCase,Add-ComplianceCaseMember,Remove-ComplianceCaseMember -ResultSize 1000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Audit Summary',
    commandOutputSample: 'CreationDate         Operations                UserIds                              Case\n2026-12-06 18:22:09  Add-ComplianceCaseMember  helpdesk.mgr@contoso-demo.invalid    LGL-2026-042',
    triageSteps: [
      'Enumerate all Add-ComplianceCaseMember and Set-ComplianceCase events across active legal cases.',
      'Validate every added Member against the official matter access list maintained by Legal.',
      'Remove unauthorized accounts and review whether they ran searches or downloads during their access window.',
      'Alert on any reopened closed case or unexpected removal of Legal oversight members.'
    ],
    verificationChecklist: [
      'Case member rosters reconciled with Legal approval lists.',
      'No unauthorized search or export runs occurred while rogue member was attached.',
      'eDiscovery Administrator membership limited behind PIM approval.'
    ],
    pitfalls: [
      'Users holding eDiscovery Administrator rights can add themselves to any case silently unless monitored via Purview audit alerts on Add-ComplianceCaseMember.'
    ],
    faqs: [
      { q: 'Can reopening a closed case reactivate old searches?', a: 'Yes, reopening exposes prior saved queries and review metadata to newly added members.' },
      { q: 'How many eDiscovery Administrators should a tenant have?', a: 'Keep standing count minimal—ideally zero standing, using PIM just-in-time activation for authorized staff.' },
      { q: 'Does adding a user to a case emit Entra audit logs?', a: 'No, case membership lives in Purview compliance logs, so monitor Unified Audit Log operations directly.' }
    ]
  },
  {
    slug: 'new-compliancesearch-covert-recon-logs',
    layoutVariant: 'hunting',
    seoTitle: 'New-ComplianceSearch Covert Recon Hunt',
    title: 'Hunting Covert New-ComplianceSearch Tenant Reconnaissance in Purview Logs',
    description: 'Detect attackers creating tenant-wide Exchange, SharePoint, and Teams content searches via New-ComplianceSearch for secret and credential discovery.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'New-ComplianceSearch recon hunt',
    mitreId: 'T1213',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'New-ComplianceSearch defines a Microsoft Purview content search spanning Exchange mailboxes, SharePoint sites, OneDrive accounts, and Teams chats. Defenders inspect ExchangeLocation, SharePointLocation, and ContentMatchQuery parameters to catch compromised accounts enumerating credentials, wire transfers, or intellectual property across the entire tenant from one console.',
    intro: [
      'Why open individual mailboxes one by one when a single compliance search queries every mailbox and SharePoint library simultaneously? That native efficiency makes New-ComplianceSearch a favorite reconnaissance tool after privileged account takeover.',
      'Hunting broad wildcard scopes and sensitive keyword filters stops mass discovery before export jobs bundle the hits.'
    ],
    deepDive: [
      'AuditData captures Parameters including Name, ExchangeLocation ("All"), SharePointLocation ("All"), ContentMatchQuery, and Case. Broad scope paired with financial, credential, or executive keywords strongly differentiates attacker discovery from scoped legal searches.'
    ],
    scenario: [
      'Following privileged token theft, admin.backup@contoso-demo.invalid created a New-ComplianceSearch named "check_all" targeting ExchangeLocation=All with query keywords for passwords and wire instructions from 192.0.2.129. Real-time query auditing isolated the recon before results were exported.'
    ],
    fieldTable: [
      ['AuditData.Parameters.ContentMatchQuery', 'KQL search filter entered by actor', 'Keywords for credentials, payroll, or banking'],
      ['AuditData.Parameters.ExchangeLocation', 'Target mailboxes scoped', 'Value "All" indicates tenant-wide sweep'],
      ['AuditData.Parameters.SharePointLocation', 'Target SharePoint/OneDrive URLs', 'Value "All" covers every site library'],
      ['AuditData.Parameters.Name', 'Search identifier label', 'Throwaway or disguised operational label'],
      ['AuditData.UserId', 'Account defining search query', 'Unexpected admin or non-legal identity'],
      ['AuditData.ClientIP', 'Origin IP executing cmdlet', 'Unrecognized cloud VPS or proxy']
    ],
    comparisonTitle: 'Scoped Legal Search vs. Covert Recon Search',
    comparisonHeaders: ['Dimension', 'Scoped Legal Search', 'Covert Recon Indicator'],
    comparisonRows: [
      ['Location Scope', 'Named custodians or specific site URLs', 'ExchangeLocation=All & SharePointLocation=All'],
      ['Query Terms', 'Case parties, dates, matter keywords', 'Generic secrets, banking, MFA, or blank'],
      ['Case Association', 'Linked to ticketed legal matter ID', 'Standalone search outside formal case'],
      ['Creator Pattern', 'Known Legal / eDiscovery analyst', 'Compromised IT admin or off-hours session']
    ],
    jsonTitle: 'Sample New-ComplianceSearch Audit Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-07T02:11:44Z",\n  "Operation": "New-ComplianceSearch",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "admin.backup@contoso-demo.invalid",\n  "ClientIP": "192.0.2.129",\n  "Parameters": [\n    { "Name": "Name", "Value": "check_all" },\n    { "Name": "ExchangeLocation", "Value": "All" },\n    { "Name": "ContentMatchQuery", "Value": "password OR wire OR payroll" }\n  ]\n}',
    jsonWalkthrough: [
      'Tenant-wide ExchangeLocation combined with broad credential and finance keywords directly mirrors post-compromise data discovery behavior.'
    ],
    commandTitle: 'Hunt Tenant-Wide Compliance Searches',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-08 -Operations New-ComplianceSearch,Set-ComplianceSearch -ResultSize 2000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Flattened Alert Rows',
    commandOutputSample: 'CreationDate         Operations            UserIds                              ExchangeLocation\n2026-12-07 02:11:44  New-ComplianceSearch  admin.backup@contoso-demo.invalid    All',
    triageSteps: [
      'Flag every New-ComplianceSearch setting ExchangeLocation or SharePointLocation to All.',
      'Inspect ContentMatchQuery for credential, financial, legal, or security-monitoring terms.',
      'Check immediately whether Start-ComplianceSearch or New-ComplianceSearchAction followed the definition.',
      'Disable unauthorized searches, capture full parameter history, and revoke actor credentials.'
    ],
    verificationChecklist: [
      'All unapproved searches stopped and preserved for forensic record.',
      'No hidden PST/archive export actions executed from the search.',
      'Keyword terms assessed to determine which sensitive datasets were exposed.'
    ],
    pitfalls: [
      'Creating a search definition alone returns no items until Start-ComplianceSearch runs, yet attackers sometimes test queries first via Set-ComplianceSearch updates—monitor both creation and edit cmdlets.'
    ],
    faqs: [
      { q: 'Does creating a New-ComplianceSearch access user data immediately?', a: 'No, execution happens when Start-ComplianceSearch runs; still, creation reveals intent and scoped keywords.' },
      { q: 'Can compliance searches run outside any eDiscovery case?', a: 'Yes, Content Search allows standalone searches, making centralized UAL monitoring essential.' },
      { q: 'Which keywords warrant high-priority alerts?', a: 'Alert on terms referencing credentials, bank/wire transfers, recovery keys, payroll, and security incident names.' }
    ]
  },
  {
    slug: 'start-compliancesearch-keyword-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Start-ComplianceSearch Keyword Audit',
    title: 'Forensic Analysis of Start-ComplianceSearch Executions and Query Keywords',
    description: 'Correlate Start-ComplianceSearch runs with prior search definitions to verify when tenant-wide discovery executed and quantify data exposure.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Start-ComplianceSearch forensics',
    mitreId: 'T1213',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'Start-ComplianceSearch marks the exact moment a defined Microsoft Purview search actively scans mailboxes, SharePoint sites, and Teams messages. Because Start-ComplianceSearch logs only the search identity, investigators join it back to New-ComplianceSearch and Set-ComplianceSearch records to recover active keywords, scopes, and execution timestamps.',
    intro: [
      'Seeing Start-ComplianceSearch in an audit export proves discovery actually ran—not just that someone drafted a query. Yet Start-ComplianceSearch itself carries minimal parameter context beyond the search Name.',
      'Reconstructing execution timelines requires joining each start event to the latest preceding definition or edit so legal counsel knows precisely which keywords were active at run time.'
    ],
    deepDive: [
      'Attackers sometimes run clean-looking searches first, then edit ContentMatchQuery via Set-ComplianceSearch and rerun Start-ComplianceSearch repeatedly. Mapping every Start-ComplianceSearch timestamp to its most recent definition prevents misattributing what data was scanned.'
    ],
    scenario: [
      'On 2026-12-07 at 19:50 UTC, sec.ops@contoso-demo.invalid ran Start-ComplianceSearch on "Quarterly_Verify" from 198.51.100.28. Joining back to an edit 4 minutes earlier revealed the keyword query had been swapped from invoice checks to executive M&A project codenames.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Execution event (Start-ComplianceSearch)', 'Confirms live content scan executed'],
      ['AuditData.Parameters.Identity', 'Name or GUID of executed search', 'Join key to New-/Set-ComplianceSearch'],
      ['AuditData.UserId', 'Account triggering scan execution', 'May differ from original search author'],
      ['AuditData.ClientIP', 'IP initiating search run', 'Verify against Entra sign-in session'],
      ['AuditData.ResultStatus', 'Whether launch succeeded', 'Succeeded confirms search job queued'],
      ['AuditData.CreationTime', 'UTC execution timestamp', 'Binds latest ContentMatchQuery version']
    ],
    comparisonTitle: 'Compliance Search Lifecycle Events',
    comparisonHeaders: ['Cmdlet Event', 'Operational Effect', 'Forensic Value'],
    comparisonRows: [
      ['New-ComplianceSearch', 'Creates query definition and scope', 'Captures initial keywords and targets'],
      ['Set-ComplianceSearch', 'Modifies scope or query text', 'Catches sneaky keyword swaps before rerun'],
      ['Start-ComplianceSearch', 'Executes scan across workloads', 'Proves active discovery timestamp'],
      ['Stop-ComplianceSearch', 'Halts active scan job', 'Shows manual abort or responder kill']
    ],
    jsonTitle: 'Sample Start-ComplianceSearch Event',
    jsonSample: '{\n  "CreationTime": "2026-12-07T19:50:12Z",\n  "Operation": "Start-ComplianceSearch",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "sec.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.28",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Quarterly_Verify" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice the sparse payload—Identity alone cannot tell you what was searched until joined chronologically with New-ComplianceSearch and Set-ComplianceSearch events.'
    ],
    commandTitle: 'Reconstruct Search Definition + Execution Timeline',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-08 -Operations New-ComplianceSearch,Set-ComplianceSearch,Start-ComplianceSearch -ResultSize 2000 |\n  Sort-Object CreationDate | Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Ordered Lifecycle',
    commandOutputSample: '2026-12-07 19:46:01  Set-ComplianceSearch   Identity=Quarterly_Verify  Query="Project Falcon"\n2026-12-07 19:50:12  Start-ComplianceSearch Identity=Quarterly_Verify',
    triageSteps: [
      'Pull New-, Set-, and Start-ComplianceSearch events together sorted strictly in UTC.',
      'Pair every Start-ComplianceSearch with the immediately preceding New- or Set-ComplianceSearch carrying the same Identity.',
      'Inspect whether the same user created, modified, and ran the search or handed it off.',
      'Check for subsequent Preview or Export actions confirming human viewing or exfiltration.'
    ],
    verificationChecklist: [
      'Exact active keyword query established for every unauthorized Start-ComplianceSearch.',
      'All repeated reruns after Set-ComplianceSearch edits mapped completely.',
      'Subsequent Preview/Export telemetry verified for affected custodians.'
    ],
    pitfalls: [
      'Relying only on current Get-ComplianceSearch output misses historical keywords if an attacker edited the search back to benign text after running it—always use immutable UAL history.'
    ],
    faqs: [
      { q: 'Why does Start-ComplianceSearch omit ContentMatchQuery?', a: 'Exchange/Purview logs only cmdlet arguments passed at invocation, and Start-ComplianceSearch takes Identity only.' },
      { q: 'Can one user create a search and another execute it?', a: 'Yes, any authorized case member can start an existing search—always check both creator and executor UserId.' },
      { q: 'Does Start-ComplianceSearch notify mailbox owners?', a: 'No, content searches run invisibly without alerting custodians.' }
    ]
  },
  {
    slug: 'new-compliancesearchaction-purge-abuse',
    layoutVariant: 'playbook',
    seoTitle: 'ComplianceSearchAction Purge Abuse',
    title: 'Investigating New-ComplianceSearchAction Purge Abuse and Evidence Destruction',
    description: 'Detect malicious SoftDelete and HardDelete mail purges via New-ComplianceSearchAction in Microsoft Purview Unified Audit Logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'ComplianceSearchAction purge',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'New-ComplianceSearchAction with the -Purge switch bulk-deletes emails matching a content search across one or thousands of mailboxes simultaneously. While built for phishing remediation, compromised admins abuse PurgeType HardDelete or SoftDelete to erase BEC threads, invoices, or incident-response alerts across the entire tenant at once.',
    intro: [
      'Deleting suspicious messages inside a single compromised mailbox takes effort and triggers inbox anomalies. With Search and Purge permissions, one PowerShell command wipes matching threads from every executive and security-team mailbox concurrently.',
      'Treating every unapproved Purge action as a Critical tampering event preserves vital recovery windows before permanent expiration.'
    ],
    deepDive: [
      'AuditData Parameters reveal Purge, PurgeType (SoftDelete vs. HardDelete), SearchName, and Force. HardDelete bypasses standard Recoverable Items Deletions and moves messages directly into Purges—recoverable only if Litigation Hold, eDiscovery hold, or SingleItemRecoveryEnabled protects the target mailboxes.'
    ],
    scenario: [
      'Minutes after sending fake vendor bank-change instructions, compromised admin ops.admin@contoso-demo.invalid executed New-ComplianceSearchAction -Purge -PurgeType HardDelete from 203.0.113.144 targeting invoice-alert threads across 180 mailboxes. Immediate SOC detection engaged holds and recovered items from Purges.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Cmdlet (New-ComplianceSearchAction)', 'High-impact bulk action trigger'],
      ['AuditData.Parameters.Purge', 'Presence confirms deletion mode', 'Distinguishes wipe from Preview/Export'],
      ['AuditData.Parameters.PurgeType', 'SoftDelete vs. HardDelete', 'HardDelete seeks irreversible removal'],
      ['AuditData.Parameters.SearchName', 'Source search defining target mail', 'Pivot to recover exact purged query'],
      ['AuditData.UserId', 'Admin executing bulk purge', 'Verify against phishing-response ticket'],
      ['AuditData.ClientIP', 'Source IP address', 'Non-corporate IP or automation host']
    ],
    comparisonTitle: 'PurgeType Impact and Recovery Options',
    comparisonHeaders: ['PurgeType', 'Destination Folder', 'Recovery Without Hold'],
    comparisonRows: [
      ['SoftDelete', 'Recoverable Items \\ Deletions', 'Recoverable within 14–30 day window'],
      ['HardDelete', 'Recoverable Items \\ Purges', 'Requires SingleItemRecoveryEnabled'],
      ['HardDelete + Hold Disabled', 'Risk of accelerated permanent loss', 'Critical; restore holds immediately']
    ],
    jsonTitle: 'Sample Malicious Purge Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-08T14:55:02Z",\n  "Operation": "New-ComplianceSearchAction",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "ops.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.144",\n  "Parameters": [\n    { "Name": "SearchName", "Value": "Cleanup_Inv" },\n    { "Name": "Purge", "Value": "True" },\n    { "Name": "PurgeType", "Value": "HardDelete" }\n  ]\n}',
    jsonWalkthrough: [
      'AuditVane rule AV-012 flags New-ComplianceSearchAction automatically; seeing Purge=True and HardDelete demands immediate correlation with SearchName and mailbox hold posture.'
    ],
    commandTitle: 'Hunt All Compliance Search Purge Events',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-09 -Operations New-ComplianceSearchAction -ResultSize 1000 |\n  Where-Object { $_.AuditData -match "Purge" } |\n  Select-Object CreationDate, UserIds, AuditData',
    commandOutputTitle: 'Sample Purge Alert Output',
    commandOutputSample: 'CreationDate         UserIds                            SearchName   PurgeType\n2026-12-08 14:55:02  ops.admin@contoso-demo.invalid     Cleanup_Inv  HardDelete',
    triageSteps: [
      'Confirm whether the purge maps to an authorized phishing-remediation ticket immediately.',
      'Pivot on SearchName to retrieve the exact ContentMatchQuery and mailbox scope targeted.',
      'Verify Litigation Hold, eDiscovery Hold, or SingleItemRecoveryEnabled on targeted mailboxes before expiry.',
      'Revoke Search and Purge role privileges from suspect accounts and recover deleted messages.'
    ],
    verificationChecklist: [
      'Exact count of impacted mailboxes and purged messages documented.',
      'Surviving copies verified inside Recoverable Items \\ Purges or Holds.',
      'Unauthorized Purge role assignments removed and audited.'
    ],
    pitfalls: [
      'Compliance search purge deletes at most 10 items per mailbox per execution—attackers often loop repeated actions suffixed _Purge1, _Purge2, etc., so inspect series bursts.'
    ],
    faqs: [
      { q: 'Does HardDelete bypass Litigation Hold?', a: 'No, holds preserve purged messages in Recoverable Items for recovery via eDiscovery even after HardDelete.' },
      { q: 'Why do attackers repeat purge actions in loops?', a: 'Microsoft limits each purge job to 10 items per mailbox, prompting repeated runs to erase longer threads.' },
      { q: 'Which RBAC role grants Search and Purge?', a: 'The Search And Purge role in Purview; restrict it strictly via PIM approval.' }
    ]
  },
  {
    slug: 'new-compliancesearchaction-export-exfil',
    layoutVariant: 'hunting',
    seoTitle: 'ComplianceSearchAction Export Abuse',
    title: 'Detecting New-ComplianceSearchAction Export Exfiltration in Purview Logs',
    description: 'Hunt unauthorized bulk PST and SharePoint exports triggered by New-ComplianceSearchAction -Export in Microsoft Purview audit logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'ComplianceSearchAction export',
    mitreId: 'T1567',
    relatedRules: ['AV-012', 'AV-010', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'New-ComplianceSearchAction with the -Export switch packages matched Exchange emails into PST files and SharePoint/Teams files into downloadable tenant archives. Attackers abuse this native staging mechanism to exfiltrate gigabytes of corporate records in minutes without generating normal per-file SharePoint download bursts or mailbox IMAP sessions.',
    intro: [
      'Standard DLP download-volume rules often miss compliance exports because Microsoft packages thousands of items server-side into bulk export containers rather than individual file downloads.',
      'Monitoring Export actions—plus subsequent Export download events—closes one of the highest-volume blind spots in Microsoft 365 exfiltration defense.'
    ],
    deepDive: [
      'AuditData records SearchName, Export, ExchangeArchiveFormat (SinglePst or PerUserPst), SharePointArchiveFormat, and Format. Always correlate New-ComplianceSearchAction -Export with ContentSearchExportDownload or DownloadFile records showing bytes actually pulled off Azure staging storage.'
    ],
    scenario: [
      'A compromised eDiscovery account (edisc.temp@contoso-demo.invalid) ran New-ComplianceSearchAction -Export against a broad finance search from 198.51.100.181, bundling 4.2 GB of PST mail archives. Export telemetry flagged the unapproved job prior to secondary upload.'
    ],
    fieldTable: [
      ['AuditData.Parameters.Export', 'Boolean proving export packaging', 'True stages downloadable bulk archive'],
      ['AuditData.Parameters.SearchName', 'Underlying search exported', 'Pivot to recover exact scope and keywords'],
      ['AuditData.Parameters.ExchangeArchiveFormat', 'PST packaging layout', 'SinglePst consolidates multi-mailbox dump'],
      ['AuditData.Parameters.IncludeSharePointVersions', 'Whether older versions exported', 'Broad historic intellectual property pull'],
      ['AuditData.UserId', 'Principal launching export', 'Unexpected IT or non-legal user'],
      ['AuditData.ClientIP', 'Origin IP requesting export', 'External hosting or foreign VPN IP']
    ],
    comparisonTitle: 'Standard Download vs. Compliance Export Exfil',
    comparisonHeaders: ['Factor', 'Normal File/Mail Download', 'Compliance Export Abuse'],
    comparisonRows: [
      ['Telemetry Volume', 'Thousands of FileDownloaded events', 'One single Export action event'],
      ['DLP Friction', 'Often triggers download/DLP alerts', 'Bypasses per-file user prompts'],
      ['Custodian Visibility', 'User mailbox access spikes', 'Completely invisible to target users'],
      ['Package Format', 'Individual loose files/messages', 'Consolidated PST + manifest archives']
    ],
    jsonTitle: 'Sample Export Action Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-08T21:33:18Z",\n  "Operation": "New-ComplianceSearchAction",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "edisc.temp@contoso-demo.invalid",\n  "ClientIP": "198.51.100.181",\n  "Parameters": [\n    { "Name": "SearchName", "Value": "Fin_All_2026" },\n    { "Name": "Export", "Value": "True" },\n    { "Name": "ExchangeArchiveFormat", "Value": "SinglePst" }\n  ]\n}',
    jsonWalkthrough: [
      'Export=True paired with SinglePst packages matching messages across multiple mailboxes into one portable file ready for rapid off-tenant transfer.'
    ],
    commandTitle: 'Hunt Compliance Export Staging Events',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-09 -Operations New-ComplianceSearchAction -ResultSize 1000 |\n  Where-Object { $_.AuditData -match \'"Export"\' } |\n  Select-Object CreationDate, UserIds, AuditData',
    commandOutputTitle: 'Sample Export Hits',
    commandOutputSample: 'CreationDate         UserIds                            SearchName     Format\n2026-12-08 21:33:18  edisc.temp@contoso-demo.invalid    Fin_All_2026   SinglePst',
    triageSteps: [
      'Treat every unscheduled New-ComplianceSearchAction carrying Export as a suspected bulk exfiltration alert.',
      'Pivot on SearchName to determine exact mailboxes, sites, and item counts staged.',
      'Remove the export job immediately using Remove-ComplianceSearchAction if unauthorized and preserve evidence.',
      'Check Entra ID sign-ins and proxy logs for large outbound HTTPS transfers to Azure storage endpoints.'
    ],
    verificationChecklist: [
      'Unauthorized export container removed and staged download URL invalidated.',
      'Scope of potentially exposed records quantified for legal/privacy reporting.',
      'Export role removed from compromised or non-legal accounts.'
    ],
    pitfalls: [
      'Separating Preview and Export permissions under Purview custom RBAC roles prevents a single compromised discovery analyst from exporting archives without dual control.'
    ],
    faqs: [
      { q: 'Does New-ComplianceSearchAction -Export prove download completed?', a: 'It proves staging began; verify export download completion via follow-up download audit logs and network telemetry.' },
      { q: 'Why does SinglePst indicate higher risk?', a: 'Combining many custodians into one PST minimizes handling steps during rapid unauthorized extraction.' },
      { q: 'Can admins disable Export without removing Search?', a: 'Yes, assign custom Purview role groups excluding the Export management role.' }
    ]
  },
  {
    slug: 'get-compliancesearchaction-audit-tracking',
    layoutVariant: 'reference',
    seoTitle: 'Get-ComplianceSearchAction Tracking',
    title: 'Tracking Compliance Search Progress with Get-ComplianceSearchAction Logs',
    description: 'Audit Get-ComplianceSearchAction polling, preview checks, and export readiness tracking to reconstruct attacker timing during eDiscovery abuse.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Get-ComplianceSearchAction audit',
    mitreId: 'T1213',
    relatedRules: ['AV-012', 'AV-007'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Get-ComplianceSearchAction records status checks, result counts, and export-key retrieval polls against running Microsoft Purview compliance search jobs. Reviewing read-only polling alongside action creation shows whether an operator waited actively for exports to finish, automated polling loops, retrieved SAS credentials, or abandoned failed jobs.',
    intro: [
      'Incident timelines often catch New-ComplianceSearchAction creation yet miss how long the operator monitored the job before downloading data. Polling events recorded via Get-ComplianceSearchAction fill in dwell time and automation signatures.',
      'Rapid periodic polling indicates scripted tooling waiting for archive readiness rather than human browser browsing.'
    ],
    deepDive: [
      'Inspect Operation timing intervals, Identity references, and ResultStatus. Regular 15–30 second polling bursts from a cloud IP or PowerShell user-agent confirm automated orchestration wrapping Purview cmdlets.'
    ],
    scenario: [
      'Following an export alert on edisc.temp@contoso-demo.invalid, responders audited Get-ComplianceSearchAction and found 22 evenly spaced polls every 20 seconds from 192.0.2.161 between 21:33 and 21:41 UTC, stopping the instant archive status completed—pinpointing the exact download window.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Get-ComplianceSearchAction cmdlet', 'Status, preview, or export-readiness check'],
      ['AuditData.Parameters.Identity', 'Action job name queried', 'Links polling back to Export/Purge job'],
      ['AuditData.Parameters.IncludeCredential', 'Flag requesting SAS download key', 'Signals readiness for archive pull'],
      ['AuditData.ClientIP', 'Polling source IP', 'Reveals operator host during staging'],
      ['AuditData.UserId', 'Account checking status', 'Identifies accomplice or same actor'],
      ['AuditData.CreationTime', 'Exact polling cadence timestamp', 'Even intervals indicate scripted loop']
    ],
    comparisonTitle: 'Human vs. Scripted Action Polling',
    comparisonHeaders: ['Pattern', 'Human Portal Usage', 'Scripted Automation'],
    comparisonRows: [
      ['Cadence', 'Irregular clicks over minutes', 'Fixed 15–30s intervals until Complete'],
      ['IncludeCredential', 'Rare; single UI download click', 'Explicit parameter inside automation'],
      ['Duration', 'Ends quickly on preview check', 'Runs continuously through off-hours'],
      ['Identity Pattern', 'Descriptive ticket-based names', 'Sequential auto-generated suffixes']
    ],
    jsonTitle: 'Sample Get-ComplianceSearchAction Poll Event',
    jsonSample: '{\n  "CreationTime": "2026-12-09T21:35:20Z",\n  "Operation": "Get-ComplianceSearchAction",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "edisc.temp@contoso-demo.invalid",\n  "ClientIP": "192.0.2.161",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Fin_All_2026_Export" },\n    { "Name": "IncludeCredential", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'IncludeCredential=True exposes retrieval of the temporary container access key needed to download staged archive blobs outside the portal UI.'
    ],
    commandTitle: 'Inspect Action Polling Frequency',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-08 -EndDate 2026-12-10 -Operations Get-ComplianceSearchAction -ResultSize 2000 |\n  Group-Object UserIds | Select-Object Count, Name',
    commandOutputTitle: 'Sample Polling Count Check',
    commandOutputSample: 'Count  Name\n22     edisc.temp@contoso-demo.invalid\n2      legal.analyst@contoso-demo.invalid',
    triageSteps: [
      'Collect Get-ComplianceSearchAction records covering the same window as any suspect Export or Purge job.',
      'Check Parameters for IncludeCredential or Details flags indicating download preparation.',
      'Plot polling timestamps to measure automation cadence and exact completion handoff time.',
      'Cross-reference final poll timestamps with proxy egress logs for bulk downloads.'
    ],
    verificationChecklist: [
      'All associated SAS/credential retrieval events documented in timeline.',
      'Active polling hosts blocked or quarantined if unauthorized.',
      'Completed unapproved actions deleted only after metadata preservation.'
    ],
    pitfalls: [
      'Some Microsoft Purview UI status refreshes emit Get-ComplianceSearchAction automatically while an analyst watches a tab, so weigh interval regularity and IncludeCredential rather than raw count alone.'
    ],
    faqs: [
      { q: 'Does Get-ComplianceSearchAction export data itself?', a: 'No, it reads job status and optional SAS container details required to pull an already staged export.' },
      { q: 'Why inspect IncludeCredential specifically?', a: 'Requesting container credentials via PowerShell indicates programmatic off-portal retrieval of staged PST or file archives.' },
      { q: 'Can another admin poll someone else’s job?', a: 'Yes, if they hold permissions in the same case or global eDiscovery Administrator privileges.' }
    ]
  },
  {
    slug: 'remove-compliancesearch-coverup-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Remove-ComplianceSearch Cover-Up Hunt',
    title: 'Hunting Remove-ComplianceSearch and Case Deletion Cover-Ups in M365',
    description: 'Detect anti-forensic deletion of Purview searches, actions, and eDiscovery cases via Remove-ComplianceSearch and Remove-ComplianceCase logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Remove-ComplianceSearch cover-up',
    mitreId: 'T1070',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Remove-ComplianceSearch and Remove-ComplianceSearchAction delete saved Purview searches and staged export artifacts from the compliance portal UI. Attackers invoke these cmdlets right after exporting or purging data to scrub visible traces—yet immutable Unified Audit Log records preserve the deletion timestamp, actor, and target name.',
    intro: [
      'After running a covert search and pulling archives, operators routinely tidy up by removing the search job so legal teams glancing at Purview Content Search see nothing unusual.',
      'Because Unified Audit Logs record deletion independently from portal state, hunting Remove-ComplianceSearch exposes cleanup maneuvers immediately.'
    ],
    deepDive: [
      'Correlate Remove-ComplianceSearch, Remove-ComplianceSearchAction, and Remove-ComplianceCase with creation events up to 7 days prior. Short-lived search lifecycles—created, run, exported, and deleted inside 60 minutes—represent textbook smash-and-grab compliance abuse.'
    ],
    scenario: [
      'An analyst noticed Remove-ComplianceSearch executed by it.admin@contoso-demo.invalid from 203.0.113.199 only 18 minutes after creation of "Q4_Backup_Check". Reconstructing prior UAL rows exposed an export of 900 HR emails completed right before deletion.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Deletion cmdlet executed', 'Remove-ComplianceSearch / *Action / *Case'],
      ['AuditData.Parameters.Identity', 'Name of deleted search or job', 'Correlates back to prior New-* event'],
      ['LifecycleDuration', 'Minutes between New and Remove', 'Sub-hour lifetime signals smash-and-grab'],
      ['AuditData.UserId', 'Actor scrubbing artifacts', 'Matches creator or accomplice account'],
      ['AuditData.ClientIP', 'Origin IP performing cleanup', 'Matches suspicious export IP'],
      ['AuditData.ResultStatus', 'Deletion success indicator', 'Succeeded removes object from portal UI']
    ],
    comparisonTitle: 'Routine Cleanup vs. Anti-Forensic Deletion',
    comparisonHeaders: ['Factor', 'Routine Portal Cleanup', 'Anti-Forensic Cover-Up'],
    comparisonRows: [
      ['Object Age', 'Weeks or months after matter closes', 'Minutes or hours after export/purge'],
      ['Ticket Backing', 'Documented retention cleanup SOP', 'Zero ticket; follows off-hours activity'],
      ['Prior Action', 'Obsolete test or completed review', 'Recent broad Export or HardDelete purge'],
      ['Portal Audit Match', 'Same Legal analyst closing matter', 'Compromised IT/admin identity']
    ],
    jsonTitle: 'Sample Remove-ComplianceSearch Event',
    jsonSample: '{\n  "CreationTime": "2026-12-09T22:18:04Z",\n  "Operation": "Remove-ComplianceSearch",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "it.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.199",\n  "ResultStatus": "Succeeded",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Q4_Backup_Check" }\n  ]\n}',
    jsonWalkthrough: [
      'Even though Q4_Backup_Check no longer appears in Get-ComplianceSearch, this UAL record lets responders reconstruct its complete preceding lifecycle.'
    ],
    commandTitle: 'Hunt Deleted Searches and Actions',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-10 -Operations Remove-ComplianceSearch,Remove-ComplianceSearchAction,Remove-ComplianceCase -ResultSize 1000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Cleanup Hits',
    commandOutputSample: 'CreationDate         Operations               UserIds                         Identity\n2026-12-09 22:18:04  Remove-ComplianceSearch  it.admin@contoso-demo.invalid   Q4_Backup_Check',
    triageSteps: [
      'Query Remove-ComplianceSearch, Remove-ComplianceSearchAction, and Remove-ComplianceCase weekly or via real-time alerts.',
      'Reconstruct every deleted Identity by pulling preceding New-, Set-, Start-, and Action events in UAL.',
      'Flag any search deleted within 24 hours of execution or following Export/Purge actions.',
      'Preserve the full reconstructed CSV timeline offline in tamper-resistant storage.'
    ],
    verificationChecklist: [
      'Every deleted search mapped back to its original ContentMatchQuery and scope.',
      'Lifecycle duration anomalies escalated to full account-takeover triage.',
      'Audit retention verified sufficient to cover historic legal cycles.'
    ],
    pitfalls: [
      'Standard 180-day audit retention means deleted searches older than six months disappear from UAL unless Premium Audit or SIEM forwarding preserves long-term copies.'
    ],
    faqs: [
      { q: 'Does Remove-ComplianceSearch recover deleted query definitions?', a: 'No, Purview UI deletes the object permanently; only prior Unified Audit Log rows preserve the keywords.' },
      { q: 'Can legal teams delete closed cases legitimately?', a: 'Yes, closed-case cleanup occurs periodically, but follows approval workflows rather than rapid post-export removal.' },
      { q: 'Should Remove-ComplianceSearchAction also trigger alerts?', a: 'Yes, removing export or purge job records immediately obscures what ran inside a search.' }
    ]
  },
  {
    slug: 'ediscovery-premium-custodian-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'eDiscovery Premium Custodian Audits',
    title: 'Auditing eDiscovery Premium Custodian Additions, Holds, and Removals',
    description: 'Track custodian additions, hold releases, case-level legal scoping, and data-source expansions in Microsoft Purview eDiscovery Premium audit logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'eDiscovery Premium custodian audit',
    mitreId: 'T1530',
    relatedRules: ['AV-012', 'AV-007'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'eDiscovery Premium custodian audit logs track who is added to or released from legal investigations, which linked SharePoint sites and Teams channels enter scope, and whether custodial holds applied cleanly. Monitoring these events catches unauthorized scoping of executives or premature hold releases that expose evidence.',
    intro: [
      'In Microsoft Purview eDiscovery Premium, adding a custodian automatically maps their mailbox, OneDrive, and associated collaboration locations into case indexing and legal holds.',
      'Auditing custodian lifecycle events guarantees legal holds remain accurate and prevents unauthorized surveillance of senior leadership accounts.'
    ],
    deepDive: [
      'Key operations include CustodianAdded, CustodianRemoved, CustodianHoldApplied, and CustodianHoldReleased inside eDiscovery telemetry. Watch for high-profile executives added to unrelated cases or holds released silently prior to matter closure.'
    ],
    scenario: [
      'An alert triggered when counsel.ext@contoso-demo.invalid added the CEO mailbox as a custodian inside an unrelated vendor dispute case from 198.51.100.55. Reviewing CustodianAdded prevented unauthorized indexing of executive communications.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Custodian lifecycle event name', 'CustodianAdded or CustodianHoldReleased'],
      ['AuditData.CustodianId / Email', 'Subject user placed under scope', 'Executive or non-relevant VIP mailbox'],
      ['AuditData.CaseName / CaseId', 'Parent eDiscovery Premium case', 'Unexpected case scoping sensitive user'],
      ['AuditData.DataSources', 'Linked Exchange, OneDrive, or Teams', 'Broad shared-site expansion added'],
      ['AuditData.UserId', 'Case member modifying custodian', 'Unapproved role or external counsel'],
      ['AuditData.ClientIP', 'Origin IP executing edit', 'Verify authorized legal network']
    ],
    comparisonTitle: 'eDiscovery Premium Custodian Risk Events',
    comparisonHeaders: ['Event', 'Compliance Impact', 'SOC / Legal Check'],
    comparisonRows: [
      ['CustodianAdded', 'Indexes & exposes custodian sources', 'Confirm legal matter relevance'],
      ['CustodianHoldApplied', 'Freezes mailbox/OneDrive deletions', 'Verify indexing completed cleanly'],
      ['CustodianHoldReleased', 'Lifts legal preservation protection', 'Confirm written matter-release approval'],
      ['CustodianRemoved', 'Drops custodian from active case', 'Audit prior exports before removal']
    ],
    jsonTitle: 'Sample CustodianAdded Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-10T10:22:09Z",\n  "Operation": "CustodianAdded",\n  "Workload": "SecurityComplianceCenter",\n  "CaseName": "Vendor_Dispute_2026",\n  "UserId": "counsel.ext@contoso-demo.invalid",\n  "ClientIP": "198.51.100.55",\n  "CustodianEmail": "ceo@contoso-demo.invalid"\n}',
    jsonWalkthrough: [
      'Comparing CustodianEmail against CaseName immediately exposes scope mismatch before collection jobs index executive mail.'
    ],
    commandTitle: 'Export eDiscovery Custodian Audit Events',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-11 -RecordType Discovery -ResultSize 2000 |\n  Where-Object { $_.Operations -match "Custodian" } |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Custodian Event Output',
    commandOutputSample: 'CreationDate         Operations      UserIds                           CustodianEmail\n2026-12-10 10:22:09  CustodianAdded  counsel.ext@contoso-demo.invalid  ceo@contoso-demo.invalid',
    triageSteps: [
      'Filter RecordType Discovery events matching Custodian operations over the past 30 days.',
      'Highlight VIP/executive CustodianAdded events and unapproved CustodianHoldReleased transitions.',
      'Validate every change against active legal hold orders and case owner approvals.',
      'Reapply holds immediately if any active custodian was released prematurely.'
    ],
    verificationChecklist: [
      'Executive custodian assignments verified by General Counsel.',
      'Premature hold releases reversed and indexing status checked.',
      'DelayHold grace state reviewed on released custodian mailboxes.'
    ],
    pitfalls: [
      'Custodian hold notifications sent automatically by eDiscovery Premium can tip off subjects during covert internal security investigations—verify communication settings before adding custodians.'
    ],
    faqs: [
      { q: 'Does adding a custodian notify the employee?', a: 'Only if Legal explicitly configures and sends a hold notice workflow inside eDiscovery Premium.' },
      { q: 'Does removing a custodian delete already collected review-set data?', a: 'No, items already copied into review sets remain in the case workspace until disposed.' },
      { q: 'What RecordType covers Purview eDiscovery events?', a: 'eDiscovery actions emit under Discovery/SecurityComplianceCenter record types in Unified Audit Logs.' }
    ]
  },
  {
    slug: 'ediscovery-review-set-export-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'eDiscovery Review Set Export Audit',
    title: 'Investigating eDiscovery Premium Review Set Exports and Access Logs',
    description: 'Audit Microsoft Purview eDiscovery Premium review set exports, query filters, and Azure staging downloads to protect sensitive legal bundles.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'eDiscovery review set export',
    mitreId: 'T1567',
    relatedRules: ['AV-012', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'eDiscovery Premium review set exports package curated collections of emails, chats, and attachments into downloadable load files and native archives. Auditing ReviewSetExport events reveals who requested each bundle, how many items exited, whether redactions applied, and which destination storage account received legal production data.',
    intro: [
      'Review sets concentrate an organization’s most sensitive privileged records into one workspace. A single leaked or unauthorized review set export exposes attorney-client communications, HR records, and trade secrets simultaneously.',
      'Tracking export requests and download destinations preserves strict chain-of-custody records required in litigation and breach response.'
    ],
    deepDive: [
      'AuditData captures CaseName, ReviewSetName, ExportName, ItemCount, ExportOptions (native vs. PDF/redacted), and UserId. Monitoring external Azure Storage destinations catches misdirected exports pushed to unauthorized cloud accounts.'
    ],
    scenario: [
      'An export job from case "Employment_Lit_09" exported 14,500 unredacted items via legal.vendor@contoso-demo.invalid from 192.0.2.82 outside approved review hours. Audit correlation identified the export destination and confirmed suspension before bulk copy finished.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Review set export/access operation', 'ReviewSetExport or ReviewSetDownload'],
      ['AuditData.CaseName', 'Parent legal investigation case', 'High-sensitivity litigation matter'],
      ['AuditData.ReviewSetName', 'Source review workspace name', 'Tracks specific curated evidence pool'],
      ['AuditData.ItemCount / Size', 'Volume of documents exported', 'Unexpected multi-gigabyte spike'],
      ['AuditData.UserId', 'Reviewer requesting export', 'External vendor or exiting counsel'],
      ['AuditData.ExportDestination', 'Microsoft-managed vs. custom storage', 'Unrecognized external Azure container']
    ],
    comparisonTitle: 'Managed Export vs. Custom Storage Export',
    comparisonHeaders: ['Destination', 'Control Level', 'Forensic Check'],
    comparisonRows: [
      ['Microsoft-Managed Staging', 'Download via Purview UI/SAS token', 'Monitor download actor & IP'],
      ['Corporate Azure Blob', 'Tenant-owned private endpoint', 'Verify subscription & RBAC ownership'],
      ['External Storage URL', 'Data leaves tenant boundary immediately', 'Validate signed vendor NDA & key expiry']
    ],
    jsonTitle: 'Sample ReviewSetExport Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-10T20:14:50Z",\n  "Operation": "ReviewSetExport",\n  "Workload": "SecurityComplianceCenter",\n  "CaseName": "Employment_Lit_09",\n  "ReviewSetName": "Primary_Review",\n  "UserId": "legal.vendor@contoso-demo.invalid",\n  "ClientIP": "192.0.2.82",\n  "ItemCount": 14500,\n  "ExportDestination": "CustomerProvidedAzureStorage"\n}',
    jsonWalkthrough: [
      'CustomerProvidedAzureStorage paired with an external vendor identity demands immediate verification that the target storage subscription belongs to authorized counsel.'
    ],
    commandTitle: 'Audit Review Set Exports in UAL',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-11 -Operations ReviewSetExport,ReviewSetCreated,ReviewSetDeleted -ResultSize 1000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Review Set Export Hit',
    commandOutputSample: 'CreationDate         Operations       UserIds                            ItemCount\n2026-12-10 20:14:50  ReviewSetExport  legal.vendor@contoso-demo.invalid  14500',
    triageSteps: [
      'Audit all ReviewSetExport events monthly or via real-time high-volume alerting.',
      'Confirm ExportDestination matches tenant-approved Azure storage or authorized legal counsel accounts.',
      'Check whether redaction rules ran when exporting privileged or mixed HR datasets.',
      'Document every approved production export inside the case chain-of-custody ledger.'
    ],
    verificationChecklist: [
      'Unapproved external Azure storage destinations blocked or revoked.',
      'Export counts reconciled against Legal production logs.',
      'Vendor eDiscovery accounts deactivated promptly at engagement close.'
    ],
    pitfalls: [
      'Exporting native files from a review set can strip visual redactions unless PDF conversion with redaction burn-in is explicitly selected.'
    ],
    faqs: [
      { q: 'Does Purview track individual item views in a review set?', a: 'Yes, review set audit logs capture document open, tag, redaction, and download actions inside the workspace.' },
      { q: 'Why restrict customer-provided Azure storage exports?', a: 'Entering an unauthorized SAS URL routes sensitive litigation archives straight into an attacker-controlled storage account.' },
      { q: 'Can export logs prove chain of custody?', a: 'Yes, combining ReviewSetExport records with file hashes and load-file manifests documents every transfer step.' }
    ]
  },
  {
    slug: 'new-unifiedauditlogretentionpolicy-audit',
    layoutVariant: 'reference',
    seoTitle: 'New-UnifiedAuditLogRetentionPolicy Audit',
    title: 'Auditing New-UnifiedAuditLogRetentionPolicy Policies for Forensic Coverage',
    description: 'Inspect New-UnifiedAuditLogRetentionPolicy creations in Microsoft Purview to ensure critical security workloads retain logs for 1 year or longer.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'New-UnifiedAuditLogRetentionPolicy',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'New-UnifiedAuditLogRetentionPolicy configures custom retention durations—up to 1 year with Audit Premium or 10 years with the add-on—for specified Microsoft 365 workloads and operations. Auditing policy creation ensures critical forensic logs remain available for long-dwell intrusions and prevents shadow short-retention overrides from starving investigations.',
    intro: [
      'Default Purview audit retention covers 180 days, which often falls short for complex intellectual property theft or nation-state intrusions discovered months later.',
      'Custom audit retention policies fix that gap—provided they are created accurately, prioritized properly, and protected against tampering.'
    ],
    deepDive: [
      'Parameters define RecordTypes, Operations, UserIds, RetentionDuration (e.g., OneYear or TenYears), and Priority. Watch out for conflicting policies: higher-priority short-duration policies can override longer defaults for covered workloads or users.'
    ],
    scenario: [
      'A compliance lead (compliance.lead@contoso-demo.invalid) configured a 1-year retention rule via New-UnifiedAuditLogRetentionPolicy from 192.0.2.47 covering Exchange and Entra activities. Reviewing Priority values caught a lower-number conflicting policy that inadvertently capped retention at 90 days for privileged mailboxes.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'New-UnifiedAuditLogRetentionPolicy', 'Tracks creation of audit retention rules'],
      ['AuditData.Parameters.RetentionDuration', 'Retention span (90d, 180d, 1y, 10y)', 'Unexpected short duration creates blind spot'],
      ['AuditData.Parameters.RecordTypes', 'M365 workloads included', 'Missing Exchange, Entra, or SharePoint'],
      ['AuditData.Parameters.Operations', 'Specific cmdlets/actions scoped', 'Narrow scope may skip tamper events'],
      ['AuditData.Parameters.Priority', 'Precedence order (lower wins)', 'High-priority short rule overrides long'],
      ['AuditData.Parameters.UserIds', 'Target accounts covered', 'Verify executive/admin accounts included']
    ],
    comparisonTitle: 'Audit Retention Duration Options',
    comparisonHeaders: ['Duration Tier', 'License Requirement', 'Forensic Fit'],
    comparisonRows: [
      ['180 Days (Default)', 'Audit Standard (E3)', 'Short-dwell BEC triage only'],
      ['1 Year', 'Audit Premium (E5 / Add-on)', 'Baseline enterprise IR requirement'],
      ['Up to 10 Years', '10-Year Audit Add-On', 'Regulated finance, healthcare, legal']
    ],
    jsonTitle: 'Sample New-UnifiedAuditLogRetentionPolicy Event',
    jsonSample: '{\n  "CreationTime": "2026-12-11T11:05:33Z",\n  "Operation": "New-UnifiedAuditLogRetentionPolicy",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "compliance.lead@contoso-demo.invalid",\n  "ClientIP": "192.0.2.47",\n  "Parameters": [\n    { "Name": "Name", "Value": "Admin-Audit-1Yr" },\n    { "Name": "RetentionDuration", "Value": "OneYear" },\n    { "Name": "Priority", "Value": "100" }\n  ]\n}',
    jsonWalkthrough: [
      'Confirming Priority alongside RetentionDuration guarantees the newly created 1-year rule is not shadowed by an unintended shorter rule.'
    ],
    commandTitle: 'List Active Audit Log Retention Policies',
    commandSample: 'Connect-IPPSSession\nGet-UnifiedAuditLogRetentionPolicy |\n  Select-Object Name, Priority, RetentionDuration, Enabled, RecordTypes, Operations',
    commandOutputTitle: 'Sample Retention Inventory',
    commandOutputSample: 'Name               Priority  RetentionDuration  Enabled\nAdmin-Audit-1Yr    100       OneYear            True\nLegacy-90d-Test    10        NinetyDays         True',
    triageSteps: [
      'Enumerate all Unified Audit Log retention policies sorted ascending by Priority.',
      'Check for overlapping short-duration rules shadowing high-value admin or executive accounts.',
      'Validate critical operations (holds, eDiscovery, sign-ins, sharing) stay retained >= 1 year.',
      'Monitor New-UnifiedAuditLogRetentionPolicy alerts to prevent rogue short-retention policy insertion.'
    ],
    verificationChecklist: [
      'Zero unintended 90-day policies override 1-year security baselines.',
      'Executive and privileged roles covered explicitly under long-term retention.',
      'Audit Premium licensing verified active across scoped users.'
    ],
    pitfalls: [
      'Custom audit retention policies require Audit Premium licensing for the covered users; adding a 1-year rule without proper licenses fails to extend actual retention.'
    ],
    faqs: [
      { q: 'Does a higher or lower Priority number win?', a: 'A lower integer Priority wins when multiple policies match the same audit record (e.g., 10 overrides 100).' },
      { q: 'Do custom policies apply retroactively?', a: 'They apply to logs still within active retention at the time the policy takes effect; expired logs cannot be resurrected.' },
      { q: 'Should SIEM streaming replace Purview audit retention?', a: 'Use both: Purview serves as authoritative native backup while SIEM accelerates real-time correlation.' }
    ]
  },
  {
    slug: 'set-unifiedauditlogretentionpolicy-risks',
    layoutVariant: 'hunting',
    seoTitle: 'Set-UnifiedAuditLogRetentionPolicy Risk',
    title: 'Hunting Set-UnifiedAuditLogRetentionPolicy Downgrades and Blind Spots',
    description: 'Detect unauthorized edits to Purview audit log retention rules that shorten RetentionDuration or exclude sensitive accounts from logging history.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Set-UnifiedAuditLogRetentionPolicy risk',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'Set-UnifiedAuditLogRetentionPolicy modifies existing Microsoft Purview audit log retention rules in place. Attackers abuse this cmdlet to shorten RetentionDuration, raise Priority integers behind weaker competing rules, disable active policies, or drop specific RecordTypes—shrinking historic forensic visibility quietly without disabling tenant Unified Audit Logging outright.',
    intro: [
      'Turning off Unified Audit Logging completely triggers obvious alarms across security monitors. Quietly weakening an existing audit retention policy achieves subtler evasion by shortening lookback horizons.',
      'Hunting Set-UnifiedAuditLogRetentionPolicy keeps long-term forensic memory intact before aging jobs purge historical attacker tracks.'
    ],
    deepDive: [
      'Examine every Parameters change altering RetentionDuration, Enabled, RecordTypes, Operations, or Priority. Even flipping a policy covering SharePoint or Exchange from OneYear down to NinetyDays silently erases months of prior intrusion evidence.'
    ],
    scenario: [
      'A compromised Compliance Admin (svc.comp@contoso-demo.invalid) ran Set-UnifiedAuditLogRetentionPolicy from 198.51.100.214 changing the 1-year admin policy to NinetyDays and removing RecordType AzureActiveDirectory. Alerting restored the original configuration within 20 minutes.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Set-UnifiedAuditLogRetentionPolicy', 'Modifies existing retention policy'],
      ['AuditData.Parameters.RetentionDuration', 'New retention span value', 'Drop from OneYear/TenYears to NinetyDays'],
      ['AuditData.Parameters.Priority', 'Precedence integer', 'Raised above a shorter competing rule'],
      ['AuditData.Parameters.RecordTypes', 'Modified workload list', 'Removal of Entra, Exchange, or SharePoint'],
      ['AuditData.Parameters.Enabled', 'Policy toggle', 'Set to False silently'],
      ['AuditData.UserId / ClientIP', 'Admin identity and source IP', 'Off-hours change from unapproved IP']
    ],
    comparisonTitle: 'Subtle Audit Retention Weakening Patterns',
    comparisonHeaders: ['Modification', 'Blind Spot Created', 'Severity'],
    comparisonRows: [
      ['Shorten RetentionDuration', 'Expires historic logs months early', 'Critical'],
      ['Remove RecordTypes', 'Stops extended retention for key workload', 'High'],
      ['Disable Policy', 'Reverts to default 180-day ceiling', 'Critical'],
      ['Bump Priority Integer', 'Lets shorter rule take precedence', 'High']
    ],
    jsonTitle: 'Sample Set-UnifiedAuditLogRetentionPolicy Tamper Event',
    jsonSample: '{\n  "CreationTime": "2026-12-11T23:05:44Z",\n  "Operation": "Set-UnifiedAuditLogRetentionPolicy",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "svc.comp@contoso-demo.invalid",\n  "ClientIP": "198.51.100.214",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Admin-Audit-1Yr" },\n    { "Name": "RetentionDuration", "Value": "NinetyDays" }\n  ]\n}',
    jsonWalkthrough: [
      'A direct reduction from OneYear to NinetyDays on an admin audit policy is a textbook indicator of defense impairment requiring instant rollback.'
    ],
    commandTitle: 'Alert on Audit Retention Policy Edits',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-12 -Operations Set-UnifiedAuditLogRetentionPolicy -ResultSize 1000 |\n  Select-Object CreationDate, UserIds, AuditData',
    commandOutputTitle: 'Sample Policy Modification Hit',
    commandOutputSample: 'CreationDate         UserIds                            Policy            NewDuration\n2026-12-11 23:05:44  svc.comp@contoso-demo.invalid      Admin-Audit-1Yr   NinetyDays',
    triageSteps: [
      'Treat every Set-UnifiedAuditLogRetentionPolicy event outside change tickets as high severity.',
      'Diff current Get-UnifiedAuditLogRetentionPolicy output against last known-good baseline JSON.',
      'Restore original RetentionDuration, Priority, and RecordTypes immediately.',
      'Audit the executing account for signs of credential compromise or unauthorized role elevation.'
    ],
    verificationChecklist: [
      'Retention policy baseline restored and verified via Get-UnifiedAuditLogRetentionPolicy.',
      'No unscheduled policy reductions left active.',
      'External SIEM log stream verified uninterrupted during edit window.'
    ],
    pitfalls: [
      'Because lowering RetentionDuration applies immediately to aged records inside Purview cleanup queues, delaying rollback risks irreversible expiration of older telemetry.'
    ],
    faqs: [
      { q: 'Does shortening retention affect logs already forwarded to SIEM?', a: 'No, external SIEM copies remain intact according to SIEM workspace retention settings.' },
      { q: 'Can an attacker hide Set-UnifiedAuditLogRetentionPolicy?', a: 'No, the modification itself emits immutably into Unified Audit Logs immediately upon execution.' },
      { q: 'Why alert on Priority changes?', a: 'A rule left Enabled with OneYear can still be defeated if its Priority shifts behind a 90-day competing rule.' }
    ]
  },
  {
    slug: 'remove-unifiedauditlogretentionpolicy-ual',
    layoutVariant: 'playbook',
    seoTitle: 'Remove-UnifiedAuditLogRetentionPolicy',
    title: 'Detecting Remove-UnifiedAuditLogRetentionPolicy Deletion in Purview Logs',
    description: 'Catch unauthorized deletion of Microsoft Purview audit log retention policies to stop early expiry of critical forensic evidence.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Remove-UnifiedAuditLogRetentionPolicy',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Remove-UnifiedAuditLogRetentionPolicy deletes a custom Microsoft Purview audit retention rule, dropping covered logs back to default 180-day or competing shorter retention windows. Alerting immediately on removal—and maintaining offline configuration snapshots plus SIEM exports—prevents attackers from wiping long-term forensic visibility prior to incident discovery.',
    intro: [
      'Deleting a custom audit retention policy takes one command and leaves zero visual warning banner in the main Microsoft 365 Admin Center dashboard.',
      'Immediate monitoring on Remove-UnifiedAuditLogRetentionPolicy ensures compliance and SOC teams catch erasure attempts before historical records age out.'
    ],
    deepDive: [
      'SecurityComplianceCenter logs record Identity, UserId, ClientIP, and ResultStatus. Pair alerts with automated weekly JSON backups of Get-UnifiedAuditLogRetentionPolicy so deleted rules can be reconstructed exactly without guessing original RecordTypes or Operations arrays.'
    ],
    scenario: [
      'During post-compromise cleanup, attacker session admin.ops2@contoso-demo.invalid executed Remove-UnifiedAuditLogRetentionPolicy against "TenYear-SEC-Audit" from 203.0.113.112. Immediate SIEM notification allowed responders to recreate the policy within an hour before any aged records expired.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Remove-UnifiedAuditLogRetentionPolicy', 'High-signal audit defense impairment'],
      ['AuditData.Parameters.Identity', 'Deleted retention policy name', 'Identify missing workload/duration scope'],
      ['AuditData.ResultStatus', 'Succeeded vs. Failed outcome', 'Succeeded drops tenant retention immediately'],
      ['AuditData.UserId', 'Admin deleting policy', 'Verify ticket and PIM activation log'],
      ['AuditData.ClientIP', 'Source IP executing cmdlet', 'Unrecognized cloud VPS or foreign IP'],
      ['AuditData.CreationTime', 'UTC deletion timestamp', 'Anchor for recovery window measurement']
    ],
    comparisonTitle: 'Impact of Deleting Audit Retention Policies',
    comparisonHeaders: ['Fallback State', 'Effect on Older Logs', 'Urgency'],
    comparisonRows: [
      ['Another 1-Year Policy Covers', 'Minimal immediate loss', 'High; verify overlap completeness'],
      ['Drops to Default 180 Days', 'Logs > 180d risk rapid expiry', 'Critical; recreate immediately'],
      ['No Backup Snapshot Available', 'Slow rebuild; scope guessing risk', 'Add weekly config export job']
    ],
    jsonTitle: 'Sample Remove-UnifiedAuditLogRetentionPolicy Event',
    jsonSample: '{\n  "CreationTime": "2026-12-12T05:19:08Z",\n  "Operation": "Remove-UnifiedAuditLogRetentionPolicy",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "admin.ops2@contoso-demo.invalid",\n  "ClientIP": "203.0.113.112",\n  "ResultStatus": "Succeeded",\n  "Parameters": [{ "Name": "Identity", "Value": "TenYear-SEC-Audit" }]\n}',
    jsonWalkthrough: [
      'This single event represents a critical loss of compliance posture; verify SIEM backups immediately and recreate the rule from archived baseline configuration.'
    ],
    commandTitle: 'Backup & Monitor Audit Retention Policies',
    commandSample: 'Connect-IPPSSession\nGet-UnifiedAuditLogRetentionPolicy | ConvertTo-Json -Depth 5 | Out-File .\\AuditRetention_Baseline.json\nSearch-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-13 -Operations Remove-UnifiedAuditLogRetentionPolicy',
    commandOutputTitle: 'Sample Removal Detection Output',
    commandOutputSample: 'CreationDate         Operations                             UserIds\n2026-12-12 05:19:08  Remove-UnifiedAuditLogRetentionPolicy  admin.ops2@contoso-demo.invalid',
    triageSteps: [
      'Escalate every Remove-UnifiedAuditLogRetentionPolicy event immediately for ticket verification.',
      'Recreate the deleted policy using your archived baseline JSON snapshot if unauthorized.',
      'Verify SIEM ingestion remained live and unaffected across the same timeframe.',
      'Revoke privileged sessions and review all other Purview changes made by the same actor.'
    ],
    verificationChecklist: [
      'Deleted policy restored with exact RecordTypes, Priority, and RetentionDuration.',
      'Aged logs confirmed intact via test Search-UnifiedAuditLog query >180 days back.',
      'Weekly baseline JSON backup automated to read-only repository.'
    ],
    pitfalls: [
      'Without an external SIEM stream or regular config export, reconstructing exact deleted policy parameters relies solely on historical New-/Set- audit records.'
    ],
    faqs: [
      { q: 'Does deleting a policy immediately wipe logs under 180 days?', a: 'No, default Audit Standard retains logs up to 180 days; only logs beyond default duration risk premature expiry.' },
      { q: 'Does Preservation Lock apply to audit log retention policies?', a: 'No, Preservation Lock applies to data retention policies—not audit retention—making monitoring and SIEM backup vital.' },
      { q: 'Who can remove an audit retention policy?', a: 'Accounts holding Organization Management or Audit Logs / Audit Manager RBAC permissions.' }
    ]
  },
  {
    slug: 'purview-insider-risk-alert-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Insider Risk Management Alert Audits',
    title: 'Auditing Microsoft Purview Insider Risk Management Alerts and Case Access',
    description: 'Review Insider Risk Management alert triage, anonymization toggles, and case-view audit records in Microsoft Purview for governance integrity.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Insider Risk alert audit',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'Microsoft Purview Insider Risk Management emits audit records whenever investigators view alerts, unmask anonymized identities, export case evidence, or dismiss risk warnings. Auditing these actions prevents misuse of employee surveillance telemetry, verifies timely triage of high-severity exfiltration chains, and protects legal admissibility.',
    intro: [
      'Insider Risk Management correlates DLP matches, USB copies, downloads, and HR resignation signals into risk scores. Because those alerts expose highly sensitive employee activity, strict oversight of who accesses, unmasks, or dismisses cases matters legally and operationally.',
      'Auditing Insider Risk admin activity catches both neglected alerts and rogue analysts peeking at executive profiles or silently closing real exfiltration cases.'
    ],
    deepDive: [
      'Focus on operations covering alert resolution (dismissed vs. escalated to case), anonymization unmasking, role edits, and policy exclusions. Unmasking identities across unrelated departments or repeatedly dismissing high-severity alerts warrants governance review.'
    ],
    scenario: [
      'A privacy audit flagged ir.analyst@contoso-demo.invalid from 192.0.2.133 unmasking 12 anonymized alerts outside assigned HR cases and dismissing two departing-employee download alerts without comments. Audit review triggered immediate role review and re-opened both exfiltration cases.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Insider Risk action or triage event', 'Unmask, DismissAlert, or PolicyUpdated'],
      ['AuditData.AlertId / CaseId', 'Target alert or investigation ID', 'High-severity alert dismissed quickly'],
      ['AuditData.UserId', 'Investigator performing action', 'Outside assigned privacy/legal cohort'],
      ['AuditData.Resolution', 'Dismissed, Escalated, or Benign', 'High-risk alert closed without notes'],
      ['AuditData.PolicyName', 'Triggering Insider Risk policy', 'Data leaks or departing-user theft'],
      ['AuditData.ClientIP', 'Investigator source IP', 'Verify corporate VPN / PAW compliance']
    ],
    comparisonTitle: 'Governance Checks on Insider Risk Activity',
    comparisonHeaders: ['Action', 'Expected Pattern', 'Red Flag'],
    comparisonRows: [
      ['Identity Unmask', 'Only with documented case approval', 'Bulk unmasking with no case escalation'],
      ['Alert Dismissal', 'Includes clear rationale comment', 'Fast closure on high-score sequence'],
      ['Policy Exclusion', 'Approved service account whitelist', 'Adding individual exec or analyst'],
      ['Evidence Export', 'Routed to HR/Legal matter folder', 'Unlogged local download burst']
    ],
    jsonTitle: 'Sample Insider Risk Alert Dismissal Event',
    jsonSample: '{\n  "CreationTime": "2026-12-12T16:41:22Z",\n  "Operation": "InsiderRiskAlertUpdated",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "ir.analyst@contoso-demo.invalid",\n  "ClientIP": "192.0.2.133",\n  "AlertId": "IRM-2026-00841",\n  "Resolution": "Dismissed",\n  "Comments": ""\n}',
    jsonWalkthrough: [
      'Blank Comments on a dismissed Insider Risk alert breaks defensibility and can mask intentional suppression of genuine exfiltration signals.'
    ],
    commandTitle: 'Export Insider Risk Management Audit Events',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-13 -FreeText "InsiderRisk" -ResultSize 2000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Triage Audit Rows',
    commandOutputSample: 'CreationDate         Operations               UserIds                         Resolution\n2026-12-12 16:41:22  InsiderRiskAlertUpdated  ir.analyst@contoso-demo.invalid Dismissed',
    triageSteps: [
      'Review Insider Risk audit exports monthly with Privacy, HR, and Legal governance leads.',
      'Reopen any high-severity alert dismissed without explanatory comments or manager confirmation.',
      'Audit role-group membership to keep unmasking rights separated from IT admin roles.',
      'Cross-check policy exclusion lists to confirm no active employees were quietly exempted.'
    ],
    verificationChecklist: [
      'Dismissed high-risk alerts verified with written triage rationale.',
      'Insider Risk unmask permissions restricted behind least privilege.',
      'Policy exclusion changes matched against signed governance tickets.'
    ],
    pitfalls: [
      'By default Insider Risk anonymizes usernames in triage views; keep Privacy Controls enabled so IT admins cannot inadvertently inspect employee risk histories without authorized escalation.'
    ],
    faqs: [
      { q: 'Are Insider Risk Management admin actions logged in UAL?', a: 'Yes, alert actions, case creation, policy edits, and analyst views are recorded in Purview audit telemetry.' },
      { q: 'Should IT Global Admins view Insider Risk alerts?', a: 'No, separate Insider Risk Investigator/Analyst roles from IT infrastructure admins to protect privacy.' },
      { q: 'Can Insider Risk ingest HR resignation dates?', a: 'Yes, HR data connectors automate departing-user risk triggers for notice-period monitoring.' }
    ]
  },
  {
    slug: 'purview-communication-compliance-audit',
    layoutVariant: 'reference',
    seoTitle: 'Communication Compliance Audit Guide',
    title: 'Auditing Microsoft Purview Communication Compliance Policies and Events',
    description: 'Monitor Communication Compliance policy changes, reviewer accesses, and remediation actions in Microsoft Purview Unified Audit Logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Communication Compliance audit',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Microsoft Purview Communication Compliance monitors messages across Exchange, Teams, and third-party channels for regulatory violations, insider collusion, and sensitive data leaks. Auditing reviewer accesses, policy edits, sampling reductions, and message removals confirms supervisory review integrity and catches unauthorized tampering with compliance surveillance scopes.',
    intro: [
      'Regulated finance, healthcare, and legal firms rely on Communication Compliance to prove active supervisory oversight of employee messaging.',
      'Auditing the compliance system itself—who altered classifiers, dropped monitored groups, or cleared flagged items—prevents silent supervisory blind spots.'
    ],
    deepDive: [
      'Track policy creation/editing/disabling operations alongside reviewer actions (TagMessage, RemoveMessageFromTeams, EscalateToCase). Notice that shrinking review sampling percentages or removing monitored trader groups effectively blinds supervisory controls without stopping policy execution.'
    ],
    scenario: [
      'During an SEC exam readiness check, compliance@contoso-demo.invalid uncovered a policy edit from 198.51.100.130 lowering email sampling on a trading desk policy from 100% to 5%. UAL records traced the unapproved update to an elevated ops ticket closed without legal sign-off.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Policy edit or reviewer action', 'Policy updated, message removed, or escalated'],
      ['AuditData.PolicyName', 'Supervisory policy affected', 'Regulated desk or executive comms policy'],
      ['AuditData.Parameters.SamplingPercentage', 'Share of messages reviewed', 'Sudden drop reduces oversight coverage'],
      ['AuditData.Parameters.ExcludedGroups', 'Groups skipped by monitoring', 'Regulated group added unexpectedly'],
      ['AuditData.UserId', 'Admin or reviewer identity', 'Unauthorized reviewer viewing private chats'],
      ['AuditData.ClientIP', 'Origin IP executing action', 'Non-corporate or foreign network']
    ],
    comparisonTitle: 'Supervisory Integrity Risk Indicators',
    comparisonHeaders: ['Change', 'Regulatory Impact', 'Audit Action'],
    comparisonRows: [
      ['Sampling % Reduced', 'Drops messages from mandatory review', 'Verify written compliance approval'],
      ['Reviewer Added', 'Exposes flagged private messages', 'Check conflict of interest / role'],
      ['Policy Disabled', 'Halts supervisory monitoring entirely', 'Restore immediately & escalate'],
      ['Flagged Item Resolved Fast', 'Potential rubber-stamping', 'Random secondary QA audit sample']
    ],
    jsonTitle: 'Sample Communication Compliance Policy Update',
    jsonSample: '{\n  "CreationTime": "2026-12-13T09:30:11Z",\n  "Operation": "SupervisoryReviewPolicyUpdated",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "ops.ticket@contoso-demo.invalid",\n  "ClientIP": "198.51.100.130",\n  "PolicyName": "Trading Desk Oversight",\n  "SamplingPercentage": 5\n}',
    jsonWalkthrough: [
      'A steep drop in SamplingPercentage leaves 95% of regulated desk communications unreviewed while the policy continues showing Active in dashboards.'
    ],
    commandTitle: 'Audit Supervisory Policy Changes in UAL',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-14 -FreeText "SupervisoryReview" -ResultSize 1000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Supervisory Edit Hit',
    commandOutputSample: 'CreationDate         Operations                      UserIds\n2026-12-13 09:30:11  SupervisoryReviewPolicyUpdated  ops.ticket@contoso-demo.invalid',
    triageSteps: [
      'Audit policy edits, sampling reductions, and exclusion additions quarterly and on real-time alerts.',
      'Validate reviewer rosters against conflict-of-interest and supervisory licensing lists.',
      'Spot-check resolved alerts periodically to ensure reviewers document meaningful decisions.',
      'Export supervisory audit logs for external regulatory exam evidence packs.'
    ],
    verificationChecklist: [
      'Sampling rates verified compliant with internal supervisory policies.',
      'No unauthorized group exclusions remain active.',
      'Reviewer access scoped strictly to authorized compliance leads.'
    ],
    pitfalls: [
      'Legacy naming conventions still label several Communication Compliance audit operations as SupervisoryReview inside raw UAL payloads; search both terms.'
    ],
    faqs: [
      { q: 'Does Communication Compliance cover Microsoft Teams chats?', a: 'Yes, it captures Teams channel messages, private chats, and Exchange emails when scoped properly.' },
      { q: 'Can admins detect reviewers peeking at unrelated messages?', a: 'Yes, scoping reviewer policies plus monitoring audit logs highlights unauthorized accesses.' },
      { q: 'Does lowering sampling percentage disable the policy?', a: 'No, the policy stays enabled—making silent sampling drops easy to miss without audit review.' }
    ]
  },
  {
    slug: 'exchange-default-mailbox-audit-actions',
    layoutVariant: 'reference',
    seoTitle: 'Default Mailbox Audit Actions Check',
    title: 'Checking Default Exchange Online Mailbox Audit Actions Set for Forensics',
    description: 'Verify Exchange Online default AuditAdmin, AuditDelegate, and AuditOwner actions so MailItemsAccessed and deletions always log during BEC.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'default mailbox audit actions',
    mitreId: 'T1562',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'Exchange Online enables mailbox auditing by default across three action sets: AuditAdmin, AuditDelegate, and AuditOwner. Security teams verify OrganizationConfig.AuditDisabled=false, active AuditBypassAssociation exceptions, and intact DefaultAuditSet flags to confirm critical events such as MailItemsAccessed, SoftDelete, HardDelete, SendAs, and UpdateInboxRules always record during intrusions.',
    intro: [
      'During BEC triage, discovering missing MailItemsAccessed or SendAs records turns forensic scoping into guesswork. Usually the root cause is not an outage, but disabled auditing or customized mailboxes missing default action sets.',
      'Running regular posture checks across tenant and mailbox audit defaults guarantees every mailbox emits actionable telemetry before compromise happens.'
    ],
    deepDive: [
      'When AuditEnabled is on and DefaultAuditSet remains intact, Exchange tracks admin, delegate, and owner access automatically (with MailItemsAccessed requiring eligible E5/Purview Audit licensing for full visibility). Watch out for AuditDisabled=true at tenant level or AuditBypassAssociation entries exempting specific accounts.'
    ],
    scenario: [
      'An IR team checking why exec.vp@contoso-demo.invalid lacked MailItemsAccessed rows discovered AuditBypassEnabled set to True on a legacy migration account configured from 198.51.100.12 and two mailboxes missing default owner actions. Fixing defaults restored full telemetry coverage across leadership.'
    ],
    fieldTable: [
      ['OrganizationConfig.AuditDisabled', 'Tenant-wide mailbox audit kill switch', 'True halts all mailbox auditing globally'],
      ['DefaultAuditSet', 'Active default action groups', 'Missing Admin, Delegate, or Owner'],
      ['AuditOwner', 'Actions logged for mailbox owner', 'Must include MailItemsAccessed & HardDelete'],
      ['AuditDelegate', 'Actions logged for delegates/FullAccess', 'Tracks SendAs, SendOnBehalf, deletes'],
      ['AuditAdmin', 'Actions logged for admins/eDiscovery', 'Covers admin opens and rule edits'],
      ['MailboxAuditBypassAssociation', 'Accounts exempt from audit logging', 'Unexpected human or executive entry']
    ],
    comparisonTitle: 'Exchange Online Mailbox Audit Action Sets',
    comparisonHeaders: ['Action Set', 'Who It Covers', 'Must-Have Forensic Events'],
    comparisonRows: [
      ['AuditOwner', 'Mailbox owner / stolen session', 'MailItemsAccessed, SoftDelete, HardDelete, UpdateInboxRules'],
      ['AuditDelegate', 'Delegates & FullAccess users', 'MailItemsAccessed, SendAs, SendOnBehalf, SoftDelete'],
      ['AuditAdmin', 'Admins & service access', 'MailItemsAccessed, SearchQuery, HardDelete, Update']
    ],
    jsonTitle: 'Representative Organization & Mailbox Audit State',
    jsonSample: '{\n  "Identity": "exec.vp@contoso-demo.invalid",\n  "AuditEnabled": true,\n  "DefaultAuditSet": ["Admin", "Delegate", "Owner"],\n  "AuditBypassEnabled": false,\n  "AuditLogAgeLimit": "180.00:00:00"\n}',
    jsonWalkthrough: [
      'Confirming AuditBypassEnabled=false alongside all three DefaultAuditSet entries verifies Microsoft-managed defaults protect the mailbox.'
    ],
    commandTitle: 'Verify Tenant & Mailbox Audit Defaults',
    commandSample: 'Get-OrganizationConfig | Select-Object AuditDisabled\nGet-MailboxAuditBypassAssociation | Where-Object { $_.AuditBypassEnabled -eq $true }\nGet-EXOMailbox -ResultSize Unlimited -Properties AuditEnabled,DefaultAuditSet,AuditLogAgeLimit |\n  Where-Object { $_.AuditEnabled -eq $false -or $_.DefaultAuditSet.Count -lt 3 }',
    commandOutputTitle: 'Sample Healthy Output Check',
    commandOutputSample: 'AuditDisabled\n-------------\nFalse\n(0 unexpected bypass associations)',
    triageSteps: [
      'Verify Get-OrganizationConfig returns AuditDisabled = False across the tenant.',
      'Enumerate Get-MailboxAuditBypassAssociation and confirm zero unauthorized human accounts appear.',
      'Check mailboxes lacking full DefaultAuditSet coverage (Admin, Delegate, Owner).',
      'Alert on Set-OrganizationConfig or Set-MailboxAuditBypassAssociation changes in real time.'
    ],
    verificationChecklist: [
      'Tenant AuditDisabled confirmed False.',
      'Audit bypass associations restricted strictly to documented system accounts.',
      'All executive and finance mailboxes verified logging default Owner/Delegate/Admin actions.'
    ],
    pitfalls: [
      'Customizing any single mailbox audit action array removes that set from Microsoft’s automatic DefaultAuditSet updates—meaning future newly added forensic actions won’t enroll automatically.'
    ],
    faqs: [
      { q: 'Is mailbox auditing enabled by default in Exchange Online?', a: 'Yes, Microsoft enables mailbox auditing by default for all user, shared, and group mailboxes unless explicitly disabled.' },
      { q: 'What does AuditBypassAssociation do?', a: 'It completely suppresses mailbox audit logging for that account, making unauthorized bypass entries critical evasion indicators.' },
      { q: 'Does default mailbox auditing capture MailItemsAccessed?', a: 'Yes, on supported licenses (such as M365 E5 or Audit Premium add-on) where default sets remain active.' }
    ]
  },
  {
    slug: 'exchange-custom-mailbox-audit-actions-guide',
    layoutVariant: 'walkthrough',
    seoTitle: 'Custom MailboxAuditLogSet Guide',
    title: 'Customizing Exchange Mailbox Audit Actions Without Breaking Default Sets',
    description: 'Safely customize Exchange Online AuditOwner, AuditDelegate, and AuditAdmin action sets while preserving forensic MailItemsAccessed coverage.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'custom mailbox audit actions',
    mitreId: 'T1562',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Customizing Exchange Online mailbox audit actions lets defenders add extra noisy-but-valuable actions like MessageBind or FolderBind on high-value mailboxes. However, manually editing AuditOwner, AuditDelegate, or AuditAdmin drops that set out of Microsoft’s DefaultAuditSet—requiring careful additive updates via PowerShell and ongoing drift audits.',
    intro: [
      'Occasionally high-risk executive or treasury mailboxes justify logging extra events beyond Microsoft defaults. Yet a common administrative mistake—overwriting an array instead of adding to it—accidentally drops SoftDelete, SendAs, or MailItemsAccessed entirely.',
      'Following safe additive PowerShell syntax preserves complete incident coverage while verifying no attacker strips actions silently.'
    ],
    deepDive: [
      'Always use @{Add="..."} syntax with Set-Mailbox rather than replacing the whole list. Periodically audit DefaultAuditSet and explicitly verify whether customized mailboxes still contain mandatory DFIR actions like HardDelete, UpdateInboxRules, SendAs, and MailItemsAccessed.'
    ],
    scenario: [
      'An engineer working from 192.0.2.177 aiming to add extra folder logging on cfo@contoso-demo.invalid replaced AuditOwner with a 2-item list, accidentally dropping UpdateInboxRules and MailItemsAccessed for two weeks. Auditing action arrays caught the regression and restored full coverage using DefaultAuditSet reset.'
    ],
    fieldTable: [
      ['AuditData.Parameters.AuditOwner', 'Explicit owner actions applied', 'Short overwritten list drops forensics'],
      ['AuditData.Parameters.DefaultAuditSet', 'Managed default flag list', 'Emptied when actions customized manually'],
      ['AuditData.Operation', 'Set-Mailbox modifying audit lists', 'Removing HardDelete or MailItemsAccessed'],
      ['AuditData.UserId', 'Admin editing audit config', 'Unexpected non-security role'],
      ['AuditLogAgeLimit', 'Local mailbox audit log retention', 'Shortened below 90–180 day policy'],
      ['AuditData.ClientIP', 'Source IP of cmdlet execution', 'Verify authorized admin workstation']
    ],
    comparisonTitle: 'Safe Additive Customization vs. Destructive Overwrite',
    comparisonHeaders: ['Method', 'PowerShell Syntax Pattern', 'Risk Profile'],
    comparisonRows: [
      ['Use Microsoft Defaults', 'Set-Mailbox -DefaultAuditSet Admin,Delegate,Owner', 'Lowest risk; receives new actions'],
      ['Additive Add Switch', '-AuditOwner @{Add="FolderBind"}', 'Safe if required actions already present'],
      ['Direct Array Replace', '-AuditOwner "MoveToDeletedItems"', 'Dangerous; wipes all omitted actions!'],
      ['Remove Switch', '-AuditOwner @{Remove="MailItemsAccessed"}', 'Critical tamper indicator']
    ],
    jsonTitle: 'Sample Risky Audit Action Removal Event',
    jsonSample: '{\n  "CreationTime": "2026-12-14T14:02:19Z",\n  "Operation": "Set-Mailbox",\n  "Workload": "Exchange",\n  "UserId": "ops.user@contoso-demo.invalid",\n  "ClientIP": "192.0.2.177",\n  "Parameters": [\n    { "Name": "Identity", "Value": "cfo@contoso-demo.invalid" },\n    { "Name": "AuditOwner", "Value": "@{Remove=MailItemsAccessed}" }\n  ]\n}',
    jsonWalkthrough: [
      'A Remove call targeting MailItemsAccessed or UpdateInboxRules directly weakens BEC visibility and should trigger immediate tampering triage.'
    ],
    commandTitle: 'Safely Add Actions & Audit Custom Drift',
    commandSample: '# Safe additive update (keeps existing actions):\nSet-Mailbox -Identity "cfo@contoso-demo.invalid" -AuditOwner @{Add="UpdateFolderPermissions"}\n\n# Audit mailboxes missing MailItemsAccessed in Owner set:\nGet-EXOMailbox -ResultSize Unlimited -Properties AuditOwner,DefaultAuditSet |\n  Where-Object { $_.AuditOwner -notcontains "MailItemsAccessed" -and $_.DefaultAuditSet -notcontains "Owner" }',
    commandOutputTitle: 'Sample Gap Audit Result',
    commandOutputSample: 'UserPrincipalName         DefaultAuditSet  HasMailItemsAccessed\ncfo@contoso-demo.invalid  {Admin,Delegate} False',
    triageSteps: [
      'Prefer keeping DefaultAuditSet active unless a documented executive threat model requires extras.',
      'Use @{Add="..."} exclusively when customizing actions—never overwrite arrays directly.',
      'Alert on any Set-Mailbox call invoking @{Remove=...} or dropping MailItemsAccessed / UpdateInboxRules.',
      'Re-check mailboxes missing DefaultAuditSet quarterly so they do not miss new Exchange audit operations.'
    ],
    verificationChecklist: [
      'No critical mailboxes dropped MailItemsAccessed, SendAs, or UpdateInboxRules.',
      'Accidental customizations reset cleanly using -DefaultAuditSet.',
      'Documentation updated listing every intentionally customized mailbox.'
    ],
    pitfalls: [
      'When you customize AuditOwner manually, it stops receiving future Exchange Online default actions—so review custom mailboxes whenever Microsoft releases new audit events.'
    ],
    faqs: [
      { q: 'How do I restore Microsoft default mailbox audit actions?', a: 'Run Set-Mailbox -Identity <UPN> -DefaultAuditSet Admin,Delegate,Owner to revert safely to Microsoft-managed defaults.' },
      { q: 'Does adding FolderBind impact mailbox performance?', a: 'Excessive FolderBind logging generates high audit volume; reserve extra actions for targeted high-risk mailboxes.' },
      { q: 'Will AuditAdmin edits also remove Admin from DefaultAuditSet?', a: 'Yes, each of the three sets tracks DefaultAuditSet membership independently.' }
    ]
  },
  {
    slug: 'purview-audit-premium-add-on-verification',
    layoutVariant: 'reference',
    seoTitle: 'Purview Audit Premium Verification',
    title: 'Verifying Microsoft Purview Audit Premium Licensing and Telemetry Signals',
    description: 'Confirm Microsoft Purview Audit Premium add-on provisioning, MailItemsAccessed availability, and 1-year retention coverage across M365 users.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Purview Audit Premium check',
    mitreId: 'T1562',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'Verifying Microsoft Purview Audit Premium confirms that high-value accounts carry active service plans unlocking 1-year default retention, MailItemsAccessed telemetry, Send events, and SearchQueryInitiated logging. Auditing license gaps before an incident prevents responders from discovering missing E3-only blind spots right after a BEC breach.',
    intro: [
      'Security leaders often assume buying a handful of E5 licenses protects the whole tenant. In reality, Audit Premium features apply strictly per licensed user—leaving unlicensed executives or service accounts on 180-day Standard Audit without MailItemsAccessed.',
      'Checking license provisioning and live telemetry emission guarantees zero unpleasant surprises during breach scoping.'
    ],
    deepDive: [
      'Audit Premium enables crucial forensic records: MailItemsAccessed (proving what attackers actually read), Send (tracking outbound mail via compromised tokens), and SearchQueryInitiatedExchange/SharePoint. Always validate both Entra SKU service plans and live sample events in Search-UnifiedAuditLog.'
    ],
    scenario: [
      'After an E3-to-E5 partial rollout, responders investigating suspicious sign-ins on treasury@contoso-demo.invalid from 203.0.113.45 realized the account lacked the Advanced Auditing service plan—leaving zero MailItemsAccessed logs to disprove regulatory breach impact across 18,000 inbox items.'
    ],
    fieldTable: [
      ['ServicePlan: M365_ADVANCED_AUDITING', 'Entra license flag enabling Audit Premium', 'Disabled/Missing drops user to Standard'],
      ['MailItemsAccessed', 'Proves read access by Bind vs. Sync', 'Absent on un-licensed mailboxes'],
      ['SearchQueryInitiatedExchange', 'Tracks mailbox keyword recon', 'Requires Audit Premium visibility'],
      ['SearchQueryInitiatedSharePoint', 'Tracks SharePoint keyword searches', 'Critical for detecting IP discovery'],
      ['Default Retention Window', '180 days (Std) vs. 1 year (Premium)', 'Verify 365+ day queries return data'],
      ['10-Year Audit Add-On', 'Extended regulatory retention SKU', 'Confirm assigned to regulated custodians']
    ],
    comparisonTitle: 'Purview Audit Standard vs. Audit Premium',
    comparisonHeaders: ['Capability', 'Audit Standard (E3)', 'Audit Premium (E5 / Add-on)'],
    comparisonRows: [
      ['Default Log Retention', '180 days', '1 year (up to 10 years w/ add-on)'],
      ['MailItemsAccessed', 'Limited/Absent for full scoping', 'Full Bind & Sync read forensics'],
      ['SearchQueryInitiated', 'Not included', 'Exchange & SharePoint recon logged'],
      ['API Bandwidth', 'Standard Graph/UAL throttles', 'Higher search & API capacity']
    ],
    jsonTitle: 'Illustrative Audit Premium Coverage Snapshot',
    jsonSample: '{\n  "UserPrincipalName": "treasury@contoso-demo.invalid",\n  "AssignedPlan": "M365_ADVANCED_AUDITING",\n  "ProvisioningStatus": "Success",\n  "RecentMailItemsAccessedCount7d": 142,\n  "RetentionDaysVerified": 365\n}',
    jsonWalkthrough: [
      'Pairing license verification (ProvisioningStatus=Success) with live telemetry presence confirms end-to-end Audit Premium functionality rather than relying on billing invoices alone.'
    ],
    commandTitle: 'Verify Live MailItemsAccessed & Search Telemetry',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-2) -EndDate (Get-Date) -Operations MailItemsAccessed,SearchQueryInitiatedExchange -UserIds treasury@contoso-demo.invalid -ResultSize 10 |\n  Select-Object CreationDate, Operations, UserIds',
    commandOutputTitle: 'Sample Live Confirmation Output',
    commandOutputSample: 'CreationDate         Operations           UserIds\n2026-12-14 08:11:20  MailItemsAccessed    treasury@contoso-demo.invalid',
    triageSteps: [
      'Confirm every executive, finance, legal, HR, and privileged admin holds an active Audit Premium service plan.',
      'Test live emission of MailItemsAccessed and SearchQueryInitiatedExchange for pilot accounts.',
      'Query sample logs older than 181 days to confirm custom/1-year retention functions as expected.',
      'Document any unlicensed shared or contractor mailboxes so incident teams understand coverage limits.'
    ],
    verificationChecklist: [
      'VIP and privileged cohort confirmed 100% assigned Audit Premium service plan.',
      'Live MailItemsAccessed events confirmed arriving inside UAL.',
      '1-year retention verified via historical test query.'
    ],
    pitfalls: [
      'Assigning an Audit Premium license does not retroactively generate MailItemsAccessed events for intrusions that happened before licensing took effect.'
    ],
    faqs: [
      { q: 'Does one E5 license cover the whole tenant for Audit Premium?', a: 'No, Audit Premium licensing is per-user; unlicensed mailboxes stay on Audit Standard.' },
      { q: 'How long after assigning the license do events start logging?', a: 'Provisioning usually completes within 24 hours, though verifying via test Search-UnifiedAuditLog confirms readiness.' },
      { q: 'Is the 10-year retention add-on separate from E5?', a: 'Yes, E5 grants 1-year default retention; retaining Purview audit logs up to 10 years requires the dedicated add-on SKU.' }
    ]
  },
  {
    slug: 'purview-content-explorer-access-auditing',
    layoutVariant: 'hunting',
    seoTitle: 'Purview Content Explorer Access Audit',
    title: 'Auditing Microsoft Purview Content Explorer Access to Sensitive Files',
    description: 'Monitor Purview Content Explorer view and preview audit events to prevent insider browsing or admin abuse of tenant-wide regulated data.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Purview Content Explorer audit',
    mitreId: 'T1530',
    relatedRules: ['AV-012', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Microsoft Purview Content Explorer centralizes direct viewing of every file and email matching sensitive information types or labels across the tenant. Auditing ContentExplorerView and list-access logs prevents insiders or compromised compliance accounts from using Content Explorer as a one-stop index to browse payroll, SSNs, and trade secrets.',
    intro: [
      'Content Explorer solves a genuine governance need by letting data protection teams verify classifier accuracy. Yet from a threat perspective, it doubles as a pre-indexed catalog of the tenant’s crown-jewel documents.',
      'Strict RBAC separation paired with access-log auditing stops unauthorized browsing before sensitive items are copied or photographed.'
    ],
    deepDive: [
      'Content Explorer uses dedicated Content Explorer List Viewer and Content Viewer roles—separate from general Global Admin views. Track both role assignments in Entra Audit Logs and actual document preview/browse records inside Unified Audit Logs.'
    ],
    scenario: [
      'During a routine security review, SOC noticed compliance.intern@contoso-demo.invalid viewing 64 SSN-tagged HR files in Content Explorer from 203.0.113.226 late on a Sunday. Revoking Content Explorer Content Viewer halted unauthorized browsing outside assigned DLP testing scope.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Content Explorer browse/preview action', 'Repeated document previews across sites'],
      ['AuditData.UserId', 'Role holder viewing sensitive item', 'Intern, IT helpdesk, or unexpected user'],
      ['AuditData.ObjectId / ItemName', 'Specific sensitive document previewed', 'HR, Board, or Legal repository item'],
      ['AuditData.SensitiveType', 'SIT category browsed', 'High-risk PII, credentials, or banking'],
      ['AuditData.ClientIP', 'Request source IP address', 'Non-corporate VPN or unfamiliar geo'],
      ['AuditData.CreationTime', 'UTC preview timestamp', 'Off-hours binge browsing pattern']
    ],
    comparisonTitle: 'Content Explorer Role Separation & Risk',
    comparisonHeaders: ['Role', 'Access Level', 'Risk If Over-Assigned'],
    comparisonRows: [
      ['Content Explorer List Viewer', 'Sees counts, paths, filenames only', 'Reveals where crown jewels live'],
      ['Content Explorer Content Viewer', 'Opens full plaintext file contents', 'Direct unauthorized viewing/screen-scraping'],
      ['Data Classification Admin', 'Views dashboards & configs', 'Verify doesn’t hold implicit Viewer role']
    ],
    jsonTitle: 'Sample Content Explorer Access Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-15T22:48:11Z",\n  "Operation": "ContentExplorerItemViewed",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "compliance.intern@contoso-demo.invalid",\n  "ClientIP": "203.0.113.226",\n  "SensitiveType": "U.S. Social Security Number",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/HR/Exec_Comp.xlsx"\n}',
    jsonWalkthrough: [
      'Seeing ContentExplorerItemViewed bypasses normal SharePoint site permissions because Content Viewer operates tenant-wide—making strict auditing essential.'
    ],
    commandTitle: 'Hunt Content Explorer Viewing Bursts',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-08 -EndDate 2026-12-16 -FreeText "ContentExplorer" -ResultSize 2000 |\n  Group-Object UserIds | Sort-Object Count -Descending | Select-Object Count, Name',
    commandOutputTitle: 'Sample Viewer Count Summary',
    commandOutputSample: 'Count  Name\n64     compliance.intern@contoso-demo.invalid\n3      dlp.lead@contoso-demo.invalid',
    triageSteps: [
      'Audit membership of Content Explorer List Viewer and Content Viewer role groups monthly.',
      'Query UAL for Content Explorer item-view spikes and off-hours browsing bursts.',
      'Validate viewed files against documented DLP tuning or classification audit tickets.',
      'Transition standing Content Viewer assignments to PIM just-in-time elevation.'
    ],
    verificationChecklist: [
      'Content Viewer membership minimized and approved by Data Privacy Officer.',
      'Unapproved off-hours browsing reviewed with HR/Legal.',
      'All test SIT tuning conducted on sample libraries rather than live HR folders.'
    ],
    pitfalls: [
      'Content Explorer does not rely on SharePoint library ACLs—users granted Content Viewer can read sensitive files from sites where they otherwise have zero access.'
    ],
    faqs: [
      { q: 'Does Global Admin automatically have Content Viewer access?', a: 'No, Microsoft requires explicit assignment to Content Explorer Content Viewer role groups for least privilege.' },
      { q: 'Can you see filenames without Content Viewer?', a: 'Yes, List Viewer displays metadata, locations, and filenames—still sensitive reconnaissance data.' },
      { q: 'Does Content Explorer trigger SharePoint FileAccessed logs?', a: 'Viewing inside Purview logs under Content Explorer/compliance telemetry, so query Purview operations explicitly.' }
    ]
  },
  {
    slug: 'purview-activity-explorer-export-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Purview Activity Explorer Export Audit',
    title: 'Auditing Purview Activity Explorer Exports and 30-Day Telemetry Limits',
    description: 'Understand Microsoft Purview Activity Explorer CSV exports, retention limits, and audit trails for monitoring sensitive label and DLP events.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Activity Explorer export audit',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Microsoft Purview Activity Explorer aggregates up to 30 days of label, DLP, and endpoint exfiltration events inside an interactive portal view with CSV export. Defenders audit who exports Activity Explorer snapshots—since files reveal user IPs and sensitive paths—and rely on Unified Audit Logs for longer forensic windows.',
    intro: [
      'Analysts love Activity Explorer for quick 30-day visual triage of label downgrades, USB copies, and cloud uploads. Yet treating it as a complete forensic archive risks losing evidence once Day 31 rolls past.',
      'Exported CSV snapshots also carry rich internal reconnaissance data—executive file paths, endpoints, and DLP bypass counts—requiring careful local handling.'
    ],
    deepDive: [
      'Activity Explorer caps retention strictly at 30 days and caps UI exports well below large-enterprise volumes. For formal incident timelines or litigation, pair Activity Explorer exports with full Search-UnifiedAuditLog dumps flattened locally in AuditVane to avoid truncating rows or uploading sensitive CSVs to third-party web tools.'
    ],
    scenario: [
      'While scoping a 45-day insider leak, sec.analyst@contoso-demo.invalid noticed Activity Explorer omitted the first 15 days of USB staging. Switching to Search-UnifiedAuditLog recovered the missing Endpoint DLP rows and preserved complete hashes from 198.51.100.37.'
    ],
    fieldTable: [
      ['Activity Explorer Window', 'Rolling 30-day portal retention', 'Insufficient for multi-month intrusions'],
      ['Activity Type', 'Label, DLP, USB, Print, Cloud upload', 'High-level event summary label'],
      ['Enforcement Mode', 'Audit, Warn, Override, or Block', 'Identifies unenforced exfil gaps'],
      ['Export Row Cap', 'UI export limited per download', 'Risk of silent truncation on big tenants'],
      ['Sensitive CSV Content', 'Paths, UPNs, SIT hits, devices', 'Must never be uploaded externally'],
      ['UAL Backing Record', '180d–10y full JSON source', 'Authoritative record for legal review']
    ],
    comparisonTitle: 'Activity Explorer vs. Unified Audit Log Forensics',
    comparisonHeaders: ['Dimension', 'Activity Explorer', 'Unified Audit Log (CSV/JSON)'],
    comparisonRows: [
      ['Retention Horizon', '30 days rolling max', '180 days (Std) to 1–10 years (Premium)'],
      ['Payload Depth', 'Curated summary columns', 'Complete raw AuditData JSON fields'],
      ['Bulk Export Scale', 'Limited UI slice exports', 'Complete pagination via PowerShell'],
      ['Best Role', 'Daily DLP/label visual triage', 'Formal IR, legal timelines, SIEM feed']
    ],
    jsonTitle: 'Sample Exported Activity Explorer Metadata Concept',
    jsonSample: '{\n  "Source": "PurviewActivityExplorer",\n  "ExportDate": "2026-12-16T12:00:00Z",\n  "Operator": "sec.analyst@contoso-demo.invalid",\n  "WindowDays": 30,\n  "ActivityFilter": ["FileCopiedToRemovableMedia", "LabelDowngraded"],\n  "RowCount": 842,\n  "Truncated": false\n}',
    jsonWalkthrough: [
      'Always record filter settings, UTC export date, and whether Truncated occurred when archiving portal CSV exports for chain of custody.'
    ],
    commandTitle: 'Pull Complete >30-Day Activity via UAL',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-60) -EndDate (Get-Date) -Operations FileCopiedToRemovableMedia,SensitivityLabelRemoved,SensitivityLabelUpdated -ResultSize 5000 |\n  Export-Csv .\\Purview_60d_Full.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Verification Check',
    commandOutputSample: 'Exported rows: 1419 (covers full 60-day range, no 30-day cutoff)',
    triageSteps: [
      'Use Activity Explorer for fast visual discovery during the first 30 days of an incident.',
      'Immediately switch to Search-UnifiedAuditLog for investigations spanning beyond 30 days or needing raw AuditData.',
      'Process exported CSVs strictly locally in tools like AuditVane to keep employee paths private.',
      'Record export metadata (filters, counts, SHA-256 hash) inside the incident evidence log.'
    ],
    verificationChecklist: [
      'Investigations >30 days verified backed by full UAL exports.',
      'Exported CSVs stored encrypted with formula-injection neutralization.',
      'UI row counts reconciled against PowerShell export totals.'
    ],
    pitfalls: [
      'Assuming Activity Explorer holds 180 days of history leads analysts to declare old leaks "clean" simply because events rolled off the 30-day visual window.'
    ],
    faqs: [
      { q: 'Does Activity Explorer store events longer than 30 days?', a: 'No, Activity Explorer surfaces only the trailing 30 days; older events must be pulled from Unified Audit Logs or SIEM.' },
      { q: 'Can Activity Explorer CSV exports be flattened locally?', a: 'Yes, AuditVane parses Activity Explorer and UAL CSV files entirely in browser memory with zero uploads.' },
      { q: 'Is Activity Explorer available in E3?', a: 'Full Activity Explorer visibility requires appropriate Purview Information Protection/E5 licensing.' }
    ]
  },
  {
    slug: 'purview-disposition-review-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Disposition Review Audit Log Guide',
    title: 'Auditing Data Lifecycle Disposition Reviews and Permanent Deletion Approvals',
    description: 'Track Microsoft Purview disposition review approvals, forced deletions, and reviewer overrides to prevent premature destruction of regulated records.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'disposition review audit',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Disposition review in Microsoft Purview requires authorized human sign-off before items reaching retention expiration are permanently deleted. Auditing DispositionApproved, Relabeled, and ExtendedRetention records confirms legitimate records lifecycle governance—and catches compromised or hasty reviewers prematurely approving deletion of financial, legal, or incident-relevant archives.',
    intro: [
      'Defensible deletion protects enterprises from hoarding toxic old data, yet every disposition approval permanently destroys records beyond recovery. That irreversible power demands tight audit scrutiny.',
      'Reviewing disposition logs ensures dual-approval gates work cleanly and verifies no pending legal hold was overlooked prior to purge.'
    ],
    deepDive: [
      'Purview logs each multi-stage reviewer decision including ItemName, SiteUrl, Reviewer, Comment, Stage, and Action (ApproveDispose, Extend, Relabel). Sudden mass approvals executed outside normal committee schedules indicate potential abuse or rubber-stamping.'
    ],
    scenario: [
      'During an external audit, records.mgr@contoso-demo.invalid noticed 410 tax PDFs approved for permanent disposal in a single afternoon by a single reviewer from 192.0.2.198. Audit review paused pending Stage 2 disposal and added mandatory dual-stage verification.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Disposition approval or extension action', 'Bulk ApproveDispose burst outside schedule'],
      ['AuditData.Reviewer / UserId', 'Account signing off destruction', 'Unauthorized or compromised reviewer'],
      ['AuditData.RetentionLabel', 'Expiring compliance tag name', 'High-value tax, HR, or legal record'],
      ['AuditData.Decision / Action', 'Dispose, Extend, or Relabel', 'Dispose executed without comment'],
      ['AuditData.Stage', 'Multi-stage approval step', 'Single-stage sign-off on critical records'],
      ['AuditData.ClientIP', 'Origin IP submitting approval', 'Off-hours or non-corporate access']
    ],
    comparisonTitle: 'Disposition Review Outcomes',
    comparisonHeaders: ['Action', 'Data Lifecycle Result', 'Governance Check'],
    comparisonRows: [
      ['ApproveDispose', 'Permanently purges item after final stage', 'Verify zero active legal holds'],
      ['ExtendRetention', 'Delays expiry with new end date', 'Confirm audit/hold justification'],
      ['Relabel', 'Moves item to different retention rule', 'Ensure no accidental downgrade'],
      ['Reviewer Reassigned', 'Hands approval queue to new user', 'Validate peer authorization']
    ],
    jsonTitle: 'Sample Disposition Approval Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-17T15:11:08Z",\n  "Operation": "DispositionApproved",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "records.reviewer@contoso-demo.invalid",\n  "ClientIP": "192.0.2.198",\n  "RetentionLabel": "7-Year Tax Record",\n  "Stage": 1,\n  "Decision": "ApproveDispose",\n  "ItemCount": 410\n}',
    jsonWalkthrough: [
      'High ItemCount batch approvals inside Stage 1 should automatically pause if lacking multi-stage legal review comments.'
    ],
    commandTitle: 'Audit Disposition Review Decisions',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-18 -FreeText "Disposition" -ResultSize 2000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Disposition Activity',
    commandOutputSample: 'CreationDate         Operations           UserIds                                  ItemCount\n2026-12-17 15:11:08  DispositionApproved  records.reviewer@contoso-demo.invalid    410',
    triageSteps: [
      'Review bulk disposition approvals exceeding baseline batch thresholds weekly.',
      'Confirm no items under pending litigation hold or active incident investigation were scheduled for disposal.',
      'Require multi-stage disposition review involving Legal plus Records Management on regulated labels.',
      'Archive Proof of Disposition certificates alongside immutable audit log excerpts.'
    ],
    verificationChecklist: [
      'Critical tax, HR, and legal labels protected by multi-stage approvals.',
      'Proof of Disposition exports archived securely outside mutable sites.',
      'Reviewer roster revalidated against current organizational roles.'
    ],
    pitfalls: [
      'Disposition reviews expire automatically only after the last stage approves; however, an active eDiscovery hold always overrides disposition disposal silently—double-check holds before assuming items purged.'
    ],
    faqs: [
      { q: 'Does approving disposition delete files currently under Legal Hold?', a: 'No, litigation and eDiscovery holds take precedence and preserve the item invisibly despite approval.' },
      { q: 'How long does Purview keep Proof of Disposition records?', a: 'Microsoft Purview keeps disposition certificates for up to 7 years inside the Disposition dashboard.' },
      { q: 'Can one admin approve all stages of a disposition review?', a: 'Avoid assigning the same reviewer to multiple stages so dual control prevents unilateral evidence destruction.' }
    ]
  },
  {
    slug: 'm365-ediscovery-legal-evidence-chain',
    layoutVariant: 'walkthrough',
    seoTitle: 'M365 eDiscovery Legal Evidence Chain',
    title: 'Preserving a Defensible Legal Evidence Chain in Microsoft 365 Forensics',
    description: 'Build a court-defensible Microsoft 365 chain of custody across Purview holds, immutable UAL exports, cryptographic hashes, and offline analysis.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'M365 legal evidence chain',
    mitreId: 'T1530',
    relatedRules: ['AV-012', 'AV-010', 'AV-007'],
    readTime: '8 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Preserving a defensible Microsoft 365 evidence chain requires locking custodian data under eDiscovery holds immediately, exporting raw unmodified Purview UAL and Entra JSON records, recording SHA-256 hashes upon collection, keeping all timestamp normalization in UTC, and processing logs locally with zero third-party cloud uploads.',
    intro: [
      'Even brilliant technical forensics fails in court or regulatory hearings if responders cannot prove evidence remained intact, unedited, and strictly accounted for from acquisition through reporting.',
      'Establishing a repeatable zero-upload preservation workflow inside Microsoft 365 protects both investigative integrity and strict attorney-client confidentiality.'
    ],
    deepDive: [
      'Every stage leaves verifiable artifacts: hold creation (InPlaceHolds / UniH GUIDs), raw export manifests (date ranges, query strings, row counts), cryptographic SHA-256 checksums, and read-only storage receipts. Never open and re-save raw CSV evidence inside Microsoft Excel, which silently alters timestamp formats and breaks checksum validation.'
    ],
    scenario: [
      'Following a suspected trade-secret theft by vp.eng@contoso-demo.invalid from 198.51.100.249, IR placed an eDiscovery Premium hold within 15 minutes, exported raw UAL CSV and Entra JSON archives, recorded SHA-256 digests in a signed ledger, and flattened everything locally in AuditVane with zero external uploads.'
    ],
    fieldTable: [
      ['Hold GUID (UniH*)', 'Proves continuous data preservation', 'Must exist prior to any cleanup/reset'],
      ['Raw Export SHA-256', 'Cryptographic tamper-evidence digest', 'Re-verify hash before every review'],
      ['Collection Query & UTC Window', 'Exact cmdlet flags and bounds', 'Allows independent reproducibility'],
      ['Row Count Reconciliation', 'Raw CSV rows vs. parsed event count', 'Detects 50k UI truncation immediately'],
      ['Access / Custody Ledger', 'Who copied, stored, or viewed archive', 'Continuous timeline from pull to court'],
      ['Processing Environment', 'Offline / client-side zero-upload', 'Prevents third-party confidentiality breach']
    ],
    comparisonTitle: 'Defensible Preservation vs. Common Evidence Mistakes',
    comparisonHeaders: ['Stage', 'Common Mistake', 'Defensible Practice'],
    comparisonRows: [
      ['Preservation', 'Resets account / cleans mail before hold', 'Apply eDiscovery hold first, verify UniH'],
      ['Collection', 'Uses Purview UI hitting 50k cap silently', 'Paginated PowerShell / raw JSON export'],
      ['Handling', 'Opens & saves CSV in Excel (alters dates)', 'Keep raw read-only + hash manifest'],
      ['Analysis', 'Uploads logs to online CSV converters', 'Local client-side parse (AuditVane)']
    ],
    jsonTitle: 'Representative Evidence Chain Manifest JSON',
    jsonSample: '{\n  "CaseId": "IR-2026-019",\n  "Custodian": "vp.eng@contoso-demo.invalid",\n  "HoldAppliedUtc": "2026-12-19T14:05:12Z",\n  "HoldGuid": "UniH77e8d9c0-1122-3344-5566-778899aabbcc",\n  "Artifacts": [\n    {\n      "File": "UAL_vp_eng_90d_raw.csv",\n      "Rows": 18422,\n      "Sha256": "9f86d081884c7d659a2feaa0c55ad015",\n      "CollectedUtc": "2026-12-19T14:22:40Z"\n    }\n  ],\n  "ProcessingMode": "ClientSide-ZeroUpload"\n}',
    jsonWalkthrough: [
      'A machine-readable manifest linking HoldGuid, exact row counts, SHA-256 checksums, and UTC timestamps makes every forensic package independently auditable.'
    ],
    commandTitle: 'Generate SHA-256 Chain-of-Custody Hashes',
    commandSample: 'Get-FileHash .\\UAL_vp_eng_90d_raw.csv, .\\Entra_SignIns_raw.json -Algorithm SHA256 |\n  Select-Object Algorithm, Hash, Path |\n  Export-Csv .\\Evidence_Manifest_Hashes.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Hash Manifest Output',
    commandOutputSample: 'Algorithm  Hash                                  Path\nSHA256     9F86D081884C7D659A2FEAA0C55AD015...   .\\UAL_vp_eng_90d_raw.csv',
    triageSteps: [
      'Apply an explicit Purview eDiscovery hold immediately before disabling accounts, deleting rules, or wiping endpoints.',
      'Export unmodified Purview UAL CSV and Entra ID Sign-In/Audit JSON files using paginated scripts with documented UTC bounds.',
      'Generate SHA-256 hashes immediately upon export and copy raw files to write-once encrypted evidence storage.',
      'Analyze copies locally inside AuditVane (0 bytes uploaded) and keep original evidence untouched.',
      'Verify row counts, UTC alignment, and custody logs before delivering redacted reports to Legal.'
    ],
    verificationChecklist: [
      'Hold active and confirmed via Get-EXOMailbox InPlaceHolds before remediation.',
      'SHA-256 hashes generated and stored alongside signed collection notes.',
      'Original CSV/JSON evidence untouched by Excel re-saves or third-party uploads.'
    ],
    pitfalls: [
      'Sending raw incident CSVs through cloud-hosted SaaS converters or saving edited Excel sheets destroys privilege and breaks hash integrity simultaneously.'
    ],
    faqs: [
      { q: 'Should I remediate inbox rules before applying an eDiscovery hold?', a: 'Apply holds first whenever possible so original threads and rule artifacts stay preserved before containment deletes evidence.' },
      { q: 'Why compute SHA-256 hashes on exported CSVs immediately?', a: 'Hashes prove mathematically that raw logs stayed unmodified between initial export and later courtroom inspection.' },
      { q: 'Does AuditVane keep client data strictly on the analyst device?', a: 'Yes, AuditVane flattens and correlates CSV/JSON evidence locally inside browser memory with zero bytes uploaded.' }
    ]
  }
];

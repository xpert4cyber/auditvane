export const PILLAR_1_EXT_A = [
  {
    slug: 'purview-recordtype-1-exchange-admin-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Purview RecordType 1: ExchangeAdmin Audit Guide',
    title: 'Purview RecordType 1: Parsing ExchangeAdmin Cmdlet Audit Logs',
    description: 'Reference guide to Microsoft Purview RecordType 1 ExchangeAdmin cmdlet audit logs, Parameters arrays, privilege clues, and PowerShell triage.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 1 ExchangeAdmin',
    mitreId: 'T1098',
    relatedRules: ['AV-001', 'AV-008', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'RecordType 1 (ExchangeAdmin) logs administrative cmdlets run against Exchange Online via PowerShell, the Exchange Admin Center, or backend services. Each AuditData JSON payload stores arguments inside a Parameters Name/Value array alongside ObjectId, ClientIP, and ExternalAccess, helping responders trace transport rules, forwarding changes, and permission grants.',
    intro: [
      'ExchangeAdmin records capture configuration changes that affect an entire mail organization or delegate access across mailboxes. Reviewing RecordType 1 early in an investigation surfaces persistence mechanisms such as transport rules, outbound forwarding updates, and audit-config edits.',
      'Unlike mailbox-owner events, ExchangeAdmin payloads expose exact cmdlet parameter names and supplied values inside nested arrays. Flattening those pairs turns sprawling admin logs into sortable columns for rapid change attribution.'
    ],
    deepDive: [
      'Exchange Online populates ExternalAccess to distinguish tenant administrators from Microsoft datacenter operators or delegated partners. OriginatingServer reveals the mailbox or frontend server executing the command, while AppAccessContext identifies OAuth-authenticated automation using certificate-based Exchange PowerShell.',
      'Note that some automated Exchange tasks invoke cmdlets under service accounts or Microsoft-managed identities, producing high-volume noise. Correlating SessionId and UserId against Entra sign-in activity separates scripted legitimate maintenance from interactive misuse.'
    ],
    scenario: [
      'During a finance mailbox review, analysts pull RecordType 1 logs and spot a New-TransportRule event targeting invoices for user ap-lead@contoso-demo.invalid. The event records ClientIP 198.51.100.42:49810 and Parameters forwarding copies externally while keeping ExternalAccess false, confirming tenant-scoped administrative abuse.'
    ],
    fieldTable: [
      ['Operation', 'Exchange Online cmdlet name executed', 'Unexpected forwarding, delegation, or audit-setting cmdlet'],
      ['Parameters[]', 'Array of {Name, Value} cmdlet arguments', 'External redirect targets, blind copy actions, or suppressed warnings'],
      ['ObjectId', 'Target mailbox, rule, or org configuration object', 'Sensitive executive mailbox or tenant-wide policy name'],
      ['ClientIP', 'Caller IP address (may include source port)', 'Unapproved external range or unfamiliar hosting network'],
      ['ExternalAccess', 'Boolean noting Microsoft or external operator access', 'Unexpected true value outside approved support tickets'],
      ['OriginatingServer', 'Exchange server handling the cmdlet request', 'Useful for clustering bursts during one session']
    ],
    comparisonTitle: 'Baseline vs. Suspicious ExchangeAdmin Activity',
    comparisonHeaders: ['Dimension', 'Normal Operations', 'Suspicious Signal'],
    comparisonRows: [
      ['Caller Identity', 'Change-ticketed Exchange Admin or approved CI app', 'Unprivileged or recently escalated account'],
      ['Source Network', 'Corporate egress or pinned management runner', 'Unrecognized external IP or ephemeral proxy'],
      ['Cmdlet Timing', 'Scheduled maintenance window with peer review', 'Off-hours rule, connector, or delegate edits'],
      ['Parameter Scope', 'Targeted single group or documented mailbox', 'Broad wildcard scope or hidden external redirect']
    ],
    jsonTitle: 'Sample RecordType 1 ExchangeAdmin AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T09:14:22Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000001",\n  "Operation": "New-TransportRule",\n  "OrganizationId": "11111111-2222-3333-4444-555555555555",\n  "RecordType": 1,\n  "ResultStatus": "True",\n  "UserType": 2,\n  "UserId": "admin-ops@contoso-demo.invalid",\n  "Workload": "Exchange",\n  "ObjectId": "ArchiveCopy",\n  "ClientIP": "198.51.100.42:49810",\n  "ExternalAccess": false,\n  "Parameters": [\n    { "Name": "Name", "Value": "ArchiveCopy" },\n    { "Name": "From", "Value": "ap-lead@contoso-demo.invalid" },\n    { "Name": "BlindCopyTo", "Value": "external@example.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'RecordType 1 marks ExchangeAdmin while ResultStatus "True" confirms the cmdlet committed successfully; Parameters holds each flag as a Name/Value object that flatteners promote to dotted columns.'
    ],
    commandTitle: 'Filter RecordType 1 Admin Cmdlets in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -RecordType ExchangeAdmin -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Select-Object CreationTime, Operation, UserId, ObjectId, ClientIP',
    commandOutputTitle: 'Sample ExchangeAdmin Triage Output',
    commandOutputSample: 'CreationTime         Operation         UserId                         ObjectId    ClientIP\n------------         ---------         ------                         --------    --------\n2026-12-06T09:14:22Z New-TransportRule admin-ops@contoso-demo.invalid ArchiveCopy 198.51.100.42:49810',
    triageSteps: [
      'Pull RecordType 1 (ExchangeAdmin) using ReturnLargeSet across the incident window plus 30 days prior for baseline comparison.',
      'Strip ephemeral ports from ClientIP and group events by Operation, UserId, and ObjectId.',
      'Inspect flattened Parameters columns for forwarding destinations, mailbox permission changes, or connector edits.',
      'Verify every anomalous rule or grant against IT change tickets and correlate UserId with Entra sign-in records.'
    ],
    verificationChecklist: [
      'Confirm malicious transport rules, delegates, or outbound connectors are disabled or removed.',
      'Verify ResultStatus on remediation cmdlets shows True in fresh RecordType 1 pulls.',
      'Check that Exchange admin role assignments match authorized personnel.'
    ],
    pitfalls: [
      'Read-only Get-* cmdlets are generally omitted from ExchangeAdmin auditing by default, so RecordType 1 reveals configuration mutations rather than passive reconnaissance.',
      'High-volume automated provisioning scripts can mask rare admin changes unless grouped by distinct Operation and calling app.'
    ],
    faqs: [
      { q: 'Does RecordType 1 log inbox rules created by end users?', a: 'Usually no when run by a mailbox owner in Outlook or OWA; those appear under ExchangeItem (RecordType 2) or mailbox audit actions, though admin-executed rule cmdlets land in RecordType 1.' },
      { q: 'Why does ClientIP sometimes include a colon and port?', a: 'Exchange Online appends the ephemeral TCP source port to ClientIP in several admin records, so strip trailing :port strings before joining to Entra sign-in IPs.' },
      { q: 'What does ExternalAccess true mean?', a: 'It indicates the cmdlet ran from outside the tenant organization boundary, such as Microsoft support workflows or approved delegated administration.' }
    ]
  },
  {
    slug: 'purview-recordtype-2-exchange-item-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Purview RecordType 2: ExchangeItem Audit Guide',
    title: 'Purview RecordType 2: ExchangeItem Single-Mailbox Action Logs',
    description: 'Understand Microsoft Purview RecordType 2 ExchangeItem logs, covering Item objects, ClientInfoString, LogonType, and mailbox rule triage.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 2 ExchangeItem',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-007', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'RecordType 2 (ExchangeItem) captures single-item mailbox operations performed by owners, delegates, or administrators, such as message updates, sends, creations, deletes, and inbox rule changes. Key forensic fields include MailboxOwnerUPN, LogonType, ClientInfoString, ClientIPAddress, Folder, and the affected Item metadata inside AuditData JSON payloads for mailbox triage.',
    intro: [
      'When investigators need proof of which specific email was sent, modified, deleted, or tucked away by a rule, RecordType 2 delivers the item-level context missing from admin cmdlet logs.',
      'ExchangeItem events distinguish mailbox owners from delegates via LogonType, helping analysts identify unauthorized impersonation or abuse of shared mailbox grants.'
    ],
    deepDive: [
      'Single-item events carry nested Folder and Item objects containing InternetMessageId, Subject, and immutable identifiers where enabled. ClientInfoString captures the mail client signature, differentiating Outlook desktop, OWA, mobile sync, and REST clients.',
      'By default, Exchange mailbox auditing captures high-value actions for licensed mailboxes, but audit bypass flags or custom mailbox audit configs can suppress selected actions. Always inspect AuditEnabled and AuditOwner properties alongside RecordType 2 pulls.'
    ],
    scenario: [
      'After an executive reports missing vendor replies, responders pull RecordType 2 logs for cfo@contoso-demo.invalid and uncover an UpdateInboxRules event paired with a Send action from 203.0.113.19. LogonType 0 indicates owner-session execution via a hijacked webmail token rather than a helpdesk delegate.'
    ],
    fieldTable: [
      ['MailboxOwnerUPN', 'UPN of the mailbox whose item was acted on', 'Differs from UserId during delegate or admin access'],
      ['LogonType', '0=Owner, 1=Admin, 2=Delegate access indicator', 'Unexpected 1 or 2 access on executive mailboxes'],
      ['ClientInfoString', 'Client protocol or application tag string', 'Unusual REST, Graph, or legacy client identifier'],
      ['ClientIPAddress', 'Source IP reaching the Exchange endpoint', 'External proxy or unfamiliar country block'],
      ['Item.InternetMessageId', 'RFC message identifier for email tracing', 'Links deletion or send directly to mail trace'],
      ['Folder.Path', 'Target mailbox folder path', 'Moves into obscure folders such as RSS Feeds']
    ],
    comparisonTitle: 'ExchangeItem LogonType Interpretation',
    comparisonHeaders: ['LogonType Value', 'Normal Context', 'Forensic Concern'],
    comparisonRows: [
      ['0 (Owner)', 'User operating from managed device and region', 'Token replay from foreign IP or odd ClientInfoString'],
      ['1 (Admin)', 'Scheduled maintenance or eDiscovery task', 'Unapproved access to HR, legal, or executive mail'],
      ['2 (Delegate)', 'Authorized assistant with SendAs or FullAccess', 'New grant followed immediately by Send or Delete']
    ],
    jsonTitle: 'Sample RecordType 2 ExchangeItem AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-07T11:05:18Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000002",\n  "Operation": "Send",\n  "RecordType": 2,\n  "ResultStatus": "Succeeded",\n  "UserId": "cfo@contoso-demo.invalid",\n  "MailboxOwnerUPN": "cfo@contoso-demo.invalid",\n  "LogonType": 0,\n  "ClientIPAddress": "203.0.113.19",\n  "ClientInfoString": "Client=OWA;Action=ViaProxy",\n  "Workload": "Exchange",\n  "Item": {\n    "Subject": "Updated wire instructions",\n    "InternetMessageId": "<msg-102@contoso-demo.invalid>",\n    "ParentFolder": { "Path": "\\\\Sent Items" }\n  }\n}',
    jsonWalkthrough: [
      'LogonType 0 confirms owner credentials executed the Send, while Item.InternetMessageId lets defenders pivot straight into Exchange message trace for recipient delivery status.'
    ],
    commandTitle: 'Export ExchangeItem Events for a Target Mailbox',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-5) -EndDate (Get-Date) `\n  -RecordType ExchangeItem -UserIds "cfo@contoso-demo.invalid" `\n  -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  Export-Csv .\\rt2_cfo.csv -NoTypeInformation -Encoding UTF8',
    commandOutputTitle: 'Sample ExchangeItem CSV Summary',
    commandOutputSample: 'CreationDate         RecordType Operation        UserIds                  ClientIP\n------------         ---------- ---------        -------                  --------\n2026-12-07T11:05:18Z 2          Send             cfo@contoso-demo.invalid 203.0.113.19\n2026-12-07T11:04:02Z 2          UpdateInboxRules cfo@contoso-demo.invalid 203.0.113.19',
    triageSteps: [
      'Scope RecordType 2 queries to suspected MailboxOwnerUPN values to avoid hitting the 50,000-row cap.',
      'Compare UserId against MailboxOwnerUPN and inspect LogonType for unexpected delegate or admin sessions.',
      'Pivot on Item.InternetMessageId in message trace to verify whether outbound emails left the tenant.',
      'Check UpdateInboxRules and delete actions occurring within minutes of suspect logins.'
    ],
    verificationChecklist: [
      'Verify mailbox audit logging is enabled with no audit-bypass configuration present.',
      'Confirm maliciously deleted messages are located in Recoverable Items if retention holds apply.',
      'Cross-check all ClientIPAddress entries against Entra session logs.'
    ],
    pitfalls: [
      'Subject fields may appear blank or redacted depending on Purview RBAC permissions and workload action type.',
      'High-volume automated rules or archive tools can generate thousands of single-item Update events.'
    ],
    faqs: [
      { q: 'What separates RecordType 2 from RecordType 3?', a: 'RecordType 2 tracks actions affecting a single mailbox item (such as Send or single Create), whereas RecordType 3 records bulk operations touching one or more items together.' },
      { q: 'Why is MailboxOwnerUPN sometimes different from UserId?', a: 'When a delegate or administrator opens another mailbox, UserId names the acting caller while MailboxOwnerUPN identifies the target mailbox.' },
      { q: 'Does ExchangeItem log simple email reads?', a: 'Modern read access tracking uses MailItemsAccessed (RecordType 50 ExchangeItemAggregated) rather than individual ExchangeItem records.' }
    ]
  },
  {
    slug: 'purview-recordtype-3-exchange-item-group-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Purview RecordType 3: ExchangeItemGroup Logs',
    title: 'Purview RecordType 3: ExchangeItemGroup Bulk Mailbox Action Logs',
    description: 'Analyze Microsoft Purview RecordType 3 ExchangeItemGroup events to investigate bulk mailbox moves, deletes, and AffectedItems arrays.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 3 ExchangeItemGroup',
    mitreId: 'T1485',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'RecordType 3 (ExchangeItemGroup) records Exchange Online mailbox actions that modify, move, or delete one or multiple items in a single request, storing message references inside the AffectedItems array. Incident responders examine these events to spot bulk evidence cleanup, mass folder moves, and anti-forensic purges.',
    intro: [
      'After sending unauthorized correspondence or staging data, threat actors frequently sweep Sent Items and Deleted Items in batches. Exchange Online consolidates those multi-item operations into RecordType 3 rather than emitting dozens of duplicate single-item records.',
      'Because AffectedItems is an array of nested objects, naive CSV viewers truncate or hide the exact subjects and message IDs affected unless properly flattened.'
    ],
    deepDive: [
      'Common operations under ExchangeItemGroup include Move, MoveToDeletedItems, SoftDelete, HardDelete, and CreateFolder or Copy in batch contexts. HardDelete removes items from Deleted Items directly into Recoverable Items/Purges, making it a critical signal of deliberate concealment.',
      'Each AffectedItems entry lists Id, ParentFolder, Subject, and InternetMessageId when captured. Note that very large deletes may be split across multiple RecordType 3 events or truncated in display fields, requiring count aggregation by SessionId.'
    ],
    scenario: [
      'Two minutes after a suspicious outbound invoice email, hr-billing@contoso-demo.invalid shows a RecordType 3 HardDelete from 192.0.2.77. Unpacking AffectedItems exposes 18 deleted vendor replies, confirming active inbox cleanup before the victim could notice.'
    ],
    fieldTable: [
      ['Operation', 'Bulk mailbox action name executed', 'HardDelete or SoftDelete bursts after suspicious login'],
      ['AffectedItems[]', 'Array of impacted messages and folder paths', 'Sent Items or vendor reply threads purged together'],
      ['Folder.Path', 'Source folder where bulk operation ran', 'Targeting \\\\Sent Items or \\\\Deleted Items'],
      ['ClientIPAddress', 'Network origin of the mailbox request', 'Matches attacker session from Entra logs'],
      ['ClientInfoString', 'Client app or protocol used for deletion', 'Unexpected REST/EWS client outside normal profile'],
      ['LogonType', 'Access context (owner, admin, or delegate)', 'Confirms who initiated the purge batch']
    ],
    comparisonTitle: 'Routine Cleanup vs. Anti-Forensic Purge',
    comparisonHeaders: ['Signal', 'Routine Mailbox Maintenance', 'Suspicious Concealment'],
    comparisonRows: [
      ['Operation Type', 'MoveToDeletedItems on newsletters or old folders', 'HardDelete on recent Sent Items and Inbox replies'],
      ['Timing', 'Spaced out during normal working hours', 'Minutes after outbound fraud or rule edits'],
      ['Item Selection', 'Broad age-based folder archiving', 'Targeted subjects matching invoices or alerts']
    ],
    jsonTitle: 'Sample RecordType 3 ExchangeItemGroup AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-07T11:12:40Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000003",\n  "Operation": "HardDelete",\n  "RecordType": 3,\n  "ResultStatus": "Succeeded",\n  "UserId": "hr-billing@contoso-demo.invalid",\n  "MailboxOwnerUPN": "hr-billing@contoso-demo.invalid",\n  "LogonType": 0,\n  "ClientIPAddress": "192.0.2.77",\n  "Workload": "Exchange",\n  "Folder": { "Path": "\\\\Deleted Items" },\n  "AffectedItems": [\n    { "Subject": "Re: Invoice 4419", "InternetMessageId": "<r1@contoso-demo.invalid>" },\n    { "Subject": "Re: Wire confirmation", "InternetMessageId": "<r2@contoso-demo.invalid>" }\n  ]\n}',
    jsonWalkthrough: [
      'AffectedItems groups every message purged in that single Exchange call, allowing scripts to count total removed emails and extract InternetMessageId values for recovery checks.'
    ],
    commandTitle: 'Detect Bulk ExchangeItemGroup Deletions in KQL',
    commandSample: 'OfficeActivity\n| where OfficeWorkload == "Exchange" and Operation in ("SoftDelete", "HardDelete")\n| extend ItemCount = array_length(todynamic(AffectedItems))\n| summarize TotalEvents = count(), TotalItems = sum(ItemCount) by UserId, ClientIP, bin(TimeGenerated, 1h)\n| where TotalItems >= 5',
    commandOutputTitle: 'Sample KQL Aggregation Output',
    commandOutputSample: 'UserId                          ClientIP     TotalEvents TotalItems\n------                          --------     ----------- ----------\nhr-billing@contoso-demo.invalid 192.0.2.77   2           18',
    triageSteps: [
      'Filter RecordType 3 for HardDelete, SoftDelete, and MoveToDeletedItems within the compromise timeline.',
      'Expand AffectedItems to recover Subjects, folders, and InternetMessageId references for intact message recovery.',
      'Correlate deletion timestamps with preceding Send or UpdateInboxRules events from the same ClientIPAddress.',
      'Place the mailbox on litigation hold or preservation hold immediately before pursuing further cleanup.'
    ],
    verificationChecklist: [
      'Confirm affected messages are preserved inside Recoverable Items/Purges before retention expires.',
      'Verify no active inbox rule continues sweeping incoming replies into Deleted Items.',
      'Ensure session tokens for the acting UserId are revoked.'
    ],
    pitfalls: [
      'Mailbox retention policies and automated archive engines generate recurring MoveToDeletedItems and SoftDelete noise.',
      'When AffectedItems exceeds size limits, Exchange may emit multiple events or omit nested Subject text.'
    ],
    faqs: [
      { q: 'Can HardDelete emails still be recovered after RecordType 3 logs them?', a: 'Usually yes during the mailbox Deleted Items retention window (14 to 30 days) or longer if litigation/in-place hold is active, via Recoverable Items.' },
      { q: 'Why does Operation sometimes show MoveToDeletedItems instead of HardDelete?', a: 'Deleting from Inbox first triggers MoveToDeletedItems; emptying Deleted Items or Shift+Delete triggers SoftDelete or HardDelete.' },
      { q: 'Does ExchangeItemGroup appear inside Audit.Exchange API streams?', a: 'Yes, Office 365 Management Activity API streams both ExchangeItem and ExchangeItemGroup under the Audit.Exchange content type.' }
    ]
  },
  {
    slug: 'purview-recordtype-4-sharepoint-general-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Purview RecordType 4: SharePoint General Logs',
    title: 'Purview RecordType 4: SharePoint General Site & Permission Logs',
    description: 'Guide to Microsoft Purview RecordType 4 SharePoint events covering site creation, group permissions, admin settings, and policy auditing.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 4 SharePoint logs',
    mitreId: 'T1098',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'RecordType 4 (SharePoint) captures general SharePoint Online and OneDrive administrative, site-collection, list, and permission lifecycle events that are neither individual file operations nor sharing links. Defenders audit RecordType 4 for site-admin additions, group membership changes, external sharing policy loosening, and unexpected site-collection modifications.',
    intro: [
      'File download hunts focus heavily on RecordType 6, yet attackers who gain SharePoint admin rights often alter site permissions or disable external-sharing restrictions first. RecordType 4 captures those structural changes across SharePoint Online and OneDrive for Business.',
      'Tracking site-level governance shifts provides early warning before bulk file exfiltration or anonymous link generation takes place.'
    ],
    deepDive: [
      'Unlike SharePointFileOperation (RecordType 6) and SharePointSharingOperation (RecordType 14), RecordType 4 logs containers and settings: SiteCollectionAdminAdded, AddedToGroup, GroupCreated, CompanySharingSettingChanged, and list schema updates. Payloads carry SiteUrl, SourceRelativeUrl, TargetUserOrGroupName, and EventData.',
      'Many RecordType 4 events originate from Microsoft Teams provisioning backends because every Team owns an underlying SharePoint site. Cross-referencing UserAgent and UserId distinguishes automated provisioning from manual privilege escalation.'
    ],
    scenario: [
      'An investigation into sudden finance folder visibility reveals a RecordType 4 SiteCollectionAdminAdded event granting contractor@contoso-demo.invalid admin rights on the Finance-Treasury site from 198.51.100.88, executed ten minutes prior to external sharing link creation.'
    ],
    fieldTable: [
      ['Operation', 'Site, group, or tenant-setting action name', 'SiteCollectionAdminAdded or external policy relaxation'],
      ['SiteUrl', 'Root URL of the affected SharePoint site', 'Executive, HR, legal, or finance site collection'],
      ['TargetUserOrGroupName', 'User or group granted/revoked access', 'Unexpected guest, contractor, or external group'],
      ['ClientIP', 'IP submitting the SharePoint action', 'Unrecognized network outside admin egress'],
      ['UserAgent', 'Browser or tool string for the change', 'Scripted HTTP client instead of standard browser'],
      ['EventData', 'XML or text metadata describing modified settings', 'Details toggled values or old/new group names']
    ],
    comparisonTitle: 'Expected vs. Risky SharePoint RecordType 4 Changes',
    comparisonHeaders: ['Change Type', 'Expected Administration', 'Risky Pattern'],
    comparisonRows: [
      ['Site Admin Grant', 'IT ticketed owner rotation on team site', 'Self-grant or guest added to restricted repository'],
      ['Sharing Policy', 'Strict org-wide defaults maintained', 'Anonymous external links enabled on sensitive site'],
      ['Group Membership', 'HR/automated lifecycle sync updates', 'Manual bulk additions outside normal team scope']
    ],
    jsonTitle: 'Sample RecordType 4 SharePoint AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T14:22:10Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000004",\n  "Operation": "SiteCollectionAdminAdded",\n  "RecordType": 4,\n  "Workload": "SharePoint",\n  "UserId": "sp-admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.88",\n  "SiteUrl": "https://contoso.sharepoint.invalid/sites/Finance/",\n  "TargetUserOrGroupName": "contractor@contoso-demo.invalid",\n  "ItemType": "Site",\n  "UserAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"\n}',
    jsonWalkthrough: [
      'RecordType 4 pairs the acting UserId with TargetUserOrGroupName and SiteUrl so reviewers immediately know who gained elevated scope and on which site.'
    ],
    commandTitle: 'Hunt SharePoint Site-Admin & Policy Events via KQL',
    commandSample: 'OfficeActivity\n| where RecordType == 4\n| where Operation has_any ("SiteCollectionAdmin", "SharingSetting", "AddedToGroup")\n| project TimeGenerated, Operation, UserId, TargetUserOrGroupName, SiteUrl, ClientIP\n| sort by TimeGenerated desc',
    commandOutputTitle: 'Sample SharePoint Governance Alert',
    commandOutputSample: 'TimeGenerated        Operation                UserId                         TargetUserOrGroupName           ClientIP\n-------------        ---------                ------                         ---------------------           --------\n2026-12-08T14:22:10Z SiteCollectionAdminAdded sp-admin@contoso-demo.invalid  contractor@contoso-demo.invalid 198.51.100.88',
    triageSteps: [
      'Filter RecordType 4 for site-admin additions, group updates, and external-sharing policy changes.',
      'Validate TargetUserOrGroupName identities and remove unauthorized site collection administrators.',
      'Follow SiteUrl chronologically into RecordType 6 and RecordType 14 to measure subsequent file access or link creation.',
      'Review tenant-level SharePoint sharing defaults to ensure policies were not loosened.'
    ],
    verificationChecklist: [
      'Confirm unauthorized users are removed from Site Collection Administrators and SharePoint groups.',
      'Verify site external sharing settings match organizational baseline.',
      'Check RecordType 6 and 14 logs for post-grant downloads or external shares.'
    ],
    pitfalls: [
      'Automated Microsoft Teams and Microsoft 365 Group creation triggers legitimate RecordType 4 admin-assignment entries.',
      'EventData sometimes embeds escaped XML snippets inside JSON, requiring extra care during custom parsing.'
    ],
    faqs: [
      { q: 'Are file downloads stored under RecordType 4?', a: 'No. Individual file reads, uploads, edits, syncs, and downloads are emitted under SharePointFileOperation (RecordType 6).' },
      { q: 'How are OneDrive personal site setting changes logged?', a: 'OneDrive runs on SharePoint Online infrastructure, so administrative OneDrive site changes also appear under RecordType 4 with personal SiteUrl paths.' },
      { q: 'Does RecordType 4 cover anonymous link creation?', a: 'Sharing links and invitations are logged primarily under SharePointSharingOperation (RecordType 14), though policy changes enabling them sit in RecordType 4.' }
    ]
  },
  {
    slug: 'purview-recordtype-6-sharepoint-file-operation-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Purview RecordType 6: SharePoint File Ops Guide',
    title: 'Purview RecordType 6: SharePointFileOperation Telemetry Guide',
    description: 'Master Microsoft Purview RecordType 6 SharePointFileOperation logs to detect bulk downloads, OneDrive sync exfiltration, and file tampering.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 6 SharePointFileOperation',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-007'],
    readTime: '8 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'RecordType 6 (SharePointFileOperation) logs user and app interactions with files and folders across SharePoint Online, OneDrive for Business, and Teams document libraries. Key DFIR operations include FileDownloaded, FileSyncDownloadedFull, FileAccessed, FileDeleted, and FileUploaded, paired with SourceFileName, ClientIP, UserAgent, SiteUrl, and platform metadata for exfiltration scoping.',
    intro: [
      'SharePointFileOperation accounts for the largest share of Microsoft 365 audit volume in most enterprises and provides the decisive evidence needed to scope data theft or ransomware staging in cloud storage.',
      'Tracking both interactive browser downloads and background OneDrive sync pulls ensures defenders do not miss stealthy full-library replication.'
    ],
    deepDive: [
      'Each RecordType 6 payload identifies the file path via SiteUrl, SourceRelativeUrl, and SourceFileName, while distinguishing document previews (FilePreviewed) from full downloads (FileDownloaded) and sync-client transfers (FileSyncDownloadedFull). FileExtension and HighPriorityMediaProcessing fields enrich triage.',
      'Because browsers prefetch web assets and Teams caches thumbnails continuously, raw FileAccessed counts inflate easily. High-signal hunts normalize counts by distinct SourceFileName, UserAgent, and ClientIP while separating managed OneDrive sync clients from unmanaged external hosts.'
    ],
    scenario: [
      'After an anomalous Entra sign-in, analysts inspect RecordType 6 events for eng-lead@contoso-demo.invalid and uncover 240 FileDownloaded entries within 12 minutes from 203.0.113.55. Grouping by SourceRelativeUrl proves proprietary product specs were exported prior to account revocation.'
    ],
    fieldTable: [
      ['Operation', 'File lifecycle action performed', 'Spikes in FileDownloaded or FileSyncDownloadedFull'],
      ['SourceFileName', 'Name of accessed or exported file', 'Sensitive finance, HR, or credential spreadsheets'],
      ['SourceRelativeUrl', 'Folder path inside the SharePoint/OneDrive site', 'Broad traversal across unrelated libraries'],
      ['ClientIP', 'Originating client IP address', 'Foreign or VPS IP executing rapid downloads'],
      ['UserAgent', 'Client browser, sync agent, or HTTP library', 'Scripted download agents or non-standard clients'],
      ['AppAccessContext', 'OAuth client metadata for API downloads', 'Unapproved app pulling files via Graph']
    ],
    comparisonTitle: 'Normal Collaboration vs. Bulk File Exfiltration',
    comparisonHeaders: ['Metric', 'Normal User Workflow', 'Exfiltration Pattern'],
    comparisonRows: [
      ['Download Velocity', 'Few files spaced across a workday', 'Dozens or hundreds of files inside minutes'],
      ['Access Scope', 'Consistent team sites and owned OneDrive', 'Cross-department sweeps of archived libraries'],
      ['Client Context', 'Managed corporate browser or known sync app', 'Unmanaged IP, fresh session, or script UserAgent']
    ],
    jsonTitle: 'Sample RecordType 6 SharePointFileOperation Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T17:41:09Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000006",\n  "Operation": "FileDownloaded",\n  "RecordType": 6,\n  "Workload": "OneDrive",\n  "UserId": "eng-lead@contoso-demo.invalid",\n  "ClientIP": "203.0.113.55",\n  "SiteUrl": "https://contoso-my.sharepoint.invalid/personal/eng-lead/",\n  "SourceRelativeUrl": "Documents/Specs",\n  "SourceFileName": "Roadmap-Q4.xlsx",\n  "UserAgent": "Mozilla/5.0 (X11; Linux x86_64)"\n}',
    jsonWalkthrough: [
      'Workload identifies OneDrive even though RecordType 6 covers both SharePoint and OneDrive libraries; combining SourceRelativeUrl and SourceFileName yields the exact impacted file list.'
    ],
    commandTitle: 'Aggregate Rapid RecordType 6 Downloads in PowerShell',
    commandSample: 'Import-Csv .\\rt6_export.csv |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.Operation -in "FileDownloaded","FileSyncDownloadedFull" } |\n  Group-Object UserId, ClientIP |\n  Select-Object Name, Count | Sort-Object Count -Descending',
    commandOutputTitle: 'Sample Download Burst Summary',
    commandOutputSample: 'Name                                        Count\n----                                        -----\neng-lead@contoso-demo.invalid, 203.0.113.55   240\nfinance@contoso-demo.invalid, 198.51.100.12     4',
    triageSteps: [
      'Pull RecordType 6 filtered to download, sync, and delete operations across the impacted user and time window.',
      'Group counts by UserId, ClientIP, UserAgent, and SourceRelativeUrl to separate bursts from normal traffic.',
      'Export the deduplicated list of impacted filenames and paths for legal and privacy breach assessment.',
      'Pair with RecordType 14 sharing logs to verify whether files were also shared externally via links.'
    ],
    verificationChecklist: [
      'Confirm total unique files downloaded matches both PowerShell summary and flattened CSV export.',
      'Check OneDrive/SharePoint recycle bins if FileDeleted bursts occurred.',
      'Verify suspect sessions and OAuth tokens are revoked so background sync stops.'
    ],
    pitfalls: [
      'Opening a file in a browser Office viewer or syncing a new corporate laptop produces legitimate FileDownloaded and FileSyncDownloadedFull spikes.',
      'Because RecordType 6 is extremely noisy, unsegmented Search-UnifiedAuditLog pulls rapidly hit the 50,000-row ceiling.'
    ],
    faqs: [
      { q: 'Does FileDownloaded prove a human read the file?', a: 'It proves the full file stream was served to the client endpoint (browser, sync agent, or API caller), which is stronger evidence than FileAccessed thumbnails.' },
      { q: 'How do Teams channel files appear?', a: 'Teams stores channel documents in the associated SharePoint site library, so downloads and edits appear as RecordType 6 events.' },
      { q: 'Which field separates OneDrive from SharePoint sites?', a: 'Check Workload (OneDrive vs SharePoint) and whether SiteUrl contains the personal -my.sharepoint domain.' }
    ]
  },
  {
    slug: 'purview-recordtype-8-entra-directory-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Purview RecordType 8: Entra Directory Audits',
    title: 'Purview RecordType 8: AzureActiveDirectory Directory Audit Logs',
    description: 'Reference guide to Microsoft Purview RecordType 8 AzureActiveDirectory directory audit logs, covering ModifiedProperties, Actor, and Target.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 8 AzureActiveDirectory',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-005', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'RecordType 8 (AzureActiveDirectory) mirrors Microsoft Entra ID directory audit events into Purview, capturing identity, group, role, MFA security info, Conditional Access, and OAuth application changes. Forensic payloads rely on Actor, Target, and ModifiedProperties arrays containing OldValue and NewValue deltas for privilege-escalation and persistence tracking.',
    intro: [
      'Entra ID retains directory audit logs for only 30 days in the native Entra blade without a SIEM export, whereas Purview retains mirrored RecordType 8 entries for 180 days on standard plans and longer with Purview Audit Premium.',
      'This extended window makes RecordType 8 indispensable for investigating dormant OAuth backdoors, rogue MFA registrations, or role grants introduced months before detection.'
    ],
    deepDive: [
      'Each RecordType 8 event nests structured Actor and Target arrays identifying both acting user or service principal and the modified directory object. ModifiedProperties lists exact JSON attribute changes—such as StrongAuthenticationMethod updates, role template IDs, or OAuth2PermissionGrant scopes.',
      'Because Purview transforms Entra audit JSON slightly during ingestion, exact key casing and nested ExtendedProperties can differ from direct Graph directoryAudits exports. Keeping CorrelationId intact lets analysts join both representations effortlessly.'
    ],
    scenario: [
      'Four months after a suspected credential phish, defenders query Purview RecordType 8 and discover an "Add service principal credentials" operation targeting an enterprise app, submitted by app-admin@contoso-demo.invalid from 198.51.100.64—long after the native 30-day Entra log expired.'
    ],
    fieldTable: [
      ['Operation', 'Entra directory mutation name', 'Role grants, MFA edits, or app credential additions'],
      ['Actor[]', 'Acting user or service principal entries', 'Compromised admin or unexpected automation app'],
      ['Target[]', 'Modified directory object descriptors', 'Privileged role, global app, or executive account'],
      ['ModifiedProperties[]', 'Before/after attribute deltas (OldValue/NewValue)', 'New OAuth scopes, secrets, or MFA device fields'],
      ['ResultStatus', 'Outcome of directory mutation', 'Success on high-impact policy or identity edits'],
      ['CorrelationId', 'Request trace GUID shared with Entra', 'Links multi-step Graph provisioning calls']
    ],
    comparisonTitle: 'Native Entra Blade vs. Purview RecordType 8',
    comparisonHeaders: ['Attribute', 'Entra Native Audit Logs', 'Purview RecordType 8'],
    comparisonRows: [
      ['Default Retention', '30 days without external archive', '180 days standard (longer with Premium)'],
      ['Payload Format', 'Graph directoryAudits JSON schema', 'AuditData JSON inside UAL CSV/API'],
      ['Best Role in IR', 'Real-time native portal inspection', 'Historical hunts and unified cross-workload timelines']
    ],
    jsonTitle: 'Sample RecordType 8 AzureActiveDirectory Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T08:30:11Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000008",\n  "Operation": "Add member to role.",\n  "RecordType": 8,\n  "ResultStatus": "Success",\n  "Workload": "AzureActiveDirectory",\n  "UserId": "helpdesk@contoso-demo.invalid",\n  "ClientIP": "198.51.100.64",\n  "Target": [\n    { "ID": "user-target@contoso-demo.invalid", "Type": 5 }\n  ],\n  "ModifiedProperties": [\n    { "Name": "Role.DisplayName", "NewValue": "Application Administrator", "OldValue": "" }\n  ]\n}',
    jsonWalkthrough: [
      'Watch for trailing periods on certain Entra Operation strings in Purview (such as "Add member to role.")—exact-match filters without trimming or wildcards miss those rows.'
    ],
    commandTitle: 'Query RecordType 8 Privilege & App Changes',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-60) -EndDate (Get-Date) `\n  -RecordType AzureActiveDirectory -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.Operation -match "role|security info|credential|OAuth2PermissionGrant" } |\n  Select-Object CreationTime, Operation, UserId, ClientIP',
    commandOutputTitle: 'Sample Directory Audit Findings',
    commandOutputSample: 'CreationTime         Operation            UserId                          ClientIP\n------------         ---------            ------                          --------\n2026-12-10T08:30:11Z Add member to role.  helpdesk@contoso-demo.invalid   198.51.100.64',
    triageSteps: [
      'Pull RecordType 8 across the maximum available retention window whenever investigating long-dwell intrusions.',
      'Normalize Operation strings to handle trailing periods and filter for role, MFA, policy, and OAuth changes.',
      'Flatten ModifiedProperties to inspect exact OldValue and NewValue security deltas.',
      'Correlate Actor and ClientIP against Entra sign-ins to determine whether the change followed a compromised login.'
    ],
    verificationChecklist: [
      'Confirm every unexpected role assignment, app secret, and MFA method is removed.',
      'Verify Conditional Access policies match approved baselines via ModifiedProperties history.',
      'Check Entra service principal audit trails for newly added consent grants.'
    ],
    pitfalls: [
      'Some directory operations append a trailing period in Purview exports, causing strict equality queries to return zero results.',
      'Not every Entra sub-event carries ClientIP at the top level; inspect ExtendedProperties or join via CorrelationId.'
    ],
    faqs: [
      { q: 'Does RecordType 8 include interactive Entra sign-in failures?', a: 'No. Interactive and STS logon records appear in RecordType 15 (AzureActiveDirectoryStsLogon) or native Entra Sign-in logs.' },
      { q: 'Why do Purview RecordType 8 logs outlast the Entra portal?', a: 'Purview applies Unified Audit Log retention (180 days standard, 1 year or 10 years with Audit Premium add-ons), exceeding Entra’s 30-day default blade.' },
      { q: 'What is in ModifiedProperties?', a: 'It records attribute-level OldValue and NewValue pairs explaining exactly what changed on a user, role, policy, or application.' }
    ]
  },
  {
    slug: 'purview-recordtype-9-entra-account-logon-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Purview RecordType 9: Legacy Entra Logon Guide',
    title: 'Purview RecordType 9: Legacy AzureActiveDirectoryAccountLogon Logs',
    description: 'Understand legacy Microsoft Purview RecordType 9 AzureActiveDirectoryAccountLogon events, deprecation status, and migration to RecordType 15.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 9 AccountLogon',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'RecordType 9 (AzureActiveDirectoryAccountLogon) is the legacy, deprecated Microsoft 365 audit schema for older Entra ID and AD FS account logon events. Modern cloud tenants emit sign-in activity under RecordType 15 (AzureActiveDirectoryStsLogon) and native Entra Sign-in logs, so analysts finding empty RecordType 9 searches should pivot immediately.',
    intro: [
      'Legacy incident-response playbooks and SIEM parsers frequently instruct analysts to filter for RecordType 9 when investigating cloud logins. In contemporary Microsoft 365 tenants, those queries typically return zero rows and create dangerous false negatives.',
      'Knowing why RecordType 9 exists—and how it relates to RecordType 15 and Entra Sign-in JSON—prevents responders from prematurely concluding no suspicious authentication occurred.'
    ],
    deepDive: [
      'Historically, AzureActiveDirectoryAccountLogon logged early account authentication flows alongside basic ErrorNumber and ClientIP metadata before Microsoft standardized cloud authentication telemetry on AzureActiveDirectoryStsLogon (RecordType 15) and Graph signIns.',
      'Organizations running hybrid archives or inspecting multi-year cold exports may still encounter RecordType 9 rows with simpler ExtendedProperties layouts and fewer Conditional Access fields than modern Entra telemetry.'
    ],
    scenario: [
      'A responder inherits a 2019 playbook and searches Purview strictly for RecordType 9 around user ops@contoso-demo.invalid, seeing zero matches despite an active alert. Switching the filter to RecordType 15 immediately surfaces 14 suspicious token grants from 192.0.2.31.'
    ],
    fieldTable: [
      ['Operation', 'Legacy logon operation string (UserLoggedIn / Failed)', 'Confirm whether historical exports contain legacy rows'],
      ['LogonError', 'Short failure reason text or code', 'Legacy password or auth failure indicator'],
      ['ClientIP', 'Source IP recorded by legacy auth endpoint', 'Unrecognized external address in archived logs'],
      ['ExtendedProperties[]', 'Sparse Name/Value auth metadata list', 'Older UserAgent or RequestType strings'],
      ['UserId', 'Authenticating user principal name', 'Targeted account in historical replay'],
      ['ResultStatus', 'Succeeded or Failed outcome string', 'Repeated failures preceding a success']
    ],
    comparisonTitle: 'RecordType 9 (Legacy) vs. RecordType 15 (Current)',
    comparisonHeaders: ['Capability', 'RecordType 9 AccountLogon', 'RecordType 15 StsLogon'],
    comparisonRows: [
      ['Status', 'Legacy / deprecated in modern tenants', 'Active standard in Purview UAL'],
      ['Rich Token Context', 'Minimal metadata and sparse properties', 'Includes SessionId, UserAgent, LogonError, and RequestType'],
      ['Recommended Use', 'Historical archive parsing only', 'Primary Purview sign-in hunting']
    ],
    jsonTitle: 'Representative Legacy RecordType 9 Payload Structure',
    jsonSample: '{\n  "CreationTime": "2026-12-10T06:00:00Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000009",\n  "Operation": "UserLoggedIn",\n  "RecordType": 9,\n  "ResultStatus": "Succeeded",\n  "Workload": "AzureActiveDirectory",\n  "UserId": "ops@contoso-demo.invalid",\n  "ClientIP": "192.0.2.31",\n  "ExtendedProperties": [\n    { "Name": "RequestType", "Value": "Login:reprocess" },\n    { "Name": "ResultStatusDetail", "Value": "Success" }\n  ]\n}',
    jsonWalkthrough: [
      'Legacy RecordType 9 rows lack modern RiskLevel and ConditionalAccessStatus keys, forcing correlation with Entra Sign-in logs wherever available.'
    ],
    commandTitle: 'Check Whether Legacy RecordType 9 Exists Alongside RT 15',
    commandSample: 'foreach ($rt in @("AzureActiveDirectoryAccountLogon","AzureActiveDirectoryStsLogon")) {\n  $hits = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType $rt -ResultSize 5\n  [PSCustomObject]@{ RecordType = $rt; SampleCount = ($hits | Measure-Object).Count }\n}',
    commandOutputTitle: 'Typical Modern Tenant Result',
    commandOutputSample: 'RecordType                       SampleCount\n----------                       -----------\nAzureActiveDirectoryAccountLogon           0\nAzureActiveDirectoryStsLogon               5',
    triageSteps: [
      'Never rely exclusively on RecordType 9 during live authentication triage.',
      'Query RecordType 15 (AzureActiveDirectoryStsLogon) in Purview for historical cloud logons up to retention limits.',
      'Export native Entra ID Interactive and Non-Interactive Sign-In JSON for richer MFA, risk, and Conditional Access fields.',
      'Retain RecordType 9 parser support only for cold historical datasets or legacy migrations.'
    ],
    verificationChecklist: [
      'Verify SIEM alert rules query RecordType 15 or Entra SigninLogs rather than deprecated RecordType 9.',
      'Confirm zero-row legacy searches are documented as schema deprecation rather than clean activity.',
      'Check Entra Sign-In JSON exports cover the full active incident window.'
    ],
    pitfalls: [
      'Assuming empty RecordType 9 results mean no logins happened is a classic legacy-playbook blind spot.',
      'Hybrid AD FS migrations can create uneven cutover dates across archives.'
    ],
    faqs: [
      { q: 'Why does Microsoft still list RecordType 9 in schema enums?', a: 'Backward compatibility preserves enum integer stability for historical exports, archived records, and older SIEM connectors.' },
      { q: 'Which RecordType replaced RecordType 9 for Microsoft 365 logins?', a: 'RecordType 15 (AzureActiveDirectoryStsLogon) handles modern STS logon entries in Purview, complemented by native Entra Sign-in logs.' },
      { q: 'Should I disable RecordType 9 ingestion alerts?', a: 'Migrate detection rules to RecordType 15 and Entra SigninLogs instead of alerting on empty RecordType 9 streams.' }
    ]
  },
  {
    slug: 'purview-recordtype-10-datacenter-security-cmdlets',
    layoutVariant: 'hunting',
    seoTitle: 'Purview RecordType 10: Datacenter Security Logs',
    title: 'Purview RecordType 10: DataCenterSecurityCmdlet Audit Guide',
    description: 'Learn what Microsoft Purview RecordType 10 DataCenterSecurityCmdlet logs represent, how to review Microsoft support actions, and avoid false alarms.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 10 DataCenterSecurityCmdlet',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'RecordType 10 (DataCenterSecurityCmdlet) records datacenter-level administrative and security cmdlet events executed inside Microsoft cloud infrastructure affecting tenant security posture. Analysts review these rare entries alongside Customer Lockbox tickets and service advisories to verify whether privileged backend operations match authorized Microsoft support engagements.',
    intro: [
      'Most SOC analysts encounter RecordType 10 only sporadically—often triggering urgency because the actor identity does not resemble a standard corporate UPN.',
      'Understanding Microsoft datacenter security operations helps defenders separate legitimate cloud-platform maintenance and support escalations from unauthorized cross-boundary access.'
    ],
    deepDive: [
      'DataCenterSecurityCmdlet events mirror operational telemetry from Microsoft backend security workflows, carrying CmdletName or Operation, EffectiveOrganization, Parameters, and StartTimeUtc. Because Microsoft runs automated health and remediation tasks continuously across Exchange infrastructure, these rows do not automatically indicate compromise.',
      'Where Customer Lockbox is licensed, tenant-approved support escalations leave matching approval entries in administrative audit logs. Cross-referencing approval timestamps confirms authorized vendor elevation.'
    ],
    scenario: [
      'During a weekly audit sweep, a SOC analyst notices two RecordType 10 events on tenantcontoso.onmicrosoft.com referencing an internal operator identifier. Checking open support tickets and Customer Lockbox records confirms the cmdlets corresponded to an approved Exchange incident ticket rather than an intruder.'
    ],
    fieldTable: [
      ['Operation', 'Datacenter security cmdlet executed', 'Rare security-policy or elevation command'],
      ['EffectiveOrganization', 'Tenant domain impacted by the action', 'Confirms record applies to your tenant'],
      ['UserId', 'Microsoft backend operator or service ID', 'Validate against approved support cases'],
      ['Parameters[]', 'Supplied operational cmdlet parameters', 'Review scope of touched mailbox or policy'],
      ['OriginatingServer', 'Backend datacenter host running command', 'Correlates multi-step support sessions'],
      ['StartTimeUtc', 'Exact UTC invocation timestamp', 'Matches Customer Lockbox approval window']
    ],
    comparisonTitle: 'Authorized Platform Action vs. Review Trigger',
    comparisonHeaders: ['Factor', 'Authorized Support / Maintenance', 'Needs Escalation'],
    comparisonRows: [
      ['Ticket Link', 'Matches open Microsoft support or Lockbox request', 'No matching ticket or customer approval'],
      ['Scope', 'Limited to diagnosed service component', 'Touches unrelated sensitive mailboxes or security settings'],
      ['Timing', 'During active troubleshooting window', 'Unexpected repeat modifications after closure']
    ],
    jsonTitle: 'Sample RecordType 10 DataCenterSecurityCmdlet Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T16:10:05Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000010",\n  "Operation": "Get-DiagnosticHealthCheck",\n  "RecordType": 10,\n  "Workload": "Exchange",\n  "UserId": "svc-dc-sec@microsoft.invalid",\n  "EffectiveOrganization": "contoso-demo.invalid",\n  "ExternalAccess": true,\n  "ResultStatus": "True",\n  "Parameters": [\n    { "Name": "Scope", "Value": "TransportQueue" }\n  ]\n}',
    jsonWalkthrough: [
      'ExternalAccess true paired with EffectiveOrganization distinguishes Microsoft infrastructure maintenance from standard tenant-admin changes under RecordType 1.'
    ],
    commandTitle: 'List Recent RecordType 10 Entries in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType DataCenterSecurityCmdlet -ResultSize 1000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Select-Object CreationTime, Operation, UserId, EffectiveOrganization, ExternalAccess',
    commandOutputTitle: 'Sample Datacenter Cmdlet Review Table',
    commandOutputSample: 'CreationTime         Operation                 UserId                       EffectiveOrganization ExternalAccess\n------------         ---------                 ------                       --------------------- --------------\n2026-12-11T16:10:05Z Get-DiagnosticHealthCheck svc-dc-sec@microsoft.invalid contoso-demo.invalid  True',
    triageSteps: [
      'Export RecordType 10 records covering the last 30 days and isolate non-routine modifying operations.',
      'Check open Microsoft 365 support cases and Customer Lockbox approval logs for matching UTC timestamps.',
      'Inspect Parameters for any changes touching tenant security policies, holds, or audit settings.',
      'Open a verification ticket with Microsoft Support if an unexpected write operation lacks documented context.'
    ],
    verificationChecklist: [
      'Confirm every modifying RecordType 10 entry links to a ticket or documented service notice.',
      'Verify tenant Customer Lockbox remains enabled for eligible workloads.',
      'Confirm RecordType 1 and RecordType 8 show no concurrent unauthorized privilege grants.'
    ],
    pitfalls: [
      'Treating every ExternalAccess=true event as an attacker triggers frequent false positives during routine cloud operations.',
      'Not all internal Microsoft service diagnostics expose detailed Parameter values in tenant-visible payloads.'
    ],
    faqs: [
      { q: 'Are RecordType 10 records normal in healthy tenants?', a: 'Yes, occasional records appear during platform maintenance or support investigations, though volume is far lower than tenant admin logs.' },
      { q: 'How can teams require approval before Microsoft engineers access content?', a: 'Enable Microsoft Purview Customer Lockbox where licensed so support requests require explicit tenant-admin approval logged in Purview.' },
      { q: 'Why does UserId not match a corporate employee?', a: 'Datacenter security cmdlets originate from Microsoft cloud management identities rather than tenant accounts.' }
    ]
  },
  {
    slug: 'purview-recordtype-11-dlp-sharepoint-audit-schema',
    layoutVariant: 'playbook',
    seoTitle: 'Purview RecordType 11: DLP SharePoint Schema',
    title: 'Purview RecordType 11: ComplianceDLPSharePoint Audit Schema Guide',
    description: 'Parse Microsoft Purview RecordType 11 ComplianceDLPSharePoint policy match events, sensitive info types, overrides, and DLP.All streams.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 11 ComplianceDLPSharePoint',
    mitreId: 'T1567',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'RecordType 11 (ComplianceDLPSharePoint) logs Data Loss Prevention policy matches in SharePoint Online and OneDrive for Business. Each AuditData JSON payload nests matched policies, rules, actions, user override justifications, and sensitive information type counts inside PolicyDetails and SharePointMetaData so responders can assess potential data exposure.',
    intro: [
      'When attackers stage credentials, payroll exports, or customer lists in OneDrive and generate external links, DLP policy matches often fire before manual SOC hunts spot the downloads.',
      'Because RecordType 11 uses deeply nested PolicyDetails arrays and streams separately under DLP.All in the Management Activity API, standard audit parsers frequently miss key rule and override details.'
    ],
    deepDive: [
      'Payloads split context across two main sub-objects: SharePointMetaData (FileName, FilePathUrl, ItemCreationTime, LastModifiedBy, SiteCollectionUrl) and PolicyDetails (PolicyId, PolicyName, Rules, SensitiveInfoTypes, Actions, and Severity). When users bypass a policy tip, ExceptionInfo captures the justification.',
      'Note that Purview DLP audit records count sensitive information type occurrences and confidence tiers rather than duplicating raw secret strings—preserving confidentiality inside audit logs while still highlighting severity.'
    ],
    scenario: [
      'A DLP alert emits RecordType 11 for payroll-export.xlsx uploaded by finance-ops@contoso-demo.invalid to OneDrive and shared externally. Inspecting ExceptionInfo reveals a vague override justification submitted from 198.51.100.120, prompting immediate link revocation and file-history review.'
    ],
    fieldTable: [
      ['Operation', 'DLP action (DlpRuleMatch, DlpRuleUndo, etc.)', 'Repeated matches or user policy overrides'],
      ['SharePointMetaData.FilePathUrl', 'Full URL of matched SharePoint/OneDrive file', 'Sensitive file placed in externally shared folder'],
      ['PolicyDetails[].Rules[].RuleName', 'Specific DLP rule triggered', 'High-severity financial or PII exfil rule'],
      ['PolicyDetails[].Rules[].Actions', 'Enforcement taken (Block, Notify, Audit)', 'Audit-only or overridden block actions'],
      ['SensitiveInfoTypeData[]', 'Matched classifier names and counts', 'Large count spikes of IDs or banking fields'],
      ['ExceptionInfo', 'Justification entered on policy override', 'Generic or automated override text']
    ],
    comparisonTitle: 'Low-Risk Match vs. High-Priority DLP Incident',
    comparisonHeaders: ['Factor', 'Routine False Positive', 'Escalation Trigger'],
    comparisonRows: [
      ['Match Count', 'Single low-confidence identifier in draft doc', 'High-confidence burst across exported spreadsheets'],
      ['Sharing Context', 'Internal restricted team library only', 'External guest share or anonymous link'],
      ['Override Pattern', 'Rare documented business exception', 'Repeated rapid overrides from unfamiliar IP']
    ],
    jsonTitle: 'Sample RecordType 11 ComplianceDLPSharePoint Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-12T10:44:12Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000011",\n  "Operation": "DlpRuleMatch",\n  "RecordType": 11,\n  "Workload": "ComplianceDLPSharePoint",\n  "UserId": "finance-ops@contoso-demo.invalid",\n  "ExceptionInfo": "Approved vendor transfer",\n  "SharePointMetaData": {\n    "FileName": "payroll-export.xlsx",\n    "FilePathUrl": "https://contoso-my.sharepoint.invalid/personal/finance-ops/payroll-export.xlsx"\n  },\n  "PolicyDetails": [\n    {\n      "PolicyName": "Financial PII Protection",\n      "Rules": [{ "RuleName": "External Bank Data", "Severity": "High", "Actions": ["BlockAccess"] }]\n    }\n  ]\n}',
    jsonWalkthrough: [
      'Nesting PolicyDetails as an array allows one file save to trigger multiple policies simultaneously; flatteners should loop over Rules[] rather than reading index 0 alone.'
    ],
    commandTitle: 'Inspect RecordType 11 DLP Matches in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -RecordType ComplianceDLPSharePoint -ResultSize 1000 -SessionCommand ReturnLargeSet |\n  ForEach-Object {\n    $d = $_.AuditData | ConvertFrom-Json\n    [PSCustomObject]@{ Time=$d.CreationTime; User=$d.UserId; File=$d.SharePointMetaData.FileName; Policy=$d.PolicyDetails[0].PolicyName; Override=$d.ExceptionInfo }\n  }',
    commandOutputTitle: 'Sample DLP SharePoint Output',
    commandOutputSample: 'Time                 User                               File                Policy                   Override\n----                 ----                               ----                ------                   --------\n2026-12-12T10:44:12Z finance-ops@contoso-demo.invalid   payroll-export.xlsx Financial PII Protection Approved vendor transfer',
    triageSteps: [
      'Query RecordType 11 and extract all PolicyDetails entries, ExceptionInfo overrides, and SharePointMetaData URLs.',
      'Correlate FilePathUrl against RecordType 6 (downloads) and RecordType 14 (sharing links) to verify external exposure.',
      'Validate override justifications directly with the document owner out-of-band.',
      'Tighten DLP policies from Audit-only to Block with approval where repeated high-risk matches occur.'
    ],
    verificationChecklist: [
      'Confirm external sharing links on matched files are revoked.',
      'Verify user identity and recent Entra sign-ins showed no session compromise.',
      'Confirm SIEM subscribes to DLP.All if streaming via the Management Activity API.'
    ],
    pitfalls: [
      'Management Activity API subscribers who only enable Audit.SharePoint miss RecordType 11 entirely unless DLP.All is enabled.',
      'DLP scanner latency can cause matches to lag slightly behind initial FileUploaded timestamps.'
    ],
    faqs: [
      { q: 'Does RecordType 11 expose the raw matched credit card or SSN?', a: 'No, audit records store classifier names, confidence metrics, and counts instead of raw sensitive strings.' },
      { q: 'Which API content type delivers ComplianceDLPSharePoint?', a: 'The DLP.All content type in the Office 365 Management Activity API carries SharePoint and Exchange DLP records.' },
      { q: 'Why might PolicyDetails hold multiple objects?', a: 'A single uploaded or modified document can simultaneously satisfy several DLP policies and rules.' }
    ]
  },
  {
    slug: 'purview-recordtype-13-dlp-exchange-audit-schema',
    layoutVariant: 'reference',
    seoTitle: 'Purview RecordType 13: DLP Exchange Schema',
    title: 'Purview RecordType 13: ComplianceDLPExchange Audit Schema Guide',
    description: 'Reference guide to Microsoft Purview RecordType 13 ComplianceDLPExchange mail policy matches, ExchangeMetaData, recipients, and triage.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 13 ComplianceDLPExchange',
    mitreId: 'T1567',
    relatedRules: ['AV-008'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'RecordType 13 (ComplianceDLPExchange) logs unified Data Loss Prevention policy matches triggered by Exchange Online email messages and attachments. AuditData stores sender, recipient count, subject, MessageID, ExchangeMetaData, and PolicyDetails arrays so responders can detect sensitive data leaving the organization and verify applied enforcement actions.',
    intro: [
      'Email remains a primary channel for accidental leaks and deliberate exfiltration. RecordType 13 captures unified Purview DLP rule hits as mail transits Exchange Online—including messages blocked, redirected for approval, or sent with user overrides.',
      'Inspecting ExchangeMetaData alongside PolicyDetails reveals both who attempted to send sensitive records and which classifier triggered enforcement.'
    ],
    deepDive: [
      'ComplianceDLPExchange differs structurally from legacy Exchange transport-rule DLP events. It embeds ExchangeMetaData (From, To, CC, Subject, MessageID, FileSize, RecipientCount, UniqueID) together with PolicyDetails rule arrays matching the RecordType 11 layout.',
      'Remember that unified DLP streams over the DLP.All feed rather than Audit.Exchange. Parsing both RecordType 13 and Exchange message trace closes visibility gaps around queued or quarantined outbound messages.'
    ],
    scenario: [
      'An email sent by sales@contoso-demo.invalid to an external webmail address triggers RecordType 13 with a High severity match on Customer Export data and MessageID <exp-13@contoso-demo.invalid>. Responders check Actions to verify the mail was blocked before pivoting to inbox sign-in logs.'
    ],
    fieldTable: [
      ['ExchangeMetaData.From', 'Envelope or header sender address', 'Compromised executive or finance mailbox'],
      ['ExchangeMetaData.To / CC', 'Recipient addresses on flagged mail', 'Personal webmail or newly added external domain'],
      ['ExchangeMetaData.MessageID', 'Unique RFC message identifier', 'Pivot key for Exchange message trace'],
      ['ExchangeMetaData.Subject', 'Flagged email subject line', 'Invoice, credentials, or bulk export hints'],
      ['PolicyDetails[].Rules[].Actions', 'Applied DLP enforcement action', 'Notify-only or overridden send vs. Block'],
      ['ExceptionInfo', 'Sender override justification string', 'Suspicious excuse or repeated bypasses']
    ],
    comparisonTitle: 'RecordType 11 vs. RecordType 13 DLP Schemas',
    comparisonHeaders: ['Attribute', 'RecordType 11 (SharePoint)', 'RecordType 13 (Exchange)'],
    comparisonRows: [
      ['Workload Metadata Key', 'SharePointMetaData', 'ExchangeMetaData'],
      ['Primary Object', 'FilePathUrl and FileName', 'MessageID, From, To, and Subject'],
      ['API Content Type', 'DLP.All', 'DLP.All']
    ],
    jsonTitle: 'Sample RecordType 13 ComplianceDLPExchange Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-13T13:20:04Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000013",\n  "Operation": "DlpRuleMatch",\n  "RecordType": 13,\n  "Workload": "ComplianceDLPExchange",\n  "UserId": "sales@contoso-demo.invalid",\n  "ExchangeMetaData": {\n    "From": "sales@contoso-demo.invalid",\n    "To": ["archive@example.invalid"],\n    "Subject": "Q4 Client List",\n    "MessageID": "<exp-13@contoso-demo.invalid>",\n    "RecipientCount": 1\n  },\n  "PolicyDetails": [\n    { "PolicyName": "Outbound Customer Data", "Rules": [{ "RuleName": "Block External CSV", "Actions": ["BlockMessage"] }] }\n  ]\n}',
    jsonWalkthrough: [
      'ExchangeMetaData.To is an array that must be joined cleanly during CSV export, while Actions confirms whether BlockMessage halted delivery.'
    ],
    commandTitle: 'Extract Exchange DLP Rule Matches via PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -RecordType ComplianceDLPExchange -ResultSize 1000 -SessionCommand ReturnLargeSet |\n  ForEach-Object {\n    $d = $_.AuditData | ConvertFrom-Json\n    [PSCustomObject]@{ Time=$d.CreationTime; From=$d.ExchangeMetaData.From; To=($d.ExchangeMetaData.To -join ";"); Subject=$d.ExchangeMetaData.Subject; Action=($d.PolicyDetails[0].Rules[0].Actions -join ",") }\n  }',
    commandOutputTitle: 'Sample Exchange DLP Summary',
    commandOutputSample: 'Time                 From                         To                      Subject        Action\n----                 ----                         --                      -------        ------\n2026-12-13T13:20:04Z sales@contoso-demo.invalid   archive@example.invalid Q4 Client List BlockMessage',
    triageSteps: [
      'Pull RecordType 13 matches and separate blocked deliveries from allowed or overridden sends.',
      'Join ExchangeMetaData.MessageID with message trace to verify final recipient delivery status.',
      'Investigate the sender mailbox for unauthorized inbox forwarding rules or suspicious Entra sessions.',
      'Notify legal or privacy leads when unblocked high-confidence matches reached unauthorized recipients.'
    ],
    verificationChecklist: [
      'Confirm message trace status aligns with the recorded DLP enforcement action.',
      'Verify no transport rule or auto-forwarding rule bypassed DLP classification.',
      'Confirm DLP.All polling is healthy in your SIEM collector.'
    ],
    pitfalls: [
      'DLP policies configured solely as legacy Exchange mail flow rules may emit differently than unified Purview DLP RecordType 13 entries.',
      'Encrypted attachments that cannot be inspected by the DLP engine evade content-based classifiers.'
    ],
    faqs: [
      { q: 'What is the difference between RecordType 13 and Exchange message trace?', a: 'Message trace records routing and delivery outcomes for all mail, while RecordType 13 specifically records Purview DLP rule evaluation matches.' },
      { q: 'Why is To an array in ExchangeMetaData?', a: 'Emails can list multiple recipients across To and CC fields, so JSON encodes them as lists rather than comma-delimited strings.' },
      { q: 'Can RecordType 13 show blocked emails?', a: 'Yes, blocked messages still generate DlpRuleMatch records showing the enforcement action taken.' }
    ]
  },
  {
    slug: 'purview-recordtype-14-sharepoint-sharing-operations',
    layoutVariant: 'walkthrough',
    seoTitle: 'Purview RecordType 14: SharePoint Sharing Logs',
    title: 'Purview RecordType 14: SharePointSharingOperation Audit Guide',
    description: 'Analyze Microsoft Purview RecordType 14 SharePointSharingOperation events for anonymous links, external invitations, and exposure scoping.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 14 SharePointSharingOperation',
    mitreId: 'T1530',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'RecordType 14 (SharePointSharingOperation) records sharing invitations, permission grants, and link creations across SharePoint Online and OneDrive for Business. Key operations include AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet, pairing TargetUserOrGroupName with SourceFileName, SiteUrl, and ClientIP to expose external data disclosure paths during cloud incident investigations.',
    intro: [
      'Attackers do not always download gigabytes directly from a compromised account. Creating an anonymous or external sharing link allows silent extraction later from completely separate infrastructure without alerting mailbox or file-download velocity rules.',
      'RecordType 14 pinpoints exactly which document was shared, who received access, and whether link scope allows unauthenticated viewing or editing.'
    ],
    deepDive: [
      'Common operations include AnonymousLinkCreated, AnonymousLinkUpdated, CompanyLinkCreated, AddedToSecureLink, SharingInvitationCreated, and SharingSet. EventData often specifies link scope and permissions (View vs. Edit), while TargetUserOrGroupName or TargetUserOrGroupType distinguishes internal guests from external domains.',
      'Remember that creating a link does not confirm external download by itself; responders must cross-check RecordType 6 (FileDownloaded / FileAccessed) for subsequent anonymous or guest access to the same SourceFileName.'
    ],
    scenario: [
      'Following a phished session for legal@contoso-demo.invalid, responders pull RecordType 14 and discover an AnonymousLinkCreated event on M&A-Summary.pdf originating from 192.0.2.94 with Edit permissions. Auditing RecordType 6 then shows two anonymous downloads minutes later, prompting link revocation.'
    ],
    fieldTable: [
      ['Operation', 'Sharing action performed on item or folder', 'AnonymousLinkCreated or external SharingSet'],
      ['SourceFileName', 'Shared file or folder title', 'Sensitive legal, HR, or financial document'],
      ['SiteUrl', 'Containing SharePoint or OneDrive site', 'Executive OneDrive or restricted team library'],
      ['TargetUserOrGroupName', 'Recipient email or link target label', 'External webmail or unapproved partner domain'],
      ['ClientIP', 'IP creating or altering the share', 'Matches compromised session IP in Entra logs'],
      ['TargetUserOrGroupType', 'Identity category (Member, Guest, etc.)', 'Guest or anonymous scope indicator']
    ],
    comparisonTitle: 'Internal Sharing vs. High-Risk Exposure',
    comparisonHeaders: ['Attribute', 'Normal Team Sharing', 'High-Risk Link Creation'],
    comparisonRows: [
      ['Operation', 'CompanyLinkCreated or internal SharingSet', 'AnonymousLinkCreated on sensitive library'],
      ['Permission Level', 'Read-only to named internal staff', 'Unauthenticated Anyone-with-link Edit access'],
      ['Post-Share Access', 'Internal managed devices only', 'External or anonymous RecordType 6 downloads']
    ],
    jsonTitle: 'Sample RecordType 14 SharePointSharingOperation Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T09:50:31Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000014",\n  "Operation": "AnonymousLinkCreated",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "legal@contoso-demo.invalid",\n  "ClientIP": "192.0.2.94",\n  "SiteUrl": "https://contoso.sharepoint.invalid/sites/Legal/",\n  "SourceRelativeUrl": "Shared Documents/Deals",\n  "SourceFileName": "M&A-Summary.pdf",\n  "TargetUserOrGroupName": "Anyone"\n}',
    jsonWalkthrough: [
      'AnonymousLinkCreated combined with TargetUserOrGroupName "Anyone" flags broad unauthenticated exposure regardless of whether the file was subsequently emailed.'
    ],
    commandTitle: 'Hunt Anonymous & External Shares in KQL',
    commandSample: 'OfficeActivity\n| where RecordType == 14\n| where Operation in ("AnonymousLinkCreated", "AnonymousLinkUpdated", "SharingInvitationCreated", "AddedToSecureLink")\n| project TimeGenerated, Operation, UserId, TargetUserOrGroupName, SourceFileName, ClientIP',
    commandOutputTitle: 'Sample Sharing Exposure Table',
    commandOutputSample: 'TimeGenerated        Operation            UserId                       TargetUserOrGroupName SourceFileName   ClientIP\n-------------        ---------            ------                       --------------------- --------------   --------\n2026-12-14T09:50:31Z AnonymousLinkCreated legal@contoso-demo.invalid   Anyone                M&A-Summary.pdf  192.0.2.94',
    triageSteps: [
      'Filter RecordType 14 for AnonymousLinkCreated, SharingInvitationCreated, and external AddedToSecureLink entries.',
      'Inventory all affected SiteUrl and SourceFileName paths created during the suspect session.',
      'Revoke risky sharing links immediately in SharePoint/OneDrive admin controls or PowerShell.',
      'Pivot to RecordType 6 filtered to those filenames to verify whether external downloads occurred.'
    ],
    verificationChecklist: [
      'Confirm every unauthorized sharing link is removed or converted back to restricted access.',
      'Verify guest accounts introduced during the incident are disabled in Entra ID.',
      'Confirm tenant external sharing settings match policy requirements.'
    ],
    pitfalls: [
      'Teams meeting recordings and marketing assets can create frequent legitimate company or anonymous links unless filtered by library.',
      'Anonymous link downloads logged afterward in RecordType 6 display anonymous/guest actor strings rather than the link creator.'
    ],
    faqs: [
      { q: 'Does RecordType 14 prove someone opened the shared link?', a: 'No, it proves access was granted or a link was created. Check RecordType 6 for FileAccessed or FileDownloaded events on that item.' },
      { q: 'Where do Teams file shares appear?', a: 'Sharing a file from Teams chat or channels creates underlying SharePoint/OneDrive permissions logged as RecordType 14.' },
      { q: 'Which API content type carries RecordType 14?', a: 'Audit.SharePoint delivers RecordType 4, 6, and 14 together.' }
    ]
  },
  {
    slug: 'purview-recordtype-15-exchange-item-aggregated-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Purview RecordType 15: Entra STS Logon Schema',
    title: 'Purview RecordType 15: AzureActiveDirectoryStsLogon (vs RT 50)',
    description: 'Clarify Microsoft Purview RecordType 15 (AzureActiveDirectoryStsLogon vs ExchangeItemAggregated RT 50), ExtendedProperties, and sign-in hunting.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 15 AzureActiveDirectoryStsLogon',
    mitreId: 'T1078',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '8 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'Despite widespread confusion labeling RecordType 15 as ExchangeItemAggregated, Microsoft’s official schema assigns RecordType 15 to AzureActiveDirectoryStsLogon—cloud authentication events from Microsoft Entra STS. ExchangeItemAggregated (MailItemsAccessed) is actually RecordType 50. RecordType 15 captures UserLoggedIn, UserLoginFailed, LogonError, ClientIP, and ExtendedProperties including UserAgent and RequestType metadata.',
    intro: [
      'Many community cheat sheets mix up RecordType 15 and RecordType 50, causing broken PowerShell queries and missed authentication evidence during live incident response.',
      'In Microsoft Purview and the Office 365 Management Activity API schema, RecordType 15 is unambiguously AzureActiveDirectoryStsLogon—providing up to 180 days (or more with Audit Premium) of login telemetry long after the native 30-day Entra Sign-In blade rolls off.'
    ],
    deepDive: [
      'RecordType 15 embeds authentication specifics inside ExtendedProperties and DeviceProperties arrays rather than flat top-level columns. Flattening ExtendedProperties surfaces UserAgent, RequestType, ResultStatusDetail, and auth protocol markers needed to spot legacy clients or scripted HTTP libraries.',
      'When hunting MailItemsAccessed mailbox read activity (ExchangeItemAggregated), switch your filter to RecordType 50. Keeping those two integers straight ensures accurate timelines connecting initial token issuance (RT 15) to subsequent mailbox collection (RT 50).'
    ],
    scenario: [
      'An analyst investigates an executive account flagged 45 days post-phish, past native Entra retention. Querying RecordType 15 surfaces a UserLoggedIn event from 203.0.113.101 with ExtendedProperties UserAgent "python-requests/2.32", proving programmatic replay before correlating forward to RecordType 50 mailbox access.'
    ],
    fieldTable: [
      ['Operation', 'STS logon result (UserLoggedIn / UserLoginFailed)', 'Failed bursts followed by unexpected success'],
      ['ClientIP', 'Source IP reaching Entra STS endpoint', 'Unfamiliar VPN, VPS, or multi-country hops'],
      ['LogonError', 'Authentication failure category string', 'Invalid password, MFA challenge, or blocked policy'],
      ['ExtendedProperties.UserAgent', 'HTTP client string captured at logon', 'Automated HTTP library or spoofed legacy browser'],
      ['ExtendedProperties.RequestType', 'OAuth or STS flow classification', 'Token refresh or legacy protocol grant'],
      ['DeviceProperties[]', 'OS, browser, and device compliance markers', 'Unmanaged OS mismatched with corporate fleet']
    ],
    comparisonTitle: 'Correcting the RecordType 15 vs. 50 Schema Mix-Up',
    comparisonHeaders: ['Integer', 'Official Microsoft Name', 'Primary Forensic Evidence'],
    comparisonRows: [
      ['RecordType 15', 'AzureActiveDirectoryStsLogon', 'UserLoggedIn, UserLoginFailed, UserAgent, LogonError'],
      ['RecordType 50', 'ExchangeItemAggregated', 'MailItemsAccessed (Bind vs Sync mailbox reads)'],
      ['RecordType 9', 'AzureActiveDirectoryAccountLogon', 'Legacy deprecated account logon schema']
    ],
    jsonTitle: 'Sample RecordType 15 AzureActiveDirectoryStsLogon Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T18:02:19Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000015",\n  "Operation": "UserLoggedIn",\n  "RecordType": 15,\n  "ResultStatus": "Success",\n  "Workload": "AzureActiveDirectory",\n  "UserId": "exec@contoso-demo.invalid",\n  "ClientIP": "203.0.113.101",\n  "ExtendedProperties": [\n    { "Name": "UserAgent", "Value": "python-requests/2.32" },\n    { "Name": "ResultStatusDetail", "Value": "Success" },\n    { "Name": "RequestType", "Value": "OAuth2:Token" }\n  ]\n}',
    jsonWalkthrough: [
      'RecordType 15 confirms Entra STS authentication; UserAgent sits inside ExtendedProperties rather than at the JSON root, requiring Name/Value array promotion.'
    ],
    commandTitle: 'Hunt RecordType 15 Anomalous UserAgents in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-45) -EndDate (Get-Date) `\n  -RecordType AzureActiveDirectoryStsLogon -UserIds "exec@contoso-demo.invalid" `\n  -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object {\n    $d = $_.AuditData | ConvertFrom-Json\n    $ua = ($d.ExtendedProperties | Where-Object Name -eq "UserAgent").Value\n    [PSCustomObject]@{ Time=$d.CreationTime; Op=$d.Operation; IP=$d.ClientIP; UserAgent=$ua }\n  }',
    commandOutputTitle: 'Sample STS Logon Output',
    commandOutputSample: 'Time                 Op           IP             UserAgent\n----                 --           --             ---------\n2026-12-14T18:02:19Z UserLoggedIn 203.0.113.101  python-requests/2.32',
    triageSteps: [
      'Use RecordType 15 (AzureActiveDirectoryStsLogon) whenever Entra native Sign-in logs have expired beyond 30 days.',
      'Flatten ExtendedProperties and DeviceProperties to expose UserAgent, RequestType, and device state.',
      'Pivot on ClientIP and SessionId into RecordType 50 (MailItemsAccessed) and RecordType 6 (SharePoint) to assess post-auth impact.',
      'Double-check inherited detection scripts to ensure they do not wrongly filter RecordType 15 expecting mailbox reads.'
    ],
    verificationChecklist: [
      'Confirm SIEM rules map 15 to Entra STS logons and 50 to ExchangeItemAggregated.',
      'Verify compromised user refresh tokens and sessions are revoked in Entra ID.',
      'Confirm Conditional Access policies restrict unmanaged or scripted clients where feasible.'
    ],
    pitfalls: [
      'Even some published DFIR blogs mistakenly label RecordType 15 as ExchangeItemAggregated; verify against Search-UnifiedAuditLog enum names in your tenant.',
      'Purview RecordType 15 omits select Entra risk-detail fields found only in native Graph signIns exports.'
    ],
    faqs: [
      { q: 'Is RecordType 15 ExchangeItemAggregated?', a: 'No. In Microsoft’s official schema, RecordType 15 is AzureActiveDirectoryStsLogon and RecordType 50 is ExchangeItemAggregated.' },
      { q: 'Why query RecordType 15 if Entra already has Sign-in logs?', a: 'Entra Sign-in logs default to 30 days in the portal, whereas Purview retains RecordType 15 for 180 days or longer.' },
      { q: 'Does RecordType 15 include failed MFA attempts?', a: 'Yes, failed STS sign-ins emit UserLoginFailed rows with LogonError metadata describing failure reasons.' }
    ]
  },
  {
    slug: 'purview-recordtype-18-security-compliance-eop-cmdlets',
    layoutVariant: 'playbook',
    seoTitle: 'Purview RecordType 18: EOP & Compliance Cmdlets',
    title: 'Purview RecordType 18: SecurityComplianceCenterEOPCmdlet Logs',
    description: 'Audit Defender and Purview admin changes with Microsoft Purview RecordType 18 SecurityComplianceCenterEOPCmdlet logs, allowlists, and DLP edits.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 18 SecurityComplianceCenterEOPCmdlet',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'RecordType 18 (SecurityComplianceCenterEOPCmdlet) logs administrative cmdlets run in Microsoft Purview, Microsoft Defender for Office 365, and Exchange Online Protection. Analysts monitor these records to detect disabled anti-phishing policies, broadened tenant allowlists, modified outbound spam forwarding controls, or weakened DLP and retention rules.',
    intro: [
      'When an intruder gains security-administrator privileges, weakening email defenses or outbound spam forwarding blocks helps follow-on phishing and data exfiltration proceed silently. RecordType 18 captures those control-plane mutations.',
      'Because portal clicks inside Defender and Purview translate to underlying PowerShell cmdlets, RecordType 18 records both interactive portal edits and direct Connect-IPPSSession scripts.'
    ],
    deepDive: [
      'High-signal operations include Set-HostedOutboundSpamFilterPolicy (allowing automatic external forwarding), Set-TenantAllowBlockListItems (suppressing phishing blocks), Set-DlpComplianceRule, Remove-CompliancePolicy, and Set-AntiPhishPolicy. Like RecordType 1, arguments sit inside Parameters Name/Value arrays.',
      'Distinguish normal Defender tuning from tampering by tracking AutoForwardingMode, Action, and Disabled flags alongside UserId and ClientIP. Correlate policy changes against approved security engineering tickets.'
    ],
    scenario: [
      'Minutes before external mailbox forwarding appears in Exchange, RecordType 18 logs Set-HostedOutboundSpamFilterPolicy setting AutoForwardingMode to On by secops@contoso-demo.invalid from 198.51.100.140, exposing a deliberate defense-weakening step.'
    ],
    fieldTable: [
      ['Operation', 'Purview/EOP/Defender cmdlet executed', 'Spam filter, allowlist, DLP, or retention edits'],
      ['Parameters[]', 'Name/Value array of changed settings', 'AutoForwardingMode=On or Policy Enabled=False'],
      ['ObjectId', 'Name of modified policy or rule', 'Default outbound spam or executive phish policy'],
      ['UserId', 'Admin or automation account identity', 'Unexpected non-security role executing change'],
      ['ClientIP', 'Caller source IP address', 'Unapproved external range outside SecOps VPN'],
      ['ResultStatus', 'True/False execution result', 'True confirms policy change took effect']
    ],
    comparisonTitle: 'Routine Defender Tuning vs. Tampering Signals',
    comparisonHeaders: ['Policy Area', 'Normal Tuning', 'Suspicious Weakening'],
    comparisonRows: [
      ['Outbound Forwarding', 'Scoped exception group with ticket approval', 'Tenant-wide AutoForwardingMode enabled silently'],
      ['Allow/Block Lists', 'Temporary vendor false-positive entry with expiry', 'Broad domain allowlist added during active campaign'],
      ['DLP / Retention', 'Policy updated in documented test cycle', 'Production compliance policy disabled or deleted']
    ],
    jsonTitle: 'Sample RecordType 18 SecurityComplianceCenterEOPCmdlet Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T12:18:00Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000018",\n  "Operation": "Set-HostedOutboundSpamFilterPolicy",\n  "RecordType": 18,\n  "ResultStatus": "True",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "secops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.140",\n  "ObjectId": "Default",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Default" },\n    { "Name": "AutoForwardingMode", "Value": "On" }\n  ]\n}',
    jsonWalkthrough: [
      'RecordType 18 logs AutoForwardingMode inside Parameters, matching the same flattening pattern required for ExchangeAdmin (RecordType 1).'
    ],
    commandTitle: 'Monitor RecordType 18 Policy Tampering in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -RecordType SecurityComplianceCenterEOPCmdlet -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.Operation -match "SpamFilter|AllowBlock|DlpCompliance|AntiPhish|Retention" } |\n  Select-Object CreationTime, Operation, ObjectId, UserId, ClientIP',
    commandOutputTitle: 'Sample Policy Change Output',
    commandOutputSample: 'CreationTime         Operation                          ObjectId UserId                      ClientIP\n------------         ---------                          -------- ------                      --------\n2026-12-15T12:18:00Z Set-HostedOutboundSpamFilterPolicy Default  secops@contoso-demo.invalid 198.51.100.140',
    triageSteps: [
      'Filter RecordType 18 for outbound spam, allowlist, anti-phish, DLP, and retention policy modifications.',
      'Flatten Parameters to inspect exact toggled security flags and destination settings.',
      'Restore weakened default policies immediately after preserving the audit evidence.',
      'Inspect UserId sign-ins and RecordType 8 role history to trace how the actor gained Defender/Purview privileges.'
    ],
    verificationChecklist: [
      'Confirm AutoForwardingMode is reset to Automatic or Off per policy baseline.',
      'Verify unauthorized Tenant Allow/Block List entries are removed.',
      'Confirm subsequent outbound mail and DLP policy evaluations trigger normally.'
    ],
    pitfalls: [
      'Security portal actions occasionally appear under slightly different cmdlet wrappers than manual PowerShell runs.',
      'Microsoft Defender for Office 365 automated updates can generate benign tuning records if automated safe-links workflows run.'
    ],
    faqs: [
      { q: 'Does RecordType 18 include Exchange inbox rules?', a: 'No. Exchange inbox rules appear under RecordType 1 (admin cmdlets) or RecordType 2 (mailbox actions), while EOP and Defender/Purview policies appear in RecordType 18.' },
      { q: 'Where do outbound spam forwarding policy changes appear?', a: 'Set-HostedOutboundSpamFilterPolicy modifications are commonly logged under RecordType 18 (or ExchangeAdmin depending on endpoint), so query both.' },
      { q: 'Which API content type carries RecordType 18?', a: 'Audit.General delivers SecurityComplianceCenterEOPCmdlet records.' }
    ]
  },
  {
    slug: 'purview-recordtype-20-power-bi-audit-log-schema',
    layoutVariant: 'reference',
    seoTitle: 'Purview RecordType 20: PowerBIAudit Schema Guide',
    title: 'Purview RecordType 20: PowerBIAudit Event Schema & Export Hunts',
    description: 'Reference guide to Microsoft Purview RecordType 20 PowerBIAudit logs, covering ReportExported, Dataset downloads, Embed tokens, and API tracking.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 20 PowerBIAudit',
    mitreId: 'T1213',
    relatedRules: ['AV-010', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'RecordType 20 (PowerBIAudit) tracks Microsoft Power BI and Fabric analytics actions in Purview, including report views, exports, dataset downloads, sharing grants, and gateway credential changes. Key fields such as Activity, ItemName, WorkSpaceName, ExportEventStartDateTimeParameter, and ClientIP let analysts detect bulk BI data extraction.',
    intro: [
      'Power BI workspaces consolidate financial forecasts, HR analytics, and sales pipelines into convenient single-click exports. Compromised accounts often harvest far more intelligence from one Power BI dataset export than from hundreds of scattered emails.',
      'RecordType 20 preserves analytics access history inside the Unified Audit Log alongside Exchange and SharePoint telemetry.'
    ],
    deepDive: [
      'Unlike standard Purview payloads that rely solely on Operation, PowerBIAudit adds an Activity string alongside ReportName, DatasetName, WorkSpaceName, DistributionMethod, and RequestId. Watch specifically for ExportReport, DownloadReport, ExportArtifact, CreateSharingLink, and GenerateEmbedToken.',
      'Note that Power BI tenant admins can also fetch activity via the native Power BI Get Activity Events REST API, which covers a shorter rolling window than Purview retention but avoids Unified Audit Log schema flattening quirks.'
    ],
    scenario: [
      'An analyst hunting post-compromise discovery for revops@contoso-demo.invalid filters RecordType 20 and uncovers six ExportReport events against "Global Margin Forecast" within four minutes from 203.0.113.88—exposing structured BI exfiltration missed by SharePoint alerts.'
    ],
    fieldTable: [
      ['Activity / Operation', 'Power BI action name executed', 'ExportReport, DownloadReport, or GenerateEmbedToken'],
      ['ItemName / ReportName', 'Report, dashboard, or dataset title', 'Financial, payroll, or customer executive report'],
      ['WorkSpaceName', 'Containing Power BI workspace', 'Restricted executive or finance workspace'],
      ['ClientIP', 'IP submitting the BI request', 'External proxy or mismatched sign-in region'],
      ['DistributionMethod', 'How content was shared or delivered', 'External link or published web embed'],
      ['ArtifactKind', 'Asset category (Report, Dataset, etc.)', 'Full Dataset export carries higher risk']
    ],
    comparisonTitle: 'Normal BI Usage vs. Bulk Analytics Exfiltration',
    comparisonHeaders: ['Signal', 'Normal Consumption', 'Exfiltration Indicator'],
    comparisonRows: [
      ['Action Type', 'ViewReport inside managed browser', 'Repeated ExportReport or DownloadReport bursts'],
      ['Workspace Diversity', 'Same assigned department workspace', 'Rapid enumeration across unrelated workspaces'],
      ['Sharing Action', 'Internal org app distribution', 'New external links or public publish-to-web']
    ],
    jsonTitle: 'Sample RecordType 20 PowerBIAudit Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T15:09:44Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000020",\n  "Operation": "ExportReport",\n  "Activity": "ExportReport",\n  "RecordType": 20,\n  "Workload": "PowerBI",\n  "UserId": "revops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.88",\n  "WorkSpaceName": "Executive Finance",\n  "ItemName": "Global Margin Forecast",\n  "ArtifactKind": "Report",\n  "ExportEventStartDateTimeParameter": "2026-12-16T15:09:40Z"\n}',
    jsonWalkthrough: [
      'Both Operation and Activity appear on PowerBIAudit entries alongside WorkSpaceName and ItemName, enabling direct grouping by report sensitivity.'
    ],
    commandTitle: 'Hunt Power BI Exports & Downloads in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -RecordType PowerBIAudit -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.Activity -match "Export|Download|Share|Publish|Embed" } |\n  Select-Object CreationTime, Activity, UserId, WorkSpaceName, ItemName, ClientIP',
    commandOutputTitle: 'Sample Power BI Export Output',
    commandOutputSample: 'CreationTime         Activity     UserId                      WorkSpaceName     ItemName               ClientIP\n------------         --------     ------                      -------------     --------               --------\n2026-12-16T15:09:44Z ExportReport revops@contoso-demo.invalid Executive Finance Global Margin Forecast 203.0.113.88',
    triageSteps: [
      'Pull RecordType 20 filtered to export, download, share, publish-to-web, and gateway-edit activities.',
      'Pivot on WorkSpaceName and ItemName to assess business sensitivity of extracted datasets.',
      'Cross-reference ClientIP against Entra Sign-in logs to verify account legitimacy.',
      'Disable unauthorized publish-to-web links or workspace guest permissions immediately.'
    ],
    verificationChecklist: [
      'Confirm unauthorized embed tokens, external shares, and publish-to-web links are revoked.',
      'Verify Power BI tenant settings restrict anonymous web publishing and unnecessary exports.',
      'Confirm gateway credentials are rotated if compromised admins accessed workspace settings.'
    ],
    pitfalls: [
      'Scheduled executive subscriptions generate recurring automated export events that require allowlisting by schedule.',
      'RecordType 20 sits inside Audit.General in the Management Activity API, so missing Audit.General drops Power BI telemetry.'
    ],
    faqs: [
      { q: 'Does Power BI audit logging require turning on a separate switch?', a: 'Verify Power BI tenant admin settings permit auditing and export activity tracking alongside Purview Unified Audit Logging.' },
      { q: 'Where does PowerBIAudit stream in the Management Activity API?', a: 'Power BI records arrive under the Audit.General content type.' },
      { q: 'Does ExportReport capture CSV/Excel rows inside the log?', a: 'No, audit telemetry records metadata about which report was exported, when, by whom, and from what IP.' }
    ]
  },
  {
    slug: 'purview-recordtype-25-microsoft-teams-audit-schema',
    layoutVariant: 'walkthrough',
    seoTitle: 'Purview RecordType 25: Microsoft Teams Audits',
    title: 'Purview RecordType 25: MicrosoftTeams Audit Event Schema Guide',
    description: 'Decode Microsoft Purview RecordType 25 MicrosoftTeams audit records for external guests, team ownership changes, app installs, and chat metadata.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 25 MicrosoftTeams',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'RecordType 25 (MicrosoftTeams) logs Teams collaboration and administration events in Purview, including Team creation, member/guest additions, channel edits, app installations, and meeting settings. Forensic payloads store TeamName, Members, ExtraContext, ItemName, and AppId—while actual chat message bodies and shared files remain stored in Exchange and SharePoint workloads.',
    intro: [
      'Modern intrusions increasingly abuse Microsoft Teams for external social engineering, rogue app persistence, or adding unapproved guests to sensitive channels. RecordType 25 provides the structural collaboration record needed to trace those changes.',
      'Knowing what RecordType 25 does—and does not—record prevents responders from hunting for message text or file downloads in the wrong workload.'
    ],
    deepDive: [
      'Key operations include MemberAdded, MemberRoleChanged, TeamSettingChanged, AppInstalled, BotAddedToTeam, MeetingParticipantDetail, and ChannelAdded. Notice that Members is an array containing UPNs and numeric Role flags (e.g., owner vs. member), while ExtraContext holds supplementary key/value parameters.',
      'Shared documents opened or downloaded inside Teams channels emit RecordType 6 (SharePointFileOperation), whereas Teams chat content preservation relies on Purview eDiscovery rather than RecordType 25 AuditData payloads.'
    ],
    scenario: [
      'After an external guest joins an engineering channel, responders review RecordType 25 for project-alpha and discover MemberAdded plus AppInstalled events initiated by dev-user@contoso-demo.invalid from 192.0.2.15—revealing an unauthorized guest addition prior to suspicious file links.'
    ],
    fieldTable: [
      ['Operation', 'Teams collaboration or admin event name', 'MemberAdded, AppInstalled, or BotAddedToTeam'],
      ['TeamName', 'Display name of impacted Team', 'Executive, security, or core engineering Team'],
      ['Members[]', 'Array of added or modified member objects', 'External #EXT# guest assigned owner role'],
      ['AppId / ItemName', 'Installed Teams app or bot identifier', 'Unverified third-party sideloaded application'],
      ['CommunicationType', 'Channel or chat context label', 'Unexpected external federation pattern'],
      ['ClientIP', 'IP submitting the Teams action', 'Mismatched network versus Entra login history']
    ],
    comparisonTitle: 'Teams Telemetry Across Purview RecordTypes',
    comparisonHeaders: ['Activity', 'RecordType', 'Where Evidence Lives'],
    comparisonRows: [
      ['Add Guest / Install App', 'RecordType 25 (MicrosoftTeams)', 'AuditData.Members / AppId'],
      ['Download Channel File', 'RecordType 6 (SharePointFileOperation)', 'Associated Team SharePoint site URL'],
      ['External File Link', 'RecordType 14 (SharePointSharingOperation)', 'SourceFileName and sharing scope']
    ],
    jsonTitle: 'Sample RecordType 25 MicrosoftTeams AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T11:32:07Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000025",\n  "Operation": "MemberAdded",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "dev-user@contoso-demo.invalid",\n  "TeamName": "Project Alpha",\n  "CommunicationType": "Team",\n  "Members": [\n    { "UPN": "guest_example.invalid#EXT#@contoso-demo.invalid", "Role": 2 }\n  ]\n}',
    jsonWalkthrough: [
      'Inspect UPN strings inside Members[] for #EXT# guest markers and check numeric Role assignments to catch unintended Owner promotions.'
    ],
    commandTitle: 'Hunt External Guests & App Installs in Teams',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.Operation -in "MemberAdded","AppInstalled","BotAddedToTeam","MemberRoleChanged" } |\n  Select-Object CreationTime, Operation, UserId, TeamName',
    commandOutputTitle: 'Sample Teams Persistence Check',
    commandOutputSample: 'CreationTime         Operation   UserId                         TeamName\n------------         ---------   ------                         --------\n2026-12-16T11:32:07Z MemberAdded dev-user@contoso-demo.invalid  Project Alpha',
    triageSteps: [
      'Query RecordType 25 for guest additions, role promotions, team-setting changes, and sideloaded apps or bots.',
      'Expand Members[] to isolate #EXT# guest accounts added to sensitive channels.',
      'Pivot to RecordType 6 and RecordType 14 on the Team’s underlying SharePoint site to scope file exposure.',
      'Verify unauthorized third-party Teams apps are blocked and removed from the Teams Admin Center.'
    ],
    verificationChecklist: [
      'Confirm rogue #EXT# guests are removed from both the Team and Entra ID.',
      'Verify unauthorized bots or custom Teams apps are uninstalled and blocked.',
      'Confirm Teams external access and guest policies match security policy.'
    ],
    pitfalls: [
      'RecordType 25 does not embed full Teams chat transcripts; use Microsoft Purview eDiscovery or Teams Export APIs when message bodies are required.',
      'Some Teams events omit ClientIP in older record subtypes, requiring correlation with Entra sign-ins.'
    ],
    faqs: [
      { q: 'Are Teams file downloads inside RecordType 25?', a: 'No. Channel files live in SharePoint and 1:1 chat files live in OneDrive, so downloads appear under RecordType 6.' },
      { q: 'How do I spot an external guest inside Members[]?', a: 'External guest UPNs typically include the #EXT# marker in the tenant-mapped identity string.' },
      { q: 'Which API content type carries RecordType 25?', a: 'Audit.General streams MicrosoftTeams events in the Office 365 Management Activity API.' }
    ]
  },
  {
    slug: 'purview-recordtype-28-threat-intelligence-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Purview RecordType 28: ThreatIntel Audit Logs',
    title: 'Purview RecordType 28: ThreatIntelligence Phishing & Malware Logs',
    description: 'Hunt phishing, malware, and Safe Links detections with Microsoft Purview RecordType 28 ThreatIntelligence audit records and verdict fields.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 28 ThreatIntelligence',
    mitreId: 'T1566',
    relatedRules: ['AV-006', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'RecordType 28 (ThreatIntelligence) records phishing, malware, Safe Links click, and threat-detection events emitted by built-in Exchange Online Protection and Microsoft Defender for Office 365. Key fields such as ThreatTypes, DetectionMethod, LatestDeliveryLocation, NetworkMessageId, and Recipients help responders identify who received or clicked malicious emails.',
    intro: [
      'Correlating phishing delivery against subsequent account takeover saves precious hours during triage. RecordType 28 embeds email threat verdicts directly inside the Unified Audit Log so investigators do not always need separate Defender portal exports.',
      'Joining NetworkMessageId and Recipients with RecordType 15 sign-ins reveals whether a delivered or clicked message preceded credential replay.'
    ],
    deepDive: [
      'Important RecordType 28 operations include TIMailData (phish/malware verdict metadata), TIUrlClickData (Safe Links click outcome), and TIFileData (malicious attachment verdict). Fields such as P1Sender, P2Sender, OriginalDeliveryLocation, LatestDeliveryLocation, and ActionType show whether ZAP moved mail post-delivery.',
      'Notice that full Safe Links click telemetry and Defender EmailEvents hunting tables require appropriate Defender for Office 365 licensing. Standard EOP emits baseline malware and phish signals under the same RecordType.'
    ],
    scenario: [
      'A user clicks a credential-harvest link before ZAP quarantines the campaign. RecordType 28 emits TIUrlClickData for payroll@contoso-demo.invalid with Verdict Allowed/Phish and LatestDeliveryLocation Quarantine, prompting defenders to pivot immediately to RecordType 15 logins 90 seconds later.'
    ],
    fieldTable: [
      ['Operation', 'Signal type (TIMailData, TIUrlClickData, TIFileData)', 'URL click allowed prior to delayed block'],
      ['NetworkMessageId', 'Defender/EOP unique message correlation ID', 'Joins mail events to clicks and ZAP moves'],
      ['ThreatTypes', 'Classification label (Phish, Malware, Spam)', 'Phish or Malware delivered to Inbox'],
      ['Original / LatestDeliveryLocation', 'Initial vs. post-ZAP folder location', 'Inbox delivery later moved to Quarantine'],
      ['P1Sender / P2Sender', 'SMTP envelope vs. displayed From header', 'Mismatch signaling spoofing attempt'],
      ['Recipients[]', 'Targeted mailbox list', 'High-value executive or finance targets']
    ],
    comparisonTitle: 'Contained vs. High-Urgency ThreatIntel Events',
    comparisonHeaders: ['Factor', 'Contained Block', 'Urgent Investigation'],
    comparisonRows: [
      ['Delivery Location', 'Quarantine or Junk on initial delivery', 'Inbox delivery with later ZAP move'],
      ['Click Action', 'Blocked by Safe Links before navigation', 'Allowed click followed by external login'],
      ['Target Scope', 'Single blocked commodity message', 'Multi-recipient spoofed credential phish']
    ],
    jsonTitle: 'Sample RecordType 28 ThreatIntelligence Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-17T08:15:22Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000028",\n  "Operation": "TIUrlClickData",\n  "RecordType": 28,\n  "Workload": "ThreatIntelligence",\n  "UserId": "payroll@contoso-demo.invalid",\n  "NetworkMessageId": "9a7d6c5b-0000-4000-8000-000000000028",\n  "ThreatTypes": "Phish",\n  "SourceId": "https://login-check.example.invalid/auth",\n  "OriginalDeliveryLocation": "Inbox",\n  "LatestDeliveryLocation": "Quarantine",\n  "ActionType": "ClickAllowed"\n}',
    jsonWalkthrough: [
      'OriginalDeliveryLocation "Inbox" paired with ActionType "ClickAllowed" shows the user interacted with the URL before automated quarantine remediated the message.'
    ],
    commandTitle: 'Hunt Allowed Phish Clicks via PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -RecordType ThreatIntelligence -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.ThreatTypes -match "Phish|Malware" -and $_.OriginalDeliveryLocation -eq "Inbox" } |\n  Select-Object CreationTime, Operation, UserId, ThreatTypes, ActionType, LatestDeliveryLocation',
    commandOutputTitle: 'Sample ThreatIntel Inbox Exposure',
    commandOutputSample: 'CreationTime         Operation      UserId                       ThreatTypes ActionType   LatestDeliveryLocation\n------------         ---------      ------                       ----------- ----------   ----------------------\n2026-12-17T08:15:22Z TIUrlClickData payroll@contoso-demo.invalid Phish       ClickAllowed Quarantine',
    triageSteps: [
      'Filter RecordType 28 for Inbox-delivered Phish or Malware entries and any allowed URL click events.',
      'Enumerate all Recipients sharing the same NetworkMessageId to scope campaign reach.',
      'Check RecordType 15 and Entra Sign-in logs for clicked users over the next 24 hours.',
      'Verify ZAP purged remaining campaign copies and block associated sender infrastructure or URLs.'
    ],
    verificationChecklist: [
      'Confirm every affected recipient’s mailbox shows no remaining copy of the malicious message.',
      'Verify users who clicked allowed URLs completed session revocation and credential resets.',
      'Confirm mail-flow or Defender URL blocks cover confirmed campaign indicators.'
    ],
    pitfalls: [
      'Automated link scanners and email security gateways can generate synthetic click entries resembling user interaction.',
      'Richer Safe Links and Threat Explorer telemetry depend on Defender for Office 365 Plan 1 or Plan 2 licensing.'
    ],
    faqs: [
      { q: 'Are user-reported phishing submissions under RecordType 28?', a: 'No. Admin and user mail submissions live under RecordType 29 (MailSubmission), while automated verdicts and clicks appear in RecordType 28.' },
      { q: 'What does ZAP mean in delivery location changes?', a: 'Zero-hour Auto Purge retroactively moves newly classified phish or malware out of Inbox into Quarantine or Junk.' },
      { q: 'Can RecordType 28 replace Defender EmailEvents in Sentinel?', a: 'It provides useful UAL correlation and longer retention in Purview, though Defender XDR native tables expose richer real-time detail.' }
    ]
  },
  {
    slug: 'purview-recordtype-30-microsoft-flow-power-automate',
    layoutVariant: 'playbook',
    seoTitle: 'Purview RecordType 30: Power Automate Logs',
    title: 'Purview RecordType 30: MicrosoftFlow & Power Automate Audit Guide',
    description: 'Detect rogue cloud flows and exfiltration connectors with Microsoft Purview RecordType 30 MicrosoftFlow Power Automate audit logs.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 30 MicrosoftFlow',
    mitreId: 'T1059',
    relatedRules: ['AV-005', 'AV-008'],
    readTime: '7 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'RecordType 30 (MicrosoftFlow) captures Power Automate lifecycle and governance events inside Purview, including flow creation, edits, sharing, deletions, and connector changes. Security analysts audit FlowName, EnvironmentName, Operation, FlowDetails, and ClientIP to catch stealthy automation forwarding emails, uploading files externally, or invoking webhooks after account compromise.',
    intro: [
      'When email forwarding rules and OAuth consents attract immediate SOC scrutiny, attackers increasingly turn to low-code Power Automate flows to exfiltrate incoming mail or SharePoint uploads via approved Microsoft connectors.',
      'RecordType 30 exposes who created or edited each flow, which environment hosts it, and whether it shares access with unauthorized principals.'
    ],
    deepDive: [
      'Common operations include CreateFlow, EditFlow, DeleteFlow, PutConnection, EditFlowOwnerPermission, and DisableFlow. Note that some flows run using delegated mailbox or OneDrive connectors, generating downstream Exchange or SharePoint calls under Microsoft automation user-agents.',
      'Power Automate audit logs record control-plane mutations rather than full run-history payloads. To verify which data left the tenant, pivot from FlowName and EnvironmentName into Power Platform Admin Center run logs and matching Exchange/SharePoint telemetry.'
    ],
    scenario: [
      'After revoking an inbox rule on ops-lead@contoso-demo.invalid, defenders hunt RecordType 30 and discover a CreateFlow event named "SyncBackup" created from 198.51.100.205 inside the Default environment—configured to forward inbound attachments via an external HTTP webhook.'
    ],
    fieldTable: [
      ['Operation', 'Flow lifecycle action (CreateFlow, EditFlow)', 'Unexpected flow creation post-compromise'],
      ['FlowDetails.FlowName / Name', 'Display name and GUID of the flow', 'Bland masking names such as Sync or Backup'],
      ['EnvironmentName', 'Hosting Power Platform environment ID', 'Default environment lacking strict DLP rules'],
      ['FlowDetails.FlowSharingType', 'Co-owner or shared execution status', 'Shared with newly added guest or service account'],
      ['ClientIP', 'IP creating or editing the flow', 'Matches suspect Entra session IP'],
      ['UserId', 'Creator or modifying user identity', 'Compromised business user with citizen-dev rights']
    ],
    comparisonTitle: 'Business Automation vs. Rogue Flow Persistence',
    comparisonHeaders: ['Factor', 'Approved Flow', 'Persistence Indicator'],
    comparisonRows: [
      ['Environment', 'Dedicated governed Dev/Prod environment', 'Unmonitored Default environment'],
      ['Connector Policy', 'Internal approved Microsoft connectors only', 'External webhook, SMTP, or personal cloud connector'],
      ['Timing', 'Created during documented automation project', 'Created right after suspicious Entra login']
    ],
    jsonTitle: 'Sample RecordType 30 MicrosoftFlow AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-18T10:02:55Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000030",\n  "Operation": "CreateFlow",\n  "RecordType": 30,\n  "Workload": "MicrosoftFlow",\n  "UserId": "ops-lead@contoso-demo.invalid",\n  "ClientIP": "198.51.100.205",\n  "EnvironmentName": "Default-11111111-2222-3333-4444-555555555555",\n  "FlowDetails": {\n    "FlowName": "SyncBackup",\n    "FlowState": "Started",\n    "FlowSharingType": "User"\n  }\n}',
    jsonWalkthrough: [
      'FlowDetails identifies both the human-readable FlowName and active FlowState ("Started"), confirming the automation immediately began listening.'
    ],
    commandTitle: 'Hunt Recently Created Power Automate Flows',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftFlow -ResultSize 5000 -SessionCommand ReturnLargeSet |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Where-Object { $_.Operation -in "CreateFlow","EditFlow","EditFlowOwnerPermission","PutConnection" } |\n  Select-Object CreationTime, Operation, UserId, EnvironmentName, @{N="Flow";E={$_.FlowDetails.FlowName}}',
    commandOutputTitle: 'Sample Power Automate Audit Output',
    commandOutputSample: 'CreationTime         Operation  UserId                        EnvironmentName                                  Flow\n------------         ---------  ------                        ---------------                                  ----\n2026-12-18T10:02:55Z CreateFlow ops-lead@contoso-demo.invalid Default-11111111-2222-3333-4444-555555555555     SyncBackup',
    triageSteps: [
      'Query RecordType 30 for flow creations, edits, ownership grants, and connection updates across the suspect user window.',
      'Inspect the actual flow definition in Power Platform Admin Center or Power Automate PowerShell to identify external connectors.',
      'Disable and preserve rogue flows before deleting them so run history remains available for scoping.',
      'Apply Power Platform DLP policies separating business data connectors from external HTTP or personal storage connectors.'
    ],
    verificationChecklist: [
      'Confirm malicious flows are suspended/deleted and associated connections revoked.',
      'Verify no co-owners retain access to re-enable removed flows.',
      'Check Exchange and SharePoint logs during the flow active window for transferred items.'
    ],
    pitfalls: [
      'Legacy cheat sheets occasionally mistake RecordType 30 for Yammer/Viva Engage; verify against the MicrosoftFlow enum in your tenant.',
      'RecordType 30 logs creation and edit metadata, not individual flow action payloads or outbound HTTP bodies.'
    ],
    faqs: [
      { q: 'Does revoking a user’s password immediately stop an existing flow?', a: 'Not always instantly for cached tokens or shared connections; disable the flow and revoke underlying connector credentials explicitly.' },
      { q: 'Which API content type streams RecordType 30?', a: 'MicrosoftFlow events arrive under Audit.General in the Office 365 Management Activity API.' },
      { q: 'Why do attackers prefer Default environment?', a: 'Default environments often allow broad user creation rights and looser DLP connector boundaries than governed production environments.' }
    ]
  },
  {
    slug: 'purview-recordtype-50-compliance-search-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Purview RecordType 50: ExchangeItemAggregated',
    title: 'Purview RecordType 50: ExchangeItemAggregated (vs ComplianceSearch)',
    description: 'Correct the RecordType 50 mix-up: RT 50 is ExchangeItemAggregated (MailItemsAccessed) while eDiscovery ComplianceSearch is RecordType 24.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 50 ExchangeItemAggregated',
    mitreId: 'T1114',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '8 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Although several older guides refer to RecordType 50 as ComplianceSearch, Microsoft’s official schema assigns RecordType 50 to ExchangeItemAggregated—covering MailItemsAccessed (Bind and Sync) mailbox reads. eDiscovery Content Search and ComplianceSearch operations actually live under RecordType 24 (Discovery), so responders must query both integers accurately.',
    intro: [
      'Confusing RecordType 50 with eDiscovery searches is one of the most consequential parsing errors in Microsoft 365 DFIR: filtering for 50 to catch rogue ComplianceSearch exports actually retrieves mailbox read access telemetry instead.',
      'Understanding the exact official split—RecordType 50 for MailItemsAccessed and RecordType 24 for Discovery—keeps both breach-notification scoping and insider-threat eDiscovery hunts accurate.'
    ],
    deepDive: [
      'RecordType 50 payloads store MailItemsAccessed inside Folders arrays alongside OperationProperties specifying MailAccessType (Bind for targeted single-message reads, Sync for full folder synchronization), IsThrottled flags, and ClientIPAddress. Note that Exchange throttles Bind/Sync emission slightly if volume crosses thresholds, setting IsThrottled to True.',
      'Meanwhile, Purview eDiscovery case creation, New-ComplianceSearch, and export actions emit under Discovery (RecordType 24) and SecurityComplianceCenter cmdlet streams. Always confirm RecordType names directly with PowerShell before locking SIEM filters.'
    ],
    scenario: [
      'An investigator auditing suspected mailbox snooping pulls RecordType 50 for legal-dir@contoso-demo.invalid and discovers MailItemsAccessed Sync bursts from 203.0.113.144 with IsThrottled false—confirming bulk email collection—while separately querying RecordType 24 to verify no rogue eDiscovery export ran.'
    ],
    fieldTable: [
      ['Operation', 'MailItemsAccessed (in RecordType 50)', 'Sync spikes or targeted Bind reads post-phish'],
      ['OperationProperties.MailAccessType', 'Bind (single items) vs. Sync (folder pull)', 'Sync proves broad folder exposure risk'],
      ['OperationProperties.IsThrottled', 'True if Exchange throttled event emission', 'True implies higher read volume than logged'],
      ['Folders[].FolderItems[]', 'Accessed folder paths and message IDs', 'Sensitive inbox, sent, or finance folders'],
      ['ClientIPAddress', 'Source IP reading the mailbox', 'External VPS or mismatched Entra sign-in IP'],
      ['SessionId', 'Correlates reads to Entra STS login', 'Links RecordType 15 logon to RT 50 reads']
    ],
    comparisonTitle: 'RecordType 50 vs. RecordType 24 (Discovery)',
    comparisonHeaders: ['Integer & Name', 'Primary Operations', 'DFIR Use Case'],
    comparisonRows: [
      ['50 · ExchangeItemAggregated', 'MailItemsAccessed (Bind/Sync)', 'Proving mailbox message exposure after compromise'],
      ['24 · Discovery', 'ComplianceSearch & eDiscovery case actions', 'Hunting unauthorized admin/insider search exports'],
      ['15 · AzureActiveDirectoryStsLogon', 'UserLoggedIn / UserLoginFailed', 'Tracing the login preceding RT 50 access']
    ],
    jsonTitle: 'Sample RecordType 50 ExchangeItemAggregated Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-18T19:08:11Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000050",\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "ResultStatus": "Succeeded",\n  "Workload": "Exchange",\n  "UserId": "legal-dir@contoso-demo.invalid",\n  "MailboxOwnerUPN": "legal-dir@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.144",\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Sync" },\n    { "Name": "IsThrottled", "Value": "False" }\n  ],\n  "Folders": [\n    { "Path": "\\\\Inbox", "FolderItems": [{ "InternetMessageId": "<m50@contoso-demo.invalid>" }] }\n  ]\n}',
    jsonWalkthrough: [
      'MailAccessType inside OperationProperties indicates Sync folder collection; when IsThrottled reads True, treat exposure scoping conservatively as potentially complete mailbox access.'
    ],
    commandTitle: 'Query Both RecordType 50 and Discovery (RT 24)',
    commandSample: '$rt50 = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType ExchangeItemAggregated -ResultSize 1000 -SessionCommand ReturnLargeSet\n$rt24 = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType Discovery -ResultSize 1000 -SessionCommand ReturnLargeSet\n"RT50 MailItemsAccessed: $($rt50.Count) | RT24 Discovery: $($rt24.Count)"',
    commandOutputTitle: 'Sample Dual-Query Count Output',
    commandOutputSample: 'RT50 MailItemsAccessed: 312 | RT24 Discovery: 4',
    triageSteps: [
      'Pull RecordType 50 (ExchangeItemAggregated) for MailItemsAccessed Bind vs. Sync scoping.',
      'Check IsThrottled immediately—if True, escalate legal breach assessment to assume wider mailbox visibility.',
      'Run a separate RecordType 24 (Discovery) query to verify no unauthorized ComplianceSearch or eDiscovery export ran.',
      'Join SessionId back to RecordType 15 (AzureActiveDirectoryStsLogon) to tie reads to the suspect login.'
    ],
    verificationChecklist: [
      'Confirm SIEM hunts use RecordType 50 for MailItemsAccessed and RecordType 24 for eDiscovery.',
      'Verify compromised mailboxes have tokens revoked so Sync stops completely.',
      'Check Discovery case permissions for unauthorized eDiscovery Manager assignments.'
    ],
    pitfalls: [
      'Older blog references labeling RecordType 50 as ComplianceSearch produce silent misses if copy-pasted directly into PowerShell scripts.',
      'MailItemsAccessed requires supported M365 licensing (e.g., E5/Audit Premium) for full Bind/Sync fidelity; verify tenant availability.'
    ],
    faqs: [
      { q: 'Which RecordType logs eDiscovery ComplianceSearch actions?', a: 'Microsoft’s schema maps eDiscovery content searches and case management to RecordType 24 (Discovery), while 50 maps to ExchangeItemAggregated.' },
      { q: 'What does IsThrottled=True mean on RecordType 50?', a: 'Exchange Online exceeded per-mailbox MailItemsAccessed audit logging thresholds and stopped listing every individual item read during that window.' },
      { q: 'Does Sync differ from Bind?', a: 'Yes: Bind generally reflects targeted access to specific messages, while Sync captures broader folder synchronization typical of mail clients or collection tools.' }
    ]
  },
  {
    slug: 'purview-recordtype-64-mail-submission-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Purview RecordType 64: AIR vs MailSubmission',
    title: 'Purview RecordType 64: AirInvestigation (vs MailSubmission RT 29)',
    description: 'Clarify Microsoft Purview RecordType 64 (AirInvestigation) versus MailSubmission (RecordType 29), Defender AIR playbooks, and audit parsing.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 64 AirInvestigation MailSubmission',
    mitreId: 'T1566',
    relatedRules: ['AV-006', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'RecordType 64 in Microsoft Purview is AirInvestigation—Automated Investigation and Response (AIR) events generated by Microsoft Defender—rather than MailSubmission. User and admin phishing/malware submissions actually emit under RecordType 29 (MailSubmission). Analysts tracking automated remediation actions query 64 while hunting reported emails under 29.',
    intro: [
      'Another persistent mapping mix-up swaps RecordType 64 with MailSubmission, leaving responders searching empty queues when trying to verify whether employees reported a phishing campaign.',
      'Checking both RecordType 64 (automated Defender investigations) and RecordType 29 (user/admin mail submissions) gives SOC teams the full feedback loop from initial user report through automated containment.'
    ],
    deepDive: [
      'AirInvestigation records track automated investigation statuses, pending approvals, and remediation outcomes executed across mailboxes or clusters—such as soft-deleting phishing emails or blocking senders via automated playbooks.',
      'MailSubmission (RecordType 29) instead stores user and admin reporting actions submitted from Outlook Report Message or the Defender portal, including SubmissionType, Verdict, Sender, and NetworkMessageId.'
    ],
    scenario: [
      'Three employees report a fake MFA alert email. Analysts query RecordType 29 (MailSubmission) to verify submission timing for hr@contoso-demo.invalid, then inspect RecordType 64 (AirInvestigation) to check Defender’s automated playbook remediated related inbox copies without waiting for manual action.'
    ],
    fieldTable: [
      ['RecordType 64 Operation', 'Automated AIR investigation or action name', 'Failed or stalled remediation requiring manual help'],
      ['InvestigationId', 'Defender AIR workflow identifier', 'Correlates multi-step automated tasks'],
      ['Status / State', 'Investigation state (Pending, Remediated)', 'PendingApproval left unresolved past SLA'],
      ['RecordType 29 Operation', 'UserSubmission or AdminSubmission event', 'Cluster of reports from same campaign'],
      ['NetworkMessageId', 'Unique reported email identifier', 'Pivots to RecordType 28 delivery outcomes'],
      ['Verdict / SubmissionType', 'Reported category and analysis verdict', 'Malicious phish reported before ZAP']
    ],
    comparisonTitle: 'RecordType 64 vs. RecordType 29 Roles',
    comparisonHeaders: ['Integer & Name', 'Trigger Source', 'Primary Question Answered'],
    comparisonRows: [
      ['64 · AirInvestigation', 'Microsoft Defender automated playbooks', 'What automated remediation ran or awaits approval?'],
      ['29 · MailSubmission', 'End users or admins reporting messages', 'Who reported the email and what verdict returned?'],
      ['28 · ThreatIntelligence', 'EOP / Defender automated detection', 'Who received or clicked the phish?']
    ],
    jsonTitle: 'Sample RecordType 64 AirInvestigation Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-19T14:27:03Z",\n  "Id": "0b6b3e11-4d1a-4b2c-9c88-100000000064",\n  "Operation": "AirInvestigationUpdate",\n  "RecordType": 64,\n  "Workload": "AirInvestigation",\n  "UserId": "system@contoso-demo.invalid",\n  "InvestigationId": "air-inv-0064",\n  "Status": "Remediated",\n  "ResultStatus": "Succeeded"\n}',
    jsonWalkthrough: [
      'RecordType 64 confirms Defender AIR tracked and remediated the cluster; pair InvestigationId with the Microsoft Defender portal to view entity-level evidence.'
    ],
    commandTitle: 'Compare RT 64 AIR & RT 29 MailSubmission Events',
    commandSample: '$air = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType AirInvestigation -ResultSize 500\n$sub = Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType MailSubmission -ResultSize 500\n"RT64 AirInvestigation: $($air.Count) | RT29 MailSubmission: $($sub.Count)"',
    commandOutputTitle: 'Sample AIR vs Submission Count',
    commandOutputSample: 'RT64 AirInvestigation: 12 | RT29 MailSubmission: 19',
    triageSteps: [
      'Query RecordType 29 (MailSubmission) to find user-reported phishing or malware emails and extract NetworkMessageId.',
      'Query RecordType 64 (AirInvestigation) to inspect automated investigation progress and identify pending approvals.',
      'Pivot to RecordType 28 (ThreatIntelligence) to check whether any mailbox received or clicked the same campaign.',
      'Complete manual message purging in Defender if AIR shows stalled or partial remediation.'
    ],
    verificationChecklist: [
      'Confirm SIEM dashboards separate RecordType 29 (MailSubmission) from RecordType 64 (AirInvestigation).',
      'Verify zero critical AIR playbooks sit stuck in PendingApproval.',
      'Confirm reported phish clusters match campaign purge counts.'
    ],
    pitfalls: [
      'Licensing determines availability: Automated Investigation & Response requires Defender for Office 365 Plan 2 (or equivalent XDR tiers).',
      'Using hardcoded integer 64 expecting phishing submissions silently drops every real RecordType 29 report.'
    ],
    faqs: [
      { q: 'Which RecordType captures user-reported phishing emails?', a: 'RecordType 29 (MailSubmission) logs user and admin submissions to Microsoft, while RecordType 64 logs AirInvestigation.' },
      { q: 'Why do RecordType 64 queries return nothing in E3 tenants?', a: 'Automated Investigation and Response is part of Defender for Office 365 Plan 2 / E5 tiers, so lower plans do not emit AIR records.' },
      { q: 'Where do Defender submission verdicts appear?', a: 'Submission metadata and verdicts surface via RecordType 29 and the Defender portal Submissions blade.' }
    ]
  },
  {
    slug: 'purview-recordtype-129-entra-managed-identity-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Purview RecordType 129 & Managed Identity Logs',
    title: 'Purview RecordType 129: Verifying Entra Managed Identity Telemetry',
    description: 'Clarify Microsoft Purview RecordType 129 claims and locate real Entra Managed Identity sign-in and audit logs across RT 8, 15, and diagnostics.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview RecordType 129 Managed Identity',
    mitreId: 'T1078',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'RecordType 129 is not a universally documented core enum for Entra Managed Identity in standard public Office 365 Management Activity schemas. Managed Identities operate as service principals whose directory changes appear under RecordType 8 and whose token acquisitions are best audited in Entra AADManagedIdentitySignInLogs (and service principal sign-in exports) rather than assuming integer 129.',
    intro: [
      'As Microsoft continuously expands Purview audit record types past 100, analysts occasionally encounter high RecordType integers—or outdated notes claiming RecordType 129 holds all Entra Managed Identity activity.',
      'Relying on an unverified RecordType number during a workload-identity breach risks missing token abuse completely. Knowing both where Managed Identity evidence actually lives and how to validate unfamiliar high RecordType values protects detection coverage.'
    ],
    deepDive: [
      'Under the hood, system-assigned and user-assigned Managed Identities are backed by Entra service principals. Role assignments, federated credentials, and app-role grants appear in Purview RecordType 8 (AzureActiveDirectory), while actual token issuance runs into Entra diagnostic table AADManagedIdentitySignInLogs—outside standard interactive SigninLogs.',
      'Whenever a tenant export or SIEM feed shows an unfamiliar high integer such as 129, inspect the accompanying Workload, Operation, and Graph auditLogRecordType string directly instead of hardcoding third-party labels.'
    ],
    scenario: [
      'An engineer audits a suspect automation account in Contoso’s tenant by filtering Purview for RecordType 129 and receives zero results. Switching to RecordType 8 for app-role mutations plus Entra AADManagedIdentitySignInLogs exposes an unexpected Microsoft Graph role grant tied to service principal mi-sync@contoso-demo.invalid from 198.51.100.250.'
    ],
    fieldTable: [
      ['RecordType (high integers)', 'Dynamic/extended enum verified in tenant payload', 'Never assume meaning without inspecting Workload'],
      ['ServicePrincipalId', 'GUID backing the Managed Identity', 'Tracks all token requests and role changes'],
      ['ResourceDisplayName', 'Target API accessed (e.g. Microsoft Graph)', 'Unexpected privileged API access'],
      ['IPAddress', 'Azure compute or egress source IP', 'Unexpected IP outside assigned Azure region'],
      ['Operation (RT 8)', 'Directory grant modifying the identity', 'New app role or federated credential added'],
      ['CorrelationId', 'Request trace GUID in Entra logs', 'Joins role mutation to token issuance']
    ],
    comparisonTitle: 'Where Entra Managed Identity Activity Actually Lives',
    comparisonHeaders: ['Telemetry Source', 'Activity Captured', 'Recommended Query Target'],
    comparisonRows: [
      ['Purview RecordType 8', 'Role grants, app assignments, property edits', 'AzureActiveDirectory directory changes'],
      ['AADManagedIdentitySignInLogs', 'Token requests issued by Managed Identities', 'Entra Diagnostic Settings -> Log Analytics'],
      ['Unverified RT 129 Filter', 'May return 0 rows or unrelated extended schema', 'Always validate via Workload & Operation first']
    ],
    jsonTitle: 'Sample Entra Managed Identity Sign-In JSON (Diagnostic Export)',
    jsonSample: '{\n  "time": "2026-12-19T16:40:12Z",\n  "category": "ManagedIdentitySignInLogs",\n  "operationName": "Sign-in activity",\n  "properties": {\n    "servicePrincipalId": "aaaaaaaa-bbbb-cccc-dddd-000000000129",\n    "servicePrincipalName": "mi-sync@contoso-demo.invalid",\n    "resourceDisplayName": "Microsoft Graph",\n    "ipAddress": "198.51.100.250",\n    "resultType": "0"\n  }\n}',
    jsonWalkthrough: [
      'Notice Entra diagnostic exports emit category "ManagedIdentitySignInLogs" with servicePrincipalId rather than a Purview RecordType integer—correlate back to RecordType 8 via that GUID.'
    ],
    commandTitle: 'Verify Any High RecordType Integer & Check Managed Identity Logs',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -RecordType 129 -ResultSize 5 |\n  ForEach-Object { $_.AuditData | ConvertFrom-Json } |\n  Select-Object RecordType, Workload, Operation\n\n# Reliable KQL check for Entra Managed Identity sign-ins\n# AADManagedIdentitySignInLogs | where TimeGenerated > ago(7d) | summarize count() by ServicePrincipalName, ResourceDisplayName, IPAddress',
    commandOutputTitle: 'Sample Verification Output',
    commandOutputSample: 'Empty Purview RT 129 result confirms you must inspect AADManagedIdentitySignInLogs and Purview RecordType 8.',
    triageSteps: [
      'Validate unfamiliar high RecordType integers directly against live AuditData Workload and Operation fields.',
      'Route Entra ManagedIdentitySignInLogs via Diagnostic Settings into Log Analytics or JSON archival.',
      'Audit RecordType 8 (AzureActiveDirectory) for app-role assignments and federated credential changes targeting service principals.',
      'Apply least-privilege RBAC to Managed Identities and remove unused Graph application permissions.'
    ],
    verificationChecklist: [
      'Confirm Entra Diagnostic Settings actively stream ManagedIdentitySignInLogs.',
      'Verify detection rules do not depend on an unverified RecordType 129 filter.',
      'Confirm service principal permissions match documented workload requirements.'
    ],
    pitfalls: [
      'Managed Identity sign-ins do not appear inside interactive Entra SigninLogs, creating a major blind spot if only interactive logs are exported.',
      'Microsoft adds new high RecordType enums over time; third-party tables frequently go stale or mismatch across tenant versions.'
    ],
    faqs: [
      { q: 'Does Purview UAL store every Managed Identity token request?', a: 'No; high-volume workload and Managed Identity token requests belong in Entra Diagnostic Settings (AADManagedIdentitySignInLogs and AADServicePrincipalSignInLogs).' },
      { q: 'How do I check what an unfamiliar RecordType number means in my tenant?', a: 'Query a small sample with Search-UnifiedAuditLog -RecordType <num> and inspect Workload and Operation inside the returned AuditData JSON.' },
      { q: 'Where are Managed Identity role grants audited?', a: 'App role assignments and directory role memberships targeting the backing service principal appear in Purview RecordType 8 and Entra AuditLogs.' }
    ]
  }
];

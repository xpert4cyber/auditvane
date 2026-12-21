export const PILLAR_2_EXT_A = [
  {
    slug: 'remove-inboxrule-cleanup-detection-m365',
    layoutVariant: 'playbook',
    seoTitle: 'Remove-InboxRule Cleanup Detection in M365 Logs',
    title: 'Detecting Attacker Cleanup via Remove-InboxRule in Exchange Online Logs',
    description: 'Identify threat actors erasing malicious mail rules with Remove-InboxRule in Purview UAL logs, recover lost rule context, and scope BEC containment.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Remove-InboxRule audit log detection',
    mitreId: 'T1070',
    relatedRules: ['AV-001', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Attackers run Remove-InboxRule after Business Email Compromise fraud to delete forwarding or hiding rules before defenders inspect the mailbox. Because the deletion event omits original filter keywords, pivot backwards to matching New-InboxRule, Set-InboxRule, or UpdateInboxRules entries sharing the same Identity, RuleIdentity, or ClientIP, then verify intact session revocation and folder contents.',
    intro: [
      'A clean Get-InboxRule output does not prove a compromised mailbox escaped tampering. Experienced BEC operators routinely remove their hiding or forwarding rules immediately after a fraudulent wire settles to shrink dwell-time evidence during triage.',
      'In Purview Unified Audit Logs, Remove-InboxRule records who deleted a rule, when it vanished, and which IP initiated the call, even though the original rule conditions are absent from that record.'
    ],
    deepDive: [
      'Exchange Online logs Remove-InboxRule under RecordType 1 (ExchangeAdmin) with Parameters naming Mailbox, Identity, and occasionally Force. Pairing that timestamp with earlier rule-creation events for the same user restores the full lifecycle—creation, active fraud window, and deliberate erasure—inside a single AuditVane timeline.'
    ],
    scenario: [
      'At 14:40 UTC, an attacker using 198.51.100.24 executes Remove-InboxRule against Identity ".." on ap.manager@contoso-demo.invalid forty minutes after a vendor confirms an updated bank routing notice. Live Get-InboxRule returns zero suspicious rules, yet pivoting back six hours in AuditVane reveals New-InboxRule created from the same IP targeting "routing;wire".'
    ],
    fieldTable: [
      ['Operation', 'ExchangeAdmin action recording rule removal', 'Remove-InboxRule outside IT change windows'],
      ['Parameters.Identity', 'Name or GUID of deleted inbox rule', 'Punctuation names like ".", "..", or numeric IDs'],
      ['Parameters.Mailbox', 'Target mailbox where the rule resided', 'Finance, executive, or AP shared mailboxes'],
      ['ClientIP', 'Source IP executing the removal call', 'Matches prior session replay or rule creation IP'],
      ['UserId', 'Account performing the cmdlet deletion', 'Mailbox owner acting from non-corporate ASN']
    ],
    comparisonTitle: 'Admin Remediation vs. Attacker Rule Erasure',
    comparisonHeaders: ['Signal', 'Authorized SOC Removal', 'Attacker Cleanup'],
    comparisonRows: [
      ['Acting UserId', 'Named SOC/Exchange admin role account', 'Compromised user mailbox itself'],
      ['Source ClientIP', 'Corporate VPN or privileged admin workstation', 'Unfamiliar hosting VPS or proxy IP'],
      ['Follow-Up Actions', 'Paired with session revoke and MFA reset', 'Follows outbound fraud email or purge activity']
    ],
    jsonTitle: 'Remove-InboxRule AuditData Cleanup Event',
    jsonSample: '{\n  "CreationTime": "2026-12-06T14:40:12Z",\n  "Operation": "Remove-InboxRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "ap.manager@contoso-demo.invalid",\n  "ClientIP": "198.51.100.24:49102",\n  "Parameters": [\n    { "Name": "Mailbox", "Value": "ap.manager@contoso-demo.invalid" },\n    { "Name": "Identity", "Value": ".." }\n  ]\n}',
    jsonWalkthrough: [
      'Because Parameters only preserves Mailbox and Identity, responders must correlate the exact Identity string and ClientIP backward in UAL exports to recover the deleted rule actions.'
    ],
    commandTitle: 'Hunt Remove-InboxRule Events in KQL and Exchange Online',
    commandSample: 'OfficeActivity\n| where Operation == "Remove-InboxRule"\n| project TimeGenerated, UserId, ClientIP, Parameters\n| sort by TimeGenerated desc\n\nSearch-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-07 -Operations Remove-InboxRule -ResultSize 1000',
    commandOutputTitle: 'Sample KQL Output Showing Post-Fraud Cleanup',
    commandOutputSample: 'TimeGenerated        UserId                           ClientIP          Parameters\n2026-12-06 14:40:12  ap.manager@contoso-demo.invalid  198.51.100.24     Mailbox=ap.manager@contoso-demo.invalid; Identity=..',
    triageSteps: [
      'Filter exported UAL CSVs in AuditVane for Remove-InboxRule alongside AV-001 alerts on the same UserId.',
      'Pivot earlier in the timeline to locate the matching New-InboxRule, Set-InboxRule, or UpdateInboxRules payload.',
      'Inspect RSS Feeds, Conversation History, Deleted Items, and Recoverable Items for diverted messages left behind.',
      'Revoke active Entra refresh tokens and confirm no secondary persistence rules or forwarding addresses remain.'
    ],
    verificationChecklist: [
      'Every deleted rule Identity is traced back to its original creation parameters.',
      'Non-primary folders and Recoverable Items are audited for stranded replies.',
      'Token revocation and password reset completed before closing the ticket.'
    ],
    pitfalls: [
      'Assuming an empty Get-InboxRule result confirms zero BEC persistence skips both deleted rules and client-side Outlook rules not logged as ExchangeAdmin cmdlets.'
    ],
    faqs: [
      { q: 'Does Remove-InboxRule log the deleted rule conditions?', a: 'No. Exchange Online records only the cmdlet parameters passed to Remove-InboxRule, typically Mailbox and Identity.' },
      { q: 'Do OWA rule deletions appear as Remove-InboxRule?', a: 'Not always. OWA and EWS deletions often emit UpdateInboxRules with a delete operation flag instead.' },
      { q: 'Can an attacker hide behind an admin account for cleanup?', a: 'Yes, if they escalated privileges. Always compare UserId against documented SOC ticket approvals.' }
    ]
  },
  {
    slug: 'disable-enable-inboxrule-audit-log-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Disable-InboxRule & Enable-InboxRule Hunting',
    title: 'Hunting Disable-InboxRule and Enable-InboxRule Toggles in M365 Logs',
    description: 'Detect threat actors flipping existing Exchange inbox rules off and back on with Disable-InboxRule and Enable-InboxRule to evade static checks.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Enable-InboxRule Disable-InboxRule hunting',
    mitreId: 'T1564',
    relatedRules: ['AV-001'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'Attackers toggle inbox rules using Disable-InboxRule and Enable-InboxRule to silence security alerts briefly, dodge routine mailbox sweeps, or reactivate dormant diversion rules planted weeks earlier. Because these cmdlets show only Identity and Mailbox parameters, correlate every toggle with prior rule-creation logs and sign-in anomalies from the same ClientIP.',
    intro: [
      'Not every attacker creates a fresh inbox rule during active fraud. Some plant a forwarding or keyword-hiding rule during initial access, disable it during quiet weeks, and re-enable it only when an invoice window opens.',
      'Monitoring Disable-InboxRule and Enable-InboxRule closes this blind spot by exposing state flips that bypass detections watching solely for New-InboxRule.'
    ],
    deepDive: [
      'Both cmdlets write ExchangeAdmin records (RecordType 1) in Purview UAL. Repeated rapid toggles on a single Identity—or a user disabling an IT-mandated alerting rule—point strongly to unauthorized session control or deliberate defense evasion.'
    ],
    scenario: [
      'On 2026-12-05 at 09:02 UTC, cfo.office@contoso-demo.invalid triggers Enable-InboxRule from 203.0.113.19 for a dormant rule titled "Archive-Sync", then fires Disable-InboxRule six hours later after two supplier emails vanish into Conversation History.'
    ],
    fieldTable: [
      ['Operation', 'Rule state transition cmdlet name', 'Alternating Enable-InboxRule and Disable-InboxRule pairs'],
      ['Parameters.Identity', 'Target rule identifier toggled', 'Dormant or vague names like Sync or Temp'],
      ['Parameters.Mailbox', 'Mailbox owning the toggled rule', 'High-value finance or legal mailboxes'],
      ['ClientIP', 'IP initiating the state change', 'Differs from user baseline geolocation'],
      ['ResultStatus', 'Whether Exchange accepted the toggle', 'Succeeded outside known helpdesk activity']
    ],
    comparisonTitle: 'Single Rule Creation vs. Dormant Rule Toggling',
    comparisonHeaders: ['Characteristic', 'New-InboxRule Pattern', 'Enable/Disable Toggle Pattern'],
    comparisonRows: [
      ['Visibility in Payload', 'Exposes full condition and action list', 'Contains only Identity and Mailbox'],
      ['Alert Noise Level', 'Medium volume in busy tenants', 'Very low volume, high investigative value'],
      ['Attacker Objective', 'Immediate post-login mail interception', 'Time-windowed stealth reactivation']
    ],
    jsonTitle: 'Enable-InboxRule AuditData Sample Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-05T09:02:44Z",\n  "Operation": "Enable-InboxRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "cfo.office@contoso-demo.invalid",\n  "ClientIP": "203.0.113.19:53810",\n  "ResultStatus": "Succeeded",\n  "Parameters": [\n    { "Name": "Mailbox", "Value": "cfo.office@contoso-demo.invalid" },\n    { "Name": "Identity", "Value": "Archive-Sync" }\n  ]\n}',
    jsonWalkthrough: [
      'A single Enable-InboxRule event lacks rule actions, so treat the Identity value as a pivot key to pull older New-InboxRule or Set-InboxRule entries.'
    ],
    commandTitle: 'Detect Rule Toggles and Inspect Disabled Rules',
    commandSample: 'OfficeActivity\n| where Operation in ("Enable-InboxRule", "Disable-InboxRule")\n| summarize Toggles=count(), Ops=make_set(Operation) by UserId, ClientIP\n| where Toggles >= 1\n\nGet-InboxRule -Mailbox "cfo.office@contoso-demo.invalid" -IncludeHidden | Select-Object Name, Enabled, Priority',
    commandOutputTitle: 'Live PowerShell Disabled Rule Check',
    commandOutputSample: 'Name          Enabled Priority\n----          ------- --------\nArchive-Sync    False        2\nNewsletters      True        1',
    triageSteps: [
      'Query OfficeActivity for all Enable-InboxRule and Disable-InboxRule operations over the past 90 days.',
      'Dump all disabled rules on flagged mailboxes using Get-InboxRule -IncludeHidden.',
      'Match toggled ClientIP values against Entra sign-in sessions and impossible travel alerts.',
      'Delete confirmed dormant malicious rules rather than merely leaving them disabled.'
    ],
    verificationChecklist: [
      'All disabled rules reviewed for hidden keywords, folders, or external redirects.',
      'No rogue client-side or hidden rules remain enabled.',
      'Sign-in logs cleared of matching anomalous IP addresses.'
    ],
    pitfalls: [
      'Remediation scripts that call Disable-InboxRule instead of Remove-InboxRule leave attacker infrastructure intact for instant reactivation if session tokens stay valid.'
    ],
    faqs: [
      { q: 'Why do attackers leave malicious rules disabled?', a: 'A disabled rule avoids interfering with normal email delivery between fraud attempts, reducing victim complaints.' },
      { q: 'Should SOC teams review disabled inbox rules during IR?', a: 'Yes. Always inspect both enabled and disabled rules returned by Get-InboxRule -IncludeHidden.' },
      { q: 'Does Disable-InboxRule fire for OWA checkboxes?', a: 'Unchecking a rule in OWA typically emits UpdateInboxRules instead of Disable-InboxRule.' }
    ]
  },
  {
    slug: 'movetodeleteditems-exchange-audit-forensics',
    layoutVariant: 'reference',
    seoTitle: 'MoveToDeletedItems Exchange Audit Forensics',
    title: 'Investigating MoveToDeletedItems Events in Exchange Online Audit Logs',
    description: 'Analyze MoveToDeletedItems ExchangeItemGroup telemetry to catch BEC actors hiding warning emails, bounce notices, and phishing replies quickly.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'MoveToDeletedItems Exchange audit',
    mitreId: 'T1070',
    relatedRules: ['AV-001', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'MoveToDeletedItems is an ExchangeItemGroup audit event logged when messages move into Deleted Items through manual action, client sync, or automated inbox rules. Investigators inspect AffectedItems, Folder, DestFolder, LogonType, and ClientInfoString to distinguish normal inbox cleanup from threat actors burying phishing reports, bounce messages, or vendor wire warnings.',
    intro: [
      'When an attacker hijacks an inbox to blast internal phishing or alter supplier bank details, bounce-back NDRs and alarmed replies flood back rapidly. Moving those responses into Deleted Items delays discovery long enough for fraud to complete.',
      'Unlike permanent purges logged as HardDelete, MoveToDeletedItems often blends into everyday user behavior—making LogonType, burst timing, and ClientInfoString essential differentiators.'
    ],
    deepDive: [
      'Under RecordType 3 (ExchangeItemGroup), MoveToDeletedItems bundles affected messages into an AffectedItems array containing Subject, InternetMessageId, and Attachments metadata. Comparing Folder.Path against DestFolder.Path alongside ClientIPAddress pinpoints whether an automated client script or delegate swept a specific conversation.'
    ],
    scenario: [
      'Between 11:05 and 11:08 UTC, 42 non-delivery reports and three replies titled "RE: Suspicious link?" trigger MoveToDeletedItems on hr.lead@contoso-demo.invalid from 192.0.2.88 with ClientInfoString="Client=REST;Client=RESTSystem;;", signaling scripted Graph cleanup.'
    ],
    fieldTable: [
      ['AffectedItems[].Subject', 'Subject lines moved to trash', 'Security alerts, NDRs, wire callbacks, phishing warnings'],
      ['AffectedItems[].InternetMessageId', 'Unique RFC message identifier', 'Links directly to Message Trace hops'],
      ['Folder.Path / DestFolder.Path', 'Source and destination folders', 'Sent Items or Inbox swept straight to Deleted Items'],
      ['LogonType', 'Identity context performing the move', 'Value 1 (Admin) or 2 (Delegate) on unexpected mailbox'],
      ['ClientInfoString', 'Client protocol or API origin', 'REST, WebServices, or unfamiliar sync client']
    ],
    comparisonTitle: 'MoveToDeletedItems vs. SoftDelete vs. HardDelete',
    comparisonHeaders: ['Audit Operation', 'Destination Location', 'Typical Forensic Impact'],
    comparisonRows: [
      ['MoveToDeletedItems', 'Deleted Items folder', 'Hides unread mail while easily restorable'],
      ['SoftDelete', 'Recoverable Items -> Deletions', 'Bypasses Deleted Items UI during cleanup'],
      ['HardDelete', 'Recoverable Items -> Purges', 'Destructive removal aiming to defeat recovery']
    ],
    jsonTitle: 'Scripted MoveToDeletedItems AuditData Event',
    jsonSample: '{\n  "CreationTime": "2026-12-07T11:06:18Z",\n  "Operation": "MoveToDeletedItems",\n  "RecordType": 3,\n  "Workload": "Exchange",\n  "UserId": "hr.lead@contoso-demo.invalid",\n  "MailboxOwnerUPN": "hr.lead@contoso-demo.invalid",\n  "LogonType": 0,\n  "ClientIPAddress": "192.0.2.88",\n  "ClientInfoString": "Client=REST;Client=RESTSystem;;",\n  "Folder": { "Path": "\\\\Sent Items" },\n  "DestFolder": { "Path": "\\\\Deleted Items" },\n  "AffectedItems": [{ "Subject": "Q4 Bonus Update - Action Required" }]\n}',
    jsonWalkthrough: [
      'Moving items directly from Sent Items to Deleted Items via REST is a classic post-blast cleanup pattern designed to hide outbound phishing messages from the real mailbox owner.'
    ],
    commandTitle: 'Hunt Sent Items Sweeps Using KQL',
    commandSample: 'OfficeActivity\n| where Operation == "MoveToDeletedItems"\n| where Folder_Path has "Sent Items" or ClientInfoString has "REST"\n| project TimeGenerated, MailboxOwnerUPN, UserId, ClientIPAddress, ClientInfoString, AffectedItems\n| sort by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Detection Output',
    commandOutputSample: 'TimeGenerated        MailboxOwnerUPN                  ClientIPAddress  Folder_Path\n2026-12-07 11:06:18  hr.lead@contoso-demo.invalid     192.0.2.88       \\Sent Items',
    triageSteps: [
      'Filter UAL telemetry for MoveToDeletedItems where Folder.Path is Sent Items or Inbox within the compromise window.',
      'Inspect AffectedItems subjects for phishing replies, security notifications, or finance threads.',
      'Correlate ClientIPAddress and SessionId with SigninLogs to verify token origin.',
      'Recover affected business correspondence and place Litigation or In-Place Hold before cleanup.'
    ],
    verificationChecklist: [
      'All swept Sent Items and warning replies cataloged for blast-radius counts.',
      'Recoverable Items checked for escalation to SoftDelete or HardDelete.',
      'Hold policy confirmed active prior to mailbox restoration.'
    ],
    pitfalls: [
      'MoveToDeletedItems is noisy when looking at Inbox cleanup alone; always filter by Sent Items source, REST/EWS ClientInfoString, or high-frequency bursts.'
    ],
    faqs: [
      { q: 'Is MoveToDeletedItems enabled by default in Exchange Online?', a: 'Yes, for default audited mailbox owner, delegate, and admin actions when mailbox auditing on by default is active.' },
      { q: 'Does MoveToDeletedItems record permanently erased emails?', a: 'No. Track SoftDelete and HardDelete separately for items removed past Deleted Items.' },
      { q: 'Why watch Sent Items moves closely?', a: 'Legitimate users rarely mass-move freshly sent emails to trash; attackers do it constantly after sending phishing lures.' }
    ]
  },
  {
    slug: 'exchange-move-vs-copy-mailbox-audit-events',
    layoutVariant: 'reference',
    seoTitle: 'Move vs Copy Mailbox Item Audit Events',
    title: 'Forensic Comparison of Move and Copy Events in Exchange Online Audit Logs',
    description: 'Distinguish Exchange Move and Copy mailbox item audit records to detect silent staging, RSS Feeds hiding, and cross-mailbox email collection.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Exchange Move vs Copy audit events',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'In Exchange Online audit logs, Move relocates an item to another folder such as RSS Feeds or Conversation History while removing it from the Inbox, whereas Copy duplicates an item across folders or mailboxes without disturbing the original. Attackers use Move to hide replies and Copy to stage or siphon sensitive mail silently.',
    intro: [
      'Reviewing only MoveToDeletedItems misses quieter staging behaviors inside Exchange Online. Threat actors routinely shift messages sideways into neglected built-in folders or duplicate critical invoice threads into a delegate-accessible folder.',
      'Understanding how Move and Copy emit telemetry lets investigators separate hidden inbox organization from covert exfiltration staging.'
    ],
    deepDive: [
      'Both Move and Copy record under ExchangeItemGroup (RecordType 3) and populate Folder, DestFolder, AffectedItems, and MailboxOwnerUPN. Critically, Copy is not enabled on every default owner audit set in older configurations—so verifying MailboxAuditEnabled and DefaultAuditSet matters during forensic scoping.'
    ],
    scenario: [
      'After compromising a project coordinator account from 198.51.100.41, an attacker copies 18 contract PDFs into a secondary shared mailbox via Delegate access (LogonType 2), generating Copy events without deleting originals from procurement@contoso-demo.invalid.'
    ],
    fieldTable: [
      ['Operation', 'Move or Copy item group action', 'Copy across unexpected mailboxes or Move to RSS Feeds'],
      ['DestFolder.Path', 'Target folder receiving items', 'RSS Feeds, Conversation History, or Sync Issues'],
      ['MailboxOwnerUPN', 'Source mailbox where items lived', 'Differs from UserId during cross-mailbox staging'],
      ['LogonType', 'Access path (Owner/Admin/Delegate)', 'Value 2 (Delegate) paired with foreign IP'],
      ['AffectedItems', 'Metadata of moved/copied emails', 'Contains wire, MSA, contract, or tax terms']
    ],
    comparisonTitle: 'Move vs. Copy Forensic Signals in Exchange Online',
    comparisonHeaders: ['Dimension', 'Move Event', 'Copy Event'],
    comparisonRows: [
      ['Original Item State', 'Removed from source folder', 'Remains untouched in source folder'],
      ['Primary BEC Use', 'Conceal replies or vendor warnings', 'Quietly duplicate sensitive threads for collection'],
      ['Default Audit Coverage', 'Commonly logged for Owner/Delegate/Admin', 'Verify tenant DefaultAuditSet for Owner Copy']
    ],
    jsonTitle: 'Delegate Copy Event Staging Contract Threads',
    jsonSample: '{\n  "CreationTime": "2026-12-07T16:14:09Z",\n  "Operation": "Copy",\n  "RecordType": 3,\n  "Workload": "Exchange",\n  "UserId": "coord.temp@contoso-demo.invalid",\n  "MailboxOwnerUPN": "procurement@contoso-demo.invalid",\n  "LogonType": 2,\n  "ClientIPAddress": "198.51.100.41",\n  "Folder": { "Path": "\\\\Inbox" },\n  "DestFolder": { "Path": "\\\\Archive\\\\Review" },\n  "AffectedItems": [{ "Subject": "FY27 Master Services Agreement" }]\n}',
    jsonWalkthrough: [
      'Here UserId differs from MailboxOwnerUPN while LogonType equals 2, proving a delegated identity copied emails out of a shared procurement inbox.'
    ],
    commandTitle: 'Audit Move/Copy Telemetry and Owner Audit Settings',
    commandSample: 'OfficeActivity\n| where Operation in ("Move", "Copy")\n| where DestFolder_Path has_any ("RSS Feeds", "Conversation History", "Archive") or LogonType == 2\n| project TimeGenerated, Operation, UserId, MailboxOwnerUPN, LogonType, Folder_Path, DestFolder_Path\n\nGet-Mailbox -Identity "procurement@contoso-demo.invalid" | Format-List AuditEnabled, AuditOwner, AuditDelegate',
    commandOutputTitle: 'Mailbox Audit Set Verification Output',
    commandOutputSample: 'AuditEnabled  : True\nAuditOwner    : {Update, MoveToDeletedItems, SoftDelete, HardDelete, Send, Create}\nAuditDelegate : {Update, MoveToDeletedItems, SoftDelete, HardDelete, SendAs, Create}',
    triageSteps: [
      'Check tenant-level and mailbox-level AuditOwner and AuditDelegate arrays to confirm Copy visibility.',
      'Query Move and Copy operations targeting RSS Feeds, Conversation History, or Sync Issues.',
      'Review rows where UserId does not match MailboxOwnerUPN to identify delegate staging.',
      'Cross-reference AffectedItems subjects with DLP and external sharing logs.'
    ],
    verificationChecklist: [
      'DestFolder locations searched and cleared of hidden staged mail.',
      'Delegate permissions reviewed on every mailbox showing LogonType 2.',
      'DefaultAuditSet gaps documented in the forensic findings report.'
    ],
    pitfalls: [
      'Expecting Copy events when a mailbox excludes Copy from AuditOwner creates false confidence; check mailbox audit configuration before stating no duplication occurred.'
    ],
    faqs: [
      { q: 'Does Move remove the email from Exchange search indexes?', a: 'No, items in hidden-in-plain-sight folders stay searchable even though users rarely browse those folders.' },
      { q: 'Can attackers copy drafts instead of received mail?', a: 'Yes, Move and Copy apply to Drafts, Sent Items, and custom folders alike.' },
      { q: 'How do I check if Copy auditing is active?', a: 'Run Get-Mailbox | Format-List AuditOwner, AuditDelegate, AuditAdmin and inspect whether Copy appears.' }
    ]
  },
  {
    slug: 'exchange-create-update-mailbox-audit-events',
    layoutVariant: 'walkthrough',
    seoTitle: 'Exchange Create & Update Item Audit Forensics',
    title: 'Analyzing Create and Update Mailbox Item Events for BEC Draft Tampering',
    description: 'Use Exchange Online Create and Update audit records to spot threat actors planting phishing drafts, altering notes, or staging stolen data.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Exchange Create Update audit events',
    mitreId: 'T1564',
    relatedRules: ['AV-007'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Exchange Online Create and Update mailbox audit events capture item creation and property modification under RecordType 2 (ExchangeItem). During BEC intrusions, attackers trigger Create to stage phishing drafts, save malicious calendar invites, or stash notes, and trigger Update to alter message flags, mark replies read, or edit existing drafts before sending.',
    intro: [
      'Investigators frequently jump straight to Send and InboxRule telemetry, overlooking how attackers prepare lures inside a mailbox before hitting transmit. Draft staging, calendar lure edits, and unread-flag suppression all leave traces in Create and Update records.',
      'Because normal Outlook sync emits steady Update noise, pairing these events with ClientInfoString, anomalous ClientIPAddress, and Subject metadata turns raw volume into precise forensic evidence.'
    ],
    deepDive: [
      'In RecordType 2 payloads, Create logs ParentFolder and Item metadata immediately upon draft or contact creation, while Update captures property changes including ModifiedProperties (such as IsRead or Subject). Filtering by REST/EWS clients or attacker IPs quickly surfaces preparation phases prior to phishing blasts.'
    ],
    scenario: [
      'Twenty minutes before an internal phishing blast, 203.0.113.52 generates six Create events in \\Drafts on legal.counsel@contoso-demo.invalid followed by repeated Update events toggling Subject wording until the final lure matches an active case name.'
    ],
    fieldTable: [
      ['Operation', 'ExchangeItem create or modify event', 'Clustered Create/Update in Drafts prior to Send'],
      ['Item.ParentFolder.Path', 'Folder containing modified item', 'Drafts, Contacts, Calendar, or Notes'],
      ['Item.Subject', 'Subject or title of staged item', 'Urgent wire, doc share, or IT password lure'],
      ['ModifiedProperties', 'Changed attributes on Update events', 'IsRead flipped to True from foreign IP'],
      ['ClientIPAddress', 'Originating client IP', 'Non-corporate IP running scripted edits']
    ],
    comparisonTitle: 'Create vs. Update Forensic Use Cases',
    comparisonHeaders: ['Audit Event', 'Common Attacker Action', 'Key Pivot Field'],
    comparisonRows: [
      ['Create', 'Stage phishing draft or contact entry', 'Item.ParentFolder.Path = \\Drafts'],
      ['Update (Mark Read)', 'Clear unread badge to hide replies', 'ModifiedProperties (IsRead / Status)'],
      ['Update (Draft Edit)', 'Modify template before Send blast', 'Item.Subject and timestamp delta to Send']
    ],
    jsonTitle: 'Create Event Staging a Phishing Draft',
    jsonSample: '{\n  "CreationTime": "2026-12-08T10:15:33Z",\n  "Operation": "Create",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "legal.counsel@contoso-demo.invalid",\n  "MailboxOwnerUPN": "legal.counsel@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.52",\n  "ClientInfoString": "Client=OWA;Action=ViaProxy",\n  "Item": {\n    "Subject": "Updated Engagement Letter - Please Review",\n    "ParentFolder": { "Path": "\\\\Drafts" }\n  }\n}',
    jsonWalkthrough: [
      'A Create event in Drafts originating from an unexpected IP lets responders identify threat-actor prep time even if the draft is later deleted before sending.'
    ],
    commandTitle: 'Surface Draft Staging and Anomalous Updates via KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("Create", "Update")\n| where ClientIPAddress == "203.0.113.52" or Item_ParentFolder_Path has "Drafts"\n| project TimeGenerated, Operation, MailboxOwnerUPN, ClientIPAddress, Item_Subject, Item_ParentFolder_Path\n| sort by TimeGenerated asc',
    commandOutputTitle: 'Sample Timeline of Draft Staging',
    commandOutputSample: 'TimeGenerated        Operation  Item_ParentFolder_Path  Item_Subject\n2026-12-08 10:15:33  Create     \\Drafts                Updated Engagement Letter - Please Review\n2026-12-08 10:19:02  Update     \\Drafts                Updated Engagement Letter - Please Review',
    triageSteps: [
      'Filter UAL records for Create and Update scoped to the attacker ClientIPAddress or compromised session window.',
      'Separate Drafts, Contacts, and Calendar mutations from high-volume Inbox sync noise.',
      'Map Create timestamps directly to downstream Send or MoveToDeletedItems events.',
      'Inspect live Drafts and Contacts folders for leftover lures or altered vendor addresses.'
    ],
    verificationChecklist: [
      'All drafts created during the intrusion window reviewed and purged after evidence export.',
      'Contacts checked for silently edited supplier email addresses.',
      'Calendar checked for spoofed follow-up meetings planted via Create.'
    ],
    pitfalls: [
      'Running unfiltered Update hunts across an entire tenant floods analysts with legitimate read-receipt sync traffic; always anchor on suspect IPs, delegates, or folder paths.'
    ],
    faqs: [
      { q: 'Does editing a contact emit Create or Update?', a: 'Yes, modifying existing Outlook contacts in Exchange Online logs Update under the Contacts folder path.' },
      { q: 'Why do attackers stage drafts instead of sending immediately?', a: 'Staged drafts let a second operator or script review wording and fire lures during business hours.' },
      { q: 'Can Update prove an attacker read an email?', a: 'It indicates property modification like marking read; pair with MailItemsAccessed for read-access evidence.' }
    ]
  },
  {
    slug: 'exchange-send-operation-audit-log-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Exchange Send Operation Audit Log Forensics',
    title: 'Forensic Analysis of Exchange Online Send Operations in Purview UAL',
    description: 'Track attacker-sent phishing and wire-fraud emails using Exchange Send, SendAs, and SendOnBehalf audit records correlated with ClientIP and Message Trace.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Exchange Send operation audit log',
    mitreId: 'T1534',
    relatedRules: ['AV-003', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'The Exchange Online Send operation records when a mailbox owner submits an outbound message, capturing Subject, InternetMessageId, ClientIPAddress, and ClientInfoString inside Purview UAL. Unlike Message Trace alone, Send proves which authenticated session initiated the email—enabling defenders to pinpoint compromised BEC senders and distinguish attacker blasts from legitimate replies.',
    intro: [
      'When fraud hits a supplier or employee inbox, Message Trace proves delivery path and recipient count, yet it rarely identifies the exact client token or user session behind submission. Exchange UAL Send fills that critical attribution gap.',
      'By pivoting on InternetMessageId from Send to MailItemsAccessed and Entra SigninLogs, responders quickly separate attacker-dispatched messages from innocent traffic sent by the real employee the same afternoon.'
    ],
    deepDive: [
      'Send emits under RecordType 2 (ExchangeItem) when AuditOwner includes Send—which is active under mailbox auditing on by default. Companion actions SendAs and SendOnBehalf appear when delegates or admins transmit on another mailbox’s behalf, adding SendAsUserSmtp or SendOnBehalfOfUserSmtp attribution.'
    ],
    scenario: [
      'Finance reports a bogus ACH update supposedly from controller@contoso-demo.invalid. Message Trace shows delivery, while AuditVane reveals a single Send event carrying ClientIPAddress 198.51.100.77 and ClientInfoString="Client=REST" matching an anomalous OAuth session from earlier that morning.'
    ],
    fieldTable: [
      ['Operation', 'Message submission event type', 'Send, SendAs, or SendOnBehalf during anomaly window'],
      ['Item.Subject', 'Email subject submitted', 'Wire transfer, invoice, shared document, or payroll'],
      ['Item.InternetMessageId', 'Global RFC message identifier', 'Exact join key to Get-MessageTrace'],
      ['ClientIPAddress', 'IP submitting the message', 'Matches compromised session IP, not office egress'],
      ['ClientInfoString', 'Submitting client stack', 'REST or WebServices deviating from user Outlook']
    ],
    comparisonTitle: 'Send vs. SendAs vs. SendOnBehalf Telemetry',
    comparisonHeaders: ['Operation', 'Who Submitted Mail', 'Key Attribution Fields'],
    comparisonRows: [
      ['Send', 'Mailbox owner session (LogonType 0)', 'UserId matches MailboxOwnerUPN'],
      ['SendAs', 'Delegate/admin impersonating owner', 'SendAsUserSmtp and LogonType 1 or 2'],
      ['SendOnBehalf', 'Delegate sending transparently', 'SendOnBehalfOfUserSmtp and UserId']
    ],
    jsonTitle: 'Compromised Send Event in Exchange UAL',
    jsonSample: '{\n  "CreationTime": "2026-12-08T13:22:05Z",\n  "Operation": "Send",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "controller@contoso-demo.invalid",\n  "MailboxOwnerUPN": "controller@contoso-demo.invalid",\n  "LogonType": 0,\n  "ClientIPAddress": "198.51.100.77",\n  "ClientInfoString": "Client=REST;Client=RESTSystem;;",\n  "Item": {\n    "Subject": "Updated ACH Routing Instructions",\n    "InternetMessageId": "<msg-8492a@contoso-demo.invalid>"\n  }\n}',
    jsonWalkthrough: [
      'Take Item.InternetMessageId straight into Message Trace to enumerate every recipient, delivery status, and downstream hop generated by this compromised submission.'
    ],
    commandTitle: 'Correlate Send Events With Suspect IPs in KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("Send", "SendAs", "SendOnBehalf")\n| where ClientIPAddress == "198.51.100.77"\n| project TimeGenerated, Operation, MailboxOwnerUPN, UserId, ClientIPAddress, ClientInfoString, Item_Subject',
    commandOutputTitle: 'Sample KQL Attribution Result',
    commandOutputSample: 'TimeGenerated        Operation  MailboxOwnerUPN                   ClientIPAddress  Item_Subject\n2026-12-08 13:22:05  Send       controller@contoso-demo.invalid   198.51.100.77    Updated ACH Routing Instructions',
    triageSteps: [
      'Identify all Send, SendAs, and SendOnBehalf events inside the confirmed session compromise window.',
      'Pivot each InternetMessageId into Get-MessageTrace to build the exact recipient notification list.',
      'Inspect MoveToDeletedItems right after Send timestamps to detect Sent Items cleanup.',
      'Initiate vendor and employee fraud warnings plus recall or ZAP remediation where applicable.'
    ],
    verificationChecklist: [
      'Every recipient of attacker-submitted mail exported from Message Trace.',
      'Delegate SendAs/SendOnBehalf permissions audited for unauthorized persistence.',
      'Suspect IP confirmed blocked and corresponding refresh tokens revoked.'
    ],
    pitfalls: [
      'Relying only on Send fails to capture spoofed mail sent via SMTP relay or connector abuse—always verify Send alongside EmailEvents and Message Trace.'
    ],
    faqs: [
      { q: 'Does the Send audit record list all recipients?', a: 'No, typically it omits the full recipient array. Join InternetMessageId with Get-MessageTrace for complete recipient lists.' },
      { q: 'Is Send logged when an attacker uses SMTP AUTH?', a: 'Confirm Mailbox AuditOwner includes Send; SMTP AUTH submissions also appear in Message Trace and SigninLogs.' },
      { q: 'How can I tell owner vs. delegate sends apart?', a: 'Compare UserId to MailboxOwnerUPN and check LogonType alongside SendAs or SendOnBehalf operations.' }
    ]
  },
  {
    slug: 'updatefolderpermissions-mailbox-audit-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'UpdateFolderPermissions Mailbox Audit Guide',
    title: 'Detecting Stealth Folder Access via UpdateFolderPermissions in UAL',
    description: 'Hunt UpdateFolderPermissions Exchange audit logs to uncover attackers granting silent Inbox, Calendar, or Archive access without mailbox-level grants.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'UpdateFolderPermissions audit log',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'UpdateFolderPermissions records folder-level ACL changes inside Exchange Online mailboxes, often emitted when users or attackers adjust Inbox, Calendar, or subfolder rights via Outlook or EWS rather than PowerShell. Inspect Folder.Path, MemberUpn, and MemberRights for unauthorized Owner, Editor, or Reviewer assignments enabling covert ongoing mail reading.',
    intro: [
      'Many SOC teams watch Add-MailboxPermission for FullAccess persistence, yet attackers do not always need entire-mailbox rights. Granting Reviewer or Editor access directly on the Inbox or a finance subfolder yields quiet long-term visibility.',
      'Because Outlook Desktop and EWS clients make these ACL updates natively, they surface as UpdateFolderPermissions in Purview UAL rather than ExchangeAdmin cmdlet records.'
    ],
    deepDive: [
      'UpdateFolderPermissions logs under ExchangeItem (RecordType 2) with Folder details, MemberUpn or MemberSid, and MemberRights bitmasks or readable permissions. Look closely for Anonymous, Default, or guest/external identities receiving elevated folder rights.'
    ],
    scenario: [
      'During post-compromise cleanup, an attacker logs into treasury@contoso-demo.invalid via Outlook Web/EWS from 192.0.2.63 and triggers UpdateFolderPermissions granting Editor rights on \\\\Inbox to a secondary compromised intern account, keeping access after password reset.'
    ],
    fieldTable: [
      ['Operation', 'Folder-level ACL modification event', 'UpdateFolderPermissions on Inbox or Sent Items'],
      ['Folder.Path', 'Specific mailbox folder altered', 'Inbox, Sent Items, Deleted Items, or finance subfolder'],
      ['MemberUpn', 'Identity granted or altered access', 'Low-privilege account, contractor, or external user'],
      ['MemberRights', 'Assigned permission level', 'Owner, Editor, Reviewer, or ReadItems'],
      ['ClientInfoString', 'Client executing ACL modification', 'OWA, Outlook, or WebServices API']
    ],
    comparisonTitle: 'Mailbox-Level vs. Folder-Level Permission Paths',
    comparisonHeaders: ['Scope', 'Common Operations', 'Blind Spot Risk'],
    comparisonRows: [
      ['Full Mailbox', 'Add-MailboxPermission (FullAccess)', 'Heavily monitored by default SIEM rules'],
      ['Single Folder (Cmdlet)', 'Add-MailboxFolderPermission', 'Often excluded from basic BEC alerts'],
      ['Single Folder (Client)', 'UpdateFolderPermissions', 'Frequently overlooked entirely in UAL triage']
    ],
    jsonTitle: 'UpdateFolderPermissions Granting Inbox Access',
    jsonSample: '{\n  "CreationTime": "2026-12-09T07:48:11Z",\n  "Operation": "UpdateFolderPermissions",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "treasury@contoso-demo.invalid",\n  "MailboxOwnerUPN": "treasury@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.63",\n  "Folder": { "Path": "\\\\Inbox" },\n  "ModifiedProperties": [\n    { "Name": "MemberUpn", "NewValue": "intern.temp@contoso-demo.invalid" },\n    { "Name": "MemberRights", "NewValue": "ReadItems, CreateItems, EditOwnedItems" }\n  ]\n}',
    jsonWalkthrough: [
      'A sudden change assigning ReadItems on \\\\Inbox to an unrelated internal user creates silent lateral persistence that survives credential resets on the victim mailbox.'
    ],
    commandTitle: 'Audit UpdateFolderPermissions Events and Live Folder ACLs',
    commandSample: 'OfficeActivity\n| where Operation == "UpdateFolderPermissions"\n| where Folder_Path has_any ("Inbox", "Sent Items", "RSS Feeds")\n| project TimeGenerated, MailboxOwnerUPN, UserId, Folder_Path, ClientIPAddress\n\nGet-MailboxFolderPermission -Identity "treasury@contoso-demo.invalid:\\Inbox" | Format-Table User, AccessRights',
    commandOutputTitle: 'Live Folder ACL Audit Output',
    commandOutputSample: 'User                              AccessRights\n----                              ------------\nDefault                           {None}\nAnonymous                         {None}\nintern.temp@contoso-demo.invalid  {Reviewer}',
    triageSteps: [
      'Filter UAL logs for UpdateFolderPermissions across high-risk mailboxes, prioritizing Inbox and Sent Items.',
      'Check live folder ACLs via Get-MailboxFolderPermission on root, Inbox, Sent Items, and custom folders.',
      'Remove unauthorized delegate entries and review MemberUpn account sign-in logs.',
      'Verify Default and Anonymous rights remain set to None for sensitive folders.'
    ],
    verificationChecklist: [
      'Inbox, Sent Items, and custom subfolders audited for unexpected MemberUpn grants.',
      'Default and Anonymous access rights confirmed restricted.',
      'Any grantee account investigated for prior compromise.'
    ],
    pitfalls: [
      'Calendar sharing generates high baseline UpdateFolderPermissions traffic; narrow hunts to Inbox, Sent Items, Archive, and Deleted Items to surface BEC persistence immediately.'
    ],
    faqs: [
      { q: 'Does Add-MailboxPermission show folder-level rights?', a: 'No. Folder-level rights exist separately from FullAccess mailbox permissions and must be checked via Get-MailboxFolderPermission.' },
      { q: 'Why do attackers target Inbox ACLs?', a: 'Granting another compromised account Reviewer access lets them read incoming replies silently without generating new logins on the victim.' },
      { q: 'Can EWS trigger UpdateFolderPermissions?', a: 'Yes, EWS UpdateFolder calls modifying ACLs emit UpdateFolderPermissions telemetry.' }
    ]
  },
  {
    slug: 'add-mailboxfolderpermission-audit-log-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Add-MailboxFolderPermission Audit Hunting',
    title: 'Hunting Add-MailboxFolderPermission Abuse in Exchange Online Audit Logs',
    description: 'Detect unauthorized PowerShell and admin-portal folder delegation using Add-MailboxFolderPermission in Microsoft Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Add-MailboxFolderPermission audit log',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Add-MailboxFolderPermission logs ExchangeAdmin grants assigning folder-level access such as Reviewer, Editor, or Owner to another user. Attackers with compromised admin roles or mailbox access run this cmdlet to maintain covert read access to Inbox or Archive folders without triggering FullAccess alerts. Monitor Identity, User, and AccessRights parameters continuously.',
    intro: [
      'FullAccess grants via Add-MailboxPermission draw immediate SOC scrutiny, prompting stealthier attackers to grant granular folder permissions instead. With Reviewer rights on the Inbox, an attacker-controlled account reads every sensitive thread undetected.',
      'Hunting Add-MailboxFolderPermission captures the exact PowerShell or Exchange API execution along with the target folder path, grantee, and assigned AccessRights.'
    ],
    deepDive: [
      'Under RecordType 1 (ExchangeAdmin), Add-MailboxFolderPermission stores Identity (formatted as mailbox:\\Folder), User (trustee UPN or Default/Anonymous), AccessRights, and optional SendNotificationToUser. Setting SendNotificationToUser to false keeps the mailbox owner unaware of the delegation.'
    ],
    scenario: [
      'A compromised Exchange Administrator account invokes Add-MailboxFolderPermission from 198.51.100.112 against executive@contoso-demo.invalid:\\Inbox, granting Reviewer rights to vendor.sync@contoso-demo.invalid with SendNotificationToUser omitted so zero alert email reaches the executive.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Mailbox and target folder string', 'Points to \\Inbox, \\Sent Items, or \\Archive'],
      ['Parameters.User', 'Trustee receiving folder rights', 'Unrelated account, contractor, Default, or Anonymous'],
      ['Parameters.AccessRights', 'Granted folder permission role', 'Owner, PublishingEditor, Editor, or Reviewer'],
      ['Parameters.SendNotificationToUser', 'Controls sharing invite email', 'False or omitted on sensitive mail folders'],
      ['UserId', 'Identity invoking the cmdlet', 'Non-standard admin or anomalous IP session']
    ],
    comparisonTitle: 'Routine Calendar Sharing vs. Suspicious Folder Grants',
    comparisonHeaders: ['Attribute', 'Normal Calendar Share', 'Abusive BEC Folder Grant'],
    comparisonRows: [
      ['Target Folder', '\\Calendar or shared team resource', '\\Inbox, \\Sent Items, or \\Deleted Items'],
      ['AccessRights', 'AvailabilityOnly or LimitedDetails', 'Reviewer, Editor, or Owner'],
      ['Approval Trail', 'Matched by IT ticket or user request', 'No ticket; follows risky admin login']
    ],
    jsonTitle: 'Add-MailboxFolderPermission Admin Audit Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T15:04:29Z",\n  "Operation": "Add-MailboxFolderPermission",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.112:44312",\n  "Parameters": [\n    { "Name": "Identity", "Value": "executive@contoso-demo.invalid:\\\\Inbox" },\n    { "Name": "User", "Value": "vendor.sync@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "Reviewer" }\n  ]\n}',
    jsonWalkthrough: [
      'Even a narrow Reviewer grant exposes every future email arriving in executive@contoso-demo.invalid without appearing in Get-MailboxPermission FullAccess audits.'
    ],
    commandTitle: 'Hunt Folder Permission Grants and Remove Rogue Entries',
    commandSample: 'OfficeActivity\n| where Operation == "Add-MailboxFolderPermission"\n| where Parameters has_any ("Inbox", "Sent Items", "Reviewer", "Owner", "Editor")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nRemove-MailboxFolderPermission -Identity "executive@contoso-demo.invalid:\\Inbox" -User "vendor.sync@contoso-demo.invalid" -Confirm:$false',
    commandOutputTitle: 'Sample KQL Alert Row',
    commandOutputSample: 'TimeGenerated        UserId                          ClientIP        Parameters\n2026-12-09 15:04:29  exch.admin@contoso-demo.invalid 198.51.100.112  Identity=executive@contoso-demo.invalid:\\Inbox; User=vendor.sync@contoso-demo.invalid; AccessRights=Reviewer',
    triageSteps: [
      'Review every Add-MailboxFolderPermission event referencing Inbox, Sent Items, or custom mail folders.',
      'Validate UserId and ClientIP against Entra privileged sign-in logs and PIM activations.',
      'Enumerate subfolders recursively with Get-MailboxFolderStatistics followed by Get-MailboxFolderPermission.',
      'Remove rogue grants via Remove-MailboxFolderPermission and reset the acting admin session.'
    ],
    verificationChecklist: [
      'Unauthorized folder ACE removed and verified absent via Get-MailboxFolderPermission.',
      'All child subfolders checked for inherited or explicit rogue ACEs.',
      'Trustee account audited for MailItemsAccessed bursts.'
    ],
    pitfalls: [
      'Checking only the top-level Inbox skips hidden custom subfolders where attackers may also mirror rules and assign Reviewer rights.'
    ],
    faqs: [
      { q: 'Does Add-MailboxFolderPermission modify an existing entry?', a: 'No, updating an existing trustee permission requires Set-MailboxFolderPermission.' },
      { q: 'Can Default be granted Inbox read access?', a: 'Yes, assigning Default Reviewer exposes that folder to every user in the tenant.' },
      { q: 'Is Reviewer enough for data exfiltration?', a: 'Yes. Reviewer permits full reading and copying of messages inside the granted folder.' }
    ]
  },
  {
    slug: 'set-mailboxfolderpermission-audit-escalation',
    layoutVariant: 'playbook',
    seoTitle: 'Set-MailboxFolderPermission Escalation Guide',
    title: 'Detecting Folder Right Escalations via Set-MailboxFolderPermission in M365',
    description: 'Spot privilege creep on Exchange mailbox folders when Set-MailboxFolderPermission upgrades FreeBusy or LimitedDetails into Reviewer or Owner.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-MailboxFolderPermission escalation',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Set-MailboxFolderPermission modifies an existing folder trustee right rather than creating a new ACL entry. Attackers exploit this to silently upgrade an already-approved user—or the Default tenant identity—from None or AvailabilityOnly to Reviewer, Editor, or Owner, bypassing alerts tuned solely to Add-MailboxFolderPermission cmdlet activity.',
    intro: [
      'Escalating an existing permission entry blends into routine IT housekeeping far more easily than adding an unknown trustee. A contractor or assistant already listed on a folder suddenly gains full read or delete powers without changing the trustee list.',
      'Tracking Set-MailboxFolderPermission alongside prior state baselines catches these silent upgrades before sensitive correspondence leaks.'
    ],
    deepDive: [
      'Logged as ExchangeAdmin (RecordType 1), Set-MailboxFolderPermission lists Identity, User, and the new AccessRights value—yet omits the previous right. Analysts must inspect the delta against periodic Get-MailboxFolderPermission snapshots or earlier audit events.'
    ],
    scenario: [
      'An attacker compromises a helpdesk operator and executes Set-MailboxFolderPermission from 203.0.113.105 to upgrade User "Default" on sales.vp@contoso-demo.invalid:\\Inbox from None to Reviewer, enabling any low-privilege compromised account in the tenant to read executive mail.'
    ],
    fieldTable: [
      ['Operation', 'Existing folder ACE modification cmdlet', 'Set-MailboxFolderPermission on mail folders'],
      ['Parameters.Identity', 'Target mailbox and folder path', 'Contains \\Inbox, \\Sent Items, or \\Archive'],
      ['Parameters.User', 'Existing trustee being upgraded', 'Default, Anonymous, or dormant vendor account'],
      ['Parameters.AccessRights', 'New elevated right assigned', 'Reviewer, Editor, PublishingEditor, or Owner'],
      ['ClientIP', 'Originating admin or script IP', 'Mismatches normal IT admin subnet']
    ],
    comparisonTitle: 'Add- vs. Set-MailboxFolderPermission Behavior',
    comparisonHeaders: ['Factor', 'Add-MailboxFolderPermission', 'Set-MailboxFolderPermission'],
    comparisonRows: [
      ['Precondition', 'Trustee has no existing folder entry', 'Trustee already exists (including Default)'],
      ['Stealth Advantage', 'Introduces new username to ACL', 'Keeps trustee list length unchanged'],
      ['High-Risk Target', 'External or unknown account', 'Default, Anonymous, or shared assistant']
    ],
    jsonTitle: 'Set-MailboxFolderPermission Escalating Default Rights',
    jsonSample: '{\n  "CreationTime": "2026-12-10T11:30:17Z",\n  "Operation": "Set-MailboxFolderPermission",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "helpdesk.ops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.105:50211",\n  "Parameters": [\n    { "Name": "Identity", "Value": "sales.vp@contoso-demo.invalid:\\\\Inbox" },\n    { "Name": "User", "Value": "Default" },\n    { "Name": "AccessRights", "Value": "Reviewer" }\n  ]\n}',
    jsonWalkthrough: [
      'Upgrading Default to Reviewer turns a single inbox into a tenant-wide readable folder without adding a single new username to the mailbox permissions report.'
    ],
    commandTitle: 'Detect Folder Permission Escalations in KQL',
    commandSample: 'OfficeActivity\n| where Operation == "Set-MailboxFolderPermission"\n| where Parameters has_any ("Default", "Anonymous", "Reviewer", "Owner", "Editor")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nSet-MailboxFolderPermission -Identity "sales.vp@contoso-demo.invalid:\\Inbox" -User Default -AccessRights None',
    commandOutputTitle: 'Post-Remediation Check Output',
    commandOutputSample: 'FolderName  User     AccessRights\n----------  ----     ------------\nInbox       Default  {None}',
    triageSteps: [
      'Query Set-MailboxFolderPermission for upgrades assigning Reviewer, Editor, or Owner.',
      'Flag any modification targeting Default or Anonymous on non-Calendar folders immediately.',
      'Revert unauthorized rights back to None (or prior approved baseline) and confirm via Get-MailboxFolderPermission.',
      'Audit all accounts that accessed the mailbox between the escalation timestamp and revert.'
    ],
    verificationChecklist: [
      'Default/Anonymous rights reverted to None on exposed folders.',
      'MailItemsAccessed reviewed during the exposure window.',
      'Acting admin credential checked for unauthorized PIM or session reuse.'
    ],
    pitfalls: [
      'Set-MailboxFolderPermission does not record old permissions; keeping weekly baseline exports prevents guessing what legitimate right existed prior to tampering.'
    ],
    faqs: [
      { q: 'What is the safest Default permission on an Inbox?', a: 'None. Only Calendar typically grants AvailabilityOnly to Default in corporate Exchange tenants.' },
      { q: 'Can Set-MailboxFolderPermission alter Owner permissions?', a: 'Yes, an account holding Owner or Exchange admin rights can modify any trustee entry.' },
      { q: 'Does reverting Default fix previously read emails?', a: 'No; review MailItemsAccessed logs across the exposure window to measure data impact.' }
    ]
  },
  {
    slug: 'remove-mailboxpermission-coverup-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Remove-MailboxPermission Cover-Up Analysis',
    title: 'Spotting FullAccess Cover-Ups with Remove-MailboxPermission in UAL',
    description: 'Detect threat actors erasing delegated FullAccess mailbox grants with Remove-MailboxPermission after BEC data theft and reconstruct dwell time.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Remove-MailboxPermission cover-up',
    mitreId: 'T1070',
    relatedRules: ['AV-008', 'AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'Remove-MailboxPermission logs removal of FullAccess or other mailbox-level rights in Exchange Online. During incident cleanup, attackers execute this cmdlet to strip temporary delegation links back to compromised accounts—hiding lateral access from point-in-time permission dumps. Pair every removal with prior Add-MailboxPermission events to quantify total unauthorized dwell time.',
    intro: [
      'A point-in-time dump of Get-MailboxPermission often reads clean days after an executive mailbox leak. That snapshot misses temporary FullAccess delegation granted overnight and cleanly deleted before morning.',
      'Auditing Remove-MailboxPermission reveals those exit tracks, turning a quiet post-incident sweep into an exact timeline of lateral mailbox exposure.'
    ],
    deepDive: [
      'Exchange Online logs Remove-MailboxPermission under RecordType 1 (ExchangeAdmin) containing Identity, User, AccessRights, and InheritanceType. Measuring the delta from the matching Add-MailboxPermission timestamp establishes the exact exposure window for querying LogonType 2 MailItemsAccessed reads.'
    ],
    scenario: [
      'At 03:18 UTC, compromised service admin svc.mail@contoso-demo.invalid removes FullAccess for contractor.a@contoso-demo.invalid on board.sec@contoso-demo.invalid from 198.51.100.141—erasing a grant added four hours earlier during overnight M&A email exfiltration.'
    ],
    fieldTable: [
      ['Operation', 'Mailbox ACL revocation event', 'Remove-MailboxPermission outside offboarding'],
      ['Parameters.Identity', 'Mailbox whose grant was removed', 'Board, executive, legal, or shared finance mailbox'],
      ['Parameters.User', 'Revoked trustee identity', 'Account showing sudden overnight mailbox logins'],
      ['Parameters.AccessRights', 'Rights stripped away', 'FullAccess or ExternalAccount'],
      ['CreationTime', 'Exact cleanup timestamp', 'Defines end boundary of exposure window']
    ],
    comparisonTitle: 'Offboarding Revocation vs. Attacker Cover-Up',
    comparisonHeaders: ['Factor', 'Routine Offboarding', 'Attacker Cleanup'],
    comparisonRows: [
      ['Linked HR/Ticket Event', 'Matches employee departure ticket', 'Zero ticket; user remains active in Entra'],
      ['Time Between Add & Remove', 'Months or years of employment', 'Minutes to hours overnight'],
      ['Concurrent Telemetry', 'Account disabled or blocked', 'Follows bulk MailItemsAccessed reads']
    ],
    jsonTitle: 'Remove-MailboxPermission Cleanup Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-10T03:18:40Z",\n  "Operation": "Remove-MailboxPermission",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "svc.mail@contoso-demo.invalid",\n  "ClientIP": "198.51.100.141:59102",\n  "Parameters": [\n    { "Name": "Identity", "Value": "board.sec@contoso-demo.invalid" },\n    { "Name": "User", "Value": "contractor.a@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "FullAccess" }\n  ]\n}',
    jsonWalkthrough: [
      'Correlating the Parameters.Identity and Parameters.User pair backward locates the original Add-MailboxPermission grant and bounds the exact dwell-time window.'
    ],
    commandTitle: 'Reconstruct Short-Lived FullAccess Grants via KQL',
    commandSample: 'let adds = OfficeActivity | where Operation == "Add-MailboxPermission" | project AddTime=TimeGenerated, Parameters, AddActor=UserId;\nOfficeActivity\n| where Operation == "Remove-MailboxPermission"\n| project RemTime=TimeGenerated, Parameters, RemActor=UserId, ClientIP\n| join kind=leftouter adds on Parameters\n| project AddTime, RemTime, RemActor, ClientIP, Parameters',
    commandOutputTitle: 'Sample Reconstructed Grant Window',
    commandOutputSample: 'AddTime              RemTime              RemActor                         ClientIP\n2026-12-09 23:12:04  2026-12-10 03:18:40  svc.mail@contoso-demo.invalid    198.51.100.141',
    triageSteps: [
      'Join Remove-MailboxPermission with Add-MailboxPermission events over the past 90 days to spot short-lived grants.',
      'Flag any Add-to-Remove span shorter than 24 hours on executive or finance mailboxes.',
      'Pull MailItemsAccessed and SearchQueryInitiatedExchange logs for the revoked trustee across that exact window.',
      'Investigate and contain both the acting admin account and the revoked trustee.'
    ],
    verificationChecklist: [
      'Add-to-Remove dwell-time window fully documented for legal/privacy scoping.',
      'Delegate access logs pulled across the entire exposure period.',
      'Acting admin credential and trustee account verified clean.'
    ],
    pitfalls: [
      'Joining only on raw Parameters strings can fail if parameter order shifts between cmdlet runs; normalize Identity and User keys during correlation.'
    ],
    faqs: [
      { q: 'Does Remove-MailboxPermission revoke cached Outlook access instantly?', a: 'Auto-mapping caches may linger briefly, though Exchange denies fresh access shortly after revocation.' },
      { q: 'Why remove FullAccess if attackers already stole credentials?', a: 'Removing short-lived delegation hides the link from static compliance reports during audits.' },
      { q: 'Does AuditVane retain deleted permission events?', a: 'Yes—loading the exported Purview UAL CSV shows every Add and Remove record regardless of current mailbox state.' }
    ]
  },
  {
    slug: 'new-transportrule-persistence-exchange-ual',
    layoutVariant: 'playbook',
    seoTitle: 'New-TransportRule Persistence in Exchange UAL',
    title: 'Detecting New-TransportRule Mail Hijacking Persistence in Exchange Online',
    description: 'Catch tenant-wide mail redirection, hidden BCC copies, and spam bypasses created via New-TransportRule in Microsoft Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-TransportRule persistence detection',
    mitreId: 'T1114',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'New-TransportRule creates tenant-level Exchange mail-flow rules executed before messages ever reach user inboxes. Attackers with Exchange admin rights abuse BlindCopyTo, RedirectMessageTo, SetSCL (-1), or DeleteMessage to siphon emails silently across departments while remaining completely invisible to Get-InboxRule inspections conducted on individual user mailboxes.',
    intro: [
      'Once threat actors compromise an Exchange Administrator role, inbox rules become obsolete. A single transport rule intercepts traffic across hundreds of mailboxes in transit—never appearing inside any employee’s Outlook settings.',
      'AuditVane flags New-TransportRule under AV-008 so responders catch tenant-wide BlindCopyTo siphoning, SCL spam bypasses, and invoice redirects immediately.'
    ],
    deepDive: [
      'Logged under RecordType 1 (ExchangeAdmin), New-TransportRule records rich Parameters detailing triggers (From, SentTo, SubjectOrBodyContainsWords) and actions (BlindCopyTo, RedirectMessageTo, SetSCL, DeleteMessage, StopRuleProcessing). Setting SetSCL to -1 bypasses Microsoft spam filtering entirely for attacker domains.'
    ],
    scenario: [
      'Using a stolen Exchange Admin session (mailadmin@contoso-demo.invalid) from 192.0.2.15, an attacker executes New-TransportRule named "Legacy-Journal-Fix" applying BlindCopyTo external drop mailbox "audit@external-demo.invalid" whenever SubjectOrBodyContainsWords matches "invoice" or "ACH"—exfiltrating company-wide billing mail for six days.'
    ],
    fieldTable: [
      ['Parameters.Name', 'Transport rule display label', 'Vague maintenance labels like "Fix" or "Relay"'],
      ['Parameters.BlindCopyTo', 'Hidden BCC copy destination', 'External domain or unapproved personal mailbox'],
      ['Parameters.RedirectMessageTo', 'Rewrites delivery destination', 'Redirects supplier replies to attacker inbox'],
      ['Parameters.SetSCL', 'Overrides spam confidence level', 'Value -1 completely bypasses spam filtering'],
      ['Parameters.DeleteMessage', 'Silently drops matching traffic', 'Suppresses vendor warnings or phishing alerts']
    ],
    comparisonTitle: 'Mailbox Inbox Rule vs. Tenant Transport Rule',
    comparisonHeaders: ['Characteristic', 'Inbox Rule', 'Transport Rule'],
    comparisonRows: [
      ['Scope', 'Single mailbox only', 'Entire Exchange Online organization'],
      ['Privilege Required', 'Standard user mailbox access', 'Exchange/Global Admin or Mail Flow RBAC'],
      ['Visible in Get-InboxRule', 'Yes (with -IncludeHidden)', 'No—requires Get-TransportRule']
    ],
    jsonTitle: 'Malicious New-TransportRule BlindCopyTo Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T04:19:08Z",\n  "Operation": "New-TransportRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "mailadmin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.15:60122",\n  "Parameters": [\n    { "Name": "Name", "Value": "Legacy-Journal-Fix" },\n    { "Name": "SubjectOrBodyContainsWords", "Value": "invoice;ACH" },\n    { "Name": "BlindCopyTo", "Value": "audit@external-demo.invalid" },\n    { "Name": "StopRuleProcessing", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice BlindCopyTo directs copies off-tenant while leaving original delivery intact so neither senders nor recipients notice interception.'
    ],
    commandTitle: 'Audit All Transport Rules and Remove Rogue Entries',
    commandSample: 'Get-TransportRule | Format-List Name, State, Priority, BlindCopyTo, RedirectMessageTo, DeleteMessage, SetSCL, Comments\n\n# After preserving export:\nDisable-TransportRule -Identity "Legacy-Journal-Fix" -Confirm:$false\nRemove-TransportRule -Identity "Legacy-Journal-Fix" -Confirm:$false',
    commandOutputTitle: 'Live Transport Rule Inspection Output',
    commandOutputSample: 'Name               : Legacy-Journal-Fix\nState              : Enabled\nBlindCopyTo        : {audit@external-demo.invalid}\nSetSCL             : ',
    triageSteps: [
      'Review every AV-008 alert for New-TransportRule containing BlindCopyTo, RedirectMessageTo, SetSCL=-1, or DeleteMessage.',
      'Export the full Get-TransportRule configuration to JSON for forensic preservation.',
      'Disable and remove confirmed malicious rules immediately after capturing timestamps.',
      'Use Message Trace scoped to the external drop address to quantify every exfiltrated message.'
    ],
    verificationChecklist: [
      'Full tenant transport rule table exported and peer-reviewed.',
      'External drop addresses traced to enumerate leaked email count.',
      'Admin account session revoked and RBAC memberships audited.'
    ],
    pitfalls: [
      'Checking only high-priority rules overlooks low-priority transport rules that still execute unless an earlier rule triggers StopRuleProcessing.'
    ],
    faqs: [
      { q: 'Does SetSCL -1 bypass Microsoft Defender anti-malware?', a: 'No, SCL -1 bypasses spam filtering, though malware scanning still evaluates attachments separately.' },
      { q: 'Can BlindCopyTo target an external domain?', a: 'Yes, transport rules can BCC external recipients unless blocked by outbound spam policy or RBAC guardrails.' },
      { q: 'Should I disable or delete rogue transport rules?', a: 'Export JSON first for evidence, then disable immediately and remove once confirmed unauthorized.' }
    ]
  },
  {
    slug: 'set-transportrule-modification-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Set-TransportRule Modification Audit Hunting',
    title: 'Hunting Silent Tampering via Set-TransportRule in Exchange Online Logs',
    description: 'Catch attackers weaponizing existing mail-flow rules using Set-TransportRule to inject external BCC copies, weaken SCL, or add exceptions.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-TransportRule audit hunting',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'Set-TransportRule alters an existing Exchange mail-flow rule without introducing a suspicious new rule name. Threat actors inject BlindCopyTo addresses, append ExceptIfSenderDomainIs exclusions, or lower SetSCL thresholds inside trusted legacy rules—evading alerts built solely for New-TransportRule. Diff current rule exports against historical baselines to spot changes.',
    intro: [
      'SOC teams often spot a newly created rule named "Rule1" quickly, yet miss an edit to a five-year-old "Corporate Disclaimer" rule that quietly starts BCCing billing emails externally.',
      'Monitoring Set-TransportRule catches in-place weaponization of trusted mail-flow infrastructure before weeks of messages leak.'
    ],
    deepDive: [
      'In RecordType 1 (ExchangeAdmin) UAL payloads, Set-TransportRule exposes only the parameters passed during the update—Identity plus changed attributes such as BlindCopyTo, ExceptIfFrom, or SetSCL. Tracking every modification against change-management tickets distinguishes legitimate updates from stealth hijacking.'
    ],
    scenario: [
      'A compromised admin session (exch.ops@contoso-demo.invalid) at 198.51.100.205 edits existing rule "Global Disclaimer" with Set-TransportRule to append SetSCL -1 and ExceptIfSubjectOrBodyContainsWords exclusions, allowing spoofed vendor phishing emails straight into user inboxes.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Existing transport rule modified', 'Legacy disclaimer, routing, or compliance rule'],
      ['Parameters.BlindCopyTo', 'Added or altered BCC targets', 'External mailbox appended to trusted rule'],
      ['Parameters.SetSCL', 'Modified spam confidence override', 'Changed to -1 to suppress filtering'],
      ['Parameters.ExceptIf*', 'Added rule bypass exceptions', 'Excludes phishing sender domains or words'],
      ['Parameters.State', 'Rule enable or disable state', 'Security rule quietly flipped to Disabled']
    ],
    comparisonTitle: 'Legitimate Mail-Flow Edit vs. Weaponized Rule Change',
    comparisonHeaders: ['Check', 'Authorized Change', 'Tampering Signature'],
    comparisonRows: [
      ['Change Ticket', 'Linked CAB ticket and peer approval', 'Absent; off-hours foreign IP'],
      ['Parameter Scope', 'Expected disclaimer text or domain edit', 'Adds BlindCopyTo, Redirect, or SetSCL -1'],
      ['Follow-Up Traffic', 'Normal baseline volume', 'External mail spike or phishing delivery']
    ],
    jsonTitle: 'Set-TransportRule Injecting Spam Bypass',
    jsonSample: '{\n  "CreationTime": "2026-12-11T22:11:50Z",\n  "Operation": "Set-TransportRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.205:55410",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Global Disclaimer" },\n    { "Name": "SetSCL", "Value": "-1" },\n    { "Name": "FromScope", "Value": "NotInOrganization" }\n  ]\n}',
    jsonWalkthrough: [
      'Pairing SetSCL -1 with FromScope NotInOrganization turns an ordinary disclaimer rule into a tenant-wide spam bypass for inbound phishing campaigns.'
    ],
    commandTitle: 'Hunt High-Risk Set-TransportRule Parameters in KQL',
    commandSample: 'OfficeActivity\n| where Operation == "Set-TransportRule"\n| where Parameters has_any ("BlindCopyTo", "RedirectMessageTo", "SetSCL", "Disabled", "ExceptIf")\n| project TimeGenerated, UserId, ClientIP, Parameters\n| sort by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Triage Output',
    commandOutputSample: 'TimeGenerated        UserId                         ClientIP        Parameters\n2026-12-11 22:11:50  exch.ops@contoso-demo.invalid  198.51.100.205  Identity=Global Disclaimer; SetSCL=-1; FromScope=NotInOrganization',
    triageSteps: [
      'Filter UAL records for Set-TransportRule changes containing redirection, BCC, SCL, or State parameters.',
      'Compare live Get-TransportRule settings against the last known-good Git or JSON baseline.',
      'Revert unauthorized parameter additions and inspect inbound/outbound Message Trace during the gap.',
      'Revoke compromised admin sessions and enforce PIM approval workflows for mail-flow edits.'
    ],
    verificationChecklist: [
      'Modified rule diffed line-by-line against clean baseline config.',
      'Inbound phishing or outbound BCC traffic scoped via Message Trace.',
      'Automated drift alerting scheduled for future Set-TransportRule edits.'
    ],
    pitfalls: [
      'Alerting only on BlindCopyTo misses Set-TransportRule updates that weaken anti-phishing rules by flipping State to Disabled or appending broad ExceptIf clauses.'
    ],
    faqs: [
      { q: 'Does Set-TransportRule show removed values?', a: 'No, it logs only the new parameters supplied in the command. Use config snapshots for exact diffs.' },
      { q: 'Can an existing disclaimer rule bypass spam filtering?', a: 'Yes, adding SetSCL -1 to any rule matching inbound traffic overrides spam scoring.' },
      { q: 'Which role allows running Set-TransportRule?', a: 'Exchange Administrator, Global Administrator, or custom RBAC roles holding Transport Rules.' }
    ]
  },
  {
    slug: 'remove-transportrule-defense-evasion-ual',
    layoutVariant: 'reference',
    seoTitle: 'Remove-TransportRule Defense Evasion Guide',
    title: 'Detecting Defense Evasion via Remove-TransportRule in Exchange Online',
    description: 'Spot threat actors deleting warning-banner, anti-spoof, or DLP transport rules via Remove-TransportRule in Purview UAL and recover rule intent.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Remove-TransportRule defense evasion',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Remove-TransportRule permanently deletes a tenant mail-flow rule. Attackers run it for two distinct motives: dismantling protective banners, quarantine rules, or blocklists prior to phishing delivery, or erasing malicious redirection rules during post-fraud cleanup. Capture Name/Identity from UAL and compare against exported rule backups immediately.',
    intro: [
      'Defensive mail-flow rules—external sender warning banners, executive impersonation blocks, and invoice-domain alerts—stand directly in the way of Business Email Compromise. Deleting them removes visual warnings employees trust.',
      'Equally common, attackers delete their own malicious BlindCopyTo rule at the end of a campaign so live Get-TransportRule snapshots appear completely benign.'
    ],
    deepDive: [
      'Exchange Online logs Remove-TransportRule under RecordType 1 (ExchangeAdmin) with Identity and optional Confirm flags. Because the removed rule body is not stored inside the deletion payload, maintaining daily JSON exports of Get-TransportRule is vital for rapid forensic reconstruction.'
    ],
    scenario: [
      'At 06:04 UTC, an attacker using a hijacked admin token (sec.exch@contoso-demo.invalid) from 203.0.113.177 executes Remove-TransportRule on "External-Sender-Banner" immediately prior to launching spoofed CEO gift-card lures from lookalike domains.'
    ],
    fieldTable: [
      ['Operation', 'Permanent transport rule deletion', 'Remove-TransportRule on security or unknown rule'],
      ['Parameters.Identity', 'Name or GUID of removed rule', 'Banner, Anti-Spoof, DLP, or unrecognized rule name'],
      ['UserId', 'Admin executing deletion', 'Service or admin account acting off-hours'],
      ['ClientIP', 'IP source of deletion call', 'Non-corporate IP or automation host'],
      ['ResultStatus', 'Execution outcome', 'Succeeded without matching change record']
    ],
    comparisonTitle: 'Two Threat Scenarios Behind Remove-TransportRule',
    comparisonHeaders: ['Motive', 'Rule Type Deleted', 'Downstream Log Clue'],
    comparisonRows: [
      ['Defense Evasion', 'Warning banners or blocklists', 'Spike in spoofed inbound phishing emails'],
      ['Cleanup / Cover-Up', 'Attacker BlindCopyTo rule', 'Preceded by prior New-TransportRule from same IP'],
      ['Normal Decommission', 'Retired legacy routing rule', 'Matches CAB ticket and backup archive']
    ],
    jsonTitle: 'Remove-TransportRule Security Banner Deletion',
    jsonSample: '{\n  "CreationTime": "2026-12-12T06:04:19Z",\n  "Operation": "Remove-TransportRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "sec.exch@contoso-demo.invalid",\n  "ClientIP": "203.0.113.177:51882",\n  "ResultStatus": "Succeeded",\n  "Parameters": [\n    { "Name": "Identity", "Value": "External-Sender-Banner" }\n  ]\n}',
    jsonWalkthrough: [
      'Deleting a defensive rule removes tenant guardrails immediately with zero user notification, making real-time UAL alerting essential.'
    ],
    commandTitle: 'Detect Deletions and Back Up Exchange Transport Rules',
    commandSample: 'OfficeActivity\n| where Operation == "Remove-TransportRule"\n| project TimeGenerated, UserId, ClientIP, ResultStatus, Parameters\n| sort by TimeGenerated desc\n\n# Daily defensive backup:\nGet-TransportRule | ConvertTo-Json -Depth 6 | Out-File "transport-rules-backup.json"',
    commandOutputTitle: 'Sample KQL Deletion Event',
    commandOutputSample: 'TimeGenerated        UserId                         ClientIP        ResultStatus  Parameters\n2026-12-12 06:04:19  sec.exch@contoso-demo.invalid  203.0.113.177   Succeeded     Identity=External-Sender-Banner',
    triageSteps: [
      'Verify every Remove-TransportRule hit against scheduled maintenance and change approvals.',
      'Check prior UAL history for the deleted Identity to distinguish protective rules from attacker cleanup.',
      'Restore missing defensive rules from version-controlled JSON backups immediately.',
      'Scan Message Trace between deletion and restoration to catch missed phishing or leaks.'
    ],
    verificationChecklist: [
      'Missing protective transport rules rebuilt and tested.',
      'Exposure interval scanned in Message Trace for spoofed messages.',
      'Compromised admin role revoked and MFA verified.'
    ],
    pitfalls: [
      'Skipping routine Get-TransportRule backups makes recovering exact complex regex or disclaimer conditions painful after deletion.'
    ],
    faqs: [
      { q: 'Is there a Recycle Bin for deleted transport rules?', a: 'No. Exchange Online permanently deletes transport rules upon Remove-TransportRule unless backed up externally.' },
      { q: 'How quickly does rule deletion take effect?', a: 'Mail-flow changes typically propagate across Exchange Online within minutes.' },
      { q: 'Does Disable-TransportRule fire the same audit name?', a: 'No. Disabling logs Disable-TransportRule, leaving the rule body inspectable.' }
    ]
  },
  {
    slug: 'new-outboundconnector-mail-relay-exfiltration',
    layoutVariant: 'playbook',
    seoTitle: 'New-OutboundConnector Relay Exfiltration Guide',
    title: 'Detecting Rogue Mail Relay Exfiltration via New-OutboundConnector in UAL',
    description: 'Spot threat actors routing corporate emails through rogue smart hosts with New-OutboundConnector in Exchange Online audit logs and lock down relay paths.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-OutboundConnector exfiltration relay',
    mitreId: 'T1048',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'New-OutboundConnector defines custom SMTP routing paths sending Exchange Online traffic to specified smart hosts or partner domains. Compromised Exchange admins can abuse SmartHosts, RecipientDomains, and ConnectorType settings to funnel outbound mail through attacker-controlled relay servers for interception, modification, or silent archiving while bypassing standard outbound forwarding blocks.',
    intro: [
      'Even after organizations block external auto-forwarding via Remote Domain and Outbound Spam policies, Exchange Online connectors remain a powerful alternate egress channel. A rogue outbound connector intercepts traffic at the SMTP routing layer.',
      'Monitoring New-OutboundConnector and Set-OutboundConnector closes this gap by flagging unapproved smart hosts or domain overrides the instant they appear.'
    ],
    deepDive: [
      'Recorded under RecordType 1 (ExchangeAdmin), New-OutboundConnector captures SmartHosts (IP or FQDN relays), RecipientDomains (including wildcard "*"), TlsSettings, and RouteAllMessagesViaOnPremises. Pair connector hunts with transport rules using RouteMessageOutboundConnector to detect selective redirection.'
    ],
    scenario: [
      'A threat actor holding stolen Exchange Admin rights (hybrid.admin@contoso-demo.invalid) executes New-OutboundConnector from 198.51.100.160 pointing RecipientDomains "partner-bank.invalid" to attacker smart host "relay.demo-drop.invalid" with TlsSettings set to Opportunistic, capturing payment emails mid-transit.'
    ],
    fieldTable: [
      ['Parameters.Name', 'Connector identifier string', 'Generic names like "HybridFix" or "BackupRelay"'],
      ['Parameters.SmartHosts', 'Destination SMTP relay IP or FQDN', 'Unrecognized VPS IP or newly registered domain'],
      ['Parameters.RecipientDomains', 'Target domains routed via relay', 'Wildcard "*" or high-value partner/bank domain'],
      ['Parameters.TlsSettings', 'Enforced transport encryption', 'Downgraded to Opportunistic or omitted cert check'],
      ['Parameters.ConnectorType', 'Intended partner direction', 'OnPremises or Partner without matching architecture']
    ],
    comparisonTitle: 'Auto-Forwarding vs. Rogue Outbound Connector',
    comparisonHeaders: ['Dimension', 'Mailbox Auto-Forwarding', 'Outbound Connector Relay'],
    comparisonRows: [
      ['Blocked by Default Policy', 'Yes (AutoForwardingMode = Off)', 'No—requires RBAC controls'],
      ['Visibility', 'Seen on mailbox properties', 'Hidden inside mail-flow connectors'],
      ['Interception Risk', 'Sends duplicate copies externally', 'Enables full MITM transit capture or tampering']
    ],
    jsonTitle: 'Rogue New-OutboundConnector AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-12T18:55:02Z",\n  "Operation": "New-OutboundConnector",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "hybrid.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.160:44918",\n  "Parameters": [\n    { "Name": "Name", "Value": "PartnerRelay01" },\n    { "Name": "ConnectorType", "Value": "Partner" },\n    { "Name": "RecipientDomains", "Value": "partner-bank.invalid" },\n    { "Name": "SmartHosts", "Value": "relay.demo-drop.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Routing a single high-value partner domain through an unknown FQDN smart host intercepts supplier correspondence cleanly without touching user inbox rules.'
    ],
    commandTitle: 'Hunt Rogue Outbound Connectors via PowerShell and KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("New-OutboundConnector", "Set-OutboundConnector")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-OutboundConnector | Format-List Name, Enabled, ConnectorType, SmartHosts, RecipientDomains, TlsSettings, IsTransportRuleScoped',
    commandOutputTitle: 'Sample Live Outbound Connector Audit',
    commandOutputSample: 'Name                  : PartnerRelay01\nEnabled               : True\nConnectorType         : Partner\nSmartHosts            : {relay.demo-drop.invalid}\nRecipientDomains      : {partner-bank.invalid}',
    triageSteps: [
      'Enumerate every enabled outbound connector and validate each SmartHosts entry against approved infrastructure.',
      'Check Get-TransportRule for RouteMessageOutboundConnector references steering traffic into connectors.',
      'Disable and delete unapproved connectors after exporting JSON configuration.',
      'Run Message Trace for messages delivered via the rogue connector ToIP or partner domain.'
    ],
    verificationChecklist: [
      'All live SmartHosts verified owned by the org or contracted email gateway.',
      'No transport rules reference removed connector names.',
      'Outbound traffic logs scoped for every message exposed during relay uptime.'
    ],
    pitfalls: [
      'Only checking New-OutboundConnector ignores Set-OutboundConnector edits that quietly swap SmartHosts inside an approved existing hybrid connector.'
    ],
    faqs: [
      { q: 'Does Exchange Online outbound spam policy block connectors?', a: 'No, outbound spam forwarding controls govern mailbox forwarding rather than admin-created connectors.' },
      { q: 'What is a safe TlsSettings value for partner relays?', a: 'DomainValidation with a pinned trusted certificate prevents relay interception.' },
      { q: 'Can attackers route mail without setting RecipientDomains?', a: 'Yes, combining IsTransportRuleScoped with a transport rule selectively routes matching emails into the connector.' }
    ]
  },
  {
    slug: 'set-inboundconnector-phishing-bypass-ual',
    layoutVariant: 'hunting',
    seoTitle: 'Set-InboundConnector Phishing Bypass Audit',
    title: 'Investigating Set-InboundConnector Phishing Bypass Tampering in Exchange',
    description: 'Catch threat actors altering inbound mail connectors with Set-InboundConnector to whitelist spoofed IPs, relax TLS checks, or skip spam filtering.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-InboundConnector phishing bypass',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Set-InboundConnector modifies how Exchange Online trusts incoming SMTP relays from partners or on-premises servers. Attackers abuse SenderIPAddresses, SenderDomains, RestrictDomainsToIPAddresses, and EFSkipLastIP parameters to inject spoofed phishing mail appearing as trusted internal traffic—weakening SPF/DMARC enforcement and bypassing perimeter email security gateways across the tenant.',
    intro: [
      'Many organizations route inbound mail through a Secure Email Gateway (SEG) connected via an Exchange Inbound Connector. That trusted bridge becomes a dangerous blind spot if an attacker adds their own sending IP.',
      'Tracking Set-InboundConnector prevents attackers from sneaking direct-to-Exchange spoofed mail past authentication checks and gateway filters.'
    ],
    deepDive: [
      'Under RecordType 1 (ExchangeAdmin), Set-InboundConnector records updates to SenderIPAddresses, TlsSenderCertificateName, RestrictDomainsToIPAddresses, and TreatMessagesAsInternal. Expanding SenderIPAddresses to a broad CIDR block or disabling IP restrictions lets unauthorized relays masquerade as corporate mail flow.'
    ],
    scenario: [
      'Compromised admin credentials (gateway.admin@contoso-demo.invalid) from 192.0.2.199 run Set-InboundConnector on "SEG-Inbound", appending 192.0.2.200/32 to SenderIPAddresses while flipping RestrictDomainsToIPAddresses to False—letting external BEC lures pass into Exchange marked as trusted gateway mail.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Modified inbound connector name', 'Primary hybrid or SEG inbound connector'],
      ['Parameters.SenderIPAddresses', 'Trusted relay source IP list', 'Unapproved VPS IPs or overly broad /8 CIDR'],
      ['Parameters.RestrictDomainsToIPAddresses', 'Binds sender domain to IPs', 'Flipped to False weakening trust validation'],
      ['Parameters.TreatMessagesAsInternal', 'Marks external mail internal', 'Set True on partner connector for spoofing'],
      ['Parameters.TlsSenderCertificateName', 'Pinned sender TLS cert subject', 'Cleared or wildcarded to *.invalid']
    ],
    comparisonTitle: 'Hardened Gateway Connector vs. Weakened Connector',
    comparisonHeaders: ['Setting', 'Hardened Baseline', 'Compromised State'],
    comparisonRows: [
      ['SenderIPAddresses', 'Exact documented SEG/on-prem IPs', 'Extra VPS IPs or wide CIDR ranges'],
      ['RestrictDomainsToIPAddresses', 'True for strict domain binding', 'False allowing arbitrary domains'],
      ['TlsSenderCertificateName', 'Specific verified gateway FQDN', 'Blank or replaced with wildcard']
    ],
    jsonTitle: 'Set-InboundConnector Adding Rogue Sender IP',
    jsonSample: '{\n  "CreationTime": "2026-12-13T08:11:27Z",\n  "Operation": "Set-InboundConnector",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "gateway.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.199:50981",\n  "Parameters": [\n    { "Name": "Identity", "Value": "SEG-Inbound" },\n    { "Name": "SenderIPAddresses", "Value": "198.51.100.10,192.0.2.200" },\n    { "Name": "RestrictDomainsToIPAddresses", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'A single extra IP inside SenderIPAddresses grants attacker servers the same Exchange trust posture as your production email security gateway.'
    ],
    commandTitle: 'Audit Inbound Connector Trust Boundaries',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-InboundConnector", "New-InboundConnector")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-InboundConnector | Format-List Name, Enabled, ConnectorType, SenderIPAddresses, SenderDomains, RestrictDomainsToIPAddresses, TlsSenderCertificateName',
    commandOutputTitle: 'Sample Connector Audit Verification',
    commandOutputSample: 'Name                         : SEG-Inbound\nSenderIPAddresses            : {198.51.100.10, 192.0.2.200}\nRestrictDomainsToIPAddresses : False',
    triageSteps: [
      'Validate every IP and CIDR block inside Get-InboundConnector against official gateway vendor ranges.',
      'Confirm RestrictDomainsToIPAddresses remains True where supported and verify TLS certificate subjects.',
      'Remove unauthorized IPs immediately and search Message Trace by FromIP for spoofed deliveries.',
      'Reset the modifying admin account credentials and verify RBAC assignments.'
    ],
    verificationChecklist: [
      'All connector SenderIPAddresses match approved infrastructure lists.',
      'Message Trace queried for every message originating from rogue FromIP.',
      'Inbound mail-flow tested cleanly after restoring strict settings.'
    ],
    pitfalls: [
      'Leaving an unverified Partner connector enabled with wildcard SenderDomains "*" allows third-party SMTP relays to bypass expected authentication checks.'
    ],
    faqs: [
      { q: 'Can inbound connectors enable direct-send spoofing?', a: 'Weakened IP lists or TreatMessagesAsInternal=True let rogue relays impersonate internal domains directly.' },
      { q: 'Does SPF protect against trusted connector tampering?', a: 'No, misconfigured connectors explicitly override normal routing trust assumptions.' },
      { q: 'What event catches brand-new connectors?', a: 'Monitor New-InboundConnector alongside Set-InboundConnector for complete coverage.' }
    ]
  },
  {
    slug: 'set-casmailbox-legacy-protocol-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Set-CASMailbox Legacy Protocol Audit Hunting',
    title: 'Hunting Legacy Protocol Re-Enabling via Set-CASMailbox in Exchange Logs',
    description: 'Detect attackers toggling IMAP, POP3, SMTP AUTH, or ActiveSync back on using Set-CASMailbox in Purview UAL to establish legacy mail access.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-CASMailbox legacy protocol audit',
    mitreId: 'T1562',
    relatedRules: ['AV-002', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'Set-CASMailbox toggles client access protocols—including IMAP, POP3, EWS, ActiveSync, and SMTP AUTH—on individual Exchange Online mailboxes. When an organization disables legacy auth tenant-wide, compromised admins run Set-CASMailbox with SmtpClientAuthenticationDisabled set to False or ImapEnabled set to True to carve per-mailbox bypasses for persistent credential replay and mail scraping.',
    intro: [
      'Security teams rightly celebrate disabling SMTP AUTH and IMAP at the organization level. Yet per-mailbox overrides via Set-CASMailbox can silently punch exceptions straight through those baselines for targeted accounts.',
      'Monitoring Set-CASMailbox connects Exchange admin tampering directly to AuditVane rule AV-002 legacy-protocol sign-in detections.'
    ],
    deepDive: [
      'Recorded under ExchangeAdmin (RecordType 1), Set-CASMailbox logs Identity alongside toggled flags such as ImapEnabled, PopEnabled, SmtpClientAuthenticationDisabled, ActiveSyncEnabled, and EwsEnabled. A single False override on SmtpClientAuthenticationDisabled lets phishing scripts relay spam or invoice lures using stolen passwords.'
    ],
    scenario: [
      'Following a helpdesk compromise, 203.0.113.214 invokes Set-CASMailbox on billing@contoso-demo.invalid setting SmtpClientAuthenticationDisabled to False and ImapEnabled to True. Four minutes later, AV-002 catches IMAP4 mail synchronization from a separate overseas IP.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Mailbox receiving protocol override', 'Shared billing, finance, or dormant service mailbox'],
      ['Parameters.SmtpClientAuthenticationDisabled', 'Per-mailbox SMTP AUTH toggle', 'Set to False enabling Authenticated SMTP sends'],
      ['Parameters.ImapEnabled', 'Controls IMAP4 client access', 'Flipped to True against tenant hardening baseline'],
      ['Parameters.PopEnabled', 'Controls POP3 bulk retrieval', 'Enabled on non-legacy user mailbox'],
      ['Parameters.EwsEnabled', 'Controls Exchange Web Services API', 'Re-enabled prior to automated mail scraping']
    ],
    comparisonTitle: 'Hardened CAS Baseline vs. Attacker Override',
    comparisonHeaders: ['Protocol Flag', 'Secure Default', 'Tampered Override'],
    comparisonRows: [
      ['SmtpClientAuthenticationDisabled', 'True (disabled)', 'False (per-mailbox exception)'],
      ['ImapEnabled / PopEnabled', 'False', 'True for credential spraying or sync'],
      ['EwsEnabled', 'Restricted to approved apps', 'Enabled unexpectedly for scripting']
    ],
    jsonTitle: 'Set-CASMailbox Re-Enabling SMTP AUTH and IMAP',
    jsonSample: '{\n  "CreationTime": "2026-12-13T17:42:10Z",\n  "Operation": "Set-CASMailbox",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "desk.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.214:54009",\n  "Parameters": [\n    { "Name": "Identity", "Value": "billing@contoso-demo.invalid" },\n    { "Name": "SmtpClientAuthenticationDisabled", "Value": "False" },\n    { "Name": "ImapEnabled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Flipping SmtpClientAuthenticationDisabled to False overrides tenant-wide SMTP blocks specifically for billing@contoso-demo.invalid, creating a quiet relay foothold.'
    ],
    commandTitle: 'Hunt Protocol Re-Enabling and Verify Mailbox Defaults',
    commandSample: 'OfficeActivity\n| where Operation == "Set-CASMailbox"\n| where Parameters has_any ("ImapEnabled", "PopEnabled", "SmtpClientAuthenticationDisabled", "EwsEnabled")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-CASMailbox -Identity "billing@contoso-demo.invalid" | Format-List ImapEnabled, PopEnabled, SmtpClientAuthenticationDisabled, ActiveSyncEnabled, EwsEnabled',
    commandOutputTitle: 'Live CASMailbox Protocol Audit Output',
    commandOutputSample: 'ImapEnabled                      : True\nPopEnabled                       : False\nSmtpClientAuthenticationDisabled : False\nEwsEnabled                       : True',
    triageSteps: [
      'Filter UAL telemetry for Set-CASMailbox flipping legacy protocols to enabled states.',
      'Correlate modified mailboxes with SigninLogs ClientAppUsed values via AuditVane rule AV-002.',
      'Revert unauthorized overrides back to disabled and enforce Conditional Access legacy-auth blocking.',
      'Investigate the acting admin identity for unauthorized credential or session reuse.'
    ],
    verificationChecklist: [
      'IMAP, POP3, and SMTP AUTH disabled on affected mailboxes.',
      'SigninLogs verified free of legacy protocol logins post-remediation.',
      'Tenant Conditional Access policy confirmed blocking legacy auth globally.'
    ],
    pitfalls: [
      'Checking only Entra Conditional Access policies misses mailboxes granted explicit exclusion groups alongside Set-CASMailbox overrides.'
    ],
    faqs: [
      { q: 'Does Set-CASMailbox override tenant SMTP AUTH disabled?', a: 'Yes, setting SmtpClientAuthenticationDisabled to False creates an explicit per-mailbox exception.' },
      { q: 'Is Set-CASMailbox noisy in large tenants?', a: 'Yes for mobile device setup; filter specifically for IMAP, POP, EWS, and SMTP AUTH flags.' },
      { q: 'Should service printers use SMTP AUTH?', a: 'Prefer OAuth/Direct Send/relay connectors with locked IPs rather than mailbox SMTP AUTH.' }
    ]
  },
  {
    slug: 'set-organizationconfig-exchange-audit-tampering',
    layoutVariant: 'reference',
    seoTitle: 'Set-OrganizationConfig Audit Tampering Guide',
    title: 'Detecting Tenant-Wide Tampering via Set-OrganizationConfig in Exchange',
    description: 'Identify critical organization-level Exchange changes via Set-OrganizationConfig including AuditDisabled, DefaultAuditSet, and protocol weakens.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-OrganizationConfig audit tampering',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Set-OrganizationConfig alters global Exchange Online settings affecting every mailbox simultaneously. Threat actors holding Global or Exchange Administrator privileges abuse AuditDisabled, DefaultAuditSet, EwsEnabled, or SendFromAliasEnabled to blind forensic telemetry, reopen legacy access, or widen spoofing surfaces tenant-wide—making every invocation a high-priority alert mapped to AV-012.',
    intro: [
      'Single-mailbox tampering demands repetition; Set-OrganizationConfig changes the rules for the entire company in a single cmdlet. Turning off mailbox auditing globally blinds incident responders across thousands of accounts simultaneously.',
      'Because legitimate admins execute Set-OrganizationConfig rarely, alerting on every invocation delivers strong signal-to-noise ratio.'
    ],
    deepDive: [
      'Logged as ExchangeAdmin (RecordType 1), Set-OrganizationConfig writes only modified parameters inside AuditData.Parameters. Watch intently for AuditDisabled=True, EwsEnabled=True, OAuth2ClientProfileEnabled=False, or removal of critical actions from DefaultAuditSet.'
    ],
    scenario: [
      'At 02:14 UTC, a hijacked Global Admin token (global.adm@contoso-demo.invalid) from 198.51.100.233 executes Set-OrganizationConfig setting AuditDisabled to True—halting default mailbox auditing across 3,500 users immediately before coordinated BEC wire requests begin.'
    ],
    fieldTable: [
      ['Parameters.AuditDisabled', 'Global mailbox auditing kill switch', 'Value True disables default mailbox auditing'],
      ['Parameters.DefaultAuditSet', 'Baseline audited mailbox actions', 'Drops Send, MoveToDeletedItems, or HardDelete'],
      ['Parameters.EwsEnabled', 'Org-wide EWS API toggle', 'Enabled unexpectedly for mass collection'],
      ['Parameters.OAuth2ClientProfileEnabled', 'Modern Auth toggle for Exchange', 'Flipped False forcing legacy auth downgrade'],
      ['Parameters.SendFromAliasEnabled', 'Allows sending from proxy aliases', 'Changed unexpectedly prior to phishing lures']
    ],
    comparisonTitle: 'Key Set-OrganizationConfig Risk Flags',
    comparisonHeaders: ['Parameter', 'Safe Posture', 'Tampered Impact'],
    comparisonRows: [
      ['AuditDisabled', 'False', 'Creates tenant-wide mailbox forensic blind spot'],
      ['OAuth2ClientProfileEnabled', 'True', 'Weakens modern auth enforcement'],
      ['EwsEnabled', 'Restricted / intentional', 'Opens scripted API scraping globally']
    ],
    jsonTitle: 'Set-OrganizationConfig Disabling Tenant Mailbox Auditing',
    jsonSample: '{\n  "CreationTime": "2026-12-14T02:14:55Z",\n  "Operation": "Set-OrganizationConfig",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "global.adm@contoso-demo.invalid",\n  "ClientIP": "198.51.100.233:48120",\n  "Parameters": [\n    { "Name": "AuditDisabled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice the tiny payload: a single AuditDisabled=True parameter instantly strips forensic visibility across the Exchange organization unless flagged by AV-012.'
    ],
    commandTitle: 'Alert on Set-OrganizationConfig and Verify Audit Status',
    commandSample: 'OfficeActivity\n| where Operation == "Set-OrganizationConfig"\n| project TimeGenerated, UserId, ClientIP, Parameters\n| sort by TimeGenerated desc\n\nGet-OrganizationConfig | Format-List AuditDisabled, DefaultAuditSet, EwsEnabled, OAuth2ClientProfileEnabled, SendFromAliasEnabled',
    commandOutputTitle: 'Live Organization Config Check',
    commandOutputSample: 'AuditDisabled              : True\nDefaultAuditSet            : {Admin, Delegate, Owner}\nOAuth2ClientProfileEnabled : True',
    triageSteps: [
      'Treat every Set-OrganizationConfig event without a documented change ticket as Severity High/Critical.',
      'Immediately revert AuditDisabled to False and restore any stripped DefaultAuditSet flags.',
      'Inspect all mailboxes for subsequent unlogged tampering or permission changes during the gap.',
      'Lock down the acting admin account, rotate secrets, and investigate Entra sign-in history.'
    ],
    verificationChecklist: [
      'AuditDisabled verified False across Get-OrganizationConfig.',
      'Gap window documented accurately in forensic findings.',
      'All Exchange Admin and Global Admin memberships reviewed.'
    ],
    pitfalls: [
      'Even after restoring AuditDisabled to False, events suppressed during the disabled interval are gone forever—compensate using Message Trace and SigninLogs.'
    ],
    faqs: [
      { q: 'Does disabling AuditDisabled stop Purview admin audit logs?', a: 'No, ExchangeAdmin cmdlets still log, though individual mailbox item actions stop recording.' },
      { q: 'How often should Set-OrganizationConfig run normally?', a: 'Only during planned architectural changes, making alerts extremely low-noise.' },
      { q: 'Does AuditVane flag AuditDisabled automatically?', a: 'Yes, log-tampering events map under rule AV-012 for rapid SOC escalation.' }
    ]
  },
  {
    slug: 'set-owamailboxpolicy-weakening-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Set-OwaMailboxPolicy Weakening Audit Guide',
    title: 'Detecting OWA Security Weakening via Set-OwaMailboxPolicy in Exchange',
    description: 'Audit Set-OwaMailboxPolicy changes in Exchange Online to catch attackers relaxing attachment download blocks, offline access, or session controls.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-OwaMailboxPolicy audit logs',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'Set-OwaMailboxPolicy modifies Outlook on the Web access controls such as direct attachment downloads, offline caching, and Conditional Access enforcement flags. Threat actors with Exchange admin rights relax these policies on targeted or default profiles to pull sensitive attachments directly from unmanaged browsers or bypass corporate data-protection boundaries.',
    intro: [
      'Enterprises rely on OWA mailbox policies to prevent sensitive documents from being saved onto unmanaged personal or remote browsers. Weakening a single flag removes that frictionless browser guardrail silently.',
      'Auditing Set-OwaMailboxPolicy reveals policy drift before mass attachment downloads leak confidential financial or legal files.'
    ],
    deepDive: [
      'Emitted under RecordType 1 (ExchangeAdmin), Set-OwaMailboxPolicy captures Identity alongside altered properties like DirectFileAccessOnPublicComputersEnabled, DirectFileAccessOnPrivateComputersEnabled, ClassicAttachmentsEnabled, and ConditionalAccessFeatures. Pair policy changes with FileDownloaded and MailItemsAccessed spikes.'
    ],
    scenario: [
      'Using a stolen Exchange Admin account (exch.mgr@contoso-demo.invalid) from 192.0.2.91, an attacker runs Set-OwaMailboxPolicy on "OwaMailboxPolicy-Restricted", flipping DirectFileAccessOnPublicComputersEnabled to True so an unmanaged browser session can download tax attachments locally.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'OWA policy object altered', 'Default or Restricted executive OWA policy'],
      ['DirectFileAccessOnPublicComputersEnabled', 'Allows downloads on public PCs', 'Changed from False to True'],
      ['DirectFileAccessOnPrivateComputersEnabled', 'Allows downloads on unmanaged PCs', 'Relaxed prior to attachment collection'],
      ['Parameters.ConditionalAccessFeatures', 'Browser session restriction mode', 'Set to Off disabling view-only enforcement'],
      ['Parameters.OfflineEnabledOn', 'Permits OWA offline local caching', 'Expanded unexpectedly to unmanaged devices']
    ],
    comparisonTitle: 'Restricted OWA Policy vs. Weakened Exfiltration Policy',
    comparisonHeaders: ['Policy Control', 'Restricted Baseline', 'Weakened State'],
    comparisonRows: [
      ['DirectFileAccessOnPublicComputers', 'False (web preview only)', 'True (local download allowed)'],
      ['ConditionalAccessFeatures', 'ReadOnly / Restricted mode', 'Off / Unrestricted browser access'],
      ['AllowedFileTypes', 'Minimal safe extensions', 'Expanded to archives or executables']
    ],
    jsonTitle: 'Set-OwaMailboxPolicy Relaxing Attachment Downloads',
    jsonSample: '{\n  "CreationTime": "2026-12-14T19:03:41Z",\n  "Operation": "Set-OwaMailboxPolicy",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.mgr@contoso-demo.invalid",\n  "ClientIP": "192.0.2.91:57310",\n  "Parameters": [\n    { "Name": "Identity", "Value": "OwaMailboxPolicy-Restricted" },\n    { "Name": "DirectFileAccessOnPublicComputersEnabled", "Value": "True" },\n    { "Name": "ConditionalAccessFeatures", "Value": "Off" }\n  ]\n}',
    jsonWalkthrough: [
      'Combining DirectFileAccessOnPublicComputersEnabled=True with ConditionalAccessFeatures=Off strips session-download barriers in seconds for every mailbox assigned that policy.'
    ],
    commandTitle: 'Audit OWA Mailbox Policy Changes and Current Settings',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-OwaMailboxPolicy", "New-OwaMailboxPolicy")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-OwaMailboxPolicy | Format-List Name, DirectFileAccessOnPublicComputersEnabled, DirectFileAccessOnPrivateComputersEnabled, ConditionalAccessFeatures',
    commandOutputTitle: 'Live OWA Policy Review Output',
    commandOutputSample: 'Name                                     : OwaMailboxPolicy-Restricted\nDirectFileAccessOnPublicComputersEnabled : True\nConditionalAccessFeatures                : Off',
    triageSteps: [
      'Review Set-OwaMailboxPolicy changes for relaxed file access, offline sync, or Conditional Access flags.',
      'Check Get-CASMailbox -Filter to list every user currently assigned the modified policy.',
      'Restore baseline view-only restrictions and verify session download controls via Entra CA.',
      'Audit MailItemsAccessed and browser downloads during the weakened window.'
    ],
    verificationChecklist: [
      'Unauthorized OWA policy flags reverted to approved baseline.',
      'Assigned user list audited for anomalous unmanaged browser sign-ins.',
      'Change-control ticket verified or incident escalation filed.'
    ],
    pitfalls: [
      'Attackers can alternatively create a permissive New-OwaMailboxPolicy and assign it to one target mailbox via Set-CASMailbox -OwaMailboxPolicy.'
    ],
    faqs: [
      { q: 'Does Set-OwaMailboxPolicy affect Outlook Desktop?', a: 'No, it controls Outlook on the Web behavior; desktop restrictions require Intune or Conditional Access.' },
      { q: 'Why watch ConditionalAccessFeatures specifically?', a: 'Setting it to Off disables browser-enforced download blocking tied to Entra Conditional Access.' },
      { q: 'Are OWA policy edits logged under RecordType 1?', a: 'Yes, all OWA policy cmdlets emit ExchangeAdmin RecordType 1 entries.' }
    ]
  },
  {
    slug: 'set-antiphishpolicy-tampering-exchange-ual',
    layoutVariant: 'playbook',
    seoTitle: 'Set-AntiPhishPolicy Tampering Detection Guide',
    title: 'Detecting Anti-Phishing Policy Tampering via Set-AntiPhishPolicy in UAL',
    description: 'Catch threat actors disabling impersonation protection, spoofing checks, or adding exclusions with Set-AntiPhishPolicy in Exchange Online logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-AntiPhishPolicy tampering detection',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Set-AntiPhishPolicy configures Defender for Office 365 impersonation, mailbox intelligence, and spoof intelligence controls. Compromised security or Exchange admins run it to disable executive impersonation checks, lower PhishThresholdLevel, or whitelist attacker domains via ExcludedDomains—opening the door for targeted CEO fraud and lookalike-domain BEC campaigns.',
    intro: [
      'Before launching a high-value executive impersonation attack, sophisticated threat actors inspect Defender anti-phishing settings when holding elevated access. Disabling targeted-user protection turns off the exact safety net built to stop lookalike CEO emails.',
      'Monitoring Set-AntiPhishPolicy detects security weakening immediately—well before spoofed invoices reach Accounts Payable.'
    ],
    deepDive: [
      'Under RecordType 1 (ExchangeAdmin), Set-AntiPhishPolicy records altered attributes such as EnableTargetedUserProtection, EnableTargetedDomainsProtection, EnableSpoofIntelligence, PhishThresholdLevel, ExcludedSenders, and ExcludedDomains. Always monitor Companion cmdlet Set-AntiPhishRule for broad scope exemptions too.'
    ],
    scenario: [
      'At 05:31 UTC, a compromised security admin session (sec.admin@contoso-demo.invalid) from 198.51.100.190 calls Set-AntiPhishPolicy appending "contoso-pay-demo.invalid" to ExcludedDomains and disabling EnableFirstContactSafetyTips, letting lookalike vendor lures bypass impersonation banners.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Anti-phish policy object modified', 'Office365 AntiPhish Default or strict executive policy'],
      ['EnableTargetedUserProtection', 'VIP impersonation check switch', 'Flipped from True to False'],
      ['EnableSpoofIntelligence', 'Sender spoof evaluation flag', 'Disabled allowing spoofed internal From headers'],
      ['Parameters.ExcludedDomains', 'Domains skipped by impersonation', 'Lookalike partner or newly registered domains'],
      ['Parameters.PhishThresholdLevel', 'Aggressiveness scale (1–4)', 'Lowered from 3/4 back to 1 (Standard)']
    ],
    comparisonTitle: 'Hardened Anti-Phish Policy vs. Weakened Settings',
    comparisonHeaders: ['Control', 'Recommended Baseline', 'Tampered Indicator'],
    comparisonRows: [
      ['EnableTargetedUserProtection', 'True with Quarantine/Move', 'False or set to NoAction'],
      ['EnableFirstContactSafetyTips', 'True', 'False hiding new-sender banners'],
      ['ExcludedDomains', 'Minimal verified partner list', 'Unfamiliar lookalike domains inserted']
    ],
    jsonTitle: 'Set-AntiPhishPolicy Adding Lookalike Exclusion',
    jsonSample: '{\n  "CreationTime": "2026-12-15T05:31:09Z",\n  "Operation": "Set-AntiPhishPolicy",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "sec.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.190:52318",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Executive-Strict" },\n    { "Name": "EnableFirstContactSafetyTips", "Value": "False" },\n    { "Name": "ExcludedDomains", "Value": "contoso-pay-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Appending an attacker lookalike domain to ExcludedDomains while clearing first-contact safety tips removes both automated blocking and human visual cues.'
    ],
    commandTitle: 'Audit Set-AntiPhishPolicy Changes and Inspect Exclusions',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-AntiPhishPolicy", "Set-AntiPhishRule")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-AntiPhishPolicy | Format-List Name, EnableTargetedUserProtection, EnableSpoofIntelligence, EnableFirstContactSafetyTips, PhishThresholdLevel, ExcludedDomains, ExcludedSenders',
    commandOutputTitle: 'Live Anti-Phish Policy Review',
    commandOutputSample: 'Name                         : Executive-Strict\nEnableFirstContactSafetyTips : False\nExcludedDomains              : {contoso-pay-demo.invalid}',
    triageSteps: [
      'Inspect every Set-AntiPhishPolicy and Set-AntiPhishRule event for False protection toggles or new exclusions.',
      'Check newly added ExcludedDomains and ExcludedSenders against threat intel and Message Trace.',
      'Restore protection flags to True and remove unauthorized exclusions immediately.',
      'Quarantine or ZAP any lookalike emails delivered during the policy gap.'
    ],
    verificationChecklist: [
      'Targeted user/domain protection and spoof intelligence confirmed True.',
      'ExcludedDomains and ExcludedSenders cleared of rogue entries.',
      'Acting admin credential audited and rotated.'
    ],
    pitfalls: [
      'Weakening Set-AntiPhishRule priority or appending ExceptIfSentTo skips the entire policy for VIPs without modifying Set-AntiPhishPolicy flags.'
    ],
    faqs: [
      { q: 'Does Set-AntiPhishPolicy affect the default policy?', a: 'Yes, changes to Office365 AntiPhish Default impact all users not matched by higher-priority policies.' },
      { q: 'What is a safe PhishThresholdLevel?', a: 'Microsoft Strict preset uses level 3 (More aggressive); level 1 is baseline Standard.' },
      { q: 'Should I monitor Tenant Allow/Block Lists too?', a: 'Yes, attacker domain allows also appear inside Exchange admin audit operations.' }
    ]
  },
  {
    slug: 'set-hostedcontentfilterpolicy-bypass-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Set-HostedContentFilterPolicy Bypass Hunting',
    title: 'Hunting Spam Filter Bypasses via Set-HostedContentFilterPolicy in UAL',
    description: 'Spot attackers adding AllowedSenderDomains, weakening HighConfidenceSpamAction, or disabling ZAP via Set-HostedContentFilterPolicy audit logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-HostedContentFilterPolicy bypass',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'Set-HostedContentFilterPolicy controls Microsoft Defender anti-spam actions, allowed sender lists, bulk thresholds, and Zero-hour Auto Purge (ZAP). Compromised admins abuse AllowedSenderDomains, AllowedSenders, or SpamAction downgrades to guarantee phishing delivery straight into Inboxes—bypassing standard spam quarantine and leaving persistent whitelisting holes until formally audited.',
    intro: [
      'Adding a single entry to AllowedSenderDomains skips spam filtering completely for messages claiming to come from that domain. Attackers routinely tuck throwaway phishing domains inside spam policies where routine inbox rule hunts never look.',
      'Tracking Set-HostedContentFilterPolicy catches spam-filter weakening and unauthorized sender allow-listing in real time.'
    ],
    deepDive: [
      'Logged as ExchangeAdmin (RecordType 1), Set-HostedContentFilterPolicy exposes AllowedSenders, AllowedSenderDomains, SpamAction, HighConfidenceSpamAction, and ZapEnabled. Pair this check with Get-HostedContentFilterRule to catch exception clauses bypassing the policy entirely.'
    ],
    scenario: [
      'An attacker acting through stolen Exchange Admin tokens (mail.sec@contoso-demo.invalid) at 203.0.113.133 modifies the Default spam filter policy with Set-HostedContentFilterPolicy, adding "billing-portal-demo.invalid" to AllowedSenderDomains and setting SpamZapEnabled to False before launching a credential harvest wave.'
    ],
    fieldTable: [
      ['Parameters.AllowedSenderDomains', 'Domains bypassing spam filter', 'Newly registered or lookalike phishing domain'],
      ['Parameters.AllowedSenders', 'Email addresses bypassing filter', 'Unrecognized external drop or lure address'],
      ['Parameters.HighConfidenceSpamAction', 'Action on high-confidence spam', 'Downgraded from Quarantine to MoveToJmf or NoAction'],
      ['Parameters.SpamZapEnabled', 'Post-delivery spam purge toggle', 'Flipped False preventing auto-remediation'],
      ['Parameters.BulkThreshold', 'Bulk complaint level (1–9)', 'Raised to 9 allowing mass spam delivery']
    ],
    comparisonTitle: 'Quarantine Default vs. Weakened Content Filter',
    comparisonHeaders: ['Attribute', 'Secure Setting', 'Tampered Value'],
    comparisonRows: [
      ['AllowedSenderDomains', 'Empty (prefer Tenant Allow/Block)', 'External phishing domains listed'],
      ['HighConfidenceSpamAction', 'Quarantine', 'AddXHeader or Redirect'],
      ['SpamZapEnabled', 'True', 'False']
    ],
    jsonTitle: 'Set-HostedContentFilterPolicy Domain Allow-List Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T20:14:03Z",\n  "Operation": "Set-HostedContentFilterPolicy",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "mail.sec@contoso-demo.invalid",\n  "ClientIP": "203.0.113.133:61124",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Default" },\n    { "Name": "AllowedSenderDomains", "Value": "billing-portal-demo.invalid" },\n    { "Name": "SpamZapEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Allow-listing a phishing domain while turning off ZAP ensures malicious messages land directly in user inboxes and stay there even after threat feeds catch up.'
    ],
    commandTitle: 'Audit Allowed Senders and Content Filter Changes',
    commandSample: 'OfficeActivity\n| where Operation == "Set-HostedContentFilterPolicy"\n| where Parameters has_any ("AllowedSender", "ZapEnabled", "NoAction", "BulkThreshold")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-HostedContentFilterPolicy | Format-List Name, AllowedSenders, AllowedSenderDomains, HighConfidenceSpamAction, SpamZapEnabled, BulkThreshold',
    commandOutputTitle: 'Live Content Filter Audit Output',
    commandOutputSample: 'Name                 : Default\nAllowedSenderDomains : {billing-portal-demo.invalid}\nSpamZapEnabled       : False',
    triageSteps: [
      'Flag any Set-HostedContentFilterPolicy event inserting AllowedSenders or AllowedSenderDomains.',
      'Query Message Trace for every inbound message matching the newly allowed domain.',
      'Remove rogue allow-list entries and re-enable SpamZapEnabled and Quarantine actions.',
      'Investigate recipients who received or clicked links during the allow-listed window.'
    ],
    verificationChecklist: [
      'AllowedSenderDomains and AllowedSenders cleared of unapproved domains.',
      'ZAP and HighConfidenceSpamAction restored to secure defaults.',
      'Affected recipients notified and checked for credential compromise.'
    ],
    pitfalls: [
      'AllowedSenderDomains bypasses spam scoring even when SPF/DMARC checks look weak, making it strictly riskier than temporary Tenant Allow/Block List entries with expiration.'
    ],
    faqs: [
      { q: 'Does AllowedSenderDomains bypass malware scanning?', a: 'No, malware attachment scanning runs separately, though spam/phish heuristics are bypassed.' },
      { q: 'Why do Microsoft presets discourage AllowedSenderDomains?', a: 'Static allow lists never expire and bypass spam protections if a vendor domain is later spoofed.' },
      { q: 'Does changing HighConfidenceSpamAction require a restart?', a: 'No, updates propagate automatically across Exchange Online Protection within minutes.' }
    ]
  },
  {
    slug: 'set-hostedoutboundspamfilterpolicy-forwarding',
    layoutVariant: 'playbook',
    seoTitle: 'Outbound Spam Policy Auto-Forwarding Audit',
    title: 'Detecting Auto-Forwarding Bypasses via Set-HostedOutboundSpamFilterPolicy',
    description: 'Catch threat actors switching AutoForwardingMode to On or raising sending caps in Set-HostedOutboundSpamFilterPolicy audit logs under AV-008.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-HostedOutboundSpamFilterPolicy forwarding',
    mitreId: 'T1114',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Set-HostedOutboundSpamFilterPolicy governs whether Exchange Online users can auto-forward email externally and defines hourly/daily outbound sending limits. Attackers with admin rights flip AutoForwardingMode from Off or Automatic to On—or lift RecipientLimitExternalPerHour—to unlock bulk phishing blasts and covert inbox rule exfiltration flagged directly by AuditVane rule AV-008.',
    intro: [
      'Microsoft blocks automatic external forwarding by default in modern tenants through Automatic (System-controlled) outbound spam policy. When a threat actor wants inbox-rule forwarding to succeed, flipping AutoForwardingMode to On unlocks the tap silently.',
      'Tracking Set-HostedOutboundSpamFilterPolicy also catches attackers raising outbound volume thresholds prior to large phishing campaigns.'
    ],
    deepDive: [
      'Recorded under ExchangeAdmin (RecordType 1), Set-HostedOutboundSpamFilterPolicy reveals AutoForwardingMode (Automatic, Off, On), RecipientLimitExternalPerHour, RecipientLimitPerDay, ActionWhenThresholdReached, and BccSuspiciousOutboundAdditionalRecipients. Removing an existing security BCC address or raising recipient caps is a strong pre-blast indicator.'
    ],
    scenario: [
      'An attacker using compromised admin session (exch.admin@contoso-demo.invalid) at 192.0.2.124 runs Set-HostedOutboundSpamFilterPolicy on "Default" setting AutoForwardingMode to On and ActionWhenThresholdReached to AlertOnly—unlocking external forwarding for three compromised finance mailboxes without triggering automatic blocks.'
    ],
    fieldTable: [
      ['Parameters.AutoForwardingMode', 'External auto-forwarding control', 'Flipped from Off/Automatic to On'],
      ['RecipientLimitExternalPerHour', 'Max external sends per hour', 'Raised sharply or set to unlimited (0)'],
      ['ActionWhenThresholdReached', 'Block vs. alert on spam bursts', 'Downgraded from BlockUser to AlertOnly'],
      ['BccSuspiciousOutbound...', 'Admin visibility BCC settings', 'Cleared to hide outbound spam notices'],
      ['Parameters.Identity', 'Outbound spam policy modified', 'Default or custom policy assigned to VIPs']
    ],
    comparisonTitle: 'Blocked Forwarding Baseline vs. Attacker Unlock',
    comparisonHeaders: ['Setting', 'Secure Default', 'Compromised State'],
    comparisonRows: [
      ['AutoForwardingMode', 'Off (recommended) or Automatic', 'On (allows unrestricted forwarding)'],
      ['ActionWhenThresholdReached', 'BlockUser / BlockUserForToday', 'AlertOnly'],
      ['External Hour Limit', 'Conservative business cap', 'Raised drastically or 0']
    ],
    jsonTitle: 'Set-HostedOutboundSpamFilterPolicy Unlocking Forwarding',
    jsonSample: '{\n  "CreationTime": "2026-12-16T09:44:22Z",\n  "Operation": "Set-HostedOutboundSpamFilterPolicy",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.124:49915",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Default" },\n    { "Name": "AutoForwardingMode", "Value": "On" },\n    { "Name": "ActionWhenThresholdReached", "Value": "AlertOnly" }\n  ]\n}',
    jsonWalkthrough: [
      'AuditVane rule AV-008 catches Set-HostedOutboundSpamFilterPolicy instantly—correlate its timestamp directly against subsequent Set-Mailbox or New-InboxRule forwarding actions.'
    ],
    commandTitle: 'Audit Outbound Spam Policy Settings via KQL and PowerShell',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-HostedOutboundSpamFilterPolicy", "New-HostedOutboundSpamFilterPolicy")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-HostedOutboundSpamFilterPolicy | Format-List Name, AutoForwardingMode, RecipientLimitExternalPerHour, RecipientLimitPerDay, ActionWhenThresholdReached',
    commandOutputTitle: 'Live Outbound Spam Policy Review',
    commandOutputSample: 'Name                       : Default\nAutoForwardingMode         : On\nActionWhenThresholdReached : AlertOnly',
    triageSteps: [
      'Triage every AV-008 hit for AutoForwardingMode=On or weakened threshold actions.',
      'Enumerate active mailbox ForwardingSmtpAddress settings and forwarding inbox rules tenant-wide.',
      'Reset AutoForwardingMode to Off and restore BlockUser throttling limits.',
      'Search Message Trace for auto-forwarded or high-volume outbound messages during the window.'
    ],
    verificationChecklist: [
      'AutoForwardingMode verified Off on Default and custom policies.',
      'No rogue mailbox forwarding rules or ForwardingSmtpAddress values remain.',
      'Outbound Message Trace reviewed for leaked corporate correspondence.'
    ],
    pitfalls: [
      'Attackers can leave the Default policy untouched and create a narrow custom policy via New-HostedOutboundSpamFilterPolicy targeting a single mailbox through a rule.'
    ],
    faqs: [
      { q: 'Does setting AutoForwardingMode to Off block manual forwards?', a: 'No, employees can still click Forward manually; it blocks automated inbox-rule and SMTP forwarding.' },
      { q: 'What is the difference between Automatic and Off?', a: 'Automatic mirrors system-controlled blocking by default; Off explicitly enforces blocking unconditionally.' },
      { q: 'Does AuditVane cover this cmdlet?', a: 'Yes, Set-HostedOutboundSpamFilterPolicy is monitored directly by AuditVane rule AV-008.' }
    ]
  },
  {
    slug: 'set-malwarefilterpolicy-exclusion-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Set-MalwareFilterPolicy Exclusion Audit Guide',
    title: 'Detecting Attachment Filter Weakening via Set-MalwareFilterPolicy Logs',
    description: 'Spot threat actors disabling Defender common attachment blocking, file filters, or ZAP using Set-MalwareFilterPolicy and Set-MalwareFilterRule.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-MalwareFilterPolicy exclusion audit',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Set-MalwareFilterPolicy governs Exchange Online common-attachment type blocking, Zero-hour Auto Purge (ZAP) for malware, and admin notification alerts. Attackers holding admin access flip EnableFileFilter or ZapEnabled to False, shrink blocked FileTypes lists, or inject Set-MalwareFilterRule exceptions—letting weaponized archives, scripts, or droppers reach employee inboxes undetected.',
    intro: [
      'Common attachment filters block high-risk file extensions like scripts, disk images, and legacy macros automatically. Silently trimming that list or turning off EnableFileFilter opens the floodgates for malware-laced invoices.',
      'Monitoring Set-MalwareFilterPolicy alongside Set-MalwareFilterRule ensures attachment defenses stay intact across every recipient group.'
    ],
    deepDive: [
      'Under RecordType 1 (ExchangeAdmin), Set-MalwareFilterPolicy logs Identity, EnableFileFilter, FileTypes, FileTypeAction, and ZapEnabled. Because Defender applies exclusions by scoping rules as well, always pair policy alerts with ExceptIf* parameter monitoring on Set-MalwareFilterRule.'
    ],
    scenario: [
      'Compromised admin account sec.ops@contoso-demo.invalid connects from 198.51.100.172 and executes Set-MalwareFilterPolicy on "Default" setting EnableFileFilter to False and ZapEnabled to False 15 minutes ahead of a themed invoice-attachment delivery.'
    ],
    fieldTable: [
      ['Parameters.EnableFileFilter', 'Common attachment filter toggle', 'Flipped False bypassing extension blocking'],
      ['Parameters.FileTypes', 'Blocked extension list', 'High-risk types like .iso, .js, or .zip dropped'],
      ['Parameters.FileTypeAction', 'Action on matched extensions', 'Relaxed from Reject or Quarantine'],
      ['Parameters.ZapEnabled', 'Malware post-delivery purge', 'Set False disabling automatic remediation'],
      ['Set-MalwareFilterRule.ExceptIf*', 'Scope exception conditions', 'Carves out VIPs or target departments']
    ],
    comparisonTitle: 'Hardened Malware Policy vs. Weakened Posture',
    comparisonHeaders: ['Control', 'Protected Baseline', 'Weakened State'],
    comparisonRows: [
      ['EnableFileFilter', 'True with comprehensive list', 'False allowing blocked file types'],
      ['ZapEnabled', 'True', 'False'],
      ['Admin Notifications', 'Enabled to SOC distribution list', 'Disabled or cleared']
    ],
    jsonTitle: 'Set-MalwareFilterPolicy Disabling File Filtering',
    jsonSample: '{\n  "CreationTime": "2026-12-16T14:09:51Z",\n  "Operation": "Set-MalwareFilterPolicy",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "sec.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.172:51099",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Default" },\n    { "Name": "EnableFileFilter", "Value": "False" },\n    { "Name": "ZapEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Flipping both EnableFileFilter and ZapEnabled off leaves mailboxes vulnerable to both initial attachment delivery and delayed malware signature updates.'
    ],
    commandTitle: 'Audit Malware Filter Policies and Rule Exceptions',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-MalwareFilterPolicy", "Set-MalwareFilterRule")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-MalwareFilterPolicy | Format-List Name, EnableFileFilter, FileTypeAction, ZapEnabled, FileTypes',
    commandOutputTitle: 'Live Malware Filter Inspection',
    commandOutputSample: 'Name             : Default\nEnableFileFilter : False\nZapEnabled       : False',
    triageSteps: [
      'Investigate every Set-MalwareFilterPolicy and Set-MalwareFilterRule modification outside approved change tickets.',
      'Re-enable EnableFileFilter, restore dropped extensions, and switch ZapEnabled back to True.',
      'Query Message Trace and Defender EmailAttachmentInfo for risky extensions delivered during the gap.',
      'Isolate endpoints where delivered attachments were opened and revoke compromised admin tokens.'
    ],
    verificationChecklist: [
      'EnableFileFilter and ZapEnabled confirmed True across all policies.',
      'Rule exceptions reviewed and cleared of rogue VIP exclusions.',
      'Attachment deliveries during the exposure window triaged.'
    ],
    pitfalls: [
      'Checking only FileTypes misses cases where FileTypeAction is quietly downgraded or a new higher-priority rule excludes target recipients.'
    ],
    faqs: [
      { q: 'Does Set-MalwareFilterPolicy disable antivirus scanning entirely?', a: 'No, core AV engines still scan, though common attachment type blocking and ZAP auto-purge stop.' },
      { q: 'Where are recipient exclusions usually placed?', a: 'Inside Set-MalwareFilterRule via ExceptIfSentTo or ExceptIfSentToMemberOf parameters.' },
      { q: 'Is Set-MalwareFilterPolicy logged in Purview UAL?', a: 'Yes, under RecordType 1 (ExchangeAdmin) for both portal and PowerShell updates.' }
    ]
  },
  {
    slug: 'set-accepteddomain-exchange-audit-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Set-AcceptedDomain Exchange Audit Forensics',
    title: 'Detecting Domain Type Hijacking via Set-AcceptedDomain in Exchange Logs',
    description: 'Monitor Set-AcceptedDomain changes in Purview UAL to spot unauthorized ExternalRelay, InternalRelay, or MatchSubDomains edits enabling mail hijacking.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-AcceptedDomain Exchange audit',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Set-AcceptedDomain alters how Exchange Online classifies tenant mail domains as Authoritative, InternalRelay, or ExternalRelay, and controls wildcard subdomain matching. Attackers who flip a domain to InternalRelay or enable MatchSubDomains divert undeliverable or subdomain-addressed mail through outbound connectors—creating silent interception and spoofed-subdomain risks across the organization.',
    intro: [
      'Accepted Domains sit at the foundation of Exchange Online routing. Most tenants configure them once during onboarding and barely touch them again—making any unexpected modification a high-confidence anomaly.',
      'Watching Set-AcceptedDomain prevents subtle routing downgrades that feed rogue outbound relays.'
    ],
    deepDive: [
      'Logged as ExchangeAdmin (RecordType 1), Set-AcceptedDomain tracks Identity, DomainType (Authoritative, InternalRelay, ExternalRelay), MatchSubDomains, and Default. Changing Authoritative to InternalRelay tells Exchange to forward unresolved recipient addresses outward instead of rejecting them locally.'
    ],
    scenario: [
      'From 203.0.113.188, a compromised Exchange Admin (tenant.admin@contoso-demo.invalid) runs Set-AcceptedDomain changing "contoso-demo.invalid" from Authoritative to InternalRelay alongside MatchSubDomains=True, preparing to route mistyped or subdomain emails out via a newly added smart host.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Accepted domain modified', 'Primary corporate domain or finance subdomain'],
      ['Parameters.DomainType', 'Mail routing authority mode', 'Changed from Authoritative to Internal/ExternalRelay'],
      ['Parameters.MatchSubDomains', 'Wildcard subdomain acceptance', 'Flipped True exposing unregistered subdomains'],
      ['Parameters.Default', 'Primary default tenant domain', 'Switched unexpectedly to unfamiliar domain'],
      ['ClientIP', 'Originating admin IP address', 'Off-hours or non-corporate admin workstation']
    ],
    comparisonTitle: 'Authoritative vs. Relay Accepted Domain Modes',
    comparisonHeaders: ['DomainType', 'Routing Behavior', 'Security Exposure'],
    comparisonRows: [
      ['Authoritative', 'Rejects unknown recipients locally', 'Standard secure posture for cloud-only orgs'],
      ['InternalRelay', 'Relays unknown users to connector', 'Feeds rogue smart hosts if connector tampered'],
      ['ExternalRelay', 'Forwards traffic to external server', 'Exposes full domain traffic to off-tenant relay']
    ],
    jsonTitle: 'Set-AcceptedDomain Flipping Corporate Domain to Relay',
    jsonSample: '{\n  "CreationTime": "2026-12-17T03:49:12Z",\n  "Operation": "Set-AcceptedDomain",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "tenant.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.188:47710",\n  "Parameters": [\n    { "Name": "Identity", "Value": "contoso-demo.invalid" },\n    { "Name": "DomainType", "Value": "InternalRelay" },\n    { "Name": "MatchSubDomains", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Changing Authoritative to InternalRelay without a legitimate hybrid migration immediately creates a routing detour ready to pair with a rogue outbound connector.'
    ],
    commandTitle: 'Audit Accepted Domain Changes and Current Types',
    commandSample: 'OfficeActivity\n| where Operation == "Set-AcceptedDomain"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-AcceptedDomain | Format-Table Name, DomainName, DomainType, MatchSubDomains, Default -AutoSize',
    commandOutputTitle: 'Live Accepted Domain Configuration',
    commandOutputSample: 'Name                  DomainName            DomainType     MatchSubDomains  Default\n----                  ----------            ----------     ---------------  -------\ncontoso-demo.invalid  contoso-demo.invalid  InternalRelay             True     True',
    triageSteps: [
      'Confirm every Set-AcceptedDomain event against documented hybrid or domain-migration plans.',
      'Audit Get-OutboundConnector simultaneously for rogue smart hosts paired with InternalRelay.',
      'Revert unauthorized DomainType or MatchSubDomains changes back to Authoritative/False.',
      'Check Entra verified domains and DNS records for parallel tampering.'
    ],
    verificationChecklist: [
      'DomainType verified Authoritative for cloud-only domains.',
      'No rogue outbound connectors consume relayed traffic.',
      'Message Trace checked for undelivered or relayed messages.'
    ],
    pitfalls: [
      'Leaving MatchSubDomains enabled unnecessarily widens routing acceptance for typo-squatted or hijacked child subdomains.'
    ],
    faqs: [
      { q: 'Does a cloud-only tenant ever need InternalRelay?', a: 'Rarely; InternalRelay is typically needed only during hybrid co-existence or migration waves.' },
      { q: 'Can Set-AcceptedDomain change MX records?', a: 'No, MX records live in public DNS, though InternalRelay redirects mail internally inside Exchange.' },
      { q: 'Which event flags newly added accepted domains?', a: 'Track New-AcceptedDomain separately for rogue domain additions.' }
    ]
  },
  {
    slug: 'new-accepteddomain-rogue-domain-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'New-AcceptedDomain Rogue Domain Detection',
    title: 'Detecting Rogue Tenant Domains via New-AcceptedDomain in Exchange UAL',
    description: 'Identify threat actors registering unapproved accepted domains with New-AcceptedDomain to stage stealth replies, relays, or federated persistence.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-AcceptedDomain rogue domain',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'New-AcceptedDomain introduces a new domain into Exchange Online mail routing. While legitimate only during M&A onboarding or rebranding, attackers who add rogue domains—often paired with Entra custom domain additions—can mint stealth alias addresses, route phishing replies internally, or establish alternate tenant persistence outside standard corporate email brand monitoring.',
    intro: [
      'Because corporate accepted domains change only a handful of times per year, an unapproved New-AcceptedDomain entry stands out immediately. Attackers occasionally pair domain onboarding with spoofed partner names to send credible mail straight from tenant infrastructure.',
      'Auditing New-AcceptedDomain alongside Entra ID "Add domain" events reveals rogue identity expansion early.'
    ],
    deepDive: [
      'Under ExchangeAdmin (RecordType 1), New-AcceptedDomain records Name, DomainName, DomainType, and MatchSubDomains. When a domain is verified in Entra ID, Exchange frequently mirrors it automatically—so correlate Exchange events with Entra AuditLogs showing Add domain and Verify domain.'
    ],
    scenario: [
      'A compromised Global Admin (global.ops@contoso-demo.invalid) from 192.0.2.44 verifies an attacker-controlled lookalike domain and triggers New-AcceptedDomain for "contoso-billing-demo.invalid", preparing authentic-looking tenant proxy aliases to invoice overseas partners.'
    ],
    fieldTable: [
      ['Parameters.DomainName', 'Newly registered mail domain', 'Typo-squat or unrecognized external domain'],
      ['Parameters.DomainType', 'Assigned routing classification', 'Authoritative, InternalRelay, or ExternalRelay'],
      ['Parameters.Name', 'Display name of accepted domain', 'Vague label or lookalike subsidiary name'],
      ['UserId', 'Admin adding the domain', 'Unexpected account or service principal'],
      ['ClientIP', 'Source IP of configuration change', 'Foreign hosting or proxy IP']
    ],
    comparisonTitle: 'Legitimate Brand Onboarding vs. Rogue Domain Addition',
    comparisonHeaders: ['Indicator', 'Approved Domain', 'Rogue Addition'],
    comparisonRows: [
      ['Entra & DNS Ownership', 'Matches corporate registrar ticket', 'Unrecognized registrar / DNS TXT proof'],
      ['Naming Pattern', 'Official subsidiary or product', 'Billing/invoice typo-squat variant'],
      ['Assigned Aliases', 'Provisioned via HR/IAM workflow', 'Quietly added to compromised mailboxes']
    ],
    jsonTitle: 'New-AcceptedDomain Lookalike Addition Event',
    jsonSample: '{\n  "CreationTime": "2026-12-17T12:18:36Z",\n  "Operation": "New-AcceptedDomain",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "global.ops@contoso-demo.invalid",\n  "ClientIP": "192.0.2.44:53201",\n  "Parameters": [\n    { "Name": "Name", "Value": "Billing-Alias" },\n    { "Name": "DomainName", "Value": "contoso-billing-demo.invalid" },\n    { "Name": "DomainType", "Value": "Authoritative" }\n  ]\n}',
    jsonWalkthrough: [
      'Any newly added DomainName containing billing, invoices, or payroll variants should trigger immediate registrar ownership checks and alias audits.'
    ],
    commandTitle: 'Correlate New-AcceptedDomain and Entra Domain Additions',
    commandSample: 'OfficeActivity\n| where Operation == "New-AcceptedDomain"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nAuditLogs\n| where OperationName in ("Add domain", "Verify domain")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample Entra Domain Cross-Check',
    commandOutputSample: 'TimeGenerated        OperationName   TargetResources\n2026-12-17 12:16:04  Add domain      contoso-billing-demo.invalid\n2026-12-17 12:17:41  Verify domain   contoso-billing-demo.invalid',
    triageSteps: [
      'Validate every New-AcceptedDomain entry against legal and IT domain-registrar records.',
      'Check Entra AuditLogs for Add domain, Verify domain, and federation setting changes around the same timestamp.',
      'Search recipient ProxyAddresses for newly minted aliases tied to the rogue domain.',
      'Remove unauthorized domains and check Message Trace for any outbound fraud originating from them.'
    ],
    verificationChecklist: [
      'Rogue accepted domain stripped from Exchange and Entra after evidence export.',
      'All mailboxes checked for leftover proxy addresses using the domain.',
      'Compromised Global/Domain Admin credentials rotated and MFA reset.'
    ],
    pitfalls: [
      'Deleting the domain in Exchange alone may fail until Entra user aliases, shared mailboxes, and groups referencing that domain are cleaned up.'
    ],
    faqs: [
      { q: 'Does adding a domain require DNS verification?', a: 'Yes, an attacker must verify TXT/MX control in DNS or abuse an already-controlled registrar account.' },
      { q: 'Can attackers also add federated domains?', a: 'Yes, always inspect Entra AuditLogs for domain authentication-type changes alongside New-AcceptedDomain.' },
      { q: 'How noisy is New-AcceptedDomain alerting?', a: 'Virtually zero noise in stable organizations, making it ideal for high-severity alerting.' }
    ]
  },
  {
    slug: 'add-recipientpermission-sendas-audit-hunting',
    layoutVariant: 'playbook',
    seoTitle: 'Add-RecipientPermission SendAs Audit Hunting',
    title: 'Hunting SendAs Escalations via Add-RecipientPermission in Exchange UAL',
    description: 'Detect attackers granting SendAs impersonation rights with Add-RecipientPermission in Exchange Online audit logs and lock down executive identities.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Add-RecipientPermission SendAs audit',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Add-RecipientPermission assigns the SendAs right in Exchange Online, letting a trustee transmit emails appearing verbatim as another user, executive, or shared mailbox—without any "on behalf of" disclaimer. Attackers combine compromised admin roles with SendAs grants on low-profile accounts to impersonate leadership sustainably even after password resets protect the CEO mailbox itself.',
    intro: [
      'Securing the CEO mailbox with phishing-resistant MFA loses much of its strength if an attacker quietly hands SendAs rights over that mailbox to a junior compromised account. Recipients see an authentic internal From address signed cleanly with DKIM.',
      'Hunting Add-RecipientPermission catches silent SendAs delegation before fraudulent instructions leave the tenant.'
    ],
    deepDive: [
      'Recorded under RecordType 1 (ExchangeAdmin), Add-RecipientPermission captures Identity (target mailbox/group), Trustee (account gaining SendAs), and AccessRights (SendAs). Downstream transmissions emit SendAs events (RecordType 2) recording both MailboxOwnerUPN and the acting SendAsUserSmtp.'
    ],
    scenario: [
      'After pivoting into an Exchange Admin session from 198.51.100.89, an attacker runs Add-RecipientPermission giving SendAs over cfo@contoso-demo.invalid to warehouse.temp@contoso-demo.invalid, then sends clean DKIM-signed wire requests appearing directly from the CFO.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Impersonated mailbox or group', 'Executive, HR, payroll, or shared AP mailbox'],
      ['Parameters.Trustee', 'Account granted SendAs power', 'Low-privilege, newly compromised, or service account'],
      ['Parameters.AccessRights', 'Delegated permission granted', 'SendAs enabling exact identity impersonation'],
      ['UserId', 'Admin executing the grant', 'Unexpected actor outside IAM automation'],
      ['ClientIP', 'Originating admin IP', 'Non-corporate ASN or anomalous session']
    ],
    comparisonTitle: 'SendAs vs. SendOnBehalf Forensic Difference',
    comparisonHeaders: ['Feature', 'SendAs (Add-RecipientPermission)', 'SendOnBehalf (Set-Mailbox)'],
    comparisonRows: [
      ['Recipient Visibility', 'Appears strictly as target mailbox', 'Displays "User A on behalf of B"'],
      ['Audit Grant Cmdlet', 'Add-RecipientPermission', 'Set-Mailbox -GrantSendOnBehalfTo'],
      ['BEC Fraud Utility', 'Maximum credibility—zero warning cue', 'Lower stealth; shows delegate name']
    ],
    jsonTitle: 'Add-RecipientPermission Granting Executive SendAs',
    jsonSample: '{\n  "CreationTime": "2026-12-18T11:27:08Z",\n  "Operation": "Add-RecipientPermission",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.89:58442",\n  "Parameters": [\n    { "Name": "Identity", "Value": "cfo@contoso-demo.invalid" },\n    { "Name": "Trustee", "Value": "warehouse.temp@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "SendAs" }\n  ]\n}',
    jsonWalkthrough: [
      'Even though cfo@contoso-demo.invalid never experienced a single malicious login, granting SendAs to warehouse.temp@contoso-demo.invalid achieves full executive impersonation.'
    ],
    commandTitle: 'Audit SendAs Grants and Remove Rogue Trustees',
    commandSample: 'OfficeActivity\n| where Operation == "Add-RecipientPermission"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-RecipientPermission -Identity "cfo@contoso-demo.invalid" | Format-Table Identity, Trustee, AccessRights\n# Remove rogue grant:\nRemove-RecipientPermission -Identity "cfo@contoso-demo.invalid" -Trustee "warehouse.temp@contoso-demo.invalid" -AccessRights SendAs -Confirm:$false',
    commandOutputTitle: 'Live SendAs Permission Check',
    commandOutputSample: 'Identity                  Trustee                              AccessRights\n--------                  -------                              ------------\ncfo@contoso-demo.invalid  warehouse.temp@contoso-demo.invalid  {SendAs}',
    triageSteps: [
      'Flag every Add-RecipientPermission event granting SendAs on VIP mailboxes, finance queues, or broad groups.',
      'Query Exchange UAL for SendAs operations authored by the Trustee account.',
      'Revoke rogue permissions via Remove-RecipientPermission and rotate credentials on both Admin and Trustee.',
      'Run Message Trace for all messages sent from the impersonated address during the grant window.'
    ],
    verificationChecklist: [
      'Unauthorized SendAs trustee removed and confirmed via Get-RecipientPermission.',
      'Impersonated messages traced and impacted recipients warned.',
      'SendAs trustee account audited for initial compromise.'
    ],
    pitfalls: [
      'Investigating only the impersonated executive mailbox misses the real login trail living under the Trustee account.'
    ],
    faqs: [
      { q: 'Does SendAs work on distribution groups too?', a: 'Yes, granting SendAs on a distribution group lets the trustee email internally or externally as that group address.' },
      { q: 'Does SendAs grant permission to read the mailbox?', a: 'No, SendAs only allows outbound impersonation; pair with FullAccess or folder rights checks for read access.' },
      { q: 'How quickly does Remove-RecipientPermission apply?', a: 'Revocation typically takes effect within 15–60 minutes due to directory caching.' }
    ]
  }
];

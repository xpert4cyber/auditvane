export const PILLAR_2_POSTS = [
  {
    slug: 'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
    title: 'Detecting Malicious New-InboxRule and Set-InboxRule in Microsoft 365 Audit Logs',
    description: 'Spot BEC attackers hiding invoice replies and phishing evidence using New-InboxRule and Set-InboxRule parameters in Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-InboxRule audit log detection',
    mitreId: 'T1114.003',
    readTime: '7 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'When BEC attackers compromise an Exchange Online mailbox, they routinely run New-InboxRule or Set-InboxRule to mark messages as read, delete replies, move emails to RSS Feeds or Conversation History, or forward mail externally. In Purview AuditData, look at the Parameters array for MoveToFolder, DeleteMessage, MarkAsRead, ForwardTo, and RedirectTo.',
    intro: 'Almost every Business Email Compromise follows a predictable post-access script: the intruder compromises credentials or replays a stolen cookie, verifies payment workflows, and immediately creates a stealth Inbox Rule so the victim never sees vendor warnings or "Did you just send this wire?" replies.',
    deepDive: 'Threat actors commonly name malicious rules with single punctuation characters like ".", "..", or "1" so they blend into long rule lists, and target folders victims rarely open (RSS Feeds, Deleted Items, Junk Email, Archive, or Conversation History). AuditVane rule AV-001 flags these high-risk parameters automatically.',
    fieldTable: [
      ['Parameters.Name', 'Display name of the rule', 'Single symbols (., .., -) or generic names'],
      ['Parameters.MoveToFolder', 'Destination folder for matching mail', 'RSS Feeds, Conversation History, Deleted Items'],
      ['Parameters.MarkAsRead = True', 'Suppresses unread notification badge', 'Almost universal in stealth BEC rules'],
      ['Parameters.DeleteMessage = True', 'Immediately deletes incoming replies', 'Used to silence phishing victims'],
      ['Parameters.ForwardTo / RedirectTo', 'Auto-forwards matching threads', 'External attacker-controlled email address']
    ],
    jsonTitle: 'Stealth BEC New-InboxRule AuditData Payload',
    jsonSample: '{\n  "Operation": "New-InboxRule",\n  "Workload": "Exchange",\n  "UserId": "ap.clerk@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "SubjectOrBodyContainsWords", "Value": "invoice;wire;payment" },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" },\n    { "Name": "MarkAsRead", "Value": "True" }\n  ]\n}',
    commandTitle: 'Inspect & Remove Malicious Mailbox Inbox Rules',
    commandSample: 'Get-InboxRule -Mailbox "ap.clerk@domain.com" -IncludeHidden |\n  Format-List Name, Enabled, Priority, MoveToFolder, DeleteMessage, MarkAsRead, ForwardTo, RedirectTo\n# Remove confirmed malicious rule:\nRemove-InboxRule -Mailbox "ap.clerk@domain.com" -Identity ".."',
    triageSteps: [
      'Filter Purview UAL logs for New-InboxRule, Set-InboxRule, Enable-InboxRule, and UpdateInboxRules.',
      'Inspect AuditVane’s AV-001 findings to review the exact keyword triggers (e.g., invoice, wire, bank) and target folders.',
      'Run Get-InboxRule -IncludeHidden on the mailbox because attackers can also craft hidden MAPI rules.',
      'Check Sent Items and Recoverable Items/Purges during the same timestamp window for intercepted vendor conversations.'
    ],
    pitfalls: 'Do not stop after deleting the rule! Attackers frequently add multiple fallback rules or pair an Inbox Rule with an OAuth app consent so they regain access after password reset.',
    faqs: [
      { q: 'Does New-InboxRule capture rules created inside Outlook on the Web (OWA)?', a: 'OWA and modern clients frequently log UpdateInboxRules instead of New-InboxRule—so you must monitor both operations.' },
      { q: 'Why do BEC attackers love RSS Feeds and Conversation History?', a: 'Both are legitimate built-in Exchange folders that most employees never check, letting attackers hide incoming replies quietly without triggering deletion alerts.' },
      { q: 'How does AuditVane detect stealth Inbox Rules?', a: 'Rule AV-001 inspects both rule creation operations and flattened Parameters for DeleteMessage, MarkAsRead, forwarding targets, or stealth folders.' }
    ],
    relatedSlugs: [
      'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules',
      'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules',
    title: 'UpdateInboxRules vs. New-InboxRule: Hunting Hidden EWS & MAPI Rules',
    description: 'Understand the forensic difference between UpdateInboxRules and New-InboxRule in Exchange Online audit logs and how to uncover hidden MAPI rules.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'UpdateInboxRules vs New-InboxRule',
    mitreId: 'T1114.003 / T1564.008',
    readTime: '7 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'New-InboxRule logs Exchange admin/PowerShell/REST rule creation with full readable Parameters, whereas UpdateInboxRules fires when Outlook desktop, OWA, or EWS/MAPI clients modify rules—sometimes omitting human-readable target folders or hiding corrupted hidden MAPI rules from standard Get-InboxRule output unless -IncludeHidden is passed.',
    intro: 'Many SOC playbooks only alert on New-InboxRule and completely miss UpdateInboxRules. Worse, adversaries using Graph/EWS or MAPI manipulation tools (like Ruler or custom scripts) create hidden inbox rules that vanish from standard Outlook UI and standard Get-InboxRule queries.',
    deepDive: 'When UpdateInboxRules appears in Purview UAL, examine OperationProperties and Parameters carefully: RuleCondition, RuleActions, and RuleOperation (Add, Modify, Delete) reveal what changed, while ClientInfoString exposes whether OWA, Outlook, or an automated EWS client made the change.',
    fieldTable: [
      ['New-InboxRule', 'REST / PowerShell / Admin cmdlet path', 'Verbose Parameters array logged'],
      ['UpdateInboxRules', 'OWA / Outlook / EWS / MAPI RPC path', 'Uses OperationProperties / RuleActions'],
      ['-IncludeHidden flag', 'PowerShell switch revealing hidden MAPI rules', 'Essential during live containment'],
      ['MFCMAPI Inspection', 'Low-level MAPI property table check', 'Clears corrupted rules missing PR_RULE_MSG_NAME']
    ],
    jsonTitle: 'UpdateInboxRules Event Structure',
    jsonSample: '{\n  "Operation": "UpdateInboxRules",\n  "UserId": "exec@contoso-demo.invalid",\n  "ClientIPAddress": "194.26.135.210",\n  "ClientInfoString": "Client=OWA;Action=Options",\n  "OperationProperties": [\n    { "Name": "RuleOperation", "Value": "Add" },\n    { "Name": "RuleActions", "Value": "[{\\"ActionType\\":\\"MoveToFolder\\",\\"Folder\\":\\"Deleted Items\\"}]" }\n  ]\n}',
    commandTitle: 'Include Hidden MAPI Rules in PowerShell Check',
    commandSample: 'Get-InboxRule -Mailbox "exec@domain.com" -IncludeHidden | Select-Object Name, RuleIdentity, Enabled, Description',
    triageSteps: [
      'Always include UpdateInboxRules alongside New-InboxRule and Set-InboxRule in SIEM and Purview hunts.',
      'Drop exported UAL files into AuditVane—AV-001 evaluates UpdateInboxRules automatically.',
      'If a user reports missing emails despite Get-InboxRule returning empty, re-run with -IncludeHidden or inspect via MFCMAPI.'
    ],
    pitfalls: 'UpdateInboxRules records may serialize RuleActions as nested JSON inside an OperationProperties Value string; inspect the full Raw JSON pane in AuditVane to avoid missing obscured actions.',
    faqs: [
      { q: 'Can an attacker hide an inbox rule from Outlook Web?', a: 'Yes. Modifying MAPI properties directly via EWS/MAPI can strip the rule name or provider string so Outlook UI skips rendering it, though Exchange still executes it.' },
      { q: 'Does Get-InboxRule -IncludeHidden catch every hidden rule?', a: 'It reveals most hidden MAPI rules; in rare corrupted cases created by offensive tools like Ruler, MFCMAPI must be used to delete the raw associated content item.' },
      { q: 'Does AuditVane alert on UpdateInboxRules?', a: 'Yes, UpdateInboxRules with suspicious actions or folders triggers AV-001.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history',
      'clientinfostring-values-in-exchange-online-audit-logs-explained'
    ]
  },
  {
    slug: 'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history',
    title: 'How BEC Attackers Hide Emails in RSS Feeds, Conversation History & Archive Folders',
    description: 'Why Microsoft 365 threat actors divert replies to RSS Feeds and Conversation History, and how to hunt folder manipulation in Purview logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'BEC hide emails RSS Feeds Conversation History',
    mitreId: 'T1564.008',
    readTime: '6 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'BEC actors move incoming replies to RSS Feeds, Conversation History, Deleted Items, or Junk Email combined with MarkAsRead=True because users rarely open these default Exchange folders, allowing attackers to impersonate the victim and intercept vendor replies while keeping the victim’s primary Inbox clean.',
    intro: 'Why do attackers move intercepted replies to a secondary folder instead of just deleting them? Because the attacker still needs to read the vendor’s bank confirmation or password reset email! Moving the email to RSS Feeds and marking it read keeps it accessible to the attacker while hiding it from the victim.',
    deepDive: 'During triage, analysts often only check the victim’s Inbox and Sent Items—missing an entire multi-week attacker conversation stored inside RSS Feeds or Conversation History. Checking Move / SoftDelete events and listing every folder item count during containment uncovers the hidden thread.',
    fieldTable: [
      ['RSS Feeds', 'Legacy Outlook RSS folder', 'Almost zero legitimate corporate usage today'],
      ['Conversation History', 'Legacy Skype/Teams chat archive', 'Blends in visually near Inbox folders'],
      ['Notes / Sync Issues', 'System/utility Exchange folders', 'Occasionally abused as staging dropboxes'],
      ['Deleted Items + MarkAsRead', 'Appears already read in Trash', 'Stops victim noticing unread count spikes']
    ],
    jsonTitle: 'Folder-Hiding Rule Parameters in UAL',
    jsonSample: '{\n  "Operation": "New-InboxRule",\n  "Parameters": [\n    { "Name": "Name", "Value": "Archive Sync" },\n    { "Name": "From", "Value": "accounts@vendor-partner.invalid" },\n    { "Name": "MoveToFolder", "Value": "Conversation History" },\n    { "Name": "MarkAsRead", "Value": "True" }\n  ]\n}',
    commandTitle: 'Inspect Non-Standard Folder Item Counts via PowerShell',
    commandSample: 'Get-MailboxFolderStatistics -Identity "victim@domain.com" |\n  Where-Object { $_.FolderPath -match "RSS|Conversation|Deleted|Archive" } |\n  Select-Object FolderPath, ItemsInFolder, FolderSize',
    triageSteps: [
      'Run Get-MailboxFolderStatistics to spot unexpected recent item growth in RSS Feeds or Conversation History.',
      'Check AuditVane AV-001 detections for MoveToFolder targeting obscure folders.',
      'Export and inspect emails inside those folders before deleting the attacker’s inbox rule.'
    ],
    pitfalls: 'Deleting a malicious rule does not automatically move hidden vendor emails back to the victim’s Inbox—preserve and restore legitimate missed correspondence first.',
    faqs: [
      { q: 'Does Microsoft Defender automatically block rules moving mail to RSS Feeds?', a: 'Not always by default; organizations must build custom Defender/Sentinel alerts or audit exports.' },
      { q: 'Can attackers create a brand-new hidden folder?', a: 'Yes, via CreateFolder in Exchange—watch for FolderBind or Create operations from suspicious IPs.' },
      { q: 'Does AuditVane flag RSS Feeds and Conversation History rules?', a: 'Yes, rule AV-001 explicitly checks MoveToFolder values matching RSS, Conversation History, Deleted Items, and Junk.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'investigating-softdelete-and-harddelete-mailbox-tampering-events',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'investigating-external-email-forwarding-set-mailbox-and-transport-rules',
    title: 'Investigating External Email Forwarding: Set-Mailbox and Transport Rules in UAL',
    description: 'Hunt unauthorized ForwardingSmtpAddress mailbox edits, New-TransportRule redirections, and outbound spam filter overrides in Microsoft 365 logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-Mailbox ForwardingSmtpAddress audit log',
    mitreId: 'T1114.003',
    readTime: '7 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'While most users notice inbox rules, compromised administrators or mailbox owners can configure tenant-level or mailbox-level forwarding using Set-Mailbox (ForwardingSmtpAddress), New-TransportRule, or Set-HostedOutboundSpamFilterPolicy. AuditVane rule AV-008 automatically detects all four exfiltration paths.',
    intro: 'Microsoft 365 disables automatic external email forwarding by default through the Outbound Spam Filter Policy—yet threat actors with Exchange Administrator privileges routinely bypass that guardrail by switching AutoForwardingMode to On or installing an Exchange Transport Rule (ETR) that silently BCCs executive correspondence externally.',
    deepDive: 'Unlike Inbox Rules stored inside a user mailbox, Transport Rules apply organization-wide and never appear under Get-InboxRule. Monitoring RecordType 1 (ExchangeAdmin) for New-TransportRule, Set-TransportRule, Set-Mailbox, and Set-HostedOutboundSpamFilterPolicy is mandatory for complete BEC containment.',
    fieldTable: [
      ['Set-Mailbox / ForwardingSmtpAddress', 'Mailbox-level SMTP redirect', 'DeliverToMailboxAndForward=True keeps victim unaware'],
      ['New-TransportRule / RedirectMessageTo', 'Org-wide Exchange mail flow rule', 'Can BCC every mail from CEO/CFO externally'],
      ['Set-HostedOutboundSpamFilterPolicy', 'Enables external auto-forwarding', 'AutoForwardingMode = On overrides tenant block'],
      ['New-InboxRule / ForwardAsAttachmentTo', 'Mailbox-level attachment forward', 'Check alongside SMTP forwarding']
    ],
    jsonTitle: 'Set-Mailbox External Forwarding AuditData',
    jsonSample: '{\n  "Operation": "Set-Mailbox",\n  "Workload": "Exchange",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "Parameters": [\n    { "Name": "Identity", "Value": "finance.director@contoso-demo.invalid" },\n    { "Name": "ForwardingSmtpAddress", "Value": "smtp:backup@external-drop.invalid" },\n    { "Name": "DeliverToMailboxAndForward", "Value": "True" }\n  ]\n}',
    commandTitle: 'Audit All Active Mailbox & Transport Forwarding Rules',
    commandSample: 'Get-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress -ne $null -or $_.ForwardingAddress -ne $null } | Select-Object UserPrincipalName, ForwardingSmtpAddress, DeliverToMailboxAndForward\nGet-TransportRule | Format-Table Name, State, BlindCopyTo, RedirectMessageTo',
    triageSteps: [
      'Filter Purview UAL logs in AuditVane for AV-008 hits (Set-Mailbox, TransportRule, OutboundSpamFilterPolicy).',
      'Run the PowerShell sweep across ALL mailboxes—not just the originally alerted user—for ForwardingSmtpAddress.',
      'Reset Set-HostedOutboundSpamFilterPolicy AutoForwardingMode back to Automatic or Off.'
    ],
    pitfalls: 'DeliverToMailboxAndForward=True ensures the victim keeps receiving mail normally while a copy leaks to the attacker, extending dwell time indefinitely unless audited.',
    faqs: [
      { q: 'Does Microsoft block external forwarding via ForwardingSmtpAddress by default?', a: 'When AutoForwardingMode is Automatic (Off), Exchange blocks external auto-forwarding—unless an admin modifies Set-HostedOutboundSpamFilterPolicy or creates an explicit Transport Rule.' },
      { q: 'Can standard users modify Transport Rules?', a: 'No, Transport Rules require Exchange Administrator or Organization Management privileges—meaning an AV-008 TransportRule hit signals admin compromise.' },
      { q: 'Does AuditVane catch both Set-Mailbox and TransportRule forwarding?', a: 'Yes, rule AV-008 flags both.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs',
    title: 'Exchange Online Send, SendAs, and SendOnBehalf Abuse in Audit Logs',
    description: 'Track unauthorized phishing emails sent from compromised M365 accounts using Send, SendAs, and SendOnBehalf events inside Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Exchange Online SendAs SendOnBehalf audit log',
    mitreId: 'T1534 / T1566',
    readTime: '6 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'When an intruder sends internal phishing or fraudulent wire requests from a compromised mailbox or delegated shared mailbox, Exchange logs Send (owner), SendAs (delegated impersonation), or SendOnBehalf inside Purview UAL. Inspecting Item.Subject, ClientIPAddress, and LogonUserSid confirms whether the true owner or an attacker sent each message.',
    intro: 'After gaining access, attackers frequently pivot outward—sending internal phishing links from a trusted HR or finance address to dozens of coworkers and external vendors, then immediately purging Sent Items so the owner has no idea messages left their mailbox.',
    deepDive: 'Purview’s Send audit action captures Item.InternetMessageId and Item.Subject even after the attacker deletes the email from Sent Items. Combining Send events with Add-RecipientPermission reveals when an attacker grants themselves SendAs rights to an executive or Accounts Payable shared mailbox.',
    fieldTable: [
      ['Operation = Send', 'Mailbox owner sent message', 'Verify ClientIPAddress and SessionId'],
      ['Operation = SendAs', 'Delegate sent directly as target mailbox', 'Check Add-RecipientPermission prior to SendAs'],
      ['Operation = SendOnBehalf', 'Delegate sent on behalf of owner', 'Check GrantSendOnBehalfTo property'],
      ['Item.InternetMessageId', 'Unique RFC message identifier', 'Query Exchange Message Trace for all recipients']
    ],
    jsonTitle: 'Exchange Send Event in Purview AuditData',
    jsonSample: '{\n  "Operation": "Send",\n  "RecordType": 2,\n  "MailboxOwnerUPN": "ap@contoso-demo.invalid",\n  "UserId": "compromised.user@contoso-demo.invalid",\n  "ClientIPAddress": "185.220.101.45",\n  "Item": { "Subject": "Urgent Updated Remittance Instructions", "InternetMessageId": "<msg-991@contoso-demo.invalid>" }\n}',
    commandTitle: 'Retrieve Recipients of Attacker-Sent Messages',
    commandSample: 'Get-MessageTrace -SenderAddress "ap@domain.com" -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) |\n  Select-Object Received, RecipientAddress, Subject, Status',
    triageSteps: [
      'Filter UAL for Send, SendAs, and SendOnBehalf matching the attacker ClientIP or compromise window.',
      'Copy Item.InternetMessageId values and pass them into Get-MessageTrace to build a complete list of external and internal phishing recipients.',
      'Notify impacted vendors/coworkers immediately to halt fraudulent wire or credential replies.'
    ],
    pitfalls: 'In older tenants, Send logging might not be enabled on shared mailboxes unless DefaultAuditSet includes Send/SendAs—always verify Get-Mailbox -Identity shared@domain.com | Select AuditOwner, AuditDelegate.',
    faqs: [
      { q: 'If the attacker empties Sent Items, is the email gone from audit logs?', a: 'No. The Send UAL record and Exchange Message Trace both retain sender, subject, and recipient metadata regardless of Sent Items deletion.' },
      { q: 'How do attackers abuse SendAs on shared mailboxes?', a: 'An attacker with Exchange Admin or mailbox ownership grants Add-RecipientPermission -AccessRights SendAs to another compromised account.' },
      { q: 'Can AuditVane show Item.Subject for Send events?', a: 'Yes—click any Send row in AuditVane to view flattened AuditData.Item.Subject and InternetMessageId.' }
    ],
    relatedSlugs: [
      'add-mailboxpermission-fullaccess-delegation-persistence-detection',
      'investigating-softdelete-and-harddelete-mailbox-tampering-events',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'searchqueryinitiatedexchange-spotting-attacker-mailbox-keyword-searches',
    title: 'SearchQueryInitiatedExchange: Spotting Attacker Mailbox Keyword Searches',
    description: 'Catch BEC reconnaissance in Microsoft 365 by auditing SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint QueryText terms.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'SearchQueryInitiatedExchange QueryText',
    mitreId: 'T1114.002 / Discovery',
    readTime: '6 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'When attackers search a compromised Outlook or SharePoint account for high-value targets, Purview logs SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint containing the exact QueryText string. Terms like "wire", "invoice", "bank", "ACH", "password", or "MFA" from unfamiliar IPs provide smoking-gun proof of active reconnaissance.',
    intro: 'Rather than reading thousands of emails chronologically, financially motivated threat actors jump straight to the Outlook or OWA search bar and type financial or credential keywords within minutes of gaining access.',
    deepDive: 'AuditVane rule AV-007 automatically inspects SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint events for classic BEC and credential-harvesting keywords (wire, invoice, bank, ach, iban, routing, password, credential, mfa, payroll, payment). Even a single search query helps pinpoint the exact second attacker dwell time shifted from access to targeting.',
    fieldTable: [
      ['QueryText (Financial)', 'wire, invoice, bank, ACH, IBAN, remittance', 'Classic vendor-fraud BEC targeting'],
      ['QueryText (Credentials)', 'password, VPN, MFA, secret, recovery, SSH', 'Lateral movement & cloud key hunting'],
      ['QuerySource', 'Outlook, OWA, REST, SharePoint', 'Compare against user’s legitimate client'],
      ['ScenarioName', 'Search surface identifier', 'MailSearch vs. PeopleSearch']
    ],
    jsonTitle: 'SearchQueryInitiatedExchange Recon Event',
    jsonSample: '{\n  "Operation": "SearchQueryInitiatedExchange",\n  "Workload": "Exchange",\n  "UserId": "finance.director@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "QueryText": "wire transfer OR invoice OR ACH"\n}',
    commandTitle: 'Dump Recent Mailbox Searches in PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -Operations SearchQueryInitiatedExchange,SearchQueryInitiatedSharePoint -ResultSize 5000 |\n  Export-Csv .\\M365_Search_Queries.csv -NoTypeInformation',
    triageSteps: [
      'Drop UAL exports into AuditVane and review AV-007 alerts for suspicious QueryText entries.',
      'Re-run the attacker’s exact keyword query inside eDiscovery to see which sensitive threads appeared in their search results.',
      'Check MailItemsAccessed timestamps immediately following SearchQueryInitiatedExchange.'
    ],
    pitfalls: 'Remember that SearchQueryInitiatedExchange contains the literal search words typed—treat exported QueryText fields as confidential because legitimate employee searches can include HR or legal topics.',
    faqs: [
      { q: 'Does SearchQueryInitiatedExchange log searches made in New Outlook and OWA?', a: 'Yes, both OWA and modern Outlook desktop search backends emit SearchQueryInitiatedExchange telemetry.' },
      { q: 'Does AuditVane flag all search queries?', a: 'No—AV-007 specifically flags SearchQueryInitiated events matching high-signal financial/credential keywords to cut noise.' },
      { q: 'Can attackers clear their search history?', a: 'Clearing recent UI searches in Outlook only removes client history; it does not delete the Purview audit event.' }
    ],
    relatedSlugs: [
      'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained',
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir'
    ]
  },
  {
    slug: 'investigating-softdelete-and-harddelete-mailbox-tampering-events',
    title: 'Investigating SoftDelete and HardDelete Mailbox Tampering Events in M365',
    description: 'Differentiate SoftDelete vs. HardDelete in Exchange Online audit logs, detect anti-forensic Sent Items purging, and recover deleted attacker messages.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'SoftDelete HardDelete M365 audit log',
    mitreId: 'T1070 / Indicator Removal',
    readTime: '6 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'In Exchange Online logs, SoftDelete moves messages to Deleted Items or Recoverable Items\\Deletions, while HardDelete (Shift+Delete or Empty Recoverable Items) purges items to Recoverable Items\\Purges. Spikes of HardDelete from unfamiliar IPs immediately following Send events indicate an attacker erasing phishing evidence.',
    intro: 'When an intruder hijacks an employee’s mailbox to phish coworkers or send bogus invoices, they routinely delete every outbound message from Sent Items and then purge Deleted Items so the victim notices nothing on Monday morning.',
    deepDive: 'Depending on SingleItemRecoveryEnabled and Litigation Hold status, HardDelete emails remain recoverable by administrators for 14 to 30 days inside Recoverable Items\\Purges (via eDiscovery or Get-RecoverableItems). AuditVane rule AV-012 flags HardDelete operations automatically for immediate review.',
    fieldTable: [
      ['SoftDelete', 'Moved to Deleted Items / Deletions', 'Common normal cleanup; suspicious if automated on Sent Items'],
      ['HardDelete', 'Purged past Deleted Items folder', 'High-signal anti-forensic cleanup (AV-012)'],
      ['MoveToDeletedItems', 'Outlook UI delete button action', 'Inspect AffectedItems subjects'],
      ['RecoverableItems\\Purges', 'Backend hidden recovery store', 'Preserves deleted mail when SingleItemRecovery is True']
    ],
    jsonTitle: 'HardDelete AffectedItems AuditData Sample',
    jsonSample: '{\n  "Operation": "HardDelete",\n  "RecordType": 3,\n  "Workload": "Exchange",\n  "UserId": "hr.lead@contoso-demo.invalid",\n  "ClientIPAddress": "194.26.135.210",\n  "Folder": { "Path": "\\\\Sent Items" },\n  "AffectedItems": [{ "Subject": "FW: Updated Payroll Direct Deposit Form" }]\n}',
    commandTitle: 'Recover Purged Attacker Emails & Enable SingleItemRecovery',
    commandSample: 'Get-Mailbox -Identity "hr.lead@domain.com" | Format-List SingleItemRecoveryEnabled, RetainDeletedItemsFor\nGet-RecoverableItems -Identity "hr.lead@domain.com" -SourceFolder Purges | Select-Object Subject, LastModifiedTime',
    triageSteps: [
      'Inspect AV-012 HardDelete events in AuditVane and check the parent Folder path (especially \\Sent Items).',
      'Verify SingleItemRecoveryEnabled is True across mailboxes to protect evidence for 14–30 days.',
      'Use Get-RecoverableItems or Purview eDiscovery to dump purged attacker messages.'
    ],
    pitfalls: 'Exchange Single Item Recovery retention defaults to 14 days unless raised up to 30 days with Set-Mailbox -RetainDeletedItemsFor 30—act quickly during containment.',
    faqs: [
      { q: 'Can an attacker permanently bypass Litigation Hold via HardDelete?', a: 'No. If Litigation Hold or a Purview Retention Policy applies to the mailbox, Exchange preserves copies in DiscoveryHolds even after user-initiated purges.' },
      { q: 'Why does HardDelete show RecordType 3 instead of 2?', a: 'Batch item operations (deleting or moving multiple messages together) log under RecordType 3 (ExchangeItemGroup).' },
      { q: 'Does AuditVane show the subjects of purged emails?', a: 'Yes, when present in AuditData.AffectedItems, AuditVane flattens and displays them in the Event Inspector.' }
    ],
    relatedSlugs: [
      'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs',
      'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'add-mailboxpermission-fullaccess-delegation-persistence-detection',
    title: 'Add-MailboxPermission FullAccess Delegation Persistence Detection in M365',
    description: 'Hunt silent Exchange Online persistence where attackers grant FullAccess mailbox delegation to secondary accounts via Add-MailboxPermission.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Add-MailboxPermission audit log',
    mitreId: 'T1098.002',
    readTime: '6 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'Attackers with Exchange Admin rights frequently achieve silent persistence on high-value executive mailboxes by running Add-MailboxPermission -AccessRights FullAccess or Add-RecipientPermission -AccessRights SendAs for another compromised service account. Resetting the executive’s password alone does not remove delegated access.',
    intro: 'One of the classic containment failures in M365 incident response happens when the SOC resets the CEO’s password and revokes their tokens—only for the attacker to keep reading the CEO’s emails from a forgotten test account that was granted FullAccess two days earlier.',
    deepDive: 'In Purview UAL (RecordType 1), watch for Add-MailboxPermission, Add-RecipientPermission, and Set-Mailbox -GrantSendOnBehalfTo. Even if a regular user uses Outlook desktop Delegate Access, Exchange emits delegate updates that expose the User/Trustee added.',
    fieldTable: [
      ['Add-MailboxPermission', 'Grants read/write access to mailbox', 'Look for AccessRights=FullAccess'],
      ['Add-RecipientPermission', 'Grants SendAs impersonation right', 'Look for AccessRights=SendAs'],
      ['Set-Mailbox / GrantSendOnBehalfTo', 'Delegated sending permission', 'Reveals secondary account persistence'],
      ['LogonType = Delegate (2)', 'Access via delegated account', 'ExternalActor or mismatched UserId vs MailboxOwnerUPN']
    ],
    jsonTitle: 'Add-MailboxPermission FullAccess Event',
    jsonSample: '{\n  "Operation": "Add-MailboxPermission",\n  "Workload": "Exchange",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "Parameters": [\n    { "Name": "Identity", "Value": "ceo@contoso-demo.invalid" },\n    { "Name": "User", "Value": "svc-legacy-sync@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "FullAccess" }\n  ]\n}',
    commandTitle: 'Enumerate All Non-Inherited Mailbox Delegations',
    commandSample: 'Get-Mailbox -ResultSize Unlimited | Get-MailboxPermission |\n  Where-Object { ($_.IsInherited -eq $false) -and -not ($_.User -match "NT AUTHORITY\\\\SELF") } |\n  Select-Object Identity, User, AccessRights',
    triageSteps: [
      'Search AuditVane exports for Add-MailboxPermission, Add-RecipientPermission, and GrantSendOnBehalfTo.',
      'Run the full-tenant delegation audit script above on every executive and finance mailbox.',
      'Revoke unauthorized trustees via Remove-MailboxPermission and investigate the trustee account separately.'
    ],
    pitfalls: 'AutoMapping ($true by default) automatically mounts the executive mailbox into the delegate’s Outlook—attackers sometimes pass -AutoMapping $false to avoid leaving traces on shared workstations.',
    faqs: [
      { q: 'Does resetting the executive password stop FullAccess delegation?', a: 'No! Delegation lives on the mailbox ACL and grants access to the trustee account independently.' },
      { q: 'How does delegate access look in MailItemsAccessed?', a: 'MailboxOwnerUPN shows the target executive while UserId (and ClientIPAddress) shows the delegated attacker account.' },
      { q: 'Should I check SendAs permissions separately?', a: 'Yes, SendAs is stored separately from FullAccess and queried via Get-RecipientPermission.' }
    ],
    relatedSlugs: [
      'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'complete-bec-incident-response-playbook-from-first-alert-to-containment',
    title: 'Complete BEC Incident Response Playbook: First Alert to Verified Containment',
    description: 'Step-by-step Microsoft 365 Business Email Compromise triage playbook covering token revocation, inbox rules, OAuth apps, MFA cleanup, and UAL forensics.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'BEC incident response playbook M365',
    mitreId: 'T1566 / T1114 / T1098',
    readTime: '9 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Effective Microsoft 365 BEC containment requires executing six steps in order: disable/reset credentials, revoke refresh tokens (Revoke-MgUserSignInSession), purge rogue MFA methods, remove illicit OAuth consents, delete stealth Inbox/Transport/Forwarding rules, and pull Purview UAL + Entra Sign-In logs for scope.',
    intro: 'Too many teams treat a Microsoft 365 takeover like an old-fashioned password leak—resetting the password while leaving active refresh tokens, newly registered attacker Authenticator apps, OAuth enterprise applications, and forwarding rules intact. A disciplined playbook closes every re-entry door at once.',
    deepDive: 'Using AuditVane’s dual CSV + JSON timeline lets one analyst inspect Entra sign-ins, MFA changes, OAuth grants, Inbox Rules, and MailItemsAccessed in one local browser window and export a Markdown incident report for stakeholders.',
    fieldTable: [
      ['1. Token & Session Kill', 'Revoke-MgUserSignInSession', 'Invalidates stolen AiTM/PRT refresh tokens'],
      ['2. Credential & MFA Reset', 'Delete unrecognized Auth Methods', 'Prevents attacker MFA re-entry'],
      ['3. Persistence Purge', 'Inbox Rules, Forwarding, OAuth Grants', 'Clears AV-001, AV-005, AV-008 artifacts'],
      ['4. Blast Radius Scope', 'MailItemsAccessed, Send, FileDownloaded', 'Identifies PII, financial fraud, or SharePoint leak']
    ],
    jsonTitle: 'End-to-End Multi-Stage BEC Timeline Indicators',
    jsonSample: '{\n  "Stage1_InitialAccess": "Entra SignIn -> RiskLevel: High / AiTM Replay",\n  "Stage2_Persistence": "Entra Audit -> User registered security info",\n  "Stage3_Recon": "Purview UAL -> SearchQueryInitiatedExchange (wire)",\n  "Stage4_Evasion": "Purview UAL -> New-InboxRule (MoveToFolder: RSS Feeds)"\n}',
    commandTitle: 'Rapid M365 User Containment Script (Microsoft.Graph)',
    commandSample: 'Connect-MgGraph -Scopes "User.ReadWrite.All","UserAuthenticationMethod.ReadWrite.All"\n$upn = "victim@domain.com"\nRevoke-MgUserSignInSession -UserId $upn\nGet-MgUserAuthenticationMethod -UserId $upn | Format-Table Id, AdditionalProperties',
    triageSteps: [
      'Export 30 days of Entra Sign-In JSON + 90 days of Purview UAL CSV immediately before starting cleanup.',
      'Disable account temporarily or reset password AND run Revoke-MgUserSignInSession.',
      'Drop exported logs into AuditVane to surface every triggered rule (AV-001 through AV-012).',
      'Audit financial transactions out-of-band (phone verification) if any vendor/wire threads appear in MailItemsAccessed.'
    ],
    pitfalls: 'Resetting a password in Entra ID without explicitly calling Revoke-MgUserSignInSession does not always terminate every active OAuth session or persistent refresh token immediately.',
    faqs: [
      { q: 'Should I reset the password first or revoke sessions first?', a: 'Disable/reset password first (or block sign-in), then immediately run Revoke-MgUserSignInSession so the attacker cannot use an active session to reset MFA right back.' },
      { q: 'How long does it take for Revoke-MgUserSignInSession to kick out an attacker?', a: 'Refresh tokens invalidate immediately, while existing short-lived access tokens expire within ~60 minutes (faster if Continuous Access Evaluation applies).' },
      { q: 'Can AuditVane export a clean report for management or cyber insurance?', a: 'Yes—click Export Markdown Report or Export IOCs JSON after triaging the merged logs.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'legacy-exchange-protocols-imap-pop3-smtp-auth-audit-log-hunting',
    title: 'Legacy Exchange Protocols (IMAP, POP3, SMTP Auth) Audit Log Hunting',
    description: 'Detect MFA-bypassing legacy protocol sign-ins (IMAP4, POP3, Authenticated SMTP, Exchange ActiveSync) across Entra Sign-In and Purview logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'IMAP4 POP3 SMTP Auth Entra sign-in hunting',
    mitreId: 'T1078.004 / T1110',
    readTime: '6 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Legacy authentication protocols like IMAP4, POP3, Authenticated SMTP, and older Exchange ActiveSync clients do not support interactive MFA prompts, making them prime targets for password spraying and silent mail theft. AuditVane rule AV-002 automatically flags every event with legacy clientAppUsed values.',
    intro: 'Even in organizations claiming "100% MFA coverage," legacy exceptions left on service accounts, scan-to-email printers, or misconfigured Conditional Access policies leave IMAP4 and POP3 wide open for automated credential stuffing.',
    deepDive: 'In Entra Sign-In JSON exports, inspect clientAppUsed for IMAP4, POP3, Authenticated SMTP, SMTP, MAPI Over HTTP (older), or Other clients. Even failed legacy attempts (Error 50126) confirm attackers are actively spraying that protocol against your tenant.',
    fieldTable: [
      ['IMAP4 / POP3', 'Bulk plaintext mail retrieval protocols', 'High risk of silent mailbox download'],
      ['Authenticated SMTP / SMTP', 'Outbound mail relay auth', 'Abused for high-volume spam/phishing'],
      ['Other clients', 'Legacy ADAL/unclassified basic auth', 'Often missed by narrow CA rules'],
      ['status.errorCode = 0 on IMAP4', 'Successful legacy login without MFA', 'Immediate Critical triage (AV-002)']
    ],
    jsonTitle: 'Legacy IMAP4 Sign-In JSON Record',
    jsonSample: '{\n  "userPrincipalName": "sales.rep@contoso-demo.invalid",\n  "clientAppUsed": "IMAP4",\n  "ipAddress": "45.155.205.19",\n  "conditionalAccessStatus": "notApplied",\n  "status": { "errorCode": 0 }\n}',
    commandTitle: 'Disable Legacy Protocols Tenant-Wide & Per Mailbox',
    commandSample: 'Set-AuthenticationPolicy -Identity "Block Legacy Auth" -AllowBasicAuthImap:$false -AllowBasicAuthPop:$false -AllowBasicAuthSmtp:$false\nGet-CASMailbox -Identity "sales.rep@domain.com" | Set-CASMailbox -ImapEnabled $false -PopEnabled $false -SmtpClientAuthenticationDisabled $true',
    triageSteps: [
      'Filter Entra Sign-In logs in AuditVane by rule AV-002 to locate every legacy protocol hit.',
      'Distinguish successful (errorCode 0) legacy logins from blocked/sprayed failures (50126 / 53003).',
      'Block IMAP, POP3, and SMTP Auth via Conditional Access AND Exchange Authentication Policies.'
    ],
    pitfalls: 'Blocking legacy auth in Conditional Access alone still lets password validation hit Entra before CA evaluates—meaning attackers can still confirm valid passwords unless Exchange Authentication Policies reject basic auth at the front door.',
    faqs: [
      { q: 'Did Microsoft already disable Basic Authentication globally?', a: 'Microsoft deprecated Basic Auth for IMAP/POP/EWS, yet Authenticated SMTP exceptions and OAuth-wrapped IMAP clients still appear in tenant logs and require explicit Conditional Access + CAS checks.' },
      { q: 'What does clientAppUsed = Other clients mean?', a: 'It represents legacy non-browser protocols like older Office desktop components, autodiscover, or basic-auth scripts.' },
      { q: 'Does AuditVane flag failed IMAP4 password sprays too?', a: 'Yes, AV-002 highlights all legacy protocol entries so you can audit both successful breaches and active spray targets.' }
    ],
    relatedSlugs: [
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  }
];

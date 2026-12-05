export const PILLAR_2_POSTS = [
  {
    slug: 'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
    layoutVariant: 'playbook',
    title: 'Detecting Malicious New-InboxRule and Set-InboxRule in Microsoft 365 Audit Logs',
    description: 'Spot BEC attackers hiding invoice replies and phishing evidence using New-InboxRule and Set-InboxRule parameters in Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-InboxRule audit log detection',
    mitreId: 'T1114.003',
    readTime: '11 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'When Business Email Compromise attackers take over an Exchange Online mailbox, they routinely execute New-InboxRule or Set-InboxRule to mark replies read, delete phishing warnings, divert emails to RSS Feeds or Conversation History, or forward mail externally. Inspect AuditData.Parameters for MoveToFolder, DeleteMessage, MarkAsRead, ForwardTo, and RedirectTo—all flagged automatically by AuditVane rule AV-001.',
    intro: [
      'Nearly every successful Microsoft 365 Business Email Compromise follows an unmistakable post-exploitation playbook: within minutes of replaying a stolen AiTM session cookie or logging in via compromised credentials, the attacker opens Outlook settings or Exchange REST APIs to plant a stealth Inbox Rule before sending a single fraudulent wire request.',
      'Why? Because the attacker needs uninterrupted control over the conversation. If an Accounts Payable clerk replies "Wait—why did your banking routing number change?" or a coworker asks "Did you really send that shared document?", a well-placed rule intercepts the reply, marks it read, and sweeps it out of the Inbox before the victim ever spots it.'
    ],
    deepDive: [
      'In Microsoft Purview Unified Audit Logs (RecordType 1: ExchangeAdmin), PowerShell, REST, and admin-portal rule changes emit New-InboxRule, Set-InboxRule, or Enable-InboxRule with a richly populated Parameters array inside AuditData JSON. Attackers deliberately disguise rule names using single punctuation symbols like ".", "..", "-", or harmless-looking labels like "Sync" or "Archive1".',
      'Inspecting the flattened Parameters tells you the exact filter conditions (SubjectOrBodyContainsWords, From, SentOnlyToMe) and actions (MoveToFolder, MarkAsRead, DeleteMessage, ForwardTo, ForwardAsAttachmentTo, RedirectTo). AuditVane rule AV-001 automatically flattens Parameters and raises a Critical alert whenever stealth hiding folders or external diversion flags appear.'
    ],
    scenario: [
      'At 08:12 UTC, an attacker replays an Evilginx session cookie into a finance director’s account from 185.220.101.45 using axios/1.7.7. After searching Exchange for "wire transfer OR invoice OR ACH" at 08:14 UTC, the attacker runs New-InboxRule at 08:18 UTC named ".." targeting messages containing "invoice;wire;payment" with MoveToFolder="RSS Feeds" and MarkAsRead="True".',
      'Over the next 48 hours, three vendor confirmation emails land silently inside RSS Feeds marked as read while the finance director sees an ordinary empty Inbox—until AuditVane flags AV-001 on the Purview UAL export and reveals both the exact rule criteria and the attacker IP.'
    ],
    fieldTable: [
      ['Parameters.Name', 'Display label assigned to the inbox rule', 'Single characters (., .., -) or fake "Sync" names'],
      ['Parameters.MoveToFolder', 'Destination folder where intercepted mail moves', 'RSS Feeds, Conversation History, Deleted Items, Junk'],
      ['Parameters.MarkAsRead = True', 'Clears bold unread notification badge', 'Nearly universal in stealth BEC hiding rules'],
      ['Parameters.DeleteMessage = True', 'Deletes matching messages immediately', 'Silences phishing replies and security alerts'],
      ['Parameters.ForwardTo / RedirectTo', 'Forwards/redirects copies externally', 'Exposes attacker external drop mailbox'],
      ['Parameters.SubjectOrBodyContainsWords', 'Keywords targeted by the attacker', 'invoice, wire, bank, ACH, payment, phishing, hacked']
    ],
    comparisonTitle: 'Benign Employee Inbox Rules vs. Malicious BEC Rule Signatures',
    comparisonHeaders: ['Rule Attribute', 'Typical Employee Productivity Rule', 'BEC Attacker Stealth Rule'],
    comparisonRows: [
      ['Rule Name', 'Descriptive ("Newsletters", "Jira Alerts")', 'Punctuation (".", "..", "1") or random characters'],
      ['Target Folder', 'Custom named project folders', 'Built-in neglected folders (RSS Feeds, Conversation History, Trash)'],
      ['MarkAsRead + DeleteMessage', 'Rarely combined with keyword traps', 'Almost always MarkAsRead=True or DeleteMessage=True'],
      ['Originating ClientIP', 'Corporate office or home ISP', 'Foreign VPS, Tor exit, or residential proxy IP']
    ],
    jsonTitle: 'Stealth BEC New-InboxRule AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:18:55Z",\n  "Operation": "New-InboxRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "finance.director@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45:51422",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "SubjectOrBodyContainsWords", "Value": "invoice;wire;payment" },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" },\n    { "Name": "MarkAsRead", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice how every crucial IOC lives inside the nested Parameters array. Once AuditVane flattens the JSON, AuditData.Parameters.SubjectOrBodyContainsWords reveals the exact fraud keywords and AuditData.Parameters.MoveToFolder points responders directly to RSS Feeds to recover intercepted messages.'
    ],
    commandTitle: 'Inspect, Export & Remove Malicious Mailbox Inbox Rules via PowerShell',
    commandSample: 'Connect-ExchangeOnline\nGet-InboxRule -Mailbox "finance.director@domain.com" -IncludeHidden |\n  Format-List Name, RuleIdentity, Enabled, Priority, SubjectOrBodyContainsWords, MoveToFolder, DeleteMessage, MarkAsRead, ForwardTo, RedirectTo\n# Remove confirmed attacker rule:\nRemove-InboxRule -Mailbox "finance.director@domain.com" -Identity ".." -Confirm:$false',
    commandOutputTitle: 'Sample PowerShell Inbox Rule Audit Output',
    commandOutputSample: 'Name                       : ..\nEnabled                    : True\nSubjectOrBodyContainsWords : {invoice, wire, payment}\nMoveToFolder               : RSS Feeds\nMarkAsRead                 : True',
    triageSteps: [
      'Drop exported Purview UAL CSV files into AuditVane and click any AV-001 Critical card to filter all inbox rule mutations.',
      'Run Get-InboxRule -Mailbox <UPN> -IncludeHidden immediately to inspect both visible and hidden MAPI rules on the live mailbox.',
      'Before deleting the rule, check the destination folder (e.g., RSS Feeds, Conversation History, Deleted Items) for intercepted vendor or victim correspondence.',
      'Remove the malicious rule via Remove-InboxRule and inspect Sent Items + Recoverable Items for outbound fraudulent emails.',
      'Revoke all active user sessions (Revoke-MgUserSignInSession), reset the password, and audit Entra MFA methods (AV-004) and OAuth consents (AV-005).',
      'Sweep all other tenant mailboxes via PowerShell to ensure the attacker did not pivot laterally and plant similar rules elsewhere.'
    ],
    verificationChecklist: [
      'Get-InboxRule -IncludeHidden confirms zero suspicious or unnamed rules remain.',
      'All emails inside RSS Feeds / Conversation History / Deleted Items reviewed and restored if legitimate.',
      'Session tokens revoked and MFA methods verified with the employee out-of-band.'
    ],
    pitfalls: [
      'Do not rely solely on New-InboxRule when searching audit logs! Outlook on the Web (OWA) and EWS clients routinely log UpdateInboxRules instead of New-InboxRule, and modifying an existing benign rule logs Set-InboxRule.',
      'Simply deleting a malicious rule does NOT automatically move diverted vendor emails back to the Inbox, nor does it revoke the stolen refresh token the attacker used to create it.'
    ],
    faqs: [
      { q: 'Does New-InboxRule capture rules created in Outlook on the Web (OWA)?', a: 'OWA often emits UpdateInboxRules rather than New-InboxRule—which is why AuditVane rule AV-001 monitors New-InboxRule, Set-InboxRule, and UpdateInboxRules together.' },
      { q: 'Why do BEC attackers move mail to RSS Feeds or Conversation History?', a: 'Those are standard hidden-in-plain-sight Exchange folders employees almost never open, letting attackers read intercepted replies cleanly without generating unread counts.' },
      { q: 'Can an attacker hide an inbox rule from Get-InboxRule?', a: 'Hidden MAPI rules vanish from standard Outlook UI and standard Get-InboxRule unless you explicitly include the -IncludeHidden parameter.' },
      { q: 'Does AuditVane show the rule parameters without PowerShell?', a: 'Yes—click any flagged AV-001 event row in AuditVane to view every flattened Parameters.* key in the Event Inspector.' }
    ],
    relatedSlugs: [
      'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules',
      'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules',
    layoutVariant: 'reference',
    title: 'UpdateInboxRules vs. New-InboxRule: Hunting Hidden EWS & MAPI Rules',
    description: 'Understand the forensic difference between UpdateInboxRules and New-InboxRule in Exchange Online audit logs and how to uncover hidden MAPI rules.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'UpdateInboxRules vs New-InboxRule',
    mitreId: 'T1114.003 / T1564.008',
    readTime: '10 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'New-InboxRule records Exchange REST/PowerShell cmdlet rule creation with explicit Parameters, whereas UpdateInboxRules fires when OWA, Outlook desktop, EWS, or MAPI clients alter rules—embedding actions inside OperationProperties (RuleOperation, RuleActions) and enabling attackers using EWS/MAPI tooling to craft corrupted hidden rules invisible without -IncludeHidden or MFCMAPI.',
    intro: [
      'One of the costliest gaps in legacy SIEM alert rules is filtering Exchange Online logs solely for Operation == "New-InboxRule". In reality, whenever a threat actor opens Outlook on the Web inside a replayed AiTM session or runs an automated EWS script, Exchange Online logs UpdateInboxRules instead.',
      'Even trickier, offensive MAPI frameworks (such as Ruler or custom EWS scripts) manipulate low-level MAPI rule properties directly—stripping or corrupting rule provider strings so the rule executes silently on Exchange servers while disappearing from Outlook’s Rules & Alerts dialog.'
    ],
    deepDive: [
      'Inside Purview AuditData, UpdateInboxRules records populate an OperationProperties array containing RuleOperation (Add, Modify, Delete), RuleCondition, and RuleActions (often a serialized JSON sub-array listing MoveToFolder or MarkAsRead), alongside ClientInfoString showing whether OWA, Outlook, or an EWS client triggered the change.',
      'When an attacker creates a hidden MAPI rule by omitting PR_RULE_MSG_NAME or altering PR_RULE_PROVIDER, standard Get-InboxRule omits it completely. Passing -IncludeHidden reveals nearly all hidden MAPI rules, while inspecting the mailbox’s Top of Information Store -> Inbox associated contents table via MFCMAPI catches even heavily corrupted MAPI rule blobs.'
    ],
    scenario: [
      'An executive reports that invoices from a major supplier vanish seconds after arrival, yet Helpdesk checks Outlook Desktop Rules and runs Get-InboxRule in PowerShell—seeing zero rules. Believing Exchange is glitching, they escalate to DFIR.',
      'The responder exports Purview UAL logs into AuditVane and spots an UpdateInboxRules entry from 194.26.135.210 with ClientInfoString="Client=OWA;Action=Options" and RuleActions containing MoveToFolder="Deleted Items". Running Get-InboxRule -IncludeHidden immediately exposes the hidden rule that standard Get-InboxRule skipped.'
    ],
    fieldTable: [
      ['New-InboxRule / Set-InboxRule', 'Exchange Admin / REST / PowerShell path', 'Explicit Parameters.* dictionary in AuditData'],
      ['UpdateInboxRules', 'OWA, Outlook MAPI/RPC, and EWS clients', 'Inspect OperationProperties.RuleActions & RuleOperation'],
      ['OperationProperties.RuleOperation', 'Add, Modify, or Delete action flag', 'Verify unexpected Add/Modify from foreign IP'],
      ['ClientInfoString', 'Client protocol origin', 'Distinguishes OWA browser vs. EWS/MAPI scripts'],
      ['-IncludeHidden switch', 'Reveals hidden MAPI rules in PowerShell', 'Mandatory during every BEC mailbox check'],
      ['MFCMAPI Associated Contents', 'Low-level MAPI property table editor', 'Removes corrupted rules missing PR_RULE_MSG_NAME']
    ],
    comparisonTitle: 'New-InboxRule vs. UpdateInboxRules Forensic Telemetry',
    comparisonHeaders: ['Feature', 'New-InboxRule / Set-InboxRule', 'UpdateInboxRules'],
    comparisonRows: [
      ['Typical Client Origin', 'PowerShell, Exchange Admin Center, REST APIs', 'OWA webmail, Outlook Desktop, EWS, MAPI tools'],
      ['Purview RecordType', '1 (ExchangeAdmin)', '2 (ExchangeItem) or 1 depending on path'],
      ['Where Actions Are Stored', 'AuditData.Parameters array', 'AuditData.OperationProperties (RuleActions JSON)'],
      ['Hidden MAPI Risk', 'Standard visible Exchange rule', 'Can hide from UI/standard Get-InboxRule']
    ],
    jsonTitle: 'UpdateInboxRules AuditData Structure with RuleActions',
    jsonSample: '{\n  "CreationTime": "2026-12-01T10:04:12Z",\n  "Operation": "UpdateInboxRules",\n  "UserId": "exec@contoso-demo.invalid",\n  "ClientIPAddress": "194.26.135.210",\n  "ClientInfoString": "Client=OWA;Action=Options",\n  "OperationProperties": [\n    { "Name": "RuleOperation", "Value": "Add" },\n    { "Name": "RuleName", "Value": " " },\n    { "Name": "RuleActions", "Value": "[{\\"ActionType\\":\\"MoveToFolder\\",\\"Folder\\":\\"Deleted Items\\"},{\\"ActionType\\":\\"MarkAsRead\\",\\"Value\\":true}]" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice two stealth tricks inside this payload: RuleName is a single blank space (" "), and RuleActions lives as an escaped JSON string nested inside OperationProperties.Value. AuditVane surfaces OperationProperties.RuleActions directly in the Event Inspector and fires AV-001 automatically.'
    ],
    commandTitle: 'Sweep Hidden MAPI Rules & Hunt UpdateInboxRules in PowerShell',
    commandSample: '# 1. Hunt UpdateInboxRules across tenant:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -Operations UpdateInboxRules,New-InboxRule,Set-InboxRule -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000\n# 2. Check live mailbox INCLUDING hidden MAPI rules:\nGet-InboxRule -Mailbox "exec@domain.com" -IncludeHidden | Format-Table Name, RuleIdentity, Enabled, Description -Wrap',
    commandOutputTitle: 'Sample Hidden Rule Output (-IncludeHidden)',
    commandOutputSample: 'Name RuleIdentity        Enabled Description\n---- ------------        ------- -----------\n     98412309841209381   True    If the message includes "wire", move to Deleted Items and mark as read.',
    triageSteps: [
      'Update SIEM and Purview searches to always include UpdateInboxRules alongside New-InboxRule, Set-InboxRule, and Enable-InboxRule.',
      'Drop UAL exports into AuditVane—rule AV-001 inspects UpdateInboxRules RuleActions strings automatically.',
      'During live containment, ALWAYS append -IncludeHidden to Get-InboxRule.',
      'If a rule still executes after Get-InboxRule -IncludeHidden appears blank, inspect the mailbox Inbox Associated Contents table via MFCMAPI to purge corrupted MAPI rule items.',
      'Check ClientInfoString to determine whether OWA cookie replay or an EWS/MAPI script planted the rule.',
      'Revoke refresh tokens and review Entra Sign-Ins for that same window.'
    ],
    verificationChecklist: [
      'UpdateInboxRules operations audited across the full compromise timeframe.',
      'Get-InboxRule -IncludeHidden returned zero unauthorized or blank-named rules.',
      'Inbox delivery verified working normally via test email after rule deletion.'
    ],
    pitfalls: [
      'Be careful when passing blank or whitespace Rule Names (`" "`) into Remove-InboxRule—always delete by the numeric `RuleIdentity` GUID (`Remove-InboxRule -Mailbox user@domain.com -Identity 98412309841209381`) rather than by `-Name`.',
      'Also remember that deleting a rule via OWA or Outlook triggers an UpdateInboxRules event with RuleOperation="Delete"—do not mistake your own SOC remediation timestamp for attacker activity.'
    ],
    faqs: [
      { q: 'Can an attacker make an Exchange inbox rule completely invisible in Outlook?', a: 'Yes. Modifying MAPI rule properties via EWS/MAPI tools can hide rules from Outlook UI and standard Get-InboxRule—requiring -IncludeHidden or MFCMAPI to uncover.' },
      { q: 'Does Get-InboxRule -IncludeHidden catch every hidden rule?', a: 'It catches the vast majority of hidden rules; rare corrupted rules missing PR_RULE_PROVIDER require MFCMAPI cleanup.' },
      { q: 'Does AuditVane flag UpdateInboxRules automatically?', a: 'Yes, AuditVane AV-001 evaluates UpdateInboxRules and inspects nested RuleActions strings for DeleteMessage, MarkAsRead, MoveToFolder, and forwarding.' },
      { q: 'Why does UpdateInboxRules sometimes show RecordType 2 instead of 1?', a: 'Exchange treats OWA/MAPI mailbox rule updates as mailbox item/folder operations (RecordType 2) rather than Exchange Admin cmdlets (RecordType 1).' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history',
      'clientinfostring-values-in-exchange-online-audit-logs-explained'
    ]
  },
  {
    slug: 'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history',
    layoutVariant: 'walkthrough',
    title: 'How BEC Attackers Hide Emails in RSS Feeds, Conversation History & Archive Folders',
    description: 'Why Microsoft 365 threat actors divert replies to RSS Feeds and Conversation History, and how to hunt folder manipulation in Purview logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'BEC hide emails RSS Feeds Conversation History',
    mitreId: 'T1564.008',
    readTime: '9 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'BEC actors move incoming replies to RSS Feeds, Conversation History, Deleted Items, or Junk Email paired with MarkAsRead=True because employees almost never open these default Exchange folders. That lets attackers quietly impersonate the victim and intercept bank-verification emails while keeping the victim’s Inbox completely normal.',
    intro: [
      'If an attacker wants to silence a target, why don’t they simply delete every incoming email? Because during payment-diversion fraud, the attacker actively needs to read and reply to the vendor’s follow-up questions ("Please confirm the new routing code", "When will the wire settle?").',
      'Moving intercepted threads into obscure built-in folders like RSS Feeds, Conversation History, Notes, or Sync Issues—combined with MarkAsRead=True—creates a private attacker inbox right inside the victim’s own Exchange mailbox.'
    ],
    deepDive: [
      'Exchange Online provisions several legacy folders inside every mailbox by default regardless of whether the user uses RSS or Skype for Business. Because MoveToFolder targets an existing well-known folder GUID/name, the rule never fails due to missing folder errors and requires zero custom folder creation.',
      'Even worse, once containment teams notice a malicious rule and delete it immediately, those hidden vendor emails remain buried inside RSS Feeds or Conversation History unless an analyst explicitly inspects Get-MailboxFolderStatistics and restores the missed business threads.'
    ],
    scenario: [
      'An accounts receivable specialist calls IT wondering why a key customer stopped replying to invoices for ten days. The IT technician glances at the Inbox and Sent Items—nothing looks odd—until AuditVane flags AV-001 on Purview logs showing MoveToFolder="Conversation History" and MarkAsRead="True" triggered on the customer’s domain.',
      'Opening Conversation History reveals 22 unread-to-the-user messages where the attacker swapped bank details and negotiated a \$140,000 transfer right under the employee’s nose.'
    ],
    fieldTable: [
      ['RSS Feeds', 'Built-in Outlook RSS subscription folder', 'Near-zero legitimate use today; #1 BEC hiding spot'],
      ['Conversation History', 'Legacy Skype/Teams chat archive folder', 'Blends into folder tree near Inbox/Sent'],
      ['Sync Issues / Conflicts', 'Outlook diagnostic hidden/low-visibility folder', 'Occasionally abused by advanced EWS kits'],
      ['Deleted Items + MarkAsRead', 'Trash folder with unread badge suppressed', 'Stops employee noticing Trash item count spike'],
      ['Archive / Junk Email', 'Low-attention default Exchange folders', 'Common fallback if RSS Feeds already monitored'],
      ['CreateFolder event', 'Custom folder created by attacker', 'Watch for odd single-character folders in UAL']
    ],
    comparisonTitle: 'Folder Hiding Targets & Forensic Check Methods',
    comparisonHeaders: ['Target Folder', 'Why Attackers Choose It', 'How to Inspect Quickly'],
    comparisonRows: [
      ['RSS Feeds', 'Present in every mailbox; almost never opened', 'Get-MailboxFolderStatistics | match RSS'],
      ['Conversation History', 'Looks like normal Microsoft Teams history', 'Inspect ItemsInFolder & recent Item creation dates'],
      ['Deleted Items', 'Users expect deleted junk there; blends in', 'Filter Purview MoveToDeletedItems & SoftDelete'],
      ['Custom Hidden Folder', 'Created silently via EWS/MAPI', 'Hunt FolderBind / Create events in UAL RecordType 2']
    ],
    jsonTitle: 'Folder-Hiding Rule Parameters Targeting Conversation History',
    jsonSample: '{\n  "CreationTime": "2026-12-01T11:05:19Z",\n  "Operation": "New-InboxRule",\n  "UserId": "ar.specialist@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "Parameters": [\n    { "Name": "Name", "Value": "Archive Sync" },\n    { "Name": "From", "Value": "accounts@vendor-partner.invalid" },\n    { "Name": "MoveToFolder", "Value": "Conversation History" },\n    { "Name": "MarkAsRead", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice the deceptive rule name ("Archive Sync") paired with a specific external vendor email address (From) and Conversation History destination—signaling targeted invoice interception rather than generic spam.'
    ],
    commandTitle: 'Audit Unexpected Folder Growth Across Compromised Mailboxes',
    commandSample: 'Get-MailboxFolderStatistics -Identity "ar.specialist@domain.com" |\n  Where-Object { $_.FolderPath -match "RSS|Conversation|Deleted|Archive|Sync Issues|Junk" } |\n  Select-Object FolderPath, ItemsInFolder, FolderSize, @{N="Newest";E={$_.NewestItemReceivedDate}} | Format-Table -AutoSize',
    commandOutputTitle: 'Sample Folder Statistics Output',
    commandOutputSample: 'FolderPath            ItemsInFolder FolderSize       Newest\n----------            ------------- ----------       ------\n/RSS Feeds                       22 4.8 MB           12/04/2026 09:42:11\n/Conversation History             0 0 B',
    triageSteps: [
      'Inspect AuditVane AV-001 alerts for MoveToFolder values referencing RSS Feeds, Conversation History, Deleted Items, Junk, or Archive.',
      'Run Get-MailboxFolderStatistics on the compromised mailbox to spot recent items sitting in obscure folders.',
      'Review and preserve every attacker-intercepted email inside those folders (via eDiscovery or OWA after session revocation) before clearing them.',
      'Search Purview UAL for Create / CreateFolder operations from the attacker IP in case a custom hidden folder was created.',
      'Delete the malicious Inbox Rule and move legitimate vendor/customer replies back into the Inbox.',
      'Contact affected external partners by phone to verify no fraudulent payment instructions were acted upon.'
    ],
    verificationChecklist: [
      'RSS Feeds, Conversation History, and Deleted Items inspected for hidden attacker threads.',
      'Legitimate missed business emails exported/restored cleanly.',
      'Zero unexpected custom folders present in Get-MailboxFolderStatistics.'
    ],
    pitfalls: [
      'Never purge RSS Feeds or Conversation History blindly before checking their contents! Important legal, financial, and vendor warning emails frequently sit preserved inside those folders and provide critical evidence of who the attacker targeted.',
      'Also note that localized non-English Exchange mailboxes use translated folder names (e.g., Flux RSS in French or RSS-Feeds in German)—check FolderPath patterns carefully in international tenants.'
    ],
    faqs: [
      { q: 'Does Microsoft Defender automatically block rules moving email to RSS Feeds?', a: 'Not consistently by default; SOC teams should monitor New-InboxRule and UpdateInboxRules proactively via Sentinel or Purview alerts.' },
      { q: 'Can attackers create a brand-new folder instead of using RSS Feeds?', a: 'Yes—via CreateFolder in EWS/OWA. Monitor RecordType 2 Create operations alongside InboxRule changes.' },
      { q: 'Does AuditVane flag RSS Feeds and Conversation History automatically?', a: 'Yes! Rule AV-001 explicitly checks MoveToFolder parameters matching RSS, Conversation History, Deleted Items, Junk, and Archive.' },
      { q: 'What happens if I delete the rule without checking RSS Feeds?', a: 'New emails will land in the Inbox again, but all previously hidden vendor replies remain sitting unnoticed inside RSS Feeds.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'investigating-softdelete-and-harddelete-mailbox-tampering-events',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'investigating-external-email-forwarding-set-mailbox-and-transport-rules',
    layoutVariant: 'hunting',
    title: 'Investigating External Email Forwarding: Set-Mailbox and Transport Rules in UAL',
    description: 'Hunt unauthorized ForwardingSmtpAddress mailbox edits, New-TransportRule redirections, and outbound spam filter overrides in Microsoft 365 logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-Mailbox ForwardingSmtpAddress audit log',
    mitreId: 'T1114.003',
    readTime: '10 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'While regular users abuse Inbox Rules, compromised Exchange Admins or mailbox owners configure persistent external diversion using Set-Mailbox (ForwardingSmtpAddress), New-TransportRule (BlindCopyTo / RedirectMessageTo), or Set-HostedOutboundSpamFilterPolicy (AutoForwardingMode=On). AuditVane rule AV-008 flags all four external forwarding paths automatically.',
    intro: [
      'Microsoft Defender for Office 365 blocks automatic external email forwarding by default through the Outbound Spam Filter Policy. Unfortunately, when an adversary compromises an Exchange Administrator account—or targets a tenant where admins previously set AutoForwardingMode to On for a legacy workflow—they gain access to silent mailbox-level and tenant-level mail exfiltration.',
      'Unlike Inbox Rules, Exchange Transport Rules (ETRs) and mailbox ForwardingSmtpAddress properties do NOT appear inside Outlook’s Rules menu and never show up under Get-InboxRule—meaning analysts who only audit inbox rules completely miss ongoing tenant-wide mail theft.'
    ],
    deepDive: [
      'Inspecting RecordType 1 (ExchangeAdmin) in Purview UAL exposes four key exfiltration mutations: Set-Mailbox with ForwardingSmtpAddress or ForwardingAddress (especially paired with DeliverToMailboxAndForward=True so the victim notices zero missing mail), New-TransportRule / Set-TransportRule redirecting or blind-copying messages externally, and Set-HostedOutboundSpamFilterPolicy weakening tenant auto-forward blocks.',
      'AuditVane rule AV-008 automatically detects all four cmdlets across Purview UAL exports and surfaces the exact external SMTP address inside the Event Inspector.'
    ],
    scenario: [
      'After compromising an IT helpdesk technician who holds Exchange Administrator rights, an attacker spends 90 seconds running Set-HostedOutboundSpamFilterPolicy to permit external forwarding, then runs Set-Mailbox on the CFO’s account adding ForwardingSmtpAddress="smtp:accounting-audit@external-drop.invalid" with DeliverToMailboxAndForward=$true.',
      'Even after the CFO resets their password three weeks later, every incoming M&A contract continues forwarding silently externally until AuditVane flags AV-008 on a 30-day ExchangeAdmin UAL sweep.'
    ],
    fieldTable: [
      ['Set-Mailbox / ForwardingSmtpAddress', 'Mailbox-level SMTP redirect property', 'DeliverToMailboxAndForward=True hides theft from victim'],
      ['Set-Mailbox / ForwardingAddress', 'Forwards via internal MailUser/Contact object', 'Stealthier if attacker created an external MailContact first'],
      ['New-TransportRule / BlindCopyTo', 'Organization-wide Exchange mail flow rule', 'Can silently BCC entire departments externally'],
      ['New-TransportRule / RedirectMessageTo', 'Diverts mail before reaching user inbox', 'Invisible to user InboxRule lists'],
      ['Set-HostedOutboundSpamFilterPolicy', 'Tenant outbound auto-forward guardrail', 'AutoForwardingMode = On unlocks external exfiltration'],
      ['New-MailContact / New-MailUser', 'External contact created in Exchange directory', 'Often paired with ForwardingAddress redirection']
    ],
    commandTitle: 'Audit Every Active Mailbox, Contact & Transport Forwarding Path',
    commandSample: 'Connect-ExchangeOnline\nGet-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress -ne $null -or $_.ForwardingAddress -ne $null } | Select-Object UserPrincipalName, ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward\nGet-TransportRule | Where-Object { $_.BlindCopyTo -or $_.RedirectMessageTo -or $_.CopyTo } | Format-Table Name, State, BlindCopyTo, RedirectMessageTo\nGet-HostedOutboundSpamFilterPolicy | Format-Table Name, AutoForwardingMode',
    commandOutputTitle: 'Sample Forwarding Audit Discovery',
    commandOutputSample: 'UserPrincipalName                  ForwardingSmtpAddress                      DeliverToMailboxAndForward\n-----------------                  ---------------------                      --------------------------\nfinance.director@contoso.invalid   smtp:accounting-audit@external-drop.invalid True',
    comparisonTitle: 'Inbox Rule Forwarding vs. Mailbox & Transport Forwarding',
    comparisonHeaders: ['Forwarding Layer', 'Who Can Configure?', 'PowerShell Audit Cmdlet'],
    comparisonRows: [
      ['Inbox Rule (ForwardTo / RedirectTo)', 'Mailbox Owner (OWA / Outlook)', 'Get-InboxRule -Mailbox <UPN> -IncludeHidden'],
      ['Mailbox ForwardingSmtpAddress', 'Exchange Admin / Helpdesk', 'Get-Mailbox | Where ForwardingSmtpAddress -ne $null'],
      ['Exchange Transport Rule (ETR)', 'Exchange / Org Management Admin', 'Get-TransportRule'],
      ['Outbound Spam Policy', 'Exchange / Security Admin', 'Get-HostedOutboundSpamFilterPolicy']
    ],
    jsonTitle: 'Set-Mailbox External Forwarding AuditData Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:21:11Z",\n  "Operation": "Set-Mailbox",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "Parameters": [\n    { "Name": "Identity", "Value": "finance.director@contoso-demo.invalid" },\n    { "Name": "ForwardingSmtpAddress", "Value": "smtp:accounting-audit@external-drop.invalid" },\n    { "Name": "DeliverToMailboxAndForward", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Look at UserId vs. Parameters.Identity: an administrator account altered the finance director’s mailbox properties, adding ForwardingSmtpAddress with DeliverToMailboxAndForward=True so nothing looks missing inside the victim’s Outlook.'
    ],
    triageSteps: [
      'Filter Purview UAL logs inside AuditVane for AV-008 detections across the entire tenant (RecordType 1).',
      'Run the PowerShell sweep across ALL mailboxes—not solely the alerted executive—looking for ForwardingSmtpAddress and ForwardingAddress.',
      'Check Get-TransportRule for any BlindCopyTo, CopyTo, or RedirectMessageTo rules created or modified recently.',
      'Check Get-MailContact for newly added external contacts that might mask ForwardingAddress targets.',
      'Strip unauthorized forwarding via Set-Mailbox -Identity <UPN> -ForwardingSmtpAddress $null -ForwardingAddress $null and disable rogue Transport Rules.',
      'Reset Set-HostedOutboundSpamFilterPolicy AutoForwardingMode back to Off (or Automatic).'
    ],
    verificationChecklist: [
      'Zero unexpected ForwardingSmtpAddress or ForwardingAddress properties across all tenant mailboxes.',
      'Zero unauthorized Transport Rules containing external email addresses.',
      'Outbound Spam Filter Policy AutoForwardingMode verified Off or Automatic.'
    ],
    pitfalls: [
      'Remember that resetting the target executive’s password does NOT clear ForwardingSmtpAddress or an Exchange Transport Rule! Furthermore, the presence of New-TransportRule means an admin account was compromised—investigate the initiating UserId immediately.',
      'Attackers sometimes create an internal MailContact pointing to Gmail/Proton first and then set Set-Mailbox -ForwardingAddress <ContactName>, bypassing naive hunts that only grep for ForwardingSmtpAddress.'
    ],
    faqs: [
      { q: 'Does Microsoft block external ForwardingSmtpAddress by default?', a: 'When HostedOutboundSpamFilterPolicy AutoForwardingMode is set to Automatic (System-controlled), Microsoft blocks external auto-forwarding—unless overridden to On or bypassed via Transport Rule.' },
      { q: 'Can a normal employee modify Exchange Transport Rules?', a: 'No. Only Exchange Administrator or Organization Management roles can run New-TransportRule or Set-TransportRule.' },
      { q: 'Does AuditVane detect both Set-Mailbox and TransportRule forwarding?', a: 'Yes, AuditVane rule AV-008 detects New-TransportRule, Set-TransportRule, Set-HostedOutboundSpamFilterPolicy, and Set-Mailbox forwarding parameters.' },
      { q: 'What is DeliverToMailboxAndForward=True?', a: 'It delivers a copy to the employee’s Inbox while silently forwarding a second copy externally—preventing victims from noticing lost mail.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs',
    layoutVariant: 'walkthrough',
    title: 'Exchange Online Send, SendAs, and SendOnBehalf Abuse in Audit Logs',
    description: 'Track unauthorized phishing emails sent from compromised M365 accounts using Send, SendAs, and SendOnBehalf events inside Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Exchange Online SendAs SendOnBehalf audit log',
    mitreId: 'T1534 / T1566',
    readTime: '9 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'When an intruder sends internal spear-phishing or fake wire emails from a compromised mailbox or delegated shared mailbox, Purview UAL logs Send (mailbox owner), SendAs (delegated impersonation), or SendOnBehalf. Reviewing Item.Subject, Item.InternetMessageId, and ClientIPAddress proves who sent each message even after the attacker purges Sent Items.',
    intro: [
      'Once an attacker lands inside an employee’s M365 session, internal lateral phishing is one of their highest-ROI moves: emails arriving from a real internal colleague (such as HR, Payroll, or Finance) pass every SPF, DKIM, and DMARC check and carry high employee trust.',
      'To hide their tracks, attackers routinely empty Sent Items and Deleted Items immediately after firing off 200 phishing lures. Fortunately, Exchange Online preserves Send, SendAs, and SendOnBehalf records inside Purview UAL independently of Sent Items.'
    ],
    deepDive: [
      'Distinguishing the three Exchange sending events clarifies exactly how the email left the tenant: Send indicates the mailbox owner (or stolen session token belonging to the owner) sent the message directly. SendAs indicates a delegate holding Add-RecipientPermission -AccessRights SendAs impersonated another mailbox (often a shared AP@ or HR@ address) seamlessly. SendOnBehalf indicates delegated sending via GrantSendOnBehalfTo.',
      'Every Send/SendAs/SendOnBehalf record embeds Item.Subject and Item.InternetMessageId inside AuditData—giving you the exact message identifier needed to pull full recipient lists from Exchange Message Trace.'
    ],
    scenario: [
      'Employees report receiving an internal "2026 Bonus Adjustment PDF" email from `payroll@company.com`, yet the Payroll manager insists her Sent Items folder is empty. Exporting Purview UAL reveals zero Send events from the Payroll manager’s own IP—instead, SendAs events fire from 194.26.135.210 under UserId `helpdesk.intern@company.com`.',
      'Pivoting back 12 hours surfaces `Add-RecipientPermission` granting `helpdesk.intern` SendAs rights over `payroll@company.com`, while `Get-MessageTrace` lists all 142 internal recipients who received the phishing message.'
    ],
    fieldTable: [
      ['Operation = Send', 'Mailbox owner (or stolen owner token) sent mail', 'Verify ClientIPAddress & SessionId against baseline'],
      ['Operation = SendAs', 'Delegate sent identically as another mailbox', 'Check prior Add-RecipientPermission -AccessRights SendAs'],
      ['Operation = SendOnBehalf', 'Delegate sent "on behalf of" mailbox owner', 'Inspect GrantSendOnBehalfTo mailbox setting'],
      ['MailboxOwnerUPN vs. UserId', 'Target mailbox vs. actual sending identity', 'Mismatch proves delegated or admin impersonation'],
      ['Item.InternetMessageId', 'Unique RFC 5322 Message-ID header', 'Pass to Get-MessageTrace to recover full recipient list'],
      ['Item.Subject', 'Email subject line even after Sent purge', 'Confirms lure topic (wire, invoice, SharePoint link)']
    ],
    comparisonTitle: 'Send vs. SendAs vs. SendOnBehalf Forensic Differences',
    comparisonHeaders: ['Audit Operation', 'How Recipient Sees From Header', 'Permission Enabling It'],
    comparisonRows: [
      ['Send', 'From: Victim <victim@company.com>', 'Mailbox Owner session / stolen cookie'],
      ['SendAs', 'From: Shared <ap@company.com> (no indication of delegate)', 'Add-RecipientPermission -AccessRights SendAs'],
      ['SendOnBehalf', 'From: Attacker on behalf of Victim', 'Set-Mailbox -GrantSendOnBehalfTo']
    ],
    jsonTitle: 'Exchange Send Event Preserved After Sent Items Deletion',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:44:12Z",\n  "Operation": "SendAs",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "MailboxOwnerUPN": "ap@contoso-demo.invalid",\n  "UserId": "compromised.user@contoso-demo.invalid",\n  "ClientIPAddress": "185.220.101.45",\n  "Item": {\n    "Subject": "Urgent Updated Remittance Instructions",\n    "InternetMessageId": "<msg-991@contoso-demo.invalid>"\n  }\n}',
    jsonWalkthrough: [
      'Observe the mismatch between MailboxOwnerUPN (ap@contoso-demo.invalid) and UserId (compromised.user@contoso-demo.invalid)—proving compromised.user abused delegated SendAs rights from 185.220.101.45 to spoof Accounts Payable.'
    ],
    commandTitle: 'Recover All Recipients of Attacker-Sent Messages & Audit SendAs Rights',
    commandSample: 'Connect-ExchangeOnline\n# 1. Recover recipients from Exchange Message Trace (10d live):\nGet-MessageTrace -SenderAddress "ap@domain.com" -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) |\n  Where-Object { $_.Subject -like "*Remittance*" } | Select-Object Received, RecipientAddress, Subject, Status\n# 2. List all non-self SendAs grants across tenant:\nGet-RecipientPermission -ResultSize Unlimited | Where-Object { $_.Trustee -ne "NT AUTHORITY\\SELF" -and $_.AccessRights -contains "SendAs" }',
    commandOutputTitle: 'Sample Message Trace Recipient Discovery',
    commandOutputSample: 'Received             RecipientAddress                 Subject                                Status\n--------             ----------------                 -------                                ------\n12/01/2026 08:44:15  controller@vendor-partner.com    Urgent Updated Remittance Instructions Delivered\n12/01/2026 08:44:16  ap.lead@vendor-partner.com       Urgent Updated Remittance Instructions Delivered',
    triageSteps: [
      'Filter Purview UAL logs in AuditVane for Send, SendAs, and SendOnBehalf during the attacker’s active session window.',
      'Check MailboxOwnerUPN vs. UserId inside AuditVane’s Event Inspector to spot delegate impersonation.',
      'Extract Item.Subject and Item.InternetMessageId from every malicious send event.',
      'Query Get-MessageTrace (or Start-HistoricalSearch beyond 10 days) to capture every internal and external recipient address.',
      'Run Defender / Exchange Threat Explorer or Search-Mailbox / ComplianceSearch -Purge to claw back internal phishing emails from coworkers’ inboxes.',
      'Audit Get-RecipientPermission and Remove-RecipientPermission to strip unauthorized SendAs delegations.'
    ],
    verificationChecklist: [
      'Complete list of phishing and BEC recipients extracted from Message Trace.',
      'Malicious internal phishing emails purged from employee inboxes.',
      'Unauthorized SendAs and GrantSendOnBehalfTo permissions removed.'
    ],
    pitfalls: [
      'Older mailboxes occasionally lack Send inside their AuditOwner or AuditDelegate configuration—verify `Get-Mailbox | Select AuditOwner, AuditDelegate` if Send events appear mysteriously absent while Message Trace shows outbound mail.',
      'Remember that Get-MessageTrace returns at most 10 days immediately; messages sent 11–90 days ago require Start-HistoricalSearch (Extended Message Trace CSV).'
    ],
    faqs: [
      { q: 'If the attacker deletes Sent Items and empties Trash, is the Send log lost?', a: 'No! Purview Send/SendAs/SendOnBehalf logs and Exchange Message Trace remain intact regardless of Sent Items deletion.' },
      { q: 'How do attackers abuse SendAs on shared mailboxes?', a: 'With Exchange Admin or compromised mailbox ownership, they grant Add-RecipientPermission -AccessRights SendAs to a secondary compromised account so resetting the shared mailbox doesn’t stop them.' },
      { q: 'Can AuditVane display Item.Subject for Send events?', a: 'Yes—click any Send/SendAs row in AuditVane to view flattened AuditData.Item.Subject and InternetMessageId.' },
      { q: 'What is the difference between Message Trace and UAL Send events?', a: 'UAL Send shows the user ClientIP and UserId who submitted the mail; Message Trace shows the complete recipient delivery outcome.' }
    ],
    relatedSlugs: [
      'add-mailboxpermission-fullaccess-delegation-persistence-detection',
      'investigating-softdelete-and-harddelete-mailbox-tampering-events',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'searchqueryinitiatedexchange-spotting-attacker-mailbox-keyword-searches',
    layoutVariant: 'hunting',
    title: 'SearchQueryInitiatedExchange: Spotting Attacker Mailbox Keyword Searches',
    description: 'Catch BEC reconnaissance in Microsoft 365 by auditing SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint QueryText terms.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'SearchQueryInitiatedExchange QueryText',
    mitreId: 'T1114.002 / Discovery',
    readTime: '9 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'When attackers search a compromised Exchange mailbox or SharePoint site for lucrative fraud targets, Microsoft Purview records SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint containing the exact QueryText string typed. Keywords like "wire", "invoice", "bank", "ACH", "IBAN", "password", or "MFA" from unfamiliar IPs trigger AuditVane rule AV-007 automatically.',
    intro: [
      'A compromised executive mailbox often holds ten years of emails—far too noisy for a human attacker or BEC script to read chronologically. Instead, within two to five minutes of initial login, threat actors click straight into the OWA or SharePoint search bar and search for keywords pointing directly to cash flow or credentials.',
      'Because SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint record the literal QueryText parameter in Purview UAL, hunting these search events gives defenders a real-time window into the attacker’s exact intent.'
    ],
    deepDive: [
      'Both Outlook on the Web (OWA), New Outlook, and SharePoint search emit SearchQueryInitiated telemetry under RecordType 2 and SharePoint workloads. Inside AuditData, QueryText contains the raw query terms, QuerySource shows whether OWA or REST/Substrate originated the query, and ClientIP pins down the search location.',
      'AuditVane rule AV-007 scans every SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint event against curated BEC financial keywords (wire, invoice, bank, ach, iban, routing, payment, remittance) and credential-harvesting keywords (password, credential, mfa, recovery, payroll), cutting out everyday benign employee search noise.'
    ],
    scenario: [
      'During an incident affecting a CFO account, initial alerts only flagged an impossible-travel login—making it unclear whether an employee merely used an unapproved VPN or a real intruder entered the mailbox.',
      'Loading the Purview UAL CSV into AuditVane instantly fires AV-007 on SearchQueryInitiatedExchange at 08:14 UTC: QueryText = "wire transfer OR invoice OR ACH" coming from 185.220.101.45 (`Client=OWA;Action=Search`). That single keyword search removes all ambiguity and confirms active financial BEC targeting.'
    ],
    fieldTable: [
      ['QueryText (Financial BEC)', 'wire, invoice, bank, ACH, IBAN, routing, payment', 'Classic payment-diversion targeting'],
      ['QueryText (Credential Recon)', 'password, VPN, MFA, secret, ssh, recovery', 'Lateral movement & cloud key hunting'],
      ['QuerySource', 'OWA, Outlook, REST, SharePoint', 'Compare against employee’s daily client'],
      ['ScenarioName', 'MailSearch vs. PeopleSearch vs. FileSearch', 'Shows whether attacker searched mail or org chart'],
      ['ClientIP / SessionId', 'Network origin & session of search call', 'Correlates search straight to AiTM login'],
      ['TimeDelta from Login', 'Typically 1–5 minutes post-compromise', 'Classic automated or hands-on-keyboard BEC pacing']
    ],
    commandTitle: 'Hunt High-Signal Financial & Credential Searches via PowerShell & KQL',
    commandSample: '# PowerShell Purview UAL pull:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -Operations SearchQueryInitiatedExchange,SearchQueryInitiatedSharePoint -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\M365_Searches.csv -NoTypeInformation\n\n# Microsoft Sentinel KQL equivalent:\nOfficeActivity | where Operation in ("SearchQueryInitiatedExchange","SearchQueryInitiatedSharePoint")\n| extend QueryText = tostring(parse_json(RawEventData).QueryText)\n| where QueryText matches regex "(?i)(wire|invoice|bank|ach|iban|password|credential|payroll)"',
    commandOutputTitle: 'Sample Suspicious QueryText Discovery',
    commandOutputSample: 'CreationTime         UserId                            ClientIP        QueryText\n------------         ------                            --------        ---------\n2026-12-01T08:14:19Z finance.director@contoso.invalid  185.220.101.45  wire transfer OR invoice OR ACH',
    comparisonTitle: 'Normal Employee Search Behavior vs. Attacker Reconnaissance',
    comparisonHeaders: ['Characteristic', 'Normal Employee Search', 'Attacker BEC / Lateral Recon'],
    comparisonRows: [
      ['Query Terms', 'Specific colleague names, project codes, ticket IDs', 'Broad Boolean OR queries ("wire OR invoice OR ACH")'],
      ['Timing Pattern', 'Spread across business hours', 'Burst within minutes of anomalous login'],
      ['Client Origin', 'Usual Outlook Desktop (MSExchangeRPC)', 'Unexpected OWA or REST API from foreign IP'],
      ['Follow-Up Action', 'Opens 1–2 historical threads', 'Immediately followed by New-InboxRule or MailItemsAccessed burst']
    ],
    jsonTitle: 'SearchQueryInitiatedExchange AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:14:19Z",\n  "Operation": "SearchQueryInitiatedExchange",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "finance.director@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "QueryText": "wire transfer OR invoice OR ACH",\n  "ClientInfoString": "Client=OWA;Action=Search"\n}',
    jsonWalkthrough: [
      'Notice the Boolean syntax ("wire transfer OR invoice OR ACH")—a telltale signature of BEC scripts and experienced fraud operators hunting active receivables threads rapidly in OWA.'
    ],
    triageSteps: [
      'Load the victim’s Purview UAL export into AuditVane and review any AV-007 alerts.',
      'Inspect every QueryText executed during the compromise window (not just flagged financial terms—check for client/vendor names too).',
      'Re-run the attacker’s exact QueryText inside Purview eDiscovery scoped to the target mailbox to see the exact emails their search surfaced.',
      'Cross-reference timestamps immediately following the search for MailItemsAccessed Bind events and New-InboxRule creation.',
      'Notify internal finance/payroll stakeholders and any vendors named in the attacker’s search queries.'
    ],
    verificationChecklist: [
      'All SearchQueryInitiatedExchange and SearchQueryInitiatedSharePoint records audited.',
      'Sensitive files or threads matching attacker QueryText inventoried for exposure risk.',
      'Vendor fraud alerts issued where invoice/wire terms appeared.'
    ],
    pitfalls: [
      'Accountants, HR managers, and procurement specialists legitimately search "invoice", "wire", and "payroll" every single day! Always evaluate QueryText alongside ClientIP, UserAgent, SessionId, and timing relative to anomalous logins rather than alerting on keywords in isolation.',
      'Remember that SearchQueryInitiated logs can expose sensitive internal searches (like HR investigations or M&A code names)—handle exports strictly inside zero-upload tools like AuditVane.'
    ],
    faqs: [
      { q: 'Does SearchQueryInitiatedExchange log Outlook Desktop and OWA searches?', a: 'Yes, modern Outlook search (Microsoft Search / Substrate), OWA, and SharePoint search emit SearchQueryInitiated telemetry.' },
      { q: 'Does AuditVane flag every single search query?', a: 'No—to keep noise low, AuditVane AV-007 filters SearchQueryInitiated events for high-signal BEC financial and credential keywords.' },
      { q: 'Can an attacker erase their Purview search trail by clearing Outlook search history?', a: 'No. Clearing recent UI suggestions in Outlook only removes local UI history and never deletes Purview audit logs.' },
      { q: 'Why do attackers search SharePoint too?', a: 'Using SearchQueryInitiatedSharePoint lets attackers quickly locate shared Excel vendor sheets, password spreadsheets, and AWS/VPN documentation.' }
    ],
    relatedSlugs: [
      'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained',
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir'
    ]
  },
  {
    slug: 'investigating-softdelete-and-harddelete-mailbox-tampering-events',
    layoutVariant: 'playbook',
    title: 'Investigating SoftDelete and HardDelete Mailbox Tampering Events in M365',
    description: 'Differentiate SoftDelete vs. HardDelete in Exchange Online audit logs, detect anti-forensic Sent Items purging, and recover deleted attacker messages.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'SoftDelete HardDelete M365 audit log',
    mitreId: 'T1070 / Indicator Removal',
    readTime: '9 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'In Exchange Online logs, SoftDelete moves messages into Recoverable Items\\Deletions (or Deleted Items via MoveToDeletedItems), whereas HardDelete (Shift+Delete or Empty Recoverable Items) purges emails into Recoverable Items\\Purges. Spikes of HardDelete on Sent Items from unfamiliar IPs reveal attackers erasing outbound phishing evidence—flagged automatically by AuditVane AV-012.',
    intro: [
      'When an intruder hijacks an employee mailbox to blast internal phishing links or send fraudulent banking updates to external customers, their very next move is wiping every trace from Sent Items and Deleted Items so the real mailbox owner sees nothing amiss.',
      'Understanding Exchange Online’s multi-tier deletion pipeline—MoveToDeletedItems, SoftDelete, HardDelete, and Recoverable Items\\Purges—lets defenders catch anti-forensic cleanup and actually recover the deleted attacker messages before the 14-to-30-day retention window closes.'
    ],
    deepDive: [
      'Exchange Online logs deletion operations under RecordType 2 (single item) or RecordType 3 (ExchangeItemGroup batch deletions). Each record preserves the parent Folder.Path (for instance \\Sent Items or \\Deleted Items) and an AffectedItems array listing exact Subject lines and InternetMessageIds.',
      'Crucially, HardDelete does NOT destroy emails immediately when SingleItemRecoveryEnabled is True (Microsoft’s modern default) or when Litigation Hold / Purview Retention is active. Instead, HardDeleted items shift into the hidden Recoverable Items\\Purges (or DiscoveryHolds) folder, where administrators can inspect and export them.'
    ],
    scenario: [
      'A compromised HR manager’s account sends 85 payroll phishing emails at 14:20 UTC, followed at 14:22 UTC by MoveToDeletedItems on \\Sent Items and HardDelete on \\Deleted Items from 194.26.135.210.',
      'Even though Sent Items and Trash appear completely empty inside Outlook, loading the Purview CSV into AuditVane surfaces AV-012 HardDelete events showing every purged Subject line, and running Get-RecoverableItems -SourceFolder Purges recovers the full HTML body and phishing URL from Exchange’s backend store.'
    ],
    fieldTable: [
      ['MoveToDeletedItems', 'Standard Delete key moving mail to Trash', 'Normal day-to-day user behavior unless on Sent Items'],
      ['SoftDelete', 'Moved out of Deleted Items into Recoverable Items\\Deletions', 'Check Folder.Path and ClientIPAddress'],
      ['HardDelete', 'Shift+Delete or purged from Recoverable Items', 'Flagged High by AuditVane AV-012; check Sent Items'],
      ['AffectedItems[].Subject', 'Subjects of purged emails preserved in UAL', 'Reveals phishing lures even after deletion'],
      ['SingleItemRecoveryEnabled', 'Exchange setting preserving Purges 14–30 days', 'Verify True across all enterprise mailboxes'],
      ['LitigationHoldEnabled', 'Locks all modified/deleted copies in DiscoveryHolds', 'Prevents permanent attacker purging']
    ],
    comparisonTitle: 'Exchange Online Deletion Stages & Recovery Paths',
    comparisonHeaders: ['Audit Operation', 'Where Email Moves', 'How Admins Recover It'],
    comparisonRows: [
      ['MoveToDeletedItems', 'Visible Deleted Items folder', 'Restore directly in Outlook/OWA or Get-RecoverableItems'],
      ['SoftDelete', 'Hidden Recoverable Items\\Deletions', 'OWA "Recover items deleted from this folder" / Get-RecoverableItems'],
      ['HardDelete (SingleItemRecovery On)', 'Hidden Recoverable Items\\Purges (14–30d)', 'Get-RecoverableItems -SourceFolder Purges / eDiscovery'],
      ['HardDelete (Hold Active)', 'Hidden DiscoveryHolds (per hold duration)', 'Microsoft Purview eDiscovery Content Search']
    ],
    jsonTitle: 'HardDelete AffectedItems AuditData Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-02T14:22:08Z",\n  "Operation": "HardDelete",\n  "RecordType": 3,\n  "Workload": "Exchange",\n  "UserId": "hr.lead@contoso-demo.invalid",\n  "ClientIPAddress": "194.26.135.210",\n  "Folder": { "Path": "\\\\Sent Items" },\n  "AffectedItems": [\n    { "Subject": "FW: Updated Payroll Direct Deposit Form", "InternetMessageId": "<phish-102@contoso-demo.invalid>" }\n  ]\n}',
    jsonWalkthrough: [
      'RecordType 3 (ExchangeItemGroup) groups batch deletion events together while still recording Folder.Path (\\Sent Items) and every AffectedItems Subject and InternetMessageId.'
    ],
    commandTitle: 'Inspect Retention Window & Recover Purged Attacker Emails',
    commandSample: 'Connect-ExchangeOnline\nGet-Mailbox -Identity "hr.lead@domain.com" | Format-List SingleItemRecoveryEnabled, RetainDeletedItemsFor, LitigationHoldEnabled\n# Recover purged items within 14-30 day window:\nGet-RecoverableItems -Identity "hr.lead@domain.com" -SourceFolder Purges -FilterStartTime (Get-Date).AddDays(-7) |\n  Select-Object Subject, LastModifiedTime, SourceFolder',
    commandOutputTitle: 'Sample Purged Item Recovery Output',
    commandOutputSample: 'Subject                                 LastModifiedTime     SourceFolder\n-------                                 ----------------     ------------\nFW: Updated Payroll Direct Deposit Form 12/02/2026 14:22:08  Purges',
    triageSteps: [
      'Drop Purview UAL logs into AuditVane and click AV-012 findings to review HardDelete operations.',
      'Check Folder.Path and ClientIPAddress on HardDelete events—prioritize deletions hitting \\Sent Items from attacker IPs.',
      'Extract AffectedItems subjects and InternetMessageIds from AuditVane’s Event Inspector.',
      'Run Get-RecoverableItems -SourceFolder Purges (or Purview Content Search if on hold) immediately before the 14-day default expiration passes.',
      'Set RetainDeletedItemsFor to 30 and SingleItemRecoveryEnabled to $true across sensitive mailboxes.',
      'Consider enabling temporary Litigation Hold during active forensic investigations to freeze mailbox state.'
    ],
    verificationChecklist: [
      'Purged outbound phishing emails recovered from Purges or DiscoveryHolds.',
      'SingleItemRecoveryEnabled confirmed True with RetainDeletedItemsFor raised to 30 days.',
      'Recipients of purged messages contacted or messages purged internally.'
    ],
    pitfalls: [
      'Watch the clock: by default Exchange Online sets RetainDeletedItemsFor to just 14 days unless explicitly increased to 30 days—meaning HardDeleted emails without Litigation Hold permanently vanish after two weeks.',
      'Users clearing spam from Junk Email using "Empty Folder" also emit SoftDelete/HardDelete events; always confirm Folder.Path (\\Sent Items vs. \\Junk Email) and ClientIP before escalating.'
    ],
    faqs: [
      { q: 'Can an attacker permanently bypass Litigation Hold using HardDelete?', a: 'No. When Litigation Hold or a Purview Retention Policy covers the mailbox, Exchange copies every HardDeleted item into DiscoveryHolds transparently.' },
      { q: 'Why does HardDelete emit RecordType 3 instead of 2?', a: 'Exchange logs batch item moves and deletions affecting multiple messages together under RecordType 3 (ExchangeItemGroup).' },
      { q: 'Does AuditVane show the subjects of purged emails?', a: 'Yes! Whenever AffectedItems is present in AuditData, AuditVane flattens and renders all subjects inside the Event Inspector.' },
      { q: 'How long do HardDeleted items survive by default?', a: '14 days with SingleItemRecoveryEnabled=True, expandable up to 30 days via Set-Mailbox -RetainDeletedItemsFor 30.' }
    ],
    relatedSlugs: [
      'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs',
      'how-to-check-if-unified-audit-logging-was-disabled-or-tampered',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'add-mailboxpermission-fullaccess-delegation-persistence-detection',
    layoutVariant: 'hunting',
    title: 'Add-MailboxPermission FullAccess Delegation Persistence Detection in M365',
    description: 'Hunt silent Exchange Online persistence where attackers grant FullAccess mailbox delegation to secondary accounts via Add-MailboxPermission.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Add-MailboxPermission audit log',
    mitreId: 'T1098.002',
    readTime: '9 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'Attackers holding Exchange Admin or compromised mailbox rights gain stealth persistence by running Add-MailboxPermission -AccessRights FullAccess or Add-RecipientPermission -AccessRights SendAs for a secondary sleeper account. Because delegation lives on the mailbox ACL, resetting the target executive’s password does NOT revoke the attacker’s ongoing mailbox access.',
    intro: [
      'One of the sneakiest post-compromise persistence traps in Exchange Online occurs when an attacker breaks into an Exchange Admin or executive account, quietly adds another compromised test or contractor account as a FullAccess delegate on the CEO’s mailbox, and steps back.',
      'Days later, the SOC detects the initial phishing click on the CEO’s account, resets the CEO’s password, revokes the CEO’s sessions, and declares containment complete—completely unaware that the attacker continues opening every CEO email directly from the forgotten delegate mailbox.'
    ],
    deepDive: [
      'In Purview UAL (RecordType 1), administrative delegation writes Add-MailboxPermission (FullAccess/ReadPermission) and Add-RecipientPermission (SendAs/SendOnBehalf), while user-configured Outlook Delegate Access records Add-MailboxFolderPermission or Set-Mailbox -GrantSendOnBehalfTo. Attackers frequently pass `-AutoMapping $false` so the executive mailbox does not automatically appear in the delegate’s desktop Outlook sidebar.',
      'Even after delegation is planted, MailItemsAccessed logs expose it when MailboxOwnerUPN differs from the accessing UserId (with LogonType=2 Delegate).'
    ],
    scenario: [
      'Following a helpdesk account compromise, the intruder executes `Add-MailboxPermission -Identity ceo@company.com -User svc-legacy-sync@company.com -AccessRights FullAccess -AutoMapping $false`.',
      'Three weeks later, the SOC audits `RecordType 1` exports inside AuditVane, catches `Add-MailboxPermission`, discovers `svc-legacy-sync` was reading the CEO’s mailbox cleanly via LogonType 2 Delegate sessions, and revokes both the ACL entry and the rogue service account.'
    ],
    fieldTable: [
      ['Add-MailboxPermission', 'Grants mailbox read/write ACL rights', 'Watch Parameters.AccessRights = FullAccess'],
      ['Add-RecipientPermission', 'Grants SendAs impersonation rights', 'Watch Parameters.AccessRights = SendAs'],
      ['Add-MailboxFolderPermission', 'Folder-level delegate (Inbox/Calendar)', 'Can expose private executive calendars/folders'],
      ['Parameters.AutoMapping = False', 'Prevents Outlook from auto-mounting mailbox', 'Common stealth evasion flag in PowerShell'],
      ['LogonType = 2 (Delegate)', 'Mailbox opened by a delegated account', 'MailboxOwnerUPN != UserId in MailItemsAccessed'],
      ['Parameters.User / Trustee', 'Account granted persistent access', 'Investigate trustee account for compromise']
    ],
    commandTitle: 'Sweep All Non-Inherited FullAccess, SendAs & Folder Delegations',
    commandSample: 'Connect-ExchangeOnline\n# 1. All FullAccess delegations across tenant:\nGet-Mailbox -ResultSize Unlimited | Get-MailboxPermission |\n  Where-Object { ($_.IsInherited -eq $false) -and ($_.User -notmatch "NT AUTHORITY\\\\SELF") } |\n  Select-Object Identity, User, AccessRights\n# 2. Check UAL for historical Add-MailboxPermission grants:\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-90) -EndDate (Get-Date) -Operations Add-MailboxPermission,Add-RecipientPermission -ResultSize 5000',
    commandOutputTitle: 'Sample Unauthorized Delegation Discovery',
    commandOutputSample: 'Identity                    User                               AccessRights\n--------                    ----                               ------------\nceo@contoso-demo.invalid    svc-legacy-sync@contoso.invalid    {FullAccess}',
    comparisonTitle: 'Password Reset vs. Mailbox Delegation Survival',
    comparisonHeaders: ['Persistence Mechanism', 'Stopped by Victim Password Reset?', 'Required Removal Command'],
    comparisonRows: [
      ['Victim Session Cookie', 'Only with Revoke-MgUserSignInSession', 'Revoke-MgUserSignInSession -UserId victim'],
      ['FullAccess Delegation', 'NO — Delegate logs in with own credentials', 'Remove-MailboxPermission -Identity victim -User delegate -AccessRights FullAccess'],
      ['SendAs Delegation', 'NO — Delegate sends from own account', 'Remove-RecipientPermission -Identity victim -Trustee delegate -AccessRights SendAs'],
      ['Inbox Rule', 'NO — Executes automatically on Exchange', 'Remove-InboxRule -Mailbox victim -Identity <RuleId>']
    ],
    jsonTitle: 'Add-MailboxPermission FullAccess Event in AuditData',
    jsonSample: '{\n  "CreationTime": "2026-12-01T09:30:11Z",\n  "Operation": "Add-MailboxPermission",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "Parameters": [\n    { "Name": "Identity", "Value": "ceo@contoso-demo.invalid" },\n    { "Name": "User", "Value": "svc-legacy-sync@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "FullAccess" },\n    { "Name": "AutoMapping", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice AutoMapping: False alongside FullAccess for svc-legacy-sync—a deliberate anti-detection parameter used to prevent desktop Outlook prompts while maintaining silent REST/OWA access.'
    ],
    triageSteps: [
      'Search Purview UAL exports inside AuditVane for Add-MailboxPermission, Add-RecipientPermission, and Add-MailboxFolderPermission.',
      'Run the full-tenant Get-MailboxPermission sweep on every executive, finance, legal, and shared AP mailbox.',
      'Flag any unexpected service accounts, dormant test users, or contractor identities listed as FullAccess or SendAs trustees.',
      'Remove rogue delegations immediately using Remove-MailboxPermission and Remove-RecipientPermission.',
      'Investigate the trustee account’s Entra Sign-In logs and reset/disable it immediately.',
      'Inspect MailItemsAccessed logs where MailboxOwnerUPN differs from UserId to scope exposure.'
    ],
    verificationChecklist: [
      'Get-MailboxPermission shows only approved executive assistants and authorized apps.',
      'Rogue trustee account disabled and sessions revoked.',
      'All SendAs and Inbox folder permissions verified clean.'
    ],
    pitfalls: [
      'Security teams frequently forget Add-MailboxFolderPermission (such as granting Reviewer/Editor directly on `executive@domain.com:\\Inbox`). Check folder-level permissions as well as top-level mailbox FullAccess.',
      'Shared mailboxes legitimately grant FullAccess to security groups—focus on newly added individual users or anomalous service accounts.'
    ],
    faqs: [
      { q: 'Does resetting the executive’s password remove FullAccess delegation?', a: 'No! The delegate signs in using their own account credentials and reads the executive’s mailbox via the ACL grant.' },
      { q: 'How does delegate access look in MailItemsAccessed?', a: 'MailboxOwnerUPN displays the executive’s address while UserId and ClientIPAddress show the delegated attacker account.' },
      { q: 'Should I check SendAs permissions separately from FullAccess?', a: 'Yes, FullAccess lets a delegate read mail while SendAs lets them impersonate the sender—audit both Get-MailboxPermission and Get-RecipientPermission.' },
      { q: 'What does AutoMapping False do?', a: 'It suppresses automatic mounting of the delegated mailbox inside the delegate’s desktop Outlook profile, helping attackers stay hidden.' }
    ],
    relatedSlugs: [
      'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'complete-bec-incident-response-playbook-from-first-alert-to-containment',
    layoutVariant: 'playbook',
    title: 'Complete BEC Incident Response Playbook: First Alert to Verified Containment',
    description: 'Step-by-step Microsoft 365 Business Email Compromise triage playbook covering token revocation, inbox rules, OAuth apps, MFA cleanup, and UAL forensics.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'BEC incident response playbook M365',
    mitreId: 'T1566 / T1114 / T1098',
    readTime: '12 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Complete Microsoft 365 Business Email Compromise containment must execute six coordinated steps in order: block/reset credentials, revoke refresh tokens (Revoke-MgUserSignInSession), purge rogue MFA registrations, remove illicit OAuth consent grants, strip hidden Inbox/Transport/Forwarding rules, and export Entra + Purview UAL logs to scope email and SharePoint exposure.',
    intro: [
      'A partial containment in Microsoft 365 is worse than none at all: resetting a victim’s password without revoking active refresh tokens, deleting rogue Authenticator apps, or removing illicit OAuth consents gives the intruder a false sense of urgency to pivot faster before getting locked out.',
      'This end-to-end M365 BEC playbook orders every triage, eradication, scoping, and recovery step in strict sequence so small IT teams and enterprise SOCs close every backdoor simultaneously.'
    ],
    deepDive: [
      'Modern cloud compromises routinely span three planes at once: Identity (Entra ID Sign-In cookies, PRT, and MFA security info), Applications (OAuth2PermissionGrants and Graph CLI apps), and Exchange/SharePoint Data (stealth Inbox Rules, SendAs, ForwardingSmtpAddress, and FileDownloaded bursts).',
      'Merging Entra Sign-In JSON, Entra Audit JSON, and Purview UAL CSV exports inside AuditVane gives responders one unified UTC kill chain—surfacing all 12 rules (`AV-001`–`AV-012`) and generating a client-side Markdown report ready for executive briefing or cyber insurance claims.'
    ],
    scenario: [
      'A finance lead reports receiving an unexpected MFA notification followed by a strange email draft. Within 10 minutes, the responder exports 30 days of Entra Sign-In + Directory Audit JSON and 90 days of Purview UAL CSV, temporarily blocks sign-in, resets credentials, runs `Revoke-MgUserSignInSession`, and drops the raw logs into AuditVane.',
      'AuditVane immediately uncovers the full chain: Evilginx cookie replay from Frankfurt (`AV-003`/`AV-006`), a newly registered Pixel 8 Authenticator (`AV-004`), an illicit PDF Viewer OAuth consent (`AV-005`), a mailbox keyword search for "wire" (`AV-007`), and a stealth `..` rule moving replies to RSS Feeds (`AV-001`). All five persistence doors are purged in 25 minutes.'
    ],
    fieldTable: [
      ['Phase 1: Preserve Evidence', 'Export Entra Sign-In/Audit JSON + Purview UAL CSV', 'Must run before cleanup overwrites/expires logs'],
      ['Phase 2: Session Kill', 'Set AccountEnabled=$false or Reset + Revoke-MgUserSignInSession', 'Terminates AiTM & refresh-token access'],
      ['Phase 3: MFA Hygiene', 'Get-MgUserAuthenticationMethod', 'Deletes attacker phone/TOTP/Authenticator devices'],
      ['Phase 4: OAuth & App Purge', 'Get-MgOauth2PermissionGrant / Enterprise Apps', 'Kills passwordless Mail.Read API persistence'],
      ['Phase 5: Exchange Cleanup', 'Get-InboxRule -IncludeHidden + ForwardingSmtpAddress', 'Removes stealth hiding & forwarding rules'],
      ['Phase 6: Impact Scoping', 'MailItemsAccessed + Send + FileDownloaded + Message Trace', 'Determines breached emails, phishing targets & PII']
    ],
    comparisonTitle: 'Incomplete Password Reset vs. Full Cloud BEC Containment',
    comparisonHeaders: ['Attacker Foothold', 'Survived Password Reset Alone?', 'Required Containment Action'],
    comparisonRows: [
      ['Stolen AiTM Session Cookie / PRT', 'Yes — stays valid until refresh expiry', 'Revoke-MgUserSignInSession + CAE enforcement'],
      ['Attacker Registered Authenticator App', 'Yes — passes new MFA challenges', 'Remove unrecognized method via Graph / Entra'],
      ['Approved Third-Party OAuth App', 'Yes — app holds independent refresh token', 'Remove OAuth2PermissionGrant & ServicePrincipal'],
      ['Stealth Inbox Rule / Forwarding', 'Yes — executes server-side on Exchange', 'Remove-InboxRule -IncludeHidden & clear ForwardingSmtpAddress']
    ],
    jsonTitle: 'End-to-End Multi-Stage BEC Telemetry Sequence',
    jsonSample: '{\n  "T_00_InitialAccess": "Entra Sign-In -> Frankfurt IP 194.26.135.210 (Risk=High, UA=python-requests)",\n  "T_01_MFAPersistence": "Entra Audit -> User registered security info (Authenticator App - Pixel 8)",\n  "T_02_AppPersistence": "Entra Audit -> Consent to application (Mail.Read offline_access)",\n  "T_04_Recon": "Purview UAL -> SearchQueryInitiatedExchange (wire OR invoice)",\n  "T_06_Evasion": "Purview UAL -> New-InboxRule (MoveToFolder: RSS Feeds, MarkAsRead: True)"\n}',
    jsonWalkthrough: [
      'Every phase above corresponds directly to AuditVane rules AV-003/006, AV-004, AV-005, AV-007, and AV-001—highlighting why inspecting only Exchange or only Entra leaves blind spots.'
    ],
    commandTitle: 'Rapid First-15-Minutes M365 Containment Script (Microsoft.Graph + Exchange)',
    commandSample: 'Connect-MgGraph -Scopes "User.ReadWrite.All","UserAuthenticationMethod.ReadWrite.All","DelegatedPermissionGrant.ReadWrite.All"\n$upn = "victim@domain.com"\n# 1. Kill refresh tokens & inspect rogue MFA methods:\nRevoke-MgUserSignInSession -UserId $upn\nGet-MgUserAuthenticationMethod -UserId $upn | Format-Table Id, @{N="Type";E={$_.AdditionalProperties["@odata.type"]}}\n# 2. Check Exchange rules & forwarding:\nGet-InboxRule -Mailbox $upn -IncludeHidden | Format-Table Name, Enabled, MoveToFolder, DeleteMessage\nGet-Mailbox -Identity $upn | Format-List ForwardingSmtpAddress, ForwardingAddress',
    commandOutputTitle: 'Sample Containment Verification Output',
    commandOutputSample: 'Value\n-----\nTrue   (Revoke-MgUserSignInSession succeeded)\n\nId                                   Type\n--                                   ----\n3179e48a-750b-4051-897c-87b9720928f7 #microsoft.graph.microsoftAuthenticatorAuthenticationMethod  <-- VERIFY!',
    triageSteps: [
      'Preserve raw telemetry first: export 30 days of Entra Interactive + Non-Interactive Sign-Ins (JSON), Entra Directory Audit (JSON), and 90+ days of Purview UAL (CSV).',
      'Contain the identity: reset the user’s password to a strong unique secret AND immediately run Revoke-MgUserSignInSession.',
      'Purge rogue MFA: list all authentication methods (`Get-MgUserAuthenticationMethod`), verify each phone/authenticator device verbally with the employee, and delete unknown entries.',
      'Purge OAuth grants: check `Get-MgOauth2PermissionGrant` and AuditVane AV-005 hits to delete any rogue Enterprise Applications.',
      'Sanitize Exchange: inspect `Get-InboxRule -IncludeHidden`, `Get-Mailbox` forwarding, `Get-MailboxPermission` delegates, and restore any emails hidden in RSS Feeds or Recoverable Items\\Purges.',
      'Scope impact & harden: drop all logs into AuditVane, review `MailItemsAccessed`, `Send`, and `FileDownloaded`, issue vendor fraud warnings if financial threads were exposed, and migrate the user to phishing-resistant FIDO2/Passkey MFA.'
    ],
    verificationChecklist: [
      'Zero active unrecognized sessions or Non-Interactive token refreshes after containment timestamp.',
      'All MFA methods, OAuth grants, Inbox Rules, and Forwarding properties verified clean.',
      'Final post-containment UAL + Entra sweep confirms zero lingering attacker IOCs.'
    ],
    pitfalls: [
      'Always verify verbally by phone (never via email or Teams chat on the potentially compromised tenant!) before sending bank updates or confirming MFA devices with an affected employee.',
      'Remember that `Revoke-MgUserSignInSession` invalidates refresh tokens immediately, while short-lived access tokens may persist up to 60 minutes unless Continuous Access Evaluation (CAE) revokes them instantly.'
    ],
    faqs: [
      { q: 'Should I reset the password first or run Revoke-MgUserSignInSession first?', a: 'Block sign-in or reset the password first, then run Revoke-MgUserSignInSession immediately afterward so the attacker cannot use an active session during password reset.' },
      { q: 'How long does it take for session revocation to stop the attacker?', a: 'Refresh token renewal stops instantaneously; existing access tokens expire within ~60 minutes (or minutes under CAE-capable Exchange/Graph).' },
      { q: 'Can AuditVane produce an incident report for management or insurers?', a: 'Yes—click Export Markdown Report or Export IOCs JSON after analyzing the merged Entra and Purview logs.' },
      { q: 'What is the most common persistence method missed after password reset?', a: 'Illicit OAuth app consents (`Mail.Read`) and rogue secondary Authenticator app registrations.' }
    ],
    relatedSlugs: [
      'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'legacy-exchange-protocols-imap-pop3-smtp-auth-audit-log-hunting',
    layoutVariant: 'hunting',
    title: 'Legacy Exchange Protocols (IMAP, POP3, SMTP Auth) Audit Log Hunting',
    description: 'Detect MFA-bypassing legacy protocol sign-ins (IMAP4, POP3, Authenticated SMTP, Exchange ActiveSync) across Entra Sign-In and Purview logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'IMAP4 POP3 SMTP Auth Entra sign-in hunting',
    mitreId: 'T1078.004 / T1110',
    readTime: '9 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Legacy authentication protocols—including IMAP4, POP3, Authenticated SMTP, and older Exchange ActiveSync clients—cannot display interactive MFA challenges, making them prime vectors for password spraying and silent mail harvesting. AuditVane rule AV-002 automatically flags every event whose clientAppUsed or protocol signature uses legacy auth.',
    intro: [
      'Many organizations proudly report 100% Conditional Access MFA enforcement—until an incident investigation uncovers a forgotten printer exception, a legacy service mailbox, or a Conditional Access policy excluding "Other clients" that left IMAP4 or Authenticated SMTP exposed to the internet.',
      'Even though Microsoft deprecated legacy Basic Authentication globally across Exchange Online, OAuth-enabled legacy exceptions, SMTP Auth overrides, and residual non-modern protocol telemetry still surface regularly during password-spray sweeps and BEC investigations.'
    ],
    deepDive: [
      'In Entra ID Sign-In JSON exports, inspect `clientAppUsed` carefully: modern browser and Office 365 clients log as `Browser` or `Mobile Apps and Desktop clients`, whereas legacy protocols log explicitly as `IMAP4`, `POP3`, `SMTP`, `Authenticated SMTP`, `Exchange ActiveSync`, `MAPI Over HTTP`, or `Other clients`.',
      'AuditVane rule AV-002 flags all legacy `clientAppUsed` protocols as Critical—whether the login succeeded (`errorCode: 0`) or failed (`50126`/`53003`)—because failed legacy bursts prove automated password spraying targeting valid usernames.'
    ],
    scenario: [
      'A manufacturing firm blocks modern browser logins from outside the US via Conditional Access, yet forgets to enable Authenticated SMTP blocking on a legacy scan-to-email exception group. Attackers spray stolen breach-list credentials against `IMAP4` and `Authenticated SMTP` from Bucharest (`45.155.205.19`) using `curl/8.7.1`.',
      'Dropping the Entra Sign-In JSON into AuditVane immediately fires `AV-002` (Critical) alongside `AV-003` (`curl/8.7.1`), exposing both the successful `errorCode: 0` IMAP session and 38 sprayed accounts.'
    ],
    fieldTable: [
      ['clientAppUsed = IMAP4 / POP3', 'Legacy non-MFA mailbox retrieval', 'High risk of silent bulk email harvesting'],
      ['clientAppUsed = Authenticated SMTP / SMTP', 'Legacy outbound SMTP mail relay auth', 'Abused for mass spam & phishing campaigns'],
      ['clientAppUsed = Exchange ActiveSync', 'Older mobile mail sync protocols', 'Verify MDM enrollment & modern auth support'],
      ['clientAppUsed = Other clients', 'Unclassified legacy ADAL / autodiscover / EWS', 'Frequently missed by narrow CA policies'],
      ['status.errorCode = 0 on legacy auth', 'Successful legacy login without MFA!', 'Treat as immediate Critical account compromise'],
      ['status.errorCode = 50126 on IMAP4', 'Active credential spray hitting legacy endpoint', 'Block protocol at Exchange AuthenticationPolicy layer']
    ],
    commandTitle: 'Hunt Legacy Auth in Sentinel KQL & Block at Exchange Front Door',
    commandSample: '// Sentinel KQL hunt:\nSigninLogs\n| where ClientAppUsed in ("IMAP4","POP3","SMTP","Authenticated SMTP","Exchange ActiveSync","Other clients")\n| summarize Attempts=count(), Successes=countif(ResultType == 0), IPs=make_set(IPAddress) by UserPrincipalName, ClientAppUsed\n\n# PowerShell: Enforce Exchange Authentication Policy + per-mailbox block\nSet-AuthenticationPolicy -Identity "Block Legacy Auth" -AllowBasicAuthImap:$false -AllowBasicAuthPop:$false -AllowBasicAuthSmtp:$false\nGet-CASMailbox -Identity "sales.rep@domain.com" | Set-CASMailbox -ImapEnabled $false -PopEnabled $false -SmtpClientAuthenticationDisabled $true',
    commandOutputTitle: 'Sample Legacy Auth Hunting Summary',
    commandOutputSample: 'UserPrincipalName                  ClientAppUsed Attempts Successes IPs\n-----------------                  ------------- -------- --------- ---\nhr.lead@contoso-demo.invalid       IMAP4         4        1         ["45.155.205.19"]',
    comparisonTitle: 'Blocking Legacy Auth: Conditional Access vs. Exchange Auth Policy',
    comparisonHeaders: ['Control Layer', 'Where It Evaluates', 'Why Both Layers Matter'],
    comparisonRows: [
      ['Entra Conditional Access (Legacy Auth Block)', 'After primary username/password validation', 'Blocks token issuance (53003), but attackers can still validate passwords!'],
      ['Exchange Set-AuthenticationPolicy', 'At the Exchange protocol front door', 'Rejects Basic Auth before password check—stops Smart Lockout & spray validation'],
      ['Set-CASMailbox per-mailbox disable', 'Per individual user mailbox', 'Disables IMAP/POP/SMTP Auth completely unless explicitly required']
    ],
    jsonTitle: 'Legacy IMAP4 Sign-In JSON Record Bypassing Conditional Access',
    jsonSample: '{\n  "createdDateTime": "2026-12-02T14:18:33Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "appDisplayName": "Legacy Mail Sync",\n  "clientAppUsed": "IMAP4",\n  "userAgent": "curl/8.7.1",\n  "ipAddress": "45.155.205.19",\n  "conditionalAccessStatus": "notApplied",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Notice conditionalAccessStatus = "notApplied" combined with clientAppUsed = "IMAP4" and status.errorCode = 0—proving the attacker found an unguarded legacy gap and authenticated directly without MFA.'
    ],
    triageSteps: [
      'Export Entra Sign-In JSON (Interactive + Non-Interactive) and load into AuditVane to surface all AV-002 hits.',
      'Separate successful legacy logins (errorCode 0) for immediate password reset + containment from failed spray attempts (50126 / 53003).',
      'Check conditionalAccessStatus on every legacy hit—if "notApplied", locate which exclusion group or policy gap missed it.',
      'Deploy a tenant-wide Conditional Access policy blocking "Exchange ActiveSync clients" and "Other clients" with zero broad user exclusions.',
      'Enforce Set-AuthenticationPolicy and disable SmtpClientAuthenticationDisabled=$false exceptions across mailboxes using Set-CASMailbox.',
      'Migrate remaining scan-to-email copiers to OAuth/SMTP relay connectors or Azure Communication Services rather than leaving user SMTP Auth enabled.'
    ],
    verificationChecklist: [
      'Zero successful legacy clientAppUsed logins observed across 30 days.',
      'Conditional Access policy targeting legacy clients set to On (not Report-Only).',
      'Exchange OrganizationConfig SmtpClientAuthenticationDisabled verified True globally.'
    ],
    pitfalls: [
      'Blocking legacy auth solely via Conditional Access still permits password validation against Entra before CA triggers—letting password sprayers identify valid passwords via error 53003 vs. 50126! Always combine Conditional Access with Exchange Authentication Policies.',
      'Be especially careful with "Other clients" in Conditional Access—many admins target Exchange ActiveSync only and forget to check the "Other clients" checkbox.'
    ],
    faqs: [
      { q: 'Did Microsoft already turn off Basic Authentication in Exchange Online?', a: 'Microsoft deprecated Basic Auth for IMAP/POP/EWS, yet SMTP Auth exceptions, OAuth-wrapped IMAP clients, and legacy telemetry still appear in Entra logs and must be blocked explicitly.' },
      { q: 'What does clientAppUsed = Other clients cover?', a: 'It represents legacy non-browser protocols including older Office clients, MAPI/RPC basic auth, Autodiscover, and older EWS integrations.' },
      { q: 'Does AuditVane flag failed IMAP4 password sprays too?', a: 'Yes, AV-002 alerts on all legacy clientAppUsed entries regardless of errorCode so you spot active spray campaigns early.' },
      { q: 'How do I disable SMTP Auth globally across Exchange Online?', a: 'Run Set-TransportConfig -SmtpClientAuthenticationDisabled $true and enable it only per dedicated relay mailbox if genuinely required.' }
    ],
    relatedSlugs: [
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  }
];

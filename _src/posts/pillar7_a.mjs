export const PILLAR_7_A = [
  {
    slug: 'purview-dlp-rule-match-forensic-analysis',
    layoutVariant: 'playbook',
    seoTitle: 'DLPRuleMatch Event Forensic Analysis',
    title: 'DLPRuleMatch Event Forensic Analysis in Microsoft Purview Audit Logs',
    description: 'Analyze Microsoft Purview DLPRuleMatch audit events across Exchange, SharePoint, and Teams to separate policy noise from real sensitive data exfiltration.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'DLPRuleMatch forensic analysis',
    mitreId: 'T1567',
    relatedRules: ['AV-010', 'AV-008', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'DLPRuleMatch records when content in Exchange, SharePoint, OneDrive, or Teams triggers a Microsoft Purview Data Loss Prevention rule. Forensics teams inspect AuditData.PolicyDetails, sensitive information types, confidence scores, and Actions taken—such as NotifyUser, BlockAccess, or AuditOnly—to distinguish routine business sharing from deliberate outbound data exposure.',
    intro: [
      'A DLPRuleMatch event tells responders that Microsoft Purview detected regulated data matching an active policy condition, not automatically that exfiltration succeeded. Whether content actually left the tenant depends on rule enforcement mode, action outcomes, and user responses recorded in adjacent audit events.',
      'During incident triage, flattening PolicyDetails and SensitiveInfoTypeData exposes which rule fired, which data classifier triggered, and whether the rule operated in simulation mode while attackers moved financial or personal records.'
    ],
    deepDive: [
      'Purview emits DLPRuleMatch inside Workload-specific compliance records carrying PolicyDetails, PolicyId, PolicyName, and RuleId alongside SharingInfo or ExchangeMetaData. High-confidence matches paired with external recipients or anonymous sharing links warrant immediate escalation, whereas TestWithoutNotifications entries reveal blind spots where Purview logged risk without blocking transfer.'
    ],
    scenario: [
      'At 14:22 UTC, finance.ops@contoso-demo.invalid triggered four DLPRuleMatch events in 90 seconds from 198.51.100.44 while exporting payroll spreadsheets containing IBAN records. AuditData showed two matches logged in AuditOnly mode and two blocked, prompting responders to revoke active sharing links and correlate simultaneous downloads across SharePoint.'
    ],
    fieldTable: [
      ['AuditData.PolicyDetails.PolicyName', 'DLP policy evaluated against the item', 'High-tier PII, PCI, or source-code policy match'],
      ['AuditData.PolicyDetails.Rules.RuleName', 'Specific condition branch that triggered', 'External sharing or outbound mail rule match'],
      ['AuditData.SensitiveInfoTypeData', 'Classifier names, counts, and confidence', 'Multiple high-confidence SIT hits in one burst'],
      ['AuditData.PolicyDetails.Rules.Actions', 'Enforcement action executed by Purview', 'AuditOnly or Allow instead of BlockAccess'],
      ['AuditData.ExchangeMetaData.To', 'External email recipients on Exchange match', 'Personal webmail or newly registered domain'],
      ['AuditData.SharePointMetaData.FilePathUrl', 'Location of matched file in SharePoint/OneDrive', 'Restricted finance or HR folder URL']
    ],
    comparisonTitle: 'DLP Rule Match Enforcement Modes',
    comparisonHeaders: ['Mode / Action', 'Data Transfer Outcome', 'Forensic Priority'],
    comparisonRows: [
      ['BlockAccess / Block', 'Prevented unless overridden later', 'Medium; check for subsequent DLPRuleUndo'],
      ['NotifyUser + Override', 'Delivered after prompt and justification', 'High; validate business need and recipient'],
      ['AuditOnly / Simulation', 'Allowed silently without user warning', 'Critical; attacker faced zero friction'],
      ['TestWithNotifications', 'Allowed with tip banner shown to user', 'High; review whether user ignored warning']
    ],
    jsonTitle: 'Representative DLPRuleMatch AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T14:22:18Z",\n  "Operation": "DLPRuleMatch",\n  "Workload": "Exchange",\n  "UserId": "finance.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.44",\n  "PolicyDetails": [\n    {\n      "PolicyName": "Global Financial Data Protection",\n      "Rules": [\n        {\n          "RuleName": "External IBAN Transfer",\n          "Actions": ["AuditOnly", "GenerateIncidentReport"],\n          "Severity": "High"\n        }\n      ]\n    }\n  ],\n  "SensitiveInfoTypeData": [\n    { "SensitiveType": "International Banking Account Number", "Count": 42, "Confidence": 85 }\n  ]\n}',
    jsonWalkthrough: [
      'AuditData.PolicyDetails separates policy identity from per-rule enforcement actions so analysts can confirm whether high-severity matches actually blocked transfer. Here, Actions lists AuditOnly, meaning 42 IBAN entries exited despite alert generation.'
    ],
    commandTitle: 'Export DLPRuleMatch Records with PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-05 -EndDate 2026-12-07 -Operations DLPRuleMatch -ResultSize 5000 |\n  Select-Object CreationDate, UserIds, AuditData |\n  Export-Csv .\\DLP_RuleMatch.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Flattened Triage Columns',
    commandOutputSample: 'CreationTime          UserId                            ClientIP       PolicyName                       RuleName               Actions\n2026-12-06T14:22:18Z  finance.ops@contoso-demo.invalid  198.51.100.44  Global Financial Data Protection External IBAN Transfer AuditOnly',
    triageSteps: [
      'Export DLPRuleMatch alongside FileDownloaded, MailItemsAccessed, and DLPRuleUndo for the same 48-hour window.',
      'Load CSV into AuditVane locally to flatten PolicyDetails and SensitiveInfoTypeData without exposing regulated filenames externally.',
      'Filter first on AuditOnly, Allow, or Override actions targeting external domains, personal cloud drives, or anonymous links.',
      'Pivot on Actor, ClientIP, and RuleName to quantify total unique files or messages affected during the burst.',
      'Escalate confirmed exposure to containment: revoke sharing links, purge queued external messages where possible, and rotate compromised sessions.'
    ],
    verificationChecklist: [
      'All high-confidence DLPRuleMatch bursts correlated with subsequent transfer or undo events.',
      'Simulation-mode gaps documented for policy enforcement hardening.',
      'External recipients and affected document URLs preserved in a redacted incident summary.'
    ],
    pitfalls: [
      'DLPRuleMatch does not always carry ClientIP on asynchronous SharePoint background scans; join on ItemName, SiteUrl, and timestamp with adjacent upload or sharing events before attributing actor location.'
    ],
    faqs: [
      { q: 'Does DLPRuleMatch prove sensitive data left the organization?', a: 'No. You must inspect Actions and correlate subsequent events such as DLPRuleUndo, message trace delivery, or external link access to confirm transfer.' },
      { q: 'Why do identical files generate repeat DLPRuleMatch events?', a: 'Purview re-evaluates DLP rules whenever content is modified, re-shared, synchronized, or rescanned after policy updates.' },
      { q: 'Where are matched sensitive information type counts stored?', a: 'They reside inside AuditData.SensitiveInfoTypeData, which AuditVane flattens from nested arrays into readable columns for filtering.' }
    ]
  },
  {
    slug: 'purview-dlp-rule-undo-override-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'DLPRuleUndo User Override Hunting',
    title: 'Hunting DLPRuleUndo User Overrides and False-Positive Justifications',
    description: 'Hunt Microsoft Purview DLPRuleUndo events to detect suspicious DLP bypasses, weak justification strings, and repeated overrides by compromised accounts.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'DLPRuleUndo override hunting',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-008', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'DLPRuleUndo fires in Microsoft Purview whenever a user overrides a policy tip warning or marks a DLP detection as a false positive to complete a blocked action. Analysts hunt override frequency, single-character justifications, and abnormal hours to identify insider exfiltration or attackers bypassing soft-blocking DLP policies.',
    intro: [
      'Organizations enable user overrides to avoid stalling legitimate business workflows, yet every soft-block override creates a bypass path around DLP enforcement. DLPRuleUndo captures the exact moment a user pushes sensitive data past a warning banner.',
      'Whether caused by a careless insider pasting test justifications or a hijacked session clicking through warnings, correlating overrides with sign-in risk and destination domains exposes intentional evasion.'
    ],
    deepDive: [
      'Unlike DLPRuleMatch, DLPRuleUndo documents user intent via Justification, UserOverride, and IsFalsePositive attributes inside AuditData. Repeated overrides on identical recipients using filler text such as "ok", "test", or whitespace indicate friction bypass rather than validated review.'
    ],
    scenario: [
      'An account takeover involving sales.rep@contoso-demo.invalid from 203.0.113.71 generated seven DLPRuleUndo entries in 12 minutes, each entering "." as the override justification while emailing customer export CSVs to an external webmail address. Pairing DLPRuleUndo with Entra sign-in anomalies confirmed automated bypass after credential theft.'
    ],
    fieldTable: [
      ['AuditData.PolicyDetails.Rules.ManagementRuleId', 'Unique identifier of the overridden DLP rule', 'Repeated overrides on high-severity rule'],
      ['AuditData.OverrideInfo.Justification', 'Free-text rationale entered by user', 'Blank, ".", "ok", "urgent", or copy-pasted filler'],
      ['AuditData.OverrideInfo.UserOverride', 'Boolean confirming manual override choice', 'True paired with external recipient or cloud URL'],
      ['AuditData.OverrideInfo.IsFalsePositive', 'Flag when user claims classifier error', 'High-confidence PII marked false positive repeatedly'],
      ['AuditData.UserId', 'Account executing the override', 'Service, departing employee, or risky sign-in actor'],
      ['AuditData.ClientIP', 'Source IP when logged by workload', 'Unrecognized VPN, proxy, or foreign ASN']
    ],
    comparisonTitle: 'Legitimate vs. Suspicious DLPRuleUndo Patterns',
    comparisonHeaders: ['Signal', 'Legitimate Business Exception', 'Suspicious Bypass Indicator'],
    comparisonRows: [
      ['Justification Text', 'Specific ticket ID, project, or approver name', 'Single character, profanity, or identical snippet'],
      ['Override Frequency', 'Isolated event once per quarter', 'Burst of 5+ overrides within one hour'],
      ['False-Positive Claims', 'Rarely used; validated by data owner', 'High-confidence SSN/IBAN flagged false repeatedly'],
      ['Sign-In Context', 'Corporate managed device during work hours', 'New IP, impossible travel, or off-hours session']
    ],
    jsonTitle: 'Sample DLPRuleUndo AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-06T22:14:09Z",\n  "Operation": "DLPRuleUndo",\n  "Workload": "Exchange",\n  "UserId": "sales.rep@contoso-demo.invalid",\n  "ClientIP": "203.0.113.71",\n  "OverrideInfo": {\n    "UserOverride": true,\n    "IsFalsePositive": false,\n    "Justification": "."\n  },\n  "PolicyDetails": [\n    { "PolicyName": "Customer PII External Block", "Rules": [{ "RuleName": "Block Customer CSVs" }] }\n  ]\n}',
    jsonWalkthrough: [
      'OverrideInfo captures both intent flags and raw Justification text. Reviewing Justification length and entropy quickly ranks high-risk overrides above well-documented approvals.'
    ],
    commandTitle: 'KQL Hunt for Low-Entropy DLP Overrides',
    commandSample: 'CloudAppEvents\n| where ActionType == "DLPRuleUndo"\n| extend Justify = tostring(RawEventData.OverrideInfo.Justification)\n| where strlen(trim(" ", Justify)) < 6\n| summarize Overrides=count(), Targets=make_set(RawEventData.PolicyDetails) by AccountObjectId, IPAddress',
    commandOutputTitle: 'Illustrative Hunting Summary',
    commandOutputSample: 'AccountObjectId   IPAddress      Overrides  Targets\n9a12c3...         203.0.113.71   7          ["Customer PII External Block"]',
    triageSteps: [
      'Query DLPRuleUndo over the past 30 days and group counts by UserId, PolicyName, and Justification string.',
      'Flag accounts with short, blank, or repeated filler justifications or high false-positive ratios.',
      'Join flagged timestamps against Entra ID sign-in risk and departing-employee HR lists.',
      'Confirm whether the underlying sensitive file or email exited the tenant after the override.',
      'Convert high-risk rules from soft override to hard block with manager approval workflow.'
    ],
    verificationChecklist: [
      'All short-justification overrides validated directly with user managers.',
      'Confirmed compromised accounts had tokens revoked and sessions terminated.',
      'DLP false-positive tuning tickets opened only after reviewing original matched content.'
    ],
    pitfalls: [
      'Not every tenant logs justification text in the same property across Exchange, SharePoint, and Endpoint DLP; normalize both Justification and Comments fields during parsing.'
    ],
    faqs: [
      { q: 'What is the difference between DLPRuleMatch and DLPRuleUndo?', a: 'DLPRuleMatch logs policy detection; DLPRuleUndo records a user actively overriding a block or reporting a false positive to proceed.' },
      { q: 'Can admins disable DLPRuleUndo justifications?', a: 'Yes. Policies can require justification text or switch high-risk rules to block without override to remove manual bypass options.' },
      { q: 'Do Endpoint DLP overrides also appear as DLPRuleUndo?', a: 'Endpoint overrides emit Endpoint DLP audit events with OverrideAction fields, so include endpoint workloads in full override hunts.' }
    ]
  },
  {
    slug: 'purview-dlpinfo-telemetry-audit-guide',
    layoutVariant: 'reference',
    seoTitle: 'DLPInfo Telemetry & Policy Tips Audit',
    title: 'Auditing Purview DLPInfo Telemetry and Policy Tip Delivery Signals',
    description: 'Interpret Microsoft Purview DLPInfo audit events, policy tip notifications, and suppression gaps to verify DLP visibility during incident reviews.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'DLPInfo telemetry audit',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'DLPInfo telemetry in Microsoft Purview supplements DLPRuleMatch by recording informational rule evaluations, policy tip displays, and exception handling without always generating alerts. Security teams audit DLPInfo records to prove whether users received warning banners, diagnose missing policy tips, and spot silent evaluation gaps.',
    intro: [
      'Investigators often assume a missing warning banner means an attacker disabled DLP. In practice, DLPInfo events explain whether Outlook, SharePoint, or Word evaluated the policy, displayed a policy tip, or skipped notification due to configuration limits.',
      'Checking DLPInfo during post-incident reviews establishes defensible visibility: it distinguishes informed policy violations from misconfigured scopes where users never saw warnings.'
    ],
    deepDive: [
      'Workload telemetry captures PolicyTip evaluations alongside RuleMode, NotifyUser outcomes, and ExceptionMatches. When DLPInfo counts plummet suddenly across a workload while sensitive traffic continues, investigate policy scoping drift, license expirations, or excluded distribution groups.'
    ],
    scenario: [
      'Following a mistaken wire-sheet disclosure by treasury@contoso-demo.invalid from 192.0.2.88, legal counsel asked whether the sender saw a warning. DLPInfo records showed PolicyTipDisplayed evaluated false because an outdated client exception suppressed Outlook tips on mail exceeding recipient thresholds.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Telemetry operation label (DLPInfo)', 'Confirm DLP engine actively evaluated item'],
      ['AuditData.DLPInfo.PolicyTipDisplayed', 'Indicates warning banner rendering', 'False on high-risk outbound message'],
      ['AuditData.DLPInfo.RuleMode', 'Enforce, TestWithNotifications, or Audit', 'Unexpected downgrade from Enforce'],
      ['AuditData.DLPInfo.ExceptionReason', 'Why notification or block was skipped', 'Overbroad sender or domain exception'],
      ['AuditData.Workload', 'Service emitting evaluation record', 'Sudden drop in Exchange or SharePoint counts'],
      ['AuditData.ClientAppName', 'Client surface rendering tip', 'Unsupported client bypassing inline warning']
    ],
    comparisonTitle: 'Policy Tip Telemetry States',
    comparisonHeaders: ['DLPInfo Outcome', 'User Experience', 'Remediation Action'],
    comparisonRows: [
      ['Tip Displayed', 'Inline banner warns before send/share', 'Review user action or override log'],
      ['Suppressed by Exception', 'No warning shown; item passes', 'Audit exception scope for abuse'],
      ['Evaluation Failed / Skipped', 'Silent gap in client tip delivery', 'Update policy rules or client version'],
      ['Audit-Only Telemetry', 'Logged in backend without UI notice', 'Promote validated rules to Enforce']
    ],
    jsonTitle: 'Illustrative DLPInfo Telemetry JSON',
    jsonSample: '{\n  "CreationTime": "2026-12-07T10:05:31Z",\n  "Operation": "DLPInfo",\n  "Workload": "Exchange",\n  "UserId": "treasury@contoso-demo.invalid",\n  "ClientIP": "192.0.2.88",\n  "DLPInfo": {\n    "PolicyName": "Treasury Wire Controls",\n    "RuleMode": "Enforce",\n    "PolicyTipDisplayed": false,\n    "ExceptionReason": "RecipientCountThresholdUnsupported"\n  }\n}',
    jsonWalkthrough: [
      'ExceptionReason pinpoints why PolicyTipDisplayed evaluated false despite Enforce mode, giving engineers an exact root cause without guessing at tampering.'
    ],
    commandTitle: 'Check Daily DLPInfo Volume Trend',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-08 -Operations DLPInfo -ResultSize 5000 |\n  Group-Object { $_.CreationDate.ToString("yyyy-MM-dd") } |\n  Select-Object Name, Count',
    commandOutputTitle: 'Sample Daily Volume Baseline',
    commandOutputSample: 'Name        Count\n2026-12-05  148\n2026-12-06  152\n2026-12-07  19',
    triageSteps: [
      'Establish a 14-day daily baseline of DLPInfo events segmented by Workload and PolicyName.',
      'Investigate any abrupt drop (>50%) for policy edits, excluded groups, or licensing disruptions.',
      'Review ExceptionReason values on sensitive incidents to verify no overly broad sender exclusions exist.',
      'Cross-check DLPInfo outcomes against actual client versions reported in Entra sign-in logs.'
    ],
    verificationChecklist: [
      'Volume anomalies mapped to documented Purview policy change tickets.',
      'Unintended sender or client-app exclusions removed or narrowed.',
      'Confirmed policy tips render correctly on pilot test messages.'
    ],
    pitfalls: [
      'Policy tips do not support every complex rule condition on all Outlook clients; transport-level DLP can still block outbound mail even when client-side tips fail to display.'
    ],
    faqs: [
      { q: 'Does DLPInfo replace DLPRuleMatch alerts?', a: 'No. DLPInfo supplements rule matches by providing visibility into tip delivery, exceptions, and rule-evaluation telemetry.' },
      { q: 'Why does a sharp drop in DLPInfo matter?', a: 'Sudden volume drops signal policy scoping errors, disabled rules, or misconfigured workload coverage before a real breach hits.' },
      { q: 'Can attackers tell whether a policy is AuditOnly?', a: 'Often yes indirectly, because AuditOnly suppresses user-facing warnings and blocking prompts during test transfers.' }
    ]
  },
  {
    slug: 'exchange-dlp-email-exfil-investigation',
    layoutVariant: 'walkthrough',
    seoTitle: 'Exchange DLP Email Exfil Investigation',
    title: 'Investigating Exchange Online DLP Email Exfiltration Events End to End',
    description: 'Trace outbound email exfiltration using Exchange Online DLP audit logs, recipient metadata, attachment classifiers, and correlation with transport rules.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Exchange DLP email exfil',
    mitreId: 'T1048',
    relatedRules: ['AV-008', 'AV-001', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'Investigating Exchange Online DLP email exfiltration combines DLPRuleMatch events with ExchangeMetaData headers, attachment classifications, and outbound forwarding checks. Analysts verify recipients, message IDs, delivery status, whether attachments triggered sensitive classifiers, and whether transport or inbox rules automated recurring delivery to unauthorized external webmail accounts.',
    intro: [
      'Outbound email remains a primary exfiltration rail because corporate mailboxes carry direct external routing and minimal network friction. Purview DLP for Exchange inspects subjects, bodies, and attachments in transit, generating rich forensic metadata inside AuditData.',
      'Walking through Exchange DLP events chronologically exposes both manual insider leaks and automated BCC or forwarding chains planted after account compromise.'
    ],
    deepDive: [
      'Key context lives under ExchangeMetaData: MessageID, Subject, From, To, Cc, Bcc, RecipientCount, and AttachmentNames. Comparing ExchangeMetaData.From against authentic interactive logins—and checking for matching New-InboxRule or Set-Mailbox forwarding entries—separates deliberate theft from spoofed or accidental misdelivery.'
    ],
    scenario: [
      'At 03:11 UTC, procurement@contoso-demo.invalid sent six emails with zipped vendor pricing sheets to an external free-mail domain via 198.51.100.119. Exchange DLP flagged encrypted-archive and credit-card SIT hits; flattening MessageID and Bcc revealed hidden auto-forwarding established two hours earlier.'
    ],
    fieldTable: [
      ['AuditData.ExchangeMetaData.MessageID', 'RFC 5322 unique message identifier', 'Pivot key to Exchange message trace logs'],
      ['AuditData.ExchangeMetaData.To / Bcc', 'External destination addresses', 'Personal webmail or unknown vendor domain'],
      ['AuditData.ExchangeMetaData.AttachmentNames', 'Filenames evaluated by DLP engine', 'Password-protected zip or bulk CSV export'],
      ['AuditData.ExchangeMetaData.Subject', 'Email subject line metadata', 'Blank, generic "fw", or encoded labels'],
      ['AuditData.ExchangeMetaData.RecipientCount', 'Total recipients addressed', 'Single external drop mailbox repeated off-hours'],
      ['AuditData.PolicyDetails.Rules.Actions', 'Block, quarantine, or audit outcome', 'Action allowed delivery despite high severity']
    ],
    comparisonTitle: 'Exchange DLP Investigation Correlation Sources',
    comparisonHeaders: ['Source Log', 'Unique Evidence Added', 'Correlation Key'],
    comparisonRows: [
      ['Purview DLPRuleMatch', 'Sensitive classifiers, policy name, rule action', 'MessageID & UserId'],
      ['Exchange Message Trace', 'SMTP delivery status, relay IP, bounce state', 'MessageID & Recipient'],
      ['UAL Inbox/Transport Rules', 'Automated forwarding or stealth deletion rules', 'UserId & CreationTime'],
      ['Entra Sign-In Logs', 'Session IP, device compliance, risk level', 'UserId & Time window']
    ],
    jsonTitle: 'Exchange DLP AuditData Snippet',
    jsonSample: '{\n  "CreationTime": "2026-12-07T03:11:44Z",\n  "Operation": "DLPRuleMatch",\n  "Workload": "Exchange",\n  "UserId": "procurement@contoso-demo.invalid",\n  "ClientIP": "198.51.100.119",\n  "ExchangeMetaData": {\n    "MessageID": "<4a91f@contoso-demo.invalid>",\n    "Subject": "backup",\n    "To": ["archive.drop@example-mail.invalid"],\n    "Bcc": [],\n    "RecipientCount": 1,\n    "AttachmentNames": ["q4_vendors_locked.zip"]\n  },\n  "PolicyDetails": [{ "PolicyName": "Outbound Financial DLP", "Rules": [{ "Actions": ["NotifyAdmin", "AuditOnly"] }] }]\n}',
    jsonWalkthrough: [
      'ExchangeMetaData.MessageID ties the Purview DLP alert directly to SMTP transport confirmation, while AttachmentNames exposes potentially encrypted archives that evade text-only SIT scanning.'
    ],
    commandTitle: 'Trace Exchange DLP Message Delivery',
    commandSample: 'Get-MessageTraceV2 -SenderAddress procurement@contoso-demo.invalid -StartDate 2026-12-06 -EndDate 2026-12-08 |\n  Select-Object Received, SenderAddress, RecipientAddress, Subject, Status, MessageId',
    commandOutputTitle: 'Sample Delivery Verification',
    commandOutputSample: 'Received             SenderAddress                     RecipientAddress                    Status    MessageId\n2026-12-07 03:11:46  procurement@contoso-demo.invalid  archive.drop@example-mail.invalid   Delivered <4a91f@contoso-demo.invalid>',
    triageSteps: [
      'Extract MessageID, To, Cc, Bcc, and AttachmentNames from every high-severity Exchange DLPRuleMatch event.',
      'Confirm actual external handoff via Exchange Message Trace V2 rather than assuming DLP blocked delivery.',
      'Check mailbox rules, forwarding attributes, and delegate permissions created within the preceding 72 hours.',
      'Inspect whether attachments were password-protected or renamed to evade content inspection.',
      'Disable unauthorized forwarding rules, revoke sessions, and notify legal/privacy teams if delivery succeeded.'
    ],
    verificationChecklist: [
      'Exact count of delivered external messages reconciled with Message Trace.',
      'Forwarding rules and illicit inbox rules removed across affected mailboxes.',
      'Quarantined or blocked messages reviewed to confirm no alternate resend occurred.'
    ],
    pitfalls: [
      'Password-protected archives cannot be unpacked for text SIT scanning by standard DLP rules—detect them explicitly using encrypted-content conditions alongside filename patterns.'
    ],
    faqs: [
      { q: 'Does Exchange DLP log Bcc recipients on outbound exfiltration?', a: 'Yes, AuditData.ExchangeMetaData includes Bcc entries when recorded by Exchange Online DLP evaluation.' },
      { q: 'How do I prove a matched email actually reached the recipient server?', a: 'Pivot on ExchangeMetaData.MessageID inside Exchange Message Trace to verify Status equals Delivered.' },
      { q: 'Can attackers bypass Exchange DLP using Drafts?', a: 'Saving to Drafts bypasses outbound transport rules, which matters when an attacker shares interactive mailbox access directly.' }
    ]
  },
  {
    slug: 'sharepoint-dlp-policy-match-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'SharePoint DLP Policy Match Forensics',
    title: 'SharePoint and OneDrive DLP Policy Match Forensics and Link Containment',
    description: 'Investigate SharePoint and OneDrive DLPRuleMatch records, sharing link exposures, external guest access, and file provenance in Microsoft Purview.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'SharePoint DLP forensics',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'SharePoint and OneDrive DLPRuleMatch events pinpoint regulated files exposed via external sharing, anonymous links, or over-permissioned libraries. Analysts pivot on FilePathUrl, SiteCollectionUrl, SharingInfo, and FileAccess events to determine who created the link, whether external accounts downloaded the document, and how to revoke exposure.',
    intro: [
      'Unlike transient emails, a SharePoint or OneDrive file matched by DLP often stays accessible to external recipients until an administrator revokes its sharing link or fixes library permissions. Timely forensic correlation determines whether sensitive content merely sat at rest or was actively retrieved.',
      'Combining SharePoint DLP matches with FileAccessed and AnonymousLinkCreated records reconstructs the full exposure window from upload through external download.'
    ],
    deepDive: [
      'SharePointMetaData identifies ItemName, FilePathUrl, FileExtension, and SiteCollectionUrl, while SharingInfo reveals whether access broadened to ExternalUser or Anyone links. Notice that background DLP crawling can log matches minutes or hours after the actual file upload or share event.'
    ],
    scenario: [
      'An HR coordinator (hr.lead@contoso-demo.invalid) uploaded an employee tax roster to OneDrive, triggering a SharePoint DLPRuleMatch on 2026-12-08. Correlating FilePathUrl against SharingSet events from 203.0.113.19 uncovered an anonymous link accessed twice before DLP finished applying BlockAccess.'
    ],
    fieldTable: [
      ['AuditData.SharePointMetaData.FilePathUrl', 'Full server-relative or absolute file URL', 'Points to OneDrive or restricted team site'],
      ['AuditData.SharePointMetaData.SiteCollectionUrl', 'Parent SharePoint or OneDrive site URL', 'Identifies site owner for containment'],
      ['AuditData.SharePointMetaData.ItemName', 'Filename triggering DLP classifier', 'Mass exports, backups, or PII rosters'],
      ['AuditData.SharingInfo.AnonymousLinkAccess', 'Indicates public link exposure state', 'True exposes file without sign-in'],
      ['AuditData.SharingInfo.SharedWith', 'Target guest email or external domain', 'Personal or competitor domain'],
      ['AuditData.PolicyDetails.Rules.Actions', 'Whether external access was blocked', 'AuditOnly leaves active link exposed']
    ],
    comparisonTitle: 'SharePoint At-Rest vs. Active Exposure Signals',
    comparisonHeaders: ['Condition', 'Risk Profile', 'Immediate Action'],
    comparisonRows: [
      ['At-Rest Scan Only', 'File stored internally; no external share', 'Verify library permissions and label'],
      ['Shared with Named Guest', 'Scoped external exposure to known email', 'Validate vendor NDA and revoke if unneeded'],
      ['Anonymous Link Active', 'Anyone holding URL can download', 'Remove link immediately and audit accesses'],
      ['Blocked After Download', 'Link locked, prior fetch may have occurred', 'Pull FileDownloaded history before block time']
    ],
    jsonTitle: 'Sample SharePoint DLPRuleMatch Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T16:40:12Z",\n  "Operation": "DLPRuleMatch",\n  "Workload": "SharePoint",\n  "UserId": "hr.lead@contoso-demo.invalid",\n  "SharePointMetaData": {\n    "SiteCollectionUrl": "https://contoso-demo.sharepoint.com/sites/HR",\n    "FilePathUrl": "https://contoso-demo.sharepoint.com/sites/HR/Shared Documents/tax_roster.xlsx",\n    "ItemName": "tax_roster.xlsx"\n  },\n  "SharingInfo": { "SharedWith": ["Anyone"], "AnonymousLinkAccess": true },\n  "PolicyDetails": [{ "PolicyName": "HR Tax PII Shield", "Rules": [{ "Actions": ["BlockAccess"] }] }]\n}',
    jsonWalkthrough: [
      'Even when Actions includes BlockAccess, SharePoint enforces blocks asynchronously after indexing completes—always check earlier AnonymousLinkCreated and FileDownloaded events on the same FilePathUrl.'
    ],
    commandTitle: 'Audit Sharing & Download Events for Matched File',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-07 -EndDate 2026-12-09 -Operations FileDownloaded,AnonymousLinkCreated,SharingSet -FreeText "tax_roster.xlsx" |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Timeline Around DLP Match',
    commandOutputSample: 'CreationDate         Operations           UserIds                        Notes\n2026-12-08 16:34:02  AnonymousLinkCreated hr.lead@contoso-demo.invalid   Created edit/view link\n2026-12-08 16:36:19  FileDownloaded       urn:spo:anon#...               External download prior to block',
    triageSteps: [
      'Flatten SharePointMetaData and SharingInfo to extract FilePathUrl, ItemName, and external sharing state.',
      'Query Unified Audit Logs 7 days prior for AnonymousLinkCreated, SharingSet, and FileDownloaded targeting that file.',
      'Verify whether external fetches happened in the window between upload and asynchronous DLP enforcement.',
      'Revoke exposed sharing links and remove unauthorized guest permissions at the site or item level.',
      'Apply mandatory sensitivity labels to persist access restrictions beyond SharePoint.'
    ],
    verificationChecklist: [
      'Zero active anonymous or unapproved external links remain on the matched URL.',
      'All prior external FileDownloaded timestamps recorded in the incident report.',
      'Site owner notified to review library sharing defaults.'
    ],
    pitfalls: [
      'Asynchronous SharePoint DLP scanning creates a short race window where newly uploaded files shared immediately can be downloaded before BlockAccess triggers.'
    ],
    faqs: [
      { q: 'Does SharePoint DLP delete files automatically?', a: 'No. BlockAccess restricts external or guest access to the item while leaving the file preserved for authorized owners and investigators.' },
      { q: 'Why is ClientIP missing on some SharePoint DLPRuleMatch events?', a: 'Background crawler evaluations run as cloud service tasks rather than direct user HTTP requests, so pull ClientIP from FileUploaded or SharingSet.' },
      { q: 'Can renamed files bypass an existing SharePoint DLP link?', a: 'No, SharePoint links bind to the unique file ID, so renaming moves the file URL without breaking tracking via UniqueId.' }
    ]
  },
  {
    slug: 'teams-dlp-chat-leak-event-analysis',
    layoutVariant: 'hunting',
    seoTitle: 'Teams DLP Chat Leak Event Analysis',
    title: 'Analyzing Microsoft Teams DLP Chat and Channel Leak Events in Purview',
    description: 'Audit Microsoft Teams DLPRuleMatch events for sensitive chat text, shared file links, guest exposure, and external federation leaks.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Teams DLP chat leak',
    mitreId: 'T1567',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'Microsoft Teams DLP monitors chat messages, channel posts, and shared file references involving guest or externally federated users. Analysts inspect ChatThreadId, MessageId, ChannelName, and Recipients inside AuditData to confirm whether regulated tokens, credentials, or personal data were exposed and how quickly automated blocking replaced the message.',
    intro: [
      'Attackers and hurried employees frequently paste credentials, customer spreadsheets, or payment details into Teams chats believing chat feels ephemeral. When Purview DLP covers Teams, it scans both message bodies and attached SharePoint/OneDrive links in near real time.',
      'Forensic triage focuses on conversation scope: internal-only mistakes carry lower legal impact than messages posted to federated external tenants or multi-guest project channels.'
    ],
    deepDive: [
      'Teams DLP records use TeamsMetaData fields such as TeamName, ChannelName, ChatThreadId, MessageId, and ExternalRecipients. Note that Teams DLP deletes or replaces flagged message content with a policy notice only if Block is enforced; AuditOnly leaves sensitive text visible indefinitely in chat history.'
    ],
    scenario: [
      'During a vendor call, engineer.dev@contoso-demo.invalid pasted an API token and customer list into an externally federated chat thread from 192.0.2.155. Teams DLP logged DLPRuleMatch with AuditOnly, allowing the external participant to copy the message before SOC responders rotated credentials and manually removed the chat post.'
    ],
    fieldTable: [
      ['AuditData.TeamsMetaData.ChatThreadId', 'Unique Teams conversation identifier', 'Identifies external 1:1 or group thread'],
      ['AuditData.TeamsMetaData.MessageId', 'Timestamp-based message ID', 'Correlates exact edit/delete history'],
      ['AuditData.TeamsMetaData.TeamName / ChannelName', 'Channel context for post', 'Guest-enabled shared or external channel'],
      ['AuditData.TeamsMetaData.Participants', 'Internal and federated members', 'External tenant domains present in chat'],
      ['AuditData.SensitiveInfoTypeData', 'Matched secrets or PII classifiers', 'Credentials, keys, or customer PII hits'],
      ['AuditData.PolicyDetails.Rules.Actions', 'Block vs. AuditOnly action', 'Message remained visible if AuditOnly']
    ],
    comparisonTitle: 'Teams DLP Exposure Contexts',
    comparisonHeaders: ['Chat Scope', 'Exposure Risk', 'Containment Focus'],
    comparisonRows: [
      ['1:1 Internal Chat', 'Low; stays inside tenant boundary', 'Coach user and rotate leaked secrets'],
      ['Internal Team Channel', 'Medium; visible to whole team group', 'Verify membership and delete post'],
      ['Guest-Enabled Channel', 'High; external accounts hold history', 'Purge message, audit guest downloads'],
      ['External Federated Chat', 'Critical; copied to external tenant', 'Rotate secrets, notify partner security']
    ],
    jsonTitle: 'Teams DLPRuleMatch Event Example',
    jsonSample: '{\n  "CreationTime": "2026-12-08T19:03:55Z",\n  "Operation": "DLPRuleMatch",\n  "Workload": "MicrosoftTeams",\n  "UserId": "engineer.dev@contoso-demo.invalid",\n  "ClientIP": "192.0.2.155",\n  "TeamsMetaData": {\n    "ChatThreadId": "19:meeting_demo@thread.v2",\n    "MessageId": "1765220635123",\n    "ExternalRecipients": ["contractor@partner-demo.invalid"]\n  },\n  "PolicyDetails": [{ "PolicyName": "Teams Secrets & PII", "Rules": [{ "Actions": ["AuditOnly"] }] }]\n}',
    jsonWalkthrough: [
      'ExternalRecipients confirms the chat crossed tenant boundaries into partner-demo.invalid. Because Teams stores federated history externally, rotating exposed secrets matters even after deleting the local post.'
    ],
    commandTitle: 'Hunt Teams DLP Events in Sentinel KQL',
    commandSample: 'CloudAppEvents\n| where Application == "Microsoft Teams" and ActionType == "DLPRuleMatch"\n| extend Ext = RawEventData.TeamsMetaData.ExternalRecipients\n| where array_length(Ext) > 0\n| project Timestamp, AccountDisplayName, IPAddress, Ext, Policy=RawEventData.PolicyDetails',
    commandOutputTitle: 'Sample KQL Result Rows',
    commandOutputSample: 'Timestamp             AccountDisplayName   IPAddress     Ext                                   Policy\n2026-12-08T19:03:55Z  engineer.dev         192.0.2.155   ["contractor@partner-demo.invalid"]   Teams Secrets & PII',
    triageSteps: [
      'Filter Teams DLPRuleMatch events where ExternalRecipients or Guest members are present.',
      'Retrieve ChatThreadId and MessageId to check whether the user edited or deleted the message afterward.',
      'Inspect shared file URLs separately in SharePoint audit logs because file downloads log under SharePoint workload.',
      'Rotate any credentials, connection strings, or tokens exposed in chat immediately.',
      'Enable message-blocking enforcement for high-confidence credential and PII rules in external chats.'
    ],
    verificationChecklist: [
      'External recipients confirmed and coordinated with partner contacts if applicable.',
      'Exposed tokens or passwords revoked and rotated.',
      'Channel or chat attachments checked for independent external access.'
    ],
    pitfalls: [
      'Teams chat attachments inherit SharePoint/OneDrive permissions, so deleting a chat message does not delete the underlying shared file—always revoke file access separately.'
    ],
    faqs: [
      { q: 'Does Teams DLP block messages instantly?', a: 'Teams briefly posts the message before Purview replaces it with a blocked notice when enforcement is enabled; very fast viewers may momentarily glimpse text.' },
      { q: 'Are Teams private channel files covered?', a: 'Yes, when SharePoint sites and Teams locations are both included in the DLP policy scope.' },
      { q: 'Does Teams DLP apply to screenshots?', a: 'No, Purview inspects text and supported file attachments rather than live screen captures.' }
    ]
  },
  {
    slug: 'endpoint-dlp-removable-media-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Endpoint DLP Removable Media Events',
    title: 'Endpoint DLP Removable Media Exfiltration Forensics in Microsoft Purview',
    description: 'Investigate Endpoint DLP FileCopiedToRemovableMedia events, USB volume metadata, bypass actions, and staging on managed Windows and macOS devices.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Endpoint DLP removable media',
    mitreId: 'T1052',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Endpoint DLP emits FileCopiedToRemovableMedia records whenever a sensitive file is copied to a USB drive or external disk on an onboarded device. Forensics teams review DeviceName, TargetFilePath, RemovableMediaDeviceId, EnforcementMode, and SensitiveInfoTypeData to confirm whether data transferred onto portable storage and identify the physical device involved.',
    intro: [
      'Cloud-only DLP cannot see a departing employee drag customer spreadsheets onto a USB flash drive. Microsoft Purview Endpoint DLP closes that visibility gap by capturing local file egress directly on Defender-onboarded endpoints.',
      'During insider-threat investigations, removable media events provide concrete physical-device attribution that complements cloud SharePoint download spikes.'
    ],
    deepDive: [
      'Purview logs Endpoint DLP operations under the Endpoint workload with fields including FilePath, TargetFilePath, FileSize, Sha256, DeviceName, and EnforcementMode (Audit, BlockWithOverride, Block). Correlating SHA-256 hashes with earlier OneDrive sync or SharePoint download records verifies complete cloud-to-USB lineage.'
    ],
    scenario: [
      'Two days after giving notice, eng.lead@contoso-demo.invalid copied 18 CAD schematics onto an external SSD attached to LAPTOP-ENG09. Purview recorded FileCopiedToRemovableMedia with Audit mode, capturing exact SHA-256 hashes and USB serial metadata that linked directly to mass SharePoint downloads from 198.51.100.77.'
    ],
    fieldTable: [
      ['AuditData.DeviceName', 'Managed endpoint hostname', 'Departing user laptop or kiosk'],
      ['AuditData.TargetFilePath', 'Destination drive letter or volume path', 'Removable volume such as E:\\Backup\\'],
      ['AuditData.Sha256', 'Cryptographic hash of copied file', 'Matches cloud-downloaded sensitive file'],
      ['AuditData.EnforcementMode', 'Audit, Warn, or Block outcome', 'Audit confirms copy succeeded silently'],
      ['AuditData.SensitiveInfoTypeData', 'Matched classifiers or labels', 'Confidential label or PII hit'],
      ['AuditData.FileSize', 'Bytes copied to removable storage', 'Bulk multi-megabyte staging burst']
    ],
    comparisonTitle: 'Endpoint DLP Removable Media Outcomes',
    comparisonHeaders: ['Action / Mode', 'USB Copy Result', 'Investigation Priority'],
    comparisonRows: [
      ['Block', 'Write denied by endpoint sensor', 'Medium; watch for archive renaming or alternate egress'],
      ['BlockWithOverride', 'Allowed only after user override prompt', 'High; audit override rationale immediately'],
      ['Audit', 'Copy completed silently without notice', 'Critical; verify device custody and hashes'],
      ['RestrictedUSBAllowList', 'Permitted to corporate encrypted drive', 'Low; confirm drive serial belongs to asset inventory']
    ],
    jsonTitle: 'Sample FileCopiedToRemovableMedia Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-09T17:44:02Z",\n  "Operation": "FileCopiedToRemovableMedia",\n  "Workload": "Endpoint",\n  "UserId": "eng.lead@contoso-demo.invalid",\n  "DeviceName": "LAPTOP-ENG09",\n  "SourceFilePath": "C:\\\\Users\\\\eng.lead\\\\OneDrive\\\\CAD\\\\rev4.pdf",\n  "TargetFilePath": "E:\\\\Export\\\\rev4.pdf",\n  "Sha256": "e3b0c44298fc1c149afbf4c8996fb924",\n  "EnforcementMode": "Audit",\n  "FileSize": 4829104\n}',
    jsonWalkthrough: [
      'SourceFilePath shows direct extraction from the synced OneDrive folder to external drive E:\\. Pairing Sha256 with FileSyncDownloadedFull confirms both cloud source and local egress.'
    ],
    commandTitle: 'Export Removable Media Copy Events',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-02 -EndDate 2026-12-10 -Operations FileCopiedToRemovableMedia -ResultSize 5000 |\n  Select-Object CreationDate, UserIds, AuditData |\n  Export-Csv .\\Endpoint_USB_Copies.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Flattened USB Summary',
    commandOutputSample: 'CreationTime          DeviceName     UserId                         TargetFilePath       EnforcementMode\n2026-12-09T17:44:02Z  LAPTOP-ENG09   eng.lead@contoso-demo.invalid  E:\\Export\\rev4.pdf   Audit',
    triageSteps: [
      'Filter FileCopiedToRemovableMedia events by EnforcementMode in (Audit, Override) and high-value sensitivity labels.',
      'Aggregate FileSize and distinct Sha256 hashes per DeviceName and UserId to measure total egress.',
      'Cross-reference USB device identifiers against IT asset records to check corporate ownership.',
      'Preserve endpoint forensic image and correlate recent SharePoint/OneDrive downloads on the same user.',
      'Engage HR/legal before confronting the user if device recovery is required.'
    ],
    verificationChecklist: [
      'Full list of unique SHA-256 hashes and filenames documented for legal review.',
      'Hardware asset status of target USB drive verified.',
      'Policy enforcement updated to restrict unencrypted removable drives.'
    ],
    pitfalls: [
      'Endpoint DLP only covers onboarded devices running active sensors; unmanaged BYOD laptops copying via web browser downloads will appear only in cloud download logs.'
    ],
    faqs: [
      { q: 'Does FileCopiedToRemovableMedia capture encrypted USB drives?', a: 'Yes, Purview logs copies to both standard and corporate drives, though allow-listed drives may follow different enforcement rules.' },
      { q: 'What if a user zips files before copying to USB?', a: 'Purview still logs FileCopiedToRemovableMedia for the archive and can match metadata or inspect supported archives depending on configuration.' },
      { q: 'Can Endpoint DLP work offline?', a: 'Yes, policies enforce locally on onboarded endpoints and buffered telemetry uploads once connectivity returns.' }
    ]
  },
  {
    slug: 'endpoint-dlp-fileprinted-exfil-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Endpoint DLP FilePrinted Exfil Hunt',
    title: 'Hunting Endpoint DLP FilePrinted Events for Physical Data Leakage',
    description: 'Detect sensitive physical printing and print-to-PDF evasion using Microsoft Purview Endpoint DLP FilePrinted telemetry and volume baselines.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Endpoint DLP FilePrinted hunting',
    mitreId: 'T1005',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Endpoint DLP FilePrinted records occur when a user prints a protected or sensitive document on an onboarded device, including virtual printers such as Microsoft Print to PDF. Security teams hunt spike anomalies, printer targets, and sensitive label overrides to catch analog exfiltration or format-stripping tactics used to bypass encryption.',
    intro: [
      'When USB ports and cloud uploads are blocked, determined insiders resort to printing customer lists physically or printing to PDF to strip sensitivity labels and encryption metadata. Purview Endpoint DLP captures both paths as FilePrinted audit events.',
      'Spotting abnormal print bursts during off-hours or notice periods provides early warning before sensitive files physically exit the building.'
    ],
    deepDive: [
      'FilePrinted AuditData includes PrinterName, DeviceName, SourceFilePath, TargetFilePath (for print-to-file drivers), Application, and EnforcementMode. High-volume jobs directed to virtual PDF writers often signal an attempt to create unlabeled copies ready for personal email upload.'
    ],
    scenario: [
      'After Endpoint DLP blocked USB writes on FIN-WS14, analyst@contoso-demo.invalid ran 14 FilePrinted actions targeting "Microsoft Print to PDF" from 203.0.113.92 between 21:00 and 21:30 UTC, stripping labels from client portfolios before uploading them via browser.'
    ],
    fieldTable: [
      ['AuditData.PrinterName', 'Physical queue or virtual driver name', 'Print to PDF, XPS, or unknown home printer'],
      ['AuditData.Application', 'Process submitting print job', 'Browser, PDF viewer, or Excel bulk prints'],
      ['AuditData.FilePath', 'Source path of printed document', 'Confidential HR, legal, or finance directory'],
      ['AuditData.EnforcementMode', 'Audit, Warn, or Block outcome', 'Audit or Override allowed output'],
      ['AuditData.SensitivityLabelId', 'MIP label present on printed source', 'Highly Confidential label sent to PDF driver'],
      ['AuditData.DeviceName', 'Endpoint originating print command', 'Unmanaged home location or departing user']
    ],
    comparisonTitle: 'Physical Printing vs. Virtual Print-to-PDF Risk',
    comparisonHeaders: ['Printer Type', 'Bypass Capability', 'Detection Clue'],
    comparisonRows: [
      ['Corporate MFP Printer', 'Physical paper leaves office', 'After-hours volume spike or large page count'],
      ['Home / USB Printer', 'Unmonitored physical copies off-site', 'Non-corporate printer name on remote device'],
      ['Print to PDF / XPS', 'Strips RMS/sensitivity label controls', 'Followed by FileUploadedToCloud or email'],
      ['OneNote Virtual Printer', 'Duplicates content inside local notebook', 'Sensitive label source printed to OneNote']
    ],
    jsonTitle: 'Representative FilePrinted Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-09T21:14:20Z",\n  "Operation": "FilePrinted",\n  "Workload": "Endpoint",\n  "UserId": "analyst@contoso-demo.invalid",\n  "DeviceName": "FIN-WS14",\n  "PrinterName": "Microsoft Print to PDF",\n  "Application": "EXCEL.EXE",\n  "FilePath": "C:\\\\Users\\\\analyst\\\\OneDrive\\\\Portfolios\\\\Q4_VIP.xlsx",\n  "EnforcementMode": "Audit"\n}',
    jsonWalkthrough: [
      'PrinterName set to Microsoft Print to PDF paired with Audit enforcement reveals classic label-stripping staging on a sensitive Excel workbook.'
    ],
    commandTitle: 'KQL Hunt for Virtual PDF Print Bursts',
    commandSample: 'CloudAppEvents\n| where ActionType == "FilePrinted"\n| extend Printer = tostring(RawEventData.PrinterName)\n| where Printer has_any ("PDF", "XPS", "OneNote")\n| summarize PrintCount=count(), Files=make_set(RawEventData.FilePath) by AccountDisplayName, bin(Timestamp, 1h)\n| where PrintCount >= 5',
    commandOutputTitle: 'Sample KQL Alert Rows',
    commandOutputSample: 'AccountDisplayName  Timestamp             PrintCount  Files\nanalyst             2026-12-09T21:00:00Z  14          ["Q4_VIP.xlsx", "Q4_Pricing.xlsx"]',
    triageSteps: [
      'Separate virtual PDF/XPS/OneNote print jobs from corporate secure-release printers during analysis.',
      'Check for FileUploadedToCloud or personal webmail uploads within 60 minutes after virtual printing.',
      'Cross-reference departing-employee or insider-risk rosters against after-hours print spikes.',
      'Coordinate with facilities teams for physical badge/MFP logs where paper exfiltration is suspected.'
    ],
    verificationChecklist: [
      'Virtual print-to-PDF evasion chains correlated with downstream browser uploads.',
      'High-sensitivity label rules configured to restrict printing where business allows.',
      'Follow-up DLP tuning documented for legitimate PDF archiving workflows.'
    ],
    pitfalls: [
      'Accounting and legal staff frequently print to PDF legitimately for invoices and signatures; always combine virtual print alerts with sensitivity label tier and external upload correlation.'
    ],
    faqs: [
      { q: 'Does FilePrinted record actual page images?', a: 'No. Purview logs metadata such as file path, printer name, timestamp, and enforcement action rather than print spool image content.' },
      { q: 'Why do attackers target Print to PDF?', a: 'Printing to PDF can flatten protected documents into fresh unencrypted files when print restrictions are misconfigured.' },
      { q: 'Can admins block printing only for Confidential labels?', a: 'Yes, Endpoint DLP rules can scope print blocks specifically to selected sensitivity labels or sensitive information types.' }
    ]
  },
  {
    slug: 'endpoint-dlp-cloud-upload-audit-events',
    layoutVariant: 'playbook',
    seoTitle: 'Endpoint DLP Cloud Upload Audit Events',
    title: 'Investigating Endpoint DLP Cloud Upload Audit Events to Shadow SaaS',
    description: 'Trace browser-based exfiltration to personal cloud storage and shadow AI tools using Purview Endpoint DLP FileUploadedToCloud audit logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Endpoint DLP cloud upload',
    mitreId: 'T1567',
    relatedRules: ['AV-010', 'AV-003'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'FileUploadedToCloud events in Microsoft Purview Endpoint DLP capture browser uploads of sensitive files from managed endpoints to external web services, including personal drives, file-sharing sites, and shadow AI portals. Analysts review TargetDomain, Application, FilePath, and EnforcementMode to measure exposure and block unapproved destinations.',
    intro: [
      'Corporate cloud DLP governs M365 workloads, yet once a user downloads a document onto a laptop, they can drag it into any third-party browser tab. Endpoint DLP monitors browser upload streams and logs FileUploadedToCloud whenever regulated content crosses into an external web domain.',
      'This event frequently reveals accidental shadow AI uploads as well as deliberate staging to personal cloud drives during exits.'
    ],
    deepDive: [
      'AuditData captures TargetDomain, TargetUrl, Application (browser binary), Sha256, FileSize, and EnforcementMode. Pairing TargetDomain categorization with Defender for Cloud Apps or proxy logs confirms session volume even when individual files are split into chunks.'
    ],
    scenario: [
      'Audit logs for dev.ops@contoso-demo.invalid showed six FileUploadedToCloud events targeting an unapproved personal storage domain from Chrome on DEV-MBP22 (192.0.2.210). Flattening FilePath exposed Terraform state and database schema exports pulled from SharePoint 20 minutes earlier.'
    ],
    fieldTable: [
      ['AuditData.TargetDomain', 'Destination web service domain', 'Personal storage, paste site, or shadow AI'],
      ['AuditData.Application', 'Browser or upload client process', 'Chrome, Edge, Safari, or unapproved binary'],
      ['AuditData.FilePath', 'Local path of uploaded file', 'Exported CSV, backup zip, or source repo'],
      ['AuditData.Sha256', 'File hash for cloud lineage tracking', 'Matches SharePoint FileDownloaded hash'],
      ['AuditData.EnforcementMode', 'Audit, Warn, BlockWithOverride, Block', 'Audit allowed unapproved upload silently'],
      ['AuditData.UserId / DeviceName', 'Actor account and endpoint host', 'High-risk user or notice-period employee']
    ],
    comparisonTitle: 'Evaluating Endpoint Cloud Upload Destinations',
    comparisonHeaders: ['Destination Class', 'Example Risk', 'Typical Policy Control'],
    comparisonRows: [
      ['Approved Corporate SaaS', 'Low if tenant-scoped', 'Allow list via service domain group'],
      ['Personal Cloud Drives', 'High persistent off-site retention', 'BlockWithOverride or Block'],
      ['Anonymous File Drop Sites', 'Critical uncontrolled leak risk', 'Hard Block across all sensitive labels'],
      ['Unapproved AI Chat Portals', 'IP and PII training-data exposure', 'Restrict paste and file upload actions']
    ],
    jsonTitle: 'Sample FileUploadedToCloud Audit Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T11:28:40Z",\n  "Operation": "FileUploadedToCloud",\n  "Workload": "Endpoint",\n  "UserId": "dev.ops@contoso-demo.invalid",\n  "DeviceName": "DEV-MBP22",\n  "Application": "Google Chrome",\n  "TargetDomain": "personal-drop.invalid",\n  "FilePath": "/Users/devops/Downloads/prod_schema.sql",\n  "EnforcementMode": "Audit",\n  "FileSize": 1948221\n}',
    jsonWalkthrough: [
      'TargetDomain and Application prove the upload left via a standard browser tab rather than sanctioned sync tools, enabling immediate domain-group restriction updates.'
    ],
    commandTitle: 'Rank External Upload Domains via PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-03 -EndDate 2026-12-10 -Operations FileUploadedToCloud -ResultSize 5000 |\n  ForEach-Object { ($_.AuditData | ConvertFrom-Json).TargetDomain } |\n  Group-Object | Sort-Object Count -Descending | Select-Object -First 10 Count, Name',
    commandOutputTitle: 'Sample Ranked Target Domains',
    commandOutputSample: 'Count  Name\n14     approved-partner.example\n6      personal-drop.invalid\n3      ai-paste-tool.invalid',
    triageSteps: [
      'Aggregate FileUploadedToCloud events by TargetDomain and exclude sanctioned business SaaS providers.',
      'Prioritize personal storage, anonymous paste sites, and unapproved AI portals receiving Confidential files.',
      'Correlate Sha256 values against SharePoint and OneDrive download history to determine original data owners.',
      'Contain confirmed leaks by engaging the user, revoking access, and adding rogue domains to Endpoint DLP restriction groups.'
    ],
    verificationChecklist: [
      'Top unapproved upload domains classified and blocked in Endpoint DLP service groups.',
      'Data owners notified of confirmed sensitive file uploads.',
      'Browser extension coverage verified on non-Edge browsers.'
    ],
    pitfalls: [
      'Non-supported browsers or command-line HTTP clients may bypass browser-specific upload inspection unless unallowed-browser rules or network proxy controls are enforced.'
    ],
    faqs: [
      { q: 'Does Endpoint DLP inspect uploads inside Google Chrome?', a: 'Yes, when the Microsoft Purview extension is deployed to Chrome or Firefox alongside native Edge integration.' },
      { q: 'Can TargetDomain capture shadow AI sites?', a: 'Yes, browser uploads of monitored files to external AI web domains generate FileUploadedToCloud with the destination domain.' },
      { q: 'Does curl uploading a file always trigger FileUploadedToCloud?', a: 'No; CLI tools bypass browser upload hooks, so restrict unapproved apps or monitor network egress separately.' }
    ]
  },
  {
    slug: 'purview-sensitivity-label-applied-audit',
    layoutVariant: 'reference',
    seoTitle: 'SensitivityLabelApplied Event Audit',
    title: 'Auditing SensitivityLabelApplied Events Across Microsoft 365 Workloads',
    description: 'Understand Microsoft Purview SensitivityLabelApplied audit logs to verify classification coverage, encryption activation, and auto-labeling accuracy.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'SensitivityLabelApplied audit',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'SensitivityLabelApplied fires when a user, administrator, or automated policy applies a Microsoft Purview sensitivity label to a document, email, site, or container. Reviewing LabelEventType, LabelId, ActionSource, and OldSensitivityLabelId confirms whether classification succeeded, whether encryption activated, and whether automated labeling behaves as designed.',
    intro: [
      'Sensitivity labels enforce protection that travels with data, yet governance fails if labels are never applied consistently. SensitivityLabelApplied gives auditors ground-truth proof that users and scanners are tagging files as Confidential or Highly Confidential.',
      'During incident scoping, verifying when a label was applied reveals whether an exfiltrated document already carried encryption protection prior to leaving the tenant.'
    ],
    deepDive: [
      'AuditData stores label GUIDs under SensitivityLabelEventData alongside ActionSource (Manual, Automatic, Default, Recommended). Resolving GUIDs to friendly names with Get-Label lets analysts distinguish benign internal labeling from bulk last-minute re-labeling designed to cloak documents.'
    ],
    scenario: [
      'After an external leak alert, legal@contoso-demo.invalid asked whether the leaked contract carried encryption from 192.0.2.52. Checking SensitivityLabelApplied confirmed ActionSource=Automatic applied the Highly Confidential label with RMS protection at 09:12 UTC—limiting external exposure to unauthorized ciphertext.'
    ],
    fieldTable: [
      ['AuditData.SensitivityLabelEventData.SensitivityLabelId', 'GUID of newly applied label', 'Map GUID to friendly name via Get-Label'],
      ['AuditData.SensitivityLabelEventData.ActionSource', 'Manual, Automatic, Recommended, or Default', 'Unexpected Automatic spike after policy edit'],
      ['AuditData.SensitivityLabelEventData.LabelEventType', 'Code indicating applied vs. changed event', 'Distinguishes fresh tagging from update'],
      ['AuditData.ObjectId', 'Full URL or path to labeled file/mail', 'Identifies target SharePoint or OneDrive item'],
      ['AuditData.UserId', 'Actor or service applying label', 'Bulk manual labeling by departing staff'],
      ['AuditData.ClientIP', 'Source IP for user-initiated labeling', 'Foreign IP mass-applying restrictive labels']
    ],
    comparisonTitle: 'ActionSource Attribution in Label Audits',
    comparisonHeaders: ['ActionSource', 'Trigger Mechanism', 'Audit Interpretation'],
    comparisonRows: [
      ['Manual', 'User explicitly selected label in Office/web', 'Evaluate user training and anomaly rate'],
      ['Default', 'Policy applied baseline label on creation', 'Confirm coverage for unlabeled drafts'],
      ['Recommended', 'User accepted policy prompt suggestion', 'Track tip effectiveness vs. dismissal'],
      ['Automatic', 'Client or service auto-labeling matched SIT', 'Verify classifier accuracy & false hits']
    ],
    jsonTitle: 'Sample SensitivityLabelApplied Audit Record',
    jsonSample: '{\n  "CreationTime": "2026-12-10T09:12:04Z",\n  "Operation": "SensitivityLabelApplied",\n  "Workload": "SharePoint",\n  "UserId": "legal@contoso-demo.invalid",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Legal/MSA_2026.docx",\n  "SensitivityLabelEventData": {\n    "SensitivityLabelId": "7a8b9c0d-1111-2222-3333-444455556666",\n    "ActionSource": "Automatic",\n    "LabelEventType": 1\n  }\n}',
    jsonWalkthrough: [
      'Resolving SensitivityLabelId against tenant label metadata establishes exact encryption rights in effect at the moment the file was exported.'
    ],
    commandTitle: 'Map Label GUIDs to Friendly Names',
    commandSample: 'Connect-IPPSSession\nGet-Label | Select-Object ImmutableId, DisplayName, Priority, EncryptionEnabled |\n  Export-Csv .\\Purview_Label_Map.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Label Lookup Reference',
    commandOutputSample: 'ImmutableId                           DisplayName          Priority  EncryptionEnabled\n7a8b9c0d-1111-2222-3333-444455556666  Highly Confidential  3         True',
    triageSteps: [
      'Export tenant label definitions (ImmutableId, DisplayName, Priority, EncryptionEnabled) before auditing logs.',
      'Join SensitivityLabelApplied events against the lookup CSV to avoid misreading raw GUIDs.',
      'Check ActionSource distribution to verify auto-labeling and default policies function as expected.',
      'Inspect EncryptionEnabled status on leaked files before estimating external breach notification scope.'
    ],
    verificationChecklist: [
      'GUID-to-label lookup table archived alongside investigation artifacts.',
      'Encryption status validated on all compromised documents.',
      'Unexpected labeling spikes checked for accidental mass reclassification.'
    ],
    pitfalls: [
      'Raw audit logs store GUIDs rather than display names; deleting or renaming labels later breaks naive reporting unless you snapshot Get-Label output regularly.'
    ],
    faqs: [
      { q: 'Does every label apply encrypt the file?', a: 'No. Only labels configured with protection/encryption settings enforce RMS ciphertext; visual-only labels add markings and metadata.' },
      { q: 'Do SensitivityLabelApplied events log for newly encrypted emails?', a: 'Yes, Exchange and Office clients emit label application events when users or rules assign labels to messages.' },
      { q: 'Why could mass labeling be suspicious?', a: 'An attacker encrypting sensitive files under a restrictive custom label can deny legitimate staff access, resembling cloud ransomware.' }
    ]
  },
  {
    slug: 'purview-sensitivity-label-removed-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'SensitivityLabelRemoved Tampering Hunt',
    title: 'Hunting SensitivityLabelRemoved Events for Protection Stripping and Tampering',
    description: 'Detect unauthorized removal of Microsoft Purview sensitivity labels and encryption protections prior to data exfiltration in M365 audit logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'SensitivityLabelRemoved hunting',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'SensitivityLabelRemoved records occur whenever a user or process strips an existing Microsoft Purview sensitivity label from a file or email. Because removing a label often strips encryption, watermarks, and DLP scoping, defenders hunt bursts of removals—especially with missing justifications or immediate downloads—as precursors to exfiltration.',
    intro: [
      'Before exfiltrating protected corporate documents, knowledgeable insiders and compromised accounts routinely remove sensitivity labels so files become readable off-tenant and invisible to label-scoped DLP blocks.',
      'Every removal event in the Unified Audit Log provides an early-warning choke point separating routine reclassification from deliberate defense evasion.'
    ],
    deepDive: [
      'AuditData captures OldSensitivityLabelId, ActionSource, Justification, and ObjectId. Correlating SensitivityLabelRemoved with FileDownloaded, SharingSet, or DLPRuleMatch within the next 30 minutes isolates label-stripping-to-exfil sequences reliably.'
    ],
    scenario: [
      'Before uploading vendor bids externally, contractor.temp@contoso-demo.invalid triggered 23 SensitivityLabelRemoved events in eight minutes from 198.51.100.142, clearing the Confidential label with justification "formatting fix" and immediately downloading all 23 files.'
    ],
    fieldTable: [
      ['AuditData.SensitivityLabelEventData.OldSensitivityLabelId', 'Removed label GUID', 'High-priority encrypted label stripped'],
      ['AuditData.Justification', 'Required user explanation text', 'Generic excuse, period, or blank entry'],
      ['AuditData.ObjectId', 'Path of unlabeled document', 'Batch of files in finance/IP library'],
      ['AuditData.UserId', 'Account removing protection', 'Departing staff, guest, or compromised ID'],
      ['AuditData.ClientIP', 'IP source of removal request', 'Unrecognized VPN or off-hours address'],
      ['AuditData.Workload', 'SharePoint, OneDrive, or Office client', 'Desktop client stripping encryption locally']
    ],
    comparisonTitle: 'Label Removal Risk Tiers',
    comparisonHeaders: ['Pattern', 'Risk Level', 'Analyst Action'],
    comparisonRows: [
      ['Single Public label cleared', 'Low', 'Routine; no escalation unless part of burst'],
      ['Confidential label cleared + re-labeled', 'Medium', 'Verify downgrade audit event and justification'],
      ['5+ Encrypted labels cleared quickly', 'Critical', 'Hunt immediate downloads and revoke sessions'],
      ['Removal followed by external sharing', 'Critical', 'Revoke links, assess breach notification']
    ],
    jsonTitle: 'Sample SensitivityLabelRemoved Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-11T15:08:22Z",\n  "Operation": "SensitivityLabelRemoved",\n  "Workload": "SharePoint",\n  "UserId": "contractor.temp@contoso-demo.invalid",\n  "ClientIP": "198.51.100.142",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Bids/vendor_matrix.xlsx",\n  "Justification": "formatting fix",\n  "SensitivityLabelEventData": {\n    "OldSensitivityLabelId": "7a8b9c0d-1111-2222-3333-444455556666",\n    "ActionSource": "Manual"\n  }\n}',
    jsonWalkthrough: [
      'A high-priority OldSensitivityLabelId removed manually with vague justification on a strategic bid file represents a strong pre-exfiltration tampering signal.'
    ],
    commandTitle: 'KQL Hunt: Label Removal Followed by Download',
    commandSample: 'OfficeActivity\n| where Operation == "SensitivityLabelRemoved"\n| join kind=inner (\n    OfficeActivity | where Operation in ("FileDownloaded","AnonymousLinkCreated")\n  ) on UserId\n| where TimeGenerated1 between (TimeGenerated .. (TimeGenerated + 30m))\n| project RemoveTime=TimeGenerated, ExfilTime=TimeGenerated1, UserId, ObjectId, Operation1',
    commandOutputTitle: 'Sample Joined Sequence',
    commandOutputSample: 'RemoveTime            ExfilTime             UserId                                ObjectId            Operation1\n2026-12-11T15:08:22Z  2026-12-11T15:10:04Z  contractor.temp@contoso-demo.invalid  vendor_matrix.xlsx  FileDownloaded',
    triageSteps: [
      'Query SensitivityLabelRemoved across SharePoint, OneDrive, and Office workloads over the investigation window.',
      'Join removals with FileDownloaded, FileSyncDownloadedFull, and SharingSet within 30 minutes per user.',
      'Inspect OldSensitivityLabelId priority and review whether encryption was stripped.',
      'Re-apply original labels immediately via SharePoint version history or admin tooling and contain the account.'
    ],
    verificationChecklist: [
      'Removed labels restored on affected documents and encryption verified.',
      'Every subsequent download or external share accounted for in timeline.',
      'Require-justification setting enabled on label removal policy.'
    ],
    pitfalls: [
      'Some automated SharePoint migration tools strip or reset labels during bulk moves, causing false bursts unless service-account migration windows are excluded.'
    ],
    faqs: [
      { q: 'Can admins block label removal altogether?', a: 'Yes, Purview allows configuring labels so removal or downgrade requires justification or restricted role permissions depending on workflow.' },
      { q: 'Does removing a label delete prior audit history?', a: 'No. Earlier apply events remain immutable in the Unified Audit Log alongside the removal record.' },
      { q: 'Does SensitivityLabelRemoved catch Save As unencrypted copies?', a: 'Save As unencrypted creates a separate file event; pair label hunts with Endpoint DLP print and copy logs.' }
    ]
  },
  {
    slug: 'purview-sensitivity-label-updated-forensics',
    layoutVariant: 'reference',
    seoTitle: 'SensitivityLabelUpdated Metadata Guide',
    title: 'Tracking SensitivityLabelUpdated Events and Label Metadata Changes',
    description: 'Audit Microsoft Purview SensitivityLabelUpdated records to track label transitions, policy re-classifications, and protection changes across files.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'SensitivityLabelUpdated audit',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'SensitivityLabelUpdated logs any transition from one Microsoft Purview sensitivity label to another on an existing document, email, or library item. By comparing OldSensitivityLabelId against SensitivityLabelId alongside ActionSource, ProtectionEventData, and Justification, analysts separate harmless upgrades from silent downgrades that strip encryption or external-sharing blocks.',
    intro: [
      'Organizations routinely focus on label removal while overlooking label updates—yet changing a document from Highly Confidential to General achieves almost the same protection weakening without leaving the item visibly unlabeled.',
      'Tracking SensitivityLabelUpdated completes the full lifecycle view between initial labeling and potential tampering.'
    ],
    deepDive: [
      'Both priority-up and priority-down transitions emit SensitivityLabelUpdated. Joining OldSensitivityLabelId and SensitivityLabelId against numeric Priority values from Get-Label instantly classifies every update as Upgrade, Lateral, or Downgrade—turning raw GUID logs into actionable risk telemetry.'
    ],
    scenario: [
      'A routine audit caught ops.mgr@contoso-demo.invalid updating 11 executive board packs from Priority 4 (Confidential-Encrypted) to Priority 1 (General) from 203.0.113.53 during a policy rollout. Comparing priorities flagged the transition as a bulk downgrade requiring immediate review.'
    ],
    fieldTable: [
      ['AuditData.SensitivityLabelEventData.OldSensitivityLabelId', 'Previous label GUID before update', 'Higher priority than new label'],
      ['AuditData.SensitivityLabelEventData.SensitivityLabelId', 'New label GUID after update', 'Lower encryption or sharing control'],
      ['AuditData.SensitivityLabelEventData.ActionSource', 'Manual vs. Automatic transition', 'Manual downgrade overriding auto-label'],
      ['AuditData.Justification', 'User reason for label update', 'Missing or boilerplate excuse on downgrade'],
      ['AuditData.ProtectionEventData.IsProtectedBefore', 'Previous encryption state boolean', 'True shifting to False removes RMS'],
      ['AuditData.ProtectionEventData.IsProtectedAfter', 'Resulting encryption state boolean', 'False leaves data plaintext at rest']
    ],
    comparisonTitle: 'Classifying SensitivityLabelUpdated Transitions',
    comparisonHeaders: ['Transition Type', 'Priority Delta', 'Encryption Change'],
    comparisonRows: [
      ['Upgrade', 'New > Old', 'Unchanged or False -> True (hardening)'],
      ['Lateral Move', 'New == Old (sub-label shift)', 'Check scope change (e.g., Internal -> All)'],
      ['Downgrade (Encrypted Kept)', 'New < Old', 'Still protected; check relaxed rights'],
      ['Downgrade (Encryption Dropped)', 'New < Old', 'True -> False (critical review required)']
    ],
    jsonTitle: 'Sample SensitivityLabelUpdated JSON Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T13:18:45Z",\n  "Operation": "SensitivityLabelUpdated",\n  "Workload": "OneDrive",\n  "UserId": "ops.mgr@contoso-demo.invalid",\n  "ClientIP": "203.0.113.53",\n  "SensitivityLabelEventData": {\n    "OldSensitivityLabelId": "9999aaaa-bbbb-cccc-dddd-000011112222",\n    "SensitivityLabelId": "1111aaaa-bbbb-cccc-dddd-000011112222",\n    "ActionSource": "Manual"\n  },\n  "ProtectionEventData": { "IsProtectedBefore": true, "IsProtectedAfter": false }\n}',
    jsonWalkthrough: [
      'ProtectionEventData confirms encryption flipped from true to false—an objective security regression even without memorizing either label GUID.'
    ],
    commandTitle: 'Inspect Transition Encryption Drops',
    commandSample: 'Import-Csv .\\Label_Updates_Flattened.csv |\n  Where-Object { $_."ProtectionEventData.IsProtectedBefore" -eq "True" -and $_."ProtectionEventData.IsProtectedAfter" -eq "False" } |\n  Select-Object CreationTime, UserId, ObjectId, Justification',
    commandOutputTitle: 'Sample Encryption-Drop Results',
    commandOutputSample: 'CreationTime          UserId                        ObjectId              Justification\n2026-12-11T13:18:45Z  ops.mgr@contoso-demo.invalid  BoardPack_Q4.pptx     sharing externally',
    triageSteps: [
      'Enrich SensitivityLabelUpdated exports with Get-Label Priority and EncryptionEnabled mappings.',
      'Isolate every update where IsProtectedBefore=true changed to IsProtectedAfter=false.',
      'Check Justification quality and corroborate with external sharing or download telemetry.',
      'Restore original labels where downgrades lack documented business approval.'
    ],
    verificationChecklist: [
      'All encryption-dropping updates linked to verified approval or escalated.',
      'Updated label GUID mappings refreshed after recent Purview taxonomy changes.',
      'Unexpected automatic downgrade loops flagged for policy team review.'
    ],
    pitfalls: [
      'Nested sub-labels share parent priorities differently across tenants; always verify numeric Priority values directly via Get-Label rather than trusting alphabetical display names.'
    ],
    faqs: [
      { q: 'Does upgrading a label emit SensitivityLabelUpdated?', a: 'Yes, both upgrades and downgrades on already-labeled files trigger SensitivityLabelUpdated.' },
      { q: 'How do I detect encryption removal quickly?', a: 'Inspect ProtectionEventData.IsProtectedBefore versus IsProtectedAfter rather than relying only on label names.' },
      { q: 'Do manual updates override automatic labeling policies?', a: 'Yes, manual classifications generally take precedence unless the auto-labeling policy explicitly overrides lower-priority labels.' }
    ]
  },
  {
    slug: 'purview-label-downgrade-anomaly-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Label Downgrade Anomaly Investigation',
    title: 'Investigating Anomalous Sensitivity Label Downgrade Spikes in Microsoft 365',
    description: 'Hunt statistical spikes in sensitivity label downgrades, mass reclassification bursts, and repeat offenders using Purview Activity and Audit logs.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'label downgrade anomaly hunting',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Label downgrade anomaly hunting baselines normal daily classification decreases per user and department, then flags sharp deviations—especially bursts occurring off-hours, from unfamiliar IPs, or before external sharing. Comparing Old and New label priorities alongside justification text separates routine editing mistakes from coordinated insider staging.',
    intro: [
      'Occasional single-file downgrades happen when authors mistakenly tag drafts as Confidential. Dozens of downgrades by one user within an hour, however, rarely reflect normal editing—they signal staging ahead of bulk extraction or policy evasion.',
      'Applying simple rolling z-score or peer-group baselines inside KQL or flattened CSV exports surfaces subtle slow-and-low downgrade campaigns before breach day.'
    ],
    deepDive: [
      'Effective hunting combines three signals: priority delta severity (dropping from encrypted to public), downgrade rate relative to a user’s 30-day average, and proximity to egress events (USB copy, anonymous link creation, or outbound webmail).'
    ],
    scenario: [
      'A peer baseline for product engineering averaged 0.4 downgrades per user per week. When pm.lead@contoso-demo.invalid logged 19 downgrades from 192.0.2.174 across one Sunday evening, hunting flagged the anomaly 14 hours before attempted upload to a personal cloud account.'
    ],
    fieldTable: [
      ['AuditData.UserId', 'Actor executing downgrades', 'Deviates sharply from role baseline'],
      ['PriorityDelta', 'Derived OldPriority minus NewPriority', 'Drops of 2+ tiers in one step'],
      ['AuditData.ClientIP', 'Source network of change', 'New residential proxy or foreign IP'],
      ['AuditData.Justification', 'Entered rationale string', 'Copied identical string across many files'],
      ['AuditData.CreationTime', 'UTC event timestamp', 'Off-hours or weekend batch activity'],
      ['AuditData.LabelEventType', 'Update vs. removal classification', 'Combined spikes across both types']
    ],
    comparisonTitle: 'Downgrade Baseline Anomaly Thresholds',
    comparisonHeaders: ['Cohort', 'Typical Weekly Count', 'Escalation Trigger'],
    comparisonRows: [
      ['Individual Contributor', '0–2 downgrades/week', '>= 5 in 24h or 3+ encrypted drops'],
      ['Records / Compliance Admin', '5–15 during cleanup', 'Unscheduled batch without change ticket'],
      ['Departing Employee (30d)', '0–1 expected', 'Any encrypted-to-public downgrade'],
      ['Service Principal / App', '0 unless migration job', 'Any unexpected downgrade outside window']
    ],
    jsonTitle: 'Aggregated Downgrade Risk Record Example',
    jsonSample: '{\n  "UserId": "pm.lead@contoso-demo.invalid",\n  "WindowUtc": "2026-12-12T18:00:00Z/2026-12-12T22:00:00Z",\n  "DowngradeCount": 19,\n  "PeerWeeklyMean": 0.4,\n  "EncryptionDropped": 19,\n  "RepeatedJustification": "cleanup",\n  "ClientIP": "192.0.2.174"\n}',
    jsonWalkthrough: [
      'Grouping individual audit entries into a time-window summary highlights both the extreme outlier rate (19 vs. 0.4) and the uniform copied justification string.'
    ],
    commandTitle: 'KQL Anomaly Detection on Label Downgrades',
    commandSample: 'OfficeActivity\n| where Operation in ("SensitivityLabelUpdated","SensitivityLabelRemoved","FileSensitivityLabelChanged")\n| summarize Downgrades=count(), UniqueFiles=dcount(ObjectId), IPs=make_set(ClientIP) by UserId, bin(TimeGenerated, 1d)\n| where Downgrades >= 5\n| order by Downgrades desc',
    commandOutputTitle: 'Sample Daily Anomaly Output',
    commandOutputSample: 'UserId                        Downgrades  UniqueFiles  IPs\npm.lead@contoso-demo.invalid  19          19           ["192.0.2.174"]',
    triageSteps: [
      'Collect 30 days of label update, removal, and SharePoint change events to compute realistic user baselines.',
      'Score outliers combining downgrade count, encryption removal count, and distinct files modified.',
      'Enrich top anomalies with HR notice status, Entra sign-in risk, and recent download telemetry.',
      'Lock affected files temporarily or restore encrypted labels if unauthorized staging is confirmed.'
    ],
    verificationChecklist: [
      'Downgrade baselines segmented by department to reduce false positives on records teams.',
      'Top anomaly accounts checked for matching outbound email or cloud uploads.',
      'Re-labeling actions logged with approved incident reference IDs.'
    ],
    pitfalls: [
      'Counting raw events without deduplicating autosave retries inflates apparent downgrade counts; always compute dcount(ObjectId) alongside total event counts.'
    ],
    faqs: [
      { q: 'Why include FileSensitivityLabelChanged in downgrade hunts?', a: 'SharePoint web actions emit FileSensitivityLabelChanged separately from desktop SensitivityLabelUpdated events.' },
      { q: 'Should every single downgrade alert the SOC?', a: 'No. Alert on bursts, encrypted-label drops, departing employees, or downgrades followed by external sharing.' },
      { q: 'Do Insider Risk Management policies track downgrades?', a: 'Yes, Purview Insider Risk Management incorporates label downgrade indicators into sequence risk scores.' }
    ]
  },
  {
    slug: 'filesensitivitylabelchanged-sharepoint-ual',
    layoutVariant: 'reference',
    seoTitle: 'FileSensitivityLabelChanged SP Guide',
    title: 'FileSensitivityLabelChanged SharePoint Unified Audit Log Forensic Guide',
    description: 'Interpret SharePoint and OneDrive FileSensitivityLabelChanged UAL records, web-client label edits, and site-level classification drift.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'FileSensitivityLabelChanged UAL',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'FileSensitivityLabelChanged fires in SharePoint Online and OneDrive when a file’s sensitivity label is applied, modified, or removed via the web interface, Graph API, or service-side automation. Correlating SourceFileName, DestinationLabelId, OldLabelId, and ApplicationId exposes browser-based or scripted reclassification invisible to desktop-only Office telemetry.',
    intro: [
      'Analysts searching solely for SensitivityLabelUpdated often miss browser and Graph API re-labeling inside SharePoint Online. SharePoint records those library-side changes distinctly as FileSensitivityLabelChanged.',
      'Including this event ensures complete coverage whether an attacker clicks a dropdown in SharePoint web or automates bulk relabeling through a compromised OAuth application.'
    ],
    deepDive: [
      'AuditData captures SiteUrl, ObjectId, SourceRelativeUrl, OldSensitivityLabelId, SensitivityLabelId, and AppAccessContext metadata. Reviewing UserAgent and ClientAppId distinguishes interactive browser edits from script-driven Graph calls modifying thousands of documents.'
    ],
    scenario: [
      'A compromised OAuth app authorized by sharepoint.admin@contoso-demo.invalid executed 410 FileSensitivityLabelChanged events from 198.51.100.203 across the Legal site collection, stripping labels programmatically via Files.ReadWrite.All without ever opening Microsoft Word on an endpoint.'
    ],
    fieldTable: [
      ['AuditData.ObjectId', 'Full SharePoint/OneDrive URL', 'Identifies affected library and filename'],
      ['AuditData.SiteUrl', 'Parent site collection URL', 'Highlights high-value Legal/Finance sites'],
      ['AuditData.UserAgent', 'HTTP client string for change', 'Scripted SDK or curl vs. browser'],
      ['AuditData.AppAccessContext.ClientAppId', 'OAuth application GUID', 'Unexpected app performing bulk edits'],
      ['AuditData.SensitivityLabelId', 'Resulting label GUID', 'Blank or lower-tier public label'],
      ['AuditData.ClientIP', 'Request source IP address', 'Cloud VPS instead of corporate egress']
    ],
    comparisonTitle: 'Desktop vs. SharePoint Label Audit Operations',
    comparisonHeaders: ['Operation', 'Primary Surface', 'Key Extra Context'],
    comparisonRows: [
      ['SensitivityLabelApplied', 'Office desktop / web initial tag', 'ActionSource (Manual / Default / Auto)'],
      ['SensitivityLabelUpdated', 'Office desktop / Purview update', 'ProtectionEventData encryption shift'],
      ['SensitivityLabelRemoved', 'Explicit unlabeling action', 'Justification text for stripping'],
      ['FileSensitivityLabelChanged', 'SharePoint / OneDrive / Graph API', 'SiteUrl, UserAgent, AppAccessContext']
    ],
    jsonTitle: 'Sample FileSensitivityLabelChanged Record',
    jsonSample: '{\n  "CreationTime": "2026-12-12T04:55:10Z",\n  "Operation": "FileSensitivityLabelChanged",\n  "Workload": "SharePoint",\n  "UserId": "app@sharepoint",\n  "ClientIP": "198.51.100.203",\n  "UserAgent": "python-requests/2.32",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Legal",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Legal/M_and_A/term_sheet.docx",\n  "SensitivityLabelId": ""\n}',
    jsonWalkthrough: [
      'A blank SensitivityLabelId paired with python-requests UserAgent and app@sharepoint identity signals programmatic label stripping via Graph API rather than human editing.'
    ],
    commandTitle: 'Export Scripted SharePoint Label Changes',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-11 -EndDate 2026-12-13 -Operations FileSensitivityLabelChanged -ResultSize 5000 |\n  Select-Object CreationDate, UserIds, AuditData |\n  Export-Csv .\\SP_Label_Changed.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Flattened Columns',
    commandOutputSample: 'CreationTime          UserId          ClientIP        UserAgent              SensitivityLabelId\n2026-12-12T04:55:10Z  app@sharepoint  198.51.100.203  python-requests/2.32   (blank)',
    triageSteps: [
      'Always pair FileSensitivityLabelChanged with SensitivityLabelUpdated and SensitivityLabelRemoved in queries.',
      'Inspect UserAgent and ClientAppId to isolate automated Graph API bulk changes.',
      'Verify whether the executing service principal holds legitimate records-management approval.',
      'Revoke suspicious OAuth grants and restore stripped labels across affected SharePoint libraries.'
    ],
    verificationChecklist: [
      'All non-browser UserAgents validated against approved automation inventories.',
      'Affected site collections scanned for missing labels or newly opened external links.',
      'Audit trail correlated with Entra app consent logs.'
    ],
    pitfalls: [
      'Service-principal edits often display UserId as app@sharepoint; you must inspect AppAccessContext or Entra Audit Logs to attribute the real application identity.'
    ],
    faqs: [
      { q: 'Why do I see app@sharepoint instead of a human UPN?', a: 'App-only Graph or SharePoint API calls attribute the operation to app@sharepoint; resolve AppAccessContext.ClientAppId to identify the real app.' },
      { q: 'Does FileSensitivityLabelChanged track OneDrive files?', a: 'Yes, OneDrive for Business runs on SharePoint architecture and emits the same operation under the OneDrive workload.' },
      { q: 'Can admins disable manual label edits in SharePoint web?', a: 'Yes, configure label policies or restrict site edit permissions for regulated repositories.' }
    ]
  },
  {
    slug: 'mip-superuseraccess-decryption-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'MIP SuperUserAccess Decryption Hunt',
    title: 'Hunting AIP and MIP SuperUserAccess Decryption Abuse in Audit Logs',
    description: 'Monitor Microsoft Purview Information Protection SuperUserAccess events to detect privileged decryption of RMS-protected files across your tenant.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'MIP SuperUserAccess audit',
    mitreId: 'T1552',
    relatedRules: ['AV-011', 'AV-012', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'The Microsoft Information Protection super user feature grants designated accounts or service principals owner-level decryption rights over every RMS-protected file in the tenant. Auditing SuperUserAccess and AIPService super-user configuration changes prevents silent mass decryption by compromised privileged accounts or rogue eDiscovery helpers.',
    intro: [
      'Encryption protects sensitive documents only as long as decryption rights remain tightly bounded. The MIP super user role breaks that boundary deliberately for lawful recovery, eDiscovery, and anti-malware scanning—making it a premier post-exploitation target.',
      'Tracking both who is added to the super user group and when super user decryption fires ensures absolute visibility over master-key equivalent access.'
    ],
    deepDive: [
      'Investigators monitor two distinct planes: administrative changes enabling the super user feature or adding members, and data-plane SuperUserAccess entries in Purview Information Protection logs recording AccessGranted via super-user override on documents the actor otherwise lacked rights to read.'
    ],
    scenario: [
      'After compromising an IT admin account (admin.tier1@contoso-demo.invalid) from 203.0.113.188, an attacker enabled MIP super user temporarily, added a secondary account, and decrypted 14 executive M&A files before attempting removal. Super-user role modification and access logs captured every decrypted object.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Access or super-user config change', 'Unexpected AddAipServiceSuperUser or SuperUserAccess'],
      ['AuditData.UserId', 'Principal exercising master decryption', 'Human admin account rather than approved scanner'],
      ['AuditData.ObjectId', 'Protected document decrypted', 'Sensitive file outside actor department'],
      ['AuditData.ClientIP', 'Origin IP of decryption request', 'Unrecognized cloud host or foreign VPN'],
      ['AuditData.ResultStatus', 'Whether decryption succeeded', 'Succeeded on unauthorized sensitive file'],
      ['AuditData.Application', 'Client or SDK invoking decryption', 'Custom script or PowerShell decryption tool']
    ],
    comparisonTitle: 'Approved vs. High-Risk Super User Activity',
    comparisonHeaders: ['Factor', 'Legitimate Operations', 'High-Risk Indicator'],
    comparisonRows: [
      ['Feature State', 'Disabled except approved ticket window', 'Enabled continuously without approval'],
      ['Member Identity', 'Dedicated Purview/eDiscovery service account', 'Personal admin or newly created mailbox'],
      ['Volume & Timing', 'Scoped batch matching legal case ID', 'Broad off-hours decryption across departments'],
      ['Exit State', 'Disabled immediately after recovery task', 'Left enabled silently past maintenance window']
    ],
    jsonTitle: 'Sample SuperUserAccess Decryption Event',
    jsonSample: '{\n  "CreationTime": "2026-12-13T02:41:19Z",\n  "Operation": "SuperUserAccess",\n  "Workload": "InformationProtection",\n  "UserId": "admin.tier1@contoso-demo.invalid",\n  "ClientIP": "203.0.113.188",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Board/MA_Plan.docx",\n  "Application": "MIP SDK Custom Client",\n  "ResultStatus": "Succeeded"\n}',
    jsonWalkthrough: [
      'A personal admin identity invoking a custom MIP SDK client at 02:41 UTC on Board M&A files signals master-key decryption abuse demanding instant containment.'
    ],
    commandTitle: 'Verify Active MIP Super User Configuration',
    commandSample: 'Connect-AipService\nGet-AipServiceSuperUserFeature\nGet-AipServiceSuperUserGroup\nGet-AipServiceSuperUser',
    commandOutputTitle: 'Expected Hardened Output',
    commandOutputSample: 'Enabled\n-------\nDisabled',
    triageSteps: [
      'Verify immediately whether the super user feature is currently Enabled and enumerate every assigned member or group.',
      'Disable super user access once active investigation snapshots are preserved unless a live approved legal workflow requires it.',
      'Export all Access and decryption logs referencing the super-user identity across the past 90 days.',
      'Correlate decrypted file paths with downloads, prints, and outbound email activity.'
    ],
    verificationChecklist: [
      'Super user feature confirmed Disabled or tightly scoped to approved service accounts.',
      'Complete list of decrypted files delivered to legal and data owners.',
      'Compromised privileged credentials rotated and MFA re-verified.'
    ],
    pitfalls: [
      'Super user membership is often granted via a mail-enabled security group; adding a user to that Entra group grants instant decryption rights without emitting an AIP-specific cmdlet event.'
    ],
    faqs: [
      { q: 'Should super user stay enabled permanently?', a: 'No. Best practice keeps it disabled unless required for approved recovery, eDiscovery, or dedicated scanner workloads with alerting enabled.' },
      { q: 'Does AIP super user bypass sensitivity label permissions?', a: 'Yes, members gain Full Control rights to decrypt RMS-protected content across the tenant regardless of label ACLs.' },
      { q: 'How do I catch silent membership additions?', a: 'Monitor Entra ID Audit Logs for group membership additions to the configured super user group alongside AIP configuration cmdlets.' }
    ]
  },
  {
    slug: 'purview-rms-protected-file-access-logs',
    layoutVariant: 'reference',
    seoTitle: 'RMS Protected File Access Audit Logs',
    title: 'Analyzing RMS and Rights-Protected File Access Logs in Microsoft Purview',
    description: 'Audit Purview Information Protection access events on encrypted files to detect unauthorized open attempts, denied decryptions, and leaked copies.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'RMS protected file access logs',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'Rights-protected file access logs record every authorized open and denied decryption attempt against encrypted Microsoft 365 documents, even after copies leave the tenant. Inspecting ResultStatus, UserId, ClientIP, ContentId, and UsageRights lets responders track whether leaked ciphertext stayed secure or was opened by unauthorized external accounts.',
    intro: [
      'One major advantage of Purview encryption over perimeter-only controls is post-leak telemetry: when an encrypted document travels outside SharePoint onto a rogue laptop, every attempt to open it still calls back to tenant rights services.',
      'Checking RMS access logs answers the board’s most urgent post-breach question—whether anyone without authorization actually opened the leaked document.'
    ],
    deepDive: [
      'Audit records distinguish AccessGranted from AccessDenied using ResultStatus and FailureReason, tied globally via ContentId across renames or email forwards. Repeated AccessDenied hits from unfamiliar external IPs prove leaked files circulated while confirming encryption held.'
    ],
    scenario: [
      'After an encrypted pricing deck belonging to sales.exec@contoso-demo.invalid leaked via a stolen laptop, security traced its ContentId across Purview access logs. Four AccessDenied requests arrived from 198.51.100.241 using external webmail identities, confirming encryption prevented unauthorized viewing without needing a blind breach disclosure.'
    ],
    fieldTable: [
      ['AuditData.ContentId', 'Unique persistent RMS document GUID', 'Tracks copies regardless of filename'],
      ['AuditData.ResultStatus', 'AccessGranted or AccessDenied', 'Denied external hits prove leak + defense'],
      ['AuditData.UserId', 'Identity requesting decryption license', 'Unknown guest or personal webmail'],
      ['AuditData.ClientIP', 'External IP contacting rights service', 'Unexpected country or hosting provider'],
      ['AuditData.UsageRights', 'View, Edit, Print, or Export rights', 'Unexpected Extract/Export permission'],
      ['AuditData.Application', 'App requesting use license', 'Viewer app vs. automated extraction tool']
    ],
    comparisonTitle: 'Interpreting RMS File Access Outcomes',
    comparisonHeaders: ['ResultStatus', 'Meaning', 'Response Priority'],
    comparisonRows: [
      ['AccessGranted (Internal)', 'Authorized employee opened document', 'Baseline unless impossible travel'],
      ['AccessGranted (External)', 'Approved partner or over-shared ACL', 'Verify NDA & revoke if unintended'],
      ['AccessDenied (External)', 'Unauthorized recipient attempted open', 'High alert: proves file escaped tenant'],
      ['AccessDenied (Burst Internal)', 'Possible lateral enumeration attempt', 'Investigate user scope and intent']
    ],
    jsonTitle: 'Sample RMS AccessDenied Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-13T20:19:03Z",\n  "Operation": "AccessDenied",\n  "Workload": "InformationProtection",\n  "ContentId": "c1f8e222-3333-4444-5555-666677778888",\n  "UserId": "unknown.reader@external-demo.invalid",\n  "ClientIP": "198.51.100.241",\n  "ResultStatus": "AccessDenied",\n  "UsageRights": "View"\n}',
    jsonWalkthrough: [
      'A single AccessDenied event from an external address confirms the encrypted copy escaped perimeter controls while simultaneously proving rights enforcement blocked content viewing.'
    ],
    commandTitle: 'Export Purview AccessDenied Telemetry',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-06 -EndDate 2026-12-14 -Operations AccessDenied,AccessGranted -ResultSize 5000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData |\n  Export-Csv .\\RMS_Access_Events.csv -NoTypeInformation',
    commandOutputTitle: 'Sample ContentId Pivot Output',
    commandOutputSample: 'CreationDate         Operations    UserIds                              ClientIP\n2026-12-13 20:19:03  AccessDenied  unknown.reader@external-demo.invalid 198.51.100.241',
    triageSteps: [
      'Isolate AccessDenied events involving external domains or anomalous IP addresses.',
      'Pivot on ContentId to locate the original SharePoint file, owner, and prior download history.',
      'Revoke document access if compromise originated from valid shared credentials.',
      'Document denied-access proof for privacy and legal breach-assessment reviews.'
    ],
    verificationChecklist: [
      'Source leak vector identified via original ContentId download trail.',
      'No unauthorized AccessGranted events occurred for the same ContentId.',
      'Stolen device or shared account sessions revoked.'
    ],
    pitfalls: [
      'Offline cached use licenses allow previously authorized users to reopen encrypted files temporarily until license expiration, so shorten offline grace periods on top-tier labels.'
    ],
    faqs: [
      { q: 'Does renaming a leaked encrypted file change ContentId?', a: 'No, the RMS ContentId persists inside the encrypted header regardless of filename or storage location.' },
      { q: 'Do AccessDenied events mean decryption failed?', a: 'Yes, the rights service refused to issue a decryption key to that requesting identity.' },
      { q: 'Can you revoke access to an already downloaded encrypted copy?', a: 'Yes, administrators and owners can revoke access, preventing future use-license renewals when devices check in.' }
    ]
  },
  {
    slug: 'purview-auto-labeling-policy-audit-drift',
    layoutVariant: 'playbook',
    seoTitle: 'Auto-Labeling Policy Audit & Drift',
    title: 'Auditing Microsoft Purview Auto-Labeling Policies for Scope Drift and Gaps',
    description: 'Track configuration edits, simulation stalls, and coverage drift in Microsoft Purview auto-labeling policies to keep sensitive data protected.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'auto-labeling policy audit',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Auditing Purview auto-labeling policies monitors creation, modification, deletion, and simulation-mode exits via Unified Audit Log admin operations. Reviewing Set-AutoSensitivityLabelPolicy and Rule changes exposes narrowed SharePoint scopes, switched-off encryption rules, or policies stuck in simulation mode that leave newly created sensitive files unprotected.',
    intro: [
      'Auto-labeling policies scale governance across millions of SharePoint and OneDrive items, yet a single mis-scoped exclusion or forgotten simulation toggle silently halts protection across entire business units.',
      'Auditing policy lifecycle changes ensures automated tagging matches board-approved data classification standards rather than drifting silently over time.'
    ],
    deepDive: [
      'Security teams inspect Parameters on New-, Set-, and Remove-AutoSensitivityLabelPolicy and AutoSensitivityLabelRule events. Watch for Mode reverting from Enable to TestWithoutNotifications, removed SharePointLocation entries, or inflated exception lists excluding sensitive executive folders.'
    ],
    scenario: [
      'During a quarterly audit, compliance@contoso-demo.invalid noticed unlabeled payroll files appearing in Finance sites. UAL records revealed Set-AutoSensitivityLabelPolicy executed from 192.0.2.63 excluded the Finance root URL while switching Mode to simulation during a troubleshooting ticket—and nobody reverted it.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Auto-labeling admin cmdlet executed', 'Set- or Remove-AutoSensitivityLabelPolicy'],
      ['AuditData.Parameters.Mode', 'Enable vs. simulation mode setting', 'Downgrade to TestWithoutNotifications'],
      ['AuditData.Parameters.SharePointLocationException', 'Excluded site collections', 'Sensitive HR or Finance site added'],
      ['AuditData.Parameters.ApplySensitivityLabel', 'Target label GUID applied by policy', 'Changed to weaker non-encrypted label'],
      ['AuditData.UserId', 'Admin account modifying policy', 'Unauthorized or non-compliance role'],
      ['AuditData.ClientIP', 'Source IP of configuration change', 'Unusual IP outside admin workstation']
    ],
    comparisonTitle: 'Auto-Labeling Configuration Drift Risks',
    comparisonHeaders: ['Change Type', 'Silent Impact', 'Detection Signal'],
    comparisonRows: [
      ['Mode -> Simulation', 'Stops tagging new or modified files', 'Parameters.Mode change in UAL'],
      ['Site Exception Added', 'Creates permanent unscanned blind spot', 'SharePointLocationException populated'],
      ['Label Downgraded', 'Future matches skip encryption', 'ApplySensitivityLabel GUID swap'],
      ['Policy Deleted', 'Eliminates automated coverage entirely', 'Remove-AutoSensitivityLabelPolicy']
    ],
    jsonTitle: 'Sample Set-AutoSensitivityLabelPolicy Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T08:30:11Z",\n  "Operation": "Set-AutoSensitivityLabelPolicy",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "it.support@contoso-demo.invalid",\n  "ClientIP": "192.0.2.63",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Finance Auto-Encrypt" },\n    { "Name": "Mode", "Value": "TestWithoutNotifications" },\n    { "Name": "SharePointLocationException", "Value": "https://contoso-demo.sharepoint.com/sites/Finance" }\n  ]\n}',
    jsonWalkthrough: [
      'Flattening Parameters immediately exposes both the simulation downgrade and the excluded Finance site in a single configuration audit record.'
    ],
    commandTitle: 'Snapshot Auto-Labeling Policy Health',
    commandSample: 'Connect-IPPSSession\nGet-AutoSensitivityLabelPolicy | Select-Object Name, Mode, Enabled, SharePointLocation, SharePointLocationException, WhenChangedUTC',
    commandOutputTitle: 'Sample Drift Inspection Output',
    commandOutputSample: 'Name                 Mode                      Enabled  WhenChangedUTC\nFinance Auto-Encrypt TestWithoutNotifications  True     2026-12-14 08:30:11Z',
    triageSteps: [
      'List all active auto-labeling policies and verify none remain stuck in simulation unexpectedly.',
      'Query Unified Audit Logs for Set- and Remove-AutoSensitivityLabelPolicy over the past 90 days.',
      'Review every added location exception and confirm matching change-management tickets exist.',
      'Restore production Enable mode and run targeted simulation checks on excluded sites.'
    ],
    verificationChecklist: [
      'No critical policies left in simulation without documented expiration dates.',
      'SharePoint and Exchange exclusions restricted to justified repositories.',
      'Policy admin changes restricted via least-privilege compliance roles.'
    ],
    pitfalls: [
      'Service-side auto-labeling enforces daily item limits and skips files locked by active co-authoring; evaluate policy coverage metrics over full weekly cycles rather than hourly snapshots.'
    ],
    faqs: [
      { q: 'Does auto-labeling retroactively label already encrypted files?', a: 'No, unless priority rules explicitly permit higher-priority overwrite under authorized policy conditions.' },
      { q: 'Who should hold permission to edit auto-labeling policies?', a: 'Restrict edits to Compliance Administrator or Information Protection Administrator roles behind PIM elevation.' },
      { q: 'Does switching to simulation remove existing labels?', a: 'No, previously applied labels stay intact, but new files stop receiving automatic tagging.' }
    ]
  },
  {
    slug: 'purview-retention-policy-deletion-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Retention Policy Deletion & Weakening',
    title: 'Hunting Purview Retention Policy Deletion and Weakening in Audit Logs',
    description: 'Detect unauthorized Remove-RetentionCompliancePolicy and shortened retention windows used to destroy evidence before incident response.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'retention policy deletion hunting',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'Weakening or deleting a Microsoft Purview retention policy strips immutable preservation from Exchange mailboxes, SharePoint sites, OneDrive libraries, and Teams chats—allowing rapid evidence destruction. Analysts hunt Remove-RetentionCompliancePolicy, Set-RetentionComplianceRule, location exceptions, and shortened RetentionDuration values to spot anti-forensic tampering before automated cleanup windows expire.',
    intro: [
      'Before purging incriminating emails or files, sophisticated insiders and attackers holding compromised compliance permissions attempt to shorten or disable Purview retention policies so deletion permanently erases data.',
      'Because every retention policy and rule change logs under SecurityComplianceCenter workloads, fast hunting catches sabotage before automated timer jobs flush preserved copies.'
    ],
    deepDive: [
      'Focus on both policy scope edits (ExchangeLocationException, SharePointLocationException) and rule parameters (RetentionDuration, RetentionComplianceAction). Shortening a 7-year retain rule to 1 day with Delete action produces massive unrecoverable loss unless Preservation Lock is active.'
    ],
    scenario: [
      'At 01:12 UTC, compromised admin role.admin@contoso-demo.invalid ran Set-RetentionComplianceRule from 203.0.113.105 to lower Executive Mail Retention from 2555 days to 1 day. Real-time alerting halted the change and restored retention before Exchange Managed Folder Assistant purged archived items.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Retention cmdlet name', 'Remove-RetentionCompliancePolicy or Set-*Rule'],
      ['AuditData.Parameters.RetentionDuration', 'Number of days data stays preserved', 'Sharp drop from years to single digits'],
      ['AuditData.Parameters.RetentionComplianceAction', 'Keep, Delete, or KeepAndDelete', 'Shifted from Keep to Delete'],
      ['AuditData.Parameters.Enabled', 'Policy activation boolean', 'Flipped to False silently'],
      ['AuditData.Parameters.ExchangeLocationException', 'Mailboxes removed from scope', 'Executive or suspect mailbox excluded'],
      ['AuditData.UserId / ClientIP', 'Admin identity and source IP', 'Off-hours elevation from non-corp IP']
    ],
    comparisonTitle: 'Retention Policy Tampering Vectors',
    comparisonHeaders: ['Vector', 'Forensic Effect', 'Preservation Lock Protection'],
    comparisonRows: [
      ['Policy Deletion', 'Removes retention across entire scope', 'Blocked when policy is locked'],
      ['Duration Shortening', 'Accelerates timer-job permanent purge', 'Blocked from reducing duration'],
      ['Location Exception', 'Excludes suspect mailbox or site', 'Prevents removing covered scopes'],
      ['Action Switch to Delete', 'Actively deletes surviving items', 'Requires locked rule review']
    ],
    jsonTitle: 'Sample Set-RetentionComplianceRule Tampering Event',
    jsonSample: '{\n  "CreationTime": "2026-12-14T01:12:48Z",\n  "Operation": "Set-RetentionComplianceRule",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "role.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.105",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Executive Mail Retention Rule" },\n    { "Name": "RetentionDuration", "Value": "1" },\n    { "Name": "RetentionComplianceAction", "Value": "Delete" }\n  ]\n}',
    jsonWalkthrough: [
      'A simultaneous drop in RetentionDuration to 1 day and shift to Delete signals unmistakable anti-forensic intent rather than routine compliance tuning.'
    ],
    commandTitle: 'Audit Retention Policy Changes via PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-01 -EndDate 2026-12-15 -Operations Remove-RetentionCompliancePolicy,Set-RetentionCompliancePolicy,Set-RetentionComplianceRule,Remove-RetentionComplianceRule -ResultSize 5000 |\n  Select-Object CreationDate, Operations, UserIds, AuditData',
    commandOutputTitle: 'Sample Alert Output',
    commandOutputSample: 'CreationDate         Operations                  UserIds\n2026-12-14 01:12:48  Set-RetentionComplianceRule role.admin@contoso-demo.invalid',
    triageSteps: [
      'Alert immediately on any Remove-, Set-RetentionCompliancePolicy, or Set-RetentionComplianceRule outside approved maintenance windows.',
      'Compare changed RetentionDuration and Enabled values against the last known-good policy snapshot.',
      'Place affected mailboxes and sites onto explicit eDiscovery holds immediately to freeze deletions.',
      'Revoke compromised admin sessions and verify Managed Folder Assistant has not completed purging.'
    ],
    verificationChecklist: [
      'Original retention durations and scopes restored and verified.',
      'Affected mailboxes/sites protected by independent eDiscovery holds.',
      'Preservation Lock evaluated for mandatory regulatory policies.'
    ],
    pitfalls: [
      'Removing a retention policy does not purge preserved content instantaneously, giving responders a narrow grace window to reapply holds—act immediately before background cleanup finishes.'
    ],
    faqs: [
      { q: 'Does disabling a policy delete items right away?', a: 'No, Exchange and SharePoint apply hold release grace windows, giving SOC teams time to reinstate preservation.' },
      { q: 'What prevents even a Global Admin from deleting a policy?', a: 'Microsoft Purview Preservation Lock makes retention policies irreversible against deletion or weakening.' },
      { q: 'Which role is needed to alter retention policies?', a: 'Compliance Administrator, Organization Management, or custom Purview roles holding retention policy permissions.' }
    ]
  },
  {
    slug: 'purview-retention-label-removal-audit',
    layoutVariant: 'playbook',
    seoTitle: 'Retention Label Removal Tampering Audit',
    title: 'Auditing Retention Label Removal and Tag Tampering in SharePoint and Exchange',
    description: 'Detect unauthorized removal of Microsoft Purview retention labels and record tags using Unified Audit Log telemetry and label-change checks.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'retention label removal audit',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Retention label removal events log when users clear or swap compliance tags governing how long specific SharePoint files or Exchange messages must be kept. Auditing ComplianceTagChanged, AppliedRetentionLabel, and record-unlock operations catches deliberate attempts to remove retention protection from regulated corporate documents before permanent deletion.',
    intro: [
      'Even when broad tenant retention policies stay intact, individual SharePoint files and Exchange emails may rely on specific retention labels for regulatory holds or records management. Stripping a label removes item-level preservation.',
      'Reviewing label-removal events spots both malicious cover-ups and untrained users clearing mandatory tags while cleaning project folders.'
    ],
    deepDive: [
      'Purview logs compliance tag removals across SharePoint and Exchange under compliance tag operations such as ChangedTag or AppliedTag with blank new tag values, plus record-unlock transitions if the label marked items as immutable records. Combine label changes with FileDeleted and HardDelete events to confirm impact.'
    ],
    scenario: [
      'Prior to resigning, legal.assist@contoso-demo.invalid cleared the "7-Year Regulatory Record" retention label from 32 contract PDFs inside SharePoint from 198.51.100.68, then moved them to Recycle Bin. Retention-label removal logs and deletion telemetry exposed the sequence before final purge.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Tag or compliance label operation', 'ComplianceTagChanged or record unlock'],
      ['AuditData.PreviousComplianceTag', 'Label name before change', 'Long-term record or legal hold tag'],
      ['AuditData.ComplianceTag', 'Resulting label name', 'Blank or shorter temporary tag'],
      ['AuditData.ObjectId', 'Affected file URL or mail item', 'Regulated finance or legal repository'],
      ['AuditData.UserId', 'Account modifying retention tag', 'Non-records manager or departing staff'],
      ['AuditData.ClientIP', 'Request source IP address', 'Anomalous off-site or VPN origin']
    ],
    comparisonTitle: 'Standard Retention Labels vs. Regulatory Records',
    comparisonHeaders: ['Label Type', 'User Can Remove?', 'Risk When Misconfigured'],
    comparisonRows: [
      ['Standard Retention Label', 'Users with Edit rights can change/clear', 'High exposure to accidental or malicious clearing'],
      ['Record Label', 'Unlocked first by authorized user', 'Unlock event indicates elevated risk'],
      ['Regulatory Record Label', 'Cannot be unlocked or removed by anyone', 'Wrong assignment permanently locks files']
    ],
    jsonTitle: 'Sample Retention Tag Removal Event',
    jsonSample: '{\n  "CreationTime": "2026-12-15T16:02:11Z",\n  "Operation": "ComplianceTagChanged",\n  "Workload": "SharePoint",\n  "UserId": "legal.assist@contoso-demo.invalid",\n  "ClientIP": "198.51.100.68",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Contracts/MSA_091.pdf",\n  "PreviousComplianceTag": "7-Year Regulatory Record",\n  "ComplianceTag": ""\n}',
    jsonWalkthrough: [
      'ComplianceTag flipping from a 7-year tag to empty string on a contracts library item indicates immediate loss of item-level preservation.'
    ],
    commandTitle: 'Hunt Cleared Compliance Tags in SharePoint',
    commandSample: 'Search-UnifiedAuditLog -StartDate 2026-12-08 -EndDate 2026-12-16 -RecordType SharePointFileOperation -Operations ComplianceTagChanged -ResultSize 5000 |\n  Select-Object CreationDate, UserIds, AuditData',
    commandOutputTitle: 'Sample Tag-Clearing Events',
    commandOutputSample: 'CreationDate         UserIds                            ObjectId         Change\n2026-12-15 16:02:11  legal.assist@contoso-demo.invalid  MSA_091.pdf      7-Year -> (blank)',
    triageSteps: [
      'Filter ComplianceTagChanged records where PreviousComplianceTag was populated and new ComplianceTag is empty or shorter.',
      'Check for FileDeleted, FileRecycled, or HardDelete on identical ObjectIds within 24 hours.',
      'Recover deleted files from SharePoint Recycle Bin or Preservation Hold Library before expiry.',
      'Upgrade critical repositories to Record labels or backing container retention policies.'
    ],
    verificationChecklist: [
      'Cleared retention labels reapplied to surviving and recovered items.',
      'Deleted items verified intact inside Preservation Hold Library.',
      'Site-level default retention policy reviewed to prevent single-label gaps.'
    ],
    pitfalls: [
      'Removing a retention label does not stop an overlapping tenant-wide retention policy from preserving the file, though it still breaks records-management attestations.'
    ],
    faqs: [
      { q: 'Can anyone remove a Regulatory Record label?', a: 'No, once applied, Regulatory Record labels cannot be removed even by Global Administrators.' },
      { q: 'Where do preserved SharePoint items stay after deletion?', a: 'They move into the hidden Preservation Hold Library for the site until the retention duration expires.' },
      { q: 'Why audit label clearing if a policy also covers the site?', a: 'Intentional tag clearing is an insider-risk signal indicating preparation to delete or evade compliance workflows.' }
    ]
  },
  {
    slug: 'purview-preservation-lock-audit-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Preservation Lock Audit & Bypass Check',
    title: 'Verifying Microsoft Purview Preservation Lock State and Bypass Attempts',
    description: 'Audit Preservation Lock status on Purview retention policies, monitor failed modification attempts, and confirm tamper-proof legal preservation.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'Preservation Lock audit',
    mitreId: 'T1490',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'Preservation Lock makes a Microsoft Purview retention policy irreversible so not even a Global Administrator can delete it, turn it off, or shorten its duration. Auditing RestrictiveRetention state verifies which critical policies truly resist tampering, while monitoring failed modification attempts alerts defenders to insider or attacker sabotage.',
    intro: [
      'Compliance teams frequently assume retention policies protect data against rogue admins. Without Preservation Lock explicitly applied via PowerShell, any compromised Compliance or Global Admin can silently turn policies off.',
      'Auditing lock status—and watching for unsuccessful edit attempts against locked policies—provides definitive proof of tamper-resistant governance.'
    ],
    deepDive: [
      'Check RestrictiveRetention and LockStatus via Get-RetentionCompliancePolicy. In Unified Audit Logs, failed Set-RetentionCompliancePolicy or Remove-RetentionCompliancePolicy calls targeting locked policies produce ResultStatus=Failed with lock error messages—high-fidelity tampering indicators.'
    ],
    scenario: [
      'A compromised admin session (sec.admin@contoso-demo.invalid) from 192.0.2.244 attempted Remove-RetentionCompliancePolicy against the SEC 17a-4 mailbox policy. Preservation Lock blocked the deletion, and ResultStatus=Failed in the UAL instantly alerted SOC responders to active admin compromise.'
    ],
    fieldTable: [
      ['RestrictiveRetention', 'Boolean confirming locked policy state', 'False on critical regulatory policies'],
      ['AuditData.Operation', 'Attempted policy edit or lock action', 'Remove- or Set-RetentionCompliancePolicy'],
      ['AuditData.Parameters.RestrictiveRetention', 'Flag setting irreversible lock', 'Enabling lock during legitimate change'],
      ['AuditData.ResultStatus', 'Succeeded vs. Failed lock block', 'Failed attempt proves tamper try blocked'],
      ['AuditData.UserId', 'Admin issuing policy command', 'Unexpected account probing locked policy'],
      ['AuditData.ClientIP', 'Origin IP of command execution', 'Non-PAW or unusual cloud hosting IP']
    ],
    comparisonTitle: 'Unlocked vs. Locked Retention Policies',
    comparisonHeaders: ['Action', 'Unlocked Policy', 'Preservation Locked Policy'],
    comparisonRows: [
      ['Delete Policy', 'Allowed for Global/Compliance Admin', 'Permanently blocked'],
      ['Turn Off / Disable', 'Allowed silently', 'Permanently blocked'],
      ['Shorten Duration', 'Allowed; speeds data purge', 'Blocked (only lengthening permitted)'],
      ['Expand Scope / Duration', 'Allowed', 'Allowed to strengthen retention']
    ],
    jsonTitle: 'Sample Blocked Attempt Against Locked Policy',
    jsonSample: '{\n  "CreationTime": "2026-12-15T23:44:07Z",\n  "Operation": "Remove-RetentionCompliancePolicy",\n  "Workload": "SecurityComplianceCenter",\n  "UserId": "sec.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.244",\n  "ResultStatus": "Failed",\n  "Parameters": [{ "Name": "Identity", "Value": "SEC-17a4-All-Mailboxes" }]\n}',
    jsonWalkthrough: [
      'ResultStatus=Failed on a locked policy removes risk of immediate data loss while still signaling urgent privileged-account compromise requiring immediate containment.'
    ],
    commandTitle: 'Audit Preservation Lock Status on All Policies',
    commandSample: 'Connect-IPPSSession\nGet-RetentionCompliancePolicy |\n  Select-Object Name, Enabled, Mode, RestrictiveRetention, WhenChangedUTC',
    commandOutputTitle: 'Sample Policy Lock Inventory',
    commandOutputSample: 'Name                    Enabled  Mode     RestrictiveRetention  WhenChangedUTC\nSEC-17a4-All-Mailboxes  True     Enforce  True                  2026-12-01 10:00:00Z\nGeneral-Corp-3Yr        True     Enforce  False                 2026-12-10 14:22:00Z',
    triageSteps: [
      'Inventory RestrictiveRetention across all Purview retention policies quarterly.',
      'Hunt Unified Audit Logs for Failed Remove- or Set-RetentionCompliancePolicy attempts.',
      'Verify locked-policy probes immediately as high-severity admin takeover or insider-sabotage events.',
      'Confirm approved test policies are validated thoroughly before applying irreversible Preservation Lock.'
    ],
    verificationChecklist: [
      'Regulatory policies verified with RestrictiveRetention=True.',
      'Blocked tamper attempts escalated to privileged-access review.',
      'Stakeholders signed off before locking any new policy.'
    ],
    pitfalls: [
      'Preservation Lock cannot be undone—even via Microsoft Support—so test scope, exclusions, and storage impact thoroughly before running Set-RetentionCompliancePolicy -RestrictiveRetention $true.'
    ],
    faqs: [
      { q: 'Can you add more mailboxes to a locked policy?', a: 'Yes, Preservation Lock permits adding locations and extending retention duration, while blocking removals or reductions.' },
      { q: 'Can Microsoft Support remove Preservation Lock?', a: 'No, by design Microsoft cannot disable Preservation Lock once applied to enforce regulatory immutability.' },
      { q: 'Why alert on Failed policy removals?', a: 'Because legitimate admins know locked policies cannot be deleted; failed removals strongly indicate probing or malicious takeover.' }
    ]
  },
  {
    slug: 'exchange-litigation-hold-tampering-logs',
    layoutVariant: 'hunting',
    seoTitle: 'LitigationHoldEnabled Tampering Hunt',
    title: 'Hunting Exchange LitigationHoldEnabled Tampering and Shortened Hold Windows',
    description: 'Detect unauthorized disabling or shortening of Exchange Online LitigationHoldEnabled flags to prevent email evidence destruction during breaches.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'LitigationHoldEnabled tampering',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Disabling LitigationHoldEnabled or reducing LitigationHoldDuration on an Exchange Online mailbox exposes deleted and edited messages in Recoverable Items to permanent expiration. Analysts hunt Set-Mailbox audit events carrying LitigationHoldEnabled=false, short durations, or DelayHold removals to detect insider cover-ups or attackers erasing mailbox forensic evidence.',
    intro: [
      'Litigation Hold preserves deleted and edited messages invisibly inside a mailbox’s Recoverable Items folder—protecting forensic timelines even when attackers run HardDelete.',
      'Consequently, actors possessing Exchange Admin privileges frequently attempt Set-Mailbox -LitigationHoldEnabled $false before purging threads.'
    ],
    deepDive: [
      'Every change logs under Exchange Admin cmdlet telemetry inside Parameters. Attackers may also avoid turning hold off entirely by reducing LitigationHoldDuration to 1 day or modifying RetainDeletedItemsFor to shrink recovery windows quietly.'
    ],
    scenario: [
      'Following a BEC investigation into cfo@contoso-demo.invalid, logs showed rogue admin helpdesk.priv@contoso-demo.invalid ran Set-Mailbox from 203.0.113.17 to disable LitigationHoldEnabled six minutes before issuing compliance purge commands.'
    ],
    fieldTable: [
      ['AuditData.Operation', 'Exchange mailbox cmdlet', 'Set-Mailbox modifying hold settings'],
      ['AuditData.Parameters.Identity', 'Target mailbox modified', 'Executive, legal, or suspect account'],
      ['AuditData.Parameters.LitigationHoldEnabled', 'Hold enabled state boolean', 'Flipped to False removes protection'],
      ['AuditData.Parameters.LitigationHoldDuration', 'Hold retention window in days', 'Shortened from Unlimited to small integer'],
      ['AuditData.UserId', 'Admin executing Set-Mailbox', 'Unexpected helpdesk or newly escalated ID'],
      ['AuditData.ClientIP', 'Source IP for Exchange cmdlet', 'Foreign VPN or cloud server']
    ],
    comparisonTitle: 'Exchange Hold Tampering Parameters',
    comparisonHeaders: ['Parameter Change', 'Risk Effect', 'Urgency'],
    comparisonRows: [
      ['LitigationHoldEnabled -> False', 'Releases Recoverable Items hold', 'Critical; reinstate immediately'],
      ['LitigationHoldDuration Reduced', 'Expires older preserved messages', 'High; compare against legal mandate'],
      ['RetainDeletedItemsFor -> 0/1', 'Shortens default deleted recovery', 'High; limits non-hold recovery'],
      ['SingleItemRecoveryEnabled -> False', 'Disables single-item recovery safety net', 'High; combine with hold hunt']
    ],
    jsonTitle: 'Sample Set-Mailbox Hold Disable Event',
    jsonSample: '{\n  "CreationTime": "2026-12-16T06:18:12Z",\n  "Operation": "Set-Mailbox",\n  "Workload": "Exchange",\n  "UserId": "helpdesk.priv@contoso-demo.invalid",\n  "ClientIP": "203.0.113.17",\n  "Parameters": [\n    { "Name": "Identity", "Value": "cfo@contoso-demo.invalid" },\n    { "Name": "LitigationHoldEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'A single Set-Mailbox event setting LitigationHoldEnabled to False on an executive mailbox warrants instant rollback and investigation of subsequent deletion or purge activity.'
    ],
    commandTitle: 'List Mailboxes Without Active Litigation Hold',
    commandSample: 'Get-EXOMailbox -ResultSize Unlimited -Properties LitigationHoldEnabled,LitigationHoldDuration,DelayHoldApplied |\n  Where-Object { $_.LitigationHoldEnabled -eq $false } |\n  Select-Object UserPrincipalName, LitigationHoldEnabled, DelayHoldApplied',
    commandOutputTitle: 'Sample Gap Report',
    commandOutputSample: 'UserPrincipalName           LitigationHoldEnabled  DelayHoldApplied\ncfo@contoso-demo.invalid    False                  True',
    triageSteps: [
      'Alert on any Set-Mailbox call specifying LitigationHoldEnabled or LitigationHoldDuration.',
      'Confirm whether DelayHoldApplied automatically engaged as a temporary 30-day safety net.',
      'Re-enable LitigationHoldEnabled or place the mailbox inside an active eDiscovery case hold immediately.',
      'Hunt for subsequent HardDelete or New-ComplianceSearchAction purge commands executed by the same actor.'
    ],
    verificationChecklist: [
      'Affected mailbox hold state restored and confirmed via Get-EXOMailbox.',
      'No purged messages lost during the disabled hold interval.',
      'Admin role assignments reviewed for unauthorized Exchange privileges.'
    ],
    pitfalls: [
      'Disabling Litigation Hold normally triggers DelayHoldApplied for 30 days automatically, yet an attacker with privileges can explicitly pass -RemoveDelayHoldApplied to bypass that buffer.'
    ],
    faqs: [
      { q: 'Does disabling Litigation Hold immediately erase old mail?', a: 'Usually DelayHoldApplied protects items for 30 days unless explicitly removed by a privileged admin.' },
      { q: 'What license is required for Litigation Hold?', a: 'Exchange Online Plan 2 (or Exchange Online Plan 1 with archiving add-on/Microsoft 365 E3/E5) is required.' },
      { q: 'Should I use eDiscovery holds instead of Litigation Hold?', a: 'Modern Purview eDiscovery holds offer case-level tracking and scoping, though Litigation Hold remains valid for mailbox-wide baselines.' }
    ]
  },
  {
    slug: 'exchange-delayhold-inplacehold-forensics',
    layoutVariant: 'reference',
    seoTitle: 'DelayHold & InPlaceHold Forensics',
    title: 'Decoding Exchange DelayHoldApplied and InPlaceHolds Attributes in Forensics',
    description: 'Interpret DelayHoldApplied, DelayReleaseHoldApplied, and InPlaceHolds GUID prefixes to diagnose hidden mailbox holds and release tampering.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'DelayHoldApplied InPlaceHold',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'Exchange Online stamps DelayHoldApplied and InPlaceHolds attributes directly on mailboxes to track active retention policies, eDiscovery holds, and 30-day grace holds triggered when preservation is removed. Decoding InPlaceHolds GUID prefixes lets responders verify which hold protects evidence—and catch -RemoveDelayHoldApplied flags stripping the grace period.',
    intro: [
      'When an executive mailbox appears free of Litigation Hold, investigators frequently panic assuming evidence is unprotected. Checking InPlaceHolds and DelayHoldApplied reveals hidden Purview retention policies, eDiscovery case holds, or automatic 30-day grace holds still shielding data.',
      'Conversely, seeing RemoveDelayHoldApplied in Set-Mailbox audit logs marks an unmistakable anti-forensic effort to accelerate data purging.'
    ],
    deepDive: [
      'InPlaceHolds strings encode hold sources by prefix: mbx denotes tenant-wide retention policies, grp covers Microsoft 365 Groups/Teams policies, UniH indicates eDiscovery case holds, and cld/skp mark specialized holds. Matching GUIDs against Purview policy lists confirms exact preservation ownership.'
    ],
    scenario: [
      'During incident verification on vp.sales@contoso-demo.invalid, LitigationHoldEnabled returned False, yet DelayHoldApplied returned True. Reviewing UAL from 198.51.100.16 showed an unauthorized admin attempting Set-Mailbox -RemoveDelayHoldApplied, proving the attacker targeted the 30-day buffer.'
    ],
    fieldTable: [
      ['DelayHoldApplied', '30-day grace hold after hold removal', 'True means temporary protection active'],
      ['DelayReleaseHoldApplied', 'Grace hold after retention policy release', 'True flags recent policy scope removal'],
      ['InPlaceHolds', 'Array of prefixed hold GUIDs', 'Empty array signals zero active holds'],
      ['AuditData.Parameters.RemoveDelayHoldApplied', 'Explicitly clears grace buffer', 'Strong anti-forensic tampering signal'],
      ['AuditData.Parameters.RemoveDelayReleaseHoldApplied', 'Clears policy-release grace buffer', 'Accelerates mailbox purge window'],
      ['RecoverableItemsQuota', 'Capacity allocated to held items', 'Near-full quota risks halting preservation']
    ],
    comparisonTitle: 'Decoding Exchange InPlaceHolds Prefixes',
    comparisonHeaders: ['Prefix', 'Hold Source', 'Management Plane'],
    comparisonRows: [
      ['UniH<GUID>', 'Microsoft Purview eDiscovery case hold', 'Purview eDiscovery'],
      ['mbx<GUID>', 'Purview Retention Policy (Mailbox)', 'Purview Data Lifecycle'],
      ['grp<GUID>', 'Retention Policy (M365 Group / Teams)', 'Purview Data Lifecycle'],
      ['cld / clb', 'Legacy or cloud-specific hold tags', 'Purview / Exchange']
    ],
    jsonTitle: 'Sample Set-Mailbox RemoveDelayHoldApplied Event',
    jsonSample: '{\n  "CreationTime": "2026-12-16T12:04:33Z",\n  "Operation": "Set-Mailbox",\n  "Workload": "Exchange",\n  "UserId": "rogue.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.16",\n  "Parameters": [\n    { "Name": "Identity", "Value": "vp.sales@contoso-demo.invalid" },\n    { "Name": "RemoveDelayHoldApplied", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Explicitly setting RemoveDelayHoldApplied to True has almost no legitimate role in urgent incidents and strongly signals deliberate efforts to expedite permanent deletion.'
    ],
    commandTitle: 'Inspect Hold Attributes on Target Mailbox',
    commandSample: 'Get-EXOMailbox -Identity vp.sales@contoso-demo.invalid -Properties LitigationHoldEnabled,InPlaceHolds,DelayHoldApplied,DelayReleaseHoldApplied |\n  Format-List UserPrincipalName,LitigationHoldEnabled,DelayHoldApplied,DelayReleaseHoldApplied,InPlaceHolds',
    commandOutputTitle: 'Sample Hold Inspection Output',
    commandOutputSample: 'UserPrincipalName       : vp.sales@contoso-demo.invalid\nLitigationHoldEnabled   : False\nDelayHoldApplied        : True\nDelayReleaseHoldApplied : False\nInPlaceHolds            : {UniH41a2b3c4-..., mbx99e8d7c6-...}',
    triageSteps: [
      'Run Get-EXOMailbox with hold properties on every custodian mailbox at the start of an incident.',
      'Decode every InPlaceHolds prefix and map GUIDs to active Purview policies or eDiscovery cases.',
      'Alert immediately on any Set-Mailbox call passing RemoveDelayHoldApplied or RemoveDelayReleaseHoldApplied.',
      'Verify RecoverableItems quota has sufficient headroom if holding high-volume mailboxes.'
    ],
    verificationChecklist: [
      'Active hold source confirmed and documented for each custodian mailbox.',
      'Zero unauthorized DelayHold removal commands left uninvestigated.',
      'Mailbox RecoverableItems usage verified well under quota cap.'
    ],
    pitfalls: [
      'A mailbox showing LitigationHoldEnabled=False is NOT necessarily unprotected—always inspect InPlaceHolds and DelayHoldApplied before concluding evidence was lost.'
    ],
    faqs: [
      { q: 'How long does DelayHoldApplied last automatically?', a: 'Exchange Online holds items for 30 days after a litigation or eDiscovery hold is removed unless cleared manually.' },
      { q: 'Why would an admin clear DelayHoldApplied legitimately?', a: 'Only during approved cleanup such as removing oversized stuck deletions after legal sign-off.' },
      { q: 'Can InPlaceHolds hold a mailbox indefinitely?', a: 'Yes, an active eDiscovery case hold tied to UniH GUIDs stays until the case hold is released.' }
    ]
  },
  {
    slug: 'single-item-recovery-audit-verification',
    layoutVariant: 'walkthrough',
    seoTitle: 'SingleItemRecoveryEnabled Audit Check',
    title: 'Auditing SingleItemRecoveryEnabled Settings for Mailbox Deletion Resilience',
    description: 'Verify Exchange Online SingleItemRecoveryEnabled posture, spot tampering via Set-Mailbox, and validate short-term deletion recovery windows.',
    pillar: 'purview-dlp-compliance',
    pillarLabel: 'Purview DLP & eDiscovery',
    primaryKeyword: 'SingleItemRecoveryEnabled audit',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-20',
    directAnswer: 'SingleItemRecoveryEnabled ensures Exchange Online retains purged messages inside Recoverable Items for up to 30 days even without Litigation Hold. Auditing this flag alongside RetainDeletedItemsFor and Set-Mailbox change logs verifies baseline recovery resilience and detects attackers disabling short-term recovery before purging compromised mailboxes.',
    intro: [
      'Not every mailbox holds an active Litigation Hold or long-term retention license, making SingleItemRecoveryEnabled the last safety net against HardDelete and emptied Deleted Items folders during BEC triage.',
      'Checking tenant-wide posture proactively prevents nasty surprises when responders try recovering purged phishing threads or wire instructions hours after an intrusion.'
    ],
    deepDive: [
      'Exchange enables SingleItemRecoveryEnabled by default on new mailboxes with a 14-day RetainDeletedItemsFor window (extendable to 30 days). Attackers clearing SingleItemRecoveryEnabled or lowering RetainDeletedItemsFor to 0 via Set-Mailbox ensure immediate permanent erasure on mailbox purge.'
    ],
    scenario: [
      'During post-BEC recovery on ap.clerk@contoso-demo.invalid, responders discovered SingleItemRecoveryEnabled flipped to False three weeks earlier by a bulk provisioning script executed from 192.0.2.39, shrinking recovery time to zero days on purged vendor invoice threads.'
    ],
    fieldTable: [
      ['SingleItemRecoveryEnabled', 'Short-term purge recovery toggle', 'False removes safety net without holds'],
      ['RetainDeletedItemsFor', 'Days deleted mail stays recoverable', 'Lowered below 14–30 day baseline'],
      ['AuditData.Operation', 'Set-Mailbox cmdlet modifying flag', 'Bulk script disabling across org'],
      ['AuditData.UserId', 'Account altering recovery setting', 'Unexpected admin or service script'],
      ['AuditData.Parameters.SingleItemRecoveryEnabled', 'Explicit flag value passed', 'False passed on active executive mailbox'],
      ['AuditData.ClientIP', 'Source IP of configuration change', 'Unapproved automation host']
    ],
    comparisonTitle: 'Single Item Recovery vs. Litigation Hold',
    comparisonHeaders: ['Capability', 'SingleItemRecoveryEnabled', 'Litigation Hold / Retention'],
    comparisonRows: [
      ['Max Window', '14 default, up to 30 days', 'Years or indefinite'],
      ['Protects Against User Purge', 'Yes (within window)', 'Yes (indefinite/policy duration)'],
      ['Protects Against Edited Versions', 'Yes (Purges/Versions)', 'Yes (full immutable history)'],
      ['eDiscovery Searchable', 'Yes during retention window', 'Yes across entire hold window']
    ],
    jsonTitle: 'Sample Set-Mailbox SingleItemRecovery Change',
    jsonSample: '{\n  "CreationTime": "2026-12-17T09:11:02Z",\n  "Operation": "Set-Mailbox",\n  "Workload": "Exchange",\n  "UserId": "provisioning.bot@contoso-demo.invalid",\n  "ClientIP": "192.0.2.39",\n  "Parameters": [\n    { "Name": "Identity", "Value": "ap.clerk@contoso-demo.invalid" },\n    { "Name": "SingleItemRecoveryEnabled", "Value": "False" },\n    { "Name": "RetainDeletedItemsFor", "Value": "0" }\n  ]\n}',
    jsonWalkthrough: [
      'Setting RetainDeletedItemsFor to 0 alongside disabling SingleItemRecoveryEnabled removes every recovery buffer on non-held mailboxes.'
    ],
    commandTitle: 'Audit Tenant Single Item Recovery Gaps',
    commandSample: 'Get-EXOMailbox -ResultSize Unlimited -Properties SingleItemRecoveryEnabled,RetainDeletedItemsFor |\n  Where-Object { $_.SingleItemRecoveryEnabled -eq $false -or $_.RetainDeletedItemsFor -lt 14 } |\n  Select-Object UserPrincipalName, SingleItemRecoveryEnabled, RetainDeletedItemsFor',
    commandOutputTitle: 'Sample Non-Compliant Mailboxes',
    commandOutputSample: 'UserPrincipalName          SingleItemRecoveryEnabled  RetainDeletedItemsFor\nap.clerk@contoso-demo.invalid  False                      0.00:00:00',
    triageSteps: [
      'Export tenant-wide SingleItemRecoveryEnabled and RetainDeletedItemsFor settings on a monthly cadence.',
      'Query Unified Audit Logs for Set-Mailbox events setting SingleItemRecoveryEnabled=False.',
      'Audit provisioning scripts and service accounts responsible for bulk configuration drift.',
      'Restore SingleItemRecoveryEnabled=True and extend RetainDeletedItemsFor to 30 days on non-held mailboxes.'
    ],
    verificationChecklist: [
      'Zero active user mailboxes left with SingleItemRecoveryEnabled=False.',
      'RetainDeletedItemsFor standardized to 30 days where licensing/policy allows.',
      'Automated drift alerting configured for future Set-Mailbox hold changes.'
    ],
    pitfalls: [
      'SingleItemRecoveryEnabled does not replace formal retention or litigation holds; once 30 days expire without a hold, purged messages disappear permanently.'
    ],
    faqs: [
      { q: 'What is the maximum RetainDeletedItemsFor value in Exchange Online?', a: 'Exchange Online supports up to 30 days for RetainDeletedItemsFor.' },
      { q: 'Can admins disable SingleItemRecoveryEnabled accidentally via scripts?', a: 'Yes, poorly written mailbox provisioning scripts copying stale templates frequently flip it off.' },
      { q: 'Does SingleItemRecoveryEnabled protect edited drafts or calendar items?', a: 'Yes, modified versions move into Recoverable Items until the retention window expires.' }
    ]
  }
];

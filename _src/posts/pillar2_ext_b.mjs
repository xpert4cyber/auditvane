export const PILLAR_2_EXT_B = [
  {
    slug: 'remove-recipientpermission-audit-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Remove-RecipientPermission Forensic Audit',
    title: 'Uncovering Erased SendAs Trails via Remove-RecipientPermission in UAL',
    description: 'Detect attackers stripping temporary SendAs grants with Remove-RecipientPermission after BEC impersonation and reconstruct active fraud windows.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Remove-RecipientPermission forensics',
    mitreId: 'T1070',
    relatedRules: ['AV-008', 'AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Remove-RecipientPermission deletes delegated SendAs rights from an Exchange Online mailbox or group. Following executive impersonation or invoice fraud, threat actors run this cmdlet to sever the link between the impersonated VIP mailbox and the compromised sending account—leaving point-in-time Get-RecipientPermission reports clean unless defenders correlate historical Add-RecipientPermission and SendAs audit records.',
    intro: [
      'When an executive insists they never sent a fraudulent payment email and Get-RecipientPermission shows zero unusual delegates today, temporary SendAs abuse is a prime suspect. Attackers grant impersonation just long enough to dispatch lures, then delete the permission.',
      'Tracking Remove-RecipientPermission recovers that vanished link and anchors the exact timeline for legal and financial recovery.'
    ],
    deepDive: [
      'Logged under ExchangeAdmin (RecordType 1), Remove-RecipientPermission records Identity, Trustee, and AccessRights (SendAs). Joining each removal backward against Add-RecipientPermission establishes grant duration and flags every SendAs transmission authored by Trustee during the window.'
    ],
    scenario: [
      'Forty minutes after a fraudulent wire request appears from cfo@contoso-demo.invalid, compromised admin svc.desk@contoso-demo.invalid runs Remove-RecipientPermission from 198.51.100.38 stripping SendAs from contractor.z@contoso-demo.invalid—erasing the live permission before morning triage begins.'
    ],
    fieldTable: [
      ['Operation', 'SendAs revocation cmdlet event', 'Remove-RecipientPermission outside role offboarding'],
      ['Parameters.Identity', 'Previously impersonated mailbox', 'Executive, AP, payroll, or shared billing mailbox'],
      ['Parameters.Trustee', 'Removed sending delegate', 'Active employee or temp account still enabled'],
      ['Parameters.AccessRights', 'Stripped delegation type', 'SendAs indicating impersonation capability'],
      ['CreationTime', 'Cleanup timestamp', 'End marker of impersonation exposure window']
    ],
    comparisonTitle: 'Standard Role Cleanup vs. Attacker SendAs Erasure',
    comparisonHeaders: ['Signal', 'Authorized Cleanup', 'Post-Fraud Erasure'],
    comparisonRows: [
      ['Add-to-Remove Span', 'Months or years', 'Under 24 hours around fraud email'],
      ['Trustee Status', 'Departed employee or retired bot', 'Active mailbox with suspicious logins'],
      ['Concurrent Events', 'HR termination ticket', 'SendAs email + Sent Items deletion']
    ],
    jsonTitle: 'Remove-RecipientPermission Cleanup Event Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T16:52:10Z",\n  "Operation": "Remove-RecipientPermission",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "svc.desk@contoso-demo.invalid",\n  "ClientIP": "198.51.100.38:51204",\n  "Parameters": [\n    { "Name": "Identity", "Value": "cfo@contoso-demo.invalid" },\n    { "Name": "Trustee", "Value": "contractor.z@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "SendAs" }\n  ]\n}',
    jsonWalkthrough: [
      'Correlate Identity and Trustee backward in Purview UAL to uncover both the matching Add-RecipientPermission timestamp and every SendAs event in between.'
    ],
    commandTitle: 'Correlate Short-Lived SendAs Grants in KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("Add-RecipientPermission", "Remove-RecipientPermission", "SendAs")\n| project TimeGenerated, Operation, UserId, ClientIP, Parameters, SendAsUserSmtp\n| sort by TimeGenerated asc',
    commandOutputTitle: 'Sample Reconstructed SendAs Sequence',
    commandOutputSample: 'TimeGenerated        Operation                    UserId\n2026-12-06 16:08:11  Add-RecipientPermission      svc.desk@contoso-demo.invalid\n2026-12-06 16:14:29  SendAs                       contractor.z@contoso-demo.invalid\n2026-12-06 16:52:10  Remove-RecipientPermission   svc.desk@contoso-demo.invalid',
    triageSteps: [
      'Pull Add-RecipientPermission, Remove-RecipientPermission, and SendAs together across the incident period.',
      'Flag any SendAs grant added and revoked within 24 hours without an accompanying change ticket.',
      'Trace every email dispatched via SendAs during that interval using Message Trace.',
      'Contain both the acting admin identity and the trustee mailbox immediately.'
    ],
    verificationChecklist: [
      'Full Add-SendAs-Remove chain exported for incident documentation.',
      'All impersonated recipients notified of fraudulent mail.',
      'Directory caching window elapsed and live permissions confirmed clean.'
    ],
    pitfalls: [
      'Because directory caches take up to an hour to clear SendAs removal, monitor for continued SendAs events even right after revocation.'
    ],
    faqs: [
      { q: 'Does Remove-RecipientPermission delete already sent emails?', a: 'No, messages sent via SendAs remain in recipient inboxes and Message Trace logs.' },
      { q: 'Can standard users invoke Remove-RecipientPermission?', a: 'No, it requires Exchange Administrator, Recipient Management, or equivalent RBAC rights.' },
      { q: 'What proves the trustee actually sent mail?', a: 'A matching SendAs RecordType 2 event containing SendAsUserSmtp and InternetMessageId.' }
    ]
  },
  {
    slug: 'set-mailuser-external-forwarding-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Set-MailUser External Forwarding Audit Guide',
    title: 'Detecting External Forwarding & Contact Hijacking via Set-MailUser',
    description: 'Catch threat actors hijacking MailUser targets using Set-MailUser ExternalEmailAddress and ForwardingSmtpAddress mutations in Exchange UAL.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-MailUser forwarding audit',
    mitreId: 'T1114',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'Set-MailUser updates Exchange Online MailUser objects that represent external partners, contractors, or migrated users without local cloud mailboxes. Attackers alter ExternalEmailAddress or ForwardingSmtpAddress—or hide objects with HiddenFromAddressListsEnabled—to redirect vendor communications, password resets, or distribution-group copies silently off-tenant to external attacker-controlled email inboxes indefinitely.',
    intro: [
      'Defenders diligently audit Set-Mailbox for ForwardingSmtpAddress tampering, yet MailUser objects often escape the exact same monitoring. When a MailUser sits inside a finance or vendor distribution group, redirecting its ExternalEmailAddress siphons emails effortlessly.',
      'Watching Set-MailUser closes this directory-object blind spot across hybrid and partner-heavy Exchange tenants.'
    ],
    deepDive: [
      'Logged under ExchangeAdmin (RecordType 1), Set-MailUser captures Identity alongside ExternalEmailAddress, EmailAddresses, ForwardingSmtpAddress, and HiddenFromAddressListsEnabled. Swapping an ExternalEmailAddress domain from a trusted vendor to a lookalike domain redirects replies silently while preserving the friendly display name.'
    ],
    scenario: [
      'A compromised admin session (dir.admin@contoso-demo.invalid) from 203.0.113.62 executes Set-MailUser on contractor object "ext.taxadvisor", replacing ExternalEmailAddress with "tax@demo-redirect.invalid" and enabling HiddenFromAddressListsEnabled so employees never spot the address change.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'MailUser directory object altered', 'Vendor, contractor, or executive assistant object'],
      ['Parameters.ExternalEmailAddress', 'Destination SMTP address', 'Switched to personal webmail or lookalike domain'],
      ['Parameters.ForwardingSmtpAddress', 'Secondary forwarding route', 'Unexpected external smtp: drop target'],
      ['HiddenFromAddressListsEnabled', 'GAL visibility switch', 'Flipped True to conceal modified object'],
      ['Parameters.EmailAddresses', 'Proxy address collection', 'Unapproved alias appended for spoofing']
    ],
    comparisonTitle: 'Set-Mailbox vs. Set-MailUser Forwarding Risk',
    comparisonHeaders: ['Attribute', 'Set-Mailbox', 'Set-MailUser'],
    comparisonRows: [
      ['Object Type', 'Licensed/shared cloud mailbox', 'External/hybrid recipient pointer'],
      ['Key Forwarding Field', 'ForwardingSmtpAddress', 'ExternalEmailAddress or ForwardingSmtpAddress'],
      ['Common Alert Coverage', 'Covered in default AV-008 checks', 'Often missed in standard mailbox-only queries']
    ],
    jsonTitle: 'Set-MailUser Hijacking ExternalEmailAddress',
    jsonSample: '{\n  "CreationTime": "2026-12-06T12:19:44Z",\n  "Operation": "Set-MailUser",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "dir.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.62:52801",\n  "Parameters": [\n    { "Name": "Identity", "Value": "ext.taxadvisor" },\n    { "Name": "ExternalEmailAddress", "Value": "SMTP:tax@demo-redirect.invalid" },\n    { "Name": "HiddenFromAddressListsEnabled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Swapping ExternalEmailAddress on a MailUser redirects every future email addressed to that GAL entry or distribution group member straight to the attacker domain.'
    ],
    commandTitle: 'Hunt Set-MailUser Redirects and Inspect External Objects',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-MailUser", "Set-MailContact")\n| where Parameters has_any ("ExternalEmailAddress", "ForwardingSmtpAddress", "HiddenFromAddressListsEnabled")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-MailUser | Select-Object Name, ExternalEmailAddress, ForwardingSmtpAddress, HiddenFromAddressListsEnabled',
    commandOutputTitle: 'Sample Live MailUser Verification',
    commandOutputSample: 'Name            ExternalEmailAddress             HiddenFromAddressListsEnabled\n----            --------------------             -----------------------------\next.taxadvisor  SMTP:tax@demo-redirect.invalid                            True',
    triageSteps: [
      'Review Set-MailUser and Set-MailContact events modifying ExternalEmailAddress or ForwardingSmtpAddress.',
      'Check which distribution groups include the modified MailUser object.',
      'Revert ExternalEmailAddress to the verified partner address after out-of-band confirmation.',
      'Trace outbound emails routed to the hijacked address via Message Trace.'
    ],
    verificationChecklist: [
      'ExternalEmailAddress validated with partner contact over phone.',
      'Distribution group deliveries scoped for leaked sensitive threads.',
      'Acting admin credentials and directory sync health audited.'
    ],
    pitfalls: [
      'MailContact objects share nearly identical risk; always include Set-MailContact alongside Set-MailUser in hunting queries.'
    ],
    faqs: [
      { q: 'Are MailUser objects covered by Outbound Spam forwarding blocks?', a: 'Auto-forwarding policies mainly restrict mailbox forwarding; direct ExternalEmailAddress changes route legitimately to the listed target.' },
      { q: 'Why do attackers hide modified MailUsers from the GAL?', a: 'Setting HiddenFromAddressListsEnabled hides the tampered entry from employee address-book inspection.' },
      { q: 'Does Entra directory sync overwrite Set-MailUser?', a: 'For synced on-prem objects, cloud edits are blocked or overwritten; cloud-only MailUsers accept direct edits.' }
    ]
  },
  {
    slug: 'add-distributiongroupmember-bec-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Add-DistributionGroupMember BEC Audit Guide',
    title: 'Hunting Unauthorized Group Additions via Add-DistributionGroupMember',
    description: 'Catch threat actors adding attacker-controlled accounts or external contacts into finance, IT, or legal groups via Add-DistributionGroupMember.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Add-DistributionGroupMember BEC audit',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Add-DistributionGroupMember inserts a mailbox or external contact into an Exchange distribution list. Attackers exploit this to tap into high-value internal aliases such as invoices@, payroll@, or security-alerts@, receiving passive copies of every group email—including wire approvals and incident tickets—without modifying individual inbox rules or forwarding flags.',
    intro: [
      'Why plant noisy inbox rules on ten accounts when adding one compromised mailbox or MailContact to the finance@ distribution group siphons every invoice automatically? Distribution group membership serves as an ultra-quiet passive wiretap.',
      'Monitoring Add-DistributionGroupMember reveals silent eavesdropping across sensitive functional queues.'
    ],
    deepDive: [
      'Under ExchangeAdmin (RecordType 1), Add-DistributionGroupMember captures Identity (target distribution group), Member (added recipient or external MailContact), and optional BypassSecurityGroupManagerCheck. That bypass flag highlights admins overriding delegated group owners directly.'
    ],
    scenario: [
      'At 21:08 UTC, a stolen admin account (help.exch@contoso-demo.invalid) at 192.0.2.155 invokes Add-DistributionGroupMember with BypassSecurityGroupManagerCheck=True, adding external contact "billing-copy@external-demo.invalid" into the "AP-Invoices" distribution group.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Distribution group modified', 'AP, Finance, Legal, HR, or SOC alert group'],
      ['Parameters.Member', 'Added user or MailContact', 'External contact or unrelated department user'],
      ['BypassSecurityGroupManagerCheck', 'Overrides group owner approval', 'True on restricted management groups'],
      ['UserId', 'Identity performing addition', 'Admin acting outside normal IAM workflows'],
      ['ClientIP', 'Originating client IP', 'Unrecognized ASN or off-hours session']
    ],
    comparisonTitle: 'Inbox Rule Forwarding vs. Distribution Group Wiretap',
    comparisonHeaders: ['Factor', 'Inbox Rule Forwarding', 'Distribution Group Addition'],
    comparisonRows: [
      ['Triggered Alert Rule', 'AV-001 immediately flags rule', 'Stealthier—no inbox rule created'],
      ['Blast Radius', 'One user mailbox', 'Entire department queue traffic'],
      ['Audit Location', 'Individual mailbox rules', 'Exchange Admin group membership']
    ],
    jsonTitle: 'Add-DistributionGroupMember Inserting External Contact',
    jsonSample: '{\n  "CreationTime": "2026-12-07T21:08:15Z",\n  "Operation": "Add-DistributionGroupMember",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "help.exch@contoso-demo.invalid",\n  "ClientIP": "192.0.2.155:49221",\n  "Parameters": [\n    { "Name": "Identity", "Value": "AP-Invoices" },\n    { "Name": "Member", "Value": "billing-copy@external-demo.invalid" },\n    { "Name": "BypassSecurityGroupManagerCheck", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Adding an external MailContact straight into AP-Invoices routes fresh copies of every incoming vendor invoice outside the company with zero inbox-rule footprints.'
    ],
    commandTitle: 'Hunt Distribution Group Additions and Inspect Members',
    commandSample: 'OfficeActivity\n| where Operation == "Add-DistributionGroupMember"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-DistributionGroupMember -Identity "AP-Invoices" | Format-Table Name, RecipientType, PrimarySmtpAddress\n# Remove rogue member:\nRemove-DistributionGroupMember -Identity "AP-Invoices" -Member "billing-copy@external-demo.invalid" -Confirm:$false',
    commandOutputTitle: 'Live Group Membership Review',
    commandOutputSample: 'Name          RecipientType  PrimarySmtpAddress\n----          -------------  ------------------\nap.lead       UserMailbox    ap.lead@contoso-demo.invalid\nbilling-copy  MailContact    billing-copy@external-demo.invalid',
    triageSteps: [
      'Audit all Add-DistributionGroupMember events touching finance, executive, HR, legal, or IT alert lists.',
      'Flag every Member whose RecipientType is MailContact or MailUser pointing externally.',
      'Remove unapproved members immediately and check nested groups too.',
      'Trace group messages forwarded during membership duration via Message Trace.'
    ],
    verificationChecklist: [
      'All high-value distribution group rosters reviewed with business owners.',
      'Nested child groups inspected for hidden external contacts.',
      'Acting admin credential and BypassSecurityGroupManagerCheck usage investigated.'
    ],
    pitfalls: [
      'Checking only top-level members misses nested distribution groups where an external contact hides one layer deep.'
    ],
    faqs: [
      { q: 'Can external email addresses join a distribution group?', a: 'Yes, indirectly via MailContact or MailUser directory objects added as members.' },
      { q: 'Does Entra ID track Exchange distribution group edits?', a: 'No, classic distribution groups live in Exchange Online, not Entra dynamic/M365 group logs.' },
      { q: 'Does BypassSecurityGroupManagerCheck mean malice?', a: 'Not always, though combined with off-hours foreign IPs it strongly signals unauthorized overrides.' }
    ]
  },
  {
    slug: 'set-distributiongroup-moderation-bypass-ual',
    layoutVariant: 'reference',
    seoTitle: 'Set-DistributionGroup Moderation Bypass Guide',
    title: 'Detecting Moderation Bypasses via Set-DistributionGroup in Exchange UAL',
    description: 'Catch attackers disabling approval gates or opening internal distribution lists to external senders using Set-DistributionGroup audit telemetry.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-DistributionGroup moderation bypass',
    mitreId: 'T1562',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'Set-DistributionGroup modifies message restrictions, moderation approval gates, and GAL visibility on Exchange distribution lists. Attackers weaken RequireSenderAuthenticationEnabled to False so spoofed external emails hit internal-only "all-staff@" groups, or set ModerationEnabled to False to push fraudulent announcements straight to employees without manager approval.',
    intro: [
      'Large "all-employees@" and "finance-approvals@" lists rely on sender authentication and moderation gates to stop mass phishing blasts. Turning off either guard opens a megaphone straight into every inbox inside the company.',
      'Tracking Set-DistributionGroup highlights silent weakening of group communication defenses.'
    ],
    deepDive: [
      'Emitted under RecordType 1 (ExchangeAdmin), Set-DistributionGroup records RequireSenderAuthenticationEnabled, ModerationEnabled, BypassModerationFromSendersOrMembers, AcceptMessagesOnlyFrom, and HiddenFromAddressListsEnabled. Watch especially for RequireSenderAuthenticationEnabled switching from True to False on company-wide groups.'
    ],
    scenario: [
      'Before a tenant-wide credential phishing blast, an attacker using 198.51.100.128 flips RequireSenderAuthenticationEnabled to False and ModerationEnabled to False on "All-Staff@contoso-demo.invalid", allowing external unauthenticated senders to hit every employee inbox at once.'
    ],
    fieldTable: [
      ['RequireSenderAuthenticationEnabled', 'Blocks external unauthenticated senders', 'Flipped False on internal-only group'],
      ['Parameters.ModerationEnabled', 'Requires moderator approval gate', 'Disabled prior to mass lure delivery'],
      ['BypassModerationFromSenders...', 'Whitelists accounts past moderator', 'Compromised user inserted onto bypass list'],
      ['Parameters.AcceptMessagesOnlyFrom', 'Restricts authorized group senders', 'Cleared or widened unexpectedly'],
      ['Parameters.Identity', 'Distribution group altered', 'All-Staff, Exec, IT, or Payroll list']
    ],
    comparisonTitle: 'Protected Broadcast Group vs. Exposed Group',
    comparisonHeaders: ['Control', 'Protected Baseline', 'Tampered State'],
    comparisonRows: [
      ['RequireSenderAuthenticationEnabled', 'True (internal only)', 'False (external internet can send)'],
      ['ModerationEnabled', 'True with designated approvers', 'False (instant unreviewed delivery)'],
      ['BypassModeration List', 'Tight executive comms accounts', 'Random user or temp account added']
    ],
    jsonTitle: 'Set-DistributionGroup Opening All-Staff to External Mail',
    jsonSample: '{\n  "CreationTime": "2026-12-07T07:24:19Z",\n  "Operation": "Set-DistributionGroup",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "mail.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.128:48019",\n  "Parameters": [\n    { "Name": "Identity", "Value": "All-Staff" },\n    { "Name": "RequireSenderAuthenticationEnabled", "Value": "False" },\n    { "Name": "ModerationEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Removing both authentication and moderation gates lets external phishing senders reach the entire workforce through a trusted internal group address.'
    ],
    commandTitle: 'Audit Distribution Group Controls via KQL and PowerShell',
    commandSample: 'OfficeActivity\n| where Operation == "Set-DistributionGroup"\n| where Parameters has_any ("RequireSenderAuthenticationEnabled", "ModerationEnabled", "BypassModeration")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-DistributionGroup -Identity "All-Staff" | Format-List RequireSenderAuthenticationEnabled, ModerationEnabled, BypassModerationFromSendersOrMembers',
    commandOutputTitle: 'Live Group Security Settings',
    commandOutputSample: 'RequireSenderAuthenticationEnabled : False\nModerationEnabled                  : False',
    triageSteps: [
      'Flag Set-DistributionGroup changes disabling sender auth or moderation on broad groups.',
      'Revert unauthorized changes back to True and confirm approver lists remain intact.',
      'Query Message Trace scoped to the group address during the exposed window.',
      'Purge any mass phishing emails delivered via the group and review acting admin session logs.'
    ],
    verificationChecklist: [
      'Broad internal groups confirmed RequireSenderAuthenticationEnabled=True.',
      'Moderation and approved sender lists restored and tested.',
      'External spam/phish delivered during gap quarantined.'
    ],
    pitfalls: [
      'Dynamic distribution groups and Microsoft 365 Groups use separate cmdlets (Set-DynamicDistributionGroup, Set-UnifiedGroup) and require parallel coverage.'
    ],
    faqs: [
      { q: 'Does RequireSenderAuthenticationEnabled stop compromised internal users?', a: 'No, pair it with ModerationEnabled or AcceptMessagesOnlyFrom for high-impact broadcast lists.' },
      { q: 'Can attackers add themselves to BypassModeration instead?', a: 'Yes, which leaves ModerationEnabled appearing True in casual checks.' },
      { q: 'Is Set-DistributionGroup logged for Exchange Admin Center UI edits?', a: 'Yes, UI changes emit identical RecordType 1 Set-DistributionGroup records.' }
    ]
  },
  {
    slug: 'set-mailboxautoreplyconfiguration-bec-lures',
    layoutVariant: 'walkthrough',
    seoTitle: 'Auto-Reply OOO Lures Audit Guide',
    title: 'Detecting Out-of-Office BEC Lures via Set-MailboxAutoReplyConfiguration',
    description: 'Spot attackers abusing Exchange auto-reply settings via Set-MailboxAutoReplyConfiguration to broadcast fake payment instructions or phishing links.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-MailboxAutoReplyConfiguration BEC',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Set-MailboxAutoReplyConfiguration configures Exchange Online Automatic Replies (Out of Office messages). BEC attackers alter ExternalMessage or InternalMessage to redirect incoming vendor inquiries toward lookalike email addresses, advertise fake emergency bank accounts, or embed credential-harvesting links—turning every legitimate incoming email into an automated phishing responder without sending manual replies.',
    intro: [
      'Once an attacker leaves a compromised mailbox or fears detection inside Sent Items, an automated Out of Office message keeps working around the clock. Every partner asking about an invoice receives a polite reply pointing straight to the attacker’s external Gmail or lookalike domain.',
      'Auditing Set-MailboxAutoReplyConfiguration spots tampered auto-replies before partners act on fraudulent contact instructions.'
    ],
    deepDive: [
      'Recorded as ExchangeAdmin (RecordType 1), Set-MailboxAutoReplyConfiguration stores Identity, AutoReplyState (Enabled, Scheduled, Disabled), ExternalAudience (All, Known, None), InternalMessage, and ExternalMessage. Inspect HTML strings inside ExternalMessage for unfamiliar URLs, phone numbers, or replacement email addresses.'
    ],
    scenario: [
      'At 18:10 UTC, a hijacked session on ar.specialist@contoso-demo.invalid from 203.0.113.73 runs Set-MailboxAutoReplyConfiguration setting AutoReplyState="Enabled", ExternalAudience="All", and ExternalMessage telling vendors to email "billing-temp@external-demo.invalid" while systems undergo maintenance.'
    ],
    fieldTable: [
      ['Parameters.AutoReplyState', 'OOO activation state', 'Enabled unexpectedly without calendar PTO'],
      ['Parameters.ExternalAudience', 'Who receives external reply', 'Set to All exposing every inbound sender'],
      ['Parameters.ExternalMessage', 'HTML body sent externally', 'Contains external email, phone, URL, or bank notice'],
      ['Parameters.InternalMessage', 'HTML body sent internally', 'Contains credential-reset or doc-share lure'],
      ['ClientIP', 'Source IP configuring OOO', 'Foreign IP diverging from employee location']
    ],
    comparisonTitle: 'Genuine Vacation OOO vs. Weaponized Auto-Reply',
    comparisonHeaders: ['Feature', 'Normal Vacation Message', 'BEC Auto-Reply Lure'],
    comparisonRows: [
      ['Calendar Alignment', 'Matches approved PTO dates', 'Enabled abruptly with no leave scheduled'],
      ['Redirect Contact', 'Known corporate colleague domain', 'External webmail or lookalike domain'],
      ['Urgency / Content', 'Standard return date', 'Mentions bank maintenance, urgent link, or PIN']
    ],
    jsonTitle: 'Set-MailboxAutoReplyConfiguration External Redirect Lure',
    jsonSample: '{\n  "CreationTime": "2026-12-08T18:10:04Z",\n  "Operation": "Set-MailboxAutoReplyConfiguration",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "ar.specialist@contoso-demo.invalid",\n  "ClientIP": "203.0.113.73:50144",\n  "Parameters": [\n    { "Name": "Identity", "Value": "ar.specialist@contoso-demo.invalid" },\n    { "Name": "AutoReplyState", "Value": "Enabled" },\n    { "Name": "ExternalAudience", "Value": "All" },\n    { "Name": "ExternalMessage", "Value": "Please send wire inquiries to billing-temp@external-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Auto-replies bypass manual Sent Items inspection, making ExternalMessage text parsing vital during BEC containment.'
    ],
    commandTitle: 'Audit Auto-Replies for External Redirects and URLs',
    commandSample: 'OfficeActivity\n| where Operation == "Set-MailboxAutoReplyConfiguration"\n| where Parameters has_any ("http", "wire", "bank", "invoice", "gmail", "ExternalAudience")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-MailboxAutoReplyConfiguration -Identity "ar.specialist@contoso-demo.invalid" | Format-List AutoReplyState, ExternalAudience, ExternalMessage',
    commandOutputTitle: 'Live Auto-Reply Check Output',
    commandOutputSample: 'AutoReplyState   : Enabled\nExternalAudience : All\nExternalMessage  : Please send wire inquiries to billing-temp@external-demo.invalid',
    triageSteps: [
      'Inspect Set-MailboxAutoReplyConfiguration events for compromised users and tenant-wide URL/domain keywords.',
      'Check live auto-reply text via Get-MailboxAutoReplyConfiguration before disabling it.',
      'Reset AutoReplyState to Disabled and clear malicious InternalMessage/ExternalMessage bodies.',
      'Notify external senders who emailed the victim during the OOO active window.'
    ],
    verificationChecklist: [
      'Malicious auto-reply disabled and body text wiped clean.',
      'All inbound senders during exposure identified via Message Trace.',
      'User sessions revoked and inbox rules checked for parallel tampering.'
    ],
    pitfalls: [
      'Attackers also turn OOO messages on briefly as distraction cover—always check companion inbox rules and Send logs.'
    ],
    faqs: [
      { q: 'Does an OOO reply appear in Sent Items?', a: 'No, automatic replies do not save copies in Sent Items, so Message Trace and UAL config events are essential.' },
      { q: 'Can attackers hide an OOO lure only for external contacts?', a: 'Yes, setting InternalMessage normal while placing fraud text inside ExternalMessage hides it from coworkers.' },
      { q: 'Does ExternalAudience=All reply to external spam?', a: 'Exchange suppresses most bulk loops, though legitimate external vendors receive the lure immediately.' }
    ]
  },
  {
    slug: 'new-journalrule-stealth-exfiltration-ual',
    layoutVariant: 'playbook',
    seoTitle: 'New-JournalRule Stealth Exfiltration Guide',
    title: 'Detecting Stealth Email Exfiltration via New-JournalRule in Exchange UAL',
    description: 'Catch threat actors cloning every corporate email off-tenant with New-JournalRule and JournalEmailAddress inside Microsoft Purview audit logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-JournalRule stealth exfiltration',
    mitreId: 'T1020',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'New-JournalRule configures Exchange Online journaling to copy all matching internal, external, or global email traffic into a designated JournalEmailAddress—including full headers and BCC recipients. In the hands of a compromised Exchange Administrator, a single Global journal rule exfiltrates every corporate message continuously while staying completely invisible to user mailboxes and transport-rule reviews.',
    intro: [
      'Security analysts habitually check Get-InboxRule and Get-TransportRule during breach containment, yet Exchange journaling operates in its own distinct pipeline. A single rogue journal rule silently archives the entire organization to an attacker inbox.',
      'Alerting on New-JournalRule and Set-JournalRule guarantees complete visibility across hidden tenant-wide collection mechanisms.'
    ],
    deepDive: [
      'Recorded under ExchangeAdmin (RecordType 1), New-JournalRule logs Name, JournalEmailAddress, Scope (Global, Internal, External), Recipient (if scoped narrowly), and Enabled. Notice that journaling captures full message envelopes—revealing hidden BCC lists normally stripped during standard forwarding.'
    ],
    scenario: [
      'At 01:12 UTC, compromised admin acct.adm@contoso-demo.invalid connects from 198.51.100.211 and invokes New-JournalRule named "Compliance-Mirror", setting Scope="Global" and JournalEmailAddress="archive@demo-mirror.invalid"—siphoning every inbound and outbound tenant email for 48 hours.'
    ],
    fieldTable: [
      ['Parameters.Name', 'Journal rule label', 'Fake compliance names like "Mirror" or "SEC-Backup"'],
      ['Parameters.JournalEmailAddress', 'Destination journaling mailbox', 'External domain or unapproved drop inbox'],
      ['Parameters.Scope', 'Traffic breadth captured', 'Global captures both internal and external mail'],
      ['Parameters.Recipient', 'Targeted mailbox or group', 'CFO, legal, or M&A group scoped silently'],
      ['Parameters.Enabled', 'Activation state', 'True immediately initiates cloning']
    ],
    comparisonTitle: 'Transport BlindCopyTo vs. Exchange Journal Rule',
    comparisonHeaders: ['Dimension', 'Transport Rule (BCC)', 'Journal Rule'],
    comparisonRows: [
      ['Cmdlet Inspected', 'Get-TransportRule', 'Get-JournalRule'],
      ['Envelope Detail', 'Standard message copy', 'Full journal envelope including BCC metadata'],
      ['SOC Blind Spot', 'Commonly monitored in AV-008', 'Frequently omitted from standard checklists']
    ],
    jsonTitle: 'New-JournalRule Global Exfiltration Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-08T01:12:48Z",\n  "Operation": "New-JournalRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "acct.adm@contoso-demo.invalid",\n  "ClientIP": "198.51.100.211:62011",\n  "Parameters": [\n    { "Name": "Name", "Value": "Compliance-Mirror" },\n    { "Name": "Scope", "Value": "Global" },\n    { "Name": "JournalEmailAddress", "Value": "archive@demo-mirror.invalid" },\n    { "Name": "Enabled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'A Global scope journal rule directed off-tenant represents a critical data breach—immediately isolate the rule and compute total volume routed to JournalEmailAddress.'
    ],
    commandTitle: 'Detect and Remove Unauthorized Exchange Journal Rules',
    commandSample: 'OfficeActivity\n| where Operation in ("New-JournalRule", "Set-JournalRule", "Enable-JournalRule")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-JournalRule | Format-List Name, Enabled, Scope, Recipient, JournalEmailAddress\n# Remove rogue rule after export:\nRemove-JournalRule -Identity "Compliance-Mirror" -Confirm:$false',
    commandOutputTitle: 'Live Journal Rule Audit Output',
    commandOutputSample: 'Name                : Compliance-Mirror\nEnabled             : True\nScope               : Global\nJournalEmailAddress : archive@demo-mirror.invalid',
    triageSteps: [
      'Alert immediately on every New-JournalRule, Set-JournalRule, and Enable-JournalRule invocation.',
      'Validate JournalEmailAddress against legal/compliance approved archiving vendors.',
      'Export configuration JSON, then disable and delete unauthorized journal rules immediately.',
      'Engage legal/privacy teams using Message Trace totals to quantify exfiltrated traffic.'
    ],
    verificationChecklist: [
      'All live journal rules confirmed authorized with Legal/Compliance.',
      'Rogue JournalEmailAddress traced for exact message counts.',
      'Compromised admin credentials revoked and MFA re-enrolled.'
    ],
    pitfalls: [
      'Remember to also audit Get-TransportConfig -JournalingReportNdrTo so attackers cannot divert bounce reports containing clues.'
    ],
    faqs: [
      { q: 'Does Exchange Online allow journaling to external domains?', a: 'Yes, an Exchange Admin can configure an external SMTP journaling address unless blocked via RBAC controls.' },
      { q: 'Are journal rules shown in Get-TransportRule?', a: 'No, journaling uses completely separate Get-JournalRule cmdlets and storage.' },
      { q: 'How noisy is alerting on New-JournalRule?', a: 'Extremely low noise; enterprises rarely alter journaling rules outside compliance onboarding.' }
    ]
  },
  {
    slug: 'set-remotedomain-auto-forwarding-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Set-RemoteDomain Auto-Forwarding Audit Guide',
    title: 'Monitoring External Mail Controls via Set-RemoteDomain in Exchange Logs',
    description: 'Catch threat actors re-enabling AutoForwardEnabled or AutoReplyEnabled globally using Set-RemoteDomain in Purview Unified Audit Logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-RemoteDomain auto-forwarding audit',
    mitreId: 'T1114',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Set-RemoteDomain controls outbound message formatting, automatic forwarding, and out-of-office behavior sent to external domains (including the wildcard Default domain "*"). Even when outbound spam policies block forwarding, attackers flip AutoForwardEnabled to True—or carve a New-RemoteDomain matching an attacker drop domain—to weaken tenant egress guardrails.',
    intro: [
      'Defense-in-depth stops auto-forwarding at two layers: the Outbound Spam Filter Policy and Remote Domain settings. Attackers pursuing persistent mail collection test and toggle both layers whenever admin access permits.',
      'Auditing Set-RemoteDomain and New-RemoteDomain protects the wildcard "*" boundary and flags targeted domain exceptions instantly.'
    ],
    deepDive: [
      'Emitted under RecordType 1 (ExchangeAdmin), Set-RemoteDomain tracks Identity, DomainName, AutoForwardEnabled, AutoReplyEnabled, AllowedOOFType, and NDRDiagnosticInfoEnabled. Disabling NDRDiagnosticInfoEnabled isn’t common for theft, whereas enabling AutoForwardEnabled for a specific drop domain is a classic selective exfil exception.'
    ],
    scenario: [
      'Compromised admin account ops.mail@contoso-demo.invalid from 192.0.2.104 runs Set-RemoteDomain on "Default" setting AutoForwardEnabled=True and AllowedOOFType="External", lifting legacy remote-domain forwarding restrictions tenant-wide.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Remote domain rule altered', 'Default ("*") or targeted external domain'],
      ['Parameters.AutoForwardEnabled', 'Permits auto-forwarding externally', 'Flipped from False to True'],
      ['Parameters.AutoReplyEnabled', 'Controls automatic replies externally', 'Enabled contrary to corporate baseline'],
      ['Parameters.AllowedOOFType', 'Type of OOO sent externally', 'Changed from None to External or ExternalLegacy'],
      ['Parameters.DomainName', 'External domain pattern', 'Wildcard "*" or attacker drop domain']
    ],
    comparisonTitle: 'Remote Domain Hardening vs. Weakened Exception',
    comparisonHeaders: ['Setting', 'Secure Default', 'Weakened State'],
    comparisonRows: [
      ['AutoForwardEnabled', 'False', 'True on "*" or specific domain'],
      ['AutoReplyEnabled', 'Scoped per policy', 'Enabled unexpectedly for BEC lures'],
      ['Custom Remote Domains', 'Approved partner domains only', 'Unknown newly created external domain']
    ],
    jsonTitle: 'Set-RemoteDomain Enabling Auto-Forwarding',
    jsonSample: '{\n  "CreationTime": "2026-12-09T10:33:52Z",\n  "Operation": "Set-RemoteDomain",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "ops.mail@contoso-demo.invalid",\n  "ClientIP": "192.0.2.104:55120",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Default" },\n    { "Name": "AutoForwardEnabled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Flipping AutoForwardEnabled=True relaxes Exchange’s domain-level gate—check Set-HostedOutboundSpamFilterPolicy right beside it to verify whether full egress opened.'
    ],
    commandTitle: 'Audit Remote Domain Changes and Current Posture',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-RemoteDomain", "New-RemoteDomain")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-RemoteDomain | Format-Table Name, DomainName, AutoForwardEnabled, AutoReplyEnabled, AllowedOOFType -AutoSize',
    commandOutputTitle: 'Live Remote Domain Configuration Output',
    commandOutputSample: 'Name     DomainName  AutoForwardEnabled  AutoReplyEnabled  AllowedOOFType\n----     ----------  ------------------  ----------------  --------------\nDefault  *                         True              True  External',
    triageSteps: [
      'Inspect every Set-RemoteDomain and New-RemoteDomain event modifying forwarding or OOF controls.',
      'Cross-check Set-HostedOutboundSpamFilterPolicy for parallel AutoForwardingMode edits.',
      'Revert unauthorized AutoForwardEnabled flags back to False and delete rogue remote domains.',
      'Sweep mailbox inbox rules and ForwardingSmtpAddress entries for active external targets.'
    ],
    verificationChecklist: [
      'Default remote domain confirmed AutoForwardEnabled=False.',
      'No rogue domain-specific remote domain exceptions remain.',
      'Outbound Message Trace clear of unauthorized auto-forwards.'
    ],
    pitfalls: [
      'Remember that both Outbound Spam Filter Policy AND Remote Domain must allow forwarding for SMTP forwarding to succeed—check both during containment.'
    ],
    faqs: [
      { q: 'Does RemoteDomain block manual user forwards?', a: 'No, it restricts automatic forwarding only, keeping normal employee communication intact.' },
      { q: 'Why create a New-RemoteDomain instead of editing Default?', a: 'Targeting one external domain leaves Default looking secure during quick audits.' },
      { q: 'Is Set-RemoteDomain logged in Purview UAL?', a: 'Yes, under RecordType 1 (ExchangeAdmin) for both portal and PowerShell updates.' }
    ]
  },
  {
    slug: 'add-rolegroupmember-exchange-rbac-escalation',
    layoutVariant: 'playbook',
    seoTitle: 'Add-RoleGroupMember Exchange RBAC Escalation',
    title: 'Detecting Exchange RBAC Escalation via Add-RoleGroupMember in UAL',
    description: 'Catch stealth privilege escalation inside Exchange Online using Add-RoleGroupMember for Discovery Management, Organization Management, or Help Desk.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Add-RoleGroupMember Exchange RBAC',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Add-RoleGroupMember adds users or service principals to built-in or custom Exchange Online RBAC role groups. Attackers bypass Entra ID Global Administrator alerts by escalating inside Exchange directly—joining Organization Management, Discovery Management, or Recipient Management to read any tenant mailbox, export PSTs via eDiscovery, or alter mail-flow routing.',
    intro: [
      'SOC teams monitor Entra ID "Add member to role" relentlessly under AV-011, yet Exchange Online maintains its own parallel RBAC plane. Adding an account to Organization Management or Discovery Management grants sweeping email powers without ever updating Entra’s privileged role blade.',
      'Hunting Add-RoleGroupMember closes this dangerous privilege-escalation gap between Entra and Exchange.'
    ],
    deepDive: [
      'Emitted under RecordType 1 (ExchangeAdmin), Add-RoleGroupMember logs Identity (role group name), Member, and BypassSecurityGroupManagerCheck. Adding a standard user to Discovery Management grants Compliance Search capabilities over every mailbox inside the tenant.'
    ],
    scenario: [
      'An attacker holding an Exchange Admin session from 203.0.113.191 adds low-privilege account "analyst.temp@contoso-demo.invalid" to "Discovery Management" via Add-RoleGroupMember, bypassing Entra PIM alerts while preparing silent tenant-wide eDiscovery keyword searches.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Exchange RBAC role group name', 'Organization Management, Discovery Management, View-Only'],
      ['Parameters.Member', 'Account granted RBAC power', 'Non-IT employee, service account, or guest'],
      ['BypassSecurityGroupManagerCheck', 'Overrides manager restriction', 'True during unauthorized escalation'],
      ['UserId', 'Admin executing elevation', 'Compromised privileged Exchange account'],
      ['ClientIP', 'Originating session IP', 'Anomalous geolocation or hosting provider']
    ],
    comparisonTitle: 'Entra ID Role Escalation vs. Exchange RBAC Escalation',
    comparisonHeaders: ['Plane', 'Audit Event', 'Typical Stealth Risk'],
    comparisonRows: [
      ['Entra ID RBAC', 'Add member to role (AuditLogs)', 'Heavily monitored by IAM/PIM teams'],
      ['Exchange Role Groups', 'Add-RoleGroupMember (UAL)', 'Often overlooked outside Entra alerts'],
      ['Direct Role Assignment', 'New-ManagementRoleAssignment', 'Even quieter—no group membership change']
    ],
    jsonTitle: 'Add-RoleGroupMember Escalation to Discovery Management',
    jsonSample: '{\n  "CreationTime": "2026-12-09T23:17:04Z",\n  "Operation": "Add-RoleGroupMember",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.ops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.191:57103",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Discovery Management" },\n    { "Name": "Member", "Value": "analyst.temp@contoso-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Granting Discovery Management unlocks enterprise-wide mailbox search without touching mailbox ACLs or generating typical inbox-rule alerts.'
    ],
    commandTitle: 'Audit Exchange Role Group Additions and Live Members',
    commandSample: 'OfficeActivity\n| where Operation == "Add-RoleGroupMember"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-RoleGroupMember -Identity "Organization Management" | Format-Table Name, PrimarySmtpAddress, RecipientType\nGet-RoleGroupMember -Identity "Discovery Management" | Format-Table Name, PrimarySmtpAddress',
    commandOutputTitle: 'Live Discovery Management Roster',
    commandOutputSample: 'Name          PrimarySmtpAddress\n----          ------------------\nlegal.edisc   legal.edisc@contoso-demo.invalid\nanalyst.temp  analyst.temp@contoso-demo.invalid',
    triageSteps: [
      'Alert on every Add-RoleGroupMember targeting Organization Management, Discovery Management, or Recipient Management.',
      'Check Entra SigninLogs and PIM activations for the acting UserId.',
      'Remove rogue members via Remove-RoleGroupMember and revoke active tokens on both accounts.',
      'Audit New-ComplianceSearch, MailItemsAccessed, and transport rules created by the escalated member.'
    ],
    verificationChecklist: [
      'All high-impact Exchange role groups reconciled with authorized admin roster.',
      'Unauthorized member removed and audited for eDiscovery/mail-flow actions.',
      'New-ManagementRoleAssignment checked for parallel direct role grants.'
    ],
    pitfalls: [
      'Custom role groups created with New-RoleGroup can carry dangerous Mail Recipients or Transport Rules roles under harmless-sounding labels like "Report-Readers".'
    ],
    faqs: [
      { q: 'Does Entra PIM govern Exchange Role Groups?', a: 'Entra PIM governs Entra directory roles; Exchange-only role groups require separate governance and auditing.' },
      { q: 'Why is Discovery Management targeted in BEC?', a: 'It lets attackers search every mailbox silently for wires, passwords, and contracts.' },
      { q: 'Should I check Remove-RoleGroupMember too?', a: 'Yes, short-lived Add/Remove pairs indicate hit-and-run privilege abuse.' }
    ]
  },
  {
    slug: 'new-managementroleassignment-exchange-ual',
    layoutVariant: 'hunting',
    seoTitle: 'New-ManagementRoleAssignment Audit Hunting',
    title: 'Hunting Hidden RBAC Grants via New-ManagementRoleAssignment in UAL',
    description: 'Detect direct Exchange Online role assignments and custom scopes created via New-ManagementRoleAssignment—including ApplicationImpersonation.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'New-ManagementRoleAssignment audit',
    mitreId: 'T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'New-ManagementRoleAssignment grants an Exchange management role directly to a user, group, or service principal—completely bypassing role-group membership lists. Attackers exploit it to bind Mailbox Search, Mail Recipients, or ApplicationImpersonation (legacy/scoped) permissions under custom write scopes, establishing durable Exchange persistence invisible to standard Entra role reviews and Get-RoleGroupMember sweeps.',
    intro: [
      'Even teams that audit Organization Management rosters monthly frequently miss direct role assignments. By binding a management role straight onto a user or app service principal, attackers dodge every group-membership alert.',
      'Monitoring New-ManagementRoleAssignment catches surgical Exchange RBAC persistence immediately.'
    ],
    deepDive: [
      'Emitted under ExchangeAdmin (RecordType 1), New-ManagementRoleAssignment records Role, User or App/SecurityGroup, CustomRecipientWriteScope, and Name. Pay acute attention to roles like ApplicationImpersonation, Mailbox Import Export, Mailbox Search, Transport Rules, and Audit Logs—especially when scoped to service principals or unprivileged users.'
    ],
    scenario: [
      'A compromised admin at 198.51.100.244 calls New-ManagementRoleAssignment binding the "Mailbox Import Export" role directly to user "qa.sync@contoso-demo.invalid", granting hidden export privileges without changing any Entra role or Exchange role group.'
    ],
    fieldTable: [
      ['Parameters.Role', 'Exchange role assigned directly', 'Mailbox Search, Import Export, Transport Rules, Mail Recipients'],
      ['Parameters.User / App', 'Principal receiving the role', 'Standard user, guest, or unfamiliar service principal'],
      ['CustomRecipientWriteScope', 'Restricts target mailbox scope', 'Scoped tightly to Executive or Finance OU/list'],
      ['Parameters.Name', 'Assignment identifier', 'Generic labels mimicking built-in tasks'],
      ['ClientIP', 'Originating admin IP', 'Foreign ASN or unexpected automation host']
    ],
    comparisonTitle: 'Group Membership vs. Direct Management Role Assignment',
    comparisonHeaders: ['Method', 'Audit Cmdlet', 'Detection Difficulty'],
    comparisonRows: [
      ['Add-RoleGroupMember', 'Get-RoleGroupMember', 'Moderate—group changes stand out'],
      ['New-ManagementRoleAssignment', 'Get-ManagementRoleAssignment', 'Higher—bypasses group membership lists'],
      ['Service Principal RBAC', 'Get-ManagementRoleAssignment -App', 'High—silently empowers app-only APIs']
    ],
    jsonTitle: 'Direct New-ManagementRoleAssignment Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-10T06:41:28Z",\n  "Operation": "New-ManagementRoleAssignment",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exch.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.244:53902",\n  "Parameters": [\n    { "Name": "Name", "Value": "Sync-Helper-Export" },\n    { "Name": "Role", "Value": "Mailbox Import Export" },\n    { "Name": "User", "Value": "qa.sync@contoso-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Direct role assignments persist cleanly outside Entra PIM and survive simple role-group audits unless Get-ManagementRoleAssignment is reviewed directly.'
    ],
    commandTitle: 'Hunt Direct Role Assignments and App RBAC Scopes',
    commandSample: 'OfficeActivity\n| where Operation in ("New-ManagementRoleAssignment", "Set-ManagementRoleAssignment")\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-ManagementRoleAssignment -Role "Mailbox Import Export" | Format-Table Name, Role, RoleAssigneeName, CustomRecipientWriteScope',
    commandOutputTitle: 'Live Direct Assignment Inspection',
    commandOutputSample: 'Name                Role                   RoleAssigneeName  CustomRecipientWriteScope\n----                ----                   ----------------  -------------------------\nSync-Helper-Export  Mailbox Import Export  qa.sync',
    triageSteps: [
      'Inspect every New-ManagementRoleAssignment event assigning sensitive mail, export, search, or audit roles.',
      'Check Get-ManagementRoleAssignment for assignments bound to non-group users or service principals.',
      'Remove rogue assignments via Remove-ManagementRoleAssignment and check linked app registrations (AV-005).',
      'Audit all Exchange admin or mailbox reads initiated by the assignee since assignment time.'
    ],
    verificationChecklist: [
      'Direct user and service-principal role assignments fully baselined.',
      'No rogue Mailbox Search, Import Export, or Transport Rules assignments remain.',
      'Related RBAC for Applications scopes reviewed for excess access.'
    ],
    pitfalls: [
      'RBAC for Applications in Exchange Online lets service principals access mailboxes without broad Entra Graph permissions—always review app-scoped assignments too.'
    ],
    faqs: [
      { q: 'Is ApplicationImpersonation still allowed in Exchange Online?', a: 'Microsoft deprecated ApplicationImpersonation for EWS; however, legacy configurations and modern RBAC for Apps still demand strict auditing.' },
      { q: 'Do direct assignments show up inside Entra Admin Center?', a: 'No, Exchange Online management role assignments are managed and viewed separately via Exchange PowerShell/EAC.' },
      { q: 'Can attackers hide assignments with narrow write scopes?', a: 'Yes, CustomRecipientWriteScope limits the target list to specific VIPs while keeping blast radius subtle.' }
    ]
  },
  {
    slug: 'set-mailboxjunkemailconfiguration-safelist-bec',
    layoutVariant: 'reference',
    seoTitle: 'Mailbox Junk Safelist Abuse Audit Guide',
    title: 'Detecting Phishing Safelist Abuse via Set-MailboxJunkEmailConfiguration',
    description: 'Hunt attacker edits to user Safe Senders and Blocked Senders via Set-MailboxJunkEmailConfiguration to guarantee BEC lure delivery or mute alerts.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-MailboxJunkEmailConfiguration BEC',
    mitreId: 'T1562',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'Set-MailboxJunkEmailConfiguration modifies per-mailbox Safe Senders and Blocked Senders lists in Exchange Online. Threat actors add lookalike vendor domains into TrustedSendersAndDomains so phishing replies bypass Junk filtering straight into the Inbox, or insert security-team and bank-alert addresses into BlockedSendersAndDomains to silence fraud warnings without deploying a visible inbox rule.',
    intro: [
      'Not every attacker relies on MoveToFolder or DeleteMessage inbox rules to silence bank alerts. Dropping a bank’s notification address into a victim’s Blocked Senders list sends warnings straight to Junk quietly with zero inbox rule entries.',
      'Conversely, adding a spoofed domain to TrustedSendersAndDomains guarantees BEC lures skip spam checks on repeat threads.'
    ],
    deepDive: [
      'Logged as ExchangeAdmin (RecordType 1), Set-MailboxJunkEmailConfiguration captures Identity, Enabled, TrustedSendersAndDomains, and BlockedSendersAndDomains. Also watch Mailbox Junk modifications triggered via OWA or Outlook, which sync server-side safe lists silently.'
    ],
    scenario: [
      'Inside a replayed session from 192.0.2.180, an attacker modifies Set-MailboxJunkEmailConfiguration on controller@contoso-demo.invalid, placing "alerts@demo-bank.invalid" inside BlockedSendersAndDomains while adding "vendor-pay-demo.invalid" to TrustedSendersAndDomains.'
    ],
    fieldTable: [
      ['Parameters.Identity', 'Mailbox junk settings modified', 'Finance, AP, HR, or executive mailbox'],
      ['TrustedSendersAndDomains', 'Per-user allow list entries', 'Lookalike supplier or phishing domain added'],
      ['BlockedSendersAndDomains', 'Per-user block list entries', 'Bank alert, IT security, or real vendor added'],
      ['Parameters.Enabled', 'Junk mail rule master switch', 'Flipped False to disable junk filtering'],
      ['Parameters.TrustedListsOnly', 'Strict allow-list mode', 'Set True isolating victim from normal alerts']
    ],
    comparisonTitle: 'Inbox Rule Suppression vs. Junk Block List Abuse',
    comparisonHeaders: ['Technique', 'Where Mail Goes', 'Audit Detection Point'],
    comparisonRows: [
      ['New-InboxRule', 'RSS Feeds / Deleted Items', 'AV-001 inbox rule logs'],
      ['BlockedSendersAndDomains', 'Junk Email folder', 'Set-MailboxJunkEmailConfiguration'],
      ['TrustedSendersAndDomains', 'Bypasses spam to Inbox', 'Set-MailboxJunkEmailConfiguration']
    ],
    jsonTitle: 'Set-MailboxJunkEmailConfiguration Safelist & Block Abuse',
    jsonSample: '{\n  "CreationTime": "2026-12-10T14:55:19Z",\n  "Operation": "Set-MailboxJunkEmailConfiguration",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "controller@contoso-demo.invalid",\n  "ClientIP": "192.0.2.180:52411",\n  "Parameters": [\n    { "Name": "Identity", "Value": "controller@contoso-demo.invalid" },\n    { "Name": "TrustedSendersAndDomains", "Value": "vendor-pay-demo.invalid" },\n    { "Name": "BlockedSendersAndDomains", "Value": "alerts@demo-bank.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'A single junk-configuration update simultaneously lets attacker lures bypass spam scoring and shunts real bank security alerts out of sight into Junk.'
    ],
    commandTitle: 'Audit Safe/Blocked Lists on Compromised Mailboxes',
    commandSample: 'OfficeActivity\n| where Operation == "Set-MailboxJunkEmailConfiguration"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-MailboxJunkEmailConfiguration -Identity "controller@contoso-demo.invalid" | Format-List Enabled, TrustedSendersAndDomains, BlockedSendersAndDomains',
    commandOutputTitle: 'Live Junk Config Inspection Output',
    commandOutputSample: 'Enabled                  : True\nTrustedSendersAndDomains : {vendor-pay-demo.invalid}\nBlockedSendersAndDomains : {alerts@demo-bank.invalid}',
    triageSteps: [
      'Check Get-MailboxJunkEmailConfiguration on every confirmed compromised BEC mailbox.',
      'Inspect TrustedSendersAndDomains for typo-squat domains and BlockedSendersAndDomains for banks or IT security.',
      'Remove rogue entries immediately and review Junk Email folder for buried fraud alerts.',
      'Remember Safe Senders only override standard spam—verify High Confidence Phish policies remain active.'
    ],
    verificationChecklist: [
      'Trusted and Blocked lists cleaned of attacker domains and alert senders.',
      'Junk Email folder inspected and legitimate alerts restored.',
      'Inbox rules and forwarding checked in parallel.'
    ],
    pitfalls: [
      'Forgetting to check Junk Email folder during BEC triage causes responders to miss real bank callbacks or vendor warnings sent while blocked.'
    ],
    faqs: [
      { q: 'Does TrustedSendersAndDomains override High Confidence Phish?', a: 'No, Microsoft Defender still blocks high-confidence phish and malware regardless of personal Safe Senders.' },
      { q: 'Can users block their own IT Security alert address?', a: 'Yes, an attacker controlling the user session can add internal or bank addresses to Blocked Senders.' },
      { q: 'Are Outlook desktop edits synced to Exchange?', a: 'Yes, Safe/Blocked lists sync to the mailbox configuration visible via Get-MailboxJunkEmailConfiguration.' }
    ]
  },
  {
    slug: 'set-mailboxauditbypassassociation-detection',
    layoutVariant: 'playbook',
    seoTitle: 'MailboxAuditBypassAssociation Blind Spot Guide',
    title: 'Detecting Audit Blind Spots via Set-MailboxAuditBypassAssociation',
    description: 'Catch threat actors blinding Exchange mailbox auditing on compromised admin or service accounts using Set-MailboxAuditBypassAssociation.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Set-MailboxAuditBypassAssociation detection',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Set-MailboxAuditBypassAssociation with AuditBypassEnabled set to True exempts a user or service account from generating mailbox audit logs whenever that identity accesses any mailbox across the organization. Attackers abuse it as a precision invisibility cloak—silencing Delegate or Admin reads on executive mailboxes without disabling auditing tenant-wide. AuditVane maps log tampering under AV-012.',
    intro: [
      'Flipping tenant-wide AuditDisabled=True triggers loud alarms immediately. Exempting one inconspicuous service account via Set-MailboxAuditBypassAssociation achieves nearly the same stealth across targeted executive mailboxes with far less visibility.',
      'While AuditBypassEnabled is True, Exchange omits mailbox access logs whenever that bypassed account opens, moves, or sends from another user’s inbox.'
    ],
    deepDive: [
      'Recorded under ExchangeAdmin (RecordType 1), Set-MailboxAuditBypassAssociation contains Identity and AuditBypassEnabled (True/False). Note the crucial direction: bypassing account A prevents logging actions performed *by* account A—even when targeting executive mailbox B.'
    ],
    scenario: [
      'At 04:05 UTC, hijacked admin svc.exch@contoso-demo.invalid connects from 198.51.100.67 and enables AuditBypassEnabled=True on "svc.report@contoso-demo.invalid". Ten minutes later, svc.report silently reads legal and CFO mailboxes with zero MailItemsAccessed footprints.'
    ],
    fieldTable: [
      ['Operation', 'Audit bypass toggle cmdlet', 'Set-MailboxAuditBypassAssociation outside legacy SIEM sync'],
      ['Parameters.Identity', 'Account exempted from logging', 'Admin, service, or recently modified mailbox'],
      ['Parameters.AuditBypassEnabled', 'Bypass switch state', 'Value True blinds forensic access logging'],
      ['UserId', 'Admin granting bypass', 'Unexpected actor outside compliance engineering'],
      ['ClientIP', 'Source IP executing command', 'Foreign IP or non-management workstation']
    ],
    comparisonTitle: 'AuditDisabled vs. MailboxAuditBypassAssociation',
    comparisonHeaders: ['Mechanism', 'Scope Blinded', 'Stealth Profile'],
    comparisonRows: [
      ['Set-OrganizationConfig -AuditDisabled', 'Entire tenant mailboxes', 'Loud—immediately noticed in health checks'],
      ['Set-Mailbox -AuditEnabled $false', 'Target victim mailbox only', 'Moderate—blocked under default auditing'],
      ['AuditBypassAssociation', 'Actions performed BY bypassed actor', 'Very high—silences cross-mailbox reads']
    ],
    jsonTitle: 'Set-MailboxAuditBypassAssociation Enabling Stealth Mode',
    jsonSample: '{\n  "CreationTime": "2026-12-11T04:05:19Z",\n  "Operation": "Set-MailboxAuditBypassAssociation",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "svc.exch@contoso-demo.invalid",\n  "ClientIP": "198.51.100.67:59011",\n  "Parameters": [\n    { "Name": "Identity", "Value": "svc.report@contoso-demo.invalid" },\n    { "Name": "AuditBypassEnabled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Because this cmdlet exempts the *actor* rather than the target mailbox, always audit every mailbox permission held by the bypassed identity.'
    ],
    commandTitle: 'Sweep All Audit-Bypassed Accounts in Exchange Online',
    commandSample: 'OfficeActivity\n| where Operation == "Set-MailboxAuditBypassAssociation"\n| project TimeGenerated, UserId, ClientIP, Parameters\n\nGet-MailboxAuditBypassAssociation -ResultSize Unlimited | Where-Object { $_.AuditBypassEnabled -eq $true } | Format-Table Name, AuditBypassEnabled',
    commandOutputTitle: 'Live Audit Bypass Sweep Output',
    commandOutputSample: 'Name        AuditBypassEnabled\n----        ------------------\nsvc.report                True',
    triageSteps: [
      'Alert on every Set-MailboxAuditBypassAssociation event setting AuditBypassEnabled=True.',
      'Enumerate every account currently carrying AuditBypassEnabled=True tenant-wide.',
      'Reset unauthorized entries back to False and revoke active sessions on bypassed accounts.',
      'Check Entra SigninLogs and Message Trace for activity during the unlogged gap window.'
    ],
    verificationChecklist: [
      'Live Get-MailboxAuditBypassAssociation sweep returns only documented approved accounts.',
      'Bypassed account sessions revoked and RBAC/FullAccess grants inspected.',
      'Forensic gap interval explicitly recorded in incident report.'
    ],
    pitfalls: [
      'MailItemsAccessed will NOT capture accesses by an AuditBypassEnabled=True account—always use SigninLogs to establish whether that account authenticated during the gap.'
    ],
    faqs: [
      { q: 'Does AuditBypassEnabled stop ExchangeAdmin cmdlet logging?', a: 'No, ExchangeAdmin cmdlets still record, though mailbox item accesses performed by the bypassed actor stop logging.' },
      { q: 'Are there legitimate reasons to use AuditBypassEnabled?', a: 'Rarely—mainly specific approved archival or migration service accounts under tight conditional access.' },
      { q: 'How quickly does reverting AuditBypassEnabled to False apply?', a: 'Changes take effect across Exchange auditing pipelines within minutes.' }
    ]
  },
  {
    slug: 'mailitemsaccessed-graph-vs-ews-signatures',
    layoutVariant: 'reference',
    seoTitle: 'MailItemsAccessed Graph vs EWS Signatures',
    title: 'Distinguishing Graph API vs. EWS Abuse in MailItemsAccessed Telemetry',
    description: 'Compare Microsoft Graph REST and Exchange Web Services (EWS) signatures inside MailItemsAccessed UAL records to pinpoint automated email exfiltration.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'MailItemsAccessed Graph vs EWS',
    mitreId: 'T1114',
    relatedRules: ['AV-005', 'AV-007'],
    readTime: '8 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'MailItemsAccessed (RecordType 50) logs both interactive and programmatic mailbox reads in Exchange Online. Distinguishing Microsoft Graph/REST scraping from EWS tooling relies on ClientInfoString, AppAccessContext.ClientAppId, MailAccessType (Bind vs. Sync), and ClientIPAddress. Automated theft typically produces sustained Bind bursts using non-interactive app tokens or unfamiliar client GUIDs flagged under AV-007.',
    intro: [
      'Modern BEC operators and illicit OAuth apps rarely click emails one by one in a browser. They call Microsoft Graph or legacy EWS APIs programmatically to harvest hundreds of invoice threads in seconds.',
      'Reading AppAccessContext and ClientInfoString side by side lets analysts distinguish legitimate Outlook/mobile sync from scripted cloud exfiltration.'
    ],
    deepDive: [
      'Inside RecordType 50 (ExchangeItemAggregated), Graph/REST calls emit ClientInfoString values containing "Client=REST" paired with ClientAppId GUIDs identifying the OAuth app (or delegated caller). EWS tools emit "Client=WebServices" and User-Agent details. Comparing MailAccessType=Bind (individual fetch) against Sync (folder download) clarifies exact extraction style.'
    ],
    scenario: [
      'Following a device-code phish, AuditVane flags AV-007 on legal@contoso-demo.invalid: 24 MailItemsAccessed Bind events within 12 minutes from 198.51.100.99 displaying ClientInfoString="Client=REST;Client=RESTSystem;;" and an unapproved AppAccessContext.ClientAppId matching an external OAuth app.'
    ],
    fieldTable: [
      ['OperationProperties.MailAccessType', 'Bind (single read) vs. Sync (folder)', 'Sync or heavy Bind bursts suggest exfiltration'],
      ['ClientInfoString', 'Client protocol stack string', 'Client=REST or Client=WebServices from VPS IP'],
      ['AppAccessContext.ClientAppId', 'OAuth application client GUID', 'Unrecognized app ID tied to AV-005 consent'],
      ['Folders[].FolderItems[].InternetMessageId', 'Exact messages touched', 'Enables precise data-breach scoping'],
      ['OperationProperties.IsThrottled', 'Indicates log throttling occurred', 'True signals massive read volume exceeding cap']
    ],
    comparisonTitle: 'Microsoft Graph/REST vs. EWS Signatures',
    comparisonHeaders: ['Telemetry Field', 'Graph / REST Signature', 'EWS Signature'],
    comparisonRows: [
      ['ClientInfoString', 'Client=REST;Client=RESTSystem;;', 'Client=WebServices;UserAgent=...'],
      ['App Attribution', 'AppAccessContext.ClientAppId populated', 'ClientAppId or EWS UserAgent string'],
      ['Common Abuse Vector', 'Illicit OAuth consent / stolen bearer token', 'Legacy scripts or app-impersonation tokens']
    ],
    jsonTitle: 'Graph API MailItemsAccessed AuditData Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-11T15:22:08Z",\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "Workload": "Exchange",\n  "UserId": "legal@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.99",\n  "ClientInfoString": "Client=REST;Client=RESTSystem;;",\n  "AppAccessContext": { "ClientAppId": "00000000-0000-0000-0000-000000000001" },\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Bind" },\n    { "Name": "IsThrottled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Cross-reference AppAccessContext.ClientAppId directly against Entra Enterprise Applications and SigninLogs to identify the exact OAuth app granted Mail.Read access.'
    ],
    commandTitle: 'Group MailItemsAccessed by Client Stack and AppId',
    commandSample: 'OfficeActivity\n| where Operation == "MailItemsAccessed"\n| summarize Events=count(), IPs=dcount(ClientIPAddress) by UserId, ClientInfoString, tostring(AppAccessContext)\n| sort by Events desc',
    commandOutputTitle: 'Sample KQL Aggregation Output',
    commandOutputSample: 'UserId                         ClientInfoString               Events  IPs\nlegal@contoso-demo.invalid     Client=REST;Client=RESTSystem;;     24    1',
    triageSteps: [
      'Pivot on AV-007 MailItemsAccessed hits sorted by ClientInfoString and ClientAppId.',
      'Separate Graph/REST from EWS signatures and check unknown GUIDs against Entra Enterprise Apps.',
      'Inspect Folders[].FolderItems to record exposed subjects or InternetMessageIds.',
      'Revoke rogue OAuth grants (AV-005), restrict EWS where unused, and reset compromised user sessions.'
    ],
    verificationChecklist: [
      'Unrecognized ClientAppId GUIDs investigated and revoked in Entra.',
      'Exact exposed message count scoped or throttling noted.',
      'User sessions and refresh tokens invalidated.'
    ],
    pitfalls: [
      'Microsoft suppresses duplicate MailItemsAccessed Bind logs briefly per item, yet throttled bursts can still hide exact read counts—check IsThrottled every time.'
    ],
    faqs: [
      { q: 'Does MailItemsAccessed require Microsoft 365 E5?', a: 'Basic MailItemsAccessed auditing is included broadly, though extended retention and advanced Purview features depend on licensing.' },
      { q: 'Is Client=REST always malicious?', a: 'No, Outlook Mobile and modern Microsoft apps also use REST; pivot on ClientIPAddress and AppId.' },
      { q: 'Which rule highlights MailItemsAccessed in AuditVane?', a: 'AuditVane rule AV-007 surfaces mailbox search and MailItemsAccessed recon events.' }
    ]
  },
  {
    slug: 'mailitemsaccessed-owa-vs-mobile-sync-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'MailItemsAccessed OWA vs Mobile Sync Analysis',
    title: 'Separating Attacker OWA Sessions from Mobile Sync in MailItemsAccessed',
    description: 'Differentiate interactive browser hijacks (OWA) from legitimate phone sync inside Exchange MailItemsAccessed logs to eliminate false positives.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'MailItemsAccessed OWA vs mobile sync',
    mitreId: 'T1114',
    relatedRules: ['AV-002', 'AV-007', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'During BEC triage, benign iOS or Android mobile sync can generate noisy MailItemsAccessed events alongside genuine attacker browsing. Separating them requires comparing ClientInfoString (Client=OWA vs. ActiveSync/OutlookMobile), MailAccessType (Bind vs. Sync), SessionId, and ClientIPAddress against Entra SigninLogs—isolating interactive browser sessions replayed from foreign IPs while filtering trusted corporate mobile endpoints.',
    intro: [
      'An executive’s phone pulling morning emails triggers Sync events continuously. If analysts lump mobile background traffic together with suspicious browser reads, scoping an AiTM cookie replay becomes slow and error-prone.',
      'Checking ClientInfoString alongside SessionId cleanly slices attacker OWA browsing away from ordinary phone activity.'
    ],
    deepDive: [
      'OWA sessions typically record Client=OWA (often paired with Action=ViaProxy) and Bind events as the attacker opens specific invoice or password emails. Mobile sync emits ActiveSync or OutlookMobile signatures carrying consistent device ASNs and MailAccessType=Sync operations.'
    ],
    scenario: [
      'CFO mailbox cfo@contoso-demo.invalid shows 140 MailItemsAccessed rows overnight. Filtering by ClientInfoString="Client=OWA" removes 128 routine mobile Sync hits and exposes 12 targeted Bind reads from 203.0.113.48 focused exclusively on banking and tax folders.'
    ],
    fieldTable: [
      ['ClientInfoString', 'Identifies OWA vs. mobile protocol', 'Client=OWA from unfamiliar proxy IP'],
      ['MailAccessType', 'Bind (item open) vs. Sync (folder)', 'Bind indicates deliberate selective reading'],
      ['SessionId', 'Correlates directly to Entra SigninLogs', 'Matches flagged AiTM or risky sign-in session'],
      ['ClientIPAddress', 'Source IP for access batch', 'Differs from employee mobile carrier IP'],
      ['Folders[].Path', 'Folders accessed during session', 'Targets Sent Items, Archive, or Finance folder']
    ],
    comparisonTitle: 'OWA Attacker Session vs. Legitimate Mobile Sync',
    comparisonHeaders: ['Signal', 'Compromised OWA Session', 'Normal Mobile Sync'],
    comparisonRows: [
      ['ClientInfoString', 'Client=OWA;Action=ViaProxy', 'Client=ActiveSync or OutlookMobile'],
      ['Access Pattern', 'Selective Bind on financial items', 'Periodic Sync polling Inbox'],
      ['ClientIP & ASN', 'Foreign VPS / proxy / Tor exit', 'Consistent domestic mobile carrier']
    ],
    jsonTitle: 'OWA Interactive Bind MailItemsAccessed Record',
    jsonSample: '{\n  "CreationTime": "2026-12-12T03:41:09Z",\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "Workload": "Exchange",\n  "UserId": "cfo@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.48",\n  "ClientInfoString": "Client=OWA;Action=ViaProxy",\n  "SessionId": "a1b2c3d4-0000-0000-0000-000000000009",\n  "OperationProperties": [{ "Name": "MailAccessType", "Value": "Bind" }]\n}',
    jsonWalkthrough: [
      'Linking SessionId back to Entra SigninLogs verifies whether the OWA read rode an MFA-protected corporate laptop or a stolen AiTM session cookie.'
    ],
    commandTitle: 'Split MailItemsAccessed by OWA vs Mobile in KQL',
    commandSample: 'OfficeActivity\n| where Operation == "MailItemsAccessed" and UserId == "cfo@contoso-demo.invalid"\n| extend ClientType = case(ClientInfoString has "OWA", "OWA", ClientInfoString has "ActiveSync", "ActiveSync", "Other/REST")\n| summarize AccessBatches=count(), IPs=make_set(ClientIPAddress) by ClientType, SessionId',
    commandOutputTitle: 'Sample KQL Client Separation Output',
    commandOutputSample: 'ClientType   AccessBatches  IPs\nOWA                     12  ["203.0.113.48"]\nActiveSync             128  ["198.51.100.5"]',
    triageSteps: [
      'Group MailItemsAccessed rows by ClientInfoString, SessionId, and ClientIPAddress inside AuditVane or KQL.',
      'Correlate every OWA SessionId directly against Entra SigninLogs for IP, device, and user-agent mismatches (AV-009).',
      'Inspect Folders[].FolderItems on confirmed attacker sessions for privacy/data-exposure scoping.',
      'Confirm ActiveSync devices in Entra/Exchange belong strictly to the real employee.'
    ],
    verificationChecklist: [
      'All attacker SessionIds separated from employee phone traffic.',
      'Exposed Bind items exported for legal/breach review.',
      'ActiveSync device partnerships audited for unknown devices.'
    ],
    pitfalls: [
      'Do not dismiss mobile Sync blindly—attackers with stolen passwords occasionally enroll rogue ActiveSync or IMAP clients, flagged by AV-002.'
    ],
    faqs: [
      { q: 'Does Client=OWA;Action=ViaProxy always mean an attacker proxy?', a: 'No, Exchange Online itself routes browser traffic internally via ViaProxy; judge risk by ClientIPAddress and SessionId.' },
      { q: 'Why does Bind matter more than Sync for targeted BEC?', a: 'Bind logs individual items opened or fetched, revealing exact threads the attacker cared about.' },
      { q: 'Can mobile Sync pull an entire folder silently?', a: 'Yes, an enrolled rogue device triggers Sync, so always verify device IDs alongside IP addresses.' }
    ]
  },
  {
    slug: 'mailitemsaccessed-isthrottled-gap-analysis',
    layoutVariant: 'reference',
    seoTitle: 'MailItemsAccessed IsThrottled Gap Analysis',
    title: 'Investigating MailItemsAccessed IsThrottled Log Gaps During BEC Scoping',
    description: 'Understand what OperationProperties.IsThrottled=True means in Exchange MailItemsAccessed logs and how to scope legal exposure safely.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'MailItemsAccessed IsThrottled analysis',
    mitreId: 'T1114',
    relatedRules: ['AV-007'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'When OperationProperties.IsThrottled equals True inside MailItemsAccessed, Exchange Online suppressed detailed Bind event logging for 24 hours because the mailbox exceeded Microsoft’s telemetry cap of roughly 1,000 Bind events in a rolling 24-hour window. Treat IsThrottled=True as a forensic completeness warning—assuming full-mailbox exposure rather than proving items remained unread.',
    intro: [
      'A dangerous reporting error during breach notification is telling legal counsel "only 1,000 emails were accessed" when MailItemsAccessed silently stopped recording Bind events after hitting Microsoft’s daily cap.',
      'Checking IsThrottled inside every MailItemsAccessed investigation prevents under-reporting mass mailbox theft caused by automated scrapers or illicit OAuth apps.'
    ],
    deepDive: [
      'Under RecordType 50 (ExchangeItemAggregated), OperationProperties carries IsThrottled (True/False). When triggered by sustained Bind requests—common during Graph API exfiltration—Exchange Online continues issuing Sync and other audit operations while halting granular Bind item lists for the remainder of the 24-hour window.'
    ],
    scenario: [
      'Legal requests an exact exposure list for payroll@contoso-demo.invalid after an OAuth app accessed mail from 198.51.100.132. AuditVane reveals IsThrottled="True" at 09:42 UTC, alerting responders that every email stored in the mailbox—not just the logged batch—must be evaluated for breach notification.'
    ],
    fieldTable: [
      ['OperationProperties.IsThrottled', 'Indicates Bind logging stopped', 'Value True signals volume cap exceeded'],
      ['OperationProperties.MailAccessType', 'Bind or Sync access mode', 'Sustained Bind hits trigger throttling'],
      ['ClientIPAddress', 'IP driving high-volume reads', 'External VPS or cloud proxy ASN'],
      ['AppAccessContext.ClientAppId', 'OAuth app driving bulk fetches', 'Unapproved API app with Mail.Read scope'],
      ['CreationTime', 'Timestamp throttling activated', 'Marks start of 24-hour granular blind spot']
    ],
    comparisonTitle: 'IsThrottled=False vs. IsThrottled=True Forensic Meaning',
    comparisonHeaders: ['Flag State', 'Log Completeness', 'Legal Scoping Posture'],
    comparisonRows: [
      ['IsThrottled = False', 'Granular Bind records intact', 'Scope exposed threads directly via InternetMessageId'],
      ['IsThrottled = True', 'Bind logging paused up to 24 hrs', 'Assume full-mailbox access for impacted timeframe'],
      ['Sync Events Present', 'Sync still records folder fetches', 'Indicates broad folder synchronization occurred']
    ],
    jsonTitle: 'MailItemsAccessed Payload Showing IsThrottled=True',
    jsonSample: '{\n  "CreationTime": "2026-12-12T09:42:55Z",\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "Workload": "Exchange",\n  "UserId": "payroll@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.132",\n  "ClientInfoString": "Client=REST;Client=RESTSystem;;",\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Bind" },\n    { "Name": "IsThrottled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Even a single IsThrottled=True record invalidates narrow message-count assumptions during that 24-hour period—flag it prominently for privacy and legal teams.'
    ],
    commandTitle: 'Detect Throttled MailItemsAccessed Events via KQL',
    commandSample: 'OfficeActivity\n| where Operation == "MailItemsAccessed"\n| where OperationProperties has "IsThrottled" and OperationProperties has "True"\n| project TimeGenerated, UserId, ClientIPAddress, ClientInfoString, OperationProperties\n| sort by TimeGenerated desc',
    commandOutputTitle: 'Sample Throttling Detection Output',
    commandOutputSample: 'TimeGenerated        UserId                         ClientIPAddress  ClientInfoString\n2026-12-12 09:42:55  payroll@contoso-demo.invalid   198.51.100.132   Client=REST;Client=RESTSystem;;',
    triageSteps: [
      'Scan all MailItemsAccessed rows for IsThrottled=True immediately after any compromised mailbox or OAuth incident.',
      'Document the exact 24-hour throttled window and notify legal/compliance leads.',
      'Pivot to Entra SigninLogs, AppAccessContext, and SearchQueryInitiatedExchange to gauge attacker intent.',
      'Revoke the offending token/app immediately to stop ongoing unlogged collection.'
    ],
    verificationChecklist: [
      'Every compromised mailbox explicitly checked for IsThrottled=True.',
      'Throttled mailboxes scoped conservatively as potentially full-mailbox exposed.',
      'Triggering OAuth app or attacker session permanently revoked.'
    ],
    pitfalls: [
      'Remember that IsThrottled=True does NOT confirm malware—backup agents or heavy eDiscovery clients can also trigger it, so always verify ClientAppId and ClientIPAddress.'
    ],
    faqs: [
      { q: 'Does IsThrottled stop Exchange from delivering email?', a: 'No, it pauses granular Bind audit telemetry only; mail flow and attacker API reads continue unobstructed.' },
      { q: 'Can admins disable MailItemsAccessed throttling?', a: 'No, the rolling 24-hour Bind threshold is platform-enforced by Microsoft.' },
      { q: 'Does AuditVane flag IsThrottled records?', a: 'AuditVane surfaces MailItemsAccessed under AV-007 so analysts can inspect OperationProperties inside the Event Inspector.' }
    ]
  },
  {
    slug: 'exchange-message-trace-ual-correlation-guide',
    layoutVariant: 'playbook',
    seoTitle: 'Message Trace & UAL Correlation Guide',
    title: 'Correlating Get-MessageTrace Results With Purview UAL Forensics Events',
    description: 'Link Exchange Message Trace delivery telemetry to UAL Send, InboxRule, and MailItemsAccessed logs using MessageId and timestamps cleanly.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Get-MessageTrace UAL correlation',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-007', 'AV-008'],
    readTime: '8 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Purview Unified Audit Logs prove who authenticated and interacted with a mailbox, whereas Exchange Message Trace proves every sender, recipient, FromIP, and delivery outcome across mail flow. Joining both datasets on InternetMessageId (called MessageId in Message Trace) builds an airtight chain from attacker sign-in through outbound phishing delivery or external forwarding.',
    intro: [
      'Investigating BEC purely inside UAL leaves one glaring blind spot: the Send operation rarely lists all recipients, and forwarding rules do not show whether auto-forwarded messages actually delivered off-tenant.',
      'Correlating Get-MessageTrace (or its successor Get-MessageTraceV2) directly with UAL closes that loop in minutes.'
    ],
    deepDive: [
      'Exchange UAL stores the RFC header identifier as Item.InternetMessageId (e.g., <abc@contoso-demo.invalid>). Message Trace indexes that identical value as MessageId alongside SenderAddress, RecipientAddress, FromIP, Status, and Received timestamps. Always convert timestamps to UTC before cross-joining CSV exports.'
    ],
    scenario: [
      'AuditVane flags a Send event from finance@contoso-demo.invalid (IP 192.0.2.74) at 10:12 UTC carrying InternetMessageId "<9041f@contoso-demo.invalid>". Running Get-MessageTrace against that exact MessageId exposes 14 external vendor recipients—three times more victims than initially reported.'
    ],
    fieldTable: [
      ['InternetMessageId / MessageId', 'Primary RFC correlation key', 'Exact 1:1 join between UAL and Message Trace'],
      ['SenderAddress / RecipientAddress', 'Envelope sender and receivers', 'Reveals complete phishing or exfil recipient list'],
      ['Status', 'Delivery outcome state', 'Delivered, Expanded, FilteredAsSpam, or Failed'],
      ['FromIP', 'Connecting SMTP relay IP', 'Distinguishes spoofed direct-send vs. authenticated'],
      ['Received (UTC)', 'Mail-flow ingestion timestamp', 'Lines up directly with UAL CreationTime']
    ],
    comparisonTitle: 'What UAL Shows vs. What Message Trace Proves',
    comparisonHeaders: ['Question', 'Purview UAL', 'Message Trace'],
    comparisonRows: [
      ['Which session sent the email?', 'Yes (UserId, SessionId, ClientIP)', 'No (envelope From only)'],
      ['Every recipient including BCC?', 'Usually omitted', 'Yes (one row per recipient)'],
      ['Did auto-forward actually leave?', 'Shows rule creation only', 'Yes (Delivered or Blocked status)']
    ],
    jsonTitle: 'UAL Send Metadata Ready for Message Trace Join',
    jsonSample: '{\n  "CreationTime": "2026-12-13T10:12:03Z",\n  "Operation": "Send",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "finance@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.74",\n  "Item": {\n    "Subject": "Updated Remittance Advice",\n    "InternetMessageId": "<9041f@contoso-demo.invalid>"\n  }\n}',
    jsonWalkthrough: [
      'Copy Item.InternetMessageId verbatim—including angle brackets—into your Message Trace query to enumerate every single recipient.'
    ],
    commandTitle: 'Trace Specific MessageId Across Exchange Online',
    commandSample: 'Connect-ExchangeOnline\nGet-MessageTrace -MessageId "<9041f@contoso-demo.invalid>" -StartDate "2026-12-12" -EndDate "2026-12-14" |\n  Select-Object Received, SenderAddress, RecipientAddress, Subject, Status, FromIP\n# Note: On tenants migrated to V2, run Get-MessageTraceV2 with matching parameters.',
    commandOutputTitle: 'Sample Message Trace Recipient Expansion',
    commandOutputSample: 'Received             SenderAddress                   RecipientAddress                Status\n2026-12-13 10:12:05  finance@contoso-demo.invalid    ap@vendor-one.invalid           Delivered\n2026-12-13 10:12:05  finance@contoso-demo.invalid    billing@vendor-two.invalid      Delivered',
    triageSteps: [
      'Export suspicious Send, SendAs, and MailItemsAccessed InternetMessageIds from AuditVane.',
      'Query Message Trace (or MessageTraceV2) covering the full compromise window in UTC.',
      'Check Status=Delivered vs. Failed/Quarantined to prioritize vendor warning calls.',
      'Verify whether any outbound messages auto-forwarded onward via external drop domains.'
    ],
    verificationChecklist: [
      'All InternetMessageIds from attacker Send events traced to final Status.',
      'Unique external recipient list handed to Legal/Comms for urgent callback notices.',
      'Timestamps normalized to UTC across both UAL and Message Trace exports.'
    ],
    pitfalls: [
      'Classic Get-MessageTrace covers 10 days synchronously; older incidents up to 90 days require historical trace jobs (Start-HistoricalSearch) or Defender EmailEvents.'
    ],
    faqs: [
      { q: 'Does Message Trace capture internal-to-internal emails?', a: 'Yes, Exchange Online Message Trace logs internal, inbound, and outbound traffic alike.' },
      { q: 'Should I keep angle brackets in MessageId?', a: 'Yes, Exchange Message Trace matches InternetMessageId cleanly with angle brackets included.' },
      { q: 'Is Get-MessageTrace being replaced?', a: 'Microsoft transitions tenants to Get-MessageTraceV2; verify cmdlet availability in your ExchangeOnlineManagement module.' }
    ]
  },
  {
    slug: 'exchange-messagetracedetail-hop-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'MessageTraceDetail Hop Forensics Guide',
    title: 'Using Get-MessageTraceDetail to Trace Hidden Rules, Drops & Mail Hops',
    description: 'Inspect step-by-step Exchange routing actions using Get-MessageTraceDetail to confirm transport rules, inbox-rule drops, and forwarding hops.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Get-MessageTraceDetail hop forensics',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'Get-MessageTraceDetail exposes the granular sequence of transport events executed on a single message—Receive, TransportRule, Redirect, Expand, Deliver, Fail, or Drop. When a vendor swears an invoice never arrived or a suspicious redirect occurred, inspecting Event, Action, Detail, and Data confirms exact rule GUIDs, connector hops, and spam-filter overrides inside Exchange Online.',
    intro: [
      'Summary Message Trace tells you a message ended up Delivered or Failed—rarely *why*. When a hidden transport rule redirects mail or a spam policy bypass lets phishing slide straight through, Get-MessageTraceDetail unveils the exact hop-by-hop execution path.',
      'Combining MessageTraceId with Event and Detail strings gives responders definitive proof of mail-flow manipulation.'
    ],
    deepDive: [
      'Pass MessageTraceId and RecipientAddress from Message Trace straight into Get-MessageTraceDetail (or Get-MessageTraceDetailV2). Transport-rule hits display the exact RuleId GUID inside Data, letting analysts pinpoint tampered rules even after display names changed.'
    ],
    scenario: [
      'A supplier asks why confirmation emails vanished despite Message Trace showing Status="Delivered" (FromIP 198.51.100.44). Running Get-MessageTraceDetail on sales@contoso-demo.invalid reveals Event="Drop" and Detail noting delivery redirection through transport rule GUID "f2a1...9c" before deleting the copy.'
    ],
    fieldTable: [
      ['Event', 'Routing pipeline stage name', 'Transport rule, Redirect, Drop, Fail, or Deliver'],
      ['Action', 'Pipeline decision taken', 'DeleteMessage, RedirectMessage, or BypassSpam'],
      ['Detail', 'Human-readable explanation', 'Names matched inbox/transport rule or connector'],
      ['Data', 'XML metadata for hop', 'Contains exact RuleId, SCL override, or NDR code'],
      ['MessageTraceId', 'Unique trace correlation GUID', 'Links summary trace row to detailed hops']
    ],
    comparisonTitle: 'Get-MessageTrace vs. Get-MessageTraceDetail',
    comparisonHeaders: ['Capability', 'Get-MessageTrace', 'Get-MessageTraceDetail'],
    comparisonRows: [
      ['Output Granularity', 'One summary row per recipient', 'Ordered sequence of every pipeline hop'],
      ['Shows Matched Rule GUID', 'No', 'Yes (inside Detail/Data fields)'],
      ['Shows Connector / Spam Actions', 'Summary Status only', 'Exact SCL, connector name, and policy hit']
    ],
    jsonTitle: 'Structured Hop Detail Example From Exchange Routing',
    jsonSample: '{\n  "MessageTraceId": "22a1b4c0-0000-0000-0000-000000000119",\n  "RecipientAddress": "sales@contoso-demo.invalid",\n  "Date": "2026-12-13T15:09:41Z",\n  "Event": "Transport rule",\n  "Action": "Redirect message",\n  "Detail": "Transport rule applied to message; redirected externally.",\n  "Data": "RuleId=f2a1c409-0000-0000-0000-00000000009c;SCL=-1"\n}',
    jsonWalkthrough: [
      'Notice the XML/key-value Data field confirms both the offending transport rule GUID and the SCL=-1 spam-filter bypass in a single hop record.'
    ],
    commandTitle: 'Pull Hop-by-Hop Routing Details in PowerShell',
    commandSample: '$t = Get-MessageTrace -RecipientAddress "sales@contoso-demo.invalid" -StartDate "2026-12-12" -EndDate "2026-12-14" | Select-Object -First 1\nGet-MessageTraceDetail -MessageTraceId $t.MessageTraceId -RecipientAddress $t.RecipientAddress |\n  Format-Table Date, Event, Action, Detail -Wrap',
    commandOutputTitle: 'Sample Hop-by-Hop Routing Table',
    commandOutputSample: 'Date                 Event           Action            Detail\n2026-12-13 15:09:40  Receive         Receive           Message received by server\n2026-12-13 15:09:41  Transport rule  Redirect message  Rule applied; redirected externally\n2026-12-13 15:09:42  Deliver         Deliver           Delivered to destination',
    triageSteps: [
      'Pull summary Message Trace first to gather MessageTraceId and RecipientAddress.',
      'Execute Get-MessageTraceDetail (or V2) to inspect every Event and Detail chronologically.',
      'Extract any RuleId GUID, connector name, or spam-bypass action inside Data.',
      'Cross-check matched rule IDs directly in Get-TransportRule and Purview UAL exports.'
    ],
    verificationChecklist: [
      'Exact routing anomaly (rule, connector, or filter bypass) verified by hop detail.',
      'Matched RuleId mapped back to originating New/Set-TransportRule audit entry.',
      'Final delivery path confirmed clean with a test email post-remediation.'
    ],
    pitfalls: [
      'Get-MessageTraceDetail returns errors if MessageTraceId and RecipientAddress do not match verbatim—always pass both from the exact summary trace object.'
    ],
    faqs: [
      { q: 'Does Get-MessageTraceDetail show inbox rule moves to RSS Feeds?', a: 'Usually no—inbox rule folder moves occur post-delivery and appear inside UAL Move/MoveToDeletedItems instead.' },
      { q: 'Can Get-MessageTraceDetail reveal SCL values?', a: 'Yes, spam-filter events and overrides often list SCL values inside Data.' },
      { q: 'How far back does synchronous Message Trace Detail reach?', a: 'Typically 10 days synchronously; use historical trace reports for older windows.' }
    ]
  },
  {
    slug: 'shared-mailbox-compromise-audit-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Shared Mailbox Compromise Audit Forensics',
    title: 'Investigating Shared Mailbox Compromise in Exchange Online Audit Logs',
    description: 'Trace unauthorized sign-ins, FullAccess/SendAs delegates, and stealth rules affecting shared AP, HR, and support mailboxes in Purview UAL.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'shared mailbox compromise audit',
    mitreId: 'T1078',
    relatedRules: ['AV-001', 'AV-008', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Shared mailboxes like invoices@ or support@ are prime BEC targets because multiple employees hold FullAccess/SendAs rights and their underlying Entra account is sometimes accidentally left enabled without MFA. Investigate shared mailbox breaches by auditing UserId vs. MailboxOwnerUPN, LogonType=2 delegate access, inbox rules, and whether direct interactive sign-ins remain enabled in Entra ID.',
    intro: [
      'Security teams routinely enforce strong MFA on executive accounts while forgetting that AP@ and billing@ shared mailboxes handle the exact same wire conversations. Attackers exploit either an unlocked shared-mailbox credential or a single compromised delegate.',
      'Reconstructing shared mailbox activity demands tracing every delegate identity touching MailboxOwnerUPN.'
    ],
    deepDive: [
      'Best practice disables direct sign-in on shared mailbox Entra accounts so all access flows through audited delegates (LogonType 2). Inside Purview UAL, MailboxOwnerUPN identifies the shared inbox while UserId reveals which employee account opened, deleted, or sent mail from it.'
    ],
    scenario: [
      'Attackers replay a session cookie belonging to junior clerk clerk.b@contoso-demo.invalid from 198.51.100.148, open shared mailbox ap@contoso-demo.invalid as a delegate (LogonType 2), plant a MoveToDeletedItems rule inside ap@, and hijack two open vendor invoices.'
    ],
    fieldTable: [
      ['MailboxOwnerUPN', 'Target shared mailbox address', 'ap@, billing@, payroll@, or support@ mailbox'],
      ['UserId', 'Delegate account acting on mailbox', 'Differs from MailboxOwnerUPN; pivot to SigninLogs'],
      ['LogonType', 'Access path classification', 'Value 2 (Delegate) vs. 0 (direct sign-in risk!)'],
      ['ClientIPAddress', 'Source IP of delegate session', 'Foreign proxy IP mismatched to clerk baseline'],
      ['Operation', 'Rule, delete, or send action', 'New-InboxRule, SendAs, or MoveToDeletedItems']
    ],
    comparisonTitle: 'Direct Shared Mailbox Login vs. Delegate Access',
    comparisonHeaders: ['Factor', 'Direct Login (LogonType 0)', 'Delegate Access (LogonType 2)'],
    comparisonRows: [
      ['Security Posture', 'Unsafe—often lacks strong MFA', 'Standard—inherits delegate MFA & CA'],
      ['UAL Attribution', 'UserId == MailboxOwnerUPN', 'UserId reveals exact human delegate'],
      ['Remediation Step', 'Block sign-in immediately in Entra', 'Revoke delegate sessions & check ACLs']
    ],
    jsonTitle: 'Delegate Activity on Compromised Shared Mailbox',
    jsonSample: '{\n  "CreationTime": "2026-12-14T13:17:44Z",\n  "Operation": "SendAs",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "clerk.b@contoso-demo.invalid",\n  "MailboxOwnerUPN": "ap@contoso-demo.invalid",\n  "LogonType": 2,\n  "ClientIPAddress": "198.51.100.148",\n  "SendAsUserSmtp": "ap@contoso-demo.invalid",\n  "Item": { "Subject": "Revised Vendor Payment Terms" }\n}',
    jsonWalkthrough: [
      'Even though ap@contoso-demo.invalid never signed in directly, UserId pinpoints clerk.b@contoso-demo.invalid as the compromised delegate credential requiring containment.'
    ],
    commandTitle: 'Audit Shared Mailbox Delegates and Sign-In Block Status',
    commandSample: 'OfficeActivity\n| where MailboxOwnerUPN == "ap@contoso-demo.invalid"\n| project TimeGenerated, Operation, UserId, LogonType, ClientIPAddress\n| sort by TimeGenerated desc\n\nGet-MailboxPermission -Identity "ap@contoso-demo.invalid" | Where-Object { $_.User -notlike "NT AUTHORITY*" }\nGet-RecipientPermission -Identity "ap@contoso-demo.invalid"',
    commandOutputTitle: 'Sample Shared Mailbox Delegate Audit',
    commandOutputSample: 'Identity                    User                             AccessRights\n--------                    ----                             ------------\nap@contoso-demo.invalid     clerk.b@contoso-demo.invalid     {FullAccess}\nap@contoso-demo.invalid     ap.lead@contoso-demo.invalid     {FullAccess}',
    triageSteps: [
      'Verify in Entra ID that the shared mailbox user account itself has sign-in blocked.',
      'Query UAL filtered by MailboxOwnerUPN to identify every UserId and ClientIPAddress acting on the inbox.',
      'Inspect shared mailbox inbox rules via Get-InboxRule -Mailbox ap@... -IncludeHidden.',
      'Revoke sessions and reset credentials for any compromised delegate rather than just the shared object.'
    ],
    verificationChecklist: [
      'Direct sign-in confirmed disabled on shared mailbox Entra object.',
      'FullAccess and SendAs rosters scrubbed of unnecessary delegates.',
      'Hidden rules and Sent Items deletions verified across the shared mailbox.'
    ],
    pitfalls: [
      'Resetting the password of ap@contoso-demo.invalid does nothing when attackers ride a valid FullAccess delegate token belonging to an employee.'
    ],
    faqs: [
      { q: 'Should shared mailboxes have passwords or licenses?', a: 'Block sign-in on shared mailbox accounts so nobody authenticates directly; delegates authenticate with licensed identities.' },
      { q: 'Do inbox rules inside shared mailboxes run automatically?', a: 'Yes, an attacker with FullAccess or OWA open-another-mailbox access can plant inbox rules straight inside it.' },
      { q: 'Why check LogonType 0 on shared mailboxes?', a: 'LogonType 0 proves someone authenticated directly as the shared mailbox account, violating basic hardening.' }
    ]
  },
  {
    slug: 'delegate-mailbox-access-mailboxownerupn-ual',
    layoutVariant: 'hunting',
    seoTitle: 'Delegate Access & MailboxOwnerUPN Hunting',
    title: 'Hunting Unauthorized Delegate Access Using MailboxOwnerUPN in Exchange UAL',
    description: 'Surface cross-mailbox snooping and stealth lateral reads by comparing UserId against MailboxOwnerUPN and LogonType inside Purview audit logs.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'MailboxOwnerUPN delegate hunting',
    mitreId: 'T1114',
    relatedRules: ['AV-007', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'Comparing UserId against MailboxOwnerUPN in Exchange Online audit logs exposes whenever one identity opens, reads, moves, or sends mail inside another user’s mailbox. Combine UserId != MailboxOwnerUPN with LogonType values (1 Admin, 2 Delegate, 6 DelegatedAdmin) to catch lateral snooping across executive or finance inboxes without false-positive owner traffic.',
    intro: [
      'When an attacker compromises an IT helpdesk account or executive assistant, they rarely stop at that single inbox. They pivot straight into high-value mailboxes via existing FullAccess or folder rights, leaving a clean mismatch between actor and owner.',
      'One concise KQL filter comparing UserId to MailboxOwnerUPN lights up every cross-mailbox pivot across the tenant.'
    ],
    deepDive: [
      'Exchange Online logs LogonType numerically: 0 = Owner, 1 = Admin, 2 = Delegate, 3 = Transport, 4 = SystemService, 5 = SystemMetadata, and 6 = DelegatedAdmin (GDAP/partner). Filtering out system/owner noise leaves pure human/admin lateral mailbox accesses ready for rapid triage.'
    ],
    scenario: [
      'Threat actors holding a compromised assistant token access legal.vp@contoso-demo.invalid across 19 MailItemsAccessed batches from 192.0.2.210. Matching UserId="exec.asst@contoso-demo.invalid" against MailboxOwnerUPN="legal.vp@contoso-demo.invalid" surfaces the lateral pivot instantly.'
    ],
    fieldTable: [
      ['UserId', 'Identity executing the action', 'Assistant, temp, or admin account'],
      ['MailboxOwnerUPN', 'Mailbox actually being accessed', 'Executive, legal, HR, or payroll mailbox'],
      ['LogonType', 'Numeric delegation context', '1 (Admin), 2 (Delegate), or 6 (Partner Admin)'],
      ['ClientIPAddress', 'Source IP of cross-mailbox access', 'External VPS or mismatched office subnet'],
      ['Operation', 'Action performed cross-mailbox', 'MailItemsAccessed, HardDelete, SendAs, or Copy']
    ],
    comparisonTitle: 'Key Exchange LogonType Values for Forensics',
    comparisonHeaders: ['LogonType', 'Actor Type', 'Investigation Focus'],
    comparisonRows: [
      ['0 (Owner)', 'Mailbox owner directly', 'Token replay or password compromise'],
      ['1 (Admin)', 'Tenant Exchange admin', 'Unexpected privileged mailbox reading'],
      ['2 (Delegate)', 'FullAccess/folder delegate', 'Lateral pivot from assistant or peer']
    ],
    jsonTitle: 'Cross-Mailbox Delegate Access Telemetry',
    jsonSample: '{\n  "CreationTime": "2026-12-14T16:40:22Z",\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "Workload": "Exchange",\n  "UserId": "exec.asst@contoso-demo.invalid",\n  "MailboxOwnerUPN": "legal.vp@contoso-demo.invalid",\n  "LogonType": 2,\n  "ClientIPAddress": "192.0.2.210",\n  "ClientInfoString": "Client=OWA;Action=ViaProxy"\n}',
    jsonWalkthrough: [
      'Always filter both fields together—searching only MailboxOwnerUPN misses the compromised assistant account that authenticated into Entra.'
    ],
    commandTitle: 'Hunt Cross-Mailbox Pivots Across Exchange UAL',
    commandSample: 'OfficeActivity\n| where LogonType in (1, 2, 6)\n| where isnotempty(MailboxOwnerUPN) and tolower(UserId) != tolower(MailboxOwnerUPN)\n| where Operation in ("MailItemsAccessed", "SendAs", "HardDelete", "Copy", "MoveToDeletedItems")\n| summarize Actions=count(), Ops=make_set(Operation) by UserId, MailboxOwnerUPN, LogonType, ClientIPAddress',
    commandOutputTitle: 'Sample Cross-Mailbox Access Summary',
    commandOutputSample: 'UserId                            MailboxOwnerUPN                 LogonType  Actions\nexec.asst@contoso-demo.invalid    legal.vp@contoso-demo.invalid           2       19',
    triageSteps: [
      'Run the UserId != MailboxOwnerUPN query scoped to LogonType 1, 2, and 6 over 30–90 days.',
      'Validate unexpected pairs against approved executive-assistant or shared-mailbox rosters.',
      'Check Entra SigninLogs for the acting UserId IP address and session anomalies.',
      'Audit Get-MailboxPermission on target mailboxes and prune excess historical FullAccess grants.'
    ],
    verificationChecklist: [
      'All unapproved cross-mailbox access pairs explained or escalated.',
      'Stale FullAccess rights removed on executive and finance mailboxes.',
      'DelegatedAdmin (LogonType 6) partner access verified against GDAP contracts.'
    ],
    pitfalls: [
      'Case sensitivity in KQL string comparison can cause false positives (`User@dom` vs. `user@dom`); always wrap both fields in `tolower()`.'
    ],
    faqs: [
      { q: 'What does LogonType 6 signify?', a: 'DelegatedAdmin indicates access by an external Microsoft partner holding GDAP/admin permissions.' },
      { q: 'Do MailItemsAccessed logs populate MailboxOwnerUPN?', a: 'Yes, for delegate and admin cross-mailbox reads, making this comparison highly effective.' },
      { q: 'Why prune old FullAccess rights proactively?', a: 'Every dormant FullAccess grant multiplies the blast radius when a single employee gets phished.' }
    ]
  },
  {
    slug: 'hidden-mapi-inbox-rule-mfcmapi-remediation',
    layoutVariant: 'playbook',
    seoTitle: 'Hidden MAPI Rule MFCMAPI Remediation',
    title: 'Inspecting and Removing Hidden MAPI Inbox Rules Safely with MFCMAPI',
    description: 'Safely inspect, document, and delete corrupted hidden MAPI inbox rules that evade Outlook UI and standard Get-InboxRule using MFCMAPI.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'hidden MAPI inbox rule MFCMAPI',
    mitreId: 'T1564',
    relatedRules: ['AV-001'],
    readTime: '8 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'When threat actors corrupt MAPI rule attributes such as PR_RULE_MSG_NAME or PR_RULE_MSG_PROVIDER, malicious Exchange inbox rules vanish from Outlook and standard Get-InboxRule queries. After running Get-InboxRule -IncludeHidden and preserving evidence exports, defenders safely inspect the mailbox Inbox Associated Contents table using Microsoft MFCMAPI in online mode to identify and permanently delete stubborn rule blobs.',
    intro: [
      'Few moments frustrate responders more than watching emails disappear straight into Deleted Items on a mailbox reporting zero rules inside Outlook Settings. Hidden MAPI rules weaponize missing or altered property tags to defeat casual inspection.',
      'Combining PowerShell `-IncludeHidden` with structured MFCMAPI remediation removes even heavily corrupted hidden rules cleanly.'
    ],
    deepDive: [
      'Exchange stores inbox rules as hidden Folder Associated Information (FAI) messages inside the Inbox Associated Contents table (`IPM.Rule.Version2.Message`). Legitimate Outlook rules carry `PR_RULE_MSG_PROVIDER` = `RuleOrganizer` and readable names; tampered rules blank or scramble those properties to evade client rendering.'
    ],
    scenario: [
      'A finance lead (fin.lead@contoso-demo.invalid) notices supplier replies vanishing after an UpdateInboxRules event from 198.51.100.184 while Outlook displays zero rules. `Get-InboxRule -IncludeHidden` exposes one blank-named rule redirecting to RSS Feeds; after verifying corrupted MAPI metadata in MFCMAPI, responders export evidence and purge the rogue `IPM.Rule.Version2.Message` entry.'
    ],
    fieldTable: [
      ['PR_MESSAGE_CLASS', 'FAI message type identifier', 'IPM.Rule.Version2.Message marks inbox rule entries'],
      ['PR_RULE_MSG_NAME', 'Human-readable rule title', 'Blank, missing, or punctuation hides UI listing'],
      ['PR_RULE_MSG_PROVIDER', 'Creating client provider tag', 'Empty or altered from standard RuleOrganizer'],
      ['PR_RULE_MSG_STATE', 'Rule enabled bitmask flag', 'Bit 1 active indicates server-side execution'],
      ['-IncludeHidden switch', 'PowerShell hidden-rule flag', 'Exposes most hidden rules before needing MFCMAPI']
    ],
    comparisonTitle: 'PowerShell -IncludeHidden vs. MFCMAPI Remediation',
    comparisonHeaders: ['Method', 'Visibility Level', 'Best Use Case'],
    comparisonRows: [
      ['Get-InboxRule (standard)', 'Visible Outlook rules only', 'Insufficient for BEC forensics'],
      ['Get-InboxRule -IncludeHidden', 'Reveals hidden MAPI rules', 'First mandatory check across tenants'],
      ['MFCMAPI Associated Contents', 'Raw MAPI FAI property table', 'Removes severely corrupted or unremovable blobs']
    ],
    jsonTitle: 'AuditVane UpdateInboxRules Clue Triggering MFCMAPI Check',
    jsonSample: '{\n  "CreationTime": "2026-12-15T08:44:12Z",\n  "Operation": "UpdateInboxRules",\n  "RecordType": 2,\n  "Workload": "Exchange",\n  "UserId": "fin.lead@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.184",\n  "ClientInfoString": "Client=WebServices;UserAgent=CustomClient",\n  "OperationProperties": [\n    { "Name": "RuleOperation", "Value": "Add" },\n    { "Name": "RuleActions", "Value": "MoveToFolder:RSS Feeds;MarkAsRead:True" }\n  ]\n}',
    jsonWalkthrough: [
      'Seeing UpdateInboxRules via WebServices followed by an empty standard Get-InboxRule output signals responders to escalate immediately to `-IncludeHidden` and MFCMAPI.'
    ],
    commandTitle: 'Check Hidden Rules via PowerShell Before MFCMAPI',
    commandSample: 'Get-InboxRule -Mailbox "fin.lead@contoso-demo.invalid" -IncludeHidden |\n  Format-List Name, RuleIdentity, Enabled, Description, MoveToFolder, DeleteMessage, ForwardTo, RedirectTo\n\n# If removable via PowerShell:\nRemove-InboxRule -Mailbox "fin.lead@contoso-demo.invalid" -Identity "<RuleIdentity>" -Confirm:$false',
    commandOutputTitle: 'Sample Hidden Rule Output',
    commandOutputSample: 'Name          : \nRuleIdentity  : 149823749281749283\nEnabled       : True\nMoveToFolder  : RSS Feeds',
    triageSteps: [
      'Run Get-InboxRule -IncludeHidden and save output JSON/text for forensic evidence first.',
      'If a rule fails to show or remove cleanly, open the mailbox in MFCMAPI using an Online Mode Outlook profile.',
      'Navigate to Root Container -> Top of Information Store -> Inbox -> Open Associated Contents Table.',
      'Sort by PR_MESSAGE_CLASS (`IPM.Rule.Version2.Message`), export suspicious items as MSG for evidence, then delete only confirmed rogue rules and revoke user sessions.'
    ],
    verificationChecklist: [
      'Evidence copy saved (PowerShell dump or MSG export) prior to deletion.',
      'Corrupted rule verified gone in both MFCMAPI and Get-InboxRule -IncludeHidden.',
      'Test email routed cleanly to Inbox confirming diversion stopped.'
    ],
    pitfalls: [
      'Deleting non-rule FAI items inside Associated Contents (like view settings or out-of-office templates) breaks Outlook features—filter strictly to `IPM.Rule.Version2.Message`.'
    ],
    faqs: [
      { q: 'Should I run MFCMAPI on Cached Exchange Mode?', a: 'Use Online Mode so changes apply directly to the Exchange Online mailbox rather than a local OST cache.' },
      { q: 'Why does PowerShell sometimes hide rules without -IncludeHidden?', a: 'Corrupted or missing PR_RULE_MSG_NAME and provider tags suppress display in standard Outlook and cmdlet views.' },
      { q: 'Do I still need to revoke Entra tokens after removing a hidden rule?', a: 'Yes, rule removal only stops interception; revoking refresh tokens ejects the attacker.' }
    ]
  },
  {
    slug: 'email-thread-hijacking-m365-log-indicators',
    layoutVariant: 'walkthrough',
    seoTitle: 'Email Thread Hijacking M365 Log Indicators',
    title: 'Spotting Email Thread Hijacking Indicators Inside M365 Audit Logs',
    description: 'Detect BEC thread hijacking by chaining SearchQueryInitiatedExchange, MailItemsAccessed, Send, and inbox-rule suppression in Purview UAL.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'email thread hijacking M365 logs',
    mitreId: 'T1534',
    relatedRules: ['AV-001', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Email thread hijacking succeeds because attackers reply inside an existing legitimate vendor or customer conversation rather than starting cold. In Purview UAL, it leaves a distinct four-stage chain: reconnaissance searches via SearchQueryInitiatedExchange, targeted MailItemsAccessed reads, a Send reply carrying the real subject thread, and immediate MoveToDeletedItems or inbox-rule hiding of subsequent replies.',
    intro: [
      'Spam filters struggle with thread hijacking because the spoofed invoice rides a trusted partner domain, legitimate history, and intact DKIM signatures. Only correlated post-compromise mailbox telemetry reliably exposes the hijack.',
      'AuditVane links all four stages together so SOC teams catch live hijacks before wire funds depart.'
    ],
    deepDive: [
      'Inspect `SearchQueryInitiatedExchange` for financial keywords ("wire", "ACH", "invoice", "IBAN"), followed minutes later by `MailItemsAccessed` Bind hits on the exact vendor thread, an anomalous `Send` from the attacker IP, and `UpdateInboxRules`/`New-InboxRule` suppressing vendor callbacks.'
    ],
    scenario: [
      'At 09:05 UTC, 203.0.113.14 searches "invoice" in buyer@contoso-demo.invalid, reads a real $48K thread at 09:09 UTC, replies "Updated bank instructions attached" at 09:16 UTC, and plants an inbox rule moving replies containing "vendor-demo" into RSS Feeds at 09:17 UTC.'
    ],
    fieldTable: [
      ['SearchQueryInitiatedExchange', 'Attacker keyword recon search', 'Queries invoice, ACH, IBAN, remittance, bank'],
      ['MailItemsAccessed (Bind)', 'Targeted thread reading', 'Reads active open invoice conversations'],
      ['Send', 'Injected reply inside live thread', 'Re: subject matching prior read from foreign IP'],
      ['New-InboxRule / UpdateInboxRules', 'Suppresses suspicious replies', 'Hides partner callbacks in RSS Feeds/Trash'],
      ['MoveToDeletedItems', 'Hides attacker’s own reply', 'Sweeps Sent Items copy immediately post-Send']
    ],
    comparisonTitle: 'Cold Spoofed Phish vs. Compromised Thread Hijack',
    comparisonHeaders: ['Characteristic', 'Cold Spoofed Phish', 'Email Thread Hijack'],
    comparisonRows: [
      ['Sender Authentication', 'Often fails SPF/DMARC checks', 'Passes SPF, DKIM, and DMARC cleanly'],
      ['Conversation Context', 'Generic urgency or fake subject', 'Quotes real prior invoice amounts and names'],
      ['Key Detection Source', 'Email gateway header scoring', 'Purview UAL recon + rule + Send sequence']
    ],
    jsonTitle: 'Recon Search Initiating a Thread Hijack',
    jsonSample: '{\n  "CreationTime": "2026-12-16T09:05:42Z",\n  "Operation": "SearchQueryInitiatedExchange",\n  "RecordType": 3,\n  "Workload": "Exchange",\n  "UserId": "buyer@contoso-demo.invalid",\n  "ClientIP": "203.0.113.14",\n  "QueryText": "invoice OR wire OR remittance"\n}',
    jsonWalkthrough: [
      'Pairing this AV-007 search keyword hit with a subsequent Send event and hiding rule within 15 minutes provides unmistakable thread-hijack confirmation.'
    ],
    commandTitle: 'Chain Recon Search, Send, and Rule Events in KQL',
    commandSample: 'OfficeActivity\n| where UserId == "buyer@contoso-demo.invalid"\n| where Operation in ("SearchQueryInitiatedExchange", "MailItemsAccessed", "Send", "New-InboxRule", "UpdateInboxRules", "MoveToDeletedItems")\n| project TimeGenerated, Operation, ClientIPAddress, ClientIP, QueryText, Item_Subject\n| sort by TimeGenerated asc',
    commandOutputTitle: 'Sample Four-Stage Thread Hijack Sequence',
    commandOutputSample: 'TimeGenerated        Operation                     Detail\n2026-12-16 09:05:42  SearchQueryInitiatedExchange  invoice OR wire OR remittance\n2026-12-16 09:16:08  Send                          Re: Invoice 4412\n2026-12-16 09:17:19  New-InboxRule                 MoveToFolder: RSS Feeds',
    triageSteps: [
      'Pivot on AV-007 keyword searches matching payment/banking terms in AuditVane.',
      'Follow the same UserId and ClientIP forward to enumerate every hijacked Send reply.',
      'Trace every external recipient via Message Trace and place urgent phone-verified fraud warnings.',
      'Inspect RSS Feeds/Deleted Items for unread vendor questions, revoke sessions, and delete rules.'
    ],
    verificationChecklist: [
      'Every hijacked thread identified and partner contacted via verified phone number.',
      'Hidden suppression rules removed and stranded vendor callbacks read.',
      'Refresh tokens revoked and MFA reset completed.'
    ],
    pitfalls: [
      'Emailing the hijacked thread back to warn the vendor while an attacker still controls a hiding rule on either side fails—always warn by phone out-of-band.'
    ],
    faqs: [
      { q: 'Why does DMARC not catch thread hijacking?', a: 'Messages genuinely depart from the compromised legitimate tenant, passing SPF, DKIM, and DMARC.' },
      { q: 'What if the *vendor’s* mailbox was compromised instead?', a: 'Check inbound headers and call the vendor; vendor compromise shows zero anomalous logins inside your tenant.' },
      { q: 'Which AuditVane rules flag thread hijacking?', a: 'AV-007 catches recon searches and reads while AV-001 flags companion hiding rules.' }
    ]
  },
  {
    slug: 'vendor-payment-fraud-bec-m365-timeline',
    layoutVariant: 'playbook',
    seoTitle: 'Vendor Payment Fraud BEC Timeline Playbook',
    title: 'Reconstructing a Vendor Payment Fraud BEC Timeline in M365 Logs',
    description: 'Build an end-to-end forensic timeline for invoice and ACH diversion fraud across Entra SigninLogs, Exchange UAL, and Message Trace.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'vendor payment fraud BEC timeline',
    mitreId: 'T1657',
    relatedRules: ['AV-001', 'AV-003', 'AV-007', 'AV-009'],
    readTime: '9 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'Vendor payment fraud follows a repeatable timeline across Microsoft 365 logs: initial access (AiTM cookie replay or password spray), MFA persistence, inbox keyword recon, stealth hiding-rule deployment, fake remittance dispatch, and Sent Items cleanup. Stitching Entra SigninLogs and Purview UAL inside AuditVane yields the exact UTC chronology needed for bank recalls, cyber insurance, and containment.',
    intro: [
      'When finance calls announcing a $120,000 wire went to a fraudulent bank account, banks and cyber insurers demand an exact chronology immediately: when did access begin, which accounts touched payment approvals, and is the attacker still inside?',
      'Mapping every log source onto one unified UTC timeline transforms chaos into clear executive and legal answers.'
    ],
    deepDive: [
      'Focus correlation across five exact pivot keys: `SessionId` (binds Entra sign-in to OWA reads), `IPAddress`/`ClientIP`, `UserId`/`MailboxOwnerUPN`, `InternetMessageId` (binds UAL Send to Message Trace), and `Parameters.Name` (tracks hiding rules from creation through deletion).'
    ],
    scenario: [
      'An attacker replays a stolen token into ap.director@contoso-demo.invalid from 198.51.100.18 at 08:11 UTC, registers a rogue MFA method (AV-004), searches "ACH;wire" (AV-007), creates rule ".." moving bank callbacks to RSS Feeds (AV-001), sends updated PDF routing at 09:02 UTC, and sweeps Sent Items at 09:05 UTC.'
    ],
    fieldTable: [
      ['SigninLogs (SessionId / IP)', 'Initial access and token replay', 'Foreign IP, risky score, or axios/curl UA (AV-003)'],
      ['AuditLogs (Security Info)', 'Attacker persistence anchor', 'Rogue Authenticator or SMS added (AV-004)'],
      ['SearchQueryInitiatedExchange', 'Target invoice discovery', 'Keywords: wire, ACH, SWIFT, IBAN, vendor'],
      ['New/UpdateInboxRules', 'Hides AP verification callbacks', 'MoveToFolder RSS Feeds + MarkAsRead True'],
      ['Send + Message Trace', 'Fraudulent bank detail dispatch', 'Maps exact external vendor recipients and times']
    ],
    comparisonTitle: 'Insurance & Recovery Evidence Matrix',
    comparisonHeaders: ['Stakeholder Need', 'Primary Log Source', 'AuditVane Pivot'],
    comparisonRows: [
      ['Initial Intrusion Time', 'Entra ID SigninLogs', 'AV-003 / AV-006 / AV-009 timeline'],
      ['Bank Recall Window', 'UAL Send + Message Trace', 'Exact UTC dispatch timestamp'],
      ['Scope of Other Victims', 'UAL Recon & Rule Sweeps', 'Cross-mailbox AV-001 / AV-007 filter']
    ],
    jsonTitle: 'Structured Incident Timeline Milestone Record',
    jsonSample: '{\n  "TimelinePhase": "Fraud Dispatch",\n  "CreationTime": "2026-12-16T09:02:14Z",\n  "Operation": "Send",\n  "UserId": "ap.director@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.18",\n  "Item": {\n    "Subject": "RE: Invoice #8821 - Updated ACH Banking",\n    "InternetMessageId": "<8821f@contoso-demo.invalid>"\n  }\n}',
    jsonWalkthrough: [
      'Normalize every milestone—sign-in, MFA change, search, rule, Send, and cleanup—to UTC inside a single exported CSV for counsel and bank fraud desks.'
    ],
    commandTitle: 'Export Unified Exchange Timeline Window in PowerShell',
    commandSample: '$start = "2026-12-15T00:00:00Z"; $end = "2026-12-17T00:00:00Z"\nSearch-UnifiedAuditLog -StartDate $start -EndDate $end -UserIds "ap.director@contoso-demo.invalid" -ResultSize 5000 |\n  Select-Object CreationDate, Operations, AuditData |\n  Export-Csv "vendor-fraud-ual.csv" -NoTypeInformation',
    commandOutputTitle: 'Chronological Export Ready for AuditVane',
    commandOutputSample: 'CreationDate         Operations\n2026-12-16 08:14:22  SearchQueryInitiatedExchange\n2026-12-16 08:18:05  New-InboxRule\n2026-12-16 09:02:14  Send\n2026-12-16 09:05:31  MoveToDeletedItems',
    triageSteps: [
      'Trigger immediate bank recall / FBI IC3 escalation while preserving all exported CSVs.',
      'Drop Entra SigninLogs, AuditLogs, and Purview UAL CSV exports into AuditVane locally with zero cloud upload.',
      'Build the exact UTC sequence from first attacker sign-in through rule removal or containment.',
      'Verify every touched vendor email, eradicate rogue MFA/OAuth/rules, and enforce out-of-band wire callbacks.'
    ],
    verificationChecklist: [
      'Initial access vector, dwell time, and exit timestamp documented in UTC.',
      'All impacted vendors contacted via pre-existing phone numbers.',
      'Rogue MFA, OAuth apps, inbox rules, and active refresh tokens eradicated.'
    ],
    pitfalls: [
      'Local browser timezone offsets distort incident reports when combining Entra UTC exports with analyst local Excel conversions—always preserve ISO-8601 UTC.'
    ],
    faqs: [
      { q: 'Does AuditVane upload sensitive banking CSVs to any server?', a: 'No. AuditVane processes every CSV and JSON line 100% locally in browser memory.' },
      { q: 'How fast should bank recall requests go out?', a: 'Immediately—hours dramatically improve wire recall odds even while DFIR continues scoping.' },
      { q: 'Why check OAuth apps during a wire fraud investigation?', a: 'Attackers frequently plant a secondary Mail.Read OAuth app (AV-005) to re-enter after password reset.' }
    ]
  },
  {
    slug: 'payroll-diversion-bec-exchange-log-detection',
    layoutVariant: 'hunting',
    seoTitle: 'Payroll Diversion BEC Exchange Detection',
    title: 'Detecting Payroll Direct-Deposit Diversion BEC in Exchange Audit Logs',
    description: 'Hunt payroll-diversion lures targeting HR and Payroll mailboxes via keyword searches, hiding rules, and external spoof checks in Purview UAL.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'payroll diversion BEC detection',
    mitreId: 'T1657',
    relatedRules: ['AV-001', 'AV-007'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Payroll diversion BEC targets HR and Payroll inboxes to reroute employee direct deposits into attacker bank accounts. In Exchange Online audit logs, watch for HR mailbox searches matching "direct deposit", "W-2", or "routing", inbox rules burying employee confirmation replies, and unauthorized MailUser or Send activity coinciding with pay-cycle cutoffs.',
    intro: [
      'Payroll scams cluster sharply in the 48 hours before biweekly or monthly pay-run lockouts. Attackers impersonate executives or hijack employee mailboxes just long enough to swap direct-deposit routing numbers before confirmations alert the victim.',
      'Tuning lightweight Exchange hunts around payroll keywords and HR shared mailboxes catches diversion attempts prior to payday.'
    ],
    deepDive: [
      'Two paths appear regularly in M365 logs: external lookalike emails hitting payroll@ (requiring Message Trace + anti-phish review), or compromised internal mailboxes creating suppression rules hiding HR’s "Did you request this deposit change?" verification replies.'
    ],
    scenario: [
      'Two days before payroll close, an attacker accessing exec.mgr@contoso-demo.invalid from 192.0.2.39 plants a New-InboxRule hiding emails containing "direct deposit;payroll;routing" inside Deleted Items, then emails payroll@ requesting an urgent checking-account change.'
    ],
    fieldTable: [
      ['Parameters.SubjectOrBodyContainsWords', 'Suppressed payroll keywords', 'payroll, direct deposit, routing, ADP, Workday, W-2'],
      ['SearchQueryInitiatedExchange', 'Recon targeting pay portals', 'Searches paystub, benefits, bank, tax form'],
      ['Send / Message Trace', 'Direct-deposit change request', 'Dispatched from anomalous IP right before cutoff'],
      ['Parameters.MoveToFolder', 'Hides HR verification emails', 'Deleted Items, RSS Feeds, or Conversation History'],
      ['ClientIPAddress', 'Source IP submitting request', 'VPN/VPS ASN deviating from employee location']
    ],
    comparisonTitle: 'External Impersonation vs. Compromised Employee Payroll BEC',
    comparisonHeaders: ['Factor', 'External Lookalike', 'Hijacked Employee Mailbox'],
    comparisonRows: [
      ['From Header', 'Slightly altered external domain', 'Authentic employee @company address'],
      ['Primary Log Clue', 'Inbound Message Trace / Anti-Phish', 'UAL inbox rule + foreign SigninLog'],
      ['Best Control', 'Impersonation policy + callback', 'Phone verification + AV-001 alerts']
    ],
    jsonTitle: 'Payroll Suppression Inbox Rule Audit Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-17T14:02:18Z",\n  "Operation": "New-InboxRule",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "exec.mgr@contoso-demo.invalid",\n  "ClientIP": "192.0.2.39:54211",\n  "Parameters": [\n    { "Name": "Name", "Value": "HR-Auto" },\n    { "Name": "SubjectOrBodyContainsWords", "Value": "direct deposit;routing;payroll" },\n    { "Name": "DeleteMessage", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'A rule deleting replies mentioning "direct deposit" or "routing" stops HR’s confirmation email before the real employee ever realizes their paycheck was targeted.'
    ],
    commandTitle: 'Hunt Payroll-Keyword Inbox Rules and Searches in KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "SearchQueryInitiatedExchange")\n| where Parameters has_any ("payroll", "direct deposit", "routing", "Workday", "ADP", "W-2") or QueryText has_any ("payroll", "direct deposit", "W-2")\n| project TimeGenerated, Operation, UserId, ClientIP, Parameters, QueryText',
    commandOutputTitle: 'Sample KQL Alert Hit',
    commandOutputSample: 'TimeGenerated        Operation      UserId                          ClientIP\n2026-12-17 14:02:18  New-InboxRule  exec.mgr@contoso-demo.invalid   192.0.2.39',
    triageSteps: [
      'Alert HR/Payroll immediately to freeze pending direct-deposit changes lacking voice confirmation.',
      'Inspect flagged employee mailbox rules with Get-InboxRule -IncludeHidden.',
      'Review Entra SigninLogs and revoke active tokens on compromised accounts.',
      'Check HR shared mailbox access logs for any broader credential reuse.'
    ],
    verificationChecklist: [
      'Pending bank changes verified out-of-band with employee.',
      'Suppression rules deleted and Deleted Items reviewed for HR messages.',
      'Payroll portal SSO login history checked alongside M365.'
    ],
    pitfalls: [
      'Attacking payroll via external lookalike domains leaves zero UAL entries inside the impersonated employee’s mailbox—always inspect inbound Message Trace on payroll@ too.'
    ],
    faqs: [
      { q: 'Why do payroll BEC attacks spike mid-week?', a: 'Attackers time requests right before direct-deposit processing cutoffs to beat manual audits.' },
      { q: 'Does DeleteMessage send mail to Recoverable Items?', a: 'Yes, deleted HR confirmation replies are typically still recoverable from Deleted Items or Deletions.' },
      { q: 'Should HR allow direct-deposit changes over email alone?', a: 'Never; require authenticated HRIS self-service with MFA or verified phone callback.' }
    ]
  },
  {
    slug: 'internal-phishing-blast-exchange-ual-triage',
    layoutVariant: 'playbook',
    seoTitle: 'Internal Phishing Blast UAL Triage Guide',
    title: 'Rapid Triage of Internal Phishing Blasts From a Compromised M365 Inbox',
    description: 'Contain compromised-user internal phishing blasts fast using Exchange Send volume spikes, Sent Items sweeps, Message Trace, and ZAP cleanup.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'internal phishing blast triage M365',
    mitreId: 'T1534',
    relatedRules: ['AV-001', 'AV-003', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'When an attacker hijacks one employee inbox to blast hundreds of colleagues with credential-harvesting lures, rapid triage relies on four Exchange signals: abrupt Send spikes, matching InternetMessageId fan-out in Message Trace, rapid MoveToDeletedItems sweeps clearing Sent Items, and reply-hiding inbox rules. Scope clicked recipients immediately before secondary AiTM takeovers cascade.',
    intro: [
      'Internal phishing travels faster and converts higher than external spam because every message carries authentic corporate branding, SPF/DKIM passes, and zero external warning banners. One compromised account can cascade into twenty inside an hour.',
      'Structured Exchange triage halts secondary infections while quantifying exact blast radius cleanly.'
    ],
    deepDive: [
      'Combine `Send` counts per `ClientIPAddress` with `MoveToDeletedItems` where `Folder.Path` equals `Sent Items`. Pull the originating `InternetMessageId` into Message Trace to enumerate every recipient, then cross-check Entra SigninLogs and URL click logs to catch newly phished coworkers.'
    ],
    scenario: [
      'Between 10:02 and 10:07 UTC, sales.rep@contoso-demo.invalid sends 185 identical emails titled "Shared Q4 PDF" from 203.0.113.222, then immediately purges Sent Items via MoveToDeletedItems and adds an inbox rule hiding replies containing "phish;scam;hacked".'
    ],
    fieldTable: [
      ['Operation == Send (burst)', 'Rapid outbound message spike', 'Dozens to hundreds sent within minutes'],
      ['Item.InternetMessageId', 'Identifies blast batch cleanly', 'Joins to Message Trace for full recipient list'],
      ['MoveToDeletedItems (Sent Items)', 'Post-blast cover-up sweep', 'Hides outbound phishing from victim owner'],
      ['DeleteMessage rule keywords', 'Suppresses coworker warnings', 'Targets "phish", "hacked", "spam", "link"'],
      ['ClientIPAddress', 'Blast origin IP', 'Correlates to attacker proxy or OAuth token']
    ],
    comparisonTitle: 'Single Thread Hijack vs. Mass Internal Phishing Blast',
    comparisonHeaders: ['Metric', 'Thread Hijack', 'Internal Phishing Blast'],
    comparisonRows: [
      ['Outbound Volume', '1–5 targeted vendor replies', '50–500+ internal/external recipients'],
      ['Typical Lure', 'Fake ACH / wire change PDF', 'Fake SharePoint/DocuSign login link'],
      ['Primary Urgency', 'Freeze bank payments immediately', 'Purge delivered mail & hunt second victims']
    ],
    jsonTitle: 'Burst Send Cleanup Event After Phishing Blast',
    jsonSample: '{\n  "CreationTime": "2026-12-18T10:08:11Z",\n  "Operation": "MoveToDeletedItems",\n  "RecordType": 3,\n  "Workload": "Exchange",\n  "UserId": "sales.rep@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.222",\n  "Folder": { "Path": "\\\\Sent Items" },\n  "DestFolder": { "Path": "\\\\Deleted Items" },\n  "AffectedItems": [{ "Subject": "Shared Q4 PDF" }]\n}',
    jsonWalkthrough: [
      'Even after the attacker sweeps Sent Items clean, Purview UAL preserves the subject and timestamp needed to trigger tenant-wide search-and-purge remediation.'
    ],
    commandTitle: 'Detect High-Rate Send Bursts and Scope Recipients',
    commandSample: 'OfficeActivity\n| where Operation == "Send"\n| summarize SentCount=count(), Subjects=make_set(Item_Subject, 5) by UserId, ClientIPAddress, bin(TimeGenerated, 10m)\n| where SentCount >= 25\n| sort by SentCount desc',
    commandOutputTitle: 'Sample 10-Minute Send Burst Alert',
    commandOutputSample: 'TimeGenerated        UserId                          ClientIPAddress  SentCount  Subjects\n2026-12-18 10:00:00  sales.rep@contoso-demo.invalid  203.0.113.222          185  ["Shared Q4 PDF"]',
    triageSteps: [
      'Revoke active sessions and reset password on the initial sending account immediately.',
      'Use Message Trace / Defender Threat Explorer to pull every delivered recipient and purge copies via Purview Content Search or ZAP.',
      'Search Entra SigninLogs and UrlClickEvents across blast recipients for secondary AiTM sign-ins.',
      'Delete warning-suppression inbox rules on the sender mailbox and alert internal staff.'
    ],
    verificationChecklist: [
      'Phishing copies purged from recipient inboxes and confirmed absent.',
      'Every clicking recipient investigated in Entra SigninLogs.',
      'Sender mailbox cleared of rogue rules, MFA methods, and OAuth apps.'
    ],
    pitfalls: [
      'Deleting only the sender’s rule without purging delivered copies leaves hundreds of employees exposed to a still-live phishing URL inside trusted internal mail.'
    ],
    faqs: [
      { q: 'Does Exchange Outbound Spam Policy throttle internal blasts?', a: 'Default policies limit external recipients heavily; internal-only blasts often bypass external caps unless customized.' },
      { q: 'Why do attackers add keyword rules targeting "hacked"?', a: 'Suppressing coworker warnings delays helpdesk reporting so more recipients click the credential link.' },
      { q: 'Should I also block the phishing URL globally?', a: 'Yes, submit the URL to Tenant Allow/Block Lists and Defender indicators immediately.' }
    ]
  },
  {
    slug: 'exchange-message-encryption-access-auditing',
    layoutVariant: 'reference',
    seoTitle: 'Purview Message Encryption Access Auditing',
    title: 'Auditing Purview Message Encryption (OME) Tampering & Access in Exchange',
    description: 'Monitor Set-OMEConfiguration, Set-IRMConfiguration, and encrypted-mail policy drift in Exchange Online UAL to protect confidential messages.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'Purview Message Encryption auditing',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Microsoft Purview Message Encryption (OME) protects sensitive outbound mail with rights-based templates and one-time passcode access. Defenders audit encryption integrity inside Exchange Online UAL by monitoring Set-OMEConfiguration, Set-IRMConfiguration, and transport rules applying or stripping encryption—catching attackers who downgrade protection templates or weaken decryption controls to expose regulated correspondence.',
    intro: [
      'Organizations handling healthcare, legal, or financial data depend on Purview Message Encryption to keep outbound mail protected beyond the corporate perimeter. Quietly altering encryption templates or stripping transport-rule enforcement undermines compliance instantly.',
      'Combining admin configuration audits with encrypted-message reporting preserves visibility over both policy integrity and delivery trends.'
    ],
    deepDive: [
      'Watch RecordType 1 (ExchangeAdmin) events for `Set-IRMConfiguration` (`AzureRMSLicensingEnabled`, `InternalLicensingEnabled`), `Set-OMEConfiguration` (branding/OTPEnabled controls), and `Set-TransportRule` modifying `ApplyRightsProtectionTemplate` or `RemoveOME`. For delivery counts, query `Get-MailDetailEncryptionReport` alongside Message Trace.'
    ],
    scenario: [
      'A compromised admin session (comp.admin@contoso-demo.invalid) at 198.51.100.165 executes Set-IRMConfiguration setting AzureRMSLicensingEnabled=False and disables a transport rule enforcing "Encrypt" on SSN-tagged outbound emails—exposing plain-text customer notices until flagged.'
    ],
    fieldTable: [
      ['Set-IRMConfiguration', 'Tenant IRM / encryption master config', 'AzureRMSLicensingEnabled or InternalLicensingEnabled=False'],
      ['Set-OMEConfiguration', 'OME portal branding & OTP options', 'Unexpected OTPEnabled or template weakening'],
      ['Parameters.ApplyRightsProtectionTemplate', 'Transport rule encryption enforcement', 'Removed or emptied on DLP encryption rule'],
      ['Parameters.RemoveOME', 'Transport rule decryption action', 'Added unexpectedly to outbound or journal rule'],
      ['Get-MailDetailEncryptionReport', 'Encrypted mail delivery analytics', 'Sudden drop indicates broken encryption rule']
    ],
    comparisonTitle: 'Healthy Encryption Posture vs. Tampered Configuration',
    comparisonHeaders: ['Control', 'Protected Baseline', 'Tampered Indicator'],
    comparisonRows: [
      ['AzureRMSLicensingEnabled', 'True', 'False disabling cloud encryption'],
      ['Encryption Transport Rule', 'Enabled with ApplyRightsProtectionTemplate', 'Disabled or edited with RemoveOME'],
      ['Encrypted Mail Volume', 'Steady baseline report trend', 'Sudden cliff drop despite normal outbound mail']
    ],
    jsonTitle: 'Set-IRMConfiguration Disabling Encryption Licensing',
    jsonSample: '{\n  "CreationTime": "2026-12-18T21:14:07Z",\n  "Operation": "Set-IRMConfiguration",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "comp.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.165:50819",\n  "Parameters": [\n    { "Name": "AzureRMSLicensingEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Flipping AzureRMSLicensingEnabled to False shuts down cloud rights protection cleanly with a single parameter—alert on every IRM and OME config mutation.'
    ],
    commandTitle: 'Audit IRM/OME Changes and Current Encryption Settings',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-IRMConfiguration", "Set-OMEConfiguration", "Remove-OMEConfiguration", "Set-TransportRule")\n| where Parameters has_any ("AzureRMS", "RightsProtection", "RemoveOME", "OTPEnabled")\n| project TimeGenerated, Operation, UserId, ClientIP, Parameters\n\nGet-IRMConfiguration | Format-List AzureRMSLicensingEnabled, InternalLicensingEnabled, DecryptAttachmentForEncryptOnly',
    commandOutputTitle: 'Live IRM Configuration Check',
    commandOutputSample: 'AzureRMSLicensingEnabled         : False\nInternalLicensingEnabled         : True\nDecryptAttachmentForEncryptOnly  : False',
    triageSteps: [
      'Verify every Set-IRMConfiguration and Set-OMEConfiguration event against approved security tickets.',
      'Re-enable disabled licensing flags and inspect transport rules referencing ApplyRightsProtectionTemplate or RemoveOME.',
      'Cross-check Get-MailDetailEncryptionReport and DLP alerts for plain-text disclosures during the gap.',
      'Assess regulatory reporting obligations and revoke the modifying admin session.'
    ],
    verificationChecklist: [
      'AzureRMSLicensingEnabled and InternalLicensingEnabled verified True.',
      'Encryption-enforcing transport rules intact and validated with a test send.',
      'Plain-text exposure interval documented for compliance review.'
    ],
    pitfalls: [
      'Monitoring only Set-IRMConfiguration misses transport-rule edits that append RemoveOME exceptions or carve out VIP senders.'
    ],
    faqs: [
      { q: 'Does Purview Message Encryption prevent inbox reading inside a hijacked session?', a: 'No; if an attacker hijacks the authorized user’s own OWA session, Exchange decrypts messages for them transparently.' },
      { q: 'Can attackers downgrade OME branding to phish recipients?', a: 'Yes, Set-OMEConfiguration edits portal text/logos, so unauthorized branding edits merit immediate review.' },
      { q: 'Where can I inspect encrypted message counts?', a: 'Use Get-MailDetailEncryptionReport or Purview Mail Flow encryption reports.' }
    ]
  },
  {
    slug: 'dynamic-distribution-group-bec-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Dynamic Distribution Group BEC Audit Guide',
    title: 'Hunting Dynamic Distribution Group Abuse in Exchange Online Audit Logs',
    description: 'Detect attackers altering RecipientFilter queries, sender locks, or moderation via Set-DynamicDistributionGroup to hijack tenant broadcasts.',
    pillar: 'bec-exchange',
    pillarLabel: 'BEC & Exchange Forensics',
    primaryKeyword: 'dynamic distribution group BEC audit',
    mitreId: 'T1098',
    relatedRules: ['AV-008', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Dynamic distribution groups compute membership automatically from Exchange RecipientFilter queries rather than static rosters. Attackers exploit Set-DynamicDistributionGroup or New-DynamicDistributionGroup to broaden filters accidentally or deliberately, disable RequireSenderAuthenticationEnabled, or silently match an attacker-controlled MailContact—turning automated HR or executive broadcast aliases into stealth exfiltration or phishing conduits.',
    intro: [
      'Unlike static distribution lists, dynamic distribution groups never trigger Add-DistributionGroupMember alerts when membership changes. Altering one RecipientFilter attribute silently sweeps extra external MailUsers or entire departments into the blast radius.',
      'Monitoring Set-DynamicDistributionGroup and New-DynamicDistributionGroup prevents quiet tampering inside dynamic tenant routing.'
    ],
    deepDive: [
      'Emitted under ExchangeAdmin (RecordType 1), these cmdlets expose `RecipientFilter`, `IncludedRecipients`, `RequireSenderAuthenticationEnabled`, `ModerationEnabled`, and `HiddenFromAddressListsEnabled`. A filter broadened to `AllRecipients` pulls MailContacts and external guest pointers straight into sensitive internal communications.'
    ],
    scenario: [
      'A compromised admin (dir.ops@contoso-demo.invalid) at 203.0.113.149 updates "Exec-Briefings" via Set-DynamicDistributionGroup, switching IncludedRecipients to "AllRecipients" and setting RequireSenderAuthenticationEnabled to False—exposing executive memos to external MailContacts while letting outside spoofers hit the list.'
    ],
    fieldTable: [
      ['Parameters.RecipientFilter', 'Dynamic OPATH membership rule', 'Altered to include MailContact or broad OU'],
      ['Parameters.IncludedRecipients', 'Recipient types matched', 'Switched from MailboxUsers to AllRecipients'],
      ['RequireSenderAuthenticationEnabled', 'Blocks external internet senders', 'Flipped False on internal broadcast alias'],
      ['Parameters.ModerationEnabled', 'Approval workflow toggle', 'Disabled prior to mass lure email'],
      ['HiddenFromAddressListsEnabled', 'GAL visibility control', 'Set True hiding newly created rogue group']
    ],
    comparisonTitle: 'Static Group vs. Dynamic Distribution Group Abuse',
    comparisonHeaders: ['Factor', 'Static Distribution Group', 'Dynamic Distribution Group'],
    comparisonRows: [
      ['Membership Control', 'Add-DistributionGroupMember', 'RecipientFilter / IncludedRecipients'],
      ['Hidden External Risk', 'External contact clearly listed', 'Pulled in silently via AllRecipients filter'],
      ['Audit Operation', 'Add/Remove-DistributionGroupMember', 'Set/New-DynamicDistributionGroup']
    ],
    jsonTitle: 'Set-DynamicDistributionGroup Broadening Filter & Auth',
    jsonSample: '{\n  "CreationTime": "2026-12-19T08:52:31Z",\n  "Operation": "Set-DynamicDistributionGroup",\n  "RecordType": 1,\n  "Workload": "Exchange",\n  "UserId": "dir.ops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.149:51672",\n  "Parameters": [\n    { "Name": "Identity", "Value": "Exec-Briefings" },\n    { "Name": "IncludedRecipients", "Value": "AllRecipients" },\n    { "Name": "RequireSenderAuthenticationEnabled", "Value": "False" }\n  ]\n}',
    jsonWalkthrough: [
      'Switching IncludedRecipients to AllRecipients pulls external MailContacts and MailUsers directly into sensitive internal broadcasts without a single membership-add audit log.'
    ],
    commandTitle: 'Audit Dynamic Distribution Group Filters and Membership',
    commandSample: 'OfficeActivity\n| where Operation in ("Set-DynamicDistributionGroup", "New-DynamicDistributionGroup")\n| project TimeGenerated, Operation, UserId, ClientIP, Parameters\n\nGet-DynamicDistributionGroup | Format-Table Name, IncludedRecipients, RequireSenderAuthenticationEnabled, ModerationEnabled -AutoSize\nGet-DynamicDistributionGroupMember -Identity "Exec-Briefings" | Where-Object { $_.RecipientType -ne "UserMailbox" }',
    commandOutputTitle: 'Live Dynamic Group Non-Mailbox Check',
    commandOutputSample: 'Name           RecipientType  PrimarySmtpAddress\n----           -------------  ------------------\next-copy-demo  MailContact    archive@external-demo.invalid',
    triageSteps: [
      'Review every Set-DynamicDistributionGroup and New-DynamicDistributionGroup event modifying filters or auth gates.',
      'Resolve live non-mailbox members via Get-DynamicDistributionGroupMember to spot unintended MailContacts.',
      'Restore strict MailboxUsers filters and RequireSenderAuthenticationEnabled=True immediately.',
      'Check Message Trace for executive broadcasts leaked to external contacts during exposure.'
    ],
    verificationChecklist: [
      'RecipientFilter and IncludedRecipients scoped strictly to intended internal users.',
      'RequireSenderAuthenticationEnabled confirmed True on internal-only lists.',
      'Rogue external contacts audited and removed where unauthorized.'
    ],
    pitfalls: [
      'Because dynamic group membership caches up to 24 hours, validate active recipients with Get-DynamicDistributionGroupMember after every filter fix.'
    ],
    faqs: [
      { q: 'Does Get-DynamicDistributionGroupMember require a modern module?', a: 'Yes, ExchangeOnlineManagement V3 supports Get-DynamicDistributionGroupMember natively for calculated rosters.' },
      { q: 'Why does AllRecipients create BEC risk?', a: 'AllRecipients includes MailContacts and MailUsers, silently copying external addresses on internal emails.' },
      { q: 'Is Dynamic Distribution Group tampering covered by Entra Group logs?', a: 'No, dynamic distribution lists live solely in Exchange Online and emit RecordType 1 ExchangeAdmin events.' }
    ]
  }
];

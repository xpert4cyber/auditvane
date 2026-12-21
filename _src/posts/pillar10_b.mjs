export const PILLAR_10_B = [
  {
    slug: 'mitre-t1114-001-local-email-collection',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1114 Local Email Collection Guide',
    title: 'MITRE ATT&CK T1114 Playbook: Investigating Local Email Collection Risks in M365',
    description: 'Investigate local PST export, OST caching, and desktop mail client collection risks (T1114) linked to Microsoft 365 accounts using Purview and Entra logs.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1114 local email collection',
    mitreId: 'T1114',
    relatedRules: ['AV-007', 'AV-002', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Local email collection under T1114 involves harvesting cached desktop mailbox archives such as OST or PST files after endpoint compromise or bulk client synchronization. Because endpoint file reads rarely appear inside cloud audit logs directly, M365 responders correlate legacy sync protocols (AV-002), MailItemsAccessed bursts (AV-007), and device IP anomalies (AV-009) alongside local endpoint forensics to scope exposed mail.',
    intro: [
      'Desktop mail clients cache substantial mailbox history locally, giving endpoint intruders offline access to sensitive threads under Collection (T1114).',
      'Combining Microsoft 365 sync telemetry with endpoint review determines whether local archives or cloud synchronization supplied exposed messages.'
    ],
    deepDive: [
      'In Purview logs, unusual mailbox synchronization patterns and client protocol switches reveal when bulk local downloads precede or accompany offline archive collection.'
    ],
    scenario: [
      'After malware triage flags a laptop used by acct.mgr@contoso-demo.invalid, responders review Purview exports showing legacy sync activity (AV-002) and MailItemsAccessed spikes (AV-007) from 192.0.2.55, confirming mailbox sync scope for legal assessment.'
    ],
    fieldTable: [
      ['Operation', 'Exchange access or sync event', 'MailItemsAccessed sync records'],
      ['AuditData.OperationProperties', 'Access pattern label', 'Sync vs. individual Bind access'],
      ['clientAppUsed', 'Mail client protocol', 'Desktop or legacy sync client'],
      ['AuditData.ClientIPAddress', 'Endpoint egress IP address', 'Mismatch vs. office network IP'],
      ['deviceDetail.isManaged', 'MDM management state', 'Unmanaged endpoint increases PST risk']
    ],
    comparisonTitle: 'Routine Desktop Sync vs. Local Collection Risk',
    comparisonHeaders: ['Factor', 'Normal Outlook Profile', 'Suspicious Collection'],
    comparisonRows: [
      ['Sync Pattern', 'Steady incremental updates', 'Sudden full sync to new host'],
      ['Device Trust', 'Managed corporate laptop', 'Unmanaged or compromised endpoint'],
      ['Protocol', 'Modern Outlook client', 'Unexpected IMAP4 or POP3 sync']
    ],
    jsonTitle: 'Illustrative T1114 Sync Record',
    jsonSample: '{\n  "CreationTime": "2026-12-13T08:11:04Z",\n  "Operation": "MailItemsAccessed",\n  "UserId": "acct.mgr@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.55",\n  "OperationProperties": [{ "Name": "MailAccessType", "Value": "Sync" }]\n}',
    jsonWalkthrough: [
      'Sync records indicate bulk mailbox synchronization to a client, which responders correlate with endpoint artifacts to bound local file exposure.'
    ],
    commandTitle: 'Check Local Sync Telemetry KQL',
    commandSample: 'OfficeActivity\n| where Operation == "MailItemsAccessed"\n| project TimeGenerated, UserId, ClientIPAddress, OperationProperties',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                           ClientIPAddress  MailAccessType\nacct.mgr@contoso-demo.invalid    192.0.2.55       Sync',
    triageSteps: [
      'Identify affected user accounts and load Entra plus Purview logs in AuditVane.',
      'Check AV-002 for legacy desktop protocols and AV-007 for MailItemsAccessed bursts.',
      'Inspect endpoint telemetry for unexpected PST export files or archive reads.',
      'Revoke active tokens and restrict local PST creation via endpoint policy.'
    ],
    verificationChecklist: [
      'Managed endpoints prohibit unauthorized local PST exports.',
      'Sync events align with approved corporate laptops and known IPs.',
      'Potentially copied sensitive threads are scoped with endpoint forensics.'
    ],
    pitfalls: [
      'Cloud audit logs do not record local reads of existing PST files; always pair Purview analysis with endpoint artifacts during local-collection investigations.'
    ],
    faqs: [
      { q: 'Can Purview detect someone copying an OST file off disk?', a: 'No, cloud logs only track mailbox access and sync; endpoint telemetry covers disk copies.' },
      { q: 'Why inspect AV-002 during local collection cases?', a: 'Legacy IMAP4 or POP3 clients allow full mailbox downloads outside modern device controls.' },
      { q: 'How do teams reduce local mailbox exposure?', a: 'Enforce managed devices, shorter cached-mode windows, and policies disabling PST export.' }
    ]
  },
  {
    slug: 'mitre-t1114-002-remote-email-collection',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1114 Remote Email Collection',
    title: 'MITRE ATT&CK T1114 Reference: Auditing Remote Email Collection in Exchange Online',
    description: 'Reference guide for detecting remote email collection via Graph API, EWS, IMAP, and MailItemsAccessed telemetry correlated with AV-007 and AV-005.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1114 remote email collection',
    mitreId: 'T1114',
    relatedRules: ['AV-007', 'AV-005', 'AV-002'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Remote email collection under T1114 accesses cloud mailboxes directly through APIs, OAuth grants, webmail, or legacy mail protocols without touching endpoints. Defenders rely on Purview MailItemsAccessed, SearchQueryInitiated, and Entra OAuth telemetry—flagged by AuditVane rules AV-007, AV-005, and AV-002—to pinpoint accessed folders, identify unauthorized client apps, revoke access tokens, and quantify message exposure.',
    intro: [
      'Because Microsoft 365 exposes mail over REST, Graph, and legacy protocols, unauthorized remote reading leaves purely cloud-side evidence under Collection (T1114).',
      'This reference highlights the key AuditData properties that differentiate automated remote collection from interactive employee email access.'
    ],
    deepDive: [
      'Remote collection commonly pairs MailAccessType Bind or Sync events with unfamiliar AppId GUIDs, scripted user-agents, or legacy IMAP sessions visible across Purview and Entra logs.'
    ],
    scenario: [
      'A third-party app tied to billing@contoso-demo.invalid triggers repeated MailItemsAccessed events from 198.51.100.62 after an AV-005 consent grant. Revoking the grant and inspecting folder scope confirms which invoices were exposed.'
    ],
    fieldTable: [
      ['Operation', 'Exchange mailbox access event', 'MailItemsAccessed, SearchQueryInitiatedExchange'],
      ['AuditData.AppId', 'Application accessing mailbox', 'Unrecognized OAuth client identifier'],
      ['AuditData.OperationProperties.IsThrottled', 'Throttling indicator flag', 'True signals automated volume'],
      ['AuditData.ClientIPAddress', 'Remote client IP address', 'Hosting IP such as 198.51.100.62'],
      ['AuditData.Folders', 'Accessed folder names', 'Inbox, Sent Items, or Archive']
    ],
    comparisonTitle: 'Normal Webmail Access vs. Remote API Collection',
    comparisonHeaders: ['Signal', 'Interactive Employee', 'Remote Collection'],
    comparisonRows: [
      ['Client App', 'Standard Outlook / OWA', 'Unverified OAuth app or IMAP4 client'],
      ['IP Origin', 'Known corporate or home ISP', 'Cloud VPS or proxy infrastructure'],
      ['Volume', 'Selective thread reading', 'Burst binds or targeted keyword queries']
    ],
    jsonTitle: 'Illustrative T1114 Remote Access Event',
    jsonSample: '{\n  "CreationTime": "2026-12-13T14:52:09Z",\n  "Operation": "MailItemsAccessed",\n  "UserId": "billing@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.62",\n  "OperationProperties": [{ "Name": "MailAccessType", "Value": "Bind" }, { "Name": "IsThrottled", "Value": "True" }]\n}',
    jsonWalkthrough: [
      'IsThrottled True paired with an external IP indicates rapid mailbox access exceeding normal human browsing rates.'
    ],
    commandTitle: 'Remote Email Collection KQL',
    commandSample: 'OfficeActivity\n| where Operation == "MailItemsAccessed"\n| summarize Events=count() by UserId, ClientIPAddress, bin(TimeGenerated, 1h)',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                         ClientIPAddress  Events\nbilling@contoso-demo.invalid   198.51.100.62    184',
    triageSteps: [
      'Pivot on AV-007 MailItemsAccessed hits alongside AV-005 OAuth grants.',
      'Check ClientIPAddress and AppId values against authorized mail integrations.',
      'Revoke suspicious app consents, disable legacy protocols, and revoke sessions.',
      'Document exposed folders and message counts for breach scoping.'
    ],
    verificationChecklist: [
      'Unauthorized OAuth apps and legacy protocols are revoked.',
      'Client IP anomalies show zero continuing mailbox access.',
      'Exposed threads containing credentials or financial data are inventoried.'
    ],
    pitfalls: [
      'Throttled Sync events do not list every individual InternetMessageId in audit logs; document potential full-folder exposure when high-volume sync occurs.'
    ],
    faqs: [
      { q: 'Does MailItemsAccessed cover Graph API reads?', a: 'Yes, Purview logs record both Graph and Exchange access events where auditing licenses apply.' },
      { q: 'What does IsThrottled True signify?', a: 'High-rate mail access forced Exchange to throttle audit item logging during the window.' },
      { q: 'Which AuditVane rule catches unverified mail apps?', a: 'AV-005 flags OAuth consents and app role grants used for remote access.' }
    ]
  },
  {
    slug: 'mitre-t1114-003-email-forwarding-rules',
    layoutVariant: 'walkthrough',
    seoTitle: 'MITRE T1114 Email Forwarding Walkthrough',
    title: 'MITRE ATT&CK T1114 Walkthrough: Reconstructing Malicious Email Forwarding Rules',
    description: 'Walk through Exchange inbox rule, mailbox forwarding, and transport rule reconstruction under T1114 using AuditVane rules AV-001 and AV-008.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1114 email forwarding rules',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-008', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Email forwarding rules under T1114 silently copy or redirect corporate messages to attacker-controlled mailboxes or hidden folders. Attackers operate at three layers: user inbox rules, mailbox ForwardingSmtpAddress properties, and tenant transport rules. AuditVane correlates AV-001 and AV-008 across Purview exports so responders locate every diversion rule, inspect impacted mail, remove unauthorized entries, and tighten outbound auto-forwarding controls.',
    intro: [
      'External forwarding provides persistent mailbox visibility under Collection (T1114) long after initial login sessions expire.',
      'Reconstructing all three Exchange forwarding layers ensures containment leaves zero hidden mail copies escaping the tenant.'
    ],
    deepDive: [
      'AV-001 covers personal New-InboxRule, Set-InboxRule, and UpdateInboxRules records, while AV-008 tracks Set-Mailbox forwarding properties, TransportRule changes, and outbound spam filter policy modifications.'
    ],
    scenario: [
      'A compromised vendor manager (vendors@contoso-demo.invalid) shows both an inbox rule hiding bank updates (AV-001) and a Set-Mailbox ForwardingSmtpAddress change (AV-008) from 203.0.113.19. Stripping both layers stops ongoing leakage.'
    ],
    fieldTable: [
      ['Operation', 'Forwarding rule or mailbox cmdlet', 'New-InboxRule, Set-Mailbox, New-TransportRule'],
      ['AuditData.Parameters.ForwardTo', 'Inbox rule recipient target', 'External unauthorized domain'],
      ['AuditData.Parameters.ForwardingSmtpAddress', 'Mailbox-level forward target', 'External copy mailbox'],
      ['AuditData.Parameters.RedirectTo', 'Silent redirect destination', 'Bypasses normal inbox delivery'],
      ['AuditData.ClientIP', 'Origin IP modifying routing', 'External IP like 203.0.113.19']
    ],
    comparisonTitle: 'Three Layers of Exchange Forwarding Persistence',
    comparisonHeaders: ['Layer', 'Detection Rule', 'Cleanup Check'],
    comparisonRows: [
      ['Inbox Rule', 'AV-001', 'Get-InboxRule -IncludeHidden'],
      ['Mailbox Attribute', 'AV-008', 'Get-Mailbox ForwardingSmtpAddress'],
      ['Transport Rule', 'AV-008', 'Get-TransportRule']
    ],
    jsonTitle: 'Illustrative T1114 Forwarding Record',
    jsonSample: '{\n  "CreationTime": "2026-12-14T09:30:11Z",\n  "Operation": "New-InboxRule",\n  "UserId": "vendors@contoso-demo.invalid",\n  "ClientIP": "203.0.113.19",\n  "Parameters": [{ "Name": "RedirectTo", "Value": "drop@external-demo.invalid" }, { "Name": "StopProcessingRules", "Value": "True" }]\n}',
    jsonWalkthrough: [
      'RedirectTo coupled with StopProcessingRules True diverts messages away before downstream routing or user visibility occurs.'
    ],
    commandTitle: 'Sweep All Forwarding Layers',
    commandSample: 'Get-InboxRule -Mailbox "vendors@contoso-demo.invalid" -IncludeHidden\nGet-Mailbox -Identity "vendors@contoso-demo.invalid" | Select-Object ForwardingSmtpAddress, DeliverToMailboxAndForward\nGet-TransportRule | Format-Table Name, State',
    commandOutputTitle: 'Sample Forwarding Check Output',
    commandOutputSample: 'ForwardingSmtpAddress           DeliverToMailboxAndForward\nsmtp:drop@external-demo.invalid True',
    triageSteps: [
      'Load Purview UAL logs into AuditVane and filter both AV-001 and AV-008.',
      'List all external recipient domains referenced across rule and mailbox changes.',
      'Remove unauthorized inbox rules, mailbox forwarding, and transport rules.',
      'Check message trace logs to quantify how many emails exited before cleanup.'
    ],
    verificationChecklist: [
      'All three forwarding layers report clean on impacted accounts.',
      'Outbound spam filter disables unauthorized automatic external forwarding.',
      'Affected message counts are documented from message trace history.'
    ],
    pitfalls: [
      'Deleting inbox rules without reviewing message trace hides whether external auto-forwarding succeeded before containment.'
    ],
    faqs: [
      { q: 'Does Microsoft block auto-forwarding by default?', a: 'Default outbound spam policies restrict external auto-forwarding, though admins or misconfigurations can override it.' },
      { q: 'What is the difference between ForwardTo and RedirectTo?', a: 'RedirectTo sends messages directly as if addressed to the target rather than prefixing a forwarded copy.' },
      { q: 'Do both AV-001 and AV-008 map to T1114?', a: 'Yes, both monitor email collection and diversion inside Exchange Online.' }
    ]
  },
  {
    slug: 'mitre-t1136-003-create-cloud-account-m365',
    layoutVariant: 'hunting',
    seoTitle: 'MITRE T1136 Create Cloud Account Hunt',
    title: 'MITRE ATT&CK T1136 Hunting Guide: Unauthorized Cloud Account Creation in M365',
    description: 'Hunt unauthorized Entra ID user creation, guest invitations, and shadow admin accounts (T1136) correlated with AV-011, AV-004, and AV-009 alerts.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1136 create cloud account M365',
    mitreId: 'T1136',
    relatedRules: ['AV-011', 'AV-004', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Create Account (T1136) occurs when compromised admins create new cloud users or external guest accounts inside Entra ID to survive remediation of the original entry account. Defenders hunt Add user and Invite external user events in AuditLogs, inspect follow-on role grants (AV-011) and MFA changes (AV-004), disable unverified accounts immediately, and tighten guest invitation permissions.',
    intro: [
      'Shadow cloud accounts provide resilient Persistence (T1136) whenever incident teams focus exclusively on the originally compromised employee mailbox.',
      'Correlating account creation events with HR onboarding rosters and role assignments catches rogue identities quickly.'
    ],
    deepDive: [
      'Entra AuditLogs record Add user and Invite external user with the initiating actor, source IP, and assigned properties, making unapproved account creation straightforward to trace.'
    ],
    scenario: [
      'During incident cleanup, logs show admin.ops@contoso-demo.invalid creating backup.svc2@contoso-demo.invalid from 198.51.100.141 with no HR ticket, followed immediately by a role addition (AV-011). Disabling the account stops re-entry.'
    ],
    fieldTable: [
      ['operationName', 'Account provisioning action', 'Add user, Invite external user'],
      ['targetResources.userPrincipalName', 'Newly created cloud identity', 'Generic support, backup, or test name'],
      ['initiatedBy.user.userPrincipalName', 'Admin creating the account', 'Unexpected operator outside HR sync'],
      ['initiatedBy.user.ipAddress', 'Creator IP address', 'Non-corporate address like 198.51.100.141'],
      ['activityDateTime', 'Creation UTC timestamp', 'Clusters with AV-011 or off-hours activity']
    ],
    comparisonTitle: 'Standard HR Provisioning vs. Rogue Account Creation',
    comparisonHeaders: ['Check', 'Authorized Onboarding', 'Shadow Cloud Account'],
    comparisonRows: [
      ['Source System', 'Automated HRIS or SCIM connector', 'Manual admin portal or script from external IP'],
      ['Naming', 'Standard employee format', 'Ambiguous svc, temp, or admin lookalike'],
      ['Post-Create', 'Standard user license only', 'Immediate role grant or MFA setup']
    ],
    jsonTitle: 'Illustrative T1136 Add User Event',
    jsonSample: '{\n  "activityDateTime": "2026-12-14T20:15:30Z",\n  "operationName": "Add user",\n  "initiatedBy": { "user": { "userPrincipalName": "admin.ops@contoso-demo.invalid", "ipAddress": "198.51.100.141" } },\n  "targetResources": [{ "userPrincipalName": "backup.svc2@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Pairing the initiating operator IP against HR automation accounts immediately flags manual shadow account creation.'
    ],
    commandTitle: 'Hunt New Cloud Accounts KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Add user","Invite external user")\n| project ActivityDateTime, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName  NewUser                            Initiator\nAdd user       backup.svc2@contoso-demo.invalid   admin.ops@contoso-demo.invalid',
    triageSteps: [
      'Export Entra AuditLogs covering the entire suspected intrusion window.',
      'Compare every Add user and guest invite against HR onboarding tickets.',
      'Disable unauthorized accounts first, revoke tokens, and strip any AV-011 roles.',
      'Review sign-in activity (AV-009) performed by the newly created identities.'
    ],
    verificationChecklist: [
      'Every account created during the incident window maps to an HR record.',
      'Unapproved cloud and guest accounts are disabled with roles removed.',
      'Guest invitation settings restrict who can add external users.'
    ],
    pitfalls: [
      'Always audit deleted users too; short-lived accounts created and deleted during an intrusion can still perform privileged actions before removal.'
    ],
    faqs: [
      { q: 'Why disable a rogue account instead of deleting it immediately?', a: 'Disabling preserves object references and metadata cleanly while legal and forensic reviews run.' },
      { q: 'Can external guest accounts receive directory roles?', a: 'Yes if misconfigured; always inspect guest memberships during AV-011 reviews.' },
      { q: 'How do teams reduce manual account creation noise?', a: 'Filter known automated provisioning service principals from ad-hoc admin accounts.' }
    ]
  },
  {
    slug: 'mitre-t1485-cloud-data-destruction-m365',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1485 Cloud Data Destruction Hunt',
    title: 'MITRE ATT&CK T1485 Playbook: Detecting Cloud Data Destruction in Microsoft 365',
    description: 'Detect bulk SharePoint deletion, mailbox purges, HardDelete events, and retention tampering under T1485 using AuditVane rules AV-012 and AV-010.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1485 cloud data destruction M365',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-010', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Cloud Data Destruction (T1485) covers unauthorized deletion of SharePoint libraries, OneDrive files, mailbox contents, and Purview retention or audit protections. Responders correlate AuditVane rule AV-012 (HardDelete and compliance tampering) with bulk file-delete operations and role changes (AV-011), lock affected identities immediately, confirm retention lock status, and initiate recovery from Recycle Bins and immutable backups.',
    intro: [
      'Destructive Impact operations (T1485) aim to disrupt business continuity or erase evidence after data theft in Microsoft 365.',
      'Early detection of purge bursts and policy changes protects recoverable copies before retention windows expire.'
    ],
    deepDive: [
      'Exchange records destructive purges as HardDelete and compliance actions, while SharePoint records FileDeleted, FileRecycled, and library removals tied to actor IP and timestamp.'
    ],
    scenario: [
      'An operator account (storage.adm@contoso-demo.invalid) executes HardDelete actions and bulk SharePoint deletions from 192.0.2.92. AV-012 flags the purge, allowing teams to freeze sessions and recover items from the second-stage recycle bin.'
    ],
    fieldTable: [
      ['Operation', 'Deletion or tamper operation', 'HardDelete, FileDeleted, Remove-MailboxSearch'],
      ['AuditData.ObjectId', 'Deleted file or mailbox path', 'High-value site library or archive'],
      ['UserId', 'Executing actor identity', 'Compromised admin or departing employee'],
      ['AuditData.ClientIP', 'Request source IP', 'Unexpected IP like 192.0.2.92'],
      ['CreationTime', 'UTC burst window', 'Rapid multi-file deletion spike']
    ],
    comparisonTitle: 'Routine Cleanup vs. Destructive Impact Burst',
    comparisonHeaders: ['Factor', 'Scheduled Housekeeping', 'T1485 Destruction Event'],
    comparisonRows: [
      ['Volume', 'Small targeted folders', 'Rapid bulk purge across sites'],
      ['Safeguards', 'Retention holds untouched', 'Compliance or hold modification attempted'],
      ['Authorization', 'Approved cleanup ticket', 'No ticket; anomalous IP or off-hours']
    ],
    jsonTitle: 'Illustrative T1485 Purge Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T23:41:08Z",\n  "Operation": "HardDelete",\n  "UserId": "storage.adm@contoso-demo.invalid",\n  "ClientIP": "192.0.2.92",\n  "Workload": "Exchange"\n}',
    jsonWalkthrough: [
      'HardDelete maps directly to AV-012, highlighting permanent-deletion activity demanding urgent retention and recovery checks.'
    ],
    commandTitle: 'Hunt Bulk Cloud Deletions KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("HardDelete","FileDeleted","FileRecycled","FolderDeleted")\n| summarize Deleted=count() by UserId, Workload, bin(TimeGenerated, 15m)\n| where Deleted >= 25',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                             Workload     Deleted\nstorage.adm@contoso-demo.invalid   SharePoint   142',
    triageSteps: [
      'Filter AuditVane logs to AV-012 and search exported CSVs for deletion spikes.',
      'Revoke sessions for actors issuing unauthorized bulk delete or purge commands.',
      'Verify Purview retention policies and litigation holds remain intact.',
      'Initiate recovery from SharePoint Recycle Bins, Recoverable Items, and immutable backups.'
    ],
    verificationChecklist: [
      'Unauthorized deletion sessions are terminated and roles reviewed.',
      'Retention policies and legal holds remain enabled and locked.',
      'Deleted files and emails are staged for verified restoration.'
    ],
    pitfalls: [
      'Relying only on OneDrive Recycle Bin without immutable off-tenant backups leaves organizations vulnerable if privileged settings shorten retention windows.'
    ],
    faqs: [
      { q: 'Does AV-012 catch HardDelete events?', a: 'Yes, engine.js matches harddelete alongside audit config and compliance search operations.' },
      { q: 'How long do SharePoint Recycle Bins retain deleted items?', a: 'Default site and second-stage bins combine to hold items up to 93 days unless altered.' },
      { q: 'Which policy prevents accidental or malicious deletion?', a: 'Locked Purview retention policies preserve immutable copies independent of user deletes.' }
    ]
  },
  {
    slug: 'mitre-t1486-sharepoint-ransomware-triage',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1486 SharePoint Ransomware Triage',
    title: 'MITRE ATT&CK T1486 Reference: Triaging SharePoint and OneDrive Ransomware Signs',
    description: 'Reference guide for identifying rapid file renames, encryption sync bursts, and mass versioning anomalies in SharePoint and OneDrive logs.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1486 SharePoint ransomware triage',
    mitreId: 'T1486',
    relatedRules: ['AV-010', 'AV-012', 'AV-003'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Cloud file encryption impact under T1486 typically manifests inside SharePoint and OneDrive as synchronized mass FileModified, FileRenamed, or FileUploaded bursts from a single endpoint or scripted client. Defenders monitor bulk modification ratios alongside AuditVane AV-010 download spikes and AV-012 tamper alerts, pause sync or revoke device sessions immediately, and restore clean prior versions via OneDrive Files Restore.',
    intro: [
      'Synced cloud drives can propagate endpoint file encryption across shared libraries within minutes under Impact (T1486).',
      'This reference outlines key SharePoint audit fields that distinguish ransomware sync propagation from legitimate bulk editing.'
    ],
    deepDive: [
      'Purview captures extension changes via SourceFileName vs. DestinationFileName on FileRenamed events alongside rapid FileModified counts originating from a single user and client IP.'
    ],
    scenario: [
      'A compromised laptop synced to eng.share@contoso-demo.invalid uploads and renames hundreds of office documents from 203.0.113.150. Revoking the user session and isolating the host stops propagation while version history restores clean copies.'
    ],
    fieldTable: [
      ['Operation', 'File modification lifecycle event', 'FileRenamed, FileModified, FileUploaded'],
      ['AuditData.SourceFileName', 'Original filename before update', 'Standard office document extension'],
      ['AuditData.DestinationFileName', 'Updated filename after rename', 'Unexpected uniform appended extension'],
      ['AuditData.ClientIP', 'Originating sync client IP', 'Single host driving sudden burst'],
      ['AuditData.UserAgent', 'Sync or script client header', 'Unexpected automated client (AV-003)']
    ],
    comparisonTitle: 'Bulk Migration vs. Synced Encryption Burst',
    comparisonHeaders: ['Signal', 'Planned Migration', 'T1486 Encryption Impact'],
    comparisonRows: [
      ['Extension Pattern', 'Original extensions preserved', 'Uniform unknown extension added'],
      ['Operator', 'Approved migration service account', 'Interactive user endpoint outside window'],
      ['Content Health', 'Readable versions uploaded', 'Corrupted overwrites plus ransom note']
    ],
    jsonTitle: 'Illustrative T1486 File Rename Event',
    jsonSample: '{\n  "CreationTime": "2026-12-15T17:10:42Z",\n  "Operation": "FileRenamed",\n  "UserId": "eng.share@contoso-demo.invalid",\n  "ClientIP": "203.0.113.150",\n  "SourceFileName": "Budget_2026.xlsx",\n  "DestinationFileName": "Budget_2026.xlsx.locked"\n}',
    jsonWalkthrough: [
      'Comparing SourceFileName and DestinationFileName highlights systematic extension changes synced into shared cloud libraries.'
    ],
    commandTitle: 'Detect Mass File Rename Bursts KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("FileRenamed","FileModified")\n| summarize Changes=count() by UserId, ClientIP, bin(TimeGenerated, 10m)\n| where Changes >= 50',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                            ClientIP        Changes\neng.share@contoso-demo.invalid    203.0.113.150   312',
    triageSteps: [
      'Identify the single user and endpoint generating abnormal FileRenamed or FileModified counts.',
      'Revoke user sessions and quarantine the infected synced endpoint immediately.',
      'Check AV-010 and AV-012 for parallel exfiltration or retention tampering.',
      'Restore affected SharePoint libraries using verified prior file versions.'
    ],
    verificationChecklist: [
      'Source endpoint is isolated from network and OneDrive sync stopped.',
      'Affected library timestamps mark clean pre-incident restore points.',
      'No secondary users synced corrupted copies back upward.'
    ],
    pitfalls: [
      'Restoring SharePoint versions before isolating the infected endpoint causes OneDrive to immediately re-encrypt and re-upload the newly restored files.'
    ],
    faqs: [
      { q: 'Does versioning help recover SharePoint ransomware?', a: 'Yes, SharePoint keeps prior unencrypted versions unless retention policies are stripped or versions overwritten repeatedly.' },
      { q: 'Why inspect AV-010 alongside encryption alerts?', a: 'Data exfiltration often precedes encryption during double-extortion incidents.' },
      { q: 'How can teams limit sync blast radius?', a: 'Apply least-privilege site permissions and configure Defender/M365 mass-delete alerts.' }
    ]
  },
  {
    slug: 'mitre-t1526-cloud-service-discovery-m365',
    layoutVariant: 'walkthrough',
    seoTitle: 'MITRE T1526 Cloud Service Discovery',
    title: 'MITRE ATT&CK T1526 Walkthrough: Spotting Cloud Service Discovery in M365 Logs',
    description: 'Walk through Cloud Service Discovery (T1526) indicators in Entra ID and Purview logs including tenant enumeration, scripted UAs, and broad searches.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1526 cloud service discovery M365',
    mitreId: 'T1526',
    relatedRules: ['AV-007', 'AV-003', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Cloud Service Discovery (T1526) maps active Microsoft 365 workloads, SharePoint sites, Teams channels, and Entra directory objects after initial access. Because read-only listing rarely creates high-severity errors, defenders hunt scripted user-agents (AV-003), broad keyword searches (AV-007), and unexpected Graph or PowerShell app access (AV-005) to uncover reconnaissance before collection or privilege escalation starts.',
    intro: [
      'After obtaining access, intruders enumerate accessible cloud services, groups, and sites under Discovery (T1526) to locate valuable targets.',
      'This walkthrough connects subtle enumeration clues inside AuditVane exports into a clear pre-collection timeline.'
    ],
    deepDive: [
      'Early reconnaissance often alternates between Graph or Azure PowerShell client apps and broad SharePoint or Exchange search queries looking for payroll, finance, or security documentation.'
    ],
    scenario: [
      'A compromised analyst account (biz.dev@contoso-demo.invalid) authenticates with PowerShell (AV-003) from 198.51.100.33 and runs SharePoint searches for passwords and invoices (AV-007). Early triage catches recon prior to downloads.'
    ],
    fieldTable: [
      ['Operation', 'Search or directory query event', 'SearchQueryInitiatedSharePoint, Get-*'],
      ['AuditData.QueryText', 'Targeted discovery term', 'password, credentials, payroll, banking'],
      ['userAgent', 'Automation or CLI fingerprint', 'PowerShell, python-requests (AV-003)'],
      ['appDisplayName', 'Cloud client queried', 'Microsoft Graph or Azure CLI'],
      ['AuditData.ClientIP', 'Originating recon IP', 'External host like 198.51.100.33']
    ],
    comparisonTitle: 'Admin Inventory Task vs. Recon Discovery',
    comparisonHeaders: ['Factor', 'Approved IT Audit', 'T1526 Reconnaissance'],
    comparisonRows: [
      ['Identity', 'Authorized engineering or SecOps', 'Sales, finance, or standard user account'],
      ['Keywords', 'Targeted support case terms', 'Broad credential and financial terms'],
      ['Client', 'Managed admin workstation', 'Unexpected CLI from external IP']
    ],
    jsonTitle: 'Illustrative T1526 Search Event',
    jsonSample: '{\n  "CreationTime": "2026-12-16T11:08:27Z",\n  "Operation": "SearchQueryInitiatedSharePoint",\n  "UserId": "biz.dev@contoso-demo.invalid",\n  "ClientIP": "198.51.100.33",\n  "QueryText": "password OR payroll"\n}',
    jsonWalkthrough: [
      'Sensitive keywords in SearchQueryInitiatedSharePoint match AV-007 directly, elevating discovery activity for immediate review.'
    ],
    commandTitle: 'Discovery Search & CLI Hunt KQL',
    commandSample: 'OfficeActivity\n| where Operation startswith "SearchQueryInitiated"\n| project TimeGenerated, UserId, ClientIP, Operation',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                         ClientIP        Operation\nbiz.dev@contoso-demo.invalid   198.51.100.33   SearchQueryInitiatedSharePoint',
    triageSteps: [
      'Inspect AV-007 search alerts alongside AV-003 scripted client hits.',
      'Confirm whether the account owner legitimately uses CLI or Graph tools.',
      'Review subsequent file downloads (AV-010) or mailbox access events.',
      'Revoke sessions and restrict overly broad directory read permissions if abused.'
    ],
    verificationChecklist: [
      'Discovery queries are matched to verified user or IT sessions.',
      'Any exposed credential files found via search are rotated.',
      'Unneeded PowerShell or Graph CLI access is restricted.'
    ],
    pitfalls: [
      'Standard tenant settings allow broad read access across SharePoint sites and directory objects; review site permissions alongside user-activity alerts.'
    ],
    faqs: [
      { q: 'Does AV-007 flag SharePoint discovery queries?', a: 'Yes, SearchQueryInitiatedSharePoint triggers AV-007 when financial or credential keywords appear.' },
      { q: 'Why watch standard users using Graph PowerShell?', a: 'Non-IT accounts rarely run CLI queries interactively against tenant APIs.' },
      { q: 'Which tactic follows Discovery most commonly?', a: 'Collection (T1114 / T1530) or Privilege Escalation (T1098) often follows reconnaissance quickly.' }
    ]
  },
  {
    slug: 'mitre-t1528-steal-app-access-token-entra',
    layoutVariant: 'hunting',
    seoTitle: 'MITRE T1528 Steal App Access Token Hunt',
    title: 'MITRE ATT&CK T1528 Hunting Guide: Steal Application Access Token in Entra ID',
    description: 'Hunt illicit OAuth app consents, broad delegated scopes, and unauthorized API token issuance (T1528) using AuditVane rules AV-005, AV-003, and AV-007.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1528 steal app access token Entra',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-003', 'AV-007'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Steal Application Access Token (T1528) abuses OAuth consents or app credentials to obtain bearer tokens for Microsoft 365 APIs without storing user passwords. AuditVane rule AV-005 detects consent and app role grant operations inside Entra AuditLogs. Analysts review requested permissions, correlate scripted API access (AV-003) and mailbox reads (AV-007), revoke malicious grants, and enforce admin consent workflows.',
    intro: [
      'OAuth consent abuse gives external apps direct delegated access to mail and files under Credential Access (T1528).',
      'Systematic hunting across enterprise app grants stops silent API harvesting that bypasses password-reset containment.'
    ],
    deepDive: [
      'Reviewing modifiedProperties on Consent to application and Add OAuth2PermissionGrant entries distinguishes harmless profile logins from risky Mail.Read or Files.ReadWrite permissions.'
    ],
    scenario: [
      'Employee pm@contoso-demo.invalid consents to an unverified calendar helper from 192.0.2.195 requesting Mail.Read. AV-005 alerts on the grant before sustained Graph API reading expands.'
    ],
    fieldTable: [
      ['operationName', 'OAuth consent or grant event', 'Consent to application, Add OAuth2PermissionGrant'],
      ['targetResources.displayName', 'Application display name', 'Unverified lookalike productivity tool'],
      ['modifiedProperties.newValue', 'Granted permission scopes', 'Mail.Read, Mail.Send, Files.Read.All'],
      ['initiatedBy.user.userPrincipalName', 'User or admin approving app', 'Non-IT user approving broad API scope'],
      ['initiatedBy.user.ipAddress', 'IP where consent occurred', 'External IP like 192.0.2.195']
    ],
    comparisonTitle: 'Trusted SaaS Integration vs. Risky OAuth Grant',
    comparisonHeaders: ['Attribute', 'Approved Integration', 'Illicit Token Grant'],
    comparisonRows: [
      ['Verification', 'Verified publisher in app catalog', 'Unverified external tenant registration'],
      ['Permissions', 'Minimal profile read scopes', 'Broad mail, send, or cloud storage scopes'],
      ['Governance', 'Admin-consented with owner record', 'Self-approved from email link']
    ],
    jsonTitle: 'Illustrative T1528 Consent Event',
    jsonSample: '{\n  "activityDateTime": "2026-12-16T15:02:14Z",\n  "operationName": "Add OAuth2PermissionGrant",\n  "initiatedBy": { "user": { "userPrincipalName": "pm@contoso-demo.invalid", "ipAddress": "192.0.2.195" } },\n  "targetResources": [{ "displayName": "MailHelper Free", "modifiedProperties": [{ "displayName": "Scope", "newValue": "Mail.Read offline_access" }] }]\n}',
    jsonWalkthrough: [
      'Pairing Mail.Read with offline_access gives long-lived remote mailbox access until the grant is explicitly revoked.'
    ],
    commandTitle: 'Hunt OAuth Grants & Permissions KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal")',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName               App\nAdd OAuth2PermissionGrant   MailHelper Free',
    triageSteps: [
      'Filter AuditVane logs to AV-005 and inspect every granted permission scope.',
      'Flag unverified apps requesting Mail, Files, or Directory scopes.',
      'Revoke suspicious OAuth2PermissionGrants and block the Enterprise Application.',
      'Switch tenant consent settings to require admin approval for unverified apps.'
    ],
    verificationChecklist: [
      'Suspicious grants and refreshable app tokens are revoked.',
      'Affected users show zero ongoing AV-007 API mailbox access.',
      'Admin consent workflow protects the tenant going forward.'
    ],
    pitfalls: [
      'Changing the user password leaves offline_access OAuth tokens usable until the underlying OAuth2PermissionGrant is deleted explicitly.'
    ],
    faqs: [
      { q: 'What does offline_access allow an OAuth app to do?', a: 'It issues refresh tokens so the app can renew API access silently over time.' },
      { q: 'Does AV-005 cover both delegated and app-role grants?', a: 'Yes, it monitors consent grants, OAuth2PermissionGrants, and app role assignments.' },
      { q: 'How do teams prevent user consent abuse?', a: 'Restrict user consent to verified publishers and low-impact permissions with admin approval workflow.' }
    ]
  },
  {
    slug: 'mitre-t1530-cloud-storage-exfil-m365',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1530 Cloud Storage Audit Playbook',
    title: 'MITRE ATT&CK T1530 Playbook: Auditing Data from Cloud Storage in M365',
    description: 'Audit unauthorized SharePoint and OneDrive file downloads, anonymous links, and bulk cloud storage access (T1530) with AV-010, AV-005, and AV-009.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1530 cloud storage exfil M365',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-005', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Data from Cloud Storage (T1530) captures unauthorized collection of corporate files housed in SharePoint and OneDrive. AuditVane rule AV-010 surfaces sharing-link creation and download bursts (three or more FileDownloaded or FileSyncDownloadedFull events per actor). Responders validate access context via AV-009 IPs, revoke external links, check OAuth file scopes (AV-005), and inventory impacted documents for breach reporting.',
    intro: [
      'Centralized cloud repositories expose high-value IP, contracts, and PII under Collection (T1530) once an account or OAuth app is compromised.',
      'This playbook guides analysts from initial AV-010 alerts through accurate document-level exposure scoping.'
    ],
    deepDive: [
      'Correlating SharePoint Workload events with Entra sign-in IPs separates legitimate remote downloads from unusual bulk scraping across unrelated site collections.'
    ],
    scenario: [
      'After an anomalous login from 198.51.100.222 (AV-009), account rd.lead@contoso-demo.invalid downloads nine engineering files and generates a CompanyLinkCreated event. AV-010 consolidates the exposure list in minutes.'
    ],
    fieldTable: [
      ['Operation', 'SharePoint/OneDrive access event', 'FileDownloaded, FileSyncDownloadedFull'],
      ['AuditData.ObjectId', 'Full file path downloaded', 'Sensitive R&D, HR, or finance sites'],
      ['AuditData.SourceFileName', 'Accessed filename', 'Specs, financials, customer exports'],
      ['AuditData.ClientIP', 'Downloading client IP', 'Unexpected IP like 198.51.100.222'],
      ['UserId', 'Actor performing collection', 'Compromised or departing user']
    ],
    comparisonTitle: 'Routine Collaboration vs. T1530 Cloud Collection',
    comparisonHeaders: ['Factor', 'Normal Site Use', 'Unauthorized Collection'],
    comparisonRows: [
      ['Folder Scope', 'User assigned team libraries', 'Unrelated HR, legal, and finance sites'],
      ['Access Mode', 'Interactive browser edits', 'Burst downloads or public links'],
      ['Network Context', 'Corporate VPN or known ISP', 'Flagged proxy or foreign IP (AV-009)']
    ],
    jsonTitle: 'Illustrative T1530 File Download Event',
    jsonSample: '{\n  "CreationTime": "2026-12-17T10:44:01Z",\n  "Operation": "FileDownloaded",\n  "UserId": "rd.lead@contoso-demo.invalid",\n  "ClientIP": "198.51.100.222",\n  "SourceFileName": "Customer_Export.csv"\n}',
    jsonWalkthrough: [
      'Repeated FileDownloaded records from an unfamiliar IP trigger AV-010 once the actor reaches three downloads in the dataset.'
    ],
    commandTitle: 'Audit Cloud File Downloads KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("FileDownloaded","FileSyncDownloadedFull","AnonymousLinkCreated")\n| summarize Count=count() by UserId, ClientIP, Operation',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                         ClientIP         Operation       Count\nrd.lead@contoso-demo.invalid   198.51.100.222   FileDownloaded  9',
    triageSteps: [
      'Filter AuditVane results to AV-010 and export the complete list of affected files.',
      'Check AV-009 and Entra logs to verify whether the source IP belongs to the user.',
      'Revoke suspicious anonymous or company-wide sharing links immediately.',
      'Classify downloaded documents for privacy, IP, or regulatory notification needs.'
    ],
    verificationChecklist: [
      'All unauthorized sharing links are disabled and audited.',
      'Downloaded files are classified and logged with UTC timestamps.',
      'External sharing and DLP policies cover sensitive repositories.'
    ],
    pitfalls: [
      'FilePreviewed events can indicate sensitive viewing without generating FileDownloaded rows; review both when scoping high-sensitivity folders.'
    ],
    faqs: [
      { q: 'Which AV-010 threshold flags bulk downloads?', a: 'Three or more FileDownloaded or FileSyncDownloadedFull rows per actor inside the loaded files.' },
      { q: 'Should teams check departing employees for T1530?', a: 'Yes, combining FileDownloaded bursts with personal cloud uploads helps catch insider collection.' },
      { q: 'Can OAuth apps trigger cloud storage collection?', a: 'Yes, audit AV-005 for Files.Read scopes during every SharePoint incident.' }
    ]
  },
  {
    slug: 'mitre-t1534-internal-spearphishing-m365',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1534 Internal Spearphishing',
    title: 'MITRE ATT&CK T1534 Reference: Triaging Internal Spearphishing from M365 Logs',
    description: 'Reference guide for triaging internal spearphishing sent from compromised Microsoft 365 mailboxes (T1534) using AV-001, AV-007, and AV-008.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1534 internal spearphishing M365',
    mitreId: 'T1534',
    relatedRules: ['AV-001', 'AV-007', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Internal spearphishing (T1534) leverages a hijacked corporate mailbox to send trusted phishing lures or fraudulent requests to colleagues and partners. Attackers hide replies with inbox rules (AV-001) after searching threads (AV-007). Responders inspect Send events, trace downstream recipients via message trace, purge delivered lures, remove concealment rules, and verify secondary victims for login or OAuth anomalies.',
    intro: [
      'Messages originating from an authenticated coworker bypass sender-reputation filters and earn immediate trust under Lateral Movement (T1534).',
      'Pairing Exchange Send logs with concealment-rule checks scopes both the initial hijacked sender and every internal recipient.'
    ],
    deepDive: [
      'Purview Send events expose outbound bursts and shared subject lines, while AV-001 rules targeting reply keywords prove the attacker actively concealed recipient warnings.'
    ],
    scenario: [
      'Compromised account hr.coord@contoso-demo.invalid sends 60 internal messages with a shared document lure from 203.0.113.71 and creates an AV-001 rule hiding replies. Message trace identifies recipients for rapid remediation.'
    ],
    fieldTable: [
      ['Operation', 'Exchange send or rule event', 'Send, New-InboxRule, UpdateInboxRules'],
      ['AuditData.Item.Subject', 'Email subject sent to peers', 'Urgent document, invoice, or payroll lure'],
      ['AuditData.ClientIPAddress', 'Sending client IP', 'Unexpected external IP like 203.0.113.71'],
      ['UserId', 'Compromised sender mailbox', 'Trusted internal HR, IT, or finance user'],
      ['AuditData.RecipientCount', 'Number of recipients if logged', 'Sudden internal fan-out spike']
    ],
    comparisonTitle: 'Routine Internal Broadcast vs. T1534 Lure Burst',
    comparisonHeaders: ['Trait', 'Legitimate Announcement', 'Internal Spearphishing'],
    comparisonRows: [
      ['Concealment', 'No reply-hiding inbox rules', 'Co-occurs with AV-001 Delete/Move rule'],
      ['Source IP', 'Normal employee endpoint', 'Anomalous external IP or AV-003 UA'],
      ['Content Link', 'Corporate SharePoint domain', 'External credential prompt or PDF lure']
    ],
    jsonTitle: 'Illustrative T1534 Outbound Send Event',
    jsonSample: '{\n  "CreationTime": "2026-12-17T13:18:45Z",\n  "Operation": "Send",\n  "UserId": "hr.coord@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.71",\n  "Item": { "Subject": "Updated Bonus Schedule" }\n}',
    jsonWalkthrough: [
      'Pairing this outbound Send IP with AV-001 inbox rule logs establishes attacker control and flags the exact subject for tenant-wide purge.'
    ],
    commandTitle: 'Trace & Purge Internal Lure Check',
    commandSample: 'Get-MessageTrace -SenderAddress "hr.coord@contoso-demo.invalid" -StartDate (Get-Date).AddDays(-2) -EndDate (Get-Date)\n# Follow up with Defender Threat Explorer or Purview Content Search for purge.',
    commandOutputTitle: 'Sample Trace Summary',
    commandOutputSample: 'SenderAddress                   Subject                  RecipientCount\nhr.coord@contoso-demo.invalid   Updated Bonus Schedule   60',
    triageSteps: [
      'Contain the hijacked sender by revoking sessions and resetting credentials.',
      'Strip AV-001 hiding rules and inspect Sent Items plus Deleted Items.',
      'Use message trace to list every internal and external recipient of the lure.',
      'Purge delivered lure messages and check recipients for follow-on sign-in anomalies.'
    ],
    verificationChecklist: [
      'Hijacked sender mailbox has zero unauthorized rules or forwarding.',
      'Delivered internal lures are purged across recipient mailboxes.',
      'Recipients who clicked or replied are screened for secondary compromise.'
    ],
    pitfalls: [
      'Purging messages only from the sender Sent Items leaves live lures sitting inside every recipient inbox; run tenant-wide message search and purge.'
    ],
    faqs: [
      { q: 'Why do internal phishing emails evade external gateways?', a: 'They originate from legitimate tenant mailboxes with valid authentication headers.' },
      { q: 'Should responders notify external partner recipients?', a: 'Yes, coordinate with legal and comms to alert external partners targeted during the window.' },
      { q: 'Which AuditVane rule commonly accompanies T1534?', a: 'AV-001 captures inbox rules created to hide recipient warning replies.' }
    ]
  },
  {
    slug: 'mitre-t1550-001-app-access-token-replay',
    layoutVariant: 'walkthrough',
    seoTitle: 'MITRE T1550 Application Token Replay',
    title: 'MITRE ATT&CK T1550 Walkthrough: Detecting Application Access Token Replay',
    description: 'Walk through token replay detection (T1550) in Entra ID and Purview logs using AuditVane rules AV-003, AV-009, and AV-005 correlation.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1550 app access token replay',
    mitreId: 'T1550',
    relatedRules: ['AV-003', 'AV-009', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Application Access Token replay under Use Alternate Authentication Material (T1550) reuses valid session or bearer tokens from different infrastructure without re-entering passwords or MFA. Responders spot replay by correlating scripted user-agents (AV-003), sudden IP or country shifts (AV-009), and matching Entra SessionId values, then revoke refresh tokens, tighten token-binding controls, and audit downstream actions.',
    intro: [
      'Replaying valid tokens bypasses interactive authentication completely, making post-login anomalies critical under Defense Evasion (T1550).',
      'This walkthrough traces how a single SessionId pivoting across two networks exposes token replay inside AuditVane.'
    ],
    deepDive: [
      'When attackers reuse a captured browser session or bearer token from automation tooling, Entra records matching user and session correlation values alongside mismatched IPs, OS fingerprints, and AV-003 user-agents.'
    ],
    scenario: [
      'Interactive login for exec.vp@contoso-demo.invalid begins on 192.0.2.30, yet minutes later Exchange logs record automated requests from 198.51.100.160 with python-requests (AV-003). Revoking sessions immediately invalidates the replayed token.'
    ],
    fieldTable: [
      ['userAgent', 'Client HTTP agent header', 'Programmatic library triggers AV-003'],
      ['ipAddress', 'Origin IP executing API calls', 'Differs from original login IP'],
      ['correlationId / sessionId', 'Session linkage identifier', 'Links replay to original authentication'],
      ['location.countryOrRegion', 'IP geolocation country', 'Country jump triggers AV-009'],
      ['appDisplayName', 'Resource accepting the token', 'Exchange Online or Microsoft Graph']
    ],
    comparisonTitle: 'Normal Roaming Session vs. Token Replay',
    comparisonHeaders: ['Factor', 'Legitimate Network Switch', 'Token Replay Event'],
    comparisonRows: [
      ['User-Agent', 'Same desktop browser version', 'Switches to curl, axios, or python-requests'],
      ['Device Trust', 'Managed compliant device', 'Drops device compliance claims'],
      ['Action Profile', 'Ordinary email/docs work', 'Immediate AV-001 rule or AV-007 searches']
    ],
    jsonTitle: 'Illustrative T1550 Replay Pair',
    jsonSample: '{\n  "userPrincipalName": "exec.vp@contoso-demo.invalid",\n  "initialLoginIP": "192.0.2.30",\n  "replayIP": "198.51.100.160",\n  "replayUserAgent": "python-requests/2.32.0",\n  "ruleHits": ["AV-003", "AV-009"]\n}',
    jsonWalkthrough: [
      'The jump from an office IP to a scripted client on an external IP highlights classic alternate-material replay for immediate revocation.'
    ],
    commandTitle: 'Revoke Replayed Sessions & Review KQL',
    commandSample: 'Revoke-MgUserSignInSession -UserId "exec.vp@contoso-demo.invalid"\nSigninLogs | where UserAgent has_any ("python","axios","curl","go-http")',
    commandOutputTitle: 'Sample Revocation Result',
    commandOutputSample: 'Value\n-----\nTrue',
    triageSteps: [
      'Combine Entra Sign-In JSON and Purview UAL CSV inside AuditVane.',
      'Pivot on AV-003 user-agent alerts and AV-009 multi-IP actors.',
      'Call Revoke-MgUserSignInSession to invalidate active refresh tokens.',
      'Audit all actions performed from the replay IP before resetting user access.'
    ],
    verificationChecklist: [
      'Active refresh tokens are revoked across Entra ID apps.',
      'Password reset and MFA device verification are completed.',
      'Continuous Access Evaluation and phishing-resistant MFA are evaluated.'
    ],
    pitfalls: [
      'Resetting a user password alone may not terminate short-lived bearer tokens immediately; pair resets with explicit session revocation and CAE policies.'
    ],
    faqs: [
      { q: 'Which AuditVane rule directly maps to T1550?', a: 'AV-003 flags programmatic user-agents commonly seen during token replay.' },
      { q: 'What helps resist session token theft?', a: 'Phishing-resistant FIDO2/passkeys, token protection policies, and compliant device requirements.' },
      { q: 'Does Revoke-MgUserSignInSession drop existing access instantly?', a: 'It invalidates refresh tokens immediately; Continuous Access Evaluation speeds bearer revocation.' }
    ]
  },
  {
    slug: 'mitre-t1556-006-mfa-hijack-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'MITRE T1556 MFA Hijack Hunting Guide',
    title: 'MITRE ATT&CK T1556 Hunting Guide: Detecting Multi-Factor Auth Hijack in Entra',
    description: 'Hunt unauthorized MFA modifications, method deletions, and StrongAuth tampering (T1556) in Entra ID AuditLogs using AV-004, AV-006, and AV-011.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1556 MFA hijack Entra logs',
    mitreId: 'T1556',
    relatedRules: ['AV-004', 'AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Modify Authentication Process (T1556) in Entra ID targets MFA enrollment and enforcement to weaken or hijack second-factor protection. AuditVane rules AV-004 and AV-011 surface security info additions, deletions, and StrongAuth disablement across AuditLogs. Analysts verify every method modification out-of-band, revert unauthorized authentication policies, inspect preceding AV-006 risk events, and require phishing-resistant enrollment controls.',
    intro: [
      'Altering MFA registration or disabling strong authentication lets intruders preserve access under Credential Access and Defense Evasion (T1556).',
      'Proactive hunting flags suspicious security-info churn before password resets inadvertently lock out rightful owners.'
    ],
    deepDive: [
      'Entra emits separate AuditLogs entries when users register a device, admins add fallback numbers, or policies exempt accounts from MFA enforcement.'
    ],
    scenario: [
      'A hunt detects Disable StrongAuth alongside a new security info update on finance.vp@contoso-demo.invalid from 203.0.113.188. AV-004 and AV-011 trigger simultaneously, prompting immediate rollback and out-of-band verification.'
    ],
    fieldTable: [
      ['operationName', 'MFA or auth policy change', 'Registered security info, Disable StrongAuth'],
      ['targetResources.userPrincipalName', 'Affected identity', 'Executive, finance, or admin user'],
      ['initiatedBy.user.userPrincipalName', 'Actor modifying MFA', 'Self-service vs. unexpected admin'],
      ['initiatedBy.user.ipAddress', 'Request IP address', 'Anomalous IP like 203.0.113.188'],
      ['result', 'Modification outcome', 'success confirms changed MFA state']
    ],
    comparisonTitle: 'Valid MFA Recovery vs. T1556 Hijack',
    comparisonHeaders: ['Check', 'Helpdesk Verified Reset', 'Unauthorized Hijack'],
    comparisonRows: [
      ['Identity Proofing', 'Live video or manager approval', 'None; no corresponding IT ticket'],
      ['Context', 'New phone replacement event', 'Follows AV-006 risk or AV-009 shift'],
      ['Policy State', 'MFA stays strictly enforced', 'Fallback weak method added or disabled']
    ],
    jsonTitle: 'Illustrative T1556 MFA Change Log',
    jsonSample: '{\n  "activityDateTime": "2026-12-18T09:50:12Z",\n  "operationName": "User deleted security info",\n  "initiatedBy": { "user": { "userPrincipalName": "finance.vp@contoso-demo.invalid", "ipAddress": "203.0.113.188" } },\n  "targetResources": [{ "userPrincipalName": "finance.vp@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Deletion of an existing security info method from an unknown IP is a strong hijack signal flagged automatically by AV-004.'
    ],
    commandTitle: 'Hunt MFA & StrongAuth Changes KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("security info","StrongAuth","Authentication Method")',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName                Target\nUser deleted security info   finance.vp@contoso-demo.invalid',
    triageSteps: [
      'Triage AV-004 and AV-011 alerts to list all MFA additions, deletions, or policy changes.',
      'Confirm changes out-of-band directly with the account holder.',
      'Remove unverified MFA methods and re-enable StrongAuth enforcement immediately.',
      'Audit Conditional Access policies for newly introduced exclusion groups.'
    ],
    verificationChecklist: [
      'Only user-verified authentication methods remain attached.',
      'Conditional Access exclusion groups contain zero unauthorized accounts.',
      'Sessions active during the change window are revoked.'
    ],
    pitfalls: [
      'Check Conditional Access policy group exclusions alongside individual user MFA methods; adding a user to an exclusion group weakens MFA silently.'
    ],
    faqs: [
      { q: 'Does AV-004 flag MFA method deletion?', a: 'Yes, user deleted security info directly triggers AV-004.' },
      { q: 'Which rule flags Disable StrongAuth?', a: 'AV-011 matches disable strongauth operations alongside role changes.' },
      { q: 'How should helpdesks prevent social-engineered MFA resets?', a: 'Enforce strict out-of-band identity proofing and short-lived Temporary Access Passes.' }
    ]
  },
  {
    slug: 'mitre-t1562-008-disable-cloud-logs-m365',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1562 Disable Cloud Logs Playbook',
    title: 'MITRE ATT&CK T1562 Playbook: Hunting Disabled or Tampered Cloud Logs in M365',
    description: 'Detect disabled Unified Audit Logging, mailbox audit bypasses, and eDiscovery tampering (T1562) using AuditVane rule AV-012 and verification checks.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1562 disable cloud logs M365',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Disable Cloud Logs (T1562) attempts to blind incident responders by disabling Unified Audit Logging, configuring mailbox audit bypasses, or deleting compliance searches. AuditVane rule AV-012 alerts on Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, and HardDelete events. Teams immediately verify ingestion status, preserve external log exports, revert bypasses, and investigate preceding privilege escalations (AV-011).',
    intro: [
      'Suppressing telemetry under Defense Evasion (T1562) masks follow-on persistence, mailbox access, and exfiltration inside Microsoft 365.',
      'This playbook pairs AV-012 detection with fast validation commands to restore cloud visibility quickly.'
    ],
    deepDive: [
      'Tampering events require privileged Exchange or Compliance roles; correlating AV-012 with AV-011 often reveals both the elevation path and the attempted blinding step.'
    ],
    scenario: [
      'Audit logs capture Set-MailboxAuditBypassAssociation and Set-AdminAuditLogConfig from 198.51.100.244 under comp.admin@contoso-demo.invalid. Responders re-enable ingestion immediately and lock down elevated admin sessions.'
    ],
    fieldTable: [
      ['Operation', 'Logging or compliance cmdlet', 'Set-AdminAuditLogConfig, Remove-MailboxSearch'],
      ['AuditData.Parameters', 'Disabled flag or target', 'UnifiedAuditLogIngestionEnabled=False'],
      ['UserId', 'Admin executing tamper step', 'Recently elevated account'],
      ['AuditData.ClientIP', 'Originating command IP', 'Unexpected IP like 198.51.100.244'],
      ['AuditData.ResultStatus', 'Cmdlet outcome', 'Succeeded triggers urgent rebuild']
    ],
    comparisonTitle: 'Routine Audit Check vs. T1562 Tampering',
    comparisonHeaders: ['Factor', 'Approved Compliance Work', 'Log Impairment'],
    comparisonRows: [
      ['Direction', 'Enabling or verifying retention', 'Disabling ingestion or deleting searches'],
      ['Approval', 'Security/legal change request', 'No ticket; sudden off-hours action'],
      ['Follow-on', 'Normal audit review continues', 'Gap appears in Purview event timeline']
    ],
    jsonTitle: 'Illustrative T1562 Logging Tamper Log',
    jsonSample: '{\n  "CreationTime": "2026-12-18T19:02:11Z",\n  "Operation": "Set-AdminAuditLogConfig",\n  "UserId": "comp.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.244",\n  "Parameters": [{ "Name": "UnifiedAuditLogIngestionEnabled", "Value": "False" }]\n}',
    jsonWalkthrough: [
      'UnifiedAuditLogIngestionEnabled set to False requires immediate manual verification that tenant logging is active again.'
    ],
    commandTitle: 'Restore & Verify Cloud Audit State',
    commandSample: 'Get-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled\nGet-MailboxAuditBypassAssociation -ResultSize Unlimited',
    commandOutputTitle: 'Sample Verification Output',
    commandOutputSample: 'UnifiedAuditLogIngestionEnabled\n-------------------------------\nTrue',
    triageSteps: [
      'Filter AuditVane logs to AV-012 and inspect every config or compliance change.',
      'Verify UnifiedAuditLogIngestionEnabled is True and review bypass associations.',
      'Export surviving Purview and Entra logs externally before retention expires.',
      'Trace initiating admin accounts back to AV-011 role changes and revoke sessions.'
    ],
    verificationChecklist: [
      'Unified Audit Logging is verified enabled across the tenant.',
      'No unauthorized mailbox audit bypass associations exist.',
      'Surviving telemetry is backed up outside the tenant.'
    ],
    pitfalls: [
      'When Unified Audit Logging is disabled, missing rows are not proof of inactivity; pivot to Entra Sign-In logs and message trace to reconstruct the blind gap.'
    ],
    faqs: [
      { q: 'Which AuditVane rule monitors audit log tampering?', a: 'AV-012 covers Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, and HardDelete.' },
      { q: 'Does disabling mailbox auditing stop Entra Sign-In logs?', a: 'No, Entra Sign-In and AuditLogs run independently of Exchange audit settings.' },
      { q: 'What prevents unauthorized log tampering?', a: 'Strict least-privilege admin roles, PIM approvals, and streaming alerts to external storage.' }
    ]
  },
  {
    slug: 'mitre-t1566-002-spearphishing-link-m365',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1566 Spearphishing Link Triage',
    title: 'MITRE ATT&CK T1566 Reference: Triaging Spearphishing Link Incidents in M365',
    description: 'Reference guide for connecting spearphishing link clicks (T1566) to subsequent Entra ID risk alerts, token replay, and inbox rule creation.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1566 spearphishing link M365',
    mitreId: 'T1566',
    relatedRules: ['AV-006', 'AV-003', 'AV-001'],
    readTime: '6 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Spearphishing Link (T1566) initiates cloud intrusions by directing employees to credential or session-capture pages. Because basic Purview logs omit external browser navigation, responders pivot from mail-click records into Entra ID risk flags (AV-006), scripted post-login clients (AV-003), and mailbox hiding rules (AV-001) to prove whether a click converted into an active takeover.',
    intro: [
      'Phishing links remain the primary Initial Access trigger (T1566) leading to Microsoft 365 account compromise and fraud.',
      'This reference connects link-click reporting to the cloud authentication and mailbox artifacts that prove real impact.'
    ],
    deepDive: [
      'A link click alone does not confirm breach; defenders establish compromise by correlating the click timestamp with subsequent risky sign-ins, unexpected IPs, or inbox rules.'
    ],
    scenario: [
      'After sales.rep@contoso-demo.invalid clicks a spoofed document link, Defender flags the URL while AuditVane shows an AV-006 risk event followed by an AV-001 rule from 192.0.2.77—confirming account takeover.'
    ],
    fieldTable: [
      ['UrlClickEvents / Subject', 'Email gateway click record', 'Reported phishing lure timestamp'],
      ['riskLevelDuringSignIn', 'Entra risk score post-click', 'medium or high flags AV-006'],
      ['ipAddress', 'Sign-in IP post-click', 'Mismatch vs. employee click IP'],
      ['userAgent', 'Client software post-click', 'Scripted agent triggers AV-003'],
      ['Operation', 'First post-login mailbox change', 'New-InboxRule triggers AV-001']
    ],
    comparisonTitle: 'Harmless Click vs. Converted Account Takeover',
    comparisonHeaders: ['Stage', 'Click Without Compromise', 'Active Takeover'],
    comparisonRows: [
      ['Entra Risk', 'No anomalous login after click', 'AV-006 risk or unfamiliar IP login'],
      ['Session Agent', 'Normal managed browser only', 'Unexpected AV-003 client appears'],
      ['Mailbox State', 'Zero rule or consent changes', 'AV-001 rule or AV-005 consent added']
    ],
    jsonTitle: 'Illustrative T1566 Post-Click Sequence',
    jsonSample: '{\n  "userPrincipalName": "sales.rep@contoso-demo.invalid",\n  "clickTime": "2026-12-19T08:02:00Z",\n  "suspiciousLoginIP": "192.0.2.77",\n  "followOnRule": "AV-001",\n  "assessment": "compromise_confirmed"\n}',
    jsonWalkthrough: [
      'Aligning click timestamps with external login IPs and mailbox rule creation converts a noisy phishing ticket into verified incident scope.'
    ],
    commandTitle: 'Link Click to Sign-In Correlation KQL',
    commandSample: 'SigninLogs\n| where UserPrincipalName == "sales.rep@contoso-demo.invalid"\n| project TimeGenerated, IPAddress, RiskLevelDuringSignIn, UserAgent',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'TimeGenerated         IPAddress   RiskLevel  UserAgent\n2026-12-19T08:05:12Z  192.0.2.77  high       axios/1.7.7',
    triageSteps: [
      'Record exact UTC click timestamps and target UPNs from email security alerts.',
      'Load Entra Sign-In and Purview logs spanning 48 hours around the click.',
      'Check AV-006, AV-003, and AV-001 hits to separate harmless clicks from takeovers.',
      'Revoke sessions, reset passwords, and purge the phishing campaign tenant-wide.'
    ],
    verificationChecklist: [
      'Clicking users are cleared or contained with revoked tokens.',
      'Sender domains and malicious URLs are blocked and purged.',
      'MFA methods and OAuth grants are checked on impacted accounts.'
    ],
    pitfalls: [
      'Do not wait for phishing-page forensics to contain an active takeover; clear AV-006/AV-001 hits immediately to stop fraud first.'
    ],
    faqs: [
      { q: 'Does clicking a link always require a password reset?', a: 'Not if zero credentials or sessions were exposed, though organizations often reset out of caution.' },
      { q: 'Which rule best signals session replay after a phishing link?', a: 'AV-003 flags scripted agents and AV-009 flags rapid IP or country shifts.' },
      { q: 'What MFA type resists link-based credential theft best?', a: 'Phishing-resistant FIDO2/passkeys bound to the authentic origin resist relay pages.' }
    ]
  },
  {
    slug: 'mitre-t1567-002-exfil-cloud-storage-m365',
    layoutVariant: 'walkthrough',
    seoTitle: 'MITRE T1567 Exfil to Cloud Storage Guide',
    title: 'MITRE ATT&CK T1567 Walkthrough: Detecting Exfiltration to Cloud Storage',
    description: 'Walk through Exfiltration to Cloud Storage (T1567) signals inside M365 logs covering external links, bulk sync downloads, and OAuth transfers.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1567 exfil cloud storage M365',
    mitreId: 'T1567',
    relatedRules: ['AV-010', 'AV-009', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Exfiltration to Cloud Storage (T1567) moves corporate files out of Microsoft 365 using external sharing links, bulk downloads, or third-party cloud apps. Because outbound transfers blend with normal HTTPS traffic, responders pivot on AuditVane rules AV-010 (links and download bursts), AV-009 (unusual egress IPs), and AV-005 (third-party cloud app consents) to revoke sharing, stop transfers, and quantify exposed datasets.',
    intro: [
      'Moving data to external storage services hides outbound volume inside routine TLS traffic under Exfiltration (T1567).',
      'Correlating SharePoint link audits with OAuth consents clarifies both manual and app-assisted transfer channels.'
    ],
    deepDive: [
      'External sharing links grant direct web retrieval without requiring local downloads first, while OAuth storage apps pull bulk directories straight into external buckets.'
    ],
    scenario: [
      'Logs show design.dir@contoso-demo.invalid approving an external storage connector (AV-005) and creating AnonymousLinkCreated events on product folders (AV-010) from 198.51.100.112. Revoking both cuts off external retrieval.'
    ],
    fieldTable: [
      ['Operation', 'Sharing or bulk transfer event', 'AnonymousLinkCreated, SharingSet, FileDownloaded'],
      ['AuditData.ObjectId', 'Shared or exported site path', 'High-value folders or archives'],
      ['AuditData.ClientIP', 'Originating actor IP', 'External host like 198.51.100.112'],
      ['AuditData.TargetUserOrGroupName', 'Recipient of external share', 'Personal or unapproved external domain'],
      ['AppDisplayName', 'OAuth connector if app-driven', 'External cloud backup or sync app']
    ],
    comparisonTitle: 'Authorized Partner Sharing vs. T1567 Exfiltration',
    comparisonHeaders: ['Factor', 'Approved Collaboration', 'Exfiltration Pattern'],
    comparisonRows: [
      ['Recipient', 'Named vetted partner domain', 'Anonymous link or personal web storage'],
      ['Volume', 'Scoped project files', 'Broad multi-folder export burst'],
      ['Authorization', 'Documented vendor request', 'No approval; paired with AV-005 or AV-009']
    ],
    jsonTitle: 'Illustrative T1567 External Sharing Event',
    jsonSample: '{\n  "CreationTime": "2026-12-19T12:25:06Z",\n  "Operation": "SharingSet",\n  "UserId": "design.dir@contoso-demo.invalid",\n  "ClientIP": "198.51.100.112",\n  "ObjectId": "https://contoso.sharepoint.invalid/sites/Product/Roadmap.pdf"\n}',
    jsonWalkthrough: [
      'SharingSet triggers AV-010 directly so analysts inspect target recipients and revoke unapproved external access immediately.'
    ],
    commandTitle: 'Hunt External Sharing & Exports KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("AnonymousLinkCreated","CompanyLinkCreated","AddedToSecureLink","SharingSet","FileSyncDownloadedFull")\n| project TimeGenerated, UserId, Operation, OfficeObjectId, ClientIP',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                            Operation    ClientIP\ndesign.dir@contoso-demo.invalid   SharingSet   198.51.100.112',
    triageSteps: [
      'Filter AuditVane logs to AV-010 and list every anonymous or external share.',
      'Check AV-005 for unverified third-party storage or backup OAuth grants.',
      'Revoke unauthorized external links and disable suspect OAuth connectors.',
      'Combine ObjectId paths with proxy or DLP logs to quantify outbound volume.'
    ],
    verificationChecklist: [
      'External links and unauthorized cloud connectors are disabled.',
      'All exported files are tagged for legal and data-governance review.',
      'DLP and external-sharing allowlists restrict future cloud transfers.'
    ],
    pitfalls: [
      'Microsoft 365 logs show file download or sharing creation, not always what destination website received a manually downloaded file; pair findings with endpoint/proxy logs.'
    ],
    faqs: [
      { q: 'Which AuditVane rule catches external sharing links?', a: 'AV-010 flags AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet.' },
      { q: 'How do OAuth storage connectors bypass browser downloads?', a: 'Delegated Files.Read scopes let external apps copy files directly via Graph API.' },
      { q: 'What control restricts anonymous external sharing?', a: 'Configure SharePoint tenant sharing limits to disable anonymous links on sensitive sites.' }
    ]
  },
  {
    slug: 'mitre-t1606-002-forge-saml-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'MITRE T1606 Forge SAML Token Hunting',
    title: 'MITRE ATT&CK T1606 Hunting Guide: Detecting Forged SAML Trust Anomalies',
    description: 'Hunt federation trust updates, SAML signing certificate changes, and abnormal federation tokens (T1606) in Entra ID logs with AV-011 and AV-005.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1606 forge SAML Entra logs',
    mitreId: 'T1606',
    relatedRules: ['AV-011', 'AV-005', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Forge Web Credentials (T1606) targets federation trust configurations or token-signing keys so forged SAML assertions impersonate any tenant user without passwords. Defenders hunt Entra ID domain federation changes, signing certificate updates, and unexpected MFA-less federated logins—escalating role changes (AV-011), app credentials (AV-005), and risk anomalies (AV-006) before rotating signing keys and locking trust settings.',
    intro: [
      'Compromising SAML federation trust undermines authentication across an entire tenant under Credential Access (T1606).',
      'Monitoring federation settings and federated sign-in anomalies detects high-impact trust manipulation early.'
    ],
    deepDive: [
      'Because forged SAML assertions carry valid cryptographic signatures, detection relies on auditing trust-configuration updates in AuditLogs alongside logins missing expected on-premises source correlation.'
    ],
    scenario: [
      'AuditLogs show fed.admin@contoso-demo.invalid updating domain federation settings from 203.0.113.241 outside maintenance hours. Escalation triggers immediate certificate review, trust verification, and privileged credential rotation.'
    ],
    fieldTable: [
      ['operationName', 'Federation or domain trust change', 'Set federation settings on domain'],
      ['modifiedProperties', 'Updated issuer or signing cert', 'Unexpected IssuerUri or certificate'],
      ['initiatedBy.user.userPrincipalName', 'Acting privileged admin', 'Verify ticket and session origin'],
      ['authenticationRequirement', 'Token authentication claim', 'Unexpected federated single-factor access'],
      ['ipAddress', 'Client IP making trust update', 'External address like 203.0.113.241']
    ],
    comparisonTitle: 'Planned Cert Rollover vs. Suspicious Federation Edit',
    comparisonHeaders: ['Attribute', 'Scheduled Rollover', 'T1606 Trust Anomaly'],
    comparisonRows: [
      ['Change Ticket', 'Documented IAM maintenance ticket', 'Unscheduled off-hours modification'],
      ['Issuer / Cert', 'Expected internal IdP metadata', 'New unknown issuer or unapproved cert'],
      ['Follow-on', 'Normal workforce federated auth', 'Unexpected admin logins bypassing MFA']
    ],
    jsonTitle: 'Illustrative T1606 Federation Edit Log',
    jsonSample: '{\n  "activityDateTime": "2026-12-19T02:14:50Z",\n  "operationName": "Set federation settings on domain",\n  "initiatedBy": { "user": { "userPrincipalName": "fed.admin@contoso-demo.invalid", "ipAddress": "203.0.113.241" } },\n  "targetResources": [{ "displayName": "contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Any unexpected federation setting change outside scheduled rollover windows warrants immediate escalation and certificate validation.'
    ],
    commandTitle: 'Hunt Federation Trust Updates KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("federation","domain authentication","signing")\n| project ActivityDateTime, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName                       Target\nSet federation settings on domain   contoso-demo.invalid',
    triageSteps: [
      'Inspect Entra AuditLogs for domain federation and signing-certificate updates.',
      'Validate issuer URLs and certificate thumbprints against official IdP records.',
      'Check AV-011 role grants, AV-005 app secrets, and anomalous federated logins.',
      'Rotate compromised signing keys twice if forgery is confirmed and revoke sessions.'
    ],
    verificationChecklist: [
      'Domain federation issuer URIs and certificates match authoritative IdP state.',
      'Unapproved privileged roles and admin sessions are revoked.',
      'Cloud-only emergency access accounts remain protected and audited.'
    ],
    pitfalls: [
      'Standard password resets do not stop forged SAML assertions while an attacker still controls a trusted signing key; rotate signing certificates and audit IdP hosts.'
    ],
    faqs: [
      { q: 'Why do SAML token-signing keys require special monitoring?', a: 'Possession of a valid signing key permits forging assertions for any federated user.' },
      { q: 'Should tenants consider moving to cloud-native auth?', a: 'Yes, reducing legacy federation complexity shrinks the trust-key attack surface.' },
      { q: 'Which AuditVane rules support federation hunts?', a: 'AV-011 tracks role escalations, AV-005 tracks app credentials, and AV-006 flags risk anomalies.' }
    ]
  },
  {
    slug: 'mitre-t1621-mfa-request-generation-entra',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1621 MFA Fatigue Hunting Guide',
    title: 'MITRE ATT&CK T1621 Playbook: Detecting MFA Request Generation in Entra ID',
    description: 'Detect MFA push-fatigue storms (T1621) in Entra ID sign-in logs using AuditVane rule AV-006, challenge clustering, and rapid response steps.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1621 MFA request generation Entra',
    mitreId: 'T1621',
    relatedRules: ['AV-006', 'AV-004', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Multi-Factor Authentication Request Generation (T1621) floods users with repeated push prompts after an attacker already holds a valid password. AuditVane rule AV-006 captures MFA challenge errors and elevated sign-in risk in Entra logs. Defenders aggregate repeated challenges per account, verify whether any prompt succeeded, rotate exposed passwords immediately, and deploy number matching with phishing-resistant MFA.',
    intro: [
      'Repeated MFA prompts signal known credentials under Credential Access (T1621) even when initial prompts fail.',
      'Fast detection stops push-fatigue attempts before an exhausted employee approves access or an attacker registers a rogue method (AV-004).'
    ],
    deepDive: [
      'Clusters of repeated MFA-interrupted sign-ins from unfamiliar IPs within minutes clearly separate active push fatigue from a single delayed phone prompt.'
    ],
    scenario: [
      'Engineer dev.ops@contoso-demo.invalid receives 14 rapid MFA challenges from 192.0.2.164 flagged by AV-006. Analysts confirm the user denied all prompts, reset the password immediately, and verify AV-004 shows zero new devices.'
    ],
    fieldTable: [
      ['userPrincipalName', 'User receiving MFA prompts', 'High burst on one account'],
      ['ipAddress', 'Source generating prompts', 'External IP like 192.0.2.164'],
      ['status.errorCode', 'Entra MFA challenge outcome', 'Interrupted, denied, or timed out'],
      ['riskLevelDuringSignIn', 'Risk score on prompt wave', 'medium or high under AV-006'],
      ['createdDateTime', 'Prompt timestamp cluster', 'Dozens within short minute window']
    ],
    comparisonTitle: 'Normal Retry vs. MFA Push Fatigue Storm',
    comparisonHeaders: ['Factor', 'Delayed User Retry', 'T1621 Fatigue Attempt'],
    comparisonRows: [
      ['Count', '1–2 prompts total', 'Repeated rapid burst across minutes'],
      ['Source IP', 'User normal office or home IP', 'Unknown external or proxy IP (AV-009)'],
      ['User Report', 'Matches active user login', 'Unsolicited alerts during idle time']
    ],
    jsonTitle: 'Illustrative T1621 MFA Burst Summary',
    jsonSample: '{\n  "userPrincipalName": "dev.ops@contoso-demo.invalid",\n  "ipAddress": "192.0.2.164",\n  "mfaChallengeCount": 14,\n  "windowMinutes": 8,\n  "status": { "errorCode": 50074 }\n}',
    jsonWalkthrough: [
      'Fourteen MFA interruptions in eight minutes confirms both valid password exposure and active push-fatigue pressure.'
    ],
    commandTitle: 'Detect MFA Challenge Bursts KQL',
    commandSample: 'SigninLogs\n| where Status.errorCode in (50074, 50076, 500121)\n| summarize Prompts=count(), IPs=dcount(IPAddress) by UserPrincipalName, bin(TimeGenerated, 15m)\n| where Prompts >= 5',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserPrincipalName             Prompts  IPs\ndev.ops@contoso-demo.invalid  14       1',
    triageSteps: [
      'Filter AV-006 alerts for clustered MFA challenge failures targeting a single account.',
      'Check if any successful login occurred immediately after the prompt wave.',
      'Contact the user out-of-band, revoke sessions, and reset the exposed password.',
      'Audit AV-004 for rogue MFA devices added if any prompt was approved.'
    ],
    verificationChecklist: [
      'Exposed user password is reset and active sessions revoked.',
      'AV-004 confirms zero unauthorized authentication methods exist.',
      'Number matching and app-location context are enabled on Authenticator.'
    ],
    pitfalls: [
      'Treating denied MFA prompts as harmless ignores the key fact that the password already succeeded; always rotate the password after unsolicited MFA storms.'
    ],
    faqs: [
      { q: 'Does an unsolicited MFA burst mean the password leaked?', a: 'Yes, Entra only dispatches MFA prompts after validating the primary credential factor.' },
      { q: 'Does number matching stop MFA fatigue completely?', a: 'It sharply reduces accidental approvals, while passkeys/FIDO2 eliminate push prompts altogether.' },
      { q: 'Which AuditVane rules pair during T1621 response?', a: 'AV-006 flags the challenges, AV-009 checks IP spread, and AV-004 audits new MFA registrations.' }
    ]
  },
  {
    slug: 'mitre-t1656-impersonation-bec-m365-logs',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1656 Impersonation BEC Reference',
    title: 'MITRE ATT&CK T1656 Reference: Hunting Impersonation and BEC Fraud in M365 Logs',
    description: 'Reference guide for correlating impersonation and Business Email Compromise fraud (T1656) across M365 logs with AV-001, AV-007, and AV-008.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1656 impersonation BEC M365 logs',
    mitreId: 'T1656',
    relatedRules: ['AV-001', 'AV-007', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Impersonation (T1656) powers Business Email Compromise by abusing compromised mailboxes or lookalike senders to mimic executives and vendors during payment workflows. In Microsoft 365 logs, responders link financial keyword reconnaissance (AV-007), reply-hiding inbox rules (AV-001), and external forwarding (AV-008) to validate whether fraud came from an internal takeover versus external spoofing before issuing financial holds and partner notices.',
    intro: [
      'Financial fraud relies on impersonating trusted executives or suppliers under Defense Evasion (T1656).',
      'AuditVane differentiates external lookalike spoofing from genuine tenant mailbox takeovers using local Purview and Entra correlation.'
    ],
    deepDive: [
      'External spoofing leaves no internal login or rule changes, whereas true account-takeover BEC leaves a clear sequence: anomalous sign-in, AV-007 search, AV-001 rule, and outbound replies.'
    ],
    scenario: [
      'An alert on ar@contoso-demo.invalid reveals invoice keyword searches (AV-007) and a rule hiding vendor replies (AV-001) from 198.51.100.169, confirming an active internal takeover rather than external domain spoofing.'
    ],
    fieldTable: [
      ['Operation', 'Recon, rule, or mail send action', 'SearchQueryInitiated, New-InboxRule, Send'],
      ['AuditData.Parameters.MoveToFolder', 'Stealth reply folder', 'RSS Feeds or Deleted Items (AV-001)'],
      ['AuditData.QueryText', 'Targeted fraud keywords', 'invoice, wire, ACH, routing (AV-007)'],
      ['AuditData.Parameters.ForwardingSmtpAddress', 'External copy address', 'Unauthorized vendor drop (AV-008)'],
      ['AuditData.ClientIP', 'Originating fraud actor IP', 'External address like 198.51.100.169']
    ],
    comparisonTitle: 'External Spoofing vs. Compromised-Mailbox BEC',
    comparisonHeaders: ['Evidence', 'Lookalike External Domain', 'Internal Mailbox Takeover'],
    comparisonRows: [
      ['Entra Sign-In', 'Zero tenant login anomalies', 'Flagged IP, UA, or risk hits'],
      ['Mailbox Rules', 'No AV-001 or AV-008 changes', 'Stealth rules hide vendor replies'],
      ['Mail Headers', 'Fails corporate DMARC/SPF', 'Passes internal tenant auth']
    ],
    jsonTitle: 'Illustrative T1656 BEC Indicator Summary',
    jsonSample: '{\n  "mailbox": "ar@contoso-demo.invalid",\n  "actorIP": "198.51.100.169",\n  "searchTerms": "invoice OR routing",\n  "ruleFolder": "RSS Feeds",\n  "rulesTriggered": ["AV-007", "AV-001"]\n}',
    jsonWalkthrough: [
      'Combining financial keyword searches with reply-hiding rules differentiates internal BEC takeover from ordinary external phishing.'
    ],
    commandTitle: 'Verify BEC Rules & Searches',
    commandSample: 'OfficeActivity\n| where Operation in ("SearchQueryInitiatedExchange","New-InboxRule","Set-Mailbox")\n| project TimeGenerated, UserId, ClientIP, Operation',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserId                     ClientIP         Operation\nar@contoso-demo.invalid    198.51.100.169   New-InboxRule',
    triageSteps: [
      'Confirm whether the impersonating email originated inside the tenant or externally.',
      'Check AV-007, AV-001, and AV-008 inside AuditVane to scope compromised threads.',
      'Revoke sessions, strip hiding rules, and freeze suspicious payment changes.',
      'Alert affected vendors and finance stakeholders via verified phone callbacks.'
    ],
    verificationChecklist: [
      'Banking-change verification requires independent voice callback.',
      'Hijacked mailbox rules, forwarding, and sessions are fully cleaned.',
      'Affected vendor threads are preserved for legal and bank recovery.'
    ],
    pitfalls: [
      'Assuming external DMARC alone stops BEC misses takeovers inside legitimate tenant or vendor mailboxes; always confirm banking changes out-of-band.'
    ],
    faqs: [
      { q: 'What distinguishes BEC takeover from spoofing?', a: 'Takeover produces internal sign-in anomalies, searches, and hiding rules inside your M365 logs.' },
      { q: 'Which finance control cuts impersonation losses most?', a: 'Out-of-band voice verification for any routing or wire-instruction change.' },
      { q: 'Which AuditVane rules cover core BEC artifacts?', a: 'AV-001 (inbox rules), AV-007 (recon searches), and AV-008 (external forwarding).' }
    ]
  },
  {
    slug: 'cyber-insurance-m365-evidence-checklist',
    layoutVariant: 'walkthrough',
    seoTitle: 'Cyber Insurance M365 Evidence Checklist',
    title: 'Cyber Insurance M365 Evidence Collection Checklist for Incident Responders',
    description: 'Walk through the Microsoft 365 forensic evidence package cyber insurers require: Purview exports, Entra logs, AuditVane summaries, and timelines.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'cyber insurance M365 evidence checklist',
    mitreId: 'T1530',
    relatedRules: ['AV-001', 'AV-009', 'AV-010', 'AV-012'],
    readTime: '8 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Cyber insurance carriers and breach counsel typically expect preserved, timestamped Microsoft 365 evidence proving root cause, dwell time, impacted records, and containment actions. This checklist packages raw Purview UAL CSV exports, Entra Sign-In and Audit JSON files, hash manifests, AuditVane rule hits (AV-001, AV-009, AV-010, AV-012), and UTC remediation logs without uploading sensitive data to third-party web tools.',
    intro: [
      'Delayed or incomplete cloud evidence slows cyber insurance claims, privacy assessments, and legal scoping after a Microsoft 365 incident.',
      'Collecting reproducible local artifacts early preserves chain of custody before short tenant log-retention windows roll over.'
    ],
    deepDive: [
      'Because default retention limits vary by license tier, exporting raw Purview CSVs and Entra JSON locally—and verifying hashes alongside flattened AuditVane reports—protects evidentiary integrity.'
    ],
    scenario: [
      'After containing a compromise on legal@contoso-demo.invalid involving 198.51.100.250, the IR team hands counsel hashed raw exports, an AuditVane flattened CSV timeline, and proof of zero AV-012 logging gaps to satisfy carrier inquiries.'
    ],
    fieldTable: [
      ['Raw Purview UAL CSV', 'Unmodified Exchange and SharePoint log', 'Confirms exact original AuditData records'],
      ['Entra Sign-In & Audit JSON', 'Identity, MFA, and role history', 'Documents initial access and persistence'],
      ['SHA-256 Hash Manifest', 'Integrity fingerprint per export', 'Proves exports remained unaltered'],
      ['Flattened AuditVane CSV', 'Readable UTC timeline & rule flags', 'Speeds counsel and insurer review'],
      ['Containment Record', 'Timestamps of resets and revocations', 'Documents incident closure window']
    ],
    comparisonTitle: 'Ad-Hoc Screenshots vs. Insurer-Ready Evidence Pack',
    comparisonHeaders: ['Artifact', 'Informal Response', 'Audit-Ready Package'],
    comparisonRows: [
      ['Raw Telemetry', 'Partial Excel screenshots', 'Unmodified CSV/JSON exports with hashes'],
      ['Time Reference', 'Mixed local browser time zones', 'Consistent ISO-8601 UTC chronology'],
      ['Privacy', 'Uploaded to public converters', 'Processed locally via AuditVane (0 uploads)']
    ],
    jsonTitle: 'Illustrative Evidence Manifest Entry',
    jsonSample: '{\n  "caseRef": "IR-2026-041",\n  "artifact": "purview_ual_export.csv",\n  "sha256": "<manifest_hash_placeholder>",\n  "windowUtc": "2026-12-01T00:00:00Z/2026-12-19T23:59:59Z",\n  "rulesReviewed": ["AV-001", "AV-009", "AV-010", "AV-012"]\n}',
    jsonWalkthrough: [
      'Pairing raw filenames with UTC windows and hash manifests creates a defensible inventory for breach counsel and cyber carriers.'
    ],
    commandTitle: 'Generate SHA-256 Evidence Manifest',
    commandSample: 'Get-FileHash -Path .\\*.csv, .\\*.json -Algorithm SHA256 |\n  Export-Csv .\\evidence_manifest_sha256.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Hash Manifest Output',
    commandOutputSample: 'Algorithm  Path                       Hash\nSHA256     purview_ual_export.csv     <manifest_hash_placeholder>',
    triageSteps: [
      'Export unmodified Purview UAL CSV and Entra Sign-In/Audit JSON files covering the full window.',
      'Generate SHA-256 hashes immediately and store raw read-only copies offline.',
      'Process duplicates locally in AuditVane to produce a flattened UTC timeline and rule summary.',
      'Document exact containment timestamps for resets, revocations, and AV-012 health checks.'
    ],
    verificationChecklist: [
      'Raw files match SHA-256 manifest values cleanly.',
      'Sensitive data remained offline without third-party uploads.',
      'AuditVane summary covers AV-001, AV-009, AV-010, and AV-012 status.'
    ],
    pitfalls: [
      'Never overwrite original Purview CSV files inside Excel before hashing; Excel alters UTC formats and breaks forensic hash integrity.'
    ],
    faqs: [
      { q: 'Why hash raw exports right after download?', a: 'Hashes prove later to insurers and counsel that collected evidence was not altered.' },
      { q: 'Does AuditVane upload client evidence to a server?', a: 'No, processing runs 100% locally in browser memory with zero bytes uploaded.' },
      { q: 'Which rule helps prove logs were intact?', a: 'Checking AV-012 and UnifiedAuditLogIngestionEnabled verifies uninterrupted logging.' }
    ]
  },
  {
    slug: 'executive-breach-briefing-m365-template',
    layoutVariant: 'hunting',
    seoTitle: 'Executive Breach Briefing M365 Template',
    title: 'Executive Breach Briefing Template for Microsoft 365 Incident Response',
    description: 'Concise board- and executive-ready Microsoft 365 breach briefing template translating AuditVane findings, scope, and containment into clear decisions.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'executive breach briefing M365 template',
    mitreId: 'T1078',
    relatedRules: ['AV-001', 'AV-004', 'AV-010', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'An effective executive Microsoft 365 breach briefing distills raw cloud telemetry into five plain-language decisions: what happened, affected accounts and data, containment status, business or regulatory exposure, and prioritized hardening actions. Translating technical AuditVane detections (AV-001, AV-004, AV-010, AV-011) into UTC milestones and quantified scope helps leadership authorize legal, customer, and security decisions without jargon.',
    intro: [
      'Leadership needs concise, evidence-backed answers during active Microsoft 365 incidents rather than pages of raw JSON logs.',
      'This template converts AuditVane findings into a crisp executive update covering scope, risk, containment, and next steps.'
    ],
    deepDive: [
      'Structuring updates around confirmed facts vs. open questions prevents premature external statements while preserving clarity as Purview and Entra scoping concludes.'
    ],
    scenario: [
      'Following a contained intrusion on vp.sales@contoso-demo.invalid originating from 203.0.113.88, the CISO submits a one-page briefing separating confirmed AV-001/AV-004 remediation from pending legal review of AV-010 file counts.'
    ],
    fieldTable: [
      ['Incident Summary', 'Plain-language event overview', 'Confirmed facts without speculation'],
      ['Impact Scope', 'Accounts, mailboxes, and files', 'Grounded in AV-010 and mailbox review'],
      ['Persistence Status', 'Rules, MFA, roles cleared', 'References AV-001, AV-004, AV-011'],
      ['Containment Time', 'UTC timestamp of lock/revoke', 'Documents closed attacker window'],
      ['Executive Decisions', 'Approvals required today', 'Legal notice, vendor alert, MFA rollout']
    ],
    comparisonTitle: 'Technical Dump vs. Executive-Ready Briefing',
    comparisonHeaders: ['Section', 'Overloaded SOC Report', 'Executive Briefing Template'],
    comparisonRows: [
      ['Language', 'Raw regex and error codes', 'Business impact and clear status'],
      ['Timeline', 'Hundreds of unsorted CSV rows', '4–5 key UTC milestone bullets'],
      ['Uncertainty', 'Blended guesses and facts', 'Confirmed findings vs. open items']
    ],
    jsonTitle: 'Illustrative Executive Briefing Record',
    jsonSample: '{\n  "incidentId": "IR-2026-042",\n  "status": "contained",\n  "affectedAccounts": ["vp.sales@contoso-demo.invalid"],\n  "sourceIP": "203.0.113.88",\n  "checksCompleted": ["AV-001", "AV-004", "AV-010", "AV-011"],\n  "openDecisions": ["legal_notification_review"]\n}',
    jsonWalkthrough: [
      'Tracking structured briefing status fields keeps technical responders, legal counsel, and leadership aligned across update cycles.'
    ],
    commandTitle: 'Export Summary Scope Counts',
    commandSample: '# Export AuditVane Flattened CSV, then summarize unique actors and rule hits locally:\nImport-Csv .\\AuditVane_Flattened.csv | Group-Object UserId | Select-Object Name, Count',
    commandOutputTitle: 'Sample Executive Count Summary',
    commandOutputSample: 'Name                             Count\nvp.sales@contoso-demo.invalid    47',
    triageSteps: [
      'Summarize confirmed start time, detection time, and UTC containment completion.',
      'Quantify affected users, mailboxes, and cloud files using AuditVane outputs.',
      'Verify persistence checks (AV-001, AV-004, AV-011) show clean status before calling contained.',
      'List explicit executive approvals required alongside 30-day hardening priorities.'
    ],
    verificationChecklist: [
      'Confirmed facts are clearly separated from active investigative questions.',
      'Legal and cyber-insurance contacts reviewed external statement drafts.',
      'Quantified counts match underlying hashed Purview and Entra exports.'
    ],
    pitfalls: [
      'Do not declare zero data access to executives before inspecting both AV-010 SharePoint downloads and AV-007 MailItemsAccessed telemetry across the full dwell window.'
    ],
    faqs: [
      { q: 'How long should an executive breach update be?', a: 'Aim for one structured page highlighting status, scope, open questions, and required decisions.' },
      { q: 'Should executive briefings include raw IOC logs?', a: 'No, attach raw IOC lists as an appendix for IT and external counsel.' },
      { q: 'When should leadership approve external notifications?', a: 'Only after legal counsel reviews confirmed scope backed by preserved logs.' }
    ]
  }
];

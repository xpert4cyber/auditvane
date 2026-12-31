export const PILLARS = [
  {
    id: 'purview-ual',
    label: 'Purview UAL & Parsing',
    shortLabel: 'Purview UAL',
    accent: '#0284c7',
    seoTitle: 'Purview UAL & AuditData Parsing Guides',
    title: 'Microsoft Purview Unified Audit Log (UAL) & Parsing Guides',
    description: 'Master Microsoft Purview UAL exports, RecordType schemas, AuditData JSON flattening, Management Activity API streaming, and offline CSV forensics.',
    directAnswer: 'Microsoft Purview Unified Audit Logs consolidate telemetry across Exchange, SharePoint, OneDrive, Teams, Entra ID, and Power Platform into CSV or JSON records whose nested details live inside the escaped AuditData field. Reliable forensics requires lossless pagination, RecordType awareness, UTC normalization, and recursive JSON flattening before triage.',
    keyPoints: [
      ['RecordType Coverage', 'RecordType 1 (ExchangeAdmin), 15 (AzureActiveDirectoryStsLogon), 24 (Discovery), 50 (ExchangeItemAggregated), and workload schemas.'],
      ['Pagination Ceiling', 'Search-UnifiedAuditLog ReturnLargeSet caps at 50,000 events per SessionId; slice large windows or use Graph auditLogQuery.'],
      ['Safe Flattening', 'Collapse Name/Value arrays (Parameters, ExtendedProperties, OperationProperties) and neutralize Excel formula prefixes.']
    ],
    faqs: [
      { q: 'Why do Purview CSV exports look broken in Microsoft Excel?', a: 'Purview embeds escaped JSON inside the AuditData column under RFC 4180 quoting rules and appends ephemeral ports to IPs. Excel also silently rewrites ISO-8601 UTC timestamps and truncates cells beyond 32,767 characters, breaking forensic accuracy.' },
      { q: 'Which API avoids the 50,000-row Purview audit export cap?', a: 'For large multi-week collections, use the asynchronous Microsoft Graph auditLogQuery API or stream logs continuously through the Office 365 Management Activity API into Sentinel or local storage.' }
    ],
    references: [
      { label: 'Microsoft Learn: Audit Log Activities Reference', url: 'https://learn.microsoft.com/en-us/purview/audit-log-activities' },
      { label: 'Microsoft Learn: Search the Audit Log in Purview', url: 'https://learn.microsoft.com/en-us/purview/audit-search' },
      { label: 'Microsoft Learn: Graph Security auditLog API', url: 'https://learn.microsoft.com/en-us/graph/api/resources/security-auditlog-overview' }
    ]
  },
  {
    id: 'bec-exchange',
    label: 'BEC & Exchange Forensics',
    shortLabel: 'BEC & Exchange',
    accent: '#dc2626',
    seoTitle: 'BEC & Exchange Online Forensics Guides',
    title: 'Business Email Compromise (BEC) & Exchange Online Forensics Guides',
    description: 'Investigate stealth inbox rules, hidden EWS/MAPI persistence, transport forwarding, MailItemsAccessed access proofs, and BEC payment fraud in Exchange logs.',
    directAnswer: 'Business Email Compromise investigations in Exchange Online center on proving initial mailbox access, locating stealth Inbox or Transport rules, auditing delegate permissions, and establishing email exposure via MailItemsAccessed. Combining cmdlet logs (RecordType 1) with mailbox actions (RecordType 2) and message traces builds defensible breach timelines.',
    keyPoints: [
      ['Stealth Persistence', 'Hunt New-InboxRule, Set-InboxRule, UpdateInboxRules, Set-Mailbox ForwardingSmtpAddress, and New-TransportRule.'],
      ['Access Proof', 'Inspect MailItemsAccessed Bind vs Sync operations and flag IsThrottled=True windows where granular logs pause.'],
      ['Cover-Up Indicators', 'Check Remove-InboxRule, Remove-TransportRule, HardDelete, and Set-MailboxAuditBypassAssociation after initial alerts.']
    ],
    faqs: [
      { q: 'How do attackers hide Exchange inbox rules from Outlook?', a: 'Attackers create rules via EWS or MAPI manipulation (logged as UpdateInboxRules) or modify rule metadata directly so standard Outlook views hide them. Always inspect mailboxes using Get-InboxRule -IncludeHidden and audit Exchange telemetry.' },
      { q: 'What is the difference between SoftDelete and HardDelete in UAL?', a: 'SoftDelete moves messages into Recoverable Items (Deletions), while HardDelete purges messages into Purges where recovery depends on Single Item Recovery or Litigation Hold settings.' }
    ],
    references: [
      { label: 'Microsoft Learn: Exchange Online PowerShell', url: 'https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell' },
      { label: 'Microsoft Learn: Purview Audit Log Activities', url: 'https://learn.microsoft.com/en-us/purview/audit-log-activities' },
      { label: 'MITRE ATT&CK: Email Collection (T1114)', url: 'https://attack.mitre.org/techniques/T1114/' }
    ]
  },
  {
    id: 'entra-aitm',
    label: 'Entra ID & AiTM Detection',
    shortLabel: 'Entra & AiTM',
    accent: '#d97706',
    seoTitle: 'Entra ID Error Codes & AiTM Guides',
    title: 'Microsoft Entra ID Sign-In Error Codes (AADSTS) & AiTM Detection Guides',
    description: 'Decode Entra ID AADSTS error codes, detect Evilginx/Tycoon/Mamba AiTM cookie replay, hunt suspicious User-Agents, and triage MFA bypass attempts.',
    directAnswer: 'Microsoft Entra ID Sign-In logs record every interactive, non-interactive, and token-exchange attempt alongside numeric AADSTS error codes, Conditional Access verdicts, and client User-Agents. Correlating challenge codes (50074, 50076, 53003) with scripted User-Agents and ASN jumps isolates Adversary-in-the-Middle phishing and session replay attacks rapidly.',
    keyPoints: [
      ['AiTM Phishing Kits', 'Detect Evilginx, Tycoon 2FA, Mamba 2FA, and Sneaky 2FA via reverse-proxy ASN shifts, scripted User-Agents, and duplicate SessionIds.'],
      ['Error Code Triage', 'Distinguish password sprays (50126, 50053) from MFA interrupts (50074, 50076, 500121) and Conditional Access blocks (53003).'],
      ['Token Protection', 'Correlate ESTSAUTHPERSISTENT replay, CAE revocations, Device Code flow (OriginalTransferMethod), and FIDO2 passkey anomalies.']
    ],
    faqs: [
      { q: 'Which Entra error code proves valid credentials hit an MFA prompt?', a: 'Error codes 50074 and 50076 indicate primary password validation succeeded before Entra required strong authentication. Spikes followed by success from an unfamiliar ASN warrant immediate session revocation.' },
      { q: 'Why must analysts inspect Non-Interactive Entra Sign-In logs too?', a: 'After an attacker replays a stolen session cookie or refresh token, ongoing access to Outlook, Teams, and Microsoft Graph frequently generates only Non-Interactive sign-in events without fresh interactive prompts.' }
    ],
    references: [
      { label: 'Microsoft Learn: Entra Sign-In Error Codes Reference', url: 'https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-sign-in-error-codes' },
      { label: 'MITRE ATT&CK: Cloud Valid Accounts (T1078.004)', url: 'https://attack.mitre.org/techniques/T1078/004/' },
      { label: 'MITRE ATT&CK: Application Access Token (T1550.001)', url: 'https://attack.mitre.org/techniques/T1550/001/' }
    ]
  },
  {
    id: 'oauth-identity',
    label: 'OAuth & Identity Persistence',
    shortLabel: 'OAuth & Identity',
    accent: '#7c3aed',
    seoTitle: 'OAuth & Entra Identity Persistence Guides',
    title: 'OAuth Consent, Service Principals & Identity Persistence Guides',
    description: 'Audit Entra Directory Logs for illicit OAuth consent grants, rogue app secrets, Conditional Access tampering, hybrid sync attacks, and B2B backdoors.',
    directAnswer: 'Password resets alone cannot evict attackers who establish OAuth or directory-level persistence in Microsoft Entra ID. Tracking Directory Audit events for illicit consent grants, Service Principal credentials, owner additions, Conditional Access edits, federation changes, and Graph API scopes exposes durable backdoors before attackers exfiltrate data.',
    keyPoints: [
      ['Application Backdoors', 'Audit Add application, Add service principal credentials, Add owner, and Add app role assignment for secret-based persistence.'],
      ['High-Risk Graph Scopes', 'Monitor Mail.ReadWrite, Mail.Send, Files.ReadWrite.All, RoleManagement.ReadWrite.Directory, and Application.ReadWrite.All grants.'],
      ['Policy & Hybrid Drift', 'Alert on Conditional Access modifications, Named Location IP whitelisting, Federation updates, and Entra Connect MSOL abuse.']
    ],
    faqs: [
      { q: 'Why does illicit OAuth consent survive a user password reset?', a: 'OAuth grants issue scoped refresh tokens tied to the Enterprise Application registration rather than the user password. Defenders must revoke OAuth2PermissionGrants and invalidate refresh tokens explicitly.' },
      { q: 'What is the difference between delegated and app-only permissions?', a: 'Delegated permissions act on behalf of a signed-in user within their access boundary, while application permissions grant tenant-wide daemon access across all mailboxes or sites without a user session.' }
    ],
    references: [
      { label: 'Microsoft Learn: Entra Built-In Roles & Permissions', url: 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference' },
      { label: 'MITRE ATT&CK: Steal Application Access Token (T1528)', url: 'https://attack.mitre.org/techniques/T1528/' },
      { label: 'MITRE ATT&CK: Account Manipulation (T1098)', url: 'https://attack.mitre.org/techniques/T1098/' }
    ]
  },
  {
    id: 'sharepoint-soc',
    label: 'SharePoint, OneDrive & Teams',
    shortLabel: 'SharePoint & Teams',
    accent: '#0f766e',
    seoTitle: 'SharePoint, OneDrive & Teams Audit Guides',
    title: 'SharePoint Online, OneDrive & Microsoft Teams Forensics Guides',
    description: 'Detect mass FileDownloaded exfiltration, anonymous sharing links, OneDrive sync abuse, Teams external phishing, malicious bots, and ransomware staging.',
    directAnswer: 'SharePoint Online, OneDrive for Business, and Microsoft Teams generate high-volume file and collaboration telemetry in RecordTypes 4, 6, 14, and 25. Correlating FileDownloaded bursts, AnonymousLinkCreated events, FileSyncDownloadedFull pulls, and Teams federation or bot additions pinpoints cloud data theft, insider leaks, and external phishing pivots.',
    keyPoints: [
      ['Exfiltration Detection', 'Hunt spikes in FileDownloaded, FileAccessedExtended, FileSyncDownloadedFull, and rclone/Graph API bulk pulls.'],
      ['Sharing Exposure', 'Audit AnonymousLinkCreated, CompanyLinkCreated, SecureLinkUsed, and SharingPolicyChanged across sensitive site collections.'],
      ['Teams Attack Surface', 'Monitor external MemberAdded events, AppInstalled, BotAddedToTeam, TabAdded phishing tabs, and federation changes.']
    ],
    faqs: [
      { q: 'Why do Teams file-sharing events appear in SharePoint audit logs?', a: 'Microsoft Teams stores channel documents in underlying SharePoint sites and 1:1 chat files in personal OneDrive folders, so file downloads, deletions, and sharing links emit RecordType 6 and 14 events.' },
      { q: 'How can analysts distinguish normal OneDrive sync from exfiltration?', a: 'Compare FileSyncDownloadedFull volume, source client IP/ASN, DeviceId, and timestamp clustering against the user baseline. Bulk sync to an unregistered personal device or cloud VPS signals staging.' }
    ],
    references: [
      { label: 'Microsoft Learn: Purview Audit Log Activities', url: 'https://learn.microsoft.com/en-us/purview/audit-log-activities' },
      { label: 'MITRE ATT&CK: Data from Cloud Storage (T1530)', url: 'https://attack.mitre.org/techniques/T1530/' },
      { label: 'MITRE ATT&CK: Exfiltration Over Web Service (T1567)', url: 'https://attack.mitre.org/techniques/T1567/' }
    ]
  },
  {
    id: 'entra-roles-pim',
    label: 'Entra Roles & Governance',
    shortLabel: 'Roles & PIM',
    accent: '#4f46e5',
    seoTitle: 'Entra Privileged Roles & PIM Guides',
    title: 'Microsoft Entra ID Privileged Roles, PIM & Governance Forensics Guides',
    description: 'Audit 45+ Entra ID built-in roles, escalation paths, PIM activations, custom roles, role-assignable groups, and access review drift in Directory Logs.',
    directAnswer: 'Least-privilege auditing in Microsoft Entra ID requires understanding the exact escalation power of each built-in directory role beyond Global Administrator. Attackers frequently abuse Privileged Auth Admin, Application Admin, Exchange Admin, Helpdesk Admin, or role-assignable groups to gain tenant-wide control with fewer SOC alerts.',
    keyPoints: [
      ['Indirect Escalation', 'Roles such as Privileged Role Admin, Application Admin, and Hybrid Identity Admin provide paths equivalent to Global Admin.'],
      ['PIM Governance', 'Require justification, MFA, approval, and time-bound activation; hunt off-hours or bypass activations in AuditLogs.'],
      ['Hidden Admin Paths', 'Continuously audit role-assignable dynamic groups, custom roles, and stale Guest Inviter / Power Platform admin grants.']
    ],
    faqs: [
      { q: 'Which Entra roles can escalate to Global Administrator indirectly?', a: 'Privileged Role Administrator can assign Global Admin directly, while Privileged Authentication Administrator can reset credentials/MFA for Global Admins, and Hybrid Identity Admin controls sync trust.' },
      { q: 'How should organizations audit built-in role assignments regularly?', a: 'Combine Entra Access Reviews with scheduled Microsoft Graph exports and KQL alerts on Add member to role, Add eligible member to role, and Update role setting events.' }
    ],
    references: [
      { label: 'Microsoft Learn: Entra Built-In Roles Reference', url: 'https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference' },
      { label: 'MITRE ATT&CK: Additional Cloud Roles (T1098.003)', url: 'https://attack.mitre.org/techniques/T1098/003/' }
    ]
  },
  {
    id: 'purview-dlp-compliance',
    label: 'Purview DLP & eDiscovery',
    shortLabel: 'DLP & eDiscovery',
    accent: '#be185d',
    seoTitle: 'Purview DLP, Labels & eDiscovery Guides',
    title: 'Microsoft Purview DLP, Sensitivity Labels, Retention & eDiscovery Guides',
    description: 'Investigate DLP overrides, sensitivity label downgrades, RMS decryption, litigation hold tampering, covert eDiscovery searches, and retention lock audits.',
    directAnswer: 'Microsoft Purview DLP, Information Protection, Retention, and eDiscovery telemetry exposes both insider data leaks and defense-evasion tampering during breaches. Auditing DLPRuleUndo overrides, label removals, LitigationHold disabling, covert ComplianceSearch exports, and audit retention policy changes protects evidentiary integrity across Microsoft 365.',
    keyPoints: [
      ['DLP & Endpoint Leaks', 'Track DLPRuleMatch, DLPRuleUndo overrides, removable media copies, print events, and unapproved cloud uploads.'],
      ['Label & Crypto Abuse', 'Monitor SensitivityLabelRemoved, label downgrades, and MIP SuperUserAccess decryption spikes on sensitive files.'],
      ['Hold & Evidence Integrity', 'Alert immediately on New-ComplianceSearchAction -Purge/-Export, LitigationHold disabling, and retention policy deletion.']
    ],
    faqs: [
      { q: 'Why do attackers target eDiscovery and Compliance Search permissions?', a: 'eDiscovery Manager and Administrator roles allow searching, previewing, exporting, or purging emails across any mailbox in the tenant without logging in as the victim or triggering user inbox alerts.' },
      { q: 'What preserves deleted mail if an attacker runs HardDelete?', a: 'Litigation Hold, In-Place Hold, Microsoft 365 retention policies with Preservation Lock, and Single Item Recovery prevent permanent purge from Recoverable Items until the hold period expires.' }
    ],
    references: [
      { label: 'Microsoft Learn: Purview Audit Log Activities', url: 'https://learn.microsoft.com/en-us/purview/audit-log-activities' },
      { label: 'Microsoft Learn: Search the Audit Log in Purview', url: 'https://learn.microsoft.com/en-us/purview/audit-search' },
      { label: 'MITRE ATT&CK: Disable Cloud Logs (T1562.008)', url: 'https://attack.mitre.org/techniques/T1562/008/' }
    ]
  },
  {
    id: 'defender-xdr-kql',
    label: 'Defender XDR & Sentinel KQL',
    shortLabel: 'Defender & KQL',
    accent: '#0369a1',
    seoTitle: 'Defender XDR & Sentinel KQL Guides',
    title: 'Microsoft Defender XDR & Sentinel KQL Threat Hunting Guides',
    description: 'Master KQL hunting queries across EmailEvents, SigninLogs, OfficeActivity, CloudAppEvents, IdentityLogonEvents, and Sentinel DCR cost engineering.',
    directAnswer: 'Microsoft Defender XDR and Microsoft Sentinel unify email, identity, endpoint, and cloud app telemetry under Kusto Query Language (KQL). Effective hunting joins tables such as EmailEvents, SigninLogs, OfficeActivity, and CloudAppEvents using parse_json, mv-expand, arg_max, and anomaly detection to catch multi-stage intrusions rapidly.',
    keyPoints: [
      ['Core XDR & Sentinel Tables', 'Master EmailEvents, UrlClickEvents, CloudAppEvents, IdentityLogonEvents, AADNonInteractiveUserSignInLogs, and OfficeActivity.'],
      ['Multi-Stage Correlation', 'Chain phishing click, AiTM token theft, inbox rule creation, and SharePoint exfiltration inside single time-window KQL joins.'],
      ['Detection Engineering', 'Tune Custom Detections, Watchlists, DCR transformation filters, and z-score baselines to cut alert fatigue and ingestion cost.']
    ],
    faqs: [
      { q: 'Should I hunt in Defender XDR or Microsoft Sentinel?', a: 'Defender XDR offers fast 30-day advanced hunting across Email, Endpoint, Identity, and CloudAppEvents with zero extra ingestion cost, while Sentinel extends retention, custom DCR routing, and cross-vendor correlation.' },
      { q: 'How do I flatten AuditData JSON inside Sentinel KQL queries?', a: 'Use parse_json(AuditData) or dynamic column access in OfficeActivity, combined with mv-expand on Parameters or ExtendedProperties arrays to extract structured keys for filtering and aggregation.' }
    ],
    references: [
      { label: 'Microsoft Learn: Defender XDR Advanced Hunting Tables', url: 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables' },
      { label: 'MITRE ATT&CK: Cloud Enterprise Matrix', url: 'https://attack.mitre.org/matrices/enterprise/cloud/' }
    ]
  },
  {
    id: 'power-platform-intune',
    label: 'Power Platform, Intune & Copilot',
    shortLabel: 'Power Platform & Intune',
    accent: '#0d9488',
    seoTitle: 'Power Platform, Intune & Copilot Guides',
    title: 'Power Platform, Microsoft Intune, Copilot & Graph Activity Forensics Guides',
    description: 'Audit CopilotInteraction logs, Power Automate exfil flows, Power BI exports, Intune malicious script pushes, BitLocker key reads, and Graph API scraping.',
    directAnswer: 'Modern Microsoft 365 intrusions expand beyond email into Power Automate webhook flows, Power BI exports, Microsoft 365 Copilot prompt logs, Intune device scripts, and direct Graph API scraping. Monitoring these adjacent control planes closes blind spots that email-only BEC investigations routinely miss.',
    keyPoints: [
      ['Copilot & Power Platform', 'Audit CopilotInteraction prompts, Power Automate HTTP/email flows, Power BI PublishToWeb, and Microsoft Forms phishing.'],
      ['Intune & Endpoint Control', 'Alert on DeviceManagementScript pushes, compliance policy deletions, BitLocker recovery key reads, and LAPS password access.'],
      ['MDA & Graph API Logs', 'Hunt MicrosoftGraphActivityLogs for bulk GET /me/messages or /drive scraping and review Defender for Cloud Apps session logs.']
    ],
    faqs: [
      { q: 'Can attackers use Power Automate to replace Exchange Inbox Rules?', a: 'Yes. Compromised users can create Power Automate flows that trigger on incoming emails or SharePoint uploads and forward payloads over external HTTP webhooks without creating a traditional Exchange InboxRule.' },
      { q: 'Where are Microsoft 365 Copilot prompt interactions audited?', a: 'CopilotInteraction events are captured inside Microsoft Purview Unified Audit Logs, recording prompt/response metadata and accessed SharePoint, OneDrive, or email resource references for forensic review.' }
    ],
    references: [
      { label: 'Microsoft Learn: Power Platform Administration', url: 'https://learn.microsoft.com/en-us/power-platform/admin/' },
      { label: 'Microsoft Learn: Microsoft Intune Documentation', url: 'https://learn.microsoft.com/en-us/intune/intune-service/' },
      { label: 'Microsoft Learn: Purview Audit Log Activities', url: 'https://learn.microsoft.com/en-us/purview/audit-log-activities' }
    ]
  },
  {
    id: 'mitre-ir-playbooks',
    label: 'MITRE ATT&CK & IR Playbooks',
    shortLabel: 'MITRE & Playbooks',
    accent: '#b45309',
    seoTitle: 'MITRE ATT&CK & M365 IR Playbooks',
    title: 'MITRE ATT&CK Cloud Techniques, AuditVane Rules & IR Playbooks',
    description: 'Deep-dive guides for core baseline rules AV-001–AV-012 (of 220), MITRE ATT&CK M365 techniques, cyber insurance evidence packs, and IR briefings.',
    directAnswer: 'Mapping Microsoft 365 and Entra ID detections directly to MITRE ATT&CK Enterprise Cloud techniques ensures repeatable incident response, accurate severity scoring, and clear stakeholder reporting. These playbooks document the 12 core baseline rules (AV-001 through AV-012) within the 220-rule AuditVane v3.0 engine, ATT&CK sub-techniques, and post-breach evidence workflows.',
    keyPoints: [
      ['Core Rules AV-001–AV-012', 'Tune thresholds, understand false-positive edges, and pivot from local Web Worker alerts (220 rules across 11 packs total) into Sentinel KQL and Splunk SPL hunts.'],
      ['MITRE ATT&CK Cloud Matrix', 'Step-by-step detection and containment guides spanning T1078.004, T1098.*, T1110.*, T1114.*, T1528, T1550.001, T1562.008, and T1621.'],
      ['Reporting & Governance', 'Assemble tamper-evident evidence bundles for legal counsel, cyber insurers, and executive crisis briefings.']
    ],
    faqs: [
      { q: 'How do AuditVane rules map to MITRE ATT&CK techniques?', a: 'Every rule across the 220-rule catalog (AV-001 through AV-220, including 8 multi-stage kill-chain rules)—starting from core baseline rules AV-001 (T1114.003 Stealth InboxRule) through AV-012 (T1562.008 Audit/eDiscovery Tampering)—carries explicit ATT&CK tactic/technique metadata plus KQL, Splunk SPL, and Sigma YAML exports.' },
      { q: 'What evidence should be preserved for cyber insurance after M365 BEC?', a: 'Preserve unmodified raw Purview UAL CSV exports, Entra Interactive/Non-Interactive Sign-In JSONs, Directory Audit logs, Message Trace details, SHA-256 hashes, and timestamped containment verification outputs.' }
    ],
    references: [
      { label: 'MITRE ATT&CK: Cloud Enterprise Matrix', url: 'https://attack.mitre.org/matrices/enterprise/cloud/' },
      { label: 'Microsoft Learn: Purview Audit Log Activities', url: 'https://learn.microsoft.com/en-us/purview/audit-log-activities' },
      { label: 'Microsoft Learn: Entra Sign-In Error Codes Reference', url: 'https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-sign-in-error-codes' }
    ]
  }
];

export const PILLAR_MAP = new Map(PILLARS.map((p) => [p.id, p]));

// Compact SEO <title> (<= 50 chars before " | AuditVane") & fixed descriptions (>160 chars trimmed)
// for the original 50 guides — preserving all existing slugs & body copy untouched.
export const EXISTING_SEO_OVERRIDES = {
  'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv': {
    seoTitle: 'Flatten AuditData JSON in M365 UAL CSV',
    description: 'Unpack nested AuditData JSON inside Microsoft Purview UAL CSV exports locally in your browser without PowerShell timeouts or server uploads.'
  },
  'search-unifiedauditlog-powershell-export-guide-for-incident-response': {
    seoTitle: 'Search-UnifiedAuditLog PowerShell Export',
    description: null
  },
  'mailitemsaccessed-forensic-analysis-bind-vs-sync-explained': {
    seoTitle: 'MailItemsAccessed: Bind vs Sync Analysis',
    description: null
  },
  'microsoft-365-audit-log-retention-periods-standard-vs-premium': {
    seoTitle: 'M365 Audit Log Retention: 180d vs 1 Year',
    description: null
  },
  'how-to-check-if-unified-audit-logging-was-disabled-or-tampered': {
    seoTitle: 'Check If Unified Audit Logging Disabled',
    description: null
  },
  'understanding-recordtype-numbers-in-m365-unified-audit-log': {
    seoTitle: 'M365 UAL RecordType Numbers Explained',
    description: null
  },
  'clientinfostring-values-in-exchange-online-audit-logs-explained': {
    seoTitle: 'ClientInfoString in Exchange Audit Logs',
    description: null
  },
  'decoding-sessionid-and-correlationid-across-purview-and-entra-logs': {
    seoTitle: 'SessionId & CorrelationId in M365 Logs',
    description: null
  },
  'm365-ual-timestamps-utc-conversion-and-clock-skew-in-dfir': {
    seoTitle: 'M365 UAL UTC Timestamps & Clock Skew',
    description: null
  },
  'offline-client-side-m365-log-analysis-privacy-and-zero-upload-dfir': {
    seoTitle: 'Client-Side M365 Log Analysis & Privacy',
    description: 'Why zero-upload browser forensics protects sensitive Purview UAL and Entra ID logs from third-party exposure, GDPR leaks, and Excel traps.'
  },
  'detecting-malicious-new-inboxrule-and-set-inboxrule-in-m365-logs': {
    seoTitle: 'Detect Malicious New-InboxRule in M365',
    description: null
  },
  'updateinboxrules-vs-new-inboxrule-hidden-ews-and-mapi-rules': {
    seoTitle: 'UpdateInboxRules vs New-InboxRule Guide',
    description: null
  },
  'how-attackers-hide-phishing-emails-in-rss-feeds-and-conversation-history': {
    seoTitle: 'BEC Hidden RSS & Conversation Folders',
    description: null
  },
  'investigating-external-email-forwarding-set-mailbox-and-transport-rules': {
    seoTitle: 'Set-Mailbox & Transport Rule Forwarding',
    description: null
  },
  'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs': {
    seoTitle: 'SendAs & SendOnBehalf Abuse in UAL Logs',
    description: null
  },
  'searchqueryinitiatedexchange-spotting-attacker-mailbox-keyword-searches': {
    seoTitle: 'SearchQueryInitiatedExchange Hunting',
    description: null
  },
  'investigating-softdelete-and-harddelete-mailbox-tampering-events': {
    seoTitle: 'SoftDelete & HardDelete Mailbox Logs',
    description: null
  },
  'add-mailboxpermission-fullaccess-delegation-persistence-detection': {
    seoTitle: 'Add-MailboxPermission FullAccess Hunt',
    description: null
  },
  'complete-bec-incident-response-playbook-from-first-alert-to-containment': {
    seoTitle: 'Complete M365 BEC IR Playbook',
    description: null
  },
  'legacy-exchange-protocols-imap-pop3-smtp-auth-audit-log-hunting': {
    seoTitle: 'IMAP, POP3 & SMTP Auth Log Hunting',
    description: null
  },
  'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs': {
    seoTitle: 'Detect AiTM & Evilginx in Entra Logs',
    description: null
  },
  'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet': {
    seoTitle: 'Entra Sign-In Error Codes Cheat Sheet',
    description: null
  },
  'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations': {
    seoTitle: 'Interactive vs Non-Interactive Sign-Ins',
    description: null
  },
  'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs': {
    seoTitle: 'Suspicious User-Agents in Entra Logs',
    description: null
  },
  'investigating-unauthorized-mfa-registration-security-info-changes': {
    seoTitle: 'Unauthorized MFA Registration in Entra',
    description: null
  },
  'primary-refresh-token-prt-and-session-cookie-replay-indicators': {
    seoTitle: 'PRT & Session Cookie Replay Indicators',
    description: null
  },
  'device-code-phishing-detection-in-entra-id-sign-in-logs': {
    seoTitle: 'Device Code Phishing in Entra ID Logs',
    description: null
  },
  'conditional-access-status-failure-success-notapplied-forensic-guide': {
    seoTitle: 'Conditional Access Status Forensics',
    description: null
  },
  'entra-id-identity-protection-risk-levels-and-risk-detections-explained': {
    seoTitle: 'Entra Identity Protection Risk Levels',
    description: null
  },
  'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra': {
    seoTitle: 'Impossible Travel vs VPN ASN Triage',
    description: null
  },
  'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs': {
    seoTitle: 'Illicit OAuth Consent Grants in M365',
    description: null
  },
  'consent-to-application-vs-add-oauth2permissiongrant-log-analysis': {
    seoTitle: 'Consent vs Add OAuth2PermissionGrant',
    description: null
  },
  'detecting-rogue-service-principal-secrets-and-certificate-additions': {
    seoTitle: 'Rogue Service Principal Secrets Hunt',
    description: null
  },
  'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs': {
    seoTitle: 'Privileged Role Escalation in Entra',
    description: null
  },
  'pim-privileged-identity-management-activation-forensics-and-anomalies': {
    seoTitle: 'Entra PIM Activation Forensics Guide',
    description: null
  },
  'break-glass-emergency-account-monitoring-in-entra-sign-in-logs': {
    seoTitle: 'Break-Glass Account Monitoring in Entra',
    description: null
  },
  'enterprise-application-enterprise-app-backdoor-persistence-checklist': {
    seoTitle: 'Enterprise App Backdoor Checklist',
    description: null
  },
  'microsoft-graph-powershell-and-app-only-token-abuse-detection': {
    seoTitle: 'Graph PowerShell & App-Only Token Abuse',
    description: null
  },
  'federated-identity-and-saml-golden-ticket-indicators-in-entra-logs': {
    seoTitle: 'Golden SAML Indicators in Entra Logs',
    description: null
  },
  'entra-id-password-reset-and-sspr-abuse-audit-trail-investigation': {
    seoTitle: 'Entra Password Reset & SSPR Forensics',
    description: null
  },
  'detecting-mass-sharepoint-and-onedrive-filedownloaded-exfiltration': {
    seoTitle: 'SharePoint FileDownloaded Exfil Hunt',
    description: null
  },
  'anonymous-link-created-and-external-sharing-audit-log-investigation': {
    seoTitle: 'AnonymousLinkCreated External Sharing',
    description: null
  },
  'microsoft-teams-audit-log-events-for-phishing-and-external-chat-abuse': {
    seoTitle: 'Microsoft Teams Phishing Audit Logs',
    description: null
  },
  'onedrive-sync-client-filesyncdownloadedfull-forensic-interpretation': {
    seoTitle: 'OneDrive FileSyncDownloadedFull Guide',
    description: null
  },
  'investigating-microsoft-365-ediscovery-and-compliance-search-abuse': {
    seoTitle: 'M365 eDiscovery & Compliance Abuse',
    description: null
  },
  'kql-queries-for-microsoft-sentinel-m365-and-entra-threat-hunting': {
    seoTitle: '10 Sentinel KQL Queries for M365 Hunts',
    description: null
  },
  'mitre-attck-mapping-for-microsoft-365-and-entra-id-audit-events': {
    seoTitle: 'MITRE ATT&CK Map for M365 & Entra Logs',
    description: null
  },
  'exporting-m365-unified-audit-logs-when-purview-ui-hits-50000-row-limit': {
    seoTitle: 'Fix Purview 50,000-Row Export Limit',
    description: null
  },
  'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks': {
    seoTitle: 'Extract Clean IOCs from M365 Logs',
    description: null
  },
  'post-incident-m365-tenant-hardening-checklist-after-account-takeover': {
    seoTitle: 'M365 Post-Breach Hardening Checklist',
    description: null
  }
};

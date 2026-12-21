export const PILLAR_6_B = [
  {
    slug: 'entra-role-domain-name-admin-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Domain Name Administrator Takeover Audit',
    title: 'Domain Name Administrator Forensics and Verified Domain Governance',
    description: 'Audit Microsoft Entra Domain Name Administrator additions, verification records, and default domain shifts to protect tenant routing and branding.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Domain Name Administrator forensics',
    mitreId: 'TA0003 / T1484',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Domain Name Administrator (template ID 8329153b-31d0-4727-b945-745eb3bc5f31) manages custom domain names across cloud and on-premises environments, including adding, verifying, and removing tenant domains. Forensic teams monitor unexpected domain additions, default-domain flips, and sudden deletions that could disrupt email delivery or introduce untrusted lookalike domains into tenant identity.',
    intro: [
      'Custom verified domains anchor user sign-in names, Exchange Online mail routing, and brand trust across Microsoft 365. Although Domain Name Administrator appears narrowly scoped, unauthorized additions or deletions can destabilize authentication and outbound messaging across the organization.',
      'Security monitoring tracks domain verification records, default-domain changes, and removals inside Entra `AuditLogs`, confirming every DNS change pairs with an approved domain registrar ticket.'
    ],
    deepDive: [
      'Focus on `Add unverified domain`, `Verify domain`, `Set default domain`, and `Delete domain` operations. Newly verified lookalike domains or unexpected removal of subsidiary domains warrant immediate investigation alongside registrar audit logs.'
    ],
    scenario: [
      'An alert catches a newly verified external domain, `contoso-billing-demo.invalid`, added by `dns.ops@contoso-demo.invalid` from `192.0.2.61` with no marketing or legal ticket. Analysts verify registrar logs, remove the unapproved domain, suspend the operator session, and audit Exchange accepted domains.'
    ],
    fieldTable: [
      ['OperationName', 'Add, Verify, Set default, or Delete domain', 'Unexpected domain added or primary domain deleted'],
      ['TargetResources.displayName', 'FQDN affected by the directory change', 'Unrecognized or lookalike external domain name'],
      ['InitiatedBy.user.userPrincipalName', 'Domain Name Administrator executing action', 'Account outside approved DNS operations roster'],
      ['ModifiedProperties', 'Verification or default-domain attribute diff', 'IsDefault flag switched unexpectedly'],
      ['Result', 'Service outcome of the domain operation', 'Repeated failed verification attempts prior to success']
    ],
    comparisonTitle: 'Domain Lifecycle: Managed vs. Suspicious',
    comparisonHeaders: ['Action', 'Governed Process', 'Suspicious Indicator'],
    comparisonRows: [
      ['Adding Domains', 'Approved brand or subsidiary request', 'Unfamiliar lookalike domain added off-hours'],
      ['Default Domain', 'Rarely changed during planned rebrand', 'Unexpected switch altering new-user UPN suffix'],
      ['Domain Deletion', 'Verified zero-mailbox retirement window', 'Active business domain removed abruptly']
    ],
    jsonTitle: 'Entra AuditLogs Domain Verification Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-06T16:10:02Z",\n  "category": "DirectoryManagement",\n  "operationName": "Verify domain",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "dns.ops@contoso-demo.invalid", "ipAddress": "192.0.2.61" } },\n  "targetResources": [{ "type": "Domain", "displayName": "contoso-billing-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Pair every `Verify domain` record in Entra with external DNS registrar change logs to validate authorized ownership.'
    ],
    commandTitle: 'Audit Verified Domains & Domain Role Changes',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has "domain"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgDomain | Select-Object Id, IsVerified, IsDefault, AuthenticationType',
    commandOutputTitle: 'Sample Domain Inventory Output',
    commandOutputSample: 'Id                           IsVerified IsDefault AuthenticationType\ncontoso-billing-demo.invalid True       False     Managed',
    triageSteps: [
      'Confirm every recently added, verified, or deleted domain against legal and DNS registrar records.',
      'Check Exchange accepted domains and user UPNs referencing any unexpected domain.',
      'Remove unapproved domains and revoke sessions on the initiating admin account.',
      'Restrict Domain Name Administrator to PIM eligibility for planned domain maintenance only.'
    ],
    verificationChecklist: [
      'Active domain roster verified against corporate registrar inventory.',
      'Primary default domain confirmed unchanged and healthy.',
      'PIM alert notifications routed for domain verification events.'
    ],
    pitfalls: [
      'Deleting a verified domain fails while objects remain attached, yet re-assigning mailboxes or aliases beforehand can quietly leave gaps; monitor `Update user` events paired with domain removals.'
    ],
    faqs: [
      { q: 'Can Domain Name Administrator configure domain federation?', a: 'No, federation trust changes require Hybrid Identity Administrator or Global Administrator.' },
      { q: 'Why keep Domain Name Administrator eligible instead of permanent?', a: 'Domain additions and removals occur rarely, making standing access unnecessary.' },
      { q: 'What template ID identifies Domain Name Administrator?', a: 'Its built-in Microsoft Entra role template ID is 8329153b-31d0-4727-b945-745eb3bc5f31.' }
    ]
  },
  {
    slug: 'entra-role-teams-administrator-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Teams Admin Federation & App Audit',
    title: 'Teams Administrator Forensics and External Federation Policy Auditing',
    description: 'Audit Microsoft Teams Administrator external access, federation allow-lists, and custom app policies to protect collaboration boundaries across M365.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Teams Administrator forensics audit',
    mitreId: 'TA0001 / T1566',
    relatedRules: ['AV-011', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Teams Administrator (template ID 69091246-20e8-4a56-aa4d-066075b2a7a8) manages Microsoft Teams meetings, messaging, external federation, guest settings, and app permission policies across the tenant. Forensic teams monitor weakened external-access allow-lists, broadened meeting controls, and newly permitted third-party Teams apps that expand social engineering or data-sharing exposure.',
    intro: [
      'Microsoft Teams sits at the center of daily internal and external messaging, voice, and file sharing. Because external federation lets outside organizations message employees directly, Teams Administrator policy settings strongly influence tenant collaboration boundaries.',
      'Periodic reviews inspect federation mode changes, unmanaged consumer Teams access, meeting lobby rules, and unapproved custom app sideloading policies.'
    ],
    deepDive: [
      'Review Purview `OfficeActivity` records under `MicrosoftTeams` for federation policy edits, app permission policy changes, and external access updates. Compare active `TenantFederationConfiguration` against a documented allow-list rather than permitting open communication with every external domain.'
    ],
    scenario: [
      'Compliance alerts note that external federation shifted from an approved allow-list to open external domains under `teams.ops@contoso-demo.invalid` from `198.51.100.38`. Security restores the domain allow-list, reviews newly added custom Teams apps, and notifies users about verifying external chat badges.'
    ],
    fieldTable: [
      ['Operation', 'Teams federation, guest, or app policy change', 'External access opened beyond approved domains'],
      ['UserId', 'Teams Administrator executing policy update', 'Change performed outside collaboration team schedule'],
      ['ClientIP', 'Source address recorded for the Teams admin change', 'Unfamiliar external network address'],
      ['Parameters / Settings', 'Policy keys modified inside AuditData payload', 'AllowFederatedUsers or custom apps enabled broadly'],
      ['Workload', 'Purview workload identifier (MicrosoftTeams)', 'Spike in policy updates alongside external chats']
    ],
    comparisonTitle: 'Teams Federation Posture: Hardened vs. Open',
    comparisonHeaders: ['Control', 'Hardened Standard', 'Risky Setting'],
    comparisonRows: [
      ['External Domains', 'Explicit allow-list of vetted partners', 'Open federation with all external domains'],
      ['Consumer Teams Chat', 'Blocked unless approved business need', 'Unrestricted chat with personal accounts'],
      ['App Policies', 'Approved catalog apps only', 'Broad custom app upload permitted tenant-wide']
    ],
    jsonTitle: 'Purview OfficeActivity Teams Policy Change Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-07T09:44:15Z",\n  "Workload": "MicrosoftTeams",\n  "Operation": "Set-CsTenantFederationConfiguration",\n  "UserId": "teams.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.38",\n  "Parameters": [{ "Name": "AllowFederatedUsers", "Value": "True" }]\n}',
    jsonWalkthrough: [
      'Flattening `Parameters` exposes exact tenant federation flags toggled during the administrative session.'
    ],
    commandTitle: 'Hunt Teams Federation & App Policy Changes',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(14d) and Workload == "MicrosoftTeams"\n| where Operation has_any ("Federation", "AppPolicy", "GuestMeeting", "TeamsApp")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'69091246-20e8-4a56-aa4d-066075b2a7a8\'"',
    commandOutputTitle: 'Sample Teams Policy Change Output',
    commandOutputSample: 'TimeGenerated        UserId                          Operation\n2026-12-07T09:44:15Z teams.ops@contoso-demo.invalid  Set-CsTenantFederationConfiguration',
    triageSteps: [
      'Revert unauthorized changes to `TenantFederationConfiguration` and consumer Teams chat toggles.',
      'Audit custom or newly allowed Teams apps and remove unapproved app permission policies.',
      'Review external chat logs for unsolicited outreach while open federation was active.',
      'Route Teams Administrator access through PIM eligibility with documented policy reviews.'
    ],
    verificationChecklist: [
      'External federation restored to explicit partner domain allow-list.',
      'Custom app sideloading restricted to approved developer test groups.',
      'Teams admin policy alerts verified forwarding to SIEM.'
    ],
    pitfalls: [
      'Open Teams federation is enabled by default in many older tenants; audit the live baseline configuration explicitly rather than relying solely on change alerts.'
    ],
    faqs: [
      { q: 'Does Teams Administrator control SharePoint site sharing?', a: 'No, SharePoint sharing policies belong to SharePoint Administrator, though Teams channels depend on underlying SharePoint sites.' },
      { q: 'Why restrict Teams external federation?', a: 'Open federation allows unvetted external accounts to send direct chat messages and phishing lures straight to employees.' },
      { q: 'What template ID identifies Teams Administrator?', a: 'Its built-in Microsoft Entra role template ID is 69091246-20e8-4a56-aa4d-066075b2a7a8.' }
    ]
  },
  {
    slug: 'entra-role-compliance-admin-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Compliance Admin Policy Tampering Audit',
    title: 'Compliance Administrator Forensics and Retention Policy Auditing',
    description: 'Audit Microsoft Entra Compliance Administrator changes to retention, DLP, and sensitivity policies in Purview to preserve regulatory governance.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Compliance Administrator policy audit',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Compliance Administrator (template ID 17315797-102d-40b4-93e0-432062caca18) reads and manages compliance configuration, retention rules, DLP policies, and audit reporting across Microsoft 365 and Entra ID. Forensic teams monitor policy deletions, narrowed DLP scopes, and retention lock changes to ensure regulatory controls and forensic log availability stay intact.',
    intro: [
      'Compliance Administrator governs safeguards designed to retain business records, block sensitive data leaks, and support regulatory audits. Weakening a retention rule or disabling DLP silently reduces both legal defensibility and incident response visibility.',
      'Monitoring verifies that changes to Purview compliance policies carry documented legal or privacy sign-off and alerts promptly on rule deletions or policy exclusions.'
    ],
    deepDive: [
      'Inspect `OfficeActivity` for `Remove-RetentionCompliancePolicy`, `Set-DlpComplianceRule`, and `Set-AdminAuditLogConfig` mutations. Because some retention policies protect forensic evidence windows, separate operational IT administration from compliance policy approval.'
    ],
    scenario: [
      'An audit alert detects a `Set-DlpComplianceRule` edit changing enforcement mode from block to audit-only under `comp.ops@contoso-demo.invalid` from `203.0.113.105`. Security confirms no exception request exists, restores block enforcement, verifies retention policies remain locked, and reviews outbound sharing activity.'
    ],
    fieldTable: [
      ['Operation', 'DLP, retention, or compliance config cmdlet', 'Policy deleted or switched from block to disabled'],
      ['UserId', 'Compliance Administrator issuing modification', 'Account outside approved legal/compliance roster'],
      ['Parameters', 'Modified rule parameters and target locations', 'Sensitive locations excluded from DLP scope'],
      ['ClientIP', 'Origin network address of policy change', 'External address outside corporate management range'],
      ['Workload', 'Purview / Compliance workload identifier', 'Compliance edits clustered outside change window']
    ],
    comparisonTitle: 'Compliance Policy Governance: Intact vs. Weakened',
    comparisonHeaders: ['Policy Area', 'Intact Control', 'Weakened Signal'],
    comparisonRows: [
      ['DLP Rules', 'Enforced block with business override log', 'Quietly shifted to disabled or audit-only'],
      ['Retention Policies', 'Preservation Lock enabled for key records', 'Policy scope narrowed or deleted prematurely'],
      ['Audit Settings', 'Unified audit logging active tenant-wide', 'Audit config altered without legal approval']
    ],
    jsonTitle: 'Purview OfficeActivity DLP Policy Update Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-07T19:02:55Z",\n  "Workload": "SecurityComplianceCenter",\n  "Operation": "Set-DlpComplianceRule",\n  "UserId": "comp.ops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.105",\n  "Parameters": [{ "Name": "Disabled", "Value": "True" }]\n}',
    jsonWalkthrough: [
      'Look directly at `Parameters` entries such as `Disabled` or `Mode` to distinguish benign text updates from enforcement downgrades.'
    ],
    commandTitle: 'Hunt DLP & Retention Policy Weakening',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation has_any ("DlpCompliance", "RetentionCompliance", "AdminAuditLogConfig")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'17315797-102d-40b4-93e0-432062caca18\'"',
    commandOutputTitle: 'Sample Compliance Policy Change Output',
    commandOutputSample: 'TimeGenerated        UserId                          Operation\n2026-12-07T19:02:55Z comp.ops@contoso-demo.invalid   Set-DlpComplianceRule',
    triageSteps: [
      'Compare edited DLP, retention, and audit policies against approved legal baselines.',
      'Restore disabled enforcement modes and re-apply removed retention scopes immediately.',
      'Inspect outbound email and SharePoint sharing logs covering the weakened window.',
      'Apply Preservation Lock where legally permitted to prevent premature retention deletion.'
    ],
    verificationChecklist: [
      'DLP and retention policies verified active across required workloads.',
      'Preservation Lock status confirmed on critical record-retention policies.',
      'Compliance Administrator moved to approval-gated PIM eligibility.'
    ],
    pitfalls: [
      'Some compliance policies cannot be restored cleanly once deleted without re-creating rules from backup; maintain exported policy baselines in version control.'
    ],
    faqs: [
      { q: 'Does Compliance Administrator include full eDiscovery export access?', a: 'No, content searches and exports are governed separately by eDiscovery Manager and Administrator role groups.' },
      { q: 'Which AuditVane rule flags audit log or compliance tampering?', a: 'Rule AV-012 highlights audit configuration changes and compliance search tampering.' },
      { q: 'What template ID identifies Compliance Administrator?', a: 'Its built-in Microsoft Entra template ID is 17315797-102d-40b4-93e0-432062caca18.' }
    ]
  },
  {
    slug: 'entra-role-compliance-data-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Compliance Data Admin Exposure Audit',
    title: 'Compliance Data Administrator Forensics and Data Governance Auditing',
    description: 'Audit Microsoft Entra Compliance Data Administrator assignments and Purview content-management events to guard sensitive regulated repositories.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Compliance Data Administrator forensics',
    mitreId: 'TA0009 / T1530',
    relatedRules: ['AV-012', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Compliance Data Administrator (template ID e6d1a23a-da11-4be4-9570-befc86d067a7) creates and manages compliance content across Microsoft Purview, the M365 admin center, and Exchange. Because it bridges tenant identity into sensitive compliance repositories, forensic teams restrict standing assignments and audit content imports, exports, and classification edits regularly.',
    intro: [
      'Compliance Data Administrator gives governance personnel operational access to manage compliance content without full tenant administration. That targeted access still touches regulated records, labels, and classification data across Microsoft 365.',
      'Auditing tracks who holds standing membership, verifies Purview role-group overlap, and monitors unexpected export or classification modifications involving regulated datasets.'
    ],
    deepDive: [
      'Cross-check Entra role assignments against Microsoft Purview role groups, because Entra Compliance Data Administrator maps directly to Purview permissions. Always evaluate combined effective privileges rather than auditing Entra alone.'
    ],
    scenario: [
      'During a privacy review, analysts find two contractor accounts retaining permanent `Compliance Data Administrator` access after finishing a label migration, with recent portal logins from `198.51.100.145`. Access is revoked, active tokens cleared, and Purview activity logs reviewed for unapproved changes.'
    ],
    fieldTable: [
      ['Operation', 'Compliance content or classification change event', 'Bulk label removal or unexpected data job'],
      ['UserId', 'Compliance Data Administrator actor', 'Contractor or stale account performing edits'],
      ['Workload', 'Purview or Exchange compliance surface', 'Cross-workload access outside assigned scope'],
      ['ClientIP', 'Source network address of session', 'External ISP or unfamiliar geographic origin'],
      ['ResultStatus', 'Outcome of compliance content operation', 'Succeeded edit lacking change-ticket reference']
    ],
    comparisonTitle: 'Compliance Data Admin vs. Compliance Admin',
    comparisonHeaders: ['Scope Area', 'Compliance Data Admin', 'Compliance Administrator'],
    comparisonRows: [
      ['Primary Focus', 'Creating and managing compliance content', 'Broad compliance config and policy settings'],
      ['Purview Integration', 'Maps to Purview role groups for content', 'Maps to broader Purview compliance controls'],
      ['Recommended Access', 'Time-bound PIM with privacy owner sign-off', 'Strictly limited compliance leads via PIM']
    ],
    jsonTitle: 'Entra Role Assignment Record for Compliance Data Admin',
    jsonSample: '{\n  "principalDisplayName": "label.contractor@contoso-demo.invalid",\n  "roleDefinitionId": "e6d1a23a-da11-4be4-9570-befc86d067a7",\n  "assignmentType": "Assigned",\n  "directoryScopeId": "/"\n}',
    jsonWalkthrough: [
      'Review standing `Assigned` records for non-employee principals to remove leftover migration or consulting access promptly.'
    ],
    commandTitle: 'Audit Compliance Data Admin & Purview Actions',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'e6d1a23a-da11-4be4-9570-befc86d067a7\'"\n\n// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d) and Workload == "SecurityComplianceCenter"\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters',
    commandOutputTitle: 'Sample Compliance Content Audit Output',
    commandOutputSample: 'TimeGenerated        UserId                                 Operation\n2026-12-08T10:12:04Z label.contractor@contoso-demo.invalid  Set-Label',
    triageSteps: [
      'Inventory all standing and eligible Compliance Data Administrator assignments across Entra and Purview.',
      'Remove expired project staff and verify manager sign-off for remaining personnel.',
      'Audit recent sensitivity label, data classification, and content-export logs.',
      'Enforce MFA and compliant devices via Conditional Access for compliance roles.'
    ],
    verificationChecklist: [
      'Contractor and expired project assignments stripped completely.',
      'Sensitivity label policies verified intact against baseline.',
      'Recurring quarterly review active for Purview-mapped Entra roles.'
    ],
    pitfalls: [
      'Auditing only Purview native role groups misses users inheriting access via the Entra built-in Compliance Data Administrator role.'
    ],
    faqs: [
      { q: 'Why audit both Entra and Purview role groups?', a: 'Users inherit Purview access from Entra built-in roles as well as direct Purview RBAC assignments.' },
      { q: 'Should contractors hold standing Compliance Data Administrator rights?', a: 'No, use time-bound PIM eligibility tied strictly to project completion dates.' },
      { q: 'What template ID identifies Compliance Data Administrator?', a: 'Its built-in template ID is e6d1a23a-da11-4be4-9570-befc86d067a7.' }
    ]
  },
  {
    slug: 'entra-role-purview-admin-audit-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Purview Compliance Admin Audit Weakening',
    title: 'Purview Compliance Role Forensics and Audit Logging Integrity Guide',
    description: 'Monitor Microsoft Purview compliance role groups, Unified Audit Log settings, and retention gaps to safeguard forensic telemetry integrity.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Purview compliance admin audit weakening',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-012'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Microsoft Purview compliance administration spans Purview RBAC role groups plus mapped Entra ID roles overseeing audit logging, data governance, and retention. Forensic teams monitor Unified Audit Log configuration changes, role-group additions, and audit retention policy edits so telemetry collection stays continuous and tamper-evident during active investigations.',
    intro: [
      'Incident responders depend on Microsoft Purview Unified Audit Logs to reconstruct Exchange, SharePoint, Teams, and Entra events. Administrative roles inside Purview govern audit log enablement, retention periods, and who can inspect or export audit searches.',
      'Protecting telemetry integrity requires alerting on any change to audit logging configuration, monitoring role-group membership updates inside Purview, and forwarding immutable copies to an external SIEM workspace.'
    ],
    deepDive: [
      'Review `Set-AdminAuditLogConfig`, `Add-RoleGroupMember`, and `Set-UnifiedAuditLogRetentionPolicy` operations. Note that Purview RBAC uses dedicated role groups rather than a single standalone Entra template GUID, so audit both portals during privileged access reviews.'
    ],
    scenario: [
      'A SIEM health check flags a `Set-AdminAuditLogConfig` modification disabling unified ingestion under `purview.ops@contoso-demo.invalid` from `203.0.113.119`. Analysts restore `UnifiedAuditLogIngestionEnabled` immediately, confirm external SIEM forwarding stayed separate, and review Purview role-group additions.'
    ],
    fieldTable: [
      ['Operation', 'Set-AdminAuditLogConfig or audit retention cmdlet', 'UnifiedAuditLogIngestionEnabled toggled to False'],
      ['UserId', 'Purview role-group member executing edit', 'Unexpected admin altering telemetry retention'],
      ['Parameters', 'Name/value pairs showing altered audit flag', 'Retention period shortened or logging disabled'],
      ['ClientIP', 'Origin IP recorded for the Purview action', 'External IP outside authorized management egress'],
      ['Workload', 'Exchange or SecurityComplianceCenter source', 'Audit disruption preceding mailbox or file access']
    ],
    comparisonTitle: 'Purview Audit Integrity: Protected vs. Degraded',
    comparisonHeaders: ['Setting', 'Protected State', 'Degraded State'],
    comparisonRows: [
      ['Audit Ingestion', 'Enabled tenant-wide continuously', 'Toggled off or paused unexpectedly'],
      ['Retention Duration', 'Aligned to legal & DFIR policy', 'Shortened abruptly below investigation window'],
      ['External SIEM Copy', 'Immutable workspace with separate RBAC', 'No off-tenant log forwarding configured']
    ],
    jsonTitle: 'Purview OfficeActivity Audit Config Change Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-08T05:18:44Z",\n  "Workload": "Exchange",\n  "Operation": "Set-AdminAuditLogConfig",\n  "UserId": "purview.ops@contoso-demo.invalid",\n  "ClientIP": "203.0.113.119",\n  "Parameters": [{ "Name": "UnifiedAuditLogIngestionEnabled", "Value": "False" }]\n}',
    jsonWalkthrough: [
      'Any change setting `UnifiedAuditLogIngestionEnabled` to `False` represents an immediate Tier 0 telemetry outage needing instant restoration.'
    ],
    commandTitle: 'Verify Unified Audit Log Health & Config Changes',
    commandSample: '# Exchange Online PowerShell (read-only)\nGet-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled, AdminAuditLogEnabled\n\n// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation in ("Set-AdminAuditLogConfig", "Set-UnifiedAuditLogRetentionPolicy", "Add-RoleGroupMember")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters',
    commandOutputTitle: 'Sample Audit Config Health Check',
    commandOutputSample: 'UnifiedAuditLogIngestionEnabled AdminAuditLogEnabled\nTrue                            True',
    triageSteps: [
      'Verify `UnifiedAuditLogIngestionEnabled` equals `True` and re-enable immediately if altered.',
      'Check Purview audit retention policies to ensure no retention windows were shortened.',
      'Audit all `Add-RoleGroupMember` actions in Purview and Exchange role groups.',
      'Confirm independent SIEM ingestion detects silence or drop-off anomalies rapidly.'
    ],
    verificationChecklist: [
      'Unified audit logging confirmed enabled across tenant.',
      'Purview role-group membership reconciled against authorized compliance staff.',
      'SIEM dead-man alert verified for missing OfficeActivity telemetry.'
    ],
    pitfalls: [
      'If unified logging is paused, events generated during the gap cannot always be recovered retroactively; pairing Purview with independent Entra and external SIEM retention reduces loss.'
    ],
    faqs: [
      { q: 'Does disabling audit logging hide the disabling event itself?', a: 'The `Set-AdminAuditLogConfig` action is logged prior to suppression, providing a high-signal trail for external SIEM alerts.' },
      { q: 'How should compliance teams protect retention settings?', a: 'Limit Purview audit admin permissions strictly and alert separately on retention reductions or role-group changes.' },
      { q: 'Why does AuditVane flag Set-AdminAuditLogConfig?', a: 'Rule AV-012 treats audit-log and eDiscovery tampering as high-priority integrity events.' }
    ]
  },
  {
    slug: 'entra-role-ediscovery-manager-forensics',
    layoutVariant: 'reference',
    seoTitle: 'eDiscovery Manager Silent Mail Access',
    title: 'eDiscovery Manager Forensics and Content Search Auditing Guide',
    description: 'Audit Microsoft Purview eDiscovery Manager case creation, content searches, and mailbox queries to protect confidential communications safely.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'eDiscovery Manager forensics audit',
    mitreId: 'TA0009 / T1114',
    relatedRules: ['AV-007', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'eDiscovery Manager is a Microsoft Purview role group that lets investigators create cases, search Exchange mailboxes, SharePoint sites, and Teams chats, and preview matching content within assigned cases. Forensic teams audit unauthorized case creation, unexpected search keywords, and silent mailbox previews because searches bypass standard mailbox folder alerts.',
    intro: [
      'eDiscovery Manager is essential for legal holds, HR investigations, and compliance responses. Because it accesses communications across any user mailbox targeted inside a case—without notifying the mailbox owner—unauthorized membership poses severe confidentiality risk.',
      'Governance requires separating legal authorization from IT operations, auditing Purview search cmdlets regularly, and matching every active case against legal counsel intake records.'
    ],
    deepDive: [
      'Purview logs `New-ComplianceSearch`, `Start-ComplianceSearch`, `SearchCreated`, and `New-ComplianceSearchAction` events inside `OfficeActivity`. Note that eDiscovery Manager operates as a Purview RBAC role group rather than a standard Entra directory role template.'
    ],
    scenario: [
      'Weekly compliance monitoring identifies a new content search targeting executive compensation keywords run by `legal.temp@contoso-demo.invalid` from `192.0.2.131` outside an open legal case. Counsel confirms no matter exists, removes the user from the role group, deletes the unauthorized search artifact, and reviews preview logs.'
    ],
    fieldTable: [
      ['Operation', 'ComplianceSearch or Case creation event', 'Unapproved search targeting VIP mailboxes'],
      ['UserId', 'eDiscovery Manager running the search', 'Unexpected operator outside legal counsel team'],
      ['Parameters / Query', 'Keyword filter or mailbox scope searched', 'Broad queries matching bank, payroll, or passwords'],
      ['CaseName / CaseId', 'Legal case identifier hosting the search', 'Generic test name lacking docket or ticket ID'],
      ['ClientIP', 'Origin address of Purview portal session', 'External network outside legal team egress']
    ],
    comparisonTitle: 'eDiscovery Search Activity: Authorized vs. Suspect',
    comparisonHeaders: ['Factor', 'Authorized Legal Case', 'Suspect Activity'],
    comparisonRows: [
      ['Case Approval', 'Signed legal hold or HR intake ID', 'No documented matter or approving attorney'],
      ['Target Scope', 'Named custodians and defined date range', 'All mailboxes with sensitive credential keywords'],
      ['Membership', 'Named legal counsel with review cycle', 'Broad IT admin or contractor account retained']
    ],
    jsonTitle: 'Purview OfficeActivity Compliance Search Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-09T14:50:12Z",\n  "Workload": "SecurityComplianceCenter",\n  "Operation": "New-ComplianceSearch",\n  "UserId": "legal.temp@contoso-demo.invalid",\n  "ClientIP": "192.0.2.131",\n  "Parameters": [{ "Name": "Name", "Value": "Temp-Audit-Test" }]\n}',
    jsonWalkthrough: [
      'Combine `New-ComplianceSearch` with `New-ComplianceSearchAction` events to determine whether results were merely indexed or actively previewed and exported.'
    ],
    commandTitle: 'Hunt Unauthorized eDiscovery Searches & Actions',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation has_any ("ComplianceSearch", "CaseCreated", "SearchExported")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Security & Compliance PowerShell (read-only)\nGet-RoleGroupMember -Identity "eDiscovery Manager" | Select-Object Name, PrimarySmtpAddress',
    commandOutputTitle: 'Sample eDiscovery Search Hunt Output',
    commandOutputSample: 'TimeGenerated        UserId                            Operation\n2026-12-09T14:50:12Z legal.temp@contoso-demo.invalid   New-ComplianceSearch',
    triageSteps: [
      'Match all recently created cases and searches against Legal and HR authorization registers.',
      'Remove unapproved members from the eDiscovery Manager role group immediately.',
      'Audit follow-on preview or export actions to determine data exposure scope.',
      'Establish quarterly membership attestation signed by General Counsel.'
    ],
    verificationChecklist: [
      'Role group roster restricted solely to authorized legal investigators.',
      'Unauthorized test or ad-hoc cases closed and preserved per counsel advice.',
      'Alert rules active for `New-ComplianceSearchAction` preview/export events.'
    ],
    pitfalls: [
      'Standard mailbox audit reviews (`MailItemsAccessed`) do not surface eDiscovery Manager reads clearly; monitor Purview search telemetry directly.'
    ],
    faqs: [
      { q: 'Can eDiscovery Manager see cases created by others?', a: 'Standard eDiscovery Managers only view cases they created or are explicitly added to, unlike eDiscovery Administrators.' },
      { q: 'Why audit keyword searches in Purview?', a: 'Unapproved searches can access confidential executive mail, HR records, and intellectual property silently.' },
      { q: 'Is eDiscovery Manager a built-in Entra directory role?', a: 'No, it is a Microsoft Purview RBAC role group managed in the Purview portal.' }
    ]
  },
  {
    slug: 'entra-role-ediscovery-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'eDiscovery Administrator Export Risks',
    title: 'eDiscovery Administrator Forensics and Tenant-Wide Export Auditing',
    description: 'Audit Microsoft Purview eDiscovery Administrator access, cross-case visibility, and bulk PST export actions across Exchange, SharePoint, and Teams.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'eDiscovery Administrator export audit',
    mitreId: 'TA0010 / T1530',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'eDiscovery Administrator is the highest Microsoft Purview eDiscovery role group, granting visibility into every tenant case plus authority to search, preview, export, and purge matching content across Exchange, SharePoint, and Teams. Forensic reviews strictly limit standing members and alert immediately on every case-member change or export action.',
    intro: [
      'Unlike case-scoped eDiscovery Managers, eDiscovery Administrators can view and manage every investigation across the entire organization—including confidential HR, whistleblower, and M&A matters. Export capabilities turn search queries into downloadable PST and document archives in minutes.',
      'Because Global Administrators can add themselves into this Purview role group, monitoring must cover both direct role-group membership mutations and actual export operations.'
    ],
    deepDive: [
      'Track `Add-RoleGroupMember`, `New-ComplianceSearchAction` (with `Export` or `Purge` flags), and `SearchExportDownloaded` inside `OfficeActivity`. Separating approval between legal counsel and export execution reduces single-person exposure dramatically.'
    ],
    scenario: [
      'A high-priority alert fires on a `SearchExportDownloaded` event executed by `it.lead@contoso-demo.invalid` from `198.51.100.167` targeting an executive legal case. Legal confirms no export was authorized; IT removes the user from eDiscovery Administrator, revokes sessions, and evaluates data handling notification obligations.'
    ],
    fieldTable: [
      ['Operation', 'Add-RoleGroupMember, Export, Purge, or SearchExportDownloaded', 'Unexpected PST export or purge command'],
      ['UserId', 'eDiscovery Administrator executing action', 'Non-legal IT account added to role group'],
      ['Parameters', 'Action type (Preview, Export, Purge) and scope', 'Purge action or full-mailbox export initiated'],
      ['ClientIP', 'Origin address of export download session', 'External network downloading bulk archive'],
      ['CaseId', 'Target legal hold or investigation case', 'Access to sensitive HR or board case']
    ],
    comparisonTitle: 'eDiscovery Export Governance: Controlled vs. High-Risk',
    comparisonHeaders: ['Dimension', 'Controlled Workflow', 'High-Risk Event'],
    comparisonRows: [
      ['Role Membership', 'Named legal ops lead only', 'IT admin or contractor retained permanently'],
      ['Export Action', 'Approved ticket and encrypted legal repository', 'Ad-hoc download to external or unmanaged host'],
      ['Purge Operations', 'Formal legal destruction approval', 'Unplanned deletion removing email evidence']
    ],
    jsonTitle: 'Purview OfficeActivity eDiscovery Export Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-09T20:11:30Z",\n  "Workload": "SecurityComplianceCenter",\n  "Operation": "SearchExportDownloaded",\n  "UserId": "it.lead@contoso-demo.invalid",\n  "ClientIP": "198.51.100.167",\n  "Parameters": [{ "Name": "Action", "Value": "Export" }]\n}',
    jsonWalkthrough: [
      'Monitor `SearchExportDownloaded` alongside `New-ComplianceSearchAction` to distinguish staged searches from completed external data downloads.'
    ],
    commandTitle: 'Audit eDiscovery Administrator Membership & Exports',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation in ("SearchExportDownloaded", "New-ComplianceSearchAction", "Add-RoleGroupMember")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Security & Compliance PowerShell (read-only)\nGet-RoleGroupMember -Identity "eDiscovery Administrator" | Select-Object Name, PrimarySmtpAddress',
    commandOutputTitle: 'Sample eDiscovery Export Alert Output',
    commandOutputSample: 'TimeGenerated        UserId                       Operation\n2026-12-09T20:11:30Z it.lead@contoso-demo.invalid SearchExportDownloaded',
    triageSteps: [
      'Confirm legal authorization immediately for every flagged export or purge action.',
      'Remove unapproved members from eDiscovery Administrator and review who added them.',
      'Revoke active sessions and assess whether sensitive archives left managed storage.',
      'Enforce dual-control sign-off before enabling export or purge actions on live cases.'
    ],
    verificationChecklist: [
      'eDiscovery Administrator roster pared back to minimal legal-ops leads.',
      'Download locations and affected cases inventoried for counsel.',
      'Alerting verified active for `SearchExportDownloaded` and `Purge` actions.'
    ],
    pitfalls: [
      'Global Administrators do not automatically appear in eDiscovery Administrator until added, yet they hold permission to add themselves—always monitor `Add-RoleGroupMember` continuously.'
    ],
    faqs: [
      { q: 'Can eDiscovery Administrator delete emails from user mailboxes?', a: 'Yes, paired with the Search And Purge role permissions it can execute purge actions against search results.' },
      { q: 'Why keep eDiscovery Administrator separate from daily IT admins?', a: 'It provides tenant-wide visibility into every mailbox, legal hold, and confidential investigation.' },
      { q: 'Which AuditVane rule flags eDiscovery tampering?', a: 'Rule AV-012 highlights audit log and compliance search manipulation events.' }
    ]
  },
  {
    slug: 'entra-role-search-administrator-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Search Administrator Query Index Risks',
    title: 'Search Administrator Forensics and Enterprise Index Governance',
    description: 'Audit Microsoft Search Administrator settings, Graph connectors, and index configurations to protect internal knowledge discovery across M365.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Search Administrator forensics Entra',
    mitreId: 'TA0009 / T1530',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Search Administrator (template ID 0964bb5e-9bdb-4d7b-ac29-58e794862a40) creates and manages Microsoft Search settings, verticals, answers, and external Microsoft Graph connectors across the tenant. Forensic teams review connector additions, access control list mappings, and unusual bookmark edits to prevent overly broad index exposure or deceptive internal search results.',
    intro: [
      'Microsoft Search aggregates documents, wikis, people profiles, and third-party repositories indexed through Graph connectors directly inside Bing at Work, SharePoint, and Microsoft 365 Copilot workflows. Search Administrator controls which external sources enter that index and how results render.',
      'Security teams verify connector permissions enforce source-system ACLs properly and check editorial search bookmarks so employees are never directed to unapproved external URLs.'
    ],
    deepDive: [
      'Incorrectly configured Graph connectors that index repositories under "Everyone" visibility bypass source-system permissions. Reviewing connector ACL rules and bookmark URLs periodically closes silent over-sharing gaps.'
    ],
    scenario: [
      'A governance check reveals a new Graph connector and promoted search bookmark pointing to an unapproved external domain, created under `search.mgr@contoso-demo.invalid` from `203.0.113.128`. Teams remove the bookmark, pause connector indexing pending ACL verification, and review role membership.'
    ],
    fieldTable: [
      ['OperationName', 'Graph connector, vertical, or bookmark update', 'Unapproved external URL in promoted bookmark'],
      ['TargetResources.displayName', 'Connector or search answer modified', 'Broadly visible index tied to sensitive system'],
      ['InitiatedBy.user.userPrincipalName', 'Search Administrator executing update', 'User outside intranet governance team'],
      ['ModifiedProperties', 'ACL visibility or URL target change', 'Access scope broadened to Everyone'],
      ['Result', 'Outcome status of configuration update', 'Succeeded change lacking review ticket']
    ],
    comparisonTitle: 'Search Configuration: Safe vs. Over-Exposed',
    comparisonHeaders: ['Setting', 'Safe Governance', 'Exposure Indicator'],
    comparisonRows: [
      ['Connector ACLs', 'Mirrors source repository group permissions', 'Indexed with blanket Everyone visibility'],
      ['Promoted Bookmarks', 'Verified internal HTTPS portals', 'Redirects to unrecognized external domain'],
      ['Role Scope', 'Limited intranet ops staff via PIM', 'Broad permanent assignment across helpdesk']
    ],
    jsonTitle: 'Entra Role Assignment Record for Search Administrator',
    jsonSample: '{\n  "principalDisplayName": "search.mgr@contoso-demo.invalid",\n  "roleDefinitionId": "0964bb5e-9bdb-4d7b-ac29-58e794862a40",\n  "assignmentType": "Assigned",\n  "directoryScopeId": "/"\n}',
    jsonWalkthrough: [
      'Keep standing assignments minimal and verify editorial duties use Search Editor rather than full Search Administrator.'
    ],
    commandTitle: 'Inventory Search Administrator Assignments',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'0964bb5e-9bdb-4d7b-ac29-58e794862a40\'"\n\n// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and OperationName has "member to role"\n| where tostring(TargetResources) has "Search Administrator"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample Search Admin Assignment Output',
    commandOutputSample: 'PrincipalDisplayName             RoleDefinitionId\nsearch.mgr@contoso-demo.invalid  0964bb5e-9bdb-4d7b-ac29-58e794862a40',
    triageSteps: [
      'Audit all active Microsoft Search bookmarks, Q&As, and promoted external URLs.',
      'Validate ACL mappings on every active Graph connector against source-system sensitivity.',
      'Downgrade editorial staff from Search Administrator to Search Editor.',
      'Remove unapproved connectors and trigger index cleanup where over-sharing occurred.'
    ],
    verificationChecklist: [
      'Connector ACLs confirmed enforcing least-privilege source permissions.',
      'Promoted bookmark destinations validated against approved domains.',
      'Search Administrator roster reduced via PIM eligibility.'
    ],
    pitfalls: [
      'Misconfigured search indexes can amplify downstream Copilot over-sharing; coordinate Search Administrator audits closely with data governance teams.'
    ],
    faqs: [
      { q: 'How does Search Administrator differ from Search Editor?', a: 'Search Editor manages bookmarks and Q&As only, while Search Administrator manages all tenant search settings and connectors.' },
      { q: 'Can bad search bookmarks create phishing risk?', a: 'Yes, promoted answers appear at the top of trusted internal search results, lending credibility to deceptive links.' },
      { q: 'What template ID identifies Search Administrator?', a: 'Its built-in Microsoft Entra role template ID is 0964bb5e-9bdb-4d7b-ac29-58e794862a40.' }
    ]
  },
  {
    slug: 'entra-role-attribute-assignment-admin',
    layoutVariant: 'reference',
    seoTitle: 'Attribute Assignment Admin Tag Audit',
    title: 'Attribute Assignment Administrator Forensics and Security Tag Audit',
    description: 'Audit Entra Attribute Assignment Administrator updates to custom security attributes protecting Conditional Access and application scoping rules.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Attribute Assignment Administrator audit',
    mitreId: 'TA0005 / T1556',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Attribute Assignment Administrator assigns custom security attribute keys and values to Microsoft Entra objects such as users, service principals, and enterprise applications. Because organizations increasingly target Conditional Access filters and ABAC conditions using custom security attributes, forensic teams audit attribute value edits closely to prevent silent policy-scope drift.',
    intro: [
      'Custom security attributes let architects tag applications and identities with business metadata—such as data classification, cost center, or policy exemption status—and reference those tags inside Conditional Access filters and Azure ABAC conditions.',
      'Attribute Assignment Administrator separates tagging operations from schema definition (Attribute Definition Administrator), yet altering a tag value on a sensitive app can still change which security rules apply to it.'
    ],
    deepDive: [
      'Monitor `AuditLogs` for `CustomSecurityAttributes` updates targeting service principals and enterprise apps. Any modification changing a tag referenced inside a Conditional Access `applicationFilter` or Azure storage condition warrants prompt peer verification.'
    ],
    scenario: [
      'Monitoring catches a custom security attribute edit on a production payroll enterprise app changing its tier tag from `Protected` to `Exempt` by `tag.ops@contoso-demo.invalid` from `192.0.2.189`. Analysts restore the `Protected` tag immediately, inspect Conditional Access impact, and restrict attribute set permissions.'
    ],
    fieldTable: [
      ['OperationName', 'Update custom security attribute assignment', 'Tag value flipped on sensitive enterprise app'],
      ['TargetResources.displayName', 'User, app, or service principal re-tagged', 'Production app referenced by Conditional Access filter'],
      ['ModifiedProperties', 'Old and new attribute key/value pair', 'Security tier downgraded or exemption flag added'],
      ['InitiatedBy.user.userPrincipalName', 'Operator assigned Attribute Assignment role', 'User outside authorized attribute-set stewards'],
      ['Result', 'Service outcome of tag modification', 'Unapproved batch re-tagging across multiple apps']
    ],
    comparisonTitle: 'Custom Security Attribute Governance',
    comparisonHeaders: ['Control', 'Scoped Best Practice', 'Risky Practice'],
    comparisonRows: [
      ['Assignment Scope', 'Scoped per attribute set owner', 'Tenant-wide standing assignment across all sets'],
      ['CA Filter Dependency', 'Alerted on any tag referenced by policy', 'Silent re-tagging drops app from MFA filter'],
      ['Approval Workflow', 'Change ticket for tier or exemption tags', 'Manual ad-hoc portal edits without review']
    ],
    jsonTitle: 'Entra AuditLogs Custom Attribute Update Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-10T18:05:22Z",\n  "category": "ApplicationManagement",\n  "operationName": "Update custom security attribute assignment",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "tag.ops@contoso-demo.invalid", "ipAddress": "192.0.2.189" } },\n  "targetResources": [{ "displayName": "Payroll-Prod-App", "modifiedProperties": [{ "displayName": "AppTier", "oldValue": "Protected", "newValue": "Exempt" }] }]\n}',
    jsonWalkthrough: [
      'Review `modifiedProperties` on apps tied to Conditional Access filters so tag changes never silently disable policy coverage.'
    ],
    commandTitle: 'Hunt Custom Security Attribute Modifications',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has "custom security attribute"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgIdentityConditionalAccessPolicy | Where-Object { $_.Conditions.Applications.ApplicationFilter } | Select-Object DisplayName',
    commandOutputTitle: 'Sample Attribute Policy Dependency Output',
    commandOutputSample: 'DisplayName\nCA08-Require-PhishResistant-ProtectedApps',
    triageSteps: [
      'List all Conditional Access policies and Azure ABAC rules referencing custom security attributes.',
      'Restore altered attribute values on any affected application or user immediately.',
      'Scope Attribute Assignment Administrator grants strictly to individual attribute sets rather than tenant-wide.',
      'Enable alerts on every tag mutation involving security-tier or exemption keys.'
    ],
    verificationChecklist: [
      'Affected app tags reconciled with documented classification inventory.',
      'Attribute-set scoping enforced instead of broad tenant-wide grants.',
      'Policy dependencies mapped inside IAM change documentation.'
    ],
    pitfalls: [
      'Standard Conditional Access monitoring alerts only on policy JSON edits; changing a target app’s custom security attribute achieves policy exclusion without touching the policy object.'
    ],
    faqs: [
      { q: 'Can Attribute Assignment Administrator create new attribute definitions?', a: 'No, schema definition belongs to Attribute Definition Administrator; it strictly assigns values to existing keys.' },
      { q: 'Why do custom security attributes impact Conditional Access?', a: 'Policies can dynamically include or exclude enterprise apps based on assigned custom security attribute filters.' },
      { q: 'Should attribute roles be scoped per attribute set?', a: 'Yes, per-set scoping limits operators solely to metadata they own.' }
    ]
  },
  {
    slug: 'entra-role-attack-simulation-admin-audit',
    layoutVariant: 'walkthrough',
    seoTitle: 'Attack Simulation Admin Audit Guide',
    title: 'Attack Simulation Administrator Forensics and Campaign Governance',
    description: 'Audit Microsoft Defender Attack Simulation Administrator campaigns, payload approvals, and tenant target lists to preserve awareness program integrity.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Attack Simulation Administrator audit',
    mitreId: 'TA0001 / T1566',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Attack Simulation Administrator manages authorized phishing-awareness campaigns, payloads, training assignments, and simulation reporting inside Microsoft Defender for Office 365. Forensic teams monitor unauthorized simulation creation, unapproved external URLs inside custom payloads, and campaign launches outside scheduled awareness windows to keep security training strictly governed.',
    intro: [
      'Security awareness programs rely on Attack Simulation Administrator to deliver realistic phishing drills without handing out broad Security Administrator privileges. Because simulations intentionally bypass standard mail filters to reach employee inboxes, strict governance over who can launch campaigns is essential.',
      'Auditing reconciles launched simulations and custom payload URLs against approved awareness calendars maintained by security leadership.'
    ],
    deepDive: [
      'Review Purview `OfficeActivity` for simulation creation, launch, and payload edits. Note that custom payloads should exclusively reference approved Microsoft or corporate training domains rather than external third-party URLs.'
    ],
    scenario: [
      'SOC analysts receive employee reports of a realistic credential prompt outside the quarterly awareness calendar and trace it to a custom simulation launched by `train.admin@contoso-demo.invalid` from `198.51.100.175`. Security pauses the campaign, validates the operator’s session integrity, and introduces peer approval for future launches.'
    ],
    fieldTable: [
      ['Operation', 'Attack simulation launch or payload edit event', 'Unscheduled simulation launched off-hours'],
      ['UserId', 'Attack Simulation Administrator launching drill', 'Account outside awareness program owners'],
      ['Parameters', 'Campaign name, technique label, and target group', 'Executive group targeted without prior approval'],
      ['ClientIP', 'Origin network address of admin portal session', 'Unfamiliar external IP or unmanaged client'],
      ['Workload', 'Defender / SecurityComplianceCenter source', 'Repeated edits to custom payload landing URLs']
    ],
    comparisonTitle: 'Simulation Governance: Approved vs. Unauthorized',
    comparisonHeaders: ['Attribute', 'Approved Drill', 'Unauthorized Pattern'],
    comparisonRows: [
      ['Calendar Alignment', 'Matched quarterly security awareness schedule', 'Unannounced launch outside training window'],
      ['Target Scope', 'Approved employee cohort with SOC notice', 'Ad-hoc executive or IT-admin targeting'],
      ['Landing Page', 'Official Defender training domain', 'Unverified or unexpected external link']
    ],
    jsonTitle: 'Purview OfficeActivity Simulation Launch Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-11T11:30:00Z",\n  "Workload": "SecurityComplianceCenter",\n  "Operation": "Launch-AttackSimulation",\n  "UserId": "train.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.175",\n  "Parameters": [{ "Name": "SimulationName", "Value": "Unscheduled-Payroll-Check" }]\n}',
    jsonWalkthrough: [
      'Verify the `SimulationName` parameter directly against your approved awareness calendar whenever employee phishing reports spike unexpectedly.'
    ],
    commandTitle: 'Audit Attack Simulation Campaigns & Role Holders',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation has_any ("AttackSimulation", "SimulationPayload", "TrainingCampaign")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Graph PowerShell (read-only)\nGet-MgDirectoryRole | Where-Object { $_.DisplayName -eq "Attack Simulation Administrator" }',
    commandOutputTitle: 'Sample Simulation Audit Output',
    commandOutputSample: 'TimeGenerated        UserId                            Operation\n2026-12-11T11:30:00Z train.admin@contoso-demo.invalid  Launch-AttackSimulation',
    triageSteps: [
      'Confirm whether the reported simulation appears on the authorized security awareness schedule.',
      'Pause unapproved simulations and notify the SOC so real phishing reports are not dismissed.',
      'Review operator `SigninLogs` for suspicious session origins or unexpected MFA prompts.',
      'Restrict Attack Simulation Administrator to PIM eligibility active only during campaign windows.'
    ],
    verificationChecklist: [
      'Active campaign list reconciled with awareness team calendar.',
      'SOC notified of scheduled drill windows to avoid triage confusion.',
      'Role assignments moved to time-bound PIM eligibility.'
    ],
    pitfalls: [
      'Unannounced simulations can desensitize employees and mask genuine phishing reports arriving concurrently; always coordinate campaign schedules with the SOC.'
    ],
    faqs: [
      { q: 'Why keep Attack Simulation Administrator in PIM?', a: 'Awareness drills run periodically, so standing access creates unnecessary capability to send filter-bypassing messages.' },
      { q: 'Does Attack Simulation Administrator grant mailbox read access?', a: 'No, it manages simulation campaigns, payloads, and aggregate training metrics only.' },
      { q: 'What should responders check if employees report an unexpected simulation?', a: 'Verify calendar approval, check the payload domain, and confirm the launching admin account was not compromised.' }
    ]
  },
  {
    slug: 'entra-role-auth-policy-admin-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Auth Policy Admin Tampering Audit',
    title: 'Authentication Policy Administrator Forensics and MFA Method Auditing',
    description: 'Audit Entra Authentication Policy Administrator changes to tenant MFA methods, FIDO2 rules, password protection, and smart lockout policies safely.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Authentication Policy Administrator audit',
    mitreId: 'TA0005 / T1556',
    relatedRules: ['AV-004', 'AV-006', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Authentication Policy Administrator (template ID 0526716b-113d-4c15-b2c8-68e3c22b9f80) configures tenant-wide authentication methods policies, MFA settings, smart lockout, banned password lists, and verifiable credentials. Forensic teams monitor policy updates enabling weaker factors like SMS or disabling phishing-resistant restrictions to safeguard tenant-wide Microsoft Entra authentication assurance.',
    intro: [
      'While Conditional Access decides when MFA is required, Authentication Policy Administrator decides which authentication factors are allowed across the entire tenant. Modifying those policies can weaken assurance globally without editing a single Conditional Access rule.',
      'Security monitoring watches `Update policy` events touching Authentication Methods, registration campaigns, password protection, and FIDO2 or passkey restrictions.'
    ],
    deepDive: [
      'Review `AuditLogs` under `Policy` for `Update authentication methods policy` and `Update authorization policy` actions. Inspect `modifiedProperties` closely for newly enabled weaker factors, loosened number-matching settings, or widened user-inclusion scopes.'
    ],
    scenario: [
      'An integrity check reveals an authentication methods policy update enabling SMS for all users and disabling Authenticator number matching under `auth.admin@contoso-demo.invalid` from `203.0.113.133`. Security restores hardened method rules, revokes suspect sessions, and audits recent MFA enrollments.'
    ],
    fieldTable: [
      ['OperationName', 'Update authentication methods or lockout policy', 'Weaker factor enabled or number matching changed'],
      ['ModifiedProperties', 'JSON diff of enabled authentication methods', 'SMS/Voice moved to enabled for All Users'],
      ['TargetResources.displayName', 'Specific method or policy object modified', 'FIDO2, Authenticator, or smart lockout policy edited'],
      ['InitiatedBy.user.userPrincipalName', 'Authentication Policy Administrator acting', 'Account outside identity architecture approvals'],
      ['Result', 'Service verdict for the tenant-wide edit', 'Succeeded weakening change outside change window']
    ],
    comparisonTitle: 'Authentication Methods Posture: Hardened vs. Weakened',
    comparisonHeaders: ['Factor / Setting', 'Hardened Standard', 'Weakened Signal'],
    comparisonRows: [
      ['Authenticator App', 'Number matching and context enforced', 'Matching disabled or fallback simplified'],
      ['SMS / Voice MFA', 'Disabled or tightly scoped legacy exception', 'Re-enabled broadly across all employees'],
      ['Smart Lockout', 'Low threshold with automatic lock duration', 'Threshold raised drastically or disabled']
    ],
    jsonTitle: 'Entra AuditLogs Auth Methods Policy Update Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-11T22:14:09Z",\n  "category": "Policy",\n  "operationName": "Update authentication methods policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "auth.admin@contoso-demo.invalid", "ipAddress": "203.0.113.133" } },\n  "targetResources": [{ "displayName": "Sms", "modifiedProperties": [{ "displayName": "State", "oldValue": "disabled", "newValue": "enabled" }] }]\n}',
    jsonWalkthrough: [
      'Inspect `targetResources.displayName` alongside `modifiedProperties` to detect weakened factor enablement across the tenant.'
    ],
    commandTitle: 'Audit Authentication Methods Policy Changes',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and Category == "Policy"\n| where OperationName has_any ("authentication methods", "authorization policy", "password protection")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgPolicyAuthenticationMethodPolicy | Select-Object -ExpandProperty AuthenticationMethodConfigurations | Select-Object Id, State',
    commandOutputTitle: 'Sample Auth Method Configuration Output',
    commandOutputSample: 'Id                      State\nFido2                   enabled\nSms                     enabled',
    triageSteps: [
      'Diff current authentication methods and smart lockout settings against your hardened IAM baseline.',
      'Disable unauthorized weaker methods and restore phishing-resistant enforcement settings.',
      'Audit security info registrations logged while the weakened policy was active.',
      'Gate Authentication Policy Administrator behind dual-approval PIM workflows.'
    ],
    verificationChecklist: [
      'Phishing-resistant and Authenticator number-matching controls restored.',
      'No unauthorized accounts enrolled weaker MFA methods during exposure window.',
      'Policy backup JSON updated in version-controlled IAM repository.'
    ],
    pitfalls: [
      'Enabling weaker methods like SMS tenant-wide allows fallback usage even when Conditional Access simply requires "MFA" rather than an explicit Authentication Strength policy.'
    ],
    faqs: [
      { q: 'How do Authentication Strengths mitigate method drift?', a: 'Conditional Access Authentication Strengths enforce specific phishing-resistant methods regardless of other enabled tenant methods.' },
      { q: 'Can Authentication Policy Administrator reset user passwords?', a: 'No, it configures tenant-wide authentication policies rather than individual user credentials.' },
      { q: 'What template ID identifies Authentication Policy Administrator?', a: 'Its built-in template ID is 0526716b-113d-4c15-b2c8-68e3c22b9f80.' }
    ]
  },
  {
    slug: 'entra-role-guest-inviter-b2b-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Guest Inviter B2B Pivot Risk Auditing',
    title: 'Guest Inviter Forensics and External B2B Onboarding Auditing',
    description: 'Audit Microsoft Entra Guest Inviter activity, external domain patterns, and guest resource access to prevent uncontrolled B2B tenant sprawl.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Guest Inviter forensics B2B audit',
    mitreId: 'TA0003 / T1199',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Guest Inviter (template ID 95e79109-95c0-4d8e-aee3-d01accf2d47b) lets users invite external B2B guest accounts regardless of broader tenant guest-invitation restrictions. Forensic teams monitor invitation spikes, personal webmail guest domains, and unredeemed stale guests to prevent unauthorized external collaborators from entering SharePoint sites, Teams channels, or internal apps.',
    intro: [
      'Even when organizations restrict default users from inviting guests, standing Guest Inviter assignments override that control cleanly. Without sponsor tracking and expiration rules, invited external accounts rapidly accumulate lasting access to internal collaboration workspaces.',
      'Auditing correlates `Invite external user` logs against domain allow-lists, sponsor ownership, and subsequent SharePoint or Teams access.'
    ],
    deepDive: [
      'Track `Invite external user` and `Redeem external user invite` inside `AuditLogs`. High-signal anomalies include bursts targeting consumer webmail providers, newly registered domains, or guests immediately added to sensitive internal groups.'
    ],
    scenario: [
      'Weekly hunting detects 18 external guest invitations sent to consumer webmail domains by `project.coord@contoso-demo.invalid` from `192.0.2.236` with no Entitlement Management package linked. Security pauses the unapproved invitations, audits shared Teams and SharePoint folders, and transitions partner onboarding to sponsored access packages.'
    ],
    fieldTable: [
      ['OperationName', 'Invite external user or Redeem external user invite', 'Burst of invitations outside partner onboarding'],
      ['TargetResources.userPrincipalName', 'Invited #EXT# guest identity and domain', 'Consumer webmail or unvetted external domain'],
      ['InitiatedBy.user.userPrincipalName', 'User holding Guest Inviter role', 'Account inviting domains unrelated to department'],
      ['Result', 'Outcome status of guest invitation event', 'Succeeded invites bypassing domain restriction'],
      ['ActivityDateTime', 'UTC timestamp of invite creation or redemption', 'Off-hours invitation spike']
    ],
    comparisonTitle: 'B2B Guest Onboarding: Governed vs. Uncontrolled',
    comparisonHeaders: ['Factor', 'Governed Onboarding', 'Uncontrolled Sprawl'],
    comparisonRows: [
      ['Approval Source', 'Entitlement Management access package', 'Ad-hoc individual Guest Inviter invites'],
      ['Guest Domains', 'Business partner allow-list', 'Personal webmail or unvetted domains'],
      ['Lifecycle Review', 'Automatic expiry and sponsor attestation', 'Permanent guests with zero active sponsor']
    ],
    jsonTitle: 'Entra AuditLogs External Guest Invite Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-12T14:07:19Z",\n  "category": "UserManagement",\n  "operationName": "Invite external user",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "project.coord@contoso-demo.invalid", "ipAddress": "192.0.2.236" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "partner1_example.invalid#EXT#@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Parse the external domain prefix before `#EXT#` to spot personal webmail domains or unapproved partner organizations rapidly.'
    ],
    commandTitle: 'Hunt External Guest Invitations & Stale #EXT# Accounts',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName in ("Invite external user", "Redeem external user invite")\n| project TimeGenerated, OperationName, Actor=tostring(InitiatedBy.user.userPrincipalName), Guest=tostring(TargetResources[0].userPrincipalName)\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'95e79109-95c0-4d8e-aee3-d01accf2d47b\'"',
    commandOutputTitle: 'Sample Guest Invitation Summary',
    commandOutputSample: 'TimeGenerated        Actor                                Guest\n2026-12-12T14:07:19Z project.coord@contoso-demo.invalid   partner1_example.invalid#EXT#@contoso-demo.invalid',
    triageSteps: [
      'Verify business justification and named internal sponsors for flagged guest accounts.',
      'Remove unapproved guests, revoke shared SharePoint links, and clear active sessions.',
      'Replace ad-hoc Guest Inviter standing assignments with Entitlement Management access packages.',
      'Configure B2B external collaboration settings to block unapproved domains explicitly.'
    ],
    verificationChecklist: [
      'Unapproved #EXT# accounts disabled or deleted cleanly.',
      'Domain allow-list enforced across external collaboration settings.',
      'Quarterly guest access reviews scheduled with named sponsors.'
    ],
    pitfalls: [
      'Even after removing a user from Guest Inviter, guests they previously invited retain access to shared sites and chats until explicitly removed or expired.'
    ],
    faqs: [
      { q: 'Does Guest Inviter let users create internal employee accounts?', a: 'No, it only invites external B2B guests rather than managing standard member identities.' },
      { q: 'How should organizations govern recurring partner access?', a: 'Use Entitlement Management access packages with sponsor approval and automatic expiration dates.' },
      { q: 'What template ID identifies Guest Inviter?', a: 'Its built-in Microsoft Entra template ID is 95e79109-95c0-4d8e-aee3-d01accf2d47b.' }
    ]
  },
  {
    slug: 'entra-role-license-admin-forensics',
    layoutVariant: 'reference',
    seoTitle: 'License Admin Feature Disabling Audit',
    title: 'License Administrator Forensics and Security Feature Assignment Audit',
    description: 'Audit Microsoft Entra License Administrator SKU updates and license removals to prevent silent disabling of Defender, Purview, or Entra P2 features.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'License Administrator forensics Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'License Administrator (template ID 4d6ac14f-3453-41d0-bef9-a3e0c569773a) assigns, removes, and manages product licenses on users and groups across Microsoft 365. Forensic teams monitor unexpected license removals because stripping security add-ons—such as Entra ID P2, Defender, or Purview compliance SKUs—disables risk telemetry and governance protections silently.',
    intro: [
      'Security controls in Microsoft 365 depend directly on active user licensing. Removing an E5 Security or Entra ID P2 service plan silently stops risk-based Conditional Access, PIM eligibility checks, or Defender protections for impacted accounts.',
      'Auditing compares `Change user license` and group-based licensing edits against approved IT asset management requests so critical protections never drop inadvertently or maliciously.'
    ],
    deepDive: [
      'Inspect `AuditLogs` under `UserManagement` for `Change user license` and `Update group` events affecting license-assigned groups. High-volume license removals across executives, security teams, or entire regions should generate rapid verification alerts.'
    ],
    scenario: [
      'An operations dashboard notes 30 users lost Defender and Entra P2 plans after `Change user license` updates under `asset.ops@contoso-demo.invalid` from `198.51.100.205`. Analysts determine a script mistakenly overwrote service plans, restore the full baseline SKU profile, and lock license assignment behind group-based controls.'
    ],
    fieldTable: [
      ['OperationName', 'Change user license or group license update', 'Unexpected removal of security service plan'],
      ['TargetResources.userPrincipalName', 'User or group whose license state changed', 'VIP, admin, or large department stripped of SKUs'],
      ['ModifiedProperties', 'AssignedLicenses / disabled service plan diff', 'Entra P2, Defender, or Purview plan disabled'],
      ['InitiatedBy.user.userPrincipalName', 'License Administrator executing change', 'Manual edit overriding group-based licensing'],
      ['Result', 'Service outcome of licensing update', 'Bulk license removal completing outside maintenance']
    ],
    comparisonTitle: 'Licensing Governance: Resilient vs. Fragile',
    comparisonHeaders: ['Practice', 'Resilient Standard', 'Fragile Risk'],
    comparisonRows: [
      ['Assignment Model', 'Group-based licensing with baseline plans', 'Manual per-user checkbox assignments'],
      ['Security Plans', 'Mandatory E5/P2 plans protected from drift', 'Unmonitored toggling of individual service plans'],
      ['Role Oversight', 'Periodic audit of License Admin scripts', 'Unreviewed standing automation modifying SKUs']
    ],
    jsonTitle: 'Entra AuditLogs User License Change Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-12T16:40:10Z",\n  "category": "UserManagement",\n  "operationName": "Change user license",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "asset.ops@contoso-demo.invalid", "ipAddress": "198.51.100.205" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "exec.lead@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Track `Change user license` counts per actor and verify affected `modifiedProperties` so disabled security service plans never go unnoticed.'
    ],
    commandTitle: 'Audit License Removals & Security SKU Assignments',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has "license"\n| summarize Changes=count() by Actor=tostring(InitiatedBy.user.userPrincipalName), bin(TimeGenerated, 1h)\n| where Changes >= 10\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'4d6ac14f-3453-41d0-bef9-a3e0c569773a\'"',
    commandOutputTitle: 'Sample License Change Velocity Output',
    commandOutputSample: 'Actor                            Changes\nasset.ops@contoso-demo.invalid   30',
    triageSteps: [
      'Compare removed SKUs and disabled service plans against documented department license baselines.',
      'Re-apply stripped Entra P2, Defender, or Purview licenses immediately.',
      'Pause unverified automation scripts or compromised accounts executing bulk license edits.',
      'Transition recurring licensing operations to reviewed group-based licensing assignments.'
    ],
    verificationChecklist: [
      'All impacted accounts restored to required security service plans.',
      'Group-based licensing errors verified empty in Entra portal.',
      'Bulk license removal threshold alerts active in SIEM.'
    ],
    pitfalls: [
      'Individual service plans can be disabled inside an active SKU without changing total SKU count; always inspect plan-level `modifiedProperties`, not just SKU quantities.'
    ],
    faqs: [
      { q: 'Can License Administrator purchase new subscriptions?', a: 'No, purchasing or canceling tenant subscriptions requires Billing Administrator.' },
      { q: 'Why do security teams care about user licensing edits?', a: 'Stripping Defender, Purview, or Entra P2 service plans silently weakens detection, logging, and protection coverage.' },
      { q: 'What template ID identifies License Administrator?', a: 'Its built-in role template ID is 4d6ac14f-3453-41d0-bef9-a3e0c569773a.' }
    ]
  },
  {
    slug: 'entra-role-password-admin-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Password Administrator Abuse Monitoring',
    title: 'Password Administrator Forensics and Support Reset Auditing Guide',
    description: 'Audit Microsoft Entra Password Administrator reset volumes, off-hours activity, and target sensitivity to protect non-admin workforce identities.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Password Administrator forensics Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Password Administrator (template ID 966707d0-3269-4727-9be2-8c3a10f19b9d) resets passwords strictly for non-administrators and peer Password Administrators. Although narrower than Helpdesk Administrator, monitoring reset bursts, missing ITSM tickets, and post-reset sign-in anomalies ensures support operators or compromised support logins cannot disrupt or expose sensitive non-admin employees.',
    intro: [
      'Password Administrator provides minimal support access for organizations separating password resets from broader M365 administration. Because executives, finance officers, and engineers often operate without directory admin roles, reset authority still touches valuable corporate accounts.',
      'Combining Entra `AuditLogs` with callback-verified ticket records ensures every reset reflects a legitimate employee request rather than unauthorized access or disruption.'
    ],
    deepDive: [
      'Monitor `Reset user password` events initiated by Password Administrators and evaluate whether target accounts have phishing-resistant MFA registered. Scope operators inside Administrative Units whenever regional separation exists.'
    ],
    scenario: [
      'Detection rules highlight three late-night password resets targeting finance clerks run by `pw.support@contoso-demo.invalid` from `203.0.113.149`. Analysts confirm no open support cases, suspend the operator session, rotate impacted credentials, and verify zero unauthorized sign-ins succeeded.'
    ],
    fieldTable: [
      ['OperationName', 'Reset user password event in AuditLogs', 'Unexpected reset without active support ticket'],
      ['InitiatedBy.user.userPrincipalName', 'Password Administrator executing reset', 'Operator resetting users outside assigned team'],
      ['TargetResources.userPrincipalName', 'Non-admin user affected by reset', 'High-value finance, HR, or executive account'],
      ['InitiatedBy.user.ipAddress', 'Origin address recorded for reset action', 'External IP outside support VPN egress'],
      ['Result', 'Service outcome of password reset', 'Repeated reset attempts against privileged targets']
    ],
    comparisonTitle: 'Password Admin vs. Helpdesk Admin vs. Auth Admin',
    comparisonHeaders: ['Role', 'Password Reset Scope', 'MFA Reset Capability'],
    comparisonRows: [
      ['Password Administrator', 'Non-admins & peer Password Admins', 'No MFA management'],
      ['Helpdesk Administrator', 'Non-admins & Helpdesk Admins', 'No MFA management'],
      ['Authentication Administrator', 'Non-admins & select peer roles', 'Can reset/register non-admin MFA']
    ],
    jsonTitle: 'Entra AuditLogs Password Reset Event Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-13T01:44:27Z",\n  "category": "UserManagement",\n  "operationName": "Reset user password",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "pw.support@contoso-demo.invalid", "ipAddress": "203.0.113.149" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "ap.clerk@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Correlate every `Reset user password` timestamp with downstream `SigninLogs` to verify legitimate employee re-authentication.'
    ],
    commandTitle: 'Audit Password Administrator Resets & Roster',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d) and OperationName == "Reset user password"\n| project TimeGenerated, Actor=tostring(InitiatedBy.user.userPrincipalName), Target=tostring(TargetResources[0].userPrincipalName), Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'966707d0-3269-4727-9be2-8c3a10f19b9d\'"',
    commandOutputTitle: 'Sample Password Reset Audit Output',
    commandOutputSample: 'TimeGenerated        Actor                             Target                         Result\n2026-12-13T01:44:27Z pw.support@contoso-demo.invalid   ap.clerk@contoso-demo.invalid  success',
    triageSteps: [
      'Verify support ticket numbers and identity-proofing checks for flagged password resets.',
      'Audit post-reset `SigninLogs` for unfamiliar locations or MFA prompt errors.',
      'Re-rotate credentials and revoke sessions on affected users if unauthorized activity occurred.',
      'Prefer self-service password reset to reduce manual standing reset permissions.'
    ],
    verificationChecklist: [
      'Affected accounts re-secured with verified employee sign-off.',
      'Password Administrator assignments checked against active support roster.',
      'Administrative Unit scoping reviewed for departmental isolation.'
    ],
    pitfalls: [
      'Password Administrator cannot modify privileged roles, creating a false sense of safety if non-admin executives lack enforced phishing-resistant MFA.'
    ],
    faqs: [
      { q: 'Can Password Administrator delete a user account?', a: 'No, it is scoped strictly to password resets for non-administrators and peer Password Administrators.' },
      { q: 'How does it differ from Helpdesk Administrator?', a: 'Helpdesk Administrator additionally manages service requests and monitors service health.' },
      { q: 'What template ID identifies Password Administrator?', a: 'Its built-in role template ID is 966707d0-3269-4727-9be2-8c3a10f19b9d.' }
    ]
  },
  {
    slug: 'entra-role-reports-reader-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Reports Reader Telemetry Recon Audit',
    title: 'Reports Reader Forensics and Usage Telemetry Access Governance',
    description: 'Audit Microsoft Entra Reports Reader assignments across BI apps, analysts, and vendors to keep sign-in and audit log telemetry tightly controlled.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Reports Reader forensics Entra ID',
    mitreId: 'TA0007 / T1087',
    relatedRules: ['AV-009'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Reports Reader (template ID 4a5d8f65-41da-4de4-8968-e035b65339cf) grants read-only access to sign-in logs, directory audit logs, and Microsoft 365 usage reports. Although it cannot alter settings, these datasets expose employee locations, IP histories, application adoption, and active admin operations—so forensic teams review assignments and protect reporting accounts with MFA.',
    intro: [
      'Operational reporting pipelines and analytics staff often receive Reports Reader to build license adoption or login health dashboards. Because sign-in and audit telemetry disclose detailed user behavior, IP addresses, and security workflows, uncontrolled access creates confidentiality exposure.',
      'Periodic access reviews strip stale BI vendors, verify service principal owners, and prefer anonymized usage summaries wherever individual user identities are unnecessary.'
    ],
    deepDive: [
      'Combine Entra assignment reviews with `SigninLogs` checks covering Graph reporting API calls. Unexpected automated queries pulling full sign-in histories outside approved SIEM collectors warrant immediate owner confirmation.'
    ],
    scenario: [
      'Quarterly governance finds a retired BI vendor service account retaining standing `Reports Reader` access and querying sign-in exports from `192.0.2.244`. Analysts remove the assignment, revoke tokens, and migrate active analytics feeds to aggregated privacy-masked reports.'
    ],
    fieldTable: [
      ['RoleDefinitionId', 'Built-in Reports Reader template GUID', 'Standing vendor or dormant analyst assignment'],
      ['AppDisplayName', 'Portal or API client pulling log reports', 'Unapproved script querying Microsoft Graph logs'],
      ['IPAddress', 'Network origin of telemetry access', 'External hosting provider outside SIEM infrastructure'],
      ['ConditionalAccessStatus', 'Enforcement state on reporting account', 'Unprotected interactive login missing MFA'],
      ['PrincipalType', 'Human user versus reporting service principal', 'Unowned legacy workload identity']
    ],
    comparisonTitle: 'Telemetry Access: Governed vs. Over-Exposed',
    comparisonHeaders: ['Factor', 'Governed Reporting', 'Over-Exposed Access'],
    comparisonRows: [
      ['Data Detail', 'Anonymized usage metrics where sufficient', 'Raw user IP & audit history shared broadly'],
      ['Account Type', 'Managed SIEM connector with owner', 'Shared analyst login or expired vendor account'],
      ['MFA & Policy', 'Required MFA + compliant device', 'Exempted from Conditional Access checks']
    ],
    jsonTitle: 'Entra Reports Reader Assignment Record Sample',
    jsonSample: '{\n  "principalDisplayName": "bi.legacy@contoso-demo.invalid",\n  "roleDefinitionId": "4a5d8f65-41da-4de4-8968-e035b65339cf",\n  "assignmentType": "Assigned",\n  "directoryScopeId": "/"\n}',
    jsonWalkthrough: [
      'Validate every standing `Reports Reader` record against your approved SIEM and BI dashboard inventory.'
    ],
    commandTitle: 'Inventory Reports Reader Assignments & Access',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'4a5d8f65-41da-4de4-8968-e035b65339cf\'" -ExpandProperty Principal\n\n// Sentinel KQL\nSigninLogs\n| where TimeGenerated > ago(30d) and AppDisplayName has "Graph"\n| project TimeGenerated, UserPrincipalName, IPAddress, ResultType',
    commandOutputTitle: 'Sample Reports Reader Inventory Output',
    commandOutputSample: 'PrincipalDisplayName           AssignmentType\nbi.legacy@contoso-demo.invalid Assigned',
    triageSteps: [
      'Export every user, guest, and service principal holding Reports Reader.',
      'Remove stale vendors and unowned BI tools no longer producing active dashboards.',
      'Verify Conditional Access enforces MFA on all human Reports Reader holders.',
      'Enable M365 report pseudonymization where individual user tracking is unnecessary.'
    ],
    verificationChecklist: [
      'Dormant reporting accounts and vendor integrations removed.',
      'M365 usage report display-name concealment reviewed with privacy leads.',
      'Active SIEM collectors documented with named engineering owners.'
    ],
    pitfalls: [
      'Even read-only audit log access reveals internal naming conventions, privileged admin UPNs, and active incident investigations to unauthorized viewers.'
    ],
    faqs: [
      { q: 'Can Reports Reader change audit log retention?', a: 'No, it is strictly read-only for sign-in, audit, and usage telemetry.' },
      { q: 'Should BI teams see raw user IP addresses?', a: 'Generally no; aggregate dashboards and pseudonymized usage metrics meet operational needs with less privacy exposure.' },
      { q: 'What template ID identifies Reports Reader?', a: 'Its built-in Microsoft Entra role template ID is 4a5d8f65-41da-4de4-8968-e035b65339cf.' }
    ]
  },
  {
    slug: 'entra-role-lifecycle-workflows-admin-audit',
    layoutVariant: 'playbook',
    seoTitle: 'Lifecycle Workflows Admin Audit Guide',
    title: 'Lifecycle Workflows Administrator Forensics and JML Automation Audit',
    description: 'Audit Entra Lifecycle Workflows Administrator task edits, offboarding workflows, and custom extension webhooks to secure automated JML processes.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Lifecycle Workflows Administrator audit',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Lifecycle Workflows Administrator manages Joiner-Mover-Leaver (JML) automation in Microsoft Entra ID Governance, including onboarding tasks, offboarding disables, group memberships, and custom task extensions. Forensic teams audit workflow edits, disabled leaver tasks, and unfamiliar webhook endpoints to ensure employee terminations and automated access grants remain reliable and tightly controlled.',
    intro: [
      'Lifecycle Workflows automate critical HR-driven events such as issuing Temporary Access Passes for new hires or disabling accounts and revoking sessions on employee departure. Altering those templates silently affects every future onboarding or offboarding event across the enterprise.',
      'Monitoring verifies that custom task extensions call only vetted Logic Apps endpoints and that leaver workflows remain active and unmodified.'
    ],
    deepDive: [
      'Inspect `AuditLogs` under `IdentityGovernance` for workflow creation, task deletion, schedule pauses, and custom extension URI changes. Reviewing execution results regularly also catches silent offboarding failures before departed staff retain lingering access.'
    ],
    scenario: [
      'An identity governance check flags a disabled leaver workflow task for session revocation and a new custom extension endpoint added by `jml.ops@contoso-demo.invalid` from `198.51.100.219`. Analysts restore the revocation task, inspect recent terminations manually, remove the unapproved webhook, and place JML edits under peer review.'
    ],
    fieldTable: [
      ['OperationName', 'Create/update workflow or custom extension task', 'Leaver revocation task disabled unexpectedly'],
      ['Category', 'IdentityGovernance category in AuditLogs', 'Cluster of workflow edits outside release window'],
      ['ModifiedProperties', 'Shows changed task order, scope, or target URI', 'Unfamiliar external Logic App endpoint added'],
      ['InitiatedBy.user.userPrincipalName', 'Lifecycle Workflows Administrator acting', 'Account outside IAM engineering roster'],
      ['Result', 'Workflow update or execution status', 'Recurring failed offboarding runs left unaddressed']
    ],
    comparisonTitle: 'Lifecycle Workflows: Healthy vs. Compromised Logic',
    comparisonHeaders: ['Workflow Component', 'Healthy Standard', 'Risk Indicator'],
    comparisonRows: [
      ['Leaver Tasks', 'Disable account + revoke sessions active', 'Revocation or disable task removed/paused'],
      ['Joiner Scope', 'Scoped HR department and hire date', 'Broadened query enrolling unintended accounts'],
      ['Custom Extensions', 'Approved corporate Logic App endpoints', 'Unvetted external callback URL configured']
    ],
    jsonTitle: 'Entra AuditLogs Lifecycle Workflow Edit Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-14T11:52:08Z",\n  "category": "IdentityGovernance",\n  "operationName": "Update workflow",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "jml.ops@contoso-demo.invalid", "ipAddress": "198.51.100.219" } },\n  "targetResources": [{ "displayName": "Standard-Employee-Offboarding" }]\n}',
    jsonWalkthrough: [
      'Review every `Update workflow` entry touching offboarding templates immediately so departures never bypass automated account disablement.'
    ],
    commandTitle: 'Audit Lifecycle Workflows & Failed Runs',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and Category == "IdentityGovernance"\n| where OperationName has_any ("workflow", "custom task extension")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgIdentityGovernanceLifecycleWorkflow | Select-Object DisplayName, IsEnabled, Category',
    commandOutputTitle: 'Sample Lifecycle Workflow Status Output',
    commandOutputSample: 'DisplayName                      IsEnabled Category\nStandard-Employee-Offboarding    True      leaver',
    triageSteps: [
      'Verify every offboarding workflow remains enabled with account-disable and session-revoke tasks intact.',
      'Reconcile custom task extension endpoints against approved corporate Logic Apps inventory.',
      'Manually check recent HR terminations processed while a leaver workflow was paused.',
      'Route Lifecycle Workflows Administrator assignments through peer-approved PIM eligibility.'
    ],
    verificationChecklist: [
      'Leaver workflows confirmed enabled and succeeding on recent test runs.',
      'All custom extension webhook URLs validated under corporate control.',
      'Alerting verified active for workflow pauses and task deletions.'
    ],
    pitfalls: [
      'Automated JML workflows fail silently if HR date attributes drift; pair workflow configuration audits with failed-run alerting and periodic HR reconciliation.'
    ],
    faqs: [
      { q: 'Does Lifecycle Workflows Administrator require Entra ID Governance licensing?', a: 'Yes, Microsoft Entra ID Governance (or Entra Suite) licensing is required to operate Lifecycle Workflows.' },
      { q: 'Why inspect custom task extensions carefully?', a: 'Custom extensions invoke external Logic Apps endpoints during JML runs, extending trust outside Entra itself.' },
      { q: 'What is the biggest operational risk of paused leaver workflows?', a: 'Departed employees may retain active accounts and cloud sessions past termination dates.' }
    ]
  },
  {
    slug: 'entra-role-identity-governance-admin-audit',
    layoutVariant: 'reference',
    seoTitle: 'Identity Governance Admin Policy Audit',
    title: 'Identity Governance Administrator Forensics and Access Policy Auditing',
    description: 'Audit Entra Identity Governance Administrator changes to access packages, entitlement catalogs, terms of use, and access review policies safely.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Identity Governance Administrator audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Identity Governance Administrator manages Entra ID Governance features including Entitlement Management catalogs, access packages, connected organizations, terms of use, and access reviews. Because weakening approval workflows or opening access packages silently broadens who obtains sensitive group or app access, forensic teams audit policy edits, auto-approval flips, and connected-org additions regularly.',
    intro: [
      'Identity Governance Administrator replaces manual ticketing with self-service access packages, automated access reviews, and partner onboarding catalogs. That centralization turns governance policies themselves into high-value controls requiring oversight.',
      'Security monitoring verifies that sensitive access packages retain manager approval, expiration limits, and accurate connected-organization allow-lists.'
    ],
    deepDive: [
      'Monitor `IdentityGovernance` audit events for `Update access package assignment policy`, `Create connected organization`, and deleted access reviews. Changing an assignment policy from manager-approved to auto-approved opens self-service access immediately.'
    ],
    scenario: [
      'Governance monitoring flags an access package policy change switching `Finance-ERP-Access` to skip manager approval under `iga.admin@contoso-demo.invalid` from `203.0.113.162`. Security restores the approval requirement, reviews assignments granted during the gap, and tightens PIM governance around the role.'
    ],
    fieldTable: [
      ['OperationName', 'Access package, review, or connected-org mutation', 'Approval requirement removed from package policy'],
      ['TargetResources.displayName', 'Catalog, access package, or review definition', 'Sensitive finance, VPN, or privileged review altered'],
      ['ModifiedProperties', 'Approval flag, expiry, or reviewer group diff', 'Auto-approval enabled or review schedule deleted'],
      ['InitiatedBy.user.userPrincipalName', 'Identity Governance Administrator acting', 'Account outside IAM governance lead roster'],
      ['Result', 'Service outcome of governance update', 'Succeeded change without peer-reviewed ticket']
    ],
    comparisonTitle: 'Governance Policies: Intact vs. Weakened',
    comparisonHeaders: ['Feature', 'Intact Control', 'Weakened Signal'],
    comparisonRows: [
      ['Access Packages', 'Named approver + time-bound expiration', 'Approval skipped or permanent assignment set'],
      ['Access Reviews', 'Recurring attestation with auto-apply', 'Review deleted or defaulted to auto-approve'],
      ['Connected Orgs', 'Verified partners with named sponsors', 'Unvetted external tenant added to catalog']
    ],
    jsonTitle: 'Entra AuditLogs Access Package Policy Update Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-14T16:12:40Z",\n  "category": "IdentityGovernance",\n  "operationName": "Update access package assignment policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iga.admin@contoso-demo.invalid", "ipAddress": "203.0.113.162" } },\n  "targetResources": [{ "displayName": "Finance-ERP-Access" }]\n}',
    jsonWalkthrough: [
      'Inspect `Update access package assignment policy` records targeting production resource catalogs to ensure approval gates remain enforced.'
    ],
    commandTitle: 'Audit Entitlement Management & Access Review Edits',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and Category == "IdentityGovernance"\n| where OperationName has_any ("access package", "access review", "connected organization")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgEntitlementManagementAccessPackage | Select-Object DisplayName, CatalogId, IsHidden',
    commandOutputTitle: 'Sample Access Package Audit Output',
    commandOutputSample: 'TimeGenerated        OperationName                            Target\n2026-12-14T16:12:40Z Update access package assignment policy  Finance-ERP-Access',
    triageSteps: [
      'Restore approval gates and expiration limits on any modified sensitive access package.',
      'Audit assignments issued during the weakened policy window and revoke unapproved grants.',
      'Re-create deleted or paused access reviews covering privileged groups and external guests.',
      'Verify connected organization entries match approved legal vendor records.'
    ],
    verificationChecklist: [
      'High-risk access packages confirmed enforcing manager approval and expiry.',
      'Privileged access review schedules verified active with auto-apply.',
      'Unvetted connected organizations removed from catalogs.'
    ],
    pitfalls: [
      'An access review configured to auto-approve non-responding reviewers turns governance into a rubber stamp; audit review outcome settings, not merely review existence.'
    ],
    faqs: [
      { q: 'Can Identity Governance Administrator create new access reviews for privileged roles?', a: 'Yes, it configures reviews across groups, applications, and governance catalogs within its scope.' },
      { q: 'Why audit connected organization additions?', a: 'Connected organizations simplify self-service external guest onboarding into partner catalogs.' },
      { q: 'What happens if an access package drops approval?', a: 'Any user matching its request scope can self-assign backing groups, apps, or SharePoint sites automatically.' }
    ]
  },
  {
    slug: 'entra-role-power-platform-admin-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Power Platform Admin Exfil Risk Audit',
    title: 'Power Platform Administrator Forensics and DLP Connector Auditing',
    description: 'Audit Power Platform Administrator environments, DLP connector policies, and automated flow exports to protect business data across Power Automate.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Power Platform Administrator forensics',
    mitreId: 'TA0010 / T1567',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Power Platform Administrator (template ID 11648597-926c-4cf3-9c36-bcebb0ba8dcc) manages all Power Apps, Power Automate, Dataverse environments, and Data Loss Prevention (DLP) connector policies tenant-wide. Forensic teams monitor DLP policy relaxations, external HTTP connector enablement, and unapproved environment changes to prevent automated business data transfers outside approved repositories.',
    intro: [
      'Power Platform connects Microsoft 365 data—SharePoint lists, Outlook mail, Teams, and Dataverse—directly to hundreds of external SaaS connectors. Tenant-level DLP policies block unauthorized mixing of corporate data connectors with personal or external endpoints.',
      'Because Power Platform Administrator can edit or remove those DLP guardrails globally, auditing keeps automated flows aligned with corporate data-protection boundaries.'
    ],
    deepDive: [
      'Track `PowerPlatformAdministratorActivity` and Purview `OfficeActivity` records covering DLP policy deletions, connector classification shifts (Business vs. Non-Business vs. Blocked), and newly created unmanaged environments.'
    ],
    scenario: [
      'Monitoring detects a DLP policy edit moving an external webhook connector from `Blocked` into the `Business` group under `pp.admin@contoso-demo.invalid` from `192.0.2.250`. Analysts restore the blocked connector rule, inspect newly created flows referencing that connector, and review environment admin rosters.'
    ],
    fieldTable: [
      ['Operation', 'DLP policy edit, connector move, or environment create', 'Blocked external connector reclassified as Business'],
      ['UserId', 'Power Platform Administrator executing change', 'Operator outside Center of Excellence team'],
      ['EnvironmentId / Name', 'Target Dataverse or Power Automate environment', 'Production environment DLP coverage removed'],
      ['Parameters / Details', 'Connector ID or policy action snapshot', 'External storage or webhook connector allowed'],
      ['ClientIP', 'Source address of Power Platform admin session', 'Unexpected external IP outside management egress']
    ],
    comparisonTitle: 'Power Platform DLP: Protected vs. Exposed',
    comparisonHeaders: ['Control', 'Protected Baseline', 'Exposure Indicator'],
    comparisonRows: [
      ['External Connectors', 'HTTP, personal cloud, and webhooks blocked', 'Moved into Business data group globally'],
      ['Default Environment', 'Strict connector limits enforced', 'Unrestricted sharing and external flows'],
      ['Role Access', 'PIM-eligible CoE leads only', 'Standing tenant-wide assignment to builders']
    ],
    jsonTitle: 'Purview OfficeActivity Power Platform DLP Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-15T13:18:20Z",\n  "Workload": "PowerPlatform",\n  "Operation": "UpdateDlpPolicy",\n  "UserId": "pp.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.250",\n  "Parameters": [{ "Name": "PolicyName", "Value": "Corp-Baseline-DLP" }]\n}',
    jsonWalkthrough: [
      'Correlate every `UpdateDlpPolicy` or `DeleteDlpPolicy` entry with subsequent flow creation events to measure potential data-routing exposure.'
    ],
    commandTitle: 'Audit Power Platform DLP & Admin Roster',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d) and Workload has_any ("PowerPlatform", "PowerAutomate", "PowerApps")\n| where Operation has_any ("Dlp", "Policy", "Environment")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'11648597-926c-4cf3-9c36-bcebb0ba8dcc\'"',
    commandOutputTitle: 'Sample Power Platform Policy Audit Output',
    commandOutputSample: 'TimeGenerated        UserId                          Operation\n2026-12-15T13:18:20Z pp.admin@contoso-demo.invalid   UpdateDlpPolicy',
    triageSteps: [
      'Restore corporate DLP connector classifications to block unauthorized external integrations.',
      'Inventory flows and Power Apps created or edited while the relaxed DLP policy was active.',
      'Disable unapproved flows sending corporate SharePoint, mail, or Dataverse data externally.',
      'Limit Power Platform Administrator strictly to Center of Excellence leads via PIM.'
    ],
    verificationChecklist: [
      'Baseline DLP policy verified blocking unapproved external connectors.',
      'Default and production environments audited for orphaned flows.',
      'Power Platform audit logging confirmed flowing into SIEM.'
    ],
    pitfalls: [
      'Even a single unrestricted flow environment can bridge corporate SharePoint libraries to external endpoints without triggering classic `FileDownloaded` browser alerts.'
    ],
    faqs: [
      { q: 'Does Power Platform Administrator override environment-level controls?', a: 'Yes, it holds tenant-wide authority across environments without needing individual security group memberships.' },
      { q: 'How do teams govern citizen developers safely?', a: 'Use tenant-wide DLP connector policies and Center of Excellence reviews instead of handing out admin rights.' },
      { q: 'What template ID identifies Power Platform Administrator?', a: 'Its built-in Microsoft Entra template ID is 11648597-926c-4cf3-9c36-bcebb0ba8dcc.' }
    ]
  },
  {
    slug: 'entra-role-fabric-administrator-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Fabric Administrator BI Export Exposure',
    title: 'Fabric Administrator Forensics and Tenant Export Setting Auditing',
    description: 'Audit Microsoft Fabric Administrator tenant settings, external sharing toggles, and dataset export permissions to protect enterprise analytics data.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Fabric Administrator forensics audit',
    mitreId: 'TA0010 / T1530',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Fabric Administrator manages tenant-level Microsoft Fabric and Power BI settings, capacities, external guest sharing, and export controls excluding billing. Because one tenant toggle can enable public publish-to-web links or raw CSV/Excel exports across sensitive executive dashboards, forensic teams monitor tenant setting changes and external workspace sharing continuously.',
    intro: [
      'Microsoft Fabric and Power BI consolidate high-value financial models, customer records, and executive KPIs into centralized workspaces. Fabric Administrator governs tenant-wide switches controlling whether users can export datasets, share externally, or publish reports publicly.',
      'Auditing verifies that publish-to-web remains disabled or strictly scoped, checks guest access switches, and tracks capacity or workspace administrator assignments.'
    ],
    deepDive: [
      'Review `PowerBIActivity` or Purview `OfficeActivity` entries for `UpdateTenantSettings`, `CreateShareLink`, and `PublishToWeb` operations. Remember that enabling public web publishing exposes dashboard data without requiring Entra sign-in.'
    ],
    scenario: [
      'An analytics governance check discovers `UpdateTenantSettings` enabled unrestricted `Publish to web` and external Excel export under `bi.admin@contoso-demo.invalid` from `198.51.100.241`. Security reverts both tenant switches immediately, deletes newly created embed codes, and reviews workspace download logs.'
    ],
    fieldTable: [
      ['Operation', 'UpdateTenantSettings, ExportData, or PublishToWeb', 'Public embed codes or open exports enabled'],
      ['UserId', 'Fabric Administrator modifying tenant switch', 'Account outside analytics governance owners'],
      ['SettingName / Parameters', 'Specific tenant control flipped', 'AllowExternalGuestSharing or PublishToWeb enabled'],
      ['WorkspaceName', 'Target BI or Fabric workspace impacted', 'Executive finance or customer analytics workspace'],
      ['ClientIP', 'Origin network address of admin session', 'External IP outside corporate management VPN']
    ],
    comparisonTitle: 'Fabric Tenant Settings: Hardened vs. Exposed',
    comparisonHeaders: ['Setting', 'Hardened Baseline', 'Exposed Setting'],
    comparisonRows: [
      ['Publish to Web', 'Disabled tenant-wide or tight allow-list', 'Enabled broadly allowing unauthenticated links'],
      ['External Guest Sharing', 'Restricted to vetted partner domains', 'Open sharing to any external recipient'],
      ['Export to Excel / CSV', 'Scoped to authorized business groups', 'Unrestricted bulk export across sensitive models']
    ],
    jsonTitle: 'Purview OfficeActivity Fabric Tenant Setting Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-15T18:55:04Z",\n  "Workload": "PowerBI",\n  "Operation": "UpdateTenantSettings",\n  "UserId": "bi.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.241",\n  "Parameters": [{ "Name": "PublishToWeb", "Value": "Enabled" }]\n}',
    jsonWalkthrough: [
      'Alert immediately whenever `UpdateTenantSettings` enables `PublishToWeb`, external guest sharing, or unapproved API access across the tenant.'
    ],
    commandTitle: 'Hunt Fabric Tenant Setting Changes & Exports',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(30d) and Workload has_any ("PowerBI", "Fabric")\n| where Operation has_any ("UpdateTenantSettings", "PublishToWeb", "Export", "Share")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Graph PowerShell (read-only)\nGet-MgDirectoryRole | Where-Object { $_.DisplayName -eq "Fabric Administrator" }',
    commandOutputTitle: 'Sample Fabric Setting Change Output',
    commandOutputSample: 'TimeGenerated        UserId                          Operation\n2026-12-15T18:55:04Z bi.admin@contoso-demo.invalid   UpdateTenantSettings',
    triageSteps: [
      'Revert unauthorized changes to `PublishToWeb`, external sharing, and raw export settings.',
      'Inventory and delete any unapproved public embed codes generated while the setting was open.',
      'Audit dataset downloads and workspace access changes performed during the exposure window.',
      'Require PIM eligibility and peer review for future Fabric Administrator activations.'
    ],
    verificationChecklist: [
      'Public publish-to-web disabled or restricted to vetted communications group.',
      'Active embed-code inventory confirmed clean of sensitive reports.',
      'Fabric activity logging verified exporting into SIEM.'
    ],
    pitfalls: [
      'Legacy Power BI embed codes can remain accessible publicly until explicitly deleted inside the admin portal, even after disabling new publish-to-web links.'
    ],
    faqs: [
      { q: 'Does Fabric Administrator include billing or licensing rights?', a: 'No, Microsoft excludes billing and subscription licensing management from Fabric Administrator.' },
      { q: 'Why is Publish to Web considered high risk?', a: 'It generates unauthenticated links exposing underlying report visuals and data outside Entra sign-in controls.' },
      { q: 'Where should teams monitor Fabric changes?', a: 'Review Fabric admin audit logs alongside Purview `OfficeActivity` under Power BI / Fabric workloads.' }
    ]
  },
  {
    slug: 'entra-custom-roles-privilege-audit-guide',
    layoutVariant: 'playbook',
    seoTitle: 'Custom Entra Roles Least-Privilege Audit',
    title: 'Custom Microsoft Entra Role Definitions and Least-Privilege Auditing',
    description: 'Audit custom Microsoft Entra role definitions, allowed resource actions, and assignments to detect overly broad permissions and shadow Tier 0 roles.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'custom Entra roles privilege audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Custom Microsoft Entra roles let organizations bundle granular `allowedResourceActions` for delegated tasks like application or group management. However, poorly reviewed custom roles can accidentally combine sensitive actions—such as credential writes or role updates—creating shadow Tier 0 privileges that evade built-in role-name alerts. Forensic teams audit custom role definitions and assignments continuously.',
    intro: [
      'Organizations create custom Entra roles to pursue least privilege beyond built-in directory templates. Yet static detection rules keyed strictly to built-in template GUIDs miss risky permissions assembled inside custom role definitions.',
      'Auditing compares every custom role’s `rolePermissions` list against Tier 0 action catalogs, verifying each assignment carries an owner, scope boundary, and regular review cadence.'
    ],
    deepDive: [
      'Inspect `AuditLogs` for `Add role definition` and `Update role definition` events, and query `Get-MgRoleManagementDirectoryRoleDefinition` where `IsBuiltIn -eq $false`. Focus closely on `credentials`, `roleAssignments`, `policies`, and `owners` resource actions.'
    ],
    scenario: [
      'An RBAC audit flags a custom role named `App-Support-Helper` created by `iam.dev@contoso-demo.invalid` from `203.0.113.171` containing credential-update permissions across all enterprise applications. Teams restrict the role to specific application scopes, remove sensitive write actions, and add custom-role alerting to SIEM.'
    ],
    fieldTable: [
      ['OperationName', 'Add, Update, or Delete role definition', 'New custom role added with broad write actions'],
      ['IsBuiltIn', 'Boolean distinguishing custom vs. built-in role', 'false indicates custom permission bundle'],
      ['RolePermissions.allowedResourceActions', 'Exact Graph/Entra actions granted', 'Credential, owner, or role-assignment write action'],
      ['DirectoryScopeId', 'Scope boundary (tenant root vs. single object)', 'Tenant root / used instead of single app or AU'],
      ['InitiatedBy.user.userPrincipalName', 'Privileged Role Admin creating definition', 'Unexpected actor defining custom RBAC role']
    ],
    comparisonTitle: 'Custom Role Design: Least Privilege vs. Shadow Admin',
    comparisonHeaders: ['Design Factor', 'Least Privilege', 'Shadow Tier 0 Risk'],
    comparisonRows: [
      ['Resource Actions', 'Read or narrow single-purpose actions', 'Credential, policy, or RBAC write bundled quietly'],
      ['Assignment Scope', 'Single app, AU, or resource container', 'Directory root `/` across entire tenant'],
      ['Monitoring', 'Included in privileged review & PIM', 'Excluded because role name sounds junior']
    ],
    jsonTitle: 'Entra Custom Role Definition Inspection Sample',
    jsonSample: '{\n  "displayName": "App-Support-Helper",\n  "isBuiltIn": false,\n  "isEnabled": true,\n  "rolePermissions": [{ "allowedResourceActions": ["microsoft.directory/applications/credentials/update"] }]\n}',
    jsonWalkthrough: [
      'Evaluate the exact strings in `allowedResourceActions` rather than trusting benign-sounding `displayName` labels.'
    ],
    commandTitle: 'Inventory Custom Entra Roles & Risky Actions',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleDefinition -Filter "isBuiltIn eq false" | Select-Object DisplayName, Id, RolePermissions\n\n// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and OperationName has "role definition"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Custom Role Inventory Output',
    commandOutputSample: 'DisplayName          IsBuiltIn  KeyAction\nApp-Support-Helper   False      applications/credentials/update',
    triageSteps: [
      'Export every non-built-in role definition and inspect all granted `allowedResourceActions`.',
      'Flag custom roles granting credential, policy, owner, or RBAC write actions as privileged.',
      'Narrow assignment scopes from tenant root `/` to individual objects or Administrative Units.',
      'Update Conditional Access and SIEM monitoring to evaluate permissions dynamically rather than built-in names alone.'
    ],
    verificationChecklist: [
      'All custom roles mapped to business owners and documented purpose.',
      'High-impact custom roles enrolled in PIM and privileged MFA policy.',
      'Alerts verified active for `Add role definition` and `Update role definition`.'
    ],
    pitfalls: [
      'Conditional Access policies that list only built-in role checkboxes leave custom role holders unprotected unless targeted via dedicated security groups or PIM controls.'
    ],
    faqs: [
      { q: 'Can custom Entra roles bypass built-in role monitoring?', a: 'Yes, if detections filter strictly on built-in role names or template IDs instead of role-definition events.' },
      { q: 'What is the safest way to scope custom roles?', a: 'Restrict assignments to explicit Administrative Units or individual application objects rather than tenant root `/`.' },
      { q: 'Who can create custom Entra roles?', a: 'Global Administrator and Privileged Role Administrator can create and update custom directory role definitions.' }
    ]
  },
  {
    slug: 'entra-role-assignable-groups-hunting',
    layoutVariant: 'reference',
    seoTitle: 'Role-Assignable Groups Backdoor Hunting',
    title: 'Role-Assignable Security Groups Forensics and Membership Hunting',
    description: 'Audit Microsoft Entra role-assignable groups (`isAssignableToRole`) to detect indirect privilege escalation, hidden owners, and stale members safely.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'role-assignable groups hunting Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-011'],
    readTime: '7 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Role-assignable groups (`isAssignableToRole = true`) allow Microsoft Entra roles to be assigned to group members collectively, simplifying governance yet creating an indirect escalation path if group ownership or membership drifts. Forensic teams audit both role assignments and group member/owner edits continuously so no unauthorized identity inherits directory privileges silently.',
    intro: [
      'Assigning Entra roles to role-assignable security groups integrates cleanly with PIM for Groups and reduces direct per-user assignments. However, anyone able to modify membership or ownership on a role-assignable group effectively controls every role linked to it.',
      'Defenders therefore treat role-assignable groups as Tier 0 objects: monitoring `Add member to group` and `Add owner to group`, banning dynamic rules, and auditing nested-role exposure quarterly.'
    ],
    deepDive: [
      'Notice that Entra prohibits nesting another group inside a role-assignable group and requires Privileged Role Administrator or Global Administrator (or explicit group owner) to edit membership. Monitoring group events alongside direct `RoleManagement` events ensures indirect role additions never escape detection.'
    ],
    scenario: [
      'An alert catches an `Add member to group` action placing `temp.contractor@contoso-demo.invalid` into `RAG-Exchange-Admins` by a legacy group owner from `192.0.2.253`. Security removes both the added member and stale owner, converts the group to PIM for Groups eligibility, and checks recent Exchange admin activity.'
    ],
    fieldTable: [
      ['isAssignableToRole', 'Boolean marking group eligible for Entra roles', 'true marks Tier 0 governance protection target'],
      ['OperationName', 'Add member to group or Add owner to group', 'Membership change on role-linked security group'],
      ['TargetResources.displayName', 'Name of the role-assignable group modified', 'Group mapped to Exchange, Security, or Global Admin'],
      ['InitiatedBy.user.userPrincipalName', 'Group owner or admin editing roster', 'Stale group owner outside Privileged Role Admin'],
      ['Result', 'Service outcome of group membership event', 'Unexpected direct member addition bypassing PIM']
    ],
    comparisonTitle: 'Role-Assignable Group Hygiene: Safe vs. Risky',
    comparisonHeaders: ['Attribute', 'Safe Configuration', 'Risky Gap'],
    comparisonRows: [
      ['Membership Model', 'PIM for Groups eligible-only access', 'Permanent standing members'],
      ['Group Owners', 'Empty or strictly Tier 0 IAM group', 'Individual legacy users kept as owners'],
      ['SIEM Coverage', 'Monitored identically to Tier 0 role grants', 'Ignored by rules tracking only RoleManagement']
    ],
    jsonTitle: 'Entra AuditLogs Role-Assignable Group Addition Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-17T09:08:11Z",\n  "category": "GroupManagement",\n  "operationName": "Add member to group",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "legacy.owner@contoso-demo.invalid", "ipAddress": "192.0.2.253" } },\n  "targetResources": [{ "type": "Group", "displayName": "RAG-Exchange-Admins" }]\n}',
    jsonWalkthrough: [
      'Cross-reference `targetResources.displayName` against your live `isAssignableToRole eq true` inventory so every role-bearing group edit triggers high-priority review.'
    ],
    commandTitle: 'List Role-Assignable Groups & Owners (Graph)',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgGroup -Filter "isAssignableToRole eq true" | Select-Object DisplayName, Id, SecurityEnabled\n\n// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and Category == "GroupManagement"\n| where OperationName in ("Add member to group", "Add owner to group")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Role-Assignable Group Inventory',
    commandOutputSample: 'DisplayName          Id                                   SecurityEnabled\nRAG-Exchange-Admins  22aa33bb-44cc-55dd-66ee-77ff88990011 True',
    triageSteps: [
      'Inventory all `isAssignableToRole = true` groups and map which Entra roles each holds.',
      'Remove stale individual group owners and unapproved standing members immediately.',
      'Verify every role-assignable group uses PIM for Groups eligibility rather than permanent membership.',
      'Add group IDs into a SIEM watchlist alerting on every member or owner change.'
    ],
    verificationChecklist: [
      'Role-assignable group roster and role mappings documented accurately.',
      'Individual legacy owners removed in favor of Tier 0 oversight.',
      'Real-time membership change alerts verified active.'
    ],
    pitfalls: [
      'An individual left as owner of a role-assignable group can add members without holding Privileged Role Administrator; always audit owners alongside direct members.'
    ],
    faqs: [
      { q: 'Can standard security groups be converted into role-assignable groups later?', a: 'No, `isAssignableToRole` must be set at group creation time and cannot be toggled afterward.' },
      { q: 'Are nested groups permitted inside role-assignable groups?', a: 'No, Microsoft Entra ID blocks group nesting inside role-assignable groups.' },
      { q: 'Why watch `GroupManagement` logs for role escalation?', a: 'Adding a user to a role-assignable group grants directory privileges via `GroupManagement` rather than `RoleManagement`.' }
    ]
  },
  {
    slug: 'entra-access-reviews-stale-admin-hunting',
    layoutVariant: 'walkthrough',
    seoTitle: 'Access Reviews & Stale Admin Audit Guide',
    title: 'Access Reviews and Stale Privileged Administrator Auditing Playbook',
    description: 'Detect dormant Entra administrators, overdue PIM access reviews, and unreviewed eligible roles to shrink standing privilege across Microsoft 365.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'access reviews stale admin audit',
    mitreId: 'TA0004 / T1078',
    relatedRules: ['AV-011', 'AV-009'],
    readTime: '8 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Stale privileged administrators—accounts retaining active or eligible Entra roles despite long inactivity, department transfers, or contractor exits—expand breach blast radius unnecessarily. Combining Microsoft Entra Access Reviews with sign-in inactivity audits removes forgotten privileges systematically while ensuring remaining Tier 0 and workload admins justify access on recurring schedules.',
    intro: [
      'Even mature teams accumulate forgotten privileged assignments as engineers change teams, complete migrations, or leave projects. Standing or unreviewed PIM-eligible roles inflate the number of credentials capable of altering critical tenant settings.',
      'A disciplined cadence pairs automated quarterly Entra Access Reviews (configured to deny non-responses) with read-only inactivity reports spanning `AuditLogs`, `SigninLogs`, and role-activation history.'
    ],
    deepDive: [
      'Correlate every active and eligible role assignment from Microsoft Graph with `SignInActivity.LastSignInDateTime` and 90-day PIM activation counts. Roles that were never activated across multiple review cycles are prime candidates for removal or downgrading to narrower read-only access.'
    ],
    scenario: [
      'A quarterly audit identifies nine accounts holding eligible or standing admin roles with zero activations over 120 days, including two transferred finance analysts and one dormant service test account (`mig.test@contoso-demo.invalid`). Governance leads revoke all nine assignments, enforce deny-on-no-response access reviews, and document the reduced privileged surface.'
    ],
    fieldTable: [
      ['lastSignInDateTime', 'Most recent interactive sign-in timestamp', 'Dormant admin inactive beyond 60-90 days'],
      ['assignmentType', 'Permanent Assigned versus PIM Eligible status', 'Long-standing Assigned privilege with low usage'],
      ['activationCount', 'PIM activations recorded across review cycle', 'Zero activations across multiple quarters'],
      ['reviewOutcome', 'Approve, Deny, or No Response decision', 'Non-response defaulted to keep access active'],
      ['department / accountEnabled', 'HR metadata and active account flag', 'Transferred or disabled user still mapped to role']
    ],
    comparisonTitle: 'Stale Admin Cleanup: Weak vs. Mature Governance',
    comparisonHeaders: ['Control', 'Weak Governance', 'Mature Governance'],
    comparisonRows: [
      ['Review Cadence', 'Annual spreadsheet review only', 'Automated quarterly PIM Access Reviews'],
      ['Non-Response Action', 'Keep access active by default', 'Auto-remove unconfirmed access at deadline'],
      ['Inactivity Threshold', 'Dormant accounts kept indefinitely', '60-90 day inactive roles revoked automatically']
    ],
    jsonTitle: 'Entra Stale Privileged Assignment Review Record',
    jsonSample: '{\n  "userPrincipalName": "mig.test@contoso-demo.invalid",\n  "roleDisplayName": "Exchange Administrator",\n  "assignmentType": "Assigned",\n  "lastSignInDateTime": "2026-07-18T12:00:00Z",\n  "reviewRecommendation": "Deny"\n}',
    jsonWalkthrough: [
      'Highlight any permanent `Assigned` entry with stale `lastSignInDateTime` so reviewers remove dormant high-privilege access first.'
    ],
    commandTitle: 'Hunt Inactive Privileged Accounts (Graph & KQL)',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment | Select-Object PrincipalId, RoleDefinitionId, DirectoryScopeId\nGet-MgUser -All -Property DisplayName,UserPrincipalName,AccountEnabled,SignInActivity | Select-Object UserPrincipalName, AccountEnabled, @{N="LastSignIn";E={$_.SignInActivity.LastSignInDateTime}}\n\n// Sentinel KQL (inactive check)\nSigninLogs\n| where TimeGenerated > ago(90d)\n| summarize LastSeen=max(TimeGenerated) by UserPrincipalName\n| where LastSeen < ago(60d)',
    commandOutputTitle: 'Sample Stale Admin Audit Summary',
    commandOutputSample: 'UserPrincipalName             AccountEnabled  LastSignIn\nmig.test@contoso-demo.invalid True            2026-07-18T12:00:00Z',
    triageSteps: [
      'Export all standing, eligible, and role-assignable group memberships alongside last sign-in dates.',
      'Flag disabled accounts, departed contractors, transferred employees, and 90-day inactive roles.',
      'Configure recurring Entra Access Reviews set to remove access automatically when reviewers do not respond.',
      'Re-measure privileged headcount after cleanup and track reduction targets quarterly.'
    ],
    verificationChecklist: [
      'Disabled and dormant privileged accounts stripped of all directory roles.',
      'Access reviews verified configured to auto-deny non-responses.',
      'Remaining eligible admins justified with named business owners.'
    ],
    pitfalls: [
      'Reviewers frequently rubber-stamp familiar names during rushed quarters; pairing review sheets with actual 90-day activation counts helps managers remove unused access decisively.'
    ],
    faqs: [
      { q: 'Should disabled accounts retain Entra role assignments?', a: 'No, strip all active and eligible roles immediately during offboarding to prevent accidental privilege return upon re-enable.' },
      { q: 'What default action works best for non-responses in access reviews?', a: 'Removing access on non-response prevents forgotten roles from renewing indefinitely—protecting break-glass accounts via explicit exclusions.' },
      { q: 'How often should Tier 0 roles undergo access reviews?', a: 'Run Tier 0 reviews quarterly at minimum, and verify emergency access accounts remain strictly isolated.' }
    ]
  }
];

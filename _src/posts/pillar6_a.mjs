export const PILLAR_6_A = [
  {
    slug: 'entra-role-global-administrator-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Global Administrator Forensics & Auditing',
    title: 'Global Administrator Forensics and Privileged Activity Auditing Guide',
    description: 'Audit Microsoft Entra Global Administrator assignments, PIM activations, and tenant-wide changes with read-only KQL queries and containment steps.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Global Administrator forensics Entra ID',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-004', 'AV-005', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Global Administrator (template ID 62e90394-69f5-4237-9190-012177145e10) grants unrestricted read and write control across Microsoft Entra ID and connected Microsoft 365 services. Forensic teams track permanent assignments, Privileged Identity Management activations, emergency access account sign-ins, and tenant policy edits via Entra AuditLogs to isolate unauthorized privilege changes quickly.',
    intro: [
      'Global Administrator sits at the apex of Microsoft Entra ID role-based access control, combining identity governance, directory settings, conditional access, billing, and workload administration inside a single assignment. Because any change performed under this scope affects tenant-wide trust boundaries, even brief unauthorized elevation requires immediate incident triage.',
      'Healthy enterprises limit active standing assignments to dedicated break-glass accounts and route operational work through scoped roles or time-bound Privileged Identity Management (PIM) eligibility. Auditing focuses on spotting permanent additions, skipped approval workflows, and anomalous administrative sign-ins.'
    ],
    deepDive: [
      'During investigation, differentiate direct directory assignments from group-based assignments via role-assignable groups and Azure RBAC elevation flags. Microsoft Entra logs role membership changes, PIM activation requests, and policy mutations inside `AuditLogs` under `RoleManagement` and `Policy` categories, allowing defenders to correlate the initiating actor, target principal, and source context.'
    ],
    scenario: [
      'An overnight monitoring alert reports an unscheduled standing assignment for `ops.temp@contoso-demo.invalid` initiated from `198.51.100.14` outside approved maintenance hours. The SOC freezes pending tickets, pulls 14 days of `RoleManagement` audit entries, confirms no matching change-control record exists, and revokes both the role assignment and active refresh tokens while reviewing subsequent directory changes.'
    ],
    fieldTable: [
      ['OperationName', 'Audit action such as Add member to role or Add eligible member', 'Unplanned permanent assignment outside PIM workflow'],
      ['TargetResources.displayName', 'Name of affected role or user principal', 'Global Administrator added to standard user or guest'],
      ['InitiatedBy.user.userPrincipalName', 'Acting administrator or service principal identity', 'Unexpected automation account or unfamiliar admin'],
      ['InitiatedBy.user.ipAddress', 'Source address recorded for the directory operation', 'External address outside corporate egress ranges'],
      ['Result', 'Service outcome of the privileged request', 'Success paired with missing change-ticket justification']
    ],
    comparisonTitle: 'Global Administrator: Baseline vs. Anomalous Activity',
    comparisonHeaders: ['Dimension', 'Expected Governance Baseline', 'High-Risk Indicator'],
    comparisonRows: [
      ['Assignment Model', 'Time-bound PIM eligibility with MFA and approval', 'Permanent standing assignment to daily-use account'],
      ['Break-Glass Usage', 'Alerted offline emergency credentials used rarely', 'Routine interactive sign-in from unknown network'],
      ['Change Context', 'Linked ticket ID and scoped peer review', 'After-hours role grant followed by policy edits']
    ],
    jsonTitle: 'Entra AuditLogs Global Administrator Assignment Payload',
    jsonSample: '{\n  "activityDateTime": "2026-12-06T03:14:22Z",\n  "category": "RoleManagement",\n  "operationName": "Add member to role",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "admin.ops@contoso-demo.invalid", "ipAddress": "198.51.100.14" } },\n  "targetResources": [\n    { "type": "User", "userPrincipalName": "ops.temp@contoso-demo.invalid" },\n    { "type": "Role", "displayName": "Global Administrator" }\n  ]\n}',
    jsonWalkthrough: [
      'Inspect `initiatedBy.user.ipAddress`, `operationName`, and both `targetResources` entries to verify whether an authorized administrator elevated a vetted account through change control.'
    ],
    commandTitle: 'Audit Global Administrator Changes (KQL & Graph PowerShell)',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where Category == "RoleManagement" and OperationName has "member to role"\n| where tostring(TargetResources) has "Global Administrator"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Microsoft Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'62e90394-69f5-4237-9190-012177145e10\'"',
    commandOutputTitle: 'Sample Role Assignment Audit Output',
    commandOutputSample: 'TimeGenerated        OperationName      Actor                            Target                          Result\n2026-12-06T03:14:22Z Add member to role admin.ops@contoso-demo.invalid  ops.temp@contoso-demo.invalid   success',
    triageSteps: [
      'Export 30 days of `RoleManagement` entries from `AuditLogs` and confirm active versus eligible Global Administrator members.',
      'Validate every recent role grant and break-glass sign-in against approved incident or change-control tickets.',
      'Remove unauthorized standing assignments, revoke active sessions, and require phishing-resistant credential verification for affected accounts.',
      'Review tenant policy, application consent, and Conditional Access changes occurring after the earliest anomalous elevation.'
    ],
    verificationChecklist: [
      'Standing Global Administrator roster reduced to break-glass accounts only.',
      'Active user sessions revoked and suspicious role-assignable group memberships cleared.',
      'PIM activation alerts verified to notify security operations immediately.'
    ],
    pitfalls: [
      'Role assignments granted through role-assignable security groups do not always appear as direct user assignments in flat exports; inspect both direct assignments and nested group memberships to avoid blind spots.'
    ],
    faqs: [
      { q: 'How many Global Administrators should a tenant maintain?', a: 'Microsoft recommends fewer than five active or eligible Global Administrators, plus two isolated cloud-only emergency access accounts.' },
      { q: 'Does PIM eliminate the need to monitor AuditLogs?', a: 'No. PIM enforces approval and expiration workflows, but monitoring AuditLogs catches direct assignments, role setting modifications, and off-cycle policy changes.' },
      { q: 'What template ID identifies Global Administrator?', a: 'Global Administrator uses the built-in Entra ID role template ID 62e90394-69f5-4237-9190-012177145e10.' }
    ]
  },
  {
    slug: 'entra-role-privileged-role-admin-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Privileged Role Administrator Abuse Hunt',
    title: 'Privileged Role Administrator Forensics and Role Governance Audit',
    description: 'Monitor Microsoft Entra Privileged Role Administrator assignments, PIM policy updates, and unauthorized RBAC grants using defensive KQL and Graph checks.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Privileged Role Administrator forensics',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-011', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'Privileged Role Administrator (template ID e8611ab8-c189-46e8-94e1-60213ab1f814) controls Microsoft Entra role assignments, custom roles, and Privileged Identity Management settings across the tenant. Because this role effectively matches Global Administrator for privilege governance, defenders monitor every assignment, role setting relaxation, and self-approval configuration change in AuditLogs.',
    intro: [
      'Organizations often delegate Privileged Role Administrator to identity engineering teams so they can manage role assignments without granting full workload administration. In practice, full control over Entra RBAC and PIM policy settings allows its holder to alter approval gates, extend activation windows, or assign high-privilege roles.',
      'Forensic reviews therefore treat Privileged Role Administrator as Tier 0 alongside Global Administrator. Auditing tracks both who holds the role and whether any PIM rule modifications weakened justification, MFA, or alert controls.'
    ],
    deepDive: [
      'Key governance telemetry appears in `AuditLogs` when role settings are updated or role definitions change. Defenders pay special attention to transitions from eligible to active assignments, removal of approval requirements, and additions of service principals to privileged role governance scopes.'
    ],
    scenario: [
      'During a quarterly audit, analysts notice a PIM role setting update for `Privileged Role Administrator` performed by `iam.lead@contoso-demo.invalid` from `203.0.113.42` that extended maximum activation duration and cleared approval requirements. Comparing the event against change management shows no approved RFC, prompting immediate policy restoration and account review.'
    ],
    fieldTable: [
      ['OperationName', 'Tracks Update role setting and Add member to role events', 'Weakened approval or MFA enforcement on privileged roles'],
      ['ModifiedProperties', 'Shows oldValue and newValue for PIM policy rules', 'Activation duration raised or approver list emptied'],
      ['InitiatedBy.app', 'Service principal executing automated role management', 'Unexpected app registration modifying RBAC policies'],
      ['TargetResources.id', 'Identifier of the modified role definition or schedule', 'Changes affecting Tier 0 built-in or custom roles'],
      ['Category', 'Event grouping inside Entra ID directory logs', 'RoleManagement spikes outside deployment windows']
    ],
    comparisonTitle: 'PIM Policy Governance: Healthy vs. Degraded State',
    comparisonHeaders: ['Setting', 'Hardened Standard', 'Risky Modification'],
    comparisonRows: [
      ['Approval Gate', 'Required from separate Tier 0 approver group', 'Approval disabled or set to self-approval'],
      ['Activation Duration', 'Short task-bound window with ticket note', 'Extended multi-hour or permanent window'],
      ['Notifications', 'SOC distribution list alerted on activation', 'Alert recipients removed from role settings']
    ],
    jsonTitle: 'Entra AuditLogs PIM Role Setting Update Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-06T11:05:10Z",\n  "category": "RoleManagement",\n  "operationName": "Update role setting",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.lead@contoso-demo.invalid", "ipAddress": "203.0.113.42" } },\n  "targetResources": [{ "displayName": "Global Administrator", "modifiedProperties": [{ "displayName": "ExpirationRule", "newValue": "PT24H" }] }]\n}',
    jsonWalkthrough: [
      'The `modifiedProperties` entry captures the exact rule attribute changed, letting analysts spot relaxed expiration or approval rules even before any new member activates the role.'
    ],
    commandTitle: 'Hunt Privileged Role Admin & PIM Policy Changes',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where Category == "RoleManagement"\n| where OperationName has_any ("Update role setting", "Add role definition", "Add member to role")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgPolicyRoleManagementPolicy -Filter "scopeId eq \'/\' and scopeType eq \'DirectoryRole\'"',
    commandOutputTitle: 'Sample Role Setting Change Output',
    commandOutputSample: 'TimeGenerated        OperationName       Actor                           Target                Result\n2026-12-06T11:05:10Z Update role setting iam.lead@contoso-demo.invalid Global Administrator  success',
    triageSteps: [
      'Inventory all active, eligible, and group-based assignments for Privileged Role Administrator.',
      'Diff current PIM role management policies against your documented Tier 0 baseline configuration.',
      'Revert unauthorized policy relaxations, remove unapproved custom role definitions, and revoke anomalous sessions.',
      'Audit all role assignments created by the suspect actor during the exposure window.'
    ],
    verificationChecklist: [
      'Tier 0 PIM settings restored with MFA, justification, and dual approval.',
      'No unauthorized service principals hold role management permissions.',
      'Alert routing verified for every role setting update event.'
    ],
    pitfalls: [
      'Custom roles containing role-assignment write permissions can mimic Privileged Role Administrator risk without matching the built-in template ID in static detection rules.'
    ],
    faqs: [
      { q: 'Why is Privileged Role Administrator considered Tier 0?', a: 'It manages RBAC assignments and PIM policies for every Entra role, giving it indirect governance authority over Global Administrator.' },
      { q: 'Can this role modify Azure subscription RBAC?', a: 'No, unless the user also activates the separate User Access Administrator elevation option available only to Global Administrators.' },
      { q: 'Which template ID represents Privileged Role Administrator?', a: 'Its built-in Microsoft Entra role template ID is e8611ab8-c189-46e8-94e1-60213ab1f814.' }
    ]
  },
  {
    slug: 'entra-role-privileged-auth-admin-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Privileged Auth Administrator Risk Guide',
    title: 'Privileged Authentication Administrator Forensics and Credential Audit',
    description: 'Detect risky Privileged Authentication Administrator resets, MFA changes, and Temporary Access Pass grants across Tier 0 Entra accounts safely.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Privileged Authentication Administrator forensics',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Privileged Authentication Administrator (template ID 7be44c8a-adaf-4e2a-84d6-ab2649e08a13) can reset passwords, clear MFA methods, and configure authentication credentials for any directory user, including Global Administrators. Forensic teams inspect admin-initiated security info changes, Temporary Access Pass issuance, and password resets targeting privileged identities across AuditLogs.',
    intro: [
      'Unlike standard Authentication Administrator, Privileged Authentication Administrator crosses the Tier 0 boundary by allowing credential management for other administrators. That breadth makes it essential for tightly controlled recovery workflows, yet extremely sensitive if assigned broadly or left permanently active.',
      'Investigation focuses on verifying that every administrator credential reset or Temporary Access Pass creation correlates with verified identity proofing and an authorized service desk recovery ticket.'
    ],
    deepDive: [
      'Directory audit logs capture admin-initiated security info registrations, MFA method deletions, and Temporary Access Pass lifecycle events under `UserManagement`. Correlating those records with subsequent `SigninLogs` confirms whether the modified account authenticated from an expected corporate location.'
    ],
    scenario: [
      'A SOC webhook flags an admin-registered MFA device and Temporary Access Pass issued for `ciso.admin@contoso-demo.invalid` by `recovery.tier0@contoso-demo.invalid` from `192.0.2.55`. Analysts contact the executive out-of-band, discover no recovery request was filed, revoke the new authentication method and session tokens, and initiate account investigation.'
    ],
    fieldTable: [
      ['OperationName', 'Admin password reset, TAP creation, or security info change', 'Credential event targeting a privileged account'],
      ['TargetResources.userPrincipalName', 'Account whose authentication factor changed', 'Member of Global Admin or security admin roles'],
      ['InitiatedBy.user.userPrincipalName', 'Administrator executing the recovery action', 'Unexpected operator outside recovery team'],
      ['AdditionalDetails.User-Agent', 'Client context for the directory operation', 'Unrecognized tool or unmanaged browser session'],
      ['ResultReason', 'Service-provided failure or success explanation', 'Repeated reset attempts before eventual success']
    ],
    comparisonTitle: 'Authentication Admin vs. Privileged Auth Admin Scope',
    comparisonHeaders: ['Capability', 'Authentication Administrator', 'Privileged Auth Administrator'],
    comparisonRows: [
      ['Reset Non-Admin Credentials', 'Allowed within scope', 'Allowed tenant-wide'],
      ['Manage Admin MFA & Passwords', 'Blocked for privileged roles', 'Allowed for all roles including Global Admin'],
      ['Recommended Assignment', 'Scoped helpdesk via PIM', 'Strictly Tier 0 break-glass / vetted PIM']
    ],
    jsonTitle: 'Entra AuditLogs Security Info Reset Payload',
    jsonSample: '{\n  "activityDateTime": "2026-12-07T14:22:09Z",\n  "category": "UserManagement",\n  "operationName": "Admin registered security info",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "recovery.tier0@contoso-demo.invalid", "ipAddress": "192.0.2.55" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "ciso.admin@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Pair the target UPN against your privileged role roster to prioritize credential changes affecting Tier 0 administrators over routine end-user resets.'
    ],
    commandTitle: 'Audit Admin Credential Resets on Privileged Accounts',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any ("Admin registered security info", "Admin deleted security info", "Reset user password")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'7be44c8a-adaf-4e2a-84d6-ab2649e08a13\'"',
    commandOutputTitle: 'Sample Credential Reset Hunt Output',
    commandOutputSample: 'TimeGenerated        OperationName                 Target                          Result\n2026-12-07T14:22:09Z Admin registered security info ciso.admin@contoso-demo.invalid success',
    triageSteps: [
      'Confirm identity proofing records for every credential reset affecting privileged accounts.',
      'Remove unapproved MFA methods, Temporary Access Passes, and active refresh tokens on impacted identities.',
      'Disable or demote the initiating account if unauthorized activity is verified.',
      'Review post-reset sign-ins and directory writes executed by the target account.'
    ],
    verificationChecklist: [
      'Privileged Authentication Administrator holds zero unnecessary standing members.',
      'Out-of-band verification confirmed for all recent Tier 0 recovery events.',
      'MFA registration and TAP alerts validated for immediate SOC triage.'
    ],
    pitfalls: [
      'Self-service password resets and routine helpdesk resets share similar phrasing in log searches; always filter on `InitiatedBy` versus `TargetResources` to separate admin-forced actions from user-initiated updates.'
    ],
    faqs: [
      { q: 'Can Privileged Authentication Administrator reset Global Administrator MFA?', a: 'Yes, it can manage passwords, MFA methods, and Temporary Access Passes for every user regardless of role.' },
      { q: 'How should organizations secure this role?', a: 'Make assignments eligible only in PIM with phishing-resistant MFA, short windows, justification, and manager approval.' },
      { q: 'What is its verified role template ID?', a: 'The built-in template ID is 7be44c8a-adaf-4e2a-84d6-ab2649e08a13.' }
    ]
  },
  {
    slug: 'entra-role-authentication-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Authentication Admin MFA Reset Audit',
    title: 'Authentication Administrator Forensics and MFA Reset Abuse Hunting',
    description: 'Audit Microsoft Entra Authentication Administrator password resets, MFA deletions, and phone updates for non-admin accounts with KQL detection queries.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Authentication Administrator MFA reset audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'Authentication Administrator (template ID c4e39bd9-1100-46d3-8c65-fb160da0071f) lets support teams manage passwords and MFA methods for non-administrators and select peer roles. Forensic monitoring focuses on spikes in MFA resets, phone number replacements, or Temporary Access Pass grants affecting finance, executive, or unassigned high-value business accounts.',
    intro: [
      'Because executives, treasury staff, and legal advisors rarely hold Entra administrative roles, Authentication Administrator can still touch their sign-in credentials even though it cannot modify Global Administrators. Social engineering against helpdesk staff therefore frequently targets this role scope.',
      'Defenders combine Entra `AuditLogs` with service desk ticket numbers to separate legitimate lost-phone recoveries from unauthorized MFA resets or off-hours credential tampering.'
    ],
    deepDive: [
      'Scoping Authentication Administrator with Administrative Units limits blast radius to regional or departmental populations. In audit exports, inspect whether multiple users were reset within minutes by the same operator, or whether a reset was followed promptly by a sign-in from a new geography.'
    ],
    scenario: [
      'An anomaly alert detects six MFA deletions performed by `helpdesk.west@contoso-demo.invalid` from `198.51.100.88` within ten minutes, including `treasury.lead@contoso-demo.invalid`. SOC analysts pause the helpdesk account, verify only one request had a matching ticket, and restore verified authentication methods for the remaining five users.'
    ],
    fieldTable: [
      ['OperationName', 'MFA reset, phone update, or Temporary Access Pass event', 'Burst of resets affecting unrelated departments'],
      ['InitiatedBy.user.userPrincipalName', 'Support operator performing the credential change', 'Volume spike outside scheduled shift hours'],
      ['TargetResources.userPrincipalName', 'Non-admin account modified by the operator', 'Executive, HR, or finance personnel without ticket'],
      ['AdditionalDetails', 'Contextual metadata about auth policy or method type', 'Method switched to SMS or unverified authenticator'],
      ['CorrelationId', 'Links related directory steps in one transaction', 'Reset paired with immediate password modification']
    ],
    comparisonTitle: 'Legitimate Helpdesk Reset vs. Suspicious Pattern',
    comparisonHeaders: ['Signal', 'Normal Support Workflow', 'Suspicious Pattern'],
    comparisonRows: [
      ['Ticket Validation', 'Matched ITSM ticket with callback check', 'No ticket or caller-supplied contact number'],
      ['Target Population', 'Routine volume across assigned region', 'Targeted VIP, finance, or payroll accounts'],
      ['Timing', 'Standard business-hour queue handling', 'After-hours burst followed by external sign-in']
    ],
    jsonTitle: 'Entra AuditLogs MFA Reset Event Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-07T18:40:12Z",\n  "category": "UserManagement",\n  "operationName": "Admin deleted security info",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk.west@contoso-demo.invalid", "ipAddress": "198.51.100.88" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "treasury.lead@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Grouping these records by `initiatedBy` over short rolling windows surfaces abnormal helpdesk reset bursts immediately.'
    ],
    commandTitle: 'Hunt High-Volume Authentication Admin Resets',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(7d)\n| where OperationName has_any ("Admin deleted security info", "Admin registered security info", "Reset user password")\n| summarize Actions=count(), Targets=make_set(TargetResources[0].userPrincipalName, 10) by Actor=tostring(InitiatedBy.user.userPrincipalName), bin(TimeGenerated, 1h)\n| where Actions >= 3\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'c4e39bd9-1100-46d3-8c65-fb160da0071f\'"',
    commandOutputTitle: 'Sample Reset Velocity Summary',
    commandOutputSample: 'Actor                                Actions Targets\nhelpdesk.west@contoso-demo.invalid   6       ["treasury.lead@contoso-demo.invalid", ...]',
    triageSteps: [
      'Cross-reference every flagged MFA reset or Temporary Access Pass against verified ITSM callback logs.',
      'Revoke sessions and remove unapproved security info entries on any unverified target account.',
      'Temporarily suspend the acting helpdesk identity if credential abuse or compromise is suspected.',
      'Check Exchange inbox and sharing logs for accounts authenticated shortly after the reset.'
    ],
    verificationChecklist: [
      'All unverified MFA changes reverted and users re-enrolled via vetted proofing.',
      'Administrative Units reviewed to restrict helpdesk scope where feasible.',
      'Alert thresholds tuned for VIP and finance department resets.'
    ],
    pitfalls: [
      'Non-admin executives are still unprotected by role-based restrictions on Authentication Administrator; use Restricted Management Administrative Units for sensitive accounts requiring stricter recovery approval.'
    ],
    faqs: [
      { q: 'Can Authentication Administrator reset a Global Admin password?', a: 'No. Only Privileged Authentication Administrator and Global Administrator can reset passwords for other privileged roles.' },
      { q: 'Why monitor non-admin resets closely?', a: 'High-value business roles like finance and HR rarely hold Entra admin roles, making them reachable by standard Authentication Administrators.' },
      { q: 'What is the template ID for Authentication Administrator?', a: 'Its built-in Microsoft Entra role template ID is c4e39bd9-1100-46d3-8c65-fb160da0071f.' }
    ]
  },
  {
    slug: 'entra-role-application-admin-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Application Administrator Persistence Hunt',
    title: 'Application Administrator Forensics and Service Principal Credential Audit',
    description: 'Audit Microsoft Entra Application Administrator rights, app registrations, credential additions, and enterprise app changes using KQL and Graph PowerShell.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Application Administrator persistence audit',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Application Administrator (template ID 9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3) manages all aspects of app registrations, enterprise apps, and application proxy settings. Because this role can add credentials to privileged service principals, forensic reviews monitor credential updates, ownership additions, and unexpected OAuth permission grants in Entra AuditLogs.',
    intro: [
      'Application Administrator governs identity integrations across Microsoft Entra ID, including SSO apps, custom APIs, and Microsoft Graph automation workloads. Its scope spans both application registrations and enterprise service principals, including applications that already hold broad directory permissions.',
      'Security teams watch this role closely because modifying credentials or owners on existing enterprise apps creates durable non-interactive access that persists even after human passwords change.'
    ],
    deepDive: [
      'Audit logs separate `Add application` events from `Update application - Certificates and secrets management` and `Add service principal credentials`. Tracking who created or updated credentials on high-privilege service principals—and validating each change against CI/CD pipelines—keeps workload identities accountable.'
    ],
    scenario: [
      'Detection engineering reviews a certificate addition on an existing automation app performed by `dev.platform@contoso-demo.invalid` from `203.0.113.19`. Checking the repository release history confirms no scheduled rotation occurred, so responders remove the new credential, check `ServicePrincipalSignInLogs`, and audit granted Microsoft Graph permissions.'
    ],
    fieldTable: [
      ['OperationName', 'Credential, owner, or app proxy configuration update', 'Unexpected secret or certificate added outside CI/CD'],
      ['TargetResources.displayName', 'App registration or service principal modified', 'High-privilege Graph or mail automation workload'],
      ['ModifiedProperties', 'Captures credential metadata or reply URL changes', 'New key identifier or unfamiliar redirect URI'],
      ['InitiatedBy.user.userPrincipalName', 'Admin adding credentials or app owners', 'Standing human account bypassing automated rotation'],
      ['Category', 'AuditLogs category for application events', 'ApplicationManagement bursts outside release windows']
    ],
    comparisonTitle: 'Application Admin vs. Cloud Application Admin',
    comparisonHeaders: ['Scope Area', 'Application Administrator', 'Cloud Application Administrator'],
    comparisonRows: [
      ['App Registrations & Secrets', 'Full create and manage access', 'Full create and manage access'],
      ['Application Proxy', 'Includes on-prem App Proxy management', 'Excludes Application Proxy management'],
      ['Governance Risk', 'Broad credential authority over tenant apps', 'Broad credential authority over cloud apps']
    ],
    jsonTitle: 'Entra AuditLogs App Credential Addition Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-08T09:12:44Z",\n  "category": "ApplicationManagement",\n  "operationName": "Add service principal credentials",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "dev.platform@contoso-demo.invalid", "ipAddress": "203.0.113.19" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Corp-Backup-Automation" }]\n}',
    jsonWalkthrough: [
      'Compare `targetResources.displayName` against your inventory of privileged enterprise apps to spot unauthorized credential changes on sensitive workloads.'
    ],
    commandTitle: 'Audit App & Service Principal Credential Updates',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("Add service principal credentials", "Certificates and secrets", "Add owner to application")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3\'"',
    commandOutputTitle: 'Sample App Credential Audit Output',
    commandOutputSample: 'TimeGenerated        OperationName                     Target                  Result\n2026-12-08T09:12:44Z Add service principal credentials Corp-Backup-Automation  success',
    triageSteps: [
      'Verify whether the added secret, certificate, or owner maps to an approved change request or pipeline.',
      'Remove unapproved credentials and disable the enterprise application if compromise is confirmed.',
      'Inspect `ServicePrincipalSignInLogs` for unexpected source addresses or Graph calls.',
      'Review application owners and move interactive admin rights into time-bound PIM eligibility.'
    ],
    verificationChecklist: [
      'Unauthorized key or secret removed and verified absent in Graph.',
      'High-privilege service principals reviewed for unexpected owners or redirect URIs.',
      'Secret rotation alerts enabled for Tier 0 workload identities.'
    ],
    pitfalls: [
      'Service principals can accumulate long-lived credentials separately from parent app registrations; always inspect both objects during forensic cleanup.'
    ],
    faqs: [
      { q: 'Does Application Administrator allow granting API permissions?', a: 'It manages application registrations and enterprise apps, and can configure consent policies depending on tenant settings; review all `OAuth2PermissionGrant` logs too.' },
      { q: 'How does Application Administrator differ from Cloud Application Administrator?', a: 'Application Administrator additionally manages Microsoft Entra Application Proxy configurations.' },
      { q: 'What template ID identifies Application Administrator?', a: 'Its built-in role template ID is 9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3.' }
    ]
  },
  {
    slug: 'entra-role-cloud-app-admin-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Cloud App Administrator Abuse Guide',
    title: 'Cloud Application Administrator Forensics and App Governance Audit',
    description: 'Monitor Entra Cloud Application Administrator changes to enterprise apps, owners, and OAuth secrets using read-only KQL queries and IR checklists.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Cloud Application Administrator forensics',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Cloud Application Administrator (template ID 158c047a-c907-4556-b7ef-446551a6b5f7) grants nearly identical authority to Application Administrator for managing cloud app registrations and enterprise apps, excluding Application Proxy. Security teams monitor this role continuously for unapproved owner additions, manual credential rotations, and unexpected multi-tenant application onboarding.',
    intro: [
      'Many organizations mistakenly treat Cloud Application Administrator as a low-risk developer role because it omits Application Proxy controls. In reality, it can update credentials, reply URLs, and owners on existing cloud-hosted enterprise apps across the entire directory.',
      'Effective governance pairs PIM eligibility with continuous review of newly registered multi-tenant applications, unverified publishers, and credential mutations on business-critical workloads.'
    ],
    deepDive: [
      'In `AuditLogs`, changes initiated under Cloud Application Administrator share the same `ApplicationManagement` category as Application Administrator. Analysts should evaluate target app criticality—such as ERP, payroll, or mail API connectors—rather than relying only on role name.'
    ],
    scenario: [
      'Audit monitoring surfaces a new reply URL added to a SaaS SSO enterprise app by `cloud.apps@contoso-demo.invalid` from `192.0.2.91`. The SOC validates the hostname against approved vendor domains, discovers a mismatch, restores the prior SSO configuration, and checks sign-in logs for affected users.'
    ],
    fieldTable: [
      ['OperationName', 'Update application, Add owner, or Add app role assignment', 'SSO URL change or unapproved credential update'],
      ['TargetResources.displayName', 'Cloud app registration or enterprise app name', 'Production SaaS SSO or privileged API connector'],
      ['ModifiedProperties', 'Shows modified SSO attributes or secret descriptors', 'External reply URL outside vendor domain list'],
      ['InitiatedBy.user.userPrincipalName', 'User holding Cloud Application Administrator', 'Developer role modifying shared production apps'],
      ['Result', 'Outcome status of the app change request', 'Repeated failures preceding successful update']
    ],
    comparisonTitle: 'Healthy Cloud App Change vs. Governance Gap',
    comparisonHeaders: ['Attribute', 'Managed Change', 'Governance Gap'],
    comparisonRows: [
      ['Ownership', 'Service owner group assigned in catalog', 'Individual temporary account added as sole owner'],
      ['Credentials', 'Certificate managed via Key Vault pipeline', 'Manual long-lived client secret added in portal'],
      ['SSO Endpoints', 'Vendor-verified HTTPS domain', 'Unrecognized external reply URL added']
    ],
    jsonTitle: 'Entra AuditLogs Cloud App Ownership Change Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-08T15:30:05Z",\n  "category": "ApplicationManagement",\n  "operationName": "Update application",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "cloud.apps@contoso-demo.invalid", "ipAddress": "192.0.2.91" } },\n  "targetResources": [{ "type": "Application", "displayName": "Corp-HR-SSO" }]\n}',
    jsonWalkthrough: [
      'Compare `targetResources` updates against approved vendor change tickets to catch unexpected SSO endpoint or sign-in audience edits.'
    ],
    commandTitle: 'Hunt Cloud App Admin Edits & New Owners',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where Category == "ApplicationManagement"\n| where OperationName has_any ("Update application", "Add owner to service principal", "Add application")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'158c047a-c907-4556-b7ef-446551a6b5f7\'"',
    commandOutputTitle: 'Sample Cloud App Change Output',
    commandOutputSample: 'TimeGenerated        OperationName      Target       Result\n2026-12-08T15:30:05Z Update application Corp-HR-SSO  success',
    triageSteps: [
      'Compare modified SSO URLs, sign-in audiences, and credentials against baseline app documentation.',
      'Revert unauthorized application edits and remove unapproved owners or credentials.',
      'Inspect `AuditLogs` for any permission grants paired with the modified application.',
      'Scope future developer work to individual app ownership rather than tenant-wide Cloud Application Administrator.'
    ],
    verificationChecklist: [
      'Baseline reply URLs and certificates restored on affected apps.',
      'Tenant-wide Cloud Application Administrator limited to platform engineers via PIM.',
      'App ownership lifecycle reviews scheduled quarterly.'
    ],
    pitfalls: [
      'Delegating Cloud Application Administrator to developers who only need to manage one app grants unintended reach over every other enterprise app in the tenant.'
    ],
    faqs: [
      { q: 'Is Cloud Application Administrator safer than Application Administrator?', a: 'Only marginally: it removes Application Proxy control, while retaining full management of cloud apps and enterprise app secrets.' },
      { q: 'How can teams restrict developers safely?', a: 'Assign developers directly as owners of their specific app registrations instead of granting a directory-wide role.' },
      { q: 'What template ID identifies Cloud Application Administrator?', a: 'The built-in template ID is 158c047a-c907-4556-b7ef-446551a6b5f7.' }
    ]
  },
  {
    slug: 'entra-role-exchange-admin-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Exchange Administrator BEC Audit Guide',
    title: 'Exchange Administrator Forensics and Mail Flow Tampering Audit',
    description: 'Investigate Exchange Administrator role changes, transport rules, mailbox permissions, and forwarding policies in Purview and Entra logs safely.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Exchange Administrator forensics Entra',
    mitreId: 'TA0009 / T1114',
    relatedRules: ['AV-001', 'AV-008', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Exchange Administrator (template ID 29232cdf-9323-42fd-ade2-1d097af3e4de) administers Exchange Online mailboxes, mail flow transport rules, connectors, and delegation across the tenant. Forensic teams audit role activations alongside Purview Exchange admin operations to catch unauthorized mailbox delegation, external forwarding changes, or mail routing modifications promptly.',
    intro: [
      'Exchange Administrator controls the core messaging backbone of Microsoft 365, including anti-phishing policies, outbound spam settings, accepted domains, and mailbox-level delegation. Unauthorized access under this scope affects far more than one mailbox because tenant-wide mail flow rules can redirect or copy messages broadly.',
      'Monitoring combines Entra `AuditLogs` for role elevation with Microsoft Purview `OfficeActivity` telemetry for Exchange cmdlet executions, giving responders a unified timeline from privilege activation to mail configuration change.'
    ],
    deepDive: [
      'Key high-signal operations include `New-TransportRule`, `Set-Mailbox`, `Add-MailboxPermission`, and `Set-HostedOutboundSpamFilterPolicy`. Evaluating the `Parameters` array inside Purview `AuditData` reveals destination domains, delegate accounts, and altered outbound forwarding controls.'
    ],
    scenario: [
      'An alert correlates a PIM activation of `Exchange Administrator` by `mail.ops@contoso-demo.invalid` from `198.51.100.73` with a `New-TransportRule` entry redirecting invoice replies externally. Analysts disable the transport rule, review recent `Add-MailboxPermission` changes, revoke active sessions, and verify outbound mail logs.'
    ],
    fieldTable: [
      ['Operation', 'Exchange cmdlet such as New-TransportRule or Set-Mailbox', 'Unexpected routing or outbound forwarding modification'],
      ['Parameters', 'Name/value arguments passed to the Exchange cmdlet', 'External ForwardingSmtpAddress or broad recipient scope'],
      ['UserId', 'Administrator identity executing the Exchange operation', 'Account outside scheduled mail-ops roster'],
      ['ClientIP', 'Source address associated with the admin session', 'Unfamiliar external IP or non-corporate egress'],
      ['ResultStatus', 'Execution verdict reported by Exchange Online', 'Succeeded change outside approved change window']
    ],
    comparisonTitle: 'Exchange Admin Changes: Routine vs. High-Risk',
    comparisonHeaders: ['Operation Area', 'Routine Maintenance', 'High-Risk Change'],
    comparisonRows: [
      ['Mail Flow Rules', 'Approved routing updates with change ticket', 'Broad copy/redirect rule sending mail externally'],
      ['Mailbox Delegation', 'Documented shared mailbox access request', 'FullAccess granted on executive or finance mailboxes'],
      ['Spam / Forwarding Policy', 'External auto-forwarding disabled by default', 'Outbound policy loosened to allow auto-forwarding']
    ],
    jsonTitle: 'Purview OfficeActivity Exchange Transport Rule Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-09T06:44:18Z",\n  "Workload": "Exchange",\n  "Operation": "New-TransportRule",\n  "UserId": "mail.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.73",\n  "Parameters": [\n    { "Name": "Name", "Value": "Billing-Copy-Rule" },\n    { "Name": "SentToScope", "Value": "NotInOrganization" }\n  ]\n}',
    jsonWalkthrough: [
      'Flattening `Parameters` into key/value columns exposes rule names, scopes, and external targets immediately inside triage views.'
    ],
    commandTitle: 'Audit Exchange Admin Mail Flow & Delegation Changes',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(14d) and Workload == "Exchange"\n| where Operation in ("New-TransportRule", "Set-TransportRule", "Add-MailboxPermission", "Set-HostedOutboundSpamFilterPolicy")\n| project TimeGenerated, UserId, Operation, ClientIP, Parameters\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'29232cdf-9323-42fd-ade2-1d097af3e4de\'"',
    commandOutputTitle: 'Sample Exchange Admin Activity Output',
    commandOutputSample: 'TimeGenerated        UserId                          Operation          ClientIP\n2026-12-09T06:44:18Z mail.ops@contoso-demo.invalid   New-TransportRule  198.51.100.73',
    triageSteps: [
      'Export Exchange admin operations for the full window following any unexpected role activation.',
      'Disable unauthorized transport rules, connectors, and mailbox forwarding configurations.',
      'Remove unapproved `FullAccess` or `SendAs` delegations across sensitive executive and finance mailboxes.',
      'Notify affected business owners and audit outbound message trace logs for impacted traffic.'
    ],
    verificationChecklist: [
      'Unauthorized transport rules and mailbox forwarding entries removed.',
      'Outbound auto-forwarding policy confirmed restricted per corporate baseline.',
      'Exchange Administrator PIM settings verified with alert notifications.'
    ],
    pitfalls: [
      'Purview `AuditData.ClientIP` may include an ephemeral port suffix; normalize addresses before correlating Exchange admin events with Entra `SigninLogs`.'
    ],
    faqs: [
      { q: 'Does Exchange Administrator grant SharePoint access?', a: 'No, it is scoped to Exchange Online, though mail access can still impact password-reset emails for external SaaS apps.' },
      { q: 'Which rule flags forwarding or transport rule changes in AuditVane?', a: 'Rule AV-008 surfaces transport rule, mailbox forwarding, and outbound spam filter policy mutations.' },
      { q: 'What is the Exchange Administrator template ID?', a: 'The built-in template ID is 29232cdf-9323-42fd-ade2-1d097af3e4de.' }
    ]
  },
  {
    slug: 'entra-role-sharepoint-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'SharePoint Admin Exfil Risk Audit',
    title: 'SharePoint Administrator Forensics and External Sharing Policy Audit',
    description: 'Audit SharePoint Administrator role grants, tenant sharing policy changes, and site collection owner additions using Purview and Entra logs.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'SharePoint Administrator forensics',
    mitreId: 'TA0010 / T1530',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'SharePoint Administrator (template ID f28a1f50-f6e7-4571-818b-6a12f2af6b6c) manages SharePoint Online sites, OneDrive tenant settings, external sharing policies, and site collection administrators. Forensic auditing detects weakened tenant sharing controls, unexpected site admin grants, and unusual download spikes across sensitive repositories such as finance, HR, or legal sites.',
    intro: [
      'Because SharePoint Online and OneDrive store the bulk of enterprise documents, SharePoint Administrator holds wide indirect reach over corporate intellectual property. Assigning site collection ownership or loosening external sharing settings affects thousands of files simultaneously.',
      'Investigations pair Entra role-activation records with SharePoint audit operations so responders can distinguish approved collaboration exceptions from unauthorized policy relaxation or bulk data access.'
    ],
    deepDive: [
      'Monitor `OfficeActivity` for `CompanySharingLinkCreated`, `AnonymousLinkCreated`, `SiteCollectionAdminAdded`, and tenant sharing policy modifications. Tracking both policy weakening and subsequent access events illuminates whether exposure was theoretical or resulted in actual external retrieval.'
    ],
    scenario: [
      'SOC telemetry detects a SharePoint tenant sharing change enabling anonymous links followed by `SiteCollectionAdminAdded` on `/sites/Legal` from `203.0.113.64` under `sp.admin@contoso-demo.invalid`. Responders restore the external sharing restriction, remove the added site admin, revoke affected links, and audit `FileDownloaded` events on the site.'
    ],
    fieldTable: [
      ['Operation', 'Site admin grant or tenant sharing policy event', 'Anonymous sharing enabled or unapproved site admin added'],
      ['SiteUrl', 'Target SharePoint site collection path', 'High-sensitivity sites such as Finance, HR, or Legal'],
      ['TargetUserOrGroupName', 'User granted elevated site collection control', 'Guest or unexpected internal account'],
      ['SharingType / EventData', 'Details on altered external sharing scope', 'Shift from ExistingGuests to Anyone anonymous links'],
      ['ClientIP', 'Origin address of the admin action', 'External address outside authorized management VPN']
    ],
    comparisonTitle: 'SharePoint Governance: Hardened vs. Exposed',
    comparisonHeaders: ['Control', 'Hardened Baseline', 'Exposed Indicator'],
    comparisonRows: [
      ['External Sharing', 'Disabled or restricted to verified guests', 'Anonymous links opened tenant-wide'],
      ['Site Ownership', 'Reviewed quarterly per business owner', 'Unapproved site collection admin added'],
      ['Unmanaged Devices', 'Limited web-only access enforced', 'Full file download permitted from unmanaged hosts']
    ],
    jsonTitle: 'Purview OfficeActivity Site Collection Admin Sample',
    jsonSample: '{\n  "CreationTime": "2026-12-09T12:18:30Z",\n  "Workload": "SharePoint",\n  "Operation": "SiteCollectionAdminAdded",\n  "UserId": "sp.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.64",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Legal",\n  "TargetUserOrGroupName": "contractor.temp@contoso-demo.invalid"\n}',
    jsonWalkthrough: [
      'Review `SiteUrl` and `TargetUserOrGroupName` together to confirm whether the elevation violates departmental data-access boundaries.'
    ],
    commandTitle: 'Hunt SharePoint Policy & Site Admin Changes',
    commandSample: '// Sentinel KQL\nOfficeActivity\n| where TimeGenerated > ago(14d) and Workload == "SharePoint"\n| where Operation in ("SiteCollectionAdminAdded", "AnonymousLinkCreated", "CompanySharingChanged", "SharingSet")\n| project TimeGenerated, UserId, Operation, SiteUrl, TargetUserOrGroupName, ClientIP\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'f28a1f50-f6e7-4571-818b-6a12f2af6b6c\'"',
    commandOutputTitle: 'Sample SharePoint Admin Audit Output',
    commandOutputSample: 'TimeGenerated        UserId                        Operation                SiteUrl\n2026-12-09T12:18:30Z sp.admin@contoso-demo.invalid SiteCollectionAdminAdded https://contoso-demo.sharepoint.com/sites/Legal',
    triageSteps: [
      'Restore tenant and site-level external sharing settings to corporate baseline values.',
      'Remove unauthorized site collection administrators and revoke newly created anonymous sharing links.',
      'Audit `FileDownloaded` and `FileSyncDownloadedFull` records for impacted sites during the exposure window.',
      'Verify Conditional Access unmanaged-device policies remain enforced for SharePoint Online.'
    ],
    verificationChecklist: [
      'Site collection administrator list verified by business data owners.',
      'External anonymous links removed and tenant sharing baseline restored.',
      'Download audit summary preserved for legal and compliance review.'
    ],
    pitfalls: [
      'Removing a user from SharePoint Administrator does not automatically strip site collection administrator memberships they previously added to individual sites; audit site-level ACLs explicitly.'
    ],
    faqs: [
      { q: 'Does SharePoint Administrator automatically include OneDrive site access?', a: 'It can grant itself access to user OneDrive sites via site collection admin reassignment, which generates auditable telemetry.' },
      { q: 'Which AuditVane rule highlights SharePoint sharing risks?', a: 'Rule AV-010 flags anonymous links, sharing changes, and file download bursts.' },
      { q: 'What template ID identifies SharePoint Administrator?', a: 'Its built-in Microsoft Entra role template ID is f28a1f50-f6e7-4571-818b-6a12f2af6b6c.' }
    ]
  },
  {
    slug: 'entra-role-user-administrator-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'User Administrator Account Takeover Audit',
    title: 'User Administrator Forensics and Account Lifecycle Abuse Auditing',
    description: 'Audit Microsoft Entra User Administrator account creation, group edits, and password resets to detect unauthorized lifecycle manipulation early.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'User Administrator forensics Entra ID',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'User Administrator (template ID fe930be7-5e62-47db-91af-98c3a49a38b1) manages users, non-privileged security groups, licenses, and password resets for non-admins and select peer roles. Forensic teams monitor unauthorized account creation, unexpected group additions, disabled-account re-enables, and anomalous password resets across business units inside Microsoft Entra AuditLogs.',
    intro: [
      'User Administrator is one of the most widely delegated roles in enterprise Microsoft Entra tenants, commonly held by IT service desks and identity provisioning staff. Its breadth across account creation, group management, and non-admin password resets requires clear monitoring for misuse.',
      'Investigation concentrates on catching re-enabled departed employee accounts, unapproved group memberships granting application access, and password reset anomalies outside documented onboarding or support tickets.'
    ],
    deepDive: [
      'Although User Administrator cannot reset Global Administrator credentials or modify role-assignable groups, adding an account to dynamic-license or app-access security groups can indirectly expose sensitive SaaS platforms. Pair `AuditLogs` user lifecycle events with HR termination feeds whenever auditing suspect operations.'
    ],
    scenario: [
      'An automated alert flags a previously disabled contractor account, `former.vendor@contoso-demo.invalid`, re-enabled and added to a VPN access group by `desk.agent@contoso-demo.invalid` from `192.0.2.118`. Security disables the account again, verifies no HR rehire request exists, and checks sign-in logs for activity between re-enable and containment.'
    ],
    fieldTable: [
      ['OperationName', 'Add user, Update user, Reset password, or Enable account', 'Account re-enabled without matching HR ticket'],
      ['TargetResources.userPrincipalName', 'Account created or altered in the directory', 'Former employee, shared mailbox, or generic alias'],
      ['ModifiedProperties', 'Shows accountEnabled flip or attribute modification', 'accountEnabled transitioned from false to true'],
      ['InitiatedBy.user.userPrincipalName', 'User Administrator executing the change', 'Operator working outside assigned business unit'],
      ['Category', 'AuditLogs classification for lifecycle tracking', 'UserManagement or GroupManagement off-hours spike']
    ],
    comparisonTitle: 'User Lifecycle Baseline vs. Anomaly',
    comparisonHeaders: ['Activity', 'Authorized Process', 'Anomalous Indicator'],
    comparisonRows: [
      ['Account Creation', 'Provisioned via HR-driven automation', 'Ad-hoc cloud user created manually after hours'],
      ['Re-enabling Users', 'Approved rehire workflow with new onboarding', 'Terminated account reactivated without HR record'],
      ['Group Additions', 'Ticketed request or Entitlement Management', 'Direct add to VPN, finance, or SaaS access group']
    ],
    jsonTitle: 'Entra AuditLogs Re-Enabled Account Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-10T22:08:14Z",\n  "category": "UserManagement",\n  "operationName": "Update user",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "desk.agent@contoso-demo.invalid", "ipAddress": "192.0.2.118" } },\n  "targetResources": [{ "userPrincipalName": "former.vendor@contoso-demo.invalid", "modifiedProperties": [{ "displayName": "AccountEnabled", "oldValue": "[false]", "newValue": "[true]" }] }]\n}',
    jsonWalkthrough: [
      'Inspect `modifiedProperties` for `AccountEnabled` flipping from `false` to `true` to detect dormant or terminated accounts brought back online.'
    ],
    commandTitle: 'Audit User Creation, Re-Enable & Password Reset Events',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in ("Add user", "Update user", "Reset user password")\n| where tostring(ModifiedProperties) has "AccountEnabled" or OperationName != "Update user"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'fe930be7-5e62-47db-91af-98c3a49a38b1\'"',
    commandOutputTitle: 'Sample Account Lifecycle Output',
    commandOutputSample: 'TimeGenerated        OperationName Target                               Result\n2026-12-10T22:08:14Z Update user   former.vendor@contoso-demo.invalid   success',
    triageSteps: [
      'Disable unauthorized newly created or reactivated accounts and revoke active sessions.',
      'Cross-check all group additions and license updates performed by the acting User Administrator.',
      'Review `SigninLogs` for any authentication occurring while the unauthorized account was active.',
      'Scope future assignments using Administrative Units aligned to HR regions or departments.'
    ],
    verificationChecklist: [
      'Unapproved user accounts disabled and stripped of group memberships.',
      'HR reconciliation confirmed no stale contractor or former staff accounts remain active.',
      'Alert rules configured for `AccountEnabled` state flips on disabled users.'
    ],
    pitfalls: [
      'Automated HR connectors and helpdesk admins both emit `Update user` logs; exclude known provisioning service principals carefully without blinding alerts on manual admin flips.'
    ],
    faqs: [
      { q: 'Can User Administrator add members to role-assignable groups?', a: 'No, modifying role-assignable groups requires Privileged Role Administrator or Global Administrator (or explicit group ownership).' },
      { q: 'How does User Administrator compare to Password Administrator?', a: 'User Administrator includes full user creation, deletion, and group management in addition to password resets.' },
      { q: 'What template ID identifies User Administrator?', a: 'Its built-in Microsoft Entra template ID is fe930be7-5e62-47db-91af-98c3a49a38b1.' }
    ]
  },
  {
    slug: 'entra-role-security-admin-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Security Administrator Policy Abuse Hunt',
    title: 'Security Administrator Forensics and Defensive Policy Change Auditing',
    description: 'Monitor Microsoft Entra Security Administrator changes to alerts, risk policies, and defender settings to spot weakened visibility or silent exclusions.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Security Administrator policy audit Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006', 'AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Security Administrator (template ID 194ae4cb-b126-40b2-bd5b-6091b380977d) reads security reports and configures security policies across Microsoft Entra ID and Microsoft Defender workloads. Forensic teams audit alert suppressions, indicator exclusions, bulk incident closures, and Defender policy modifications to confirm defensive controls remain intact and properly enforced.',
    intro: [
      'Security Administrator enables SOC engineers to manage incidents, Defender policies, Identity Protection workflows, and security configurations without holding Global Administrator. However, write access over defensive controls means unauthorized changes can mute alerts or weaken enforcement across endpoints and identities.',
      'Auditing emphasizes verifying policy changes, bulk alert closures, and exclusion list additions against peer-reviewed security engineering tickets.'
    ],
    deepDive: [
      'Across Entra `AuditLogs` and Microsoft Defender audit telemetry, focus on modifications to risk policies, tenant allow/block lists, alert suppression rules, and automated investigation toggles. Always preserve audit history in an independent immutable SIEM workspace with separate access controls.'
    ],
    scenario: [
      'An independent SIEM alert detects an exclusion entry and bulk closure of 18 high-severity incidents executed by `sec.engineer@contoso-demo.invalid` from `198.51.100.101`. The SOC lead verifies the engineer was off shift, revokes the active session, re-opens the closed incidents, and restores the prior policy baseline.'
    ],
    fieldTable: [
      ['OperationName', 'Policy edit, alert suppression, or exclusion list update', 'Security control disabled or broad exclusion added'],
      ['Category', 'Audit log grouping such as Policy or Defender', 'Unexpected security setting edit outside change window'],
      ['InitiatedBy.user.userPrincipalName', 'Security Administrator making the modification', 'Unapproved account modifying SOC controls'],
      ['ModifiedProperties', 'Old and new security policy settings', 'Risk remediation shifted from enforce to report-only'],
      ['Result', 'Service response for the policy operation', 'Succeeded weakening change without paired RFC']
    ],
    comparisonTitle: 'Security Operations: Normal vs. Control Degradation',
    comparisonHeaders: ['Control Area', 'Expected Maintenance', 'Degradation Signal'],
    comparisonRows: [
      ['Alert Triage', 'Individual closures with documented verdict', 'Bulk closure of active alerts with blank comments'],
      ['Allow / Exclusion Lists', 'Time-bounded vendor hash with approval', 'Broad wildcard folder or domain exclusion'],
      ['Risk Policies', 'Gradual rollout with peer review', 'High-risk user or sign-in policies disabled']
    ],
    jsonTitle: 'Entra AuditLogs Security Policy Update Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-10T04:55:19Z",\n  "category": "Policy",\n  "operationName": "Update risk policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "sec.engineer@contoso-demo.invalid", "ipAddress": "198.51.100.101" } },\n  "targetResources": [{ "displayName": "User Risk Policy", "modifiedProperties": [{ "displayName": "State", "oldValue": "enabled", "newValue": "disabled" }] }]\n}',
    jsonWalkthrough: [
      'Inspect `modifiedProperties` inside policy events to detect state transitions from `enabled` to `disabled` immediately.'
    ],
    commandTitle: 'Hunt Security Policy & Exclusion Modifications',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d)\n| where Category == "Policy" or OperationName has_any ("alert", "exclusion", "risk policy")\n| project TimeGenerated, Category, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'194ae4cb-b126-40b2-bd5b-6091b380977d\'"',
    commandOutputTitle: 'Sample Security Policy Audit Output',
    commandOutputSample: 'TimeGenerated        Category OperationName      Actor                              Result\n2026-12-10T04:55:19Z Policy   Update risk policy sec.engineer@contoso-demo.invalid  success',
    triageSteps: [
      'Re-enable disabled risk, identity protection, or Defender security policies immediately.',
      'Re-open bulk-closed alerts and validate every indicator added to allow or exclusion lists.',
      'Revoke sessions for the acting Security Administrator account pending investigation.',
      'Verify SIEM ingestion and forwarding permissions are isolated from the affected role.'
    ],
    verificationChecklist: [
      'Risk policies and Defender baselines confirmed restored to enforced state.',
      'Unapproved exclusions purged and re-scanned against recent telemetry.',
      'SIEM write/delete rights separated from Security Administrator role.'
    ],
    pitfalls: [
      'Alert fatigue can disguise unauthorized bulk closures; monitor resolution ratios and comment completeness per analyst rather than relying only on raw closure counts.'
    ],
    faqs: [
      { q: 'Can Security Administrator manage Microsoft Entra Conditional Access?', a: 'Historically it could manage select policies; validate exact current tenant permissions and separate Conditional Access management cleanly.' },
      { q: 'How does Security Administrator differ from Security Operator?', a: 'Security Administrator configures security policies across workloads, whereas Security Operator focuses on alert triage and containment actions.' },
      { q: 'What template ID represents Security Administrator?', a: 'Its built-in role template ID is 194ae4cb-b126-40b2-bd5b-6091b380977d.' }
    ]
  },
  {
    slug: 'entra-role-security-operator-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Security Operator Alert Suppression Audit',
    title: 'Security Operator Forensics and Alert Triage Integrity Auditing',
    description: 'Audit Microsoft Entra Security Operator permissions, alert status updates, and identity containment actions to prevent unapproved alert suppression.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Security Operator forensics Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Security Operator (template ID 5f2222b1-57c3-48ba-8ad5-d4759f1fde6f) lets Tier 1 analysts manage security events and execute scoped identity containment actions without altering tenant-wide security policies. Forensic teams audit alert resolution patterns, dismissed risk events, and off-hours triage actions to ensure genuine alerts are not suppressed silently.',
    intro: [
      'Security Operator is designed for day-to-day SOC operations—triaging alerts, updating incident statuses, and responding to suspicious user risk flags. Although it lacks full policy-write control, modifying alert states or dismissing flagged users can delay detection of active incidents.',
      'Periodic integrity checks review how frequently operators resolve incidents as false positives, whether ticket notes justify closures, and whether any dismissed risk events later correlate with account compromise.'
    ],
    deepDive: [
      'Audit monitoring tracks `Dismiss user risk`, alert classification changes, and unusual off-shift activity. Cross-referencing dismissed alerts with `SigninLogs` confirms whether remediation was validated independently before risk states were cleared.'
    ],
    scenario: [
      'A QA review discovers `soc.tier1@contoso-demo.invalid` dismissed four high-risk sign-in events from `203.0.113.27` without linked case notes or user confirmation. The SOC manager pauses the account, re-evaluates the underlying sign-ins, rotates credentials for the affected business user, and enforces mandatory closure notes.'
    ],
    fieldTable: [
      ['OperationName', 'Alert update, incident close, or risk dismissal action', 'Repeated Dismiss user risk actions without investigation'],
      ['InitiatedBy.user.userPrincipalName', 'SOC analyst updating alert status', 'Sudden spike in false-positive verdicts by one operator'],
      ['TargetResources.userPrincipalName', 'Flagged identity whose risk state changed', 'High-value executive or privileged role cleared quickly'],
      ['ResultReason', 'Notes or status metadata logged with action', 'Empty resolution notes or generic repeated justification'],
      ['ActivityDateTime', 'UTC timestamp of alert or risk disposition', 'Clusters of closures within seconds of alert creation']
    ],
    comparisonTitle: 'Alert Triage Integrity: Sound vs. Suspect',
    comparisonHeaders: ['Metric', 'Sound SOC Triage', 'Suspect Suppression'],
    comparisonRows: [
      ['Dwell Time Before Close', 'Consistent with verification steps', 'Closed within seconds of generation'],
      ['Case Documentation', 'Ticket link and evidence summary recorded', 'Blank notes or copy-pasted justification'],
      ['Risk Dismissal Follow-Up', 'Matched with verified MFA or password reset', 'Risk cleared with no accompanying remediation']
    ],
    jsonTitle: 'Entra AuditLogs Risk Dismissal Event Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-11T02:11:03Z",\n  "category": "IdentityProtection",\n  "operationName": "Dismiss user risk",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "soc.tier1@contoso-demo.invalid", "ipAddress": "203.0.113.27" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "vp.sales@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Correlate every `Dismiss user risk` action against `SigninLogs` and ticket records to verify genuine false-positive confirmation.'
    ],
    commandTitle: 'Audit Security Operator Risk Dismissals & Closures',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("Dismiss user risk", "Confirm user safe", "Update alert")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'5f2222b1-57c3-48ba-8ad5-d4759f1fde6f\'"',
    commandOutputTitle: 'Sample Risk Dismissal Output',
    commandOutputSample: 'TimeGenerated        OperationName     Actor                             Target\n2026-12-11T02:11:03Z Dismiss user risk soc.tier1@contoso-demo.invalid  vp.sales@contoso-demo.invalid',
    triageSteps: [
      'Review all alerts and user-risk dismissals processed by the suspect Security Operator account.',
      'Re-open unverified high-severity incidents and confirm affected accounts are safe via out-of-band checks.',
      'Verify source IP and sign-in history of the operator account for session compromise indicators.',
      'Implement peer-review checks for high-risk executive or admin risk dismissals.'
    ],
    verificationChecklist: [
      'Unverified risk dismissals re-evaluated and escalated where needed.',
      'Mandatory closure documentation verified in SOC workflow playbooks.',
      'Operator sign-in hygiene reviewed against Conditional Access policy.'
    ],
    pitfalls: [
      'Treating Security Operator as purely read-only misses its authority to dismiss risk detections and alter alert statuses during active incidents.'
    ],
    faqs: [
      { q: 'Can Security Operator change tenant Conditional Access rules?', a: 'No, it cannot edit Conditional Access or broad directory security policies.' },
      { q: 'Why audit dismissed user risk events?', a: 'Clearing user risk removes automated protection triggers, potentially allowing an affected session to keep authenticating cleanly.' },
      { q: 'What template ID identifies Security Operator?', a: 'The built-in template ID is 5f2222b1-57c3-48ba-8ad5-d4759f1fde6f.' }
    ]
  },
  {
    slug: 'entra-role-security-reader-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Security Reader Recon Exposure Guide',
    title: 'Security Reader Forensics and Defensive Reconnaissance Exposure Audit',
    description: 'Assess Security Reader visibility exposure across Microsoft Entra ID, Defender reports, and audit logs to minimize unnecessary read-only access.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Security Reader reconnaissance risk',
    mitreId: 'TA0007 / T1087',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Security Reader (template ID 5d6b6bb7-de71-4623-b4af-96380a352509) grants broad read-only access to security reports, alerts, identity risk detections, and security posture recommendations across Microsoft 365. Although it cannot modify settings, auditing limits unnecessary assignments so sensitive defensive gaps, alert thresholds, and user risk data stay restricted to authorized personnel.',
    intro: [
      'Organizations commonly grant Security Reader generously to auditors, vendors, and junior staff because read-only roles appear harmless. Yet security dashboards expose sensitive operational context, including active alerts, unpatched device summaries, policy gaps, and risky user lists.',
      'Periodic reviews verify that every Security Reader holder has a current business justification, strong Conditional Access enforcement, and clean sign-in behavior free from anomalous bulk API queries.'
    ],
    deepDive: [
      'Because read operations rarely populate directory modification logs, monitoring focuses on role assignment lifecycle, Microsoft Graph read bursts, and sign-in context for accounts holding Security Reader—especially external guest or vendor accounts.'
    ],
    scenario: [
      'During an access review, analysts notice a former audit consultant account, `audit.ext@contoso-demo.invalid`, retained standing Security Reader access from `192.0.2.144` two months past contract completion. Security removes the role, revokes refresh tokens, and schedules automatic PIM expiration for future vendor reviews.'
    ],
    fieldTable: [
      ['UserPrincipalName', 'Account assigned Security Reader visibility', 'External guest or expired contractor still assigned'],
      ['ClientAppUsed / AppDisplayName', 'Portal or API client querying security telemetry', 'Automated script pulling reports outside approved tool'],
      ['IPAddress', 'Network origin of security dashboard access', 'Unrecognized geographic region or hosting provider'],
      ['ConditionalAccessStatus', 'Enforcement state of sign-in protection', 'Legacy or unenforced MFA on read-only role holder'],
      ['AssignmentType', 'Permanent versus PIM-eligible assignment', 'Standing access kept past audit project deadline']
    ],
    comparisonTitle: 'Read-Only Governance: Managed vs. Over-Exposed',
    comparisonHeaders: ['Factor', 'Managed Access', 'Over-Exposed Access'],
    comparisonRows: [
      ['Assignment Duration', 'Time-bound PIM or expiring audit package', 'Indefinite permanent assignment'],
      ['Principal Type', 'Internal vetted staff or named vendor account', 'Shared team login or dormant guest identity'],
      ['Network Controls', 'Managed device + MFA Conditional Access', 'Unrestricted access from unmanaged browser']
    ],
    jsonTitle: 'Entra SigninLogs Security Reader Access Sample',
    jsonSample: '{\n  "createdDateTime": "2026-12-11T16:04:11Z",\n  "userPrincipalName": "audit.ext@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Defender Portal",\n  "ipAddress": "192.0.2.144",\n  "conditionalAccessStatus": "success"\n}',
    jsonWalkthrough: [
      'Review `appDisplayName` and `ipAddress` across Security Reader holders to identify inactive vendor accounts or unusual portal access locations.'
    ],
    commandTitle: 'Inventory Security Reader Assignments & Sign-Ins',
    commandSample: '// Sentinel KQL\nSigninLogs\n| where TimeGenerated > ago(30d)\n| where AppDisplayName has_any ("Defender", "Microsoft Entra", "Graph")\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, ResultType\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'5d6b6bb7-de71-4623-b4af-96380a352509\'"',
    commandOutputTitle: 'Sample Security Reader Assignment Check',
    commandOutputSample: 'PrincipalId                          RoleDefinitionId\n9f12c0ab-1122-4455-8899-aabbccddeeff 5d6b6bb7-de71-4623-b4af-96380a352509',
    triageSteps: [
      'Export every active and eligible Security Reader assignment and verify business justification with managers.',
      'Remove expired consultants, dormant accounts, and unused shared identities from the role.',
      'Inspect recent `SigninLogs` for anomalous locations or programmatic client access among remaining holders.',
      'Require MFA and compliant devices via Conditional Access for read-only security roles.'
    ],
    verificationChecklist: [
      'Vendor and external auditor assignments scoped with expiry dates.',
      'MFA enforced across all Security Reader principals.',
      'Quarterly access review task confirmed active.'
    ],
    pitfalls: [
      'Read-only roles produce fewer `AuditLogs` alerts than write roles, so stale consultant access easily goes unnoticed unless recurring access reviews run automatically.'
    ],
    faqs: [
      { q: 'Can Security Reader export raw user passwords or mailbox contents?', a: 'No, it reads security alerts, posture data, and logs, not mailbox bodies or stored secrets.' },
      { q: 'Why protect Security Reader with MFA?', a: 'Security alerts and posture dashboards reveal active defensive blind spots and sensitive user risk context.' },
      { q: 'What template ID identifies Security Reader?', a: 'Its built-in Microsoft Entra template ID is 5d6b6bb7-de71-4623-b4af-96380a352509.' }
    ]
  },
  {
    slug: 'entra-role-global-reader-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Global Reader Over-Privilege Risk Audit',
    title: 'Global Reader Forensics and Tenant-Wide Visibility Risk Auditing',
    description: 'Audit Microsoft Entra Global Reader assignments, sign-ins, and broad configuration visibility to reduce over-privilege across M365 governance teams.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Global Reader over-privilege audit',
    mitreId: 'TA0007 / T1087',
    relatedRules: ['AV-009', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Global Reader (template ID f2ef992c-3afb-46b9-b7cf-a126ee74c451) can read nearly everything a Global Administrator can view across Microsoft Entra ID and Microsoft 365 without modifying settings. Because broad tenant visibility reveals policies, architecture, and privileged rosters, forensic reviews limit assignments and enforce strict Conditional Access controls.',
    intro: [
      'Global Reader is Microsoft’s recommended replacement for standing Global Administrator access during diagnostics, compliance reviews, and executive reporting. While read-only status prevents direct tampering, exposing every configuration blade across Entra, Exchange, SharePoint, Intune, and Defender still carries material confidentiality risk.',
      'Auditing ensures Global Reader is not handed out permanently as a convenience role, checks whether narrower roles such as Reports Reader suffice, and validates strong sign-in protection for every holder.'
    ],
    deepDive: [
      'Because Global Reader covers tenant-wide Conditional Access policies, directory structures, administrative units, and workload settings, treat it as a sensitive visibility role inside Conditional Access targeting rather than an ordinary standard-user role.'
    ],
    scenario: [
      'A governance review finds 24 standing Global Reader assignments across IT support and external reporting vendors, including `bi.vendor@contoso-demo.invalid` signing in from `198.51.100.162`. Teams replace broad standing grants with PIM-eligible access and narrower workload reader roles.'
    ],
    fieldTable: [
      ['RoleDefinitionId', 'Identifies Global Reader template GUID in assignments', 'Unexpected permanent standing assignment count'],
      ['UserPrincipalName', 'Identity holding tenant-wide read visibility', 'Guest or low-tier support account granted Global Reader'],
      ['AppDisplayName', 'Admin portal accessed during session', 'Unexpected access across unrelated admin portals'],
      ['IPAddress', 'Source network address during portal sign-in', 'Unapproved geographic or unmanaged host access'],
      ['ConditionalAccessStatus', 'Policy enforcement outcome for sign-in', 'Unprotected session lacking MFA or device check']
    ],
    comparisonTitle: 'Global Reader vs. Workload-Scoped Readers',
    comparisonHeaders: ['Role', 'Visibility Breadth', 'Preferred Use Case'],
    comparisonRows: [
      ['Global Reader', 'Tenant-wide across Entra and M365 portals', 'Short-term cross-workload troubleshooting or audit'],
      ['Security Reader', 'Security reports, posture, and alerts', 'SOC monitoring and compliance reviewers'],
      ['Reports Reader', 'Sign-in, audit, and usage telemetry', 'BI reporting and operational metrics teams']
    ],
    jsonTitle: 'Entra Role Assignment Record for Global Reader',
    jsonSample: '{\n  "principalDisplayName": "bi.vendor@contoso-demo.invalid",\n  "roleDefinitionId": "f2ef992c-3afb-46b9-b7cf-a126ee74c451",\n  "assignmentType": "Assigned",\n  "directoryScopeId": "/",\n  "createdDateTime": "2026-12-12T08:15:00Z"\n}',
    jsonWalkthrough: [
      'Standing `Assigned` status paired with external or vendor identities flags unnecessary tenant-wide read exposure immediately.'
    ],
    commandTitle: 'Audit Global Reader Assignments via Graph PowerShell',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'f2ef992c-3afb-46b9-b7cf-a126ee74c451\'" -ExpandProperty Principal\n\n// Sentinel KQL (role additions)\nAuditLogs\n| where TimeGenerated > ago(30d) and OperationName has "member to role"\n| where tostring(TargetResources) has "Global Reader"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample Global Reader Assignment Listing',
    commandOutputSample: 'Principal                         Role             AssignmentType\nbi.vendor@contoso-demo.invalid    Global Reader    Assigned',
    triageSteps: [
      'List all standing and eligible Global Reader members and verify each account’s current business need.',
      'Downgrade single-workload users to Reports Reader, Security Reader, or Message Center Reader.',
      'Move justified Global Reader assignments into PIM eligibility with expiration windows.',
      'Include Global Reader explicitly in Conditional Access policies requiring MFA and compliant devices.'
    ],
    verificationChecklist: [
      'Vendor and stale standing assignments removed or scoped down.',
      'Global Reader included in privileged Conditional Access enforcement group.',
      'Quarterly access review assigned to identity governance owners.'
    ],
    pitfalls: [
      'Some default Conditional Access templates only target write-capable admin roles; verify Global Reader is included so tenant-wide visibility cannot bypass MFA.'
    ],
    faqs: [
      { q: 'Can Global Reader modify Conditional Access policies?', a: 'No, it is strictly read-only across supported admin portals and configuration views.' },
      { q: 'When should teams use Global Reader instead of Global Administrator?', a: 'Use it for audits, troubleshooting, and architecture reviews that do not require writing changes.' },
      { q: 'What template ID identifies Global Reader?', a: 'Its built-in Microsoft Entra template ID is f2ef992c-3afb-46b9-b7cf-a126ee74c451.' }
    ]
  },
  {
    slug: 'entra-role-conditional-access-admin-audit',
    layoutVariant: 'playbook',
    seoTitle: 'Conditional Access Admin Bypass Audit',
    title: 'Conditional Access Administrator Forensics and Policy Weakening Audit',
    description: 'Detect Conditional Access Administrator policy exclusions, report-only shifts, and named location edits in Entra AuditLogs with KQL hunting queries.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Conditional Access Administrator audit',
    mitreId: 'TA0005 / T1556',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Conditional Access Administrator (template ID b1be1c3e-b65d-4f19-8427-f6fa0d97feb9) creates, modifies, and disables Conditional Access policies and named locations tenant-wide. Because policy exclusions or state downgrades immediately reduce sign-in protection across cloud apps, forensic teams alert on every policy update, deleted rule, trusted-location edit, and exclusion-group modification.',
    intro: [
      'Conditional Access acts as the primary policy enforcement engine governing MFA, compliant devices, session controls, and legacy authentication blocks in Microsoft Entra ID. Conditional Access Administrator holds direct write authority over every policy rule and named IP location.',
      'Even well-meaning troubleshooting edits—such as temporarily placing a user in an exclusion group or shifting a policy to report-only mode—create measurable exposure if left unmonitored or executed outside approved maintenance.'
    ],
    deepDive: [
      'Track `Update conditional access policy`, `Delete conditional access policy`, and `Update named location` inside `AuditLogs`. Inspect `modifiedProperties` JSON diffs closely to catch subtle additions under `excludeUsers`, `excludeGroups`, or trusted country lists alongside top-level state flips.'
    ],
    scenario: [
      'Monitoring catches an `Update conditional access policy` event performed by `ca.ops@contoso-demo.invalid` from `203.0.113.82` adding `finance.vp@contoso-demo.invalid` to an MFA exclusion list. Analysts confirm no exception ticket exists, remove the exclusion immediately, revoke active sessions, and review subsequent sign-ins.'
    ],
    fieldTable: [
      ['OperationName', 'Create, update, or delete Conditional Access policy', 'Policy disabled or moved to report-only mode'],
      ['ModifiedProperties.oldValue/newValue', 'Before/after JSON snapshot of policy rules', 'New entry inside excludeUsers, excludeGroups, or locations'],
      ['TargetResources.displayName', 'Name of modified policy or named location', 'Core MFA, legacy auth block, or admin policy edited'],
      ['InitiatedBy.user.userPrincipalName', 'Administrator editing policy enforcement', 'Account outside approved IAM change schedule'],
      ['Result', 'Service outcome of the policy mutation', 'Success logged without corresponding change record']
    ],
    comparisonTitle: 'Conditional Access Policy State Comparison',
    comparisonHeaders: ['Attribute', 'Hardened Enforcement', 'Weakening Indicator'],
    comparisonRows: [
      ['Policy State', 'Enabled across baseline user groups', 'Flipped to disabled or enabledForReportingButNotEnforced'],
      ['Exclusion Lists', 'Strictly break-glass accounts only', 'Regular employees, guests, or broad groups added'],
      ['Named Locations', 'Verified static corporate egress CIDRs', 'Unfamiliar hosting CIDR marked as trusted']
    ],
    jsonTitle: 'Entra AuditLogs Conditional Access Policy Diff Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-12T19:42:50Z",\n  "category": "Policy",\n  "operationName": "Update conditional access policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ca.ops@contoso-demo.invalid", "ipAddress": "203.0.113.82" } },\n  "targetResources": [{ "displayName": "CA01-Require-MFA-All-Users", "modifiedProperties": [{ "displayName": "ConditionalAccessPolicy", "newValue": "{\\"state\\":\\"enabledForReportingButNotEnforced\\"}" }] }]\n}',
    jsonWalkthrough: [
      'Parsing the `newValue` JSON inside `modifiedProperties` catches both policy-state downgrades and quiet additions to exclusion arrays.'
    ],
    commandTitle: 'Hunt Conditional Access & Named Location Changes',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("conditional access policy", "named location")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State, Id',
    commandOutputTitle: 'Sample Conditional Access Inventory Output',
    commandOutputSample: 'DisplayName                  State\nCA01-Require-MFA-All-Users   enabledForReportingButNotEnforced',
    triageSteps: [
      'Diff the modified Conditional Access policy or named location against your version-controlled policy baseline.',
      'Restore enforced state and remove any unapproved user, group, app, or location exclusions.',
      'Audit `SigninLogs` for authentications that succeeded while the weakened rule was active.',
      'Move policy changes into automated infrastructure-as-code review rather than ad-hoc portal edits.'
    ],
    verificationChecklist: [
      'Baseline enforcement state restored across all core policies.',
      'Exclusion groups restricted strictly to emergency access accounts.',
      'Policy backup export updated and stored outside tenant portal.'
    ],
    pitfalls: [
      'Adding a member to an existing excluded security group relaxes Conditional Access without emitting an `Update conditional access policy` event; monitor exclusion group membership changes directly.'
    ],
    faqs: [
      { q: 'Should exclusion group membership be monitored alongside CA policies?', a: 'Yes, modifying a group referenced inside `excludeGroups` effectively bypasses the policy without changing policy JSON.' },
      { q: 'Does report-only mode enforce MFA?', a: 'No, `enabledForReportingButNotEnforced` only logs what would happen while letting sessions proceed.' },
      { q: 'What template ID identifies Conditional Access Administrator?', a: 'Its built-in role template ID is b1be1c3e-b65d-4f19-8427-f6fa0d97feb9.' }
    ]
  },
  {
    slug: 'entra-role-hybrid-identity-admin-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Hybrid Identity Admin Sync Security',
    title: 'Hybrid Identity Administrator Forensics and Sync Configuration Audit',
    description: 'Audit Microsoft Entra Hybrid Identity Administrator role grants, Entra Connect sync changes, and federation trust settings to safeguard hybrid identity.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Hybrid Identity Administrator forensics',
    mitreId: 'TA0004 / T1484',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Hybrid Identity Administrator (template ID 8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2) manages on-premises directory synchronization, Microsoft Entra Connect, cloud provisioning, and federation settings. Because sync and federation bridges connect Active Directory trust directly into the cloud, defenders treat this role as Tier 0 and monitor connector registrations, domain federation changes, and pass-through authentication settings.',
    intro: [
      'In hybrid enterprises, identity trust flows across Microsoft Entra Connect or federation servers bridging on-premises Active Directory and Microsoft Entra ID. Hybrid Identity Administrator controls those integration endpoints, making its configuration critical to cloud tenant integrity.',
      'Security monitoring pairs directory audit events on federation and sync changes with host-level hardening on synchronization servers so neither the cloud role nor its backing agent becomes an unmonitored trust pivot.'
    ],
    deepDive: [
      'Inspect `AuditLogs` for changes to domain federation settings, password hash sync toggles, agent registrations, and directory synchronization enablement. Any unexpected switch from managed authentication to federated authentication warrants urgent Tier 0 review.'
    ],
    scenario: [
      'Monitoring flags a `Set domain authentication` update and new provisioning agent registration under `sync.admin@contoso-demo.invalid` from `192.0.2.177`. Analysts verify no server migration is scheduled, engage on-premises AD and cloud IR leads, suspend the unapproved agent registration, and audit domain trust configurations.'
    ],
    fieldTable: [
      ['OperationName', 'Federation, sync toggle, or provisioning agent event', 'Unexpected domain auth switch or extra sync agent'],
      ['TargetResources.displayName', 'Verified domain or sync connector name', 'Primary corporate domain authentication changed'],
      ['ModifiedProperties', 'Captures issuer URI, federation flag, or sync status', 'Unrecognized external federation metadata endpoint'],
      ['InitiatedBy.user.userPrincipalName', 'Admin executing hybrid identity configuration', 'Standing account outside Tier 0 identity team'],
      ['Category', 'DirectoryManagement or Core Directory category', 'Hybrid configuration change outside maintenance']
    ],
    comparisonTitle: 'Hybrid Sync Governance: Hardened vs. At-Risk',
    comparisonHeaders: ['Control', 'Hardened Hybrid Posture', 'At-Risk Indicator'],
    comparisonRows: [
      ['Domain Auth Type', 'Consistent managed or vetted federation', 'Unplanned transition to unknown federation URI'],
      ['Sync Agents', 'Only documented Tier 0 servers registered', 'Unexpected extra cloud sync or PTA agent added'],
      ['Role Scope', 'PIM-eligible with dual approval', 'Permanent standing assignment to daily IT account']
    ],
    jsonTitle: 'Entra AuditLogs Domain Authentication Change Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-13T07:19:02Z",\n  "category": "DirectoryManagement",\n  "operationName": "Set domain authentication",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "sync.admin@contoso-demo.invalid", "ipAddress": "192.0.2.177" } },\n  "targetResources": [{ "displayName": "contoso-demo.invalid", "modifiedProperties": [{ "displayName": "AuthenticationType", "oldValue": "Managed", "newValue": "Federated" }] }]\n}',
    jsonWalkthrough: [
      'A transition from `Managed` to `Federated` authentication on a primary verified domain always justifies immediate verification with identity architecture owners.'
    ],
    commandTitle: 'Audit Hybrid Sync & Federation Changes',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("Set domain authentication", "Set federation settings", "Directory synchronization", "agent")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgDomain | Select-Object Id, AuthenticationType, IsDefault',
    commandOutputTitle: 'Sample Domain Authentication Output',
    commandOutputSample: 'Id                    AuthenticationType IsDefault\ncontoso-demo.invalid  Managed            True',
    triageSteps: [
      'Verify domain authentication types and registered sync/federation agents against your Tier 0 CMDB.',
      'Remove unapproved provisioning agents or restore verified federation metadata immediately.',
      'Audit on-premises synchronization servers and service accounts linked to the hybrid role.',
      'Restrict Hybrid Identity Administrator strictly to PIM-eligible Tier 0 accounts.'
    ],
    verificationChecklist: [
      'Domain authentication modes confirmed accurate across all verified domains.',
      'Registered Entra Connect and cloud sync agents reconciled with asset inventory.',
      'Alerts verified active for all domain federation and sync state mutations.'
    ],
    pitfalls: [
      'Sync server compromise on-premises can impact cloud identity without generating interactive human `SigninLogs`; monitor both cloud role telemetry and host-level server security.'
    ],
    faqs: [
      { q: 'Why is Hybrid Identity Administrator considered Tier 0?', a: 'It manages federation and synchronization settings that directly determine how identities authenticate into Microsoft Entra ID.' },
      { q: 'What event indicates a domain authentication change?', a: '`Set domain authentication` and `Set federation settings` record changes in Entra `AuditLogs`.' },
      { q: 'What template ID identifies Hybrid Identity Administrator?', a: 'Its built-in Microsoft Entra role template ID is 8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2.' }
    ]
  },
  {
    slug: 'entra-role-cloud-device-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Cloud Device Admin Join Risk Audit',
    title: 'Cloud Device Administrator Forensics and Device Trust Auditing',
    description: 'Audit Microsoft Entra Cloud Device Administrator activity, device deletions, and BitLocker key views to safeguard device trust and Conditional Access.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Cloud Device Administrator forensics',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Cloud Device Administrator (template ID 7698a772-787b-4ac8-901f-60d6b08affd2) manages devices in Microsoft Entra ID, including enabling, disabling, deleting objects, and reading BitLocker recovery keys. Because device compliance and join state gate Conditional Access policies, defenders monitor unauthorized device modifications, bulk deletions, and unusual BitLocker key reads in AuditLogs.',
    intro: [
      'Organizations rely on Microsoft Entra device records to enforce compliant-device Conditional Access rules and manage workstation recovery. Cloud Device Administrator provides centralized device object control without full Intune or Global Administrator rights.',
      'Forensic reviews focus on two operational risks: unauthorized disabling or deletion of endpoints causing disruption, and unapproved retrieval of BitLocker recovery keys protecting sensitive laptops.'
    ],
    deepDive: [
      'Inspect `DeviceManagement` entries in `AuditLogs` for `Read BitLocker key`, `Delete device`, and `Disable device`. Reviewing recovery key access against active helpdesk tickets validates whether support personnel only viewed keys for legitimate lockouts.'
    ],
    scenario: [
      'An audit report highlights 14 `Read BitLocker key` operations executed by `device.desk@contoso-demo.invalid` from `198.51.100.140` during a single evening with no matching service requests. Analysts disable the account pending review, assess physical exposure risk for the queried devices, and evaluate key rotation procedures.'
    ],
    fieldTable: [
      ['OperationName', 'Read BitLocker key, Delete device, or Disable device', 'Unexpected burst of recovery key views or deletions'],
      ['TargetResources.displayName', 'Hostname or device identifier impacted', 'Executive or finance laptops accessed repeatedly'],
      ['InitiatedBy.user.userPrincipalName', 'Operator managing device object', 'Low-volume support account suddenly querying dozens'],
      ['Result', 'Outcome of the device action or key read', 'Succeeded BitLocker read without ticket reference'],
      ['ActivityDateTime', 'Timestamp of device operation in UTC', 'After-hours activity outside shift schedules']
    ],
    comparisonTitle: 'Device Admin Operations: Normal vs. Anomalous',
    comparisonHeaders: ['Action', 'Expected Support Pattern', 'Anomalous Indicator'],
    comparisonRows: [
      ['BitLocker Recovery Read', 'Single device tied to verified lockout ticket', 'Bulk reads across laptops without tickets'],
      ['Device Deletion', 'Scheduled stale-device cleanup job', 'Active production workstations removed mid-day'],
      ['Device State Change', 'Lost/stolen quarantine workflow', 'Healthy executive devices disabled unexpectedly']
    ],
    jsonTitle: 'Entra AuditLogs BitLocker Recovery Key Read Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-13T21:14:07Z",\n  "category": "Device",\n  "operationName": "Read BitLocker key",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "device.desk@contoso-demo.invalid", "ipAddress": "198.51.100.140" } },\n  "targetResources": [{ "type": "Device", "displayName": "FIN-LAPTOP-042" }]\n}',
    jsonWalkthrough: [
      'Tracking `Read BitLocker key` volume by actor highlights abnormal recovery-key harvesting before physical or forensic impact occurs.'
    ],
    commandTitle: 'Hunt Device Deletions & BitLocker Key Views',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in ("Read BitLocker key", "Delete device", "Disable device")\n| summarize Count=count(), Devices=make_set(TargetResources[0].displayName, 10) by Actor=tostring(InitiatedBy.user.userPrincipalName), OperationName\n| where Count >= 3\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'7698a772-787b-4ac8-901f-60d6b08affd2\'"',
    commandOutputTitle: 'Sample Device Admin Audit Summary',
    commandOutputSample: 'Actor                             OperationName       Count\ndevice.desk@contoso-demo.invalid  Read BitLocker key  14',
    triageSteps: [
      'Validate every flagged BitLocker key read or device deletion against verified support tickets.',
      'Rotate BitLocker recovery keys on laptops whose keys were viewed without authorization.',
      'Re-enable erroneously disabled active devices and confirm compliance check-in status.',
      'Scope device recovery duties using Intune RBAC or PIM-eligible Cloud Device Administrator.'
    ],
    verificationChecklist: [
      'Impacted device recovery keys queued for rotation via MDM.',
      'Authorized active workstation list reconciled against deleted device logs.',
      'Alerting verified for bulk `Read BitLocker key` events.'
    ],
    pitfalls: [
      'Users with local recovery-key backup workflows may trigger isolated legitimate reads; group alerting over rolling windows reduces false positives while catching bulk access.'
    ],
    faqs: [
      { q: 'Can Cloud Device Administrator push scripts to endpoints?', a: 'No, script deployment requires Intune Administrator or scoped Intune RBAC permissions.' },
      { q: 'Why monitor BitLocker recovery key reads?', a: 'Unauthorized key access weakens full-disk encryption protection for lost, stolen, or shared devices.' },
      { q: 'What template ID identifies Cloud Device Administrator?', a: 'Its built-in role template ID is 7698a772-787b-4ac8-901f-60d6b08affd2.' }
    ]
  },
  {
    slug: 'entra-role-intune-administrator-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Intune Administrator Script Audit Guide',
    title: 'Intune Administrator Forensics and Endpoint Management Policy Auditing',
    description: 'Audit Intune Administrator compliance policies, script deployments, and device wipe actions to protect managed endpoints from unauthorized changes.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Intune Administrator forensics audit',
    mitreId: 'TA0002 / T1059',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '8 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Intune Administrator (template ID 3a2c62db-5318-420d-8d74-23affee5d9d5) manages all aspects of Microsoft Intune, including device compliance policies, remote actions, application packages, and management scripts. Forensic teams audit script assignments, compliance rule relaxations, and remote wipe triggers to ensure corporate endpoint management stays tightly governed.',
    intro: [
      'Microsoft Intune operates as the cloud control plane for corporate laptops and mobile devices, executing configuration profiles, applications, and remediation scripts with elevated endpoint privileges. Intune Administrator therefore holds fleet-wide operational reach that demands Tier 0 governance hygiene.',
      'Investigation concentrates on verifying script deployments, application additions, compliance baseline adjustments, and remote wipe requests against peer-reviewed endpoint engineering records.'
    ],
    deepDive: [
      'Review `IntuneAuditLogs` inside Log Analytics (or Intune Tenant Administration Audit logs) separately from standard Entra `AuditLogs`. High-signal operations include creating or assigning management scripts, modifying device compliance policies, and invoking bulk retire or wipe actions.'
    ],
    scenario: [
      'An alert reports a new PowerShell management script assigned to an all-devices group by `endpoint.mgr@contoso-demo.invalid` from `203.0.113.95` outside deployment windows. Responders remove the script assignment, confirm no unauthorized script packages remain staged, review `IntuneAuditLogs` for device compliance edits, and quarantine affected endpoints pending verification.'
    ],
    fieldTable: [
      ['OperationName', 'Create/Assign script, update compliance, or remote wipe', 'Script assigned broadly outside change window'],
      ['Identity', 'Intune Administrator initiating endpoint action', 'Unexpected operator or off-hours session'],
      ['TargetDisplayNames', 'Name of policy, script package, or device group', 'All Devices target group used without pilot phase'],
      ['Result', 'Service outcome of Intune management operation', 'Succeeded high-impact action without RFC ticket'],
      ['AuditDateTime', 'UTC timestamp logged by Intune service', 'Cluster of script and compliance edits in sequence']
    ],
    comparisonTitle: 'Intune Endpoint Governance: Safe vs. Risky',
    comparisonHeaders: ['Workflow', 'Safe Release Practice', 'High-Risk Indicator'],
    comparisonRows: [
      ['Script Deployment', 'Peer-reviewed package deployed to pilot ring', 'Unreviewed script pushed directly to all devices'],
      ['Compliance Rules', 'Encryption, OS version, and Defender enforced', 'Compliance checks disabled for managed fleet'],
      ['Remote Wipe', 'Single device linked to HR/lost-device ticket', 'Multiple active endpoints queued for wipe']
    ],
    jsonTitle: 'IntuneAuditLogs Script Assignment Event Sample',
    jsonSample: '{\n  "auditDateTime": "2026-12-14T01:33:18Z",\n  "category": "DeviceConfiguration",\n  "operationName": "Assign DeviceManagementScript",\n  "result": "Success",\n  "actor": "endpoint.mgr@contoso-demo.invalid",\n  "targetDisplayNames": ["All-Corporate-Devices"],\n  "sourceIp": "203.0.113.95"\n}',
    jsonWalkthrough: [
      'Check `targetDisplayNames` and `operationName` together to prioritize fleet-wide script assignments and compliance policy changes ahead of routine single-device edits.'
    ],
    commandTitle: 'Audit Intune Script, Compliance & Wipe Actions',
    commandSample: '// Sentinel / Log Analytics KQL\nIntuneAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any ("Script", "wipe", "retire", "Compliance")\n| project TimeGenerated, OperationName, Identity, Targets, Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'3a2c62db-5318-420d-8d74-23affee5d9d5\'"',
    commandOutputTitle: 'Sample Intune Audit Output',
    commandOutputSample: 'TimeGenerated        OperationName                 Identity                           Result\n2026-12-14T01:33:18Z Assign DeviceManagementScript endpoint.mgr@contoso-demo.invalid  Success',
    triageSteps: [
      'Remove unapproved script, app, or configuration assignments immediately to stop endpoint check-in execution.',
      'Export 14 days of `IntuneAuditLogs` to identify any modified compliance baselines or queued wipes.',
      'Validate active endpoint state using Defender telemetry on devices that checked in during the window.',
      'Require Intune multi-admin approval for scripts, apps, and remote wipe operations.'
    ],
    verificationChecklist: [
      'Unapproved script assignments deleted and pilot-ring gating restored.',
      'Multi-admin approval enabled for high-impact Intune actions.',
      'Compliance policies reconciled with documented endpoint security baseline.'
    ],
    pitfalls: [
      'Entra `AuditLogs` alone does not capture Intune script assignments or compliance edits; ensure diagnostic settings forward `IntuneAuditLogs` directly to your SIEM.'
    ],
    faqs: [
      { q: 'How can teams reduce Intune Administrator blast radius?', a: 'Enable Intune Multi-Admin Approval for scripts, apps, and wipe actions, and route admins through PIM eligibility.' },
      { q: 'Where are Intune configuration edits logged?', a: 'They appear in Intune Tenant Administration Audit logs and Log Analytics table `IntuneAuditLogs`.' },
      { q: 'What template ID identifies Intune Administrator?', a: 'The built-in template ID is 3a2c62db-5318-420d-8d74-23affee5d9d5.' }
    ]
  },
  {
    slug: 'entra-role-billing-administrator-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Billing Administrator Subscription Audit',
    title: 'Billing Administrator Forensics and Subscription Governance Auditing',
    description: 'Audit Microsoft Entra Billing Administrator assignments, subscription changes, and payment updates to detect unauthorized purchases or service disruption.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Billing Administrator forensics audit',
    mitreId: 'TA0040 / T1496',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Billing Administrator (template ID b0f54661-2d74-4c50-afa3-1ec803f12efe) manages Microsoft 365 subscriptions, purchases, payment methods, invoices, and support requests. Forensic teams monitor this role closely to prevent unauthorized license cancellations causing service outages, fraudulent Azure or M365 purchases, and billing contact redirection targeting corporate finance teams.',
    intro: [
      'Billing Administrator is frequently grouped with finance operations rather than core security, yet it directly controls active cloud subscriptions and invoice routing. Compromised billing access can cancel critical security add-ons, create unexpected cloud spend, or change official billing addresses.',
      'Governance practices restrict standing assignments to verified finance leads, require MFA, and reconcile subscription changes against procurement purchase orders.'
    ],
    deepDive: [
      'Monitor `AuditLogs` and Microsoft 365 admin center billing notifications for subscription status changes, support ticket openings, and license quantity edits. Pair license decreases closely with security feature monitoring to verify Defender or Entra ID P2 capacities remain intact.'
    ],
    scenario: [
      'Procurement alerts on an unapproved purchase order and modified invoice contact performed by `finance.bill@contoso-demo.invalid` from `192.0.2.203`. Security revokes the session, contacts Microsoft support to reverse unauthorized changes, restores verified billing contacts, and verifies no security add-on subscriptions were canceled.'
    ],
    fieldTable: [
      ['OperationName', 'Subscription purchase, cancellation, or billing update', 'Unapproved subscription cancel or new purchase'],
      ['InitiatedBy.user.userPrincipalName', 'Billing Administrator performing the action', 'Account outside approved finance approver list'],
      ['TargetResources.displayName', 'Subscription SKU or billing profile changed', 'Security add-on or core M365 suite modified'],
      ['ModifiedProperties', 'Old and new contact email or license count', 'Invoice email switched to external domain'],
      ['ClientIP', 'Source network address of billing portal session', 'Unfamiliar hosting IP or non-corporate geography']
    ],
    comparisonTitle: 'Billing Activity: Routine Finance vs. Anomaly',
    comparisonHeaders: ['Event', 'Routine Finance Cycle', 'Anomalous Indicator'],
    comparisonRows: [
      ['License Purchases', 'Matched PO and scheduled true-up', 'Large unbudgeted order placed off-hours'],
      ['Billing Contacts', 'Corporate AP distribution alias', 'Changed to external personal webmail domain'],
      ['Subscription Status', 'Planned renewal or retired test SKU', 'Core security or Exchange SKU suspended']
    ],
    jsonTitle: 'Entra AuditLogs Billing Profile Update Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-14T13:20:41Z",\n  "category": "Billing",\n  "operationName": "Update billing contact",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "finance.bill@contoso-demo.invalid", "ipAddress": "192.0.2.203" } },\n  "targetResources": [{ "displayName": "Primary Billing Account" }]\n}',
    jsonWalkthrough: [
      'Monitor billing contact updates alongside license changes to catch invoice redirection or unauthorized cancellations quickly.'
    ],
    commandTitle: 'Audit Billing Admin Assignments & Subscription Changes',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'b0f54661-2d74-4c50-afa3-1ec803f12efe\'"\nGet-MgSubscribedSku | Select-Object SkuPartNumber, ConsumedUnits, CapabilityStatus\n\n// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and (Category has "Billing" or OperationName has_any ("license", "subscription"))\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Subscribed SKU Verification Output',
    commandOutputSample: 'SkuPartNumber   ConsumedUnits CapabilityStatus\nSPE_E5          1420          Enabled',
    triageSteps: [
      'Verify recent purchases, cancellations, and invoice contact updates against approved PO records.',
      'Confirm `CapabilityStatus` remains `Enabled` across core productivity and security SKUs.',
      'Revoke compromised sessions and restore verified corporate billing contact aliases.',
      'Coordinate with Microsoft billing support to halt or dispute unauthorized transactions.'
    ],
    verificationChecklist: [
      'Core security and M365 subscriptions confirmed active and correctly licensed.',
      'Billing contact emails verified under corporate domain control.',
      'Finance role assignments protected by Conditional Access MFA.'
    ],
    pitfalls: [
      'Billing Administrators do not count as security admins in informal reviews, so they are occasionally excluded from privileged MFA enforcement policies by mistake.'
    ],
    faqs: [
      { q: 'Can Billing Administrator cancel Microsoft Defender licenses?', a: 'Yes, subscription management lets it modify or cancel active SKUs, impacting licensed security features.' },
      { q: 'Does Billing Administrator grant access to emails or SharePoint files?', a: 'No, it is scoped to billing, invoices, purchases, and support requests rather than user content.' },
      { q: 'What template ID identifies Billing Administrator?', a: 'Its built-in Microsoft Entra role template ID is b0f54661-2d74-4c50-afa3-1ec803f12efe.' }
    ]
  },
  {
    slug: 'entra-role-helpdesk-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Helpdesk Admin Password Reset Audit',
    title: 'Helpdesk Administrator Forensics and Password Reset Abuse Hunting',
    description: 'Monitor Microsoft Entra Helpdesk Administrator password resets, support requests, and MFA-paired sign-ins to catch unauthorized support actions.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Helpdesk Administrator forensics audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Helpdesk Administrator (template ID 729827e3-9c14-49f7-bb1b-9608f156bbb8) resets passwords for non-administrators and Helpdesk Administrators, manages service requests, and monitors service health. Forensic teams audit password reset frequency, target sensitivity, and off-hours support activity to detect unverified resets or social engineering against tier-one support desks.',
    intro: [
      'Helpdesk Administrator is frequently the broadest standing role across IT support teams. Although it cannot reset Global Administrators or delete MFA registrations directly, resetting passwords for sensitive non-admin staff or accounts missing strong MFA still introduces takeover risk.',
      'Defenders combine reset logs with ITSM ticket correlation and Administrative Unit scoping so tier-one operators only support assigned populations under clear audit visibility.'
    ],
    deepDive: [
      'Track `Reset user password` events under `UserManagement` in `AuditLogs`, grouping by actor and joining against target job titles or departments. Unusual bursts targeting executives, payroll, or recently hired staff deserve immediate callback validation.'
    ],
    scenario: [
      'A SOC query flags `tier1.desk@contoso-demo.invalid` resetting passwords for five remote sales users from `198.51.100.190` during a Sunday evening with zero open tickets. Analysts freeze the helpdesk account, rotate passwords on the five impacted users, check MFA prompt failures in `SigninLogs`, and confirm no unauthorized sessions succeeded.'
    ],
    fieldTable: [
      ['OperationName', 'Reset user password action in AuditLogs', 'Burst of resets outside shift hours'],
      ['InitiatedBy.user.userPrincipalName', 'Support agent issuing the reset', 'Agent resetting accounts outside assigned region'],
      ['TargetResources.userPrincipalName', 'End-user account whose password changed', 'Executive, finance, or unregistered-MFA user'],
      ['InitiatedBy.user.ipAddress', 'Network origin of reset request', 'External address outside corporate support network'],
      ['Result', 'Success or failure status of reset command', 'Repeated attempts on privileged targets failing']
    ],
    comparisonTitle: 'Helpdesk Reset Patterns: Legitimate vs. Suspect',
    comparisonHeaders: ['Factor', 'Routine Support', 'Suspect Pattern'],
    comparisonRows: [
      ['Ticket Link', 'Active ITSM ticket with caller verification', 'Zero matching tickets in queue'],
      ['Schedule', 'Matches agent shift hours', 'Late-night or weekend burst'],
      ['Post-Reset Sign-In', 'Corporate location + MFA challenge passed', 'Unknown location + repeated MFA errors']
    ],
    jsonTitle: 'Entra AuditLogs Helpdesk Password Reset Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-15T23:05:14Z",\n  "category": "UserManagement",\n  "operationName": "Reset user password",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "tier1.desk@contoso-demo.invalid", "ipAddress": "198.51.100.190" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "sales.rep1@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Join `Reset user password` timestamps with subsequent `SigninLogs` on `sales.rep1@contoso-demo.invalid` to confirm whether an unapproved device attempted authentication.'
    ],
    commandTitle: 'Hunt Off-Hours Helpdesk Password Resets',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d) and OperationName == "Reset user password"\n| project TimeGenerated, Actor=tostring(InitiatedBy.user.userPrincipalName), Target=tostring(TargetResources[0].userPrincipalName), IP=tostring(InitiatedBy.user.ipAddress), Result\n\n# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'729827e3-9c14-49f7-bb1b-9608f156bbb8\'"',
    commandOutputTitle: 'Sample Helpdesk Reset Output',
    commandOutputSample: 'TimeGenerated        Actor                             Target                           Result\n2026-12-15T23:05:14Z tier1.desk@contoso-demo.invalid   sales.rep1@contoso-demo.invalid  success',
    triageSteps: [
      'Verify open ITSM tickets and identity-proofing records for every flagged password reset.',
      'Check `SigninLogs` for failed MFA prompts or unfamiliar IP addresses following each reset.',
      'Re-reset compromised passwords, revoke sessions, and suspend the support account if abused.',
      'Verify MFA is enforced tenant-wide so password resets alone cannot complete authentication.'
    ],
    verificationChecklist: [
      'Affected end-user accounts verified clean with fresh credentials.',
      'Helpdesk scoping reviewed against departmental Administrative Units.',
      'Self-service password reset coverage evaluated to reduce manual helpdesk load.'
    ],
    pitfalls: [
      'Resetting passwords for newly hired users who have not completed MFA registration creates a brief exposure window; use Temporary Access Pass with strict expiration instead.'
    ],
    faqs: [
      { q: 'Can Helpdesk Administrator reset MFA methods?', a: 'No, deleting or registering MFA methods requires Authentication Administrator or higher.' },
      { q: 'Why do attackers still care about Helpdesk resets if MFA is enabled?', a: 'Accounts awaiting onboarding or legacy exceptions may lack enforced MFA, and repeated prompts still expose users to fatigue.' },
      { q: 'What template ID identifies Helpdesk Administrator?', a: 'Its built-in role template ID is 729827e3-9c14-49f7-bb1b-9608f156bbb8.' }
    ]
  },
  {
    slug: 'entra-role-groups-administrator-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Groups Admin Role-Assignable Risk Audit',
    title: 'Groups Administrator Forensics and Security Group Membership Auditing',
    description: 'Monitor Entra Groups Administrator membership changes, dynamic rules, and policy updates protecting SaaS access and Conditional Access exclusions.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Groups Administrator forensics Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Groups Administrator (template ID fdd7a751-b60b-444a-984c-02652fe8fa1c) creates and manages non-role-assignable groups, dynamic membership rules, naming policies, and expiration settings. Even without modifying privileged directory roles, editing application-assigned, license-assigned, or Conditional Access exclusion groups grants significant indirect access, making continuous group membership telemetry vital.',
    intro: [
      'Modern Microsoft Entra ID deployments delegate nearly everything—enterprise SaaS SSO, Intune profiles, licenses, SharePoint sites, and Conditional Access exclusions—through security groups. Groups Administrator can adjust memberships and dynamic rules across all standard groups.',
      'Forensic reviews verify that high-impact groups (especially CA exclusions, VPN access, and privileged app groups) are either flagged role-assignable where appropriate or watched closely for unexpected membership changes.'
    ],
    deepDive: [
      'In `AuditLogs`, inspect `Add member to group`, `Add owner to group`, and `Update group` events containing `membershipRule` changes. Dynamic rule edits can add hundreds of unintended users instantaneously without firing individual `Add member to group` records.'
    ],
    scenario: [
      'An alert catches an `Add member to group` update adding `contractor.qa@contoso-demo.invalid` to `SG-CA-Exclude-MFA` by `group.mgr@contoso-demo.invalid` from `203.0.113.112`. Security removes the user immediately, converts critical policy exclusion groups to stricter ownership controls, and audits sign-ins occurring during the gap.'
    ],
    fieldTable: [
      ['OperationName', 'Add member/owner to group or Update group', 'Unexpected edit to CA exclusion or VPN group'],
      ['TargetResources.displayName', 'Name of security or Microsoft 365 group', 'Sensitive app, license, or policy exclusion group'],
      ['ModifiedProperties', 'Captures dynamic membershipRule or owner changes', 'Broadened dynamic query expression'],
      ['InitiatedBy.user.userPrincipalName', 'User or app updating group membership', 'Standing admin bypassing Entitlement Management'],
      ['Result', 'Outcome of directory group operation', 'Success outside scheduled access approval cycle']
    ],
    comparisonTitle: 'Group Governance: Standard vs. High-Impact Controls',
    comparisonHeaders: ['Group Tier', 'Recommended Protection', 'Risk If Left Unprotected'],
    comparisonRows: [
      ['Role-Assignable Groups', 'Privileged Role Admin control only', 'Direct directory role escalation'],
      ['CA Exclusion Groups', 'Restricted owner + immediate SOC alert', 'Unnoticed MFA or block-policy bypass'],
      ['Dynamic License/App Groups', 'Change-controlled query + drift review', 'Mass unintended app or data access']
    ],
    jsonTitle: 'Entra AuditLogs Exclusion Group Addition Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-15T17:48:21Z",\n  "category": "GroupManagement",\n  "operationName": "Add member to group",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "group.mgr@contoso-demo.invalid", "ipAddress": "203.0.113.112" } },\n  "targetResources": [{ "type": "Group", "displayName": "SG-CA-Exclude-MFA" }]\n}',
    jsonWalkthrough: [
      'Maintain a watchlist of CA exclusion, VPN, and sensitive SaaS groups so any `Add member to group` event targeting them generates high-priority triage.'
    ],
    commandTitle: 'Audit Critical Group & Dynamic Rule Edits',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(14d) and Category == "GroupManagement"\n| where OperationName in ("Add member to group", "Add owner to group", "Update group")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgGroup -Filter "isAssignableToRole eq true" | Select-Object DisplayName, Id',
    commandOutputTitle: 'Sample Sensitive Group Update Output',
    commandOutputSample: 'TimeGenerated        OperationName       TargetGroup        Result\n2026-12-15T17:48:21Z Add member to group SG-CA-Exclude-MFA  success',
    triageSteps: [
      'Remove unapproved members or owners from sensitive exclusion, VPN, or SaaS access groups.',
      'Diff any modified dynamic `membershipRule` expressions against baseline HR attribute logic.',
      'Review sign-in and application access logs for accounts briefly included in the group.',
      'Migrate sensitive exclusion groups to Entitlement Management or Restricted Management Administrative Units.'
    ],
    verificationChecklist: [
      'CA exclusion and privileged SaaS groups audited against approved rosters.',
      'Dynamic group query expressions validated free of wildcard drift.',
      'Real-time alerts verified for membership edits on Tier 0 security groups.'
    ],
    pitfalls: [
      'Groups Administrator cannot directly edit `isAssignableToRole` groups, yet many legacy Conditional Access exclusion groups are standard security groups—creating an indirect bypass path.'
    ],
    faqs: [
      { q: 'Can Groups Administrator edit role-assignable groups?', a: 'No, role-assignable groups are protected and require Privileged Role Administrator or Global Administrator.' },
      { q: 'Why audit dynamic group rule changes?', a: 'One expression edit can quietly grant application or SharePoint access to unintended user populations.' },
      { q: 'What template ID identifies Groups Administrator?', a: 'Its built-in role template ID is fdd7a751-b60b-444a-984c-02652fe8fa1c.' }
    ]
  },
  {
    slug: 'entra-role-directory-readers-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Directory Readers Enum & Recon Auditing',
    title: 'Directory Readers Forensics and Directory Enumeration Risk Auditing',
    description: 'Audit Microsoft Entra Directory Readers assignments on users, guests, and apps to curb broad directory enumeration and strengthen least privilege.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Directory Readers reconnaissance audit',
    mitreId: 'TA0007 / T1087',
    relatedRules: ['AV-005', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Directory Readers (template ID 88d8e3e3-8f55-4a1e-953a-9b9898b8876b) grants read access to basic directory information across users, groups, applications, and devices—often assigned broadly to service principals or reporting apps. Forensic reviews verify that guests, dormant accounts, and third-party workloads do not hold unnecessary directory-wide read visibility.',
    intro: [
      'Directory Readers frequently accumulates unnoticed across years of SaaS integrations, scripts, and guest collaborations. While it grants no write authority, tenant-wide read visibility maps organizational hierarchies, group structures, device names, and service principal rosters.',
      'Periodic hygiene checks compare Directory Readers assignments—especially on non-interactive service principals and external accounts—against documented business dependencies.'
    ],
    deepDive: [
      'Many applications request `Directory.Read.All` permissions instead of Directory Readers role membership, yet older Azure AD integrations still rely on the built-in role directly. Review both surfaces together to build an accurate view of who can enumerate tenant metadata.'
    ],
    scenario: [
      'An identity hygiene audit locates a legacy third-party sync app holding `Directory Readers` alongside an inactive contractor guest account signing in from `192.0.2.215`. Owners retire the unused integration, remove the guest assignment, and document remaining approved read-only service principals.'
    ],
    fieldTable: [
      ['PrincipalType', 'User, guest, group, or service principal holding role', 'Guest account or unowned legacy app registration'],
      ['DisplayName', 'Name of assigned account or enterprise application', 'Decommissioned vendor tool still retaining access'],
      ['AppDisplayName', 'Client application querying directory objects', 'Unusual script client or command-line sign-in tool'],
      ['IPAddress', 'Source network address of directory read sessions', 'Unexpected hosting provider or foreign ASN'],
      ['CreatedDateTime', 'Date when the role assignment originated', 'Long-standing grant with no recent review owner']
    ],
    comparisonTitle: 'Directory Readers Hygiene: Scoped vs. Sprawl',
    comparisonHeaders: ['Principal Category', 'Healthy State', 'Sprawl Indicator'],
    comparisonRows: [
      ['Service Principals', 'Documented owner and scoped Graph API perms', 'Legacy app with no owner or usage logs'],
      ['Guest Accounts', 'Restricted to Guest default permissions only', 'Elevated to Directory Readers permanently'],
      ['Human Operators', 'Time-bound troubleshooting need only', 'Broad standing assignment across departments']
    ],
    jsonTitle: 'Entra Directory Readers Assignment Inventory Sample',
    jsonSample: '{\n  "principalId": "a1b2c3d4-0000-4444-8888-1234567890ab",\n  "principalDisplayName": "Legacy-Reporting-Tool",\n  "principalType": "ServicePrincipal",\n  "roleDefinitionId": "88d8e3e3-8f55-4a1e-953a-9b9898b8876b"\n}',
    jsonWalkthrough: [
      'Review `principalType` carefully—service principals frequently outlive the engineers who originally granted them Directory Readers.'
    ],
    commandTitle: 'Inventory Directory Readers Across Users & Apps',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'88d8e3e3-8f55-4a1e-953a-9b9898b8876b\'" -ExpandProperty Principal\n\n// Sentinel KQL (new role grants)\nAuditLogs\n| where TimeGenerated > ago(30d) and OperationName has "member to role"\n| where tostring(TargetResources) has "Directory Readers"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample Directory Readers Inventory Output',
    commandOutputSample: 'PrincipalDisplayName     PrincipalType\nLegacy-Reporting-Tool    ServicePrincipal',
    triageSteps: [
      'Export every user, guest, group, and service principal assigned Directory Readers.',
      'Validate active usage via `SigninLogs` and `ServicePrincipalSignInLogs` over the past 90 days.',
      'Remove dormant apps, former vendors, and external guests lacking documented business need.',
      'Harden tenant default user settings to restrict unauthorized enumeration by standard users.'
    ],
    verificationChecklist: [
      'Zero unowned legacy apps remain assigned Directory Readers.',
      'Guest user collaboration settings verified restrictive against enumeration.',
      'Remaining approved assignments documented with named technical owners.'
    ],
    pitfalls: [
      'Default Entra tenant settings allow ordinary users to read portions of the directory even without Directory Readers; combine role cleanup with tenant user-settings hardening.'
    ],
    faqs: [
      { q: 'Can Directory Readers modify users or groups?', a: 'No, it is strictly read-only for directory metadata and configuration visibility.' },
      { q: 'Why inspect service principals holding Directory Readers?', a: 'Automated apps often retain broad standing read access long after the project they served was retired.' },
      { q: 'What template ID identifies Directory Readers?', a: 'The built-in Microsoft Entra template ID is 88d8e3e3-8f55-4a1e-953a-9b9898b8876b.' }
    ]
  },
  {
    slug: 'entra-role-directory-writers-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Directory Writers Attribute Abuse Audit',
    title: 'Directory Writers Forensics and Shadow Attribute Tampering Auditing',
    description: 'Audit Microsoft Entra Directory Writers role assignments and attribute edits across users, groups, and devices to prevent silent directory drift.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'Directory Writers forensics Entra ID',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-011'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Directory Writers (template ID 9360feb5-f418-4baa-8175-e2a00bac4301) allows reading and writing basic directory information on users and groups, primarily intended for applications rather than interactive staff. Forensic teams monitor attribute edits—such as department, jobTitle, or extension attributes—that drive dynamic groups, approval routing, or downstream access decisions.',
    intro: [
      'Directory Writers is easily overlooked because it does not appear in standard administrative portals as prominently as User Administrator or Groups Administrator. Yet attributes controlled by this role frequently feed dynamic groups, lifecycle workflows, and Conditional Access scoping logic.',
      'Auditing ensures Directory Writers is restricted strictly to vetted provisioning apps and watches for unexpected manual changes to authorization-relevant user or group attributes.'
    ],
    deepDive: [
      'Focus `AuditLogs` queries on `Update user` and `Update group` events initiated by accounts or service principals holding Directory Writers. Changes to `department`, `officeLocation`, `extensionAttribute*`, or `mail` can cascade quietly into downstream SaaS authorization systems.'
    ],
    scenario: [
      'Governance monitoring flags an unexpected `extensionAttribute1` update on 12 user accounts executed by an unmonitored app holding `Directory Writers` from `198.51.100.228`. Analysts determine the attribute feeds a finance dynamic group, disable the app credential, restore verified HR attributes, and remove the unnecessary role.'
    ],
    fieldTable: [
      ['OperationName', 'Update user or Update group attribute mutation', 'Unexpected write to extension or department fields'],
      ['InitiatedBy.app.displayName', 'Workload identity holding Directory Writers', 'Unapproved automation tool altering HR attributes'],
      ['ModifiedProperties.displayName', 'Exact attribute modified on target object', 'Dynamic-group trigger field such as extensionAttribute'],
      ['TargetResources.userPrincipalName', 'User or group record altered', 'Privileged or finance-team attribute modified'],
      ['Result', 'Outcome status of attribute modification', 'High-volume batch success outside HR sync cycle']
    ],
    comparisonTitle: 'Directory Attribute Edits: Governed vs. Risky',
    comparisonHeaders: ['Attribute Class', 'Authoritative Source', 'Risky Pattern'],
    comparisonRows: [
      ['HR Identity Fields', 'Automated HR-to-Entra sync pipeline', 'Manual or unapproved app overriding department'],
      ['Extension Attributes', 'Documented IAM workflow rules', 'Attribute modified to match dynamic group filter'],
      ['Role Holder Type', 'Strictly vetted workload identity', 'Permanent human user granted Directory Writers']
    ],
    jsonTitle: 'Entra AuditLogs Directory Attribute Mutation Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-16T10:15:39Z",\n  "category": "UserManagement",\n  "operationName": "Update user",\n  "result": "success",\n  "initiatedBy": { "app": { "displayName": "Legacy-Sync-App" } },\n  "targetResources": [{ "userPrincipalName": "analyst.ops@contoso-demo.invalid", "modifiedProperties": [{ "displayName": "extensionAttribute1", "newValue": "Finance-Approved" }] }]\n}',
    jsonWalkthrough: [
      'Verify whether the app named in `initiatedBy.app.displayName` is the authoritative owner for `extensionAttribute1` before approving the change.'
    ],
    commandTitle: 'Audit Directory Writers Grants & Attribute Drift',
    commandSample: '# Graph PowerShell (read-only)\nGet-MgRoleManagementDirectoryRoleAssignment -Filter "roleDefinitionId eq \'9360feb5-f418-4baa-8175-e2a00bac4301\'" -ExpandProperty Principal\n\n// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d) and OperationName == "Update user"\n| where tostring(ModifiedProperties) has_any ("extensionAttribute", "department", "jobTitle")\n| project TimeGenerated, InitiatedBy, TargetResources, ModifiedProperties',
    commandOutputTitle: 'Sample Attribute Drift Output',
    commandOutputSample: 'InitiatedBy       Target                              Attribute\nLegacy-Sync-App   analyst.ops@contoso-demo.invalid    extensionAttribute1',
    triageSteps: [
      'Identify all dynamic groups, access packages, and SaaS mappings driven by modified attributes.',
      'Reconcile unexpected values directly against the authoritative HR system of record.',
      'Remove Directory Writers from human accounts and unapproved or legacy applications.',
      'Migrate required apps to narrowly scoped Microsoft Graph permissions where supported.'
    ],
    verificationChecklist: [
      'Human standing assignments removed from Directory Writers.',
      'Altered attributes restored from HR source-of-record exports.',
      'Dynamic group memberships re-evaluated for unintended additions.'
    ],
    pitfalls: [
      'Microsoft documents Directory Writers primarily for application scenarios; assigning it to people obscures accountability and complicates RBAC reviews.'
    ],
    faqs: [
      { q: 'Should human users be assigned Directory Writers?', a: 'No, Microsoft recommends using narrowly scoped operational roles such as User Administrator or Groups Administrator for people.' },
      { q: 'How can attribute changes cause privilege creep?', a: 'Dynamic security groups and lifecycle workflows rely on user attributes like department or extensionAttribute to grant downstream access.' },
      { q: 'What template ID identifies Directory Writers?', a: 'Its built-in Microsoft Entra template ID is 9360feb5-f418-4baa-8175-e2a00bac4301.' }
    ]
  },
  {
    slug: 'entra-role-external-idp-admin-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'External IdP Admin Abuse Monitoring',
    title: 'External Identity Provider Administrator Forensics and B2B Trust Audit',
    description: 'Audit Microsoft Entra External Identity Provider Administrator federation changes, B2B settings, and cross-tenant trust rules with KQL queries.',
    pillar: 'entra-roles-pim',
    pillarLabel: 'Entra Roles & Governance',
    primaryKeyword: 'External Identity Provider Administrator audit',
    mitreId: 'TA0003 / T1199',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'External Identity Provider Administrator (template ID be2f45a1-457d-42af-a067-6ec1fa63bc45) configures external identity providers, B2B direct federation, and cross-tenant collaboration settings. Because modifying federated trust directly affects how external partners authenticate into the tenant, forensic teams audit identity provider additions, issuer changes, and allowed partner domain updates closely.',
    intro: [
      'Organizations collaborating closely with external partners configure SAML, WS-Fed, or social identity providers to streamline guest sign-in. External Identity Provider Administrator governs those federation endpoints and determines which external issuers the tenant trusts.',
      'Monitoring verifies that only approved partner domains are linked, catches unexpected cross-tenant inbound setting changes, and confirms partner accounts remain constrained by least-privilege Conditional Access rules.'
    ],
    deepDive: [
      'Review `IdentityProvider` and `Policy` events in `AuditLogs` when new providers are registered, signing certificates update, or B2B collaboration allow-lists expand. Unauthorized trust changes can broaden guest onboarding beyond legal and vendor-vetting boundaries.'
    ],
    scenario: [
      'An alert reports a new SAML external identity provider added by `b2b.admin@contoso-demo.invalid` from `203.0.113.154` referencing an unrecognized partner domain. Analysts confirm no vendor onboarding ticket exists, disable the provider configuration, audit newly invited guest accounts from that domain, and enforce allow-list validation.'
    ],
    fieldTable: [
      ['OperationName', 'Create/update identity provider or cross-tenant policy', 'New external IdP or broadened inbound B2B trust'],
      ['TargetResources.displayName', 'Name or domain of external federation provider', 'Unvetted domain added to trusted provider list'],
      ['ModifiedProperties', 'Issuer URI, metadata URL, or inbound setting diff', 'MFA trust flag enabled for unverified partner tenant'],
      ['InitiatedBy.user.userPrincipalName', 'Admin modifying B2B federation configuration', 'Standing account outside partner governance team'],
      ['Result', 'Outcome status of the trust configuration event', 'Succeeded change lacking vendor risk approval']
    ],
    comparisonTitle: 'External IdP Governance: Approved vs. Risky',
    comparisonHeaders: ['Setting', 'Approved Partner Trust', 'Risky Configuration'],
    comparisonRows: [
      ['Allowed Domains', 'Vetted partner domains with signed NDA', 'Open wildcard or unrecognized external domain'],
      ['Inbound MFA Trust', 'Disabled unless partner MFA audited', 'Enabled blindly across external tenants'],
      ['Provider Lifecycle', 'Annual vendor review and certificate expiry', 'Forgotten test federation left active']
    ],
    jsonTitle: 'Entra AuditLogs External Identity Provider Sample',
    jsonSample: '{\n  "activityDateTime": "2026-12-17T11:28:40Z",\n  "category": "Policy",\n  "operationName": "Create identity provider",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "b2b.admin@contoso-demo.invalid", "ipAddress": "203.0.113.154" } },\n  "targetResources": [{ "displayName": "Unvetted-Partner-SAML" }]\n}',
    jsonWalkthrough: [
      'Match every created or edited external identity provider name directly against legal vendor-approval records.'
    ],
    commandTitle: 'Hunt External IdP & Cross-Tenant Trust Changes',
    commandSample: '// Sentinel KQL\nAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("identity provider", "cross-tenant", "external collaboration")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n\n# Graph PowerShell (read-only)\nGet-MgIdentityProvider | Select-Object Id, DisplayName, IdentityProviderType',
    commandOutputTitle: 'Sample External IdP Inventory Output',
    commandOutputSample: 'DisplayName            IdentityProviderType\nUnvetted-Partner-SAML  SAML',
    triageSteps: [
      'Disable or delete unauthorized external identity providers and remove unvetted domains from allow-lists.',
      'Audit guest accounts redeemed through the suspect provider and revoke active sessions.',
      'Confirm inbound cross-tenant access defaults restrict MFA and device-claim trust appropriately.',
      'Assign vendor onboarding sign-off before future External Identity Provider Administrator activations.'
    ],
    verificationChecklist: [
      'Active identity provider inventory reconciled against approved partner list.',
      'Unauthorized guest accounts disabled and stripped of shared resource access.',
      'Cross-tenant inbound trust settings verified hardened.'
    ],
    pitfalls: [
      'Blindly trusting inbound MFA claims from external partner tenants transfers your authentication assurance boundary to partners you do not audit directly.'
    ],
    faqs: [
      { q: 'Does External Identity Provider Administrator govern employee AD federation?', a: 'No, primary on-premises domain federation belongs to Hybrid Identity Administrator and Global Administrator.' },
      { q: 'What is the main risk of unmonitored external IdP additions?', a: 'Unvetted domains and broad inbound trust rules weaken guest onboarding governance and expand external attack surface.' },
      { q: 'What template ID identifies External Identity Provider Administrator?', a: 'Its built-in Microsoft Entra role template ID is be2f45a1-457d-42af-a067-6ec1fa63bc45.' }
    ]
  }
];

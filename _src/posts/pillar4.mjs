export const PILLAR_4_POSTS = [
  {
    slug: 'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
    title: 'Investigating Illicit OAuth Consent Grants in Microsoft 365 & Entra Logs',
    description: 'Detect rogue third-party OAuth app phishing (Mail.Read, Files.Read.All) in Purview and Entra Audit logs and revoke attacker permissions.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'illicit OAuth consent grant M365 logs',
    mitreId: 'T1528 / T1550.001',
    readTime: '8 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'Illicit OAuth consent phishing tricks employees into granting a malicious cloud application delegated Graph permissions like Mail.Read or Files.Read.All—generating "Consent to application" and "Add OAuth2PermissionGrant" in Entra and Purview logs. Because tokens belong to the app, password resets and MFA changes do NOT remove attacker access.',
    intro: 'Passwordless OAuth consent phishing bypasses credential theft completely: the victim clicks an official Microsoft consent prompt for a fake "Adobe PDF Sync" app, giving the attacker’s external tenant persistent API access to read email and SharePoint indefinitely.',
    deepDive: 'AuditVane rule AV-005 flags every OAuth consent, permission grant, and service principal credential event automatically. Check ModifiedProperties inside the event to inspect exact Scope strings (Mail.Read, Mail.Send, Files.ReadWrite.All, offline_access).',
    fieldTable: [
      ['Consent to application', 'User/Admin approved OAuth permissions', 'Inspect Scope for Mail.Read / offline_access'],
      ['Add OAuth2PermissionGrant', 'Delegated permission written to directory', 'Record ServicePrincipal & ClientId'],
      ['Add app role assignment to SP', 'Application-wide permission granted', 'Tenant-wide access without user context'],
      ['offline_access', 'Issues long-lived refresh token', 'Lets app access data continuously']
    ],
    jsonTitle: 'Illicit OAuth Consent Audit Record',
    jsonSample: '{\n  "activityDisplayName": "Consent to application",\n  "category": "ApplicationManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "hr.lead@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{\n    "displayName": "DocuSign PDF Viewer Sync",\n    "modifiedProperties": [{ "displayName": "ConsentContext.Scope", "newValue": "Mail.Read Mail.Send offline_access" }]\n  }]\n}',
    commandTitle: 'List & Revoke Suspicious OAuth Permission Grants',
    commandSample: 'Get-MgOauth2PermissionGrant -All | Format-Table ClientId, ConsentType, PrincipalId, Scope\n# Revoke compromised grant:\nRemove-MgOauth2PermissionGrant -OAuth2PermissionGrantId "<GrantId>"',
    triageSteps: [
      'Filter logs in AuditVane for AV-005 (Consent to application, Add OAuth2PermissionGrant).',
      'Extract the AppId / ClientId and verify publisher verification status inside Entra Enterprise Applications.',
      'Delete both the OAuth2PermissionGrant AND the malicious Enterprise Application ServicePrincipal.',
      'Configure Entra User Consent Settings to "Do not allow user consent" (or verified-publisher low-risk only) with Admin Consent Workflow.'
    ],
    pitfalls: 'Simply deleting a user’s sign-in sessions or resetting their password leaves an approved OAuth2PermissionGrant untouched—you must revoke the grant and Enterprise App explicitly.',
    faqs: [
      { q: 'Does Revoke-MgUserSignInSession revoke an illicit third-party OAuth app?', a: 'It revokes user refresh tokens, yet if Admin Consent or application permissions exist—or the app re-authenticates—the grant stays active until removed via Remove-MgOauth2PermissionGrant.' },
      { q: 'Why do attackers love Mail.Read + offline_access?', a: 'Because offline_access enables silent continuous token renewal without ever interacting with the victim again.' },
      { q: 'How does AuditVane catch illicit OAuth apps?', a: 'Rule AV-005 triggers High severity on all Consent, OAuth2PermissionGrant, AppRoleAssignment, and Service Principal credential mutations.' }
    ],
    relatedSlugs: [
      'consent-to-application-vs-add-oauth2permissiongrant-log-analysis',
      'detecting-rogue-service-principal-secrets-and-certificate-additions',
      'enterprise-application-enterprise-app-backdoor-persistence-checklist'
    ]
  },
  {
    slug: 'consent-to-application-vs-add-oauth2permissiongrant-log-analysis',
    title: 'Consent to Application vs. Add OAuth2PermissionGrant: Log Correlation Guide',
    description: 'Understand how Entra ID pairs Consent to application, Add service principal, and Add OAuth2PermissionGrant events during OAuth abuse.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Consent to application Add OAuth2PermissionGrant',
    mitreId: 'T1528 / T1098.001',
    readTime: '6 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'In Entra Audit Logs, a single user OAuth consent produces a paired sequence: "Add service principal" (if the multi-tenant app was new to your tenant), "Consent to application" (capturing the user and consent prompt details), and "Add OAuth2PermissionGrant" (recording the exact delegated scopes written into Entra).',
    intro: 'When reviewing Entra Audit logs, seeing two or three different application events milliseconds apart can look confusing. Knowing how they connect lets you extract both the initiating user IP and the exact Graph API scopes granted.',
    deepDive: 'Notice that "Consent to application" typically carries ConsentContext.IsAdminConsent and the full user initiation details, whereas "Add OAuth2PermissionGrant" logs the canonical Scope string and Target ServicePrincipal ObjectId needed for PowerShell cleanup.',
    fieldTable: [
      ['1. Add service principal', 'First time external app enters tenant', 'Shows AppId and displayName'],
      ['2. Consent to application', 'Records user/admin consent prompt', 'Shows IsAdminConsent & ClientIP'],
      ['3. Add OAuth2PermissionGrant', 'Persists delegated scopes in directory', 'Provides exact Scope string granted'],
      ['4. Add app role assignment', 'Grants Application (daemon) role', 'Highest impact—tenant-wide read/write']
    ],
    jsonTitle: 'Paired OAuth2PermissionGrant ModifiedProperties',
    jsonSample: '{\n  "activityDisplayName": "Add OAuth2PermissionGrant",\n  "correlationId": "c8812f10-44ab-49d1-8899-112233445566",\n  "targetResources": [{\n    "type": "ServicePrincipal",\n    "modifiedProperties": [{ "displayName": "Scope", "newValue": "User.Read Mail.ReadWrite" }]\n  }]\n}',
    commandTitle: 'Correlate Consent Events by CorrelationId in PowerShell',
    commandSample: 'Get-MgAuditLogDirectoryAudit -Filter "correlationId eq \'c8812f10-44ab-49d1-8899-112233445566\'" | Select-Object ActivityDateTime, ActivityDisplayName, Category',
    triageSteps: [
      'Filter AV-005 findings in AuditVane and group events sharing the same correlationId.',
      'Check IsAdminConsent: if True, the app gained tenant-wide permissions for ALL employees instead of one user.',
      'Pivot on the AppId across Purview MailItemsAccessed to inspect every mailbox read by the app.'
    ],
    pitfalls: 'Do not confuse delegated User.Read consent (low risk) with Mail.Read, Calendars.Read, or Files.ReadWrite.All; always inspect the Scope property inside AuditVane before blocking.',
    faqs: [
      { q: 'Can an admin consent give an app access to every mailbox?', a: 'Yes! Admin consent (AllPrincipals) or an AppRoleAssignment grants access across the entire tenant.' },
      { q: 'Where do I find the scopes granted in Purview UAL?', a: 'Inside AuditData.ModifiedProperties where Name is ConsentContext.Scope or DelegatedPermissionGrant.Scope.' },
      { q: 'Does AuditVane parse both Entra Audit JSON and Purview CSV consent logs?', a: 'Yes, AV-005 monitors both log schemas.' }
    ],
    relatedSlugs: [
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'detecting-rogue-service-principal-secrets-and-certificate-additions',
      'microsoft-graph-powershell-and-app-only-token-abuse-detection'
    ]
  },
  {
    slug: 'detecting-rogue-service-principal-secrets-and-certificate-additions',
    title: 'Detecting Rogue Service Principal Secrets & Certificate Additions in Entra Logs',
    description: 'Catch stealth cloud backdoors where attackers add new client secrets or certificates to existing Entra apps via Add service principal credentials.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add service principal credentials audit log',
    mitreId: 'T1098.001',
    readTime: '6 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'Instead of creating an obvious new malicious app, advanced adversaries add an extra client secret or X.509 certificate onto an existing high-privilege Enterprise Application or Managed App—logged in Entra and Purview as "Add service principal credentials" or "Update application – Certificates and secrets management". AuditVane rule AV-005 flags these immediately.',
    intro: 'Why create a noisy new app when your tenant already has an authorized HR sync app or backup tool with Mail.ReadWrite or Directory.ReadWrite.All permissions? By appending a second 2-year secret onto an existing trusted Service Principal, attackers blend into legitimate automation traffic.',
    deepDive: 'In Entra ID, an application can hold multiple valid KeyCredentials (certificates) and PasswordCredentials (secrets) simultaneously—so adding a rogue secret does not break production integrations, making it virtually invisible unless credential-addition audit events are monitored.',
    fieldTable: [
      ['Add service principal credentials', 'Secret/cert added to Enterprise App', 'Check KeyDescription & KeyUsage'],
      ['Update application - Certificates and secrets', 'Secret/cert added to App Registration', 'Very rare outside planned CI rotation'],
      ['KeyType = AsymmetricX509Cert', 'Certificate-based app-only auth added', 'Enables silent non-interactive Graph login'],
      ['KeyType = Password', 'New client secret string generated', 'Verify change ticket with app owner']
    ],
    jsonTitle: 'Service Principal Credential Backdoor Event',
    jsonSample: '{\n  "activityDisplayName": "Add service principal credentials",\n  "category": "ApplicationManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "compromised.appadmin@contoso-demo.invalid", "ipAddress": "185.220.101.45" } },\n  "targetResources": [{ "displayName": "HR-Workday-Connector", "id": "sp-object-id-9912" }]\n}',
    commandTitle: 'Inspect Service Principal Secrets & Certificates via Graph',
    commandSample: 'Get-MgApplication -All | Where-Object { $_.PasswordCredentials.Count -gt 1 -or $_.KeyCredentials.Count -gt 1 } |\n  Select-Object DisplayName, AppId, @{N="Secrets";E={$_.PasswordCredentials.Count}}, @{N="Certs";E={$_.KeyCredentials.Count}}',
    triageSteps: [
      'Hunt AV-005 hits in AuditVane for credential/certificate additions on App Registrations and Service Principals.',
      'Audit all apps holding multiple active secrets or certificates and check creation timestamps against CI/CD change records.',
      'Delete unrecognized KeyId entries immediately and review Service Principal Sign-In logs for that AppId.'
    ],
    pitfalls: 'Attackers with Application Administrator or Cloud Application Administrator roles—not just Global Admin—can inject credentials onto existing powerful applications.',
    faqs: [
      { q: 'Can adding a second secret break the legitimate app?', a: 'No, which is why attackers love it—existing integrations keep working with secret #1 while the attacker authenticates with secret #2.' },
      { q: 'Does Purview UAL record secret additions?', a: 'Yes, RecordType 8 logs "Add service principal credentials" and "Update application" events inside Purview UAL as well.' },
      { q: 'How do I check when a rogue secret was actually used?', a: 'Export Entra Service Principal Sign-In logs filtering by the target AppId.' }
    ],
    relatedSlugs: [
      'enterprise-application-enterprise-app-backdoor-persistence-checklist',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'microsoft-graph-powershell-and-app-only-token-abuse-detection'
    ]
  },
  {
    slug: 'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
    title: 'Hunting Privileged Role Escalations (Global Admin & Exchange Admin) in Entra Logs',
    description: 'Detect unauthorized privilege escalation via Add member to role and Add eligible member to role in Entra ID and Purview Audit Logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add member to role Global Admin Entra audit log',
    mitreId: 'T1098.003',
    readTime: '6 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'When an intruder elevates a compromised user or service principal to Global Administrator, Exchange Administrator, or Application Administrator, Entra ID logs "Add member to role" (permanent) or "Add eligible member to role" (PIM). AuditVane rule AV-011 marks all directory role escalation events as Critical.',
    intro: 'Privilege escalation in Microsoft 365 rarely needs software exploits—one compromised helpdesk or identity admin account can assign Exchange Administrator to a secondary backdoor account or elevate a dormant test user to Global Administrator.',
    deepDive: 'Inspect ModifiedProperties on "Add member to role" events inside AuditVane’s Event Inspector to read Role.DisplayName (such as Global Administrator, Privileged Role Administrator, Exchange Administrator, or User Access Administrator) and verify who initiated the grant.',
    fieldTable: [
      ['Add member to role', 'Permanent active Entra directory role assignment', 'Critical if target is Global/Exchange/App Admin'],
      ['Add eligible member to role', 'PIM eligibility backdoor assignment', 'Stealthier persistence—can activate later'],
      ['Add scoped member to role', 'Administrative Unit role grant', 'Verify scope boundaries'],
      ['Role.DisplayName', 'Exact elevated role granted', 'Highest risk: Global, Privileged Role, Exchange, App Admin']
    ],
    jsonTitle: 'Privileged Role Grant in Purview UAL',
    jsonSample: '{\n  "Operation": "Add member to role",\n  "Workload": "AzureActiveDirectory",\n  "UserId": "compromised.admin@contoso-demo.invalid",\n  "Target": [{ "ID": "svc-backup-sync@contoso-demo.invalid" }],\n  "ModifiedProperties": [{ "Name": "Role.DisplayName", "NewValue": "Exchange Administrator" }]\n}',
    commandTitle: 'Audit Current Active Privileged Role Assignments',
    commandSample: 'Get-MgRoleManagementDirectoryRoleAssignment -All | Format-Table RoleDefinitionId, PrincipalId, DirectoryScopeId',
    triageSteps: [
      'Filter AuditVane for AV-011 Critical findings across merged Entra Audit and Purview UAL exports.',
      'Verify every permanent AND PIM-eligible assignment against approved IAM tickets.',
      'Remove unauthorized assignments, inspect actions taken by the elevated principal, and rotate admin credentials.'
    ],
    pitfalls: 'Don’t forget Azure Subscription RBAC ("User Access Administrator")—a compromised Global Administrator can elevate themselves to manage Azure VMs, Key Vaults, and Sentinel workspaces.',
    faqs: [
      { q: 'Why watch Add eligible member to role as closely as active assignments?', a: 'Attackers add themselves to PIM eligibility so they don’t show up in active Global Admin lists until they activate the role mid-attack.' },
      { q: 'Does Purview UAL capture Entra role changes?', a: 'Yes, RecordType 8 logs Entra role additions inside Purview UAL for up to 180 days.' },
      { q: 'Which roles let an attacker read every mailbox or add app secrets?', a: 'Global Administrator, Exchange Administrator (mailboxes/transport rules), Application Administrator, and Privileged Role Administrator.' }
    ],
    relatedSlugs: [
      'pim-privileged-identity-management-activation-forensics-and-anomalies',
      'break-glass-emergency-account-monitoring-in-entra-sign-in-logs',
      'add-mailboxpermission-fullaccess-delegation-persistence-detection'
    ]
  },
  {
    slug: 'pim-privileged-identity-management-activation-forensics-and-anomalies',
    title: 'PIM (Privileged Identity Management) Activation Forensics & Anomaly Hunting',
    description: 'Investigate suspicious Entra ID PIM role activations, justification text spoofing, and skipped MFA prompts in Entra Audit and Sign-In logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Entra PIM activation audit log forensics',
    mitreId: 'T1078 / T1098.003',
    readTime: '6 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Privileged Identity Management (PIM) protects standing admin roles until a user activates them—emitting "Add member to role completed (PIM activation)" in Entra Audit Logs. During an AiTM takeover of an eligible admin, the attacker activates Global or Exchange Admin from a suspicious IP with generic justification text like "maintenance" or "ticket".',
    intro: 'Organizations adopt PIM to eliminate standing Global Administrators, yet if an eligible administrator’s browser session is hijacked via AiTM phishing, the attacker can often activate PIM right inside the stolen session unless PIM explicitly enforces Conditional Access Authentication Context with phishing-resistant MFA.',
    deepDive: 'Correlating PIM activation timestamps against the admin’s Entra Sign-In IP and justification string reveals unauthorized elevations within seconds. Also monitor "Update role setting in PIM" for attackers disabling approval requirements or MFA on activation.',
    fieldTable: [
      ['Add member to role completed (PIM activation)', 'User activated an eligible admin role', 'Correlate timestamp with Sign-In IP & Risk'],
      ['Update role setting in PIM', 'Modified PIM MFA/approval policy', 'Flag if MFA or Approval was turned off'],
      ['RequestReason / Justification', 'Free-text reason entered during activation', 'Check against real ITSM change tickets'],
      ['ExpirationDuration', 'Duration role remained active', 'Look for 8–24h max-window activations']
    ],
    jsonTitle: 'PIM Activation & Role Setting Tampering Event',
    jsonSample: '{\n  "activityDisplayName": "Add member to role completed (PIM activation)",\n  "category": "RoleManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "sysadmin@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{ "displayName": "Exchange Administrator" }],\n  "resultReason": "urgent maintenance"\n}',
    commandTitle: 'Inspect Recent PIM Role Activations via Microsoft Graph',
    commandSample: 'Get-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -All | Format-Table PrincipalId, RoleDefinitionId, StartDateTime, EndDateTime, AssignmentType',
    triageSteps: [
      'Cross-check every PIM activation against the admin’s Entra Sign-In IP and deviceId from the preceding 15 minutes.',
      'Look for "Update role setting in PIM" events in AuditVane (AV-011) that weakened activation rules.',
      'Require Phishing-Resistant MFA Authentication Context on PIM activation for Tier-0 roles.'
    ],
    pitfalls: 'If PIM only requires "MFA once per session" without fresh Authentication Context re-challenge, a stolen AiTM session cookie already carries the MFA claim needed to activate Global Admin.',
    faqs: [
      { q: 'Can an AiTM attacker activate PIM without re-entering a password?', a: 'Yes, if PIM is not configured with Conditional Access Authentication Context enforcing fresh phishing-resistant MFA.' },
      { q: 'How do attackers abuse PIM settings?', a: 'A Privileged Role Admin can alter Update role setting in PIM to remove peer approval or extend max activation to 24 hours.' },
      { q: 'Does AuditVane highlight PIM role mutations?', a: 'Yes, rule AV-011 triggers on Add member to role, Add eligible member to role, and Update role setting.' }
    ],
    relatedSlugs: [
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'break-glass-emergency-account-monitoring-in-entra-sign-in-logs'
    ]
  },
  {
    slug: 'break-glass-emergency-account-monitoring-in-entra-sign-in-logs',
    title: 'Break-Glass Emergency Account Monitoring in Entra ID Sign-In Logs',
    description: 'Audit and monitor Microsoft 365 emergency break-glass accounts in Entra Sign-In and Audit logs so any credential probe or login triggers instant response.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'break-glass account monitoring Entra ID logs',
    mitreId: 'T1078.004',
    readTime: '5 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'Emergency break-glass Global Administrator accounts are deliberately excluded from most Conditional Access policies to prevent tenant lockouts—making ANY authentication attempt (even failed error 50126) or credential change against a break-glass UPN an immediate P1 security incident.',
    intro: 'Because break-glass accounts carry standing Global Administrator privileges and bypass standard Conditional Access gates, silently losing control of one equals complete tenant compromise. Monitoring them proactively in Sign-In logs and UAL exports is non-negotiable.',
    deepDive: 'Every break-glass account should use an obfuscated `.onmicrosoft.com` UPN, hardware FIDO2 security keys stored offline, and zero day-to-day usage. When reviewing merged logs in AuditVane, filtering by your break-glass UPNs immediately verifies zero unexpected tokens or password resets occurred.',
    fieldTable: [
      ['Break-glass Sign-In (Error 0)', 'Emergency Global Admin logged in', 'Verify immediately with CISO / Ops Lead'],
      ['Break-glass Failed Sign-In (50126)', 'Someone discovered & probed the UPN', 'Rotate username/FIDO2 if targeted externally'],
      ['conditionalAccessStatus = notApplied', 'Expected on excluded break-glass accounts', 'Why hardware FIDO2 is mandatory'],
      ['Reset password / Register security info', 'Credentials or MFA changed on break-glass', 'Immediate Critical alert (AV-004 / AV-011)']
    ],
    jsonTitle: 'Break-Glass Login Telemetry Check',
    jsonSample: '{\n  "userPrincipalName": "bg-emerg-9941@contoso-demo.onmicrosoft.com",\n  "ipAddress": "185.220.101.45",\n  "conditionalAccessStatus": "notApplied",\n  "status": { "errorCode": 0 }\n}',
    commandTitle: 'KQL Alert Rule for Any Break-Glass Sign-In or Audit Mutation',
    commandSample: 'let BreakGlass = dynamic(["bg-emerg-1@tenant.onmicrosoft.com", "bg-emerg-2@tenant.onmicrosoft.com"]);\nSigninLogs | where UserPrincipalName in~ (BreakGlass)\n| union (AuditLogs | where TargetResources has_any (BreakGlass))',
    triageSteps: [
      'Filter AuditVane logs for your emergency `.onmicrosoft.com` UPNs during every tenant-wide review.',
      'Verify that break-glass accounts do NOT appear in unexpected Non-Interactive or legacy protocol flows.',
      'Ensure both break-glass accounts enforce FIDO2 hardware keys rather than password-only or SMS.'
    ],
    pitfalls: 'Using predictable names like `breakglass@domain.com` or `emergencyadmin@domain.com` invites constant automated brute-force guessing and Smart Lockout noise.',
    faqs: [
      { q: 'Should break-glass accounts still use MFA?', a: 'Yes! Microsoft recommends FIDO2 hardware security keys for break-glass accounts because they work independently of federated IdPs and mobile push networks.' },
      { q: 'Why do break-glass accounts show conditionalAccessStatus = notApplied?', a: 'Because emergency accounts are intentionally excluded from Conditional Access policies so a misconfigured CA rule cannot lock out every admin.' },
      { q: 'How can AuditVane help check break-glass accounts?', a: 'Paste or search your break-glass UPNs in AuditVane’s Search bar across exported Entra and Purview logs.' }
    ],
    relatedSlugs: [
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'enterprise-application-enterprise-app-backdoor-persistence-checklist',
    title: 'Enterprise Application Backdoor Persistence Checklist for Microsoft 365',
    description: 'Audit malicious Azure AD / Entra ID Enterprise Applications, Graph API permissions, and hidden tenant backdoors during M365 breach containment.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Entra Enterprise Application backdoor checklist',
    mitreId: 'T1098.001 / T1136.003',
    readTime: '7 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'To verify no Enterprise Application backdoor survives containment, check five Entra artifacts: recently created App Registrations ("Add application"), added secrets/certs on existing apps ("Add service principal credentials"), AppRoleAssignments (Mail.Read/RoleManagement.ReadWrite.Directory), OAuth2PermissionGrants, and Service Principal Sign-In logs.',
    intro: 'When an adversary touches an account holding Global Admin, Cloud App Admin, or Application Admin privileges—even for five minutes—assume they inspected Enterprise Applications to plant a persistent daemon backdoor that survives every user password reset.',
    deepDive: 'Unlike user accounts, Service Principals with Application Permissions (like `Mail.Read` or `FullAccessAsApp`) operate daemon-to-daemon without user sign-ins, passwords, or MFA prompts. Only inspecting Service Principal Sign-Ins, AppRoleAssignments, and AV-005 audit logs reveals them.',
    fieldTable: [
      ['Add application', 'Brand-new app registration created', 'Audit owner & requested Graph roles'],
      ['Add app role assignment to SP', 'Daemon app-only permissions granted', 'Look for Mail.Read, Files.Read.All, RoleManagement'],
      ['Add service principal credentials', 'Secret/cert injected into existing app', 'Can backdoor legacy IT automation apps'],
      ['Service Principal Sign-Ins', 'Actual token requests by daemon apps', 'Verify source client IPs match expected cloud/servers']
    ],
    jsonTitle: 'App Role Assignment Grant in Entra Audit Logs',
    jsonSample: '{\n  "activityDisplayName": "Add app role assignment to service principal",\n  "category": "ApplicationManagement",\n  "targetResources": [\n    { "displayName": "Microsoft Graph" },\n    { "displayName": "TenantBackupSyncTool" }\n  ]\n}',
    commandTitle: 'Audit Apps Holding High-Privilege Microsoft Graph Permissions',
    commandSample: 'Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId "<SP-Object-Id>" | Format-Table ResourceDisplayName, AppRoleId, CreatedDateTime',
    triageSteps: [
      'Filter AuditVane for AV-005 events across the full 180-day Purview UAL window.',
      'Inventory every Service Principal with Mail.*, Files.*, or RoleManagement.* app roles.',
      'Verify Service Principal Sign-In logs for anomalous external VPS IPs calling Microsoft Graph.'
    ],
    pitfalls: 'Deleting an App Registration in one tenant does not remove multi-tenant Service Principals whose App Registration lives in an attacker-controlled tenant—always remove the Enterprise Application ServicePrincipal directly.',
    faqs: [
      { q: 'What is the difference between App Registration and Enterprise Application?', a: 'App Registration is the global app definition; Enterprise Application (ServicePrincipal) is the local instance granted permissions inside your tenant.' },
      { q: 'Can an app read emails without any user logging in?', a: 'Yes, if granted Application Permissions such as Mail.Read or Exchange full_access_as_app via Add app role assignment.' },
      { q: 'Does AuditVane detect App Role Assignment backdoors?', a: 'Yes, AV-005 explicitly detects Add app role assignment to service principal, Add application, and credential additions.' }
    ],
    relatedSlugs: [
      'detecting-rogue-service-principal-secrets-and-certificate-additions',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'microsoft-graph-powershell-and-app-only-token-abuse-detection'
    ]
  },
  {
    slug: 'microsoft-graph-powershell-and-app-only-token-abuse-detection',
    title: 'Microsoft Graph PowerShell & App-Only Token Abuse Detection in Audit Logs',
    description: 'Spot adversaries abusing Microsoft Graph PowerShell (14d82eec), Azure CLI, and app-only Graph tokens in Entra Sign-In and Purview logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Microsoft Graph PowerShell token abuse Entra logs',
    mitreId: 'T1059.009 / T1087.004',
    readTime: '7 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'Attackers frequently import stolen tokens or run Connect-MgGraph using Microsoft Graph Command Line Tools (AppId 14d82eec-204b-4c2f-b7e8-296a70dab67e) to enumerate users, dump Entra groups, or read emails via Graph API—leaving ClientAppId 14d82eec and Client=REST;Client=Microsoft.Graph traces across Entra and Purview logs.',
    intro: 'Once inside a Microsoft 365 account, adversaries don’t just click around in OWA—they automate directory reconnaissance, mailbox downloads, and conditional access enumeration using Microsoft Graph PowerShell, Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`), or custom Python Graph scripts.',
    deepDive: 'Check AppId / appDisplayName in Entra Sign-In logs and AppAccessContext.ClientAppId inside Purview UAL MailItemsAccessed records. If an accountant or HR coordinator suddenly authenticates via Microsoft Graph Command Line Tools or Azure CLI from an unfamiliar IP, treat it as immediate compromise.',
    fieldTable: [
      ['14d82eec-204b-4c2f-b7e8-296a70dab67e', 'Microsoft Graph Command Line Tools', 'Red flag on non-IT/non-admin employees'],
      ['04b07795-8ddb-461a-bbee-02f9e1bf7b46', 'Microsoft Azure CLI', 'Common in cloud recon & device-code phish'],
      ['1950a258-227b-4e31-a9cf-717495945fc2', 'Microsoft Azure PowerShell', 'Used for Entra & Azure resource dumping'],
      ['Client=REST;Client=Microsoft.Graph', 'Purview Exchange Graph API read', 'Indicates Graph-driven email collection']
    ],
    jsonTitle: 'Graph PowerShell Access in Entra Sign-In Log',
    jsonSample: '{\n  "userPrincipalName": "marketing.mgr@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Graph Command Line Tools",\n  "appId": "14d82eec-204b-4c2f-b7e8-296a70dab67e",\n  "ipAddress": "185.220.101.45",\n  "resourceDisplayName": "Microsoft Graph"\n}',
    commandTitle: 'Hunt Non-Admin Use of Graph CLI / Azure PowerShell',
    commandSample: 'SigninLogs\n| where AppId in ("14d82eec-204b-4c2f-b7e8-296a70dab67e","04b07795-8ddb-461a-bbee-02f9e1bf7b46","1950a258-227b-4e31-a9cf-717495945fc2")\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ResultType',
    triageSteps: [
      'Search AuditVane exports for Graph Command Line Tools, 14d82eec, Azure CLI, or Client=Microsoft.Graph.',
      'Verify whether the UPN belongs to an authorized DevOps/SecOps engineer using a managed workstation.',
      'Block Microsoft Graph Command Line Tools for standard users via Conditional Access or Enterprise Application assignment requirements.'
    ],
    pitfalls: 'Because Microsoft Graph Command Line Tools is a multi-tenant Microsoft first-party app, standard users can sometimes consent to broad scopes inside it unless "User assignment required" or Enterprise App restrictions are enforced.',
    faqs: [
      { q: 'Why do attackers love AppId 14d82eec-204b-4c2f-b7e8-296a70dab67e?', a: 'It is Microsoft’s official Graph PowerShell app ID, so it is pre-trusted in many tenants and rarely blocked by default.' },
      { q: 'Can I require admin approval to use Graph PowerShell?', a: 'Yes! Locate Microsoft Graph Command Line Tools in Enterprise Applications, set "Assignment required" to Yes, and assign only vetted admins.' },
      { q: 'Does AuditVane extract AppId fields from Purview and Entra logs?', a: 'Yes, AuditVane normalizes AppId/appDisplayName into the ClientApp column and displays full AppAccessContext in the Inspector.' }
    ],
    relatedSlugs: [
      'device-code-phishing-detection-in-entra-id-sign-in-logs',
      'clientinfostring-values-in-exchange-online-audit-logs-explained',
      'enterprise-application-enterprise-app-backdoor-persistence-checklist'
    ]
  },
  {
    slug: 'federated-identity-and-saml-golden-ticket-indicators-in-entra-logs',
    title: 'Federated Identity & SAML / Golden SAML Indicators in Entra Audit Logs',
    description: 'Detect rogue ADFS trust modifications, federation domain updates, and anomalous SAML token issuers in Microsoft 365 and Entra logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Golden SAML Set-MsolDomainAuthentication Entra logs',
    mitreId: 'T1606.002 / T1484.002',
    readTime: '6 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Federation tampering and Golden SAML persistence appear in Entra Audit Logs as "Set federation settings on domain", "Set domain authentication", or "Add/Update verified domain"—allowing an attacker who steals or injects an ADFS token-signing certificate to mint valid SAML assertions for any cloud user without passwords or MFA.',
    intro: 'In hybrid Microsoft 365 environments using ADFS, Ping, or Okta federation, modifying a domain’s federation settings or swapping the TokenSigningCertificate creates a stealth cross-environment backdoor (MITRE T1484.002).',
    deepDive: 'Even in cloud-only tenants, an attacker with Global Admin or Hybrid Identity Admin rights can convert a secondary domain to Federated authentication pointing at an attacker-controlled SAML IdP, instantly hijacking authentication for every UPN under that domain.',
    fieldTable: [
      ['Set federation settings on domain', 'Changed SAML IdP URL or signing cert', 'Critical unless planned IAM migration'],
      ['Set domain authentication', 'Switched Managed <-> Federated mode', 'Can bypass Entra Conditional Access MFA'],
      ['Update domain', 'Modified verified domain properties', 'Inspect ModifiedProperties new/old certs'],
      ['tokenIssuerType = Federated', 'Auth validated via external SAML IdP', 'Verify IssuerUri matches legitimate IdP']
    ],
    jsonTitle: 'Federation Setting Mutation in Entra Audit Logs',
    jsonSample: '{\n  "activityDisplayName": "Set federation settings on domain",\n  "category": "DirectoryManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "hybrid.admin@contoso-demo.invalid", "ipAddress": "185.220.101.45" } },\n  "targetResources": [{ "displayName": "contoso-demo.invalid" }]\n}',
    commandTitle: 'Inspect Current Federation Certificates & Issuers',
    commandSample: 'Get-MgDomainFederationConfiguration -DomainId "domain.com" | Format-List IssuerUri, PassiveSignInUri, SigningCertificate',
    triageSteps: [
      'Search exported Entra Audit and Purview UAL files in AuditVane for "federation" or "domain authentication".',
      'Compare active SigningCertificate thumbprints against your documented ADFS/Okta/Ping certificates.',
      'Rotate ADFS token-signing certificates immediately if on-prem ADFS server compromise is suspected.'
    ],
    pitfalls: 'Adding a new rogue verified domain or switching an unused subsidiary domain to Federated lets attackers mint tokens without disturbing your primary corporate users’ logins.',
    faqs: [
      { q: 'Does Entra MFA protect against Golden SAML if the IdP is compromised?', a: 'Only if Entra requires its own additional cloud MFA or phishing-resistant MFA beyond the federated SAML claim (SupportsMfa = false or EnforceCloudMFA).' },
      { q: 'How often do legitimate federation certificates change?', a: 'Typically once per year during planned ADFS/IdP certificate rollover—any unexpected change warrants immediate review.' },
      { q: 'Can AuditVane inspect ModifiedProperties on domain events?', a: 'Yes, clicking any row in AuditVane opens the full flattened key/value table including ModifiedProperties.' }
    ],
    relatedSlugs: [
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'entra-id-password-reset-and-sspr-abuse-audit-trail-investigation',
    title: 'Entra ID Password Reset & SSPR Abuse Audit Trail Investigation',
    description: 'Investigate unauthorized Reset user password and Self-Service Password Reset (SSPR) events in Microsoft Entra Audit and Purview logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Reset user password SSPR Entra audit log',
    mitreId: 'T1098',
    readTime: '5 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Unauthorized password resets in Entra ID emit "Reset user password" (initiated by an admin/helpdesk account) or "Self-service password reset flow activity" in Entra Audit Logs. AuditVane rule AV-011 flags Reset user password events as Critical so analysts immediately spot compromised helpdesk accounts taking over executive identities.',
    intro: 'Helpdesk and Password Administrator accounts are prime social-engineering targets: instead of phishing the CEO directly, attackers trick or compromise a support technician and reset the target executive’s password (or temporary access pass) in seconds.',
    deepDive: 'When investigating "Reset user password", always examine initiatedBy.user.userPrincipalName AND initiatedBy.user.ipAddress alongside targetResources[0].userPrincipalName. Cross-reference with "User started/completed SSPR" when checking whether an attacker leveraged stale recovery phone numbers.',
    fieldTable: [
      ['Reset user password', 'Admin/Helpdesk changed user password', 'Flagged Critical by AuditVane AV-011'],
      ['Self-service password reset', 'User/Attacker completed SSPR flow', 'Verify IP & auth method used (SMS/Email)'],
      ['Create Temporary Access Pass', 'Admin minted one-time bypass code', 'Can bypass MFA if issued by rogue admin!'],
      ['Change user password', 'User changed own password inside session', 'Watch after AiTM session theft']
    ],
    jsonTitle: 'Admin Password Reset Event in Entra Audit Logs',
    jsonSample: '{\n  "activityDisplayName": "Reset user password",\n  "category": "UserManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk1@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{ "userPrincipalName": "cfo@contoso-demo.invalid" }]\n}',
    commandTitle: 'Audit Recent Password Resets & TAP Issuances',
    commandSample: 'Get-MgAuditLogDirectoryAudit -Filter "activityDisplayName eq \'Reset user password\' or activityDisplayName eq \'Update user\'" -Top 100 | Select-Object ActivityDateTime, ActivityDisplayName, @{N="Actor";E={$_.InitiatedBy.User.UserPrincipalName}}',
    triageSteps: [
      'Check AV-011 hits in AuditVane to review every password reset and privilege escalation event.',
      'Verify whether Temporary Access Pass (TAP) was issued to any target account during the incident.',
      'Require Phishing-Resistant MFA or manager approval before Helpdesk can reset Tier-0 or executive accounts.'
    ],
    pitfalls: 'Issuing a Temporary Access Pass (TAP) bypasses standard MFA requirements by design—a compromised Authentication Administrator issuing a TAP onto an executive mailbox is a classic stealth takeover path.',
    faqs: [
      { q: 'Does Reset user password revoke existing sessions automatically?', a: 'No! Even after a password reset, active refresh tokens often survive unless Revoke-MgUserSignInSession is explicitly run.' },
      { q: 'Can an Authentication Administrator issue a Temporary Access Pass?', a: 'Yes, unless Protected Actions or tighter admin scoping restricts TAP creation.' },
      { q: 'Does AuditVane flag Reset user password?', a: 'Yes, rule AV-011 flags Reset user password events automatically.' }
    ],
    relatedSlugs: [
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  }
];

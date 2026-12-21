export const PILLAR_4_POSTS = [
  {
    slug: 'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
    layoutVariant: 'playbook',
    title: 'Investigating Illicit OAuth Consent Grants in Microsoft 365 & Entra Logs',
    description: 'Detect rogue third-party OAuth app phishing (Mail.Read, Files.Read.All) in Purview and Entra Audit logs and revoke attacker permissions.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'illicit OAuth consent grant M365 logs',
    mitreId: 'T1528 / T1550.001',
    readTime: '11 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'Illicit OAuth consent phishing tricks employees into approving a malicious multi-tenant cloud app requesting delegated Graph API permissions like Mail.Read, Mail.Send, or Files.Read.All—generating "Consent to application" and "Add OAuth2PermissionGrant" in Entra and Purview logs. Because tokens belong to the application, resetting the user’s password or MFA does NOT revoke attacker access.',
    intro: [
      'Illicit OAuth consent phishing—sometimes called "consent phishing" or "rogue app attacks"—is one of the most resilient access techniques against passwordless and MFA-hardened tenants. Instead of stealing passwords on a lookalike login domain, the attacker redirects the employee to Microsoft’s genuine consent prompt for an external app named something plausible like "Adobe Document Cloud Sync" or "DocuSign PDF Viewer".',
      'When the employee clicks Accept, Entra ID grants the attacker’s external app an independent refresh token carrying permissions (`Mail.Read`, `Files.ReadWrite.All`, `offline_access`) to access emails and SharePoint continuously via Microsoft Graph—completely bypassing subsequent user password resets and MFA changes.'
    ],
    deepDive: [
      'Whenever an OAuth consent completes, Microsoft Entra ID writes directory audit records across both the Entra Audit blade and Purview UAL (RecordType 8): `Add service principal` (registering the external app inside your tenant), `Consent to application` (logging the consenting user and IP), and `Add OAuth2PermissionGrant` (persisting the granted API scopes).',
      'AuditVane rule `AV-005` automatically catches `Consent to application`, `Add OAuth2PermissionGrant`, `Add app role assignment to service principal`, and `Add service principal credentials`—surfacing both user-consented phishing apps and admin-consented backdoors inside one triage panel.'
    ],
    scenario: [
      'During an AiTM compromise—or standalone consent phish—an HR Lead receives a shared-file link and clicks Accept on "DocuSign PDF Viewer Sync (Rogue App)" at 14:15 UTC. Even though no Inbox Rule is created, the attacker’s remote server immediately begins calling Graph `/me/messages` using `Mail.Read` and `offline_access`.',
      'Two days later, IT resets the HR Lead’s password after spotting an unfamiliar sign-in, yet confidential resumes continue leaking until the SOC drops Entra Audit JSON into AuditVane, catches `AV-005 Consent to application`, and deletes both the `OAuth2PermissionGrant` and the malicious `ServicePrincipal`.'
    ],
    fieldTable: [
      ['Consent to application', 'User or Admin clicked Accept on OAuth prompt', 'Inspect IP & targetResources.displayName (AV-005)'],
      ['Add OAuth2PermissionGrant', 'Delegated OAuth grant written to Entra directory', 'Check Scope string for Mail.*, Files.*, offline_access'],
      ['Add service principal', 'First time an external multi-tenant AppId enters tenant', 'Verify Publisher Verification & AppId reputation'],
      ['ConsentContext.IsAdminConsent = True', 'Privileged admin granted tenant-wide consent', 'App can access ALL employees—not just one victim!'],
      ['offline_access scope', 'Issues refresh token for long-lived background access', 'Lets rogue app poll mailboxes continuously'],
      ['AppAccessContext.ClientAppId', 'App GUID appearing inside Purview MailItemsAccessed', 'Proves exact mailboxes read by the illicit app']
    ],
    comparisonTitle: 'Standard Password Compromise vs. Illicit OAuth Consent Compromise',
    comparisonHeaders: ['Security Aspect', 'Stolen Password / AiTM Cookie', 'Illicit OAuth App Consent'],
    comparisonRows: [
      ['Credential Stolen?', 'User password / ESTSAUTH cookie', 'None — victim approves official Microsoft consent screen'],
      ['Stopped by Password Reset?', 'Partially (with Revoke-MgUserSignInSession)', 'NO — OAuth2PermissionGrant stays valid independently'],
      ['Access Channel', 'OWA, Outlook, IMAP, Graph interactive', 'Silent Microsoft Graph REST API (`Mail.Read`, `Files.Read`)'],
      ['Required Cleanup Command', 'Reset Password + Revoke Sessions', 'Remove-MgOauth2PermissionGrant + Remove-MgServicePrincipal']
    ],
    jsonTitle: 'Illicit OAuth Consent Audit Record in Entra JSON',
    jsonSample: '{\n  "id": "audit-9005",\n  "activityDateTime": "2026-12-02T14:15:09Z",\n  "activityDisplayName": "Consent to application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "hr.lead@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{\n    "displayName": "DocuSign PDF Viewer Sync (Rogue App)",\n    "modifiedProperties": [{ "displayName": "ConsentContext.Scope", "newValue": "Mail.Read Mail.Send offline_access" }]\n  }]\n}',
    jsonWalkthrough: [
      'Notice the dangerous combination inside `ConsentContext.Scope`: `Mail.Read`, `Mail.Send`, and `offline_access`—allowing the rogue app to both read every email AND send internal phishing indefinitely without ever logging in as the user interactively again.'
    ],
    commandTitle: 'Audit, Scope & Purge Illicit OAuth Grants via Microsoft Graph',
    commandSample: 'Connect-MgGraph -Scopes "DelegatedPermissionGrant.ReadWrite.All","Application.ReadWrite.All"\n# 1. List all delegated OAuth grants containing Mail, Files, or offline_access:\nGet-MgOauth2PermissionGrant -All | Where-Object { $_.Scope -match "Mail|Files|ReadWrite|offline_access" } |\n  Select-Object Id, ClientId, ConsentType, PrincipalId, Scope\n\n# 2. Remove malicious grant AND enterprise service principal:\nRemove-MgOauth2PermissionGrant -OAuth2PermissionGrantId "<GrantId>"\nRemove-MgServicePrincipal -ServicePrincipalId "<ClientId>"',
    commandOutputTitle: 'Sample Delegated Grant Discovery Output',
    commandOutputSample: 'Id                        ClientId                             ConsentType PrincipalId   Scope\n--                        --------                             ----------- -----------   -----\nxyz987654321              sp-rogue-app-object-id               Principal   hr-lead-guid  Mail.Read Mail.Send offline_access',
    triageSteps: [
      'Drop Entra Directory Audit JSON or Purview UAL CSV (RecordType 8) into AuditVane and click AV-005 findings.',
      'Inspect `ConsentContext.Scope` and `Target` AppId inside AuditVane’s Event Inspector.',
      'Check `ConsentContext.IsAdminConsent` (`AllPrincipals`): if True, treat the entire tenant—not just one user—as exposed.',
      'Run `Get-MgOauth2PermissionGrant` and delete the rogue grant via `Remove-MgOauth2PermissionGrant`.',
      'Delete or disable (`AccountEnabled = $false`) the Enterprise Application ServicePrincipal so no user can re-consent silently.',
      'Pivot on the rogue `ClientAppId` inside Purview `MailItemsAccessed` and `FileDownloaded` logs to scope every email and document fetched by the app.',
      'Lock down Entra Enterprise Applications -> Consent and permissions -> set User Consent to **Do not allow user consent** (or **Allow user consent for apps from verified publishers, for selected permissions** with Mail/Files excluded) and enable **Admin Consent Workflow**.'
    ],
    verificationChecklist: [
      'Malicious OAuth2PermissionGrant and ServicePrincipal completely removed from Entra ID.',
      'Purview MailItemsAccessed swept for AppAccessContext.ClientAppId matching the rogue app.',
      'Tenant-wide User OAuth Consent locked down so regular employees cannot approve Mail.Read or Files.Read.'
    ],
    pitfalls: [
      'Disabling a user account temporarily or resetting their password leaves an approved OAuth2PermissionGrant untouched—the app will resume calling Graph API the instant the account is re-enabled unless you delete the OAuth grant explicitly.',
      'Watch out for `AllPrincipals` grants: if a compromised Global Admin or Cloud App Admin consented to an app, it gains permissions across ALL mailboxes simultaneously.'
    ],
    faqs: [
      { q: 'Does Revoke-MgUserSignInSession revoke an approved third-party OAuth app?', a: 'It revokes user refresh tokens, yet if the app holds Admin Consent, application permissions, or can silently re-request tokens, the grant persists until explicitly removed with Remove-MgOauth2PermissionGrant.' },
      { q: 'Why do OAuth phishing kits request Mail.Read + offline_access?', a: 'Mail.Read grants full email retrieval while offline_access supplies a long-lived refresh token for continuous background access.' },
      { q: 'Does AuditVane catch OAuth consent grants automatically?', a: 'Yes! Rule AV-005 triggers High severity on Consent to application, Add OAuth2PermissionGrant, Add app role assignment, and Add service principal credentials.' },
      { q: 'How do I stop employees from falling for OAuth consent phishing?', a: 'Restrict User Consent in Entra ID to Admin-Consent-Only (or low-risk verified apps excluding Mail/Files scopes) so consent requests route to IT review.' }
    ],
    relatedSlugs: [
      'consent-to-application-vs-add-oauth2permissiongrant-log-analysis',
      'detecting-rogue-service-principal-secrets-and-certificate-additions',
      'enterprise-application-enterprise-app-backdoor-persistence-checklist'
    ]
  },
  {
    slug: 'consent-to-application-vs-add-oauth2permissiongrant-log-analysis',
    layoutVariant: 'reference',
    title: 'Consent to Application vs. Add OAuth2PermissionGrant: Log Correlation Guide',
    description: 'Understand how Entra ID pairs Consent to application, Add service principal, and Add OAuth2PermissionGrant events during OAuth abuse.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Consent to application Add OAuth2PermissionGrant',
    mitreId: 'T1528 / T1098.001',
    readTime: '9 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'In Microsoft Entra Audit Logs, a single user OAuth consent generates three correlated records sharing a correlationId: "Add service principal" (creating the local app instance if new), "Consent to application" (capturing the user, IP, and IsAdminConsent flag), and "Add OAuth2PermissionGrant" (recording the exact delegated API scopes persisted in Entra).',
    intro: [
      'When SOC analysts pull Entra Directory Audit logs during an application phishing investigation, seeing three separate events fire milliseconds apart for a single click can feel confusing: `Add service principal`, `Consent to application`, and `Add OAuth2PermissionGrant`.',
      'Each of those three audit records exposes a different critical piece of forensic evidence—and missing one means missing either the attacker’s origin IP, whether tenant-wide Admin Consent occurred, or the exact Graph scopes exposed.'
    ],
    deepDive: [
      'Tracing the sequence chronologically makes the architecture clear: first, if no enterprise instance of that multi-tenant AppId existed in your tenant before, Entra runs `Add service principal` (showing the global AppId and Publisher). Next, `Consent to application` logs who clicked Accept (`initiatedBy`), their `ipAddress`, and `ConsentContext.IsAdminConsent`.',
      'Finally, `Add OAuth2PermissionGrant` writes the actual permission object into Entra’s directory (`DelegatedPermissionGrant.Scope`, `ConsentType = Principal` vs. `AllPrincipals`, and the ServicePrincipal `id`). When an administrator grants daemon Application Permissions rather than Delegated User scopes, `Add app role assignment to service principal` replaces `Add OAuth2PermissionGrant`.'
    ],
    scenario: [
      'An analyst spots `Add OAuth2PermissionGrant` in a SIEM summary showing `Scope = User.Read Mail.ReadWrite`. On its own, `Add OAuth2PermissionGrant` sometimes obscures the consenting IP address inside system properties.',
      'Dropping the Entra Audit JSON into AuditVane and filtering by that row’s `correlationId` pulls up the paired `Consent to application` event 80 milliseconds earlier—revealing both `hr.lead@contoso.invalid` and attacker proxy `194.26.135.210`.'
    ],
    fieldTable: [
      ['1. Add service principal', 'First time an external app enters the tenant', 'Provides AppId, ServicePrincipal ObjectId & DisplayName'],
      ['2. Consent to application', 'Captures interactive consent decision', 'Provides initiating User, ClientIP & IsAdminConsent'],
      ['3. Add OAuth2PermissionGrant', 'Persists delegated user/all-principal scopes', 'Lists exact Scope string (e.g., Mail.ReadWrite)'],
      ['4. Add app role assignment to SP', 'Grants app-only daemon permissions (no user needed)', 'Highest risk—tenant-wide read/write without logins'],
      ['correlationId', 'Shared GUID across all 3 consent steps', 'Use inside AuditVane Search to view full event group'],
      ['ConsentType = AllPrincipals vs. Principal', 'Tenant-wide vs. single-user scope', 'AllPrincipals exposes EVERY mailbox in the company']
    ],
    comparisonTitle: 'Entra OAuth Audit Events Breakdown',
    comparisonHeaders: ['Audit Event Name', 'Scope Type', 'Key Forensic Field Inside ModifiedProperties'],
    comparisonRows: [
      ['Add service principal', 'Directory Object Creation', 'AppId, ServicePrincipalNames, AppDisplayName'],
      ['Consent to application', 'Consent Context & Actor', 'ConsentContext.IsAdminConsent, ConsentContext.IsAppOnly'],
      ['Add OAuth2PermissionGrant', 'Delegated Permissions', 'DelegatedPermissionGrant.Scope, ConsentType'],
      ['Add app role assignment to service principal', 'Application (Daemon) Permissions', 'AppRole.Value (e.g., Mail.ReadWrite, RoleManagement.ReadWrite.Directory)']
    ],
    jsonTitle: 'Paired Add OAuth2PermissionGrant ModifiedProperties Record',
    jsonSample: '{\n  "activityDateTime": "2026-12-02T14:15:09.180Z",\n  "activityDisplayName": "Add OAuth2PermissionGrant",\n  "category": "ApplicationManagement",\n  "correlationId": "c8812f10-44ab-49d1-8899-112233445566",\n  "targetResources": [{\n    "type": "ServicePrincipal",\n    "id": "sp-object-id-8812",\n    "modifiedProperties": [\n      { "displayName": "DelegatedPermissionGrant.Scope", "newValue": "User.Read Mail.ReadWrite offline_access" },\n      { "displayName": "DelegatedPermissionGrant.ConsentType", "newValue": "Principal" }\n    ]\n  }]\n}',
    jsonWalkthrough: [
      'Searching `c8812f10-44ab-49d1-8899-112233445566` inside AuditVane immediately binds this exact `DelegatedPermissionGrant.Scope` (`Mail.ReadWrite offline_access`) with the user IP from `Consent to application`.'
    ],
    commandTitle: 'Correlate Full Consent Chain by CorrelationId via Graph & KQL',
    commandSample: '// Sentinel KQL correlation:\nAuditLogs\n| where OperationName in ("Add service principal","Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal")\n| summarize Operations=make_set(OperationName), Actors=make_set(InitiatedBy.user.userPrincipalName), Targets=make_set(TargetResources) by CorrelationId\n\n# PowerShell Graph filter:\nGet-MgAuditLogDirectoryAudit -Filter "correlationId eq \'c8812f10-44ab-49d1-8899-112233445566\'" | Select-Object ActivityDateTime, ActivityDisplayName, Category',
    commandOutputTitle: 'Sample CorrelationId Event Bundle',
    commandOutputSample: 'ActivityDateTime         ActivityDisplayName         Category\n----------------         -------------------         --------\n2026-12-02T14:15:09.050Z Add service principal       ApplicationManagement\n2026-12-02T14:15:09.110Z Consent to application      ApplicationManagement\n2026-12-02T14:15:09.180Z Add OAuth2PermissionGrant   ApplicationManagement',
    triageSteps: [
      'Drop Entra Directory Audit JSON or Purview UAL CSV into AuditVane and click AV-005 alerts.',
      'Open any `Consent to application` or `Add OAuth2PermissionGrant` row and copy its `correlationId`.',
      'Filter AuditVane by that `correlationId` to inspect all paired events (service principal creation, actor IP, and final granted scopes) together.',
      'Check `ConsentType` and `IsAdminConsent` carefully—if `AllPrincipals` / `True`, audit the initiating admin account for compromise too.',
      'Extract the `ServicePrincipal` object ID (`sp-object-id-8812`) and remove both the permission grant and the enterprise app.'
    ],
    verificationChecklist: [
      'All three correlated OAuth audit events analyzed for actor IP, admin-consent scope, and exact Graph permissions.',
      'OAuth2PermissionGrant and ServicePrincipal deleted from Entra ID.',
      'Service Principal Sign-In logs checked for the same AppId.'
    ],
    pitfalls: [
      'Do not panic blindly over benign `User.Read` consents (which only allow reading basic display name/profile), yet NEVER ignore `Mail.*`, `Files.*`, `Notes.*`, `Calendars.*`, or `Directory.*` scopes—especially paired with `offline_access`.',
      'Remember that `Add app role assignment to service principal` creates app-only daemon access without any entry in `Get-MgOauth2PermissionGrant`—you must check `Get-MgServicePrincipalAppRoleAssignment` separately!'
    ],
    faqs: [
      { q: 'Can an admin consent give an app access to every employee’s mailbox?', a: 'Yes! Admin consent (`ConsentType = AllPrincipals`) or an Application Role Assignment grants tenant-wide permissions across all users.' },
      { q: 'Where are granted scopes stored in Purview UAL CSV exports?', a: 'Inside AuditData.ModifiedProperties as ConsentContext.Scope or DelegatedPermissionGrant.Scope—which AuditVane flattens automatically.' },
      { q: 'What is the difference between Delegated permissions and App Role Assignments?', a: 'Delegated permissions act on behalf of a signed-in user (OAuth2PermissionGrant), while App Role Assignments act silently as a daemon app across the entire tenant.' },
      { q: 'Does AuditVane handle both Entra JSON and Purview CSV consent logs?', a: 'Yes—rule AV-005 evaluates both schemas seamlessly.' }
    ],
    relatedSlugs: [
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'detecting-rogue-service-principal-secrets-and-certificate-additions',
      'microsoft-graph-powershell-and-app-only-token-abuse-detection'
    ]
  },
  {
    slug: 'detecting-rogue-service-principal-secrets-and-certificate-additions',
    layoutVariant: 'hunting',
    title: 'Detecting Rogue Service Principal Secrets & Certificate Additions in Entra Logs',
    description: 'Catch stealth cloud backdoors where attackers add new client secrets or certificates to existing Entra apps via Add service principal credentials.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add service principal credentials audit log',
    mitreId: 'T1098.001',
    readTime: '9 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'Rather than registering an obvious brand-new rogue app, sophisticated intruders append a second client secret or X.509 certificate onto an existing high-privilege Entra Enterprise Application or App Registration—emitting "Add service principal credentials" or "Update application – Certificates and secrets management". AuditVane rule AV-005 flags every credential addition.',
    intro: [
      'Creating a new malicious App Registration named "BackdoorSync" triggers immediate scrutiny from SIEM rules and enterprise application inventories. Advanced adversaries skip creating new apps altogether and instead target an existing, fully authorized internal automation app—such as an HR sync connector or Microsoft 365 backup tool that already holds `Mail.ReadWrite` or `Directory.ReadWrite.All`.',
      'Because Microsoft Entra ID allows an application object or service principal to carry multiple simultaneous active `PasswordCredentials` (client secrets) and `KeyCredentials` (X.509 certificates), adding a second 24-month secret breaks zero production workflows and grants the attacker silent, passwordless daemon API access.'
    ],
    deepDive: [
      'Monitor Entra Directory Audit logs and Purview RecordType 8 closely for `Add service principal credentials`, `Update application - Certificates and secrets management`, and `Update service principal`. Inside `ModifiedProperties`, inspect `KeyDescription`, `KeyType` (`Password` vs. `AsymmetricX509Cert`), `KeyUsage`, and `KeyIdentifier` (thumbprint/GUID).',
      'Crucially, attackers don’t need Global Administrator to plant this backdoor: Application Administrator, Cloud Application Administrator, or simply being listed as an **Owner** of a powerful App Registration suffices!'
    ],
    scenario: [
      'An attacker compromises a DevOps engineer who was left listed as an Owner on a legacy `HR-Workday-Connector` App Registration holding `User.ReadWrite.All` and `Mail.Read` app roles. The attacker runs a single Graph API call adding a new client secret named `ci-temp-key` valid for two years.',
      'HR sync continues working uninterrupted, yet the attacker uses that client secret with `client_credentials` OAuth flow from a foreign VPS to query employee data—caught only when the SOC sweeps Entra logs in AuditVane (`AV-005`) and checks `ServicePrincipalSignInLogs` for unexpected source IPs.'
    ],
    fieldTable: [
      ['Add service principal credentials', 'Client secret or cert added onto Service Principal', 'Flagged High by AuditVane AV-005; check KeyId'],
      ['Update application - Certificates and secrets', 'Secret/cert added onto App Registration', 'Very rare outside scheduled CI secret rotation'],
      ['KeyType = AsymmetricX509Cert', 'Public key certificate uploaded for app-only auth', 'Allows silent certificate-signed JWT assertion logins'],
      ['KeyType = Password', 'New client secret generated', 'Verify change ticket with listed Application Owner'],
      ['Add owner to application / service principal', 'Attacker added themselves as app owner', 'Precursor enabling future secret injection'],
      ['Service Principal Sign-Ins', 'Daemon client_credentials token acquisitions', 'Spot anomalous external IPs using the AppId']
    ],
    commandTitle: 'Sweep Multi-Secret Apps & Audit Credential Additions via Graph',
    commandSample: 'Connect-MgGraph -Scopes "Application.Read.All","AuditLog.Read.All"\n# 1. List App Registrations carrying multiple active secrets or certificates:\nGet-MgApplication -All | Where-Object { $_.PasswordCredentials.Count -gt 1 -or $_.KeyCredentials.Count -gt 1 } |\n  Select-Object DisplayName, AppId, @{N="Secrets";E={$_.PasswordCredentials.Count}}, @{N="Certs";E={$_.KeyCredentials.Count}}\n\n# 2. Inspect exact secret creation timestamps & display names on a target app:\n(Get-MgApplication -Filter "displayName eq \'HR-Workday-Connector\'").PasswordCredentials | Format-Table DisplayName, KeyId, StartDateTime, EndDateTime',
    commandOutputTitle: 'Sample Multi-Secret Anomaly Output',
    commandOutputSample: 'DisplayName          StartDateTime        EndDateTime          KeyId\n-----------          -------------        -----------          -----\nProd-Workday-Key     2026-01-10T00:00:00Z 2027-01-10T00:00:00Z 1111aaaa-2222-bbbb-3333-cccc4444dddd\nci-temp-key          2026-12-02T14:22:00Z 2028-12-02T14:22:00Z 9999ffff-8888-eeee-7777-dddd6666cccc  <-- ROGUE',
    comparisonTitle: 'New Rogue App vs. Secret Injection on Existing Trusted App',
    comparisonHeaders: ['Technique', 'Visibility in Enterprise Apps List', 'Key Detection Signal'],
    comparisonRows: [
      ['Create Brand-New Malicious App', 'High — new unverified displayName stands out', 'Add application + Consent to application'],
      ['Inject Secret/Cert on Existing App', 'Stealthy — existing trusted vendor/internal name unchanged', 'Add service principal credentials / Update application - Certificates and secrets']
    ],
    jsonTitle: 'Service Principal Credential Backdoor Event in Entra Audit JSON',
    jsonSample: '{\n  "activityDateTime": "2026-12-02T14:22:00Z",\n  "activityDisplayName": "Add service principal credentials",\n  "category": "ApplicationManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "devops.lead@contoso-demo.invalid", "ipAddress": "185.220.101.45" } },\n  "targetResources": [{\n    "displayName": "HR-Workday-Connector",\n    "id": "sp-object-id-9912",\n    "modifiedProperties": [{ "displayName": "KeyDescription", "newValue": "[KeyIdentifier=9999ffff...,KeyType=Password,KeyUsage=Verify]" }]\n  }]\n}',
    jsonWalkthrough: [
      'Notice `KeyIdentifier` inside `ModifiedProperties` identifies the exact `KeyId` added (`9999ffff...`) so engineers can surgically remove the malicious secret without breaking `Prod-Workday-Key` during business hours.'
    ],
    triageSteps: [
      'Load Entra Directory Audit JSON and Purview UAL CSV into AuditVane and inspect all AV-005 findings.',
      'Verify every `Add service principal credentials` and `Update application - Certificates and secrets` event against CI/CD rotation tickets.',
      'Run the PowerShell sweep above across ALL App Registrations and Enterprise Service Principals holding multiple secrets/certificates.',
      'Audit `Add owner to application` and `Add owner to service principal` events to catch owner-level privilege escalation.',
      'Remove unrecognized `KeyId` credentials via `Remove-MgApplicationPassword` / `Remove-MgServicePrincipalPassword` and check `Service Principal Sign-Ins` for that `AppId`.',
      'Enforce Entra App Governance / Credential Policies banning >1-year secrets and migrating internal apps to certificate or Federated Workload Identity credentials.'
    ],
    verificationChecklist: [
      'Unrecognized secrets and certificates removed by exact KeyId.',
      'Service Principal Sign-Ins for affected AppIds confirmed clean of foreign VPS IPs.',
      'App Registration Ownership restricted to dedicated engineering groups rather than individual accounts.'
    ],
    pitfalls: [
      'Remember that secrets added directly onto the **Service Principal** object (`Add service principal credentials`) do NOT appear on the parent **App Registration** blade in Entra Portal! Always inspect both `Get-MgApplication` AND `Get-MgServicePrincipal` credentials during an audit.',
      'If a rogue secret was added to a multi-tenant Microsoft-owned or SaaS vendor ServicePrincipal, verify via `Get-MgServicePrincipal -ServicePrincipalId <id>`.'
    ],
    faqs: [
      { q: 'Does adding a second client secret disrupt the legitimate application?', a: 'No! That is precisely why attackers abuse it—the legitimate app continues authenticating smoothly with Key #1 while the attacker authenticates silently with Key #2.' },
      { q: 'Does Purview UAL log service principal credential additions?', a: 'Yes, RecordType 8 captures both Add service principal credentials and Update application certificate/secret updates inside Purview UAL.' },
      { q: 'How do I check if a rogue secret was actually used to access data?', a: 'Export Entra Service Principal Sign-In logs (`AADServicePrincipalSignInLogs`) filtered by that AppId and inspect source IP addresses.' },
      { q: 'Who can add secrets to an App Registration?', a: 'Global Admins, Application Administrators, Cloud Application Administrators, and any regular user listed as an Owner of that specific App Registration.' }
    ],
    relatedSlugs: [
      'enterprise-application-enterprise-app-backdoor-persistence-checklist',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'microsoft-graph-powershell-and-app-only-token-abuse-detection'
    ]
  },
  {
    slug: 'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
    layoutVariant: 'playbook',
    title: 'Hunting Privileged Role Escalations (Global Admin & Exchange Admin) in Entra Logs',
    description: 'Detect unauthorized privilege escalation via Add member to role and Add eligible member to role in Entra ID and Purview Audit Logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add member to role Global Admin Entra audit log',
    mitreId: 'T1098.003',
    readTime: '10 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'When an intruder elevates a compromised user or service principal to Global Administrator, Exchange Administrator, or Application Administrator, Entra ID and Purview UAL emit "Add member to role" (permanent active grant) or "Add eligible member to role" (PIM eligibility grant). AuditVane rule AV-011 immediately flags all directory role mutations as Critical.',
    intro: [
      'Privilege escalation in Microsoft 365 requires zero kernel exploits or malware. Compromising a single Privileged Role Administrator, Global Administrator, or misconfigured automation Service Principal lets an attacker grant Global Administrator or Exchange Administrator to a dormant test user or backdoor service principal in one API call.',
      'Even more subtly, attackers operating inside PIM-enabled organizations grant themselves *eligible* (dormant) role assignments rather than permanent active assignments so they stay invisible in standard active Global Admin exports until they choose to activate.'
    ],
    deepDive: [
      'Monitor both Entra Directory Audit Logs and Purview UAL (RecordType 8) for `Add member to role`, `Add eligible member to role`, `Add scoped member to role`, and `Add member to role outside of PIM`. Inside `ModifiedProperties` or `Target`, look for `Role.DisplayName`—specifically Tier-0 roles capable of escalating or capturing data across the tenant.',
      'Tier-0 Entra roles aren’t limited to Global Administrator: Privileged Role Administrator can assign Global Admin, Exchange Administrator can grant FullAccess/Transport Rules across every mailbox, Application Administrator can inject secrets onto privileged apps, and Authentication Administrator can reset MFA/TAP on non-Tier-0 targets.'
    ],
    scenario: [
      'After hijacking a contractor’s Entra session (`104.28.221.14`), the attacker discovers the contractor holds an unguarded Privileged Role Administrator assignment. At 19:05 UTC, the attacker assigns Exchange Administrator permanently to `svc-backup-sync@contoso-demo.invalid`, then uses that service account four minutes later to trigger a tenant-wide eDiscovery search.',
      'Dropping the Purview UAL CSV into AuditVane triggers `AV-011` (Critical: `Add member to role -> Exchange Administrator`) and `AV-012` (`New-ComplianceSearchAction`) side by side, linking both steps cleanly to the same IP.'
    ],
    fieldTable: [
      ['Add member to role', 'Permanent active Entra directory role assignment', 'Critical if target role is Tier-0 (AV-011)'],
      ['Add eligible member to role', 'PIM eligibility backdoor assignment', 'Stealthier persistence—can activate later on demand'],
      ['Add scoped member to role', 'Administrative Unit-scoped role grant', 'Verify scope boundaries (e.g., AU vs. "/" root)'],
      ['ModifiedProperties -> Role.DisplayName', 'Exact human name of granted Entra role', 'Watch Global, Priv Role, Exchange, App, Auth Admin'],
      ['Target[].ID / userPrincipalName', 'Account or Service Principal receiving privilege', 'Investigate recipient account immediately'],
      ['DirectoryScopeId = "/"', 'Tenant-wide directory scope', 'Indicates unrestricted cross-tenant authority']
    ],
    comparisonTitle: 'High-Impact Entra Directory Roles & Attack Capabilities',
    comparisonHeaders: ['Entra Role Name', 'What an Attacker Gains Immediately', 'AuditVane Detection'],
    comparisonRows: [
      ['Global Administrator', 'Complete control over Entra, M365, Azure & eDiscovery', 'AV-011 Critical (`Add member to role`)'],
      ['Privileged Role Administrator', 'Can promote any user/SP to Global Administrator', 'AV-011 Critical + PIM setting alerts'],
      ['Exchange Administrator', 'FullAccess to all mailboxes, Transport Rules & Forwarding', 'AV-011 Critical + AV-008 forwarding'],
      ['Application / Cloud App Admin', 'Inject secrets onto existing apps & grant OAuth consent', 'AV-011 Critical + AV-005 app alerts'],
      ['Authentication Administrator', 'Reset passwords, clear MFA, issue Temporary Access Passes', 'AV-011 Critical + AV-004 MFA alerts']
    ],
    jsonTitle: 'Privileged Role Grant in Purview UAL AuditData',
    jsonSample: '{\n  "CreationTime": "2026-12-03T19:05:44Z",\n  "Operation": "Add member to role",\n  "RecordType": 8,\n  "Workload": "AzureActiveDirectory",\n  "UserId": "it.contractor@contoso-demo.invalid",\n  "ClientIP": "104.28.221.14",\n  "Target": [{ "ID": "svc-backup-sync@contoso-demo.invalid" }],\n  "ModifiedProperties": [{ "Name": "Role.DisplayName", "NewValue": "Exchange Administrator" }]\n}',
    jsonWalkthrough: [
      'Here `UserId` (`it.contractor`) granted `Exchange Administrator` (`ModifiedProperties.Role.DisplayName`) to a completely different service account (`svc-backup-sync`)—classic lateral privilege persistence.'
    ],
    commandTitle: 'Audit All Permanent & PIM-Eligible Entra Role Assignments via Graph',
    commandSample: 'Connect-MgGraph -Scopes "RoleManagement.Read.Directory"\n# 1. Active / Permanent role assignments:\nGet-MgRoleManagementDirectoryRoleAssignment -All | ForEach-Object {\n  $role = (Get-MgRoleManagementDirectoryRoleDefinition -UnifiedRoleDefinitionId $_.RoleDefinitionId).DisplayName\n  [PSCustomObject]@{ Role = $role; PrincipalId = $_.PrincipalId; Scope = $_.DirectoryScopeId }\n} | Sort-Object Role\n\n# 2. PIM Eligible role assignments (catches dormant backdoors!):\nGet-MgRoleManagementDirectoryRoleEligibilitySchedule -All | Format-Table PrincipalId, RoleDefinitionId, Status, DirectoryScopeId',
    commandOutputTitle: 'Sample Active Directory Role Audit Output',
    commandOutputSample: 'Role                   PrincipalId                          Scope\n----                   -----------                          -----\nExchange Administrator svc-backup-sync-guid                 /   <-- VERIFY!\nGlobal Administrator   bg-emerg-9941-guid                   /',
    triageSteps: [
      'Drop Entra Directory Audit JSON or Purview UAL CSV into AuditVane and click AV-011 Critical findings.',
      'Inspect `Role.DisplayName`, `Target`, and `UserId` inside AuditVane’s Event Inspector.',
      'Sweep BOTH active role assignments (`Get-MgRoleManagementDirectoryRoleAssignment`) AND PIM eligible assignments (`Get-MgRoleManagementDirectoryRoleEligibilitySchedule`).',
      'Also audit Role-Assignable Security Groups (`isAssignableToRole eq true`), because adding a user into a role-assignable group logs `Add member to group` rather than `Add member to role`!',
      'Remove unauthorized permanent/eligible assignments immediately and reset + revoke tokens on BOTH the initiating admin and the newly elevated account.',
      'Audit Azure Subscription IAM (`User Access Administrator` toggle in Entra Properties) to confirm the compromised Global Admin did not elevate into Azure cloud VMs or Sentinel.'
    ],
    verificationChecklist: [
      'Active and PIM-eligible Global/Privileged/Exchange/App Admin lists reconciled 100% against approved IAM records.',
      'Role-assignable Entra groups audited for unauthorized memberships.',
      'Entra Azure-subscription "Access management for Azure resources" switch verified disabled.'
    ],
    pitfalls: [
      'A classic detection blind spot: **Role-Assignable Groups**! If an organization grants Global Admin or Exchange Admin to an Entra group (`isAssignableToRole = true`), adding an attacker to that group emits `Add member to group` rather than `Add member to role`—always include role-assignable group IDs in your SIEM monitoring.',
      'Also remember that a Global Administrator can flip "Access management for Azure resources" on inside Entra Properties to grant themselves `User Access Administrator` over every Azure subscription.'
    ],
    faqs: [
      { q: 'Why watch Add eligible member to role as closely as permanent assignments?', a: 'Because attackers add themselves as PIM Eligible to hide from standard active-admin checks and activate Global Admin only when ready to strike.' },
      { q: 'Does Purview UAL log Entra role escalations?', a: 'Yes, RecordType 8 (AzureActiveDirectory) retains Entra role additions and removals in Purview UAL for 180 days.' },
      { q: 'Can adding someone to an Entra group grant Global Admin?', a: 'Yes, if the group has isAssignableToRole enabled and holds a directory role—so monitor membership changes on all role-assignable groups.' },
      { q: 'Does AuditVane catch role escalations automatically?', a: 'Yes! Rule AV-011 triggers Critical on Add member to role, Add eligible member to role, Update role setting, and Reset user password.' }
    ],
    relatedSlugs: [
      'pim-privileged-identity-management-activation-forensics-and-anomalies',
      'break-glass-emergency-account-monitoring-in-entra-sign-in-logs',
      'add-mailboxpermission-fullaccess-delegation-persistence-detection'
    ]
  },
  {
    slug: 'pim-privileged-identity-management-activation-forensics-and-anomalies',
    layoutVariant: 'walkthrough',
    title: 'PIM (Privileged Identity Management) Activation Forensics & Anomaly Hunting',
    description: 'Investigate suspicious Entra ID PIM role activations, justification text spoofing, and skipped MFA prompts in Entra Audit and Sign-In logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Entra PIM activation audit log forensics',
    mitreId: 'T1078 / T1098.003',
    readTime: '9 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Entra Privileged Identity Management (PIM) logs role activations as "Add member to role completed (PIM activation)" alongside user-entered Justification text and initiator IP. During an AiTM takeover of an eligible admin, the attacker activates Global or Exchange Admin inside the stolen session—often entering generic justification text like "maintenance" or tampering with "Update role setting in PIM".',
    intro: [
      'Deploying Microsoft Entra Privileged Identity Management (PIM) eliminates standing Global Administrators—dramatically shrinking day-to-day attack surface. Yet PIM is not magic armor against session hijacking: if an eligible admin falls for an Evilginx AiTM lure while un-elevated, the attacker sitting inside that stolen session can click straight into PIM and activate Global Administrator unless PIM enforces a fresh Conditional Access Authentication Context with Phishing-Resistant MFA.',
      'Investigating PIM audit trails lets defenders catch both unauthorized admin activations and stealth policy weakening.'
    ],
    deepDive: [
      'In Entra Audit Logs (and Purview RecordType 8), watch three distinct PIM signals: `Add member to role requested (PIM activation)` / `Add member to role completed (PIM activation)`, `Update role setting in PIM` (which exposes someone turning off approval gates, dropping MFA on activation, or extending maximum activation windows to 24 hours), and `Add eligible member to role`.',
      'Always correlate the PIM activation timestamp against the administrator’s Entra Interactive and Non-Interactive Sign-In logs over the preceding 15 minutes: if the admin signed in from Houston at 13:50 UTC, yet PIM activation came from a Frankfurt IP (`194.26.135.210`) at 14:04 UTC, you have undeniable proof of AiTM privilege elevation.'
    ],
    scenario: [
      'An eligible Exchange Administrator opens a phishing PDF at 13:55 UTC on an AiTM proxy. At 14:04 UTC, the attacker triggers `Add member to role completed (PIM activation)` for `Exchange Administrator` with `resultReason: "urgent maintenance"` from `194.26.135.210`.',
      'Because PIM only checked whether the existing browser cookie already contained an MFA claim rather than demanding a fresh FIDO2 tap via Conditional Access Authentication Context, elevation succeeds immediately—until AuditVane (`AV-011` + `AV-009`) correlates the Frankfurt IP with the PIM event.'
    ],
    fieldTable: [
      ['Add member to role completed (PIM activation)', 'Eligible admin activated directory role', 'Cross-check IP, SessionId & ticket number in Justification'],
      ['Update role setting in PIM', 'Modified MFA, approval, or duration rule', 'Flagged Critical by AuditVane AV-011'],
      ['resultReason / Justification', 'Free-text justification supplied by user', 'Compare against real ITSM change tickets (look for ".")'],
      ['ExpirationDuration', 'How long elevated privilege lasts', 'Look for 8h–24h abnormal max-duration pulls'],
      ['TicketNumber', 'Optional ITSM reference field', 'Blank or bogus "1234" warrants verification'],
      ['CA Authentication Context', 'Forces fresh FIDO2/Compliant check on PIM activate', 'Best defense against stolen AiTM session elevation']
    ],
    comparisonTitle: 'Weak PIM Configuration vs. AiTM-Resistant PIM Hardening',
    comparisonHeaders: ['PIM Setting', 'Vulnerable to AiTM Session Theft?', 'Recommended Hardened Control'],
    comparisonRows: [
      ['Require Azure MFA on activation (Legacy)', 'YES — satisfied by existing stolen MFA cookie', 'Switch to Require Entra Conditional Access Authentication Context'],
      ['Phishing-Resistant MFA Auth Context', 'NO — forces fresh FIDO2/Passkey tap at activation', 'Bind Tier-0 roles to Phishing-Resistant Auth Strength Context'],
      ['Require Approval on Global Admin', 'Mitigates single-admin takeover', 'Require peer approval from 2nd verified Tier-0 admin'],
      ['Maximum Activation Duration', '8–24 hours gives attacker wide dwell window', 'Cap Global/Priv Role Admin activations to 1–4 hours']
    ],
    jsonTitle: 'PIM Activation Event in Entra Directory Audit JSON',
    jsonSample: '{\n  "activityDateTime": "2026-12-02T14:04:19Z",\n  "activityDisplayName": "Add member to role completed (PIM activation)",\n  "category": "RoleManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "sysadmin@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{ "displayName": "Exchange Administrator", "type": "Role" }],\n  "resultReason": "urgent maintenance"\n}',
    jsonWalkthrough: [
      'Notice `initiatedBy.user.ipAddress` (`194.26.135.210`) alongside `resultReason: "urgent maintenance"`—comparing this IP directly against the admin’s Entra Sign-In JSON exposes the compromised session instantly.'
    ],
    commandTitle: 'Inspect Active PIM Schedules & Audit PIM Activations via Graph',
    commandSample: 'Connect-MgGraph -Scopes "RoleManagement.Read.Directory","AuditLog.Read.All"\n# 1. Inspect currently active PIM role activations:\nGet-MgRoleManagementDirectoryRoleAssignmentScheduleInstance -All |\n  Where-Object { $_.AssignmentType -eq "Activated" } |\n  Format-Table PrincipalId, RoleDefinitionId, StartDateTime, EndDateTime\n\n# 2. Query recent PIM activation & setting audit logs:\nGet-MgAuditLogDirectoryAudit -Filter "category eq \'RoleManagement\'" -Top 100 |\n  Where-Object { $_.ActivityDisplayName -match "PIM|role setting" } |\n  Select-Object ActivityDateTime, ActivityDisplayName, ResultReason, @{N="Actor";E={$_.InitiatedBy.User.UserPrincipalName}}',
    commandOutputTitle: 'Sample Active PIM Elevation Audit',
    commandOutputSample: 'ActivityDateTime     ActivityDisplayName                         ResultReason        Actor\n----------------     -------------------                         ------------        -----\n2026-12-02T14:04:19Z Add member to role completed (PIM activation) urgent maintenance  sysadmin@contoso.invalid',
    triageSteps: [
      'Drop Entra Directory Audit JSON and Sign-In JSON together into AuditVane and inspect AV-011 findings.',
      'Review every `PIM activation` and `Update role setting` event alongside the actor’s Entra Sign-In IP and `riskLevelDuringSignIn`.',
      'Verify `resultReason` strings directly against approved change-management / helpdesk tickets.',
      'If suspicious, immediately deactivate the active PIM assignment in Entra PIM, revoke user sessions (`Revoke-MgUserSignInSession`), and reset admin credentials.',
      'Upgrade PIM role settings for Global Admin, Privileged Role Admin, and Exchange Admin to require **Conditional Access Authentication Context** enforcing Phishing-Resistant MFA (FIDO2) and peer approval.'
    ],
    verificationChecklist: [
      'All currently Activated PIM assignments checked and unauthorized ones deactivated.',
      'Update role setting in PIM audited to verify MFA, approval, and max duration weren’t weakened.',
      'Tier-0 PIM roles linked to Conditional Access Authentication Context (Phishing-Resistant MFA).'
    ],
    pitfalls: [
      'A widely misunderstood quirk in Entra PIM: checking "Require Azure MFA on activation" inside PIM role settings ONLY checks whether the user’s current session token already holds an MFA claim—meaning a stolen AiTM session satisfies it silently with zero prompt! Only Conditional Access **Authentication Context** with Sign-In Frequency (`Every time`) + Phishing-Resistant MFA forces a fresh hardware key check at activation.',
      'Also watch `Update role setting in PIM`: an attacker who already holds Privileged Role Admin can lower activation rules first before elevating.'
    ],
    faqs: [
      { q: 'Can an AiTM attacker activate PIM without knowing the admin’s MFA device?', a: 'Yes, unless PIM uses Conditional Access Authentication Context configured with Sign-In Frequency Every Time and Phishing-Resistant MFA.' },
      { q: 'How do attackers abuse Update role setting in PIM?', a: 'They disable peer approval, turn off activation notifications, or expand activation duration up to 24 hours.' },
      { q: 'Does AuditVane highlight PIM role mutations?', a: 'Yes! Rule AV-011 catches Add member to role, Add eligible member to role, and Update role setting events automatically.' },
      { q: 'Should regular admins check PIM justification logs periodically?', a: 'Yes—auditing vague justifications (".", "test", "maintenance") alongside Sign-In IPs quickly surfaces anomalous activations.' }
    ],
    relatedSlugs: [
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'break-glass-emergency-account-monitoring-in-entra-sign-in-logs'
    ]
  },
  {
    slug: 'break-glass-emergency-account-monitoring-in-entra-sign-in-logs',
    layoutVariant: 'reference',
    title: 'Break-Glass Emergency Account Monitoring in Entra ID Sign-In Logs',
    description: 'Audit and monitor Microsoft 365 emergency break-glass accounts in Entra Sign-In and Audit logs so any credential probe or login triggers instant response.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'break-glass account monitoring Entra ID logs',
    mitreId: 'T1078.004',
    readTime: '8 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'Emergency break-glass Global Administrator accounts are intentionally excluded from Conditional Access policies to prevent permanent tenant lockouts—meaning ANY authentication attempt (even a failed 50126 guess), password change, or MFA edit involving a break-glass UPN must be treated as an immediate P1 security alert.',
    intro: [
      'Every resilient Microsoft 365 tenant maintains two cloud-only emergency access ("break-glass") Global Administrator accounts using the `.onmicrosoft.com` domain so administrators can regain entry during federation outages or misconfigured Conditional Access policies.',
      'Precisely because break-glass accounts bypass standard Conditional Access gates, losing control of one without immediate detection equals unmonitored Global Administrator compromise across your entire Entra ID, Microsoft 365, and Azure estate.'
    ],
    deepDive: [
      'Even a failed sign-in (`errorCode: 50126`) against a break-glass UPN is actionable threat intelligence: because emergency usernames are never published on corporate websites or used in daily email, any external probe proves an attacker discovered the exact `.onmicrosoft.com` emergency username (perhaps via directory enumeration or an earlier internal leak).',
      'Additionally, Microsoft updated Entra guidance recommending hardware **FIDO2 security keys** on break-glass accounts (since FIDO2 works directly in Entra without federated IdPs or mobile phone coverage), replacing older password-only break-glass configs.'
    ],
    scenario: [
      'During routine weekly triage, a SOC analyst drops exported Entra Sign-In JSON into AuditVane and searches their documented emergency UPN prefix `bg-emerg-`. Even though `AV-001` through `AV-012` show zero breaches elsewhere, Search reveals four `errorCode: 50126` probes against `bg-emerg-9941@contoso.onmicrosoft.com` from an external VPS.',
      'Because emergency usernames are supposed to be secret, the team rotates the UPN alias immediately, confirms FIDO2 hardware keys remain enforced, and checks how the username leaked.'
    ],
    fieldTable: [
      ['Break-Glass Sign-In (errorCode 0)', 'Emergency Global Admin authenticated successfully', 'Trigger immediate P1 phone verification with CISO/Ops'],
      ['Break-Glass Failed Sign-In (50126)', 'Someone knows & is spraying the emergency UPN', 'Rotate break-glass UPN & check directory enumeration'],
      ['conditionalAccessStatus = notApplied', 'Expected because break-glass skips CA rules', 'Why FIDO2 hardware MFA is strictly mandatory!'],
      ['Reset user password / Register security info', 'Credentials or MFA changed on emergency account', 'Immediate Critical alert (AuditVane AV-004 / AV-011)'],
      ['Non-Interactive / Legacy Auth Hits', 'Break-glass account refreshing tokens or using IMAP', 'Never expected—revocation + full investigation'],
      ['.onmicrosoft.com Cloud-Only UPN', 'Independent of on-prem AD/ADFS/Okta federation', 'Required so on-prem outages never lock out break-glass']
    ],
    comparisonTitle: 'Hardened Break-Glass Configuration vs. High-Risk Mistakes',
    comparisonHeaders: ['Design Dimension', 'Dangerous Break-Glass Mistake', 'Hardened Enterprise Practice'],
    comparisonRows: [
      ['Account Naming', 'Predictable (`breakglass@domain.com`, `emergencyadmin@`)', 'High-entropy `.onmicrosoft.com` UPN excluded from GAL'],
      ['Authentication Method', 'Password-only (no MFA) excluded from CA', 'FIDO2 Hardware Security Keys (stored offline in physical safe)'],
      ['Monitoring Coverage', 'Zero alerts on emergency UPNs', 'Alert on EVERY Interactive, Non-Interactive & Audit event (including 50126)'],
      ['Password / Key Testing', 'Never tested or forgotten password expired', 'Quarterly documented verification drill triggering alert test']
    ],
    jsonTitle: 'Break-Glass Login Telemetry Check in Entra JSON',
    jsonSample: '{\n  "createdDateTime": "2026-12-03T06:12:00Z",\n  "userPrincipalName": "bg-emerg-9941@contoso-demo.onmicrosoft.com",\n  "ipAddress": "185.220.101.45",\n  "conditionalAccessStatus": "notApplied",\n  "status": { "errorCode": 50126, "failureReason": "Invalid username or password." }\n}',
    jsonWalkthrough: [
      'Notice `conditionalAccessStatus: "notApplied"`—this is why no attacker can ever be allowed to guess a break-glass password or capture its session without hardware FIDO2 protection.'
    ],
    commandTitle: 'Sentinel KQL Alert & Graph Verification for Break-Glass Accounts',
    commandSample: '// Sentinel KQL: Alert on ANY Sign-In or Audit event touching break-glass accounts:\nlet BreakGlass = dynamic(["bg-emerg-9941@contoso.onmicrosoft.com", "bg-emerg-9942@contoso.onmicrosoft.com"]);\nSigninLogs | where UserPrincipalName in~ (BreakGlass)\n| union (AADNonInteractiveUserSignInLogs | where UserPrincipalName in~ (BreakGlass))\n| union (AuditLogs | where TargetResources has_any (BreakGlass) or InitiatedBy has_any (BreakGlass))\n\n# PowerShell: Verify FIDO2 methods enrolled on break-glass account:\nGet-MgUserAuthenticationFido2Method -UserId "bg-emerg-9941@contoso.onmicrosoft.com" | Format-Table DisplayName, Model, CreatedDateTime',
    commandOutputTitle: 'Sample Break-Glass FIDO2 Verification Output',
    commandOutputSample: 'DisplayName          Model               CreatedDateTime\n-----------          -----               ---------------\nSafe-Vault-Key-A     YubiKey 5C NFC      2026-06-15T10:00:00Z',
    triageSteps: [
      'Maintain an exact list of your organization’s two emergency `.onmicrosoft.com` UPNs.',
      'Whenever loading tenant-wide Entra Sign-In or Audit JSON into AuditVane, search those UPNs explicitly to confirm zero unexpected activity.',
      'Treat ANY `errorCode 0` or `errorCode 50126` attempt from an unapproved IP as immediate P1 triage.',
      'Verify both emergency accounts enforce FIDO2 hardware keys rather than password-only or SMS/voice MFA.',
      'Hide break-glass accounts from the Exchange Global Address List (`Set-Mailbox -HiddenFromAddressListsEnabled $true` or cloud-only non-mailbox user) so external phishing lists can’t scrape them.'
    ],
    verificationChecklist: [
      'Both break-glass accounts cloud-only `.onmicrosoft.com` with long random usernames.',
      'FIDO2 hardware security keys enrolled and stored in separate secure physical locations.',
      'Real-time Sentinel/Log Analytics alert rules firing on ANY sign-in or audit event targeting break-glass UPNs.'
    ],
    pitfalls: [
      'Never enable password expiration on break-glass accounts—and never store break-glass credentials inside ordinary IT shared password spreadsheets or unmonitored KeePass files.',
      'Remember to test break-glass alerts quarterly (documented maintenance test) so your SOC confirms the monitoring pipeline still fires properly.'
    ],
    faqs: [
      { q: 'Should break-glass Global Admin accounts have MFA enabled?', a: 'Yes! Microsoft strongly recommends phishing-resistant FIDO2 hardware security keys for break-glass accounts—avoiding phone/SMS dependencies during outages while blocking password-only compromise.' },
      { q: 'Why do break-glass accounts show conditionalAccessStatus = notApplied?', a: 'Because emergency accounts are deliberately excluded from Conditional Access policies so a broken CA rule cannot lock out every administrator.' },
      { q: 'How can AuditVane help verify break-glass safety?', a: 'Drop your exported Entra Sign-In/Audit JSON into AuditVane and search your break-glass UPNs to confirm zero unauthorized attempts or role/MFA changes.' },
      { q: 'Should break-glass accounts have an Exchange mailbox?', a: 'No—keep emergency accounts unlicensed for Exchange/Teams so they never receive phishing emails or expose mailboxes.' }
    ],
    relatedSlugs: [
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'enterprise-application-enterprise-app-backdoor-persistence-checklist',
    layoutVariant: 'playbook',
    title: 'Enterprise Application Backdoor Persistence Checklist for Microsoft 365',
    description: 'Audit malicious Azure AD / Entra ID Enterprise Applications, Graph API permissions, and hidden tenant backdoors during M365 breach containment.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Entra Enterprise Application backdoor checklist',
    mitreId: 'T1098.001 / T1136.003',
    readTime: '10 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'To guarantee no Enterprise Application backdoor survives M365 breach containment, audit five Entra artifacts: newly created App Registrations ("Add application"), added secrets/certs on existing apps ("Add service principal credentials"), AppRoleAssignments (Mail.Read/RoleManagement.ReadWrite.Directory), OAuth2PermissionGrants, and Service Principal Sign-In logs.',
    intro: [
      'Whenever an attacker touches an account holding Global Administrator, Application Administrator, or Cloud Application Administrator—even for three minutes—assume they inspected Enterprise Applications to establish a silent daemon backdoor.',
      'Unlike compromised employee accounts, a malicious Enterprise Application holding Microsoft Graph Application Permissions (`Mail.Read`, `Files.Read.All`, `RoleManagement.ReadWrite.Directory`) authenticates purely with a client secret or X.509 certificate—completely bypassing user MFA, user Conditional Access policies, and user password resets.'
    ],
    deepDive: [
      'Understanding Entra’s dual-object model is essential for thorough eradication: an **App Registration** (`Application`) is the global blueprint defined in the creator’s tenant, whereas an **Enterprise Application** (`ServicePrincipal`) is the local runtime instance inside your tenant that holds granted permissions.',
      'When an attacker invites an external multi-tenant app hosted inside *their own* attacker tenant, there is NO App Registration in your tenant to inspect—only a `ServicePrincipal` with `AppRoleAssignments` or `OAuth2PermissionGrants`! Deleting only App Registrations misses external multi-tenant backdoors completely.'
    ],
    scenario: [
      'During a tenant breach, an attacker briefly captures an Application Admin’s AiTM session, registers an enterprise app named `TenantBackupSyncTool`, grants it the Graph Application Permission `Mail.Read`, and generates a client secret. Even after the Application Admin’s password and sessions are reset, the attacker continues polling executive mailboxes silently via Graph `client_credentials` calls.',
      'Sweeping `Add application` and `Add app role assignment to service principal` inside AuditVane (`AV-005`) exposes `TenantBackupSyncTool`, and inspecting `Get-MgServicePrincipalAppRoleAssignment` allows instant removal.'
    ],
    fieldTable: [
      ['Add application', 'New App Registration created inside tenant', 'Check owner, home tenant & credentials'],
      ['Add service principal', 'External multi-tenant app instantiated locally', 'Audit AppOwnerOrganizationId (external tenant!)'],
      ['Add app role assignment to SP', 'Daemon app-only permissions granted', 'Highest impact: Mail.Read, Files.Read.All, RoleManagement'],
      ['Add service principal credentials', 'Secret or cert injected onto existing app', 'Can backdoor legitimate vendor/IT integrations'],
      ['Add owner to application/SP', 'User granted control over app secrets', 'Enables self-service secret generation later'],
      ['Service Principal Sign-Ins', 'Actual daemon app token requests', 'Check source IPs against corporate servers/SaaS']
    ],
    comparisonTitle: '5-Point Enterprise App Persistence Audit Checklist',
    comparisonHeaders: ['Artifact to Check', 'PowerShell / Portal Location', 'What Signals a Backdoor'],
    comparisonRows: [
      ['Recent Apps Created', 'Entra -> App Registrations & Enterprise Apps', 'Unverified publishers or suspicious names ("Sync", "PDF")'],
      ['High-Risk App Role Assignments', 'Get-MgServicePrincipalAppRoleAssignment', 'Mail.Read, Mail.Send, Files.ReadWrite.All, RoleManagement.*'],
      ['Delegated OAuth Grants', 'Get-MgOauth2PermissionGrant', 'AllPrincipals or single-user Mail/Files + offline_access'],
      ['Multiple/Recent Secrets & Certs', 'Get-MgApplication & Get-MgServicePrincipal', '>1 active secret or newly added 2-year key'],
      ['Service Principal Sign-In IPs', 'Entra -> Monitoring -> Service principal sign-ins', 'App authenticating from Tor, VPS, or residential proxy']
    ],
    jsonTitle: 'Application Role Assignment Backdoor in Entra Audit JSON',
    jsonSample: '{\n  "activityDateTime": "2026-12-02T14:25:11Z",\n  "activityDisplayName": "Add app role assignment to service principal",\n  "category": "ApplicationManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "app.admin@contoso-demo.invalid", "ipAddress": "185.220.101.45" } },\n  "targetResources": [\n    { "displayName": "Microsoft Graph", "type": "ServicePrincipal" },\n    { "displayName": "TenantBackupSyncTool", "type": "ServicePrincipal" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice the two targetResources: the resource (`Microsoft Graph`) and the client (`TenantBackupSyncTool`). Any unexpected `Add app role assignment to service principal` fires AuditVane AV-005 immediately.'
    ],
    commandTitle: 'Enumerate All Non-Microsoft Enterprise Apps Holding High-Risk Graph App Roles',
    commandSample: 'Connect-MgGraph -Scopes "Application.Read.All","Directory.Read.All"\n$graphSp = Get-MgServicePrincipal -Filter "appId eq \'00000003-0000-0000-c000-000000000000\'"\n$highRiskRoles = $graphSp.AppRoles | Where-Object { $_.Value -match "Mail|Files|RoleManagement|Directory\\.ReadWrite|Application\\.ReadWrite" }\n$highRiskMap = @{}; $highRiskRoles | ForEach-Object { $highRiskMap[$_.Id] = $_.Value }\n\nGet-MgServicePrincipal -All | Where-Object { $_.AppOwnerOrganizationId -ne "f8cdef31-a31e-4b4a-93e4-5f571e91255a" } | ForEach-Object {\n  $sp = $_\n  Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -ErrorAction SilentlyContinue | ForEach-Object {\n    if ($highRiskMap.ContainsKey($_.AppRoleId)) {\n      [PSCustomObject]@{ AppName = $sp.DisplayName; AppId = $sp.AppId; Permission = $highRiskMap[$_.AppRoleId]; Created = $_.CreatedDateTime }\n    }\n  }\n} | Format-Table -AutoSize',
    commandOutputTitle: 'Sample High-Risk Graph App Role Inventory',
    commandOutputSample: 'AppName               AppId                                Permission                      Created\n-------               -----                                ----------                      -------\nTenantBackupSyncTool  a8812f10-1122-3344-5566-778899aabbcc Mail.Read                       12/02/2026 14:25:11',
    triageSteps: [
      'Drop Entra Directory Audit JSON and Purview UAL CSV (RecordType 8) into AuditVane and review all AV-005 alerts.',
      'Run the Graph App Role audit script above across the entire tenant to list every third-party Service Principal holding Mail, Files, RoleManagement, or Directory write permissions.',
      'Inspect `AppOwnerOrganizationId` to verify whether the app belongs to your home tenant, a verified SaaS vendor, or an unknown external tenant.',
      'Check `Get-MgApplication` AND `Get-MgServicePrincipal` for newly added secrets, certificates, or unexpected Owners.',
      'Disable (`Update-MgServicePrincipal -AccountEnabled:$false`) and remove unauthorized apps (`Remove-MgServicePrincipal` / `Remove-MgApplication`).',
      'Inspect `AADServicePrincipalSignInLogs` for the suspicious `AppId` to track every IP and timestamp when the backdoor executed.'
    ],
    verificationChecklist: [
      '100% of third-party Enterprise Apps holding Mail.*, Files.*, or RoleManagement.* permissions verified with business owners.',
      'Unauthorized Service Principals disabled and deleted cleanly.',
      'Workload Identity Conditional Access (or Microsoft Entra Workload ID controls) evaluated for high-privilege apps.'
    ],
    pitfalls: [
      'Remember Microsoft’s first-party tenant GUID (`f8cdef31-a31e-4b4a-93e4-5f571e91255a`) owns native Microsoft services—excluding it cleans out noisy Microsoft platform apps while exposing every custom and third-party multi-tenant app clearly.',
      'Never leave single-developer accounts as permanent Owners on production high-privilege App Registrations; transfer ownership to dedicated privileged security teams.'
    ],
    faqs: [
      { q: 'What is the difference between an App Registration and an Enterprise Application?', a: 'App Registration is the application definition created in its home tenant; Enterprise Application (ServicePrincipal) is the local instance granted permissions and consent inside your tenant.' },
      { q: 'Can an Enterprise App access mailboxes without any user logging in?', a: 'Yes! Once granted Application Permissions like Mail.Read via Add app role assignment, it fetches tokens directly using a client secret or certificate.' },
      { q: 'Does AuditVane detect App Role Assignment backdoors?', a: 'Yes, AuditVane AV-005 catches Add app role assignment to service principal, Add application, Consent to application, and Add service principal credentials.' },
      { q: 'Can Conditional Access protect Service Principal logins?', a: 'Yes—Microsoft Entra Workload Identities (with Workload ID Premium licensing) lets you apply Conditional Access IP restrictions directly to Service Principals!' }
    ],
    relatedSlugs: [
      'detecting-rogue-service-principal-secrets-and-certificate-additions',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'microsoft-graph-powershell-and-app-only-token-abuse-detection'
    ]
  },
  {
    slug: 'microsoft-graph-powershell-and-app-only-token-abuse-detection',
    layoutVariant: 'hunting',
    title: 'Microsoft Graph PowerShell & App-Only Token Abuse Detection in Audit Logs',
    description: 'Spot adversaries abusing Microsoft Graph PowerShell (14d82eec), Azure CLI, and app-only Graph tokens in Entra Sign-In and Purview logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Microsoft Graph PowerShell token abuse Entra logs',
    mitreId: 'T1059.009 / T1087.004',
    readTime: '9 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'Attackers regularly import stolen tokens or authenticate via Microsoft Graph Command Line Tools (AppId 14d82eec-204b-4c2f-b7e8-296a70dab67e) or Azure CLI (04b07795-8ddb-461a-bbee-02f9e1bf7b46) to enumerate users, dump Entra groups, or read emails via Graph API—leaving ClientAppId 14d82eec and Client=REST;Client=Microsoft.Graph telemetry across Entra and Purview logs.',
    intro: [
      'Modern cloud attackers don’t click slowly through Entra web portals once inside an employee account—they immediately automate directory reconnaissance, SharePoint enumeration, and mailbox extraction using Microsoft’s own first-party CLI applications.',
      'Because Microsoft Graph Command Line Tools (`14d82eec-204b-4c2f-b7e8-296a70dab67e`) and Azure CLI (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`) exist as trusted Microsoft first-party apps inside every tenant, attackers abuse them heavily in both Device Code phishing and post-compromise scripts—unless defenders explicitly monitor and restrict who can use them.'
    ],
    deepDive: [
      'Look in two places when hunting CLI/API abuse: in Entra ID Sign-In JSON, inspect `appId` and `appDisplayName`; in Purview Unified Audit Logs (`MailItemsAccessed`, `FileDownloaded`), inspect `AuditData.AppAccessContext.ClientAppId` and `ClientInfoString` (`Client=REST;Client=Microsoft.Graph`).',
      'Seeing a marketing manager, HR coordinator, or finance clerk suddenly authenticate to `Microsoft Graph Command Line Tools` or `Microsoft Azure PowerShell` is almost always an indicator of automated compromise or Device Code phish.'
    ],
    scenario: [
      'After compromising a finance analyst via Device Code phishing, an attacker connects via `Connect-MgGraph` from `185.220.101.45` and dumps the entire Global Address List (`Get-MgUser -All`), admin role memberships, and inbox emails over Graph REST API.',
      'Dropping Entra Sign-In JSON + Purview UAL CSV into AuditVane surfaces `appId: 14d82eec-204b-4c2f-b7e8-296a70dab67e` in the ClientApp column alongside `Client=REST;Client=Microsoft.Graph` inside `MailItemsAccessed` (`AV-007`).'
    ],
    fieldTable: [
      ['14d82eec-204b-4c2f-b7e8-296a70dab67e', 'Microsoft Graph Command Line Tools (PowerShell)', 'Major red flag on non-IT/non-security employees'],
      ['04b07795-8ddb-461a-bbee-02f9e1bf7b46', 'Microsoft Azure CLI (`az login`)', 'Heavily abused in Device Code phishing & cloud recon'],
      ['1950a258-227b-4e31-a9cf-717495945fc2', 'Microsoft Azure PowerShell', 'Used for Entra & Azure resource enumeration'],
      ['00b41c95-dab0-4487-9791-b9d2c32c80f2', 'Office 365 Management / Exchange REST', 'Watch alongside unexpected REST calls'],
      ['Client=REST;Client=Microsoft.Graph', 'Exchange Online access via Graph API', 'Reveals programmatic mail access rather than Outlook'],
      ['Assignment Required = Yes', 'Enterprise App setting locking CLI access', 'Limits Graph PowerShell solely to vetted IT/SecOps']
    ],
    commandTitle: 'Hunt Non-IT Graph CLI Logins & Lock Down Graph PowerShell Access',
    commandSample: '// Sentinel KQL hunt for CLI/PowerShell cloud app usage:\nSigninLogs\n| where AppId in ("14d82eec-204b-4c2f-b7e8-296a70dab67e","04b07795-8ddb-461a-bbee-02f9e1bf7b46","1950a258-227b-4e31-a9cf-717495945fc2")\n| summarize Hits=count(), IPs=make_set(IPAddress), UAs=make_set(UserAgent) by UserPrincipalName, AppDisplayName\n\n# PowerShell: Require explicit user assignment on Microsoft Graph Command Line Tools!\n$sp = Get-MgServicePrincipal -Filter "appId eq \'14d82eec-204b-4c2f-b7e8-296a70dab67e\'"\nUpdate-MgServicePrincipal -ServicePrincipalId $sp.Id -AppRoleAssignmentRequired:$true',
    commandOutputTitle: 'Sample Graph CLI Detection Table',
    commandOutputSample: 'UserPrincipalName                  AppDisplayName                      Hits IPs\n-----------------                  --------------                      ---- ---\nmarketing.mgr@contoso.invalid      Microsoft Graph Command Line Tools  12   ["185.220.101.45"]',
    comparisonTitle: 'First-Party Microsoft CLI App IDs Every SOC Should Monitor',
    comparisonHeaders: ['App Display Name', 'Canonical AppId GUID', 'Hardening Recommendation'],
    comparisonRows: [
      ['Microsoft Graph Command Line Tools', '14d82eec-204b-4c2f-b7e8-296a70dab67e', 'Set AppRoleAssignmentRequired = True; assign vetted admins only'],
      ['Microsoft Azure CLI', '04b07795-8ddb-461a-bbee-02f9e1bf7b46', 'Restrict via Conditional Access or Assignment Required'],
      ['Microsoft Azure PowerShell', '1950a258-227b-4e31-a9cf-717495945fc2', 'Require Compliant Device + Phishing-Resistant MFA via CA']
    ],
    jsonTitle: 'Microsoft Graph Command Line Tools Sign-In JSON Event',
    jsonSample: '{\n  "createdDateTime": "2026-12-03T12:10:05Z",\n  "userPrincipalName": "marketing.mgr@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Graph Command Line Tools",\n  "appId": "14d82eec-204b-4c2f-b7e8-296a70dab67e",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "185.220.101.45",\n  "userAgent": "PowerShell/7.4.6",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'A marketing manager authenticating to `14d82eec-204b-4c2f-b7e8-296a70dab67e` with `PowerShell/7.4.6` from `185.220.101.45` is a clear compromise—and triggers `AV-003` (`PowerShell` UA) inside AuditVane.'
    ],
    triageSteps: [
      'Load Entra Sign-In JSON and Purview UAL CSV exports into AuditVane and search for `14d82eec`, `04b07795`, `Graph Command Line`, or `Client=Microsoft.Graph`.',
      'Flag every sign-in from non-IT/non-DevOps accounts or external untrusted IP addresses.',
      'Revoke sessions immediately via `Revoke-MgUserSignInSession` and audit `OAuth2PermissionGrant` scopes granted to `14d82eec` on behalf of the user (standard users can inadvertently consent to `User.Read.All` inside Graph CLI unless restricted!).',
      'In Entra Enterprise Applications, locate **Microsoft Graph Command Line Tools**, **Microsoft Azure CLI**, and **Microsoft Azure PowerShell**, and set **Assignment required? = Yes** (assigning only your vetted admin security group).',
      'Layer a Conditional Access policy targeting Microsoft Admin Portals / CLI apps requiring Compliant Devices + Phishing-Resistant MFA.'
    ],
    verificationChecklist: [
      'Microsoft Graph Command Line Tools (`14d82eec`) restricted via Assignment Required = Yes.',
      'Zero non-IT employees holding historical OAuth grants under Graph PowerShell.',
      'Conditional Access policy covering Azure CLI and PowerShell verified active.'
    ],
    pitfalls: [
      'Setting "Do not allow user consent for apps" in Entra ID still may NOT stop users from authenticating to Microsoft Graph Command Line Tools with default pre-consented scopes unless **Assignment required? = Yes** is enforced on that Enterprise Application!',
      'Don’t lock yourself out when enabling Assignment Required—explicitly assign your DevOps/IAM admin group to `14d82eec` BEFORE flipping `AppRoleAssignmentRequired` to `$true`.'
    ],
    faqs: [
      { q: 'Why do attackers love AppId 14d82eec-204b-4c2f-b7e8-296a70dab67e?', a: 'It is Microsoft’s official pre-registered Graph PowerShell client ID—allowing attackers to query directories and mailboxes without deploying custom apps.' },
      { q: 'How can I block regular employees from using Graph PowerShell or Azure CLI?', a: 'Open the Enterprise Application in Entra ID, set "Assignment required?" to Yes, and assign only authorized IT/SecOps security groups (plus apply Conditional Access).' },
      { q: 'Does AuditVane show AppId fields from both Purview and Entra logs?', a: 'Yes! AuditVane normalizes AppId/appDisplayName into the ClientApp column and displays full AppAccessContext keys in the Event Inspector.' },
      { q: 'Can standard users read the entire employee directory via Graph CLI?', a: 'Yes—unless Entra "Restrict access to Microsoft Entra administration portal" and directory enumeration restrictions are configured, default User permissions allow reading basic profiles of other users.' }
    ],
    relatedSlugs: [
      'device-code-phishing-detection-in-entra-id-sign-in-logs',
      'clientinfostring-values-in-exchange-online-audit-logs-explained',
      'enterprise-application-enterprise-app-backdoor-persistence-checklist'
    ]
  },
  {
    slug: 'federated-identity-and-saml-golden-ticket-indicators-in-entra-logs',
    layoutVariant: 'reference',
    title: 'Federated Identity & SAML / Golden SAML Indicators in Entra Audit Logs',
    description: 'Detect rogue ADFS trust modifications, federation domain updates, and anomalous SAML token issuers in Microsoft 365 and Entra logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Golden SAML Set-MsolDomainAuthentication Entra logs',
    mitreId: 'T1606.002 / T1484.002',
    readTime: '9 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Federation tampering and Golden SAML persistence appear in Entra Audit Logs as "Set federation settings on domain", "Set domain authentication", or "Add/Update verified domain"—allowing an intruder who steals an ADFS token-signing certificate or adds a rogue federated IdP URL to mint valid SAML assertions for any cloud user without passwords or MFA.',
    intro: [
      'In hybrid Microsoft 365 tenants federated with Active Directory Federation Services (ADFS), PingFederate, or Okta, trust between your on-premises identity provider and Entra ID hinges on an X.509 Token-Signing Certificate and a registered Issuer URI.',
      'If an adversary compromises an on-premises ADFS server (extracting the token-signing certificate for a classic Golden SAML attack) OR compromises a cloud Global/Hybrid Identity Admin to modify domain federation settings directly in Entra, they gain the ability to forge authentication tokens for any federated user—completely bypassing passwords and on-prem MFA.'
    ],
    deepDive: [
      'Even in pure cloud-only tenants with no ADFS server, an attacker holding Global Administrator or Domain Name Administrator can convert an unused secondary verified domain from `Managed` to `Federated` pointing at an attacker-hosted SAML endpoint—instantly hijacking logins for any UPN suffixed with that domain.',
      'Watch Entra Audit Logs and Purview UAL RecordType 8 closely for `Set federation settings on domain`, `Set domain authentication`, `Update domain`, and `Add unverified/verified domain`. Additionally, compare `tokenIssuerType` (`Federated` vs. `AzureAD`) and `federatedAuth` claims inside Entra Sign-In logs against expected corporate IdP login patterns.'
    ],
    scenario: [
      'During a ransomware-precursor breach on-premises, threat actors dump the ADFS Token-Signing Certificate (`ADFS DKM` key in Active Directory) and begin forging SAML assertions from a VPS directly to Entra ID for an executive account.',
      'While ADFS logs on-premises show zero matching SAML token issuance for that timestamp, Entra Sign-In JSON logs a `Federated` authentication from `185.220.101.45` (`riskLevelDuringSignIn: high`), while historical Entra Audit checks ensure `Set federation settings on domain` wasn’t silently altered to inject a rogue secondary certificate.'
    ],
    fieldTable: [
      ['Set federation settings on domain', 'Changed SAML IssuerUri or SigningCertificate', 'Critical unless planned annual cert rollover'],
      ['Set domain authentication', 'Switched domain between Managed <-> Federated', 'Can bypass Entra-native Conditional Access flows'],
      ['Update domain / Add verified domain', 'Modified domain metadata or added new domain', 'Check for rogue secondary domains created for backdoors'],
      ['ModifiedProperties -> SigningCertificate', 'New X.509 cert thumbprint trusted for SAML', 'Verify thumbprint directly against documented IdP cert'],
      ['tokenIssuerType = Federated', 'Sign-In validated via external SAML assertion', 'Correlate timestamp with on-prem ADFS/Okta logs!'],
      ['federatedAuth / SupportsMfa', 'Whether Entra trusts federated MFA claims', 'If SupportsMfa=True, forged SAML bypasses cloud MFA!']
    ],
    comparisonTitle: 'Cloud-Managed Authentication vs. Federated SAML Trust Risks',
    comparisonHeaders: ['Authentication Model', 'Where Password/Auth Happens', 'Primary Golden SAML / Federation Defense'],
    comparisonRows: [
      ['Cloud-Only / Password Hash Sync (Managed)', 'Directly in Microsoft Entra ID', 'Impossible to forge via ADFS DKM key theft; monitor domain conversion!'],
      ['ADFS / Third-Party SAML Federation (SupportsMfa=True)', 'External IdP asserts both Auth & MFA', 'Rotate ADFS cert if breached; consider enforcing Cloud MFA (`federatedIdpMfaBehavior`)'],
      ['Hardened Federation (Enforce Cloud MFA)', 'Entra evaluates its own FIDO2/Cloud MFA', 'Even a forged SAML assertion still hits Entra phishing-resistant MFA!']
    ],
    jsonTitle: 'Federation Setting Mutation in Entra Directory Audit Logs',
    jsonSample: '{\n  "activityDateTime": "2026-12-03T02:14:55Z",\n  "activityDisplayName": "Set federation settings on domain",\n  "category": "DirectoryManagement",\n  "initiatedBy": { "user": { "userPrincipalName": "hybrid.admin@contoso-demo.invalid", "ipAddress": "185.220.101.45" } },\n  "targetResources": [{\n    "displayName": "contoso-demo.invalid",\n    "modifiedProperties": [{ "displayName": "FederationSettings.PassiveSignInUri", "newValue": "https://idp-auth-sync.invalid/adfs/ls/" }]\n  }]\n}',
    jsonWalkthrough: [
      'Look at `PassiveSignInUri` pointing to an unrecognized domain (`idp-auth-sync.invalid`)—a textbook cloud federation hijack converting a legitimate domain to trust an attacker-controlled IdP.'
    ],
    commandTitle: 'Inspect Active Domain Federation Config & Certificate Thumbprints via Graph',
    commandSample: 'Connect-MgGraph -Scopes "Domain.Read.All"\nGet-MgDomain | Format-Table Id, AuthenticationType, IsDefault, IsVerified\nGet-MgDomain -All | Where-Object { $_.AuthenticationType -eq "Federated" } | ForEach-Object {\n  Get-MgDomainFederationConfiguration -DomainId $_.Id | Format-List Id, IssuerUri, PassiveSignInUri, FederatedIdpMfaBehavior, SigningCertificate\n}',
    commandOutputTitle: 'Sample Domain Federation Verification Output',
    commandOutputSample: 'Id             AuthenticationType IsDefault IsVerified\n--             ------------------ --------- ----------\ncontoso.com    Federated          True      True\nsubsidiary.net Managed            False     True',
    triageSteps: [
      'Drop Entra Directory Audit JSON and Purview UAL CSV into AuditVane and search for `federation`, `domain`, or `Set domain authentication`.',
      'Run `Get-MgDomain` and `Get-MgDomainFederationConfiguration` to verify every domain’s `AuthenticationType`, `IssuerUri`, `PassiveSignInUri`, and `SigningCertificate`.',
      'For any `Federated` domain, compare Entra Sign-In timestamps for `tokenIssuerType = Federated` against your on-premises ADFS/Okta/Ping logs—a login existing in Entra without a matching assertion in your IdP proves **Golden SAML key theft**!',
      'If ADFS compromise is suspected, immediately rotate ADFS Token-Signing Certificates twice (and convert to Entra Cloud Sync / Password Hash Sync if migrating off ADFS).',
      'Verify `FederatedIdpMfaBehavior` so forged or compromised IdP assertions cannot bypass Entra Conditional Access MFA.'
    ],
    verificationChecklist: [
      'All verified domains show expected AuthenticationType (Managed vs. Federated) and valid IssuerUri.',
      'SigningCertificate thumbprints verified 100% against authorized on-prem/IdP certificate store.',
      'Conditional Access / FederatedIdpMfaBehavior configured so Entra enforces cloud MFA independently.'
    ],
    pitfalls: [
      'Don’t assume a tenant using Okta or ADFS only needs to check `contoso.com`—check EVERY verified domain in `Get-MgDomain`! Attackers can federate an unused legacy domain (`contoso-old.com`) to create stealth accounts while leaving the main domain untouched.',
      'If `SupportsMfa` / `acceptsMfaClaim` is enabled for federation, a forged SAML assertion from a stolen ADFS certificate bypasses MFA too—use `federatedIdpMfaBehavior = enforceMfaByFederatedIdp` or cloud FIDO2 strengths carefully.'
    ],
    faqs: [
      { q: 'Does Entra MFA stop Golden SAML automatically?', a: 'Only if Entra requires its own cloud MFA (FIDO2/Authenticator) rather than trusting the federated IdP’s MFA claim (`FederatedIdpMfaBehavior`).' },
      { q: 'How do you prove Golden SAML occurred in Entra logs?', a: 'Cross-reference Entra Sign-Ins showing tokenIssuerType=Federated against your on-prem ADFS/Okta issuance logs—forged Golden SAML logins appear in Entra with NO matching assertion generated by ADFS.' },
      { q: 'How often should federation certificates change?', a: 'Only during planned annual/semi-annual rollovers; any unscheduled `Set federation settings on domain` event is Critical.' },
      { q: 'Can AuditVane parse ModifiedProperties on domain federation changes?', a: 'Yes, AuditVane flattens all ModifiedProperties keys inside the Event Inspector modal.' }
    ],
    relatedSlugs: [
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'entra-id-password-reset-and-sspr-abuse-audit-trail-investigation',
    layoutVariant: 'playbook',
    title: 'Entra ID Password Reset & SSPR Abuse Audit Trail Investigation',
    description: 'Investigate unauthorized Reset user password and Self-Service Password Reset (SSPR) events in Microsoft Entra Audit and Purview logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Reset user password SSPR Entra audit log',
    mitreId: 'T1098',
    readTime: '8 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Unauthorized password resets in Entra ID emit "Reset user password" (initiated by an admin or compromised helpdesk account) or "Self-service password reset flow activity" in Entra Audit Logs. AuditVane rule AV-011 flags Reset user password events as Critical so SOC teams immediately catch helpdesk takeovers or Temporary Access Pass (TAP) abuse.',
    intro: [
      'Why spend weeks phishing a hardened C-suite executive when compromising or social-engineering a single Tier-1 Helpdesk Password Administrator lets an attacker reset passwords or issue one-time bypass passes? Helpdesk impersonation and SSPR recovery-channel hijacking have surged dramatically across cloud intrusions.',
      'Reviewing Entra Audit trails for password resets, Self-Service Password Reset (SSPR) completions, and Temporary Access Pass (TAP) creation closes a major blind spot between IT support operations and cloud DFIR.'
    ],
    deepDive: [
      'Inspecting Entra Directory Audit Logs (and Purview RecordType 8) distinguishes four distinct password/recovery mutations: `Reset user password` (admin/helpdesk forced reset), `Change user password` (user changing own password inside an existing session), `Self-service password reset flow activity` (SSPR via SMS/email/questions), and `Create Temporary Access Pass` / `Update user` (issuing a time-limited MFA bypass code).',
      'Notice the critical security rule around Temporary Access Passes: an Authentication Administrator or Privileged Authentication Administrator can generate a TAP allowing direct login without normal MFA—meaning any unexpected TAP issuance or `Reset user password` from an unfamiliar IP is an urgent P1 incident.'
    ],
    scenario: [
      'An attacker compromises a regional IT helpdesk technician’s account (`helpdesk1@contoso.invalid`) via credential stuffing, then executes `Reset user password` targeting `cfo@contoso.invalid` at 02:14 UTC from `194.26.135.210`.',
      'Simultaneously, the attacker calls `Admin registered security info` to add a new Authenticator app for the CFO. Loading Entra Audit JSON into AuditVane fires `AV-011` (`Reset user password`) and `AV-004` (`Admin registered security info`) together, pointing directly at the compromised helpdesk technician.'
    ],
    fieldTable: [
      ['Reset user password', 'Admin/Helpdesk forced password change', 'Flagged Critical by AuditVane AV-011'],
      ['Change user password', 'User changed own password inside session', 'Watch after AiTM session theft (locks out real user!)'],
      ['Self-service password reset flow activity', 'SSPR recovery flow triggered/completed', 'Verify recovery email/phone & initiator IP'],
      ['Admin registered security info / TAP', 'Admin enrolled MFA or issued Temporary Access Pass', 'TAP bypasses MFA—verify ticket immediately!'],
      ['initiatedBy.user.userPrincipalName', 'Helpdesk/Admin who performed the reset', 'Audit initiator’s Sign-In logs for compromise'],
      ['targetResources[0].userPrincipalName', 'Account whose password was changed', 'Check target mailbox & sessions immediately']
    ],
    comparisonTitle: 'Admin Password Reset vs. SSPR vs. Temporary Access Pass (TAP)',
    comparisonHeaders: ['Reset Method', 'Who Initiates?', 'Key Risk & Required Safeguard'],
    comparisonRows: [
      ['Reset user password', 'Helpdesk / User Admin / Global Admin', 'Compromised helpdesk resets non-admin targets; enforce PIM + CA'],
      ['Self-Service Password Reset (SSPR)', 'Anyone with access to recovery SMS/Email', 'Weak SMS/personal email recovery; enforce Authenticator/2-method SSPR'],
      ['Temporary Access Pass (TAP)', 'Authentication Admin / Privileged Auth Admin', 'Bypasses normal MFA for 10m–8h; alert on every TAP creation!']
    ],
    jsonTitle: 'Admin Password Reset Event in Entra Audit JSON',
    jsonSample: '{\n  "activityDateTime": "2026-12-03T02:14:00Z",\n  "activityDisplayName": "Reset user password",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk1@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{ "userPrincipalName": "cfo@contoso-demo.invalid", "type": "User" }]\n}',
    jsonWalkthrough: [
      'Notice the two different identities here: `helpdesk1` at `194.26.135.210` reset the `cfo` account at 2:14 AM—highlighting why you must contain BOTH `helpdesk1` and `cfo` during response.'
    ],
    commandTitle: 'Audit Recent Password Resets, SSPR & TAP Creations via Graph',
    commandSample: 'Connect-MgGraph -Scopes "AuditLog.Read.All"\nGet-MgAuditLogDirectoryAudit -Filter "category eq \'UserManagement\'" -Top 200 |\n  Where-Object { $_.ActivityDisplayName -match "password|Temporary Access Pass|security info" } |\n  Select-Object ActivityDateTime, ActivityDisplayName, @{N="Actor";E={$_.InitiatedBy.User.UserPrincipalName}}, @{N="IP";E={$_.InitiatedBy.User.IpAddress}}, @{N="Target";E={$_.TargetResources[0].UserPrincipalName}} | Format-Table -AutoSize',
    commandOutputTitle: 'Sample Password & TAP Audit Output',
    commandOutputSample: 'ActivityDateTime     ActivityDisplayName           Actor                        IP              Target\n----------------     -------------------           -----                        --              ------\n2026-12-03T02:14:00Z Reset user password           helpdesk1@contoso.invalid    194.26.135.210  cfo@contoso.invalid',
    triageSteps: [
      'Drop Entra Directory Audit JSON and Purview UAL CSV exports into AuditVane and inspect AV-011 (`Reset user password`) and AV-004 (`security info`) hits.',
      'Check `initiatedBy` IP addresses and verify off-hours resets or TAP issuances directly against authorized helpdesk tickets.',
      'When unauthorized reset is confirmed, block/contain BOTH the target account AND the initiating helpdesk/admin account.',
      'Check whether the attacker also deleted or modified SSPR phone/email attributes or issued a Temporary Access Pass (`Get-MgUserAuthenticationTemporaryAccessPassMethod`).',
      'Require Phishing-Resistant MFA (FIDO2) on Helpdesk / Password Admin / Authentication Admin accounts and restrict who can manage executive identities using Entra **Restricted Management Administrative Units (RMAUs)**.'
    ],
    verificationChecklist: [
      'Zero unverified password resets or Temporary Access Passes active.',
      'Protected executive accounts placed inside Restricted Management Administrative Units (RMAUs) blocking Tier-1 helpdesk resets.',
      'Helpdesk/Authentication Admins moved onto PIM + FIDO2 authentication.'
    ],
    pitfalls: [
      'Many organizations protect Global Admins while forgetting that an ordinary **Helpdesk Administrator** or **Authentication Administrator** can reset passwords/MFA for high-value finance, legal, and M&A employees unless protected inside **Restricted Management Administrative Units (RMAUs)**.',
      'Also remember that `Reset user password` does NOT revoke active refresh tokens by itself—always pair password resets with `Revoke-MgUserSignInSession`.'
    ],
    faqs: [
      { q: 'Does Reset user password automatically terminate active user sessions?', a: 'No! Existing OAuth refresh tokens can survive a password reset unless Revoke-MgUserSignInSession is explicitly executed.' },
      { q: 'How do you stop compromised Tier-1 helpdesk techs from resetting VIP passwords?', a: 'Place executive, finance, and Tier-0 admin accounts inside Entra Restricted Management Administrative Units (RMAUs) so only explicitly assigned admins can modify them.' },
      { q: 'Does AuditVane flag Reset user password events?', a: 'Yes! AuditVane rule AV-011 flags Reset user password events as Critical automatically.' },
      { q: 'Why are Temporary Access Passes (TAPs) risky if abused?', a: 'A TAP satisfies strong auth requirements without normal MFA—meaning any compromised Authentication Admin issuing a TAP bypasses MFA for that target user.' }
    ],
    relatedSlugs: [
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'hunting-privileged-role-escalations-global-admin-in-entra-audit-logs',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  }
];
